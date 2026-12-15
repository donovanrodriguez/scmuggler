//! The real `Transport`: a blocking reqwest client over rustls.
//!
//! reqwest owns the connection, TLS, proxy, and HTTP framing. This module
//! keeps the rules the rest of the code relies on: `https://` URLs only,
//! redirects reported as errors, a body cap enforced while reading, and
//! errors sorted into `HttpError` variants so the retry layer repeats only
//! transient network failures. Certificate and host name verification is
//! reqwest's default and nothing here changes it.

use crate::http::{HttpError, Method, Request, Response, Transport};
use crate::text::printable;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use std::error::Error as StdError;
use std::io::{self, Read};
use std::time::{Duration, Instant};

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Limit for one request, from the moment it is sent until the last byte of
/// the body. reqwest applies it to the wait for the response head and to
/// each body read; `send` checks it between body reads.
pub const TOTAL_TIMEOUT: Duration = Duration::from_secs(60);
pub const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

const USER_AGENT: &str = concat!("scmuggler/", env!("CARGO_PKG_VERSION"));
const MAX_LOCATION_CHARS: usize = 200;

pub struct ReqwestTransport {
    http: reqwest::blocking::Client,
    max_body: usize,
    /// Set for the transport that sends list requests ahead: it keeps one
    /// connection open between requests and refuses anything but a GET.
    reads_only: bool,
}

impl ReqwestTransport {
    /// The transport for every kind of request. It keeps no idle
    /// connection, so each request opens its own and a write can never
    /// land on a stale one.
    pub fn new() -> Result<Self, HttpError> {
        Self::build(false)
    }

    /// A transport for GET requests only. It keeps one idle connection, so
    /// a run of list requests shares a connection and a DNS lookup. A GET
    /// that fails on a stale connection is a network error, which the
    /// retry layer repeats.
    pub fn for_reads() -> Result<Self, HttpError> {
        Self::build(true)
    }

    fn build(reads_only: bool) -> Result<Self, HttpError> {
        let idle = match reads_only {
            true => 1,
            false => 0,
        };
        let http = reqwest::blocking::Client::builder()
            .user_agent(USER_AGENT)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(TOTAL_TIMEOUT)
            .pool_max_idle_per_host(idle)
            .build()
            .map_err(|e| build_failure(&ErrorFacts::of(&e)))?;
        Ok(Self {
            http,
            max_body: MAX_BODY_BYTES,
            reads_only,
        })
    }

    /// Turns a `Request` into the reqwest request that `send` executes. No
    /// connection is opened here, so tests can inspect the result.
    fn build_request(&self, req: &Request) -> Result<reqwest::blocking::Request, HttpError> {
        if self.reads_only && req.method != Method::Get {
            return Err(HttpError::InvalidRequest(
                "this transport sends GET requests only".to_string(),
            ));
        }
        check_url(&req.url)?;
        let headers = build_headers(&req.headers)?;
        let method = match req.method {
            Method::Get => reqwest::Method::GET,
            Method::Post => reqwest::Method::POST,
            Method::Put => reqwest::Method::PUT,
            Method::Patch => reqwest::Method::PATCH,
            Method::Delete => reqwest::Method::DELETE,
        };
        let mut builder = self.http.request(method, &req.url).headers(headers);
        if !req.body.is_empty() || matches!(req.method, Method::Post | Method::Put | Method::Patch)
        {
            builder = builder.body(req.body.clone());
        }
        builder.build().map_err(|e| classify(&ErrorFacts::of(&e)))
    }
}

impl Transport for ReqwestTransport {
    fn send(&self, req: &Request) -> Result<Response, HttpError> {
        let request = self.build_request(req)?;
        let deadline = Instant::now() + TOTAL_TIMEOUT;
        let resp = self
            .http
            .execute(request)
            .map_err(|e| classify(&ErrorFacts::of(&e)))?;
        let status = resp.status().as_u16();
        let headers = plain_headers(resp.headers());
        let length = resp.content_length();
        receive(status, headers, length, resp, self.max_body, || {
            Instant::now() >= deadline
        })
    }
}

/// Everything `send` does once the response head has arrived: the checks on
/// the head, then the capped and timed body read. The body is not touched
/// when the head is refused.
fn receive<R: Read>(
    status: u16,
    headers: Vec<(String, String)>,
    content_length: Option<u64>,
    body: R,
    max_body: usize,
    expired: impl Fn() -> bool,
) -> Result<Response, HttpError> {
    check_head(status, &headers, content_length, max_body)?;
    let body = read_capped(body, max_body, expired)?;
    Ok(Response {
        status,
        headers,
        body,
    })
}

/// The client could not be built. With the settings used here the only
/// cause seen is a system root certificate store that cannot be loaded.
fn build_failure(facts: &ErrorFacts) -> HttpError {
    HttpError::Tls(format!(
        "could not set up the HTTPS client ({}); check that the system root certificates \
         can be read, and SSL_CERT_FILE and SSL_CERT_DIR if they are set",
        facts.cause()
    ))
}

/// Refuses anything but an `https://` URL before reqwest sees it, and a URL
/// with user info, which reqwest would turn into a Basic `Authorization`
/// header, or with a fragment. The message never quotes the URL.
fn check_url(url: &str) -> Result<(), HttpError> {
    let rest = url
        .get(..8)
        .filter(|scheme| scheme.eq_ignore_ascii_case("https://"))
        .map(|_| &url[8..]);
    match rest {
        None => Err(HttpError::InvalidRequest(
            "the URL does not start with https://".into(),
        )),
        Some(rest) if rest.is_empty() || rest.starts_with('/') => {
            Err(HttpError::InvalidRequest("the URL has no host".into()))
        }
        Some(rest) if rest.chars().any(|c| c.is_control() || c == ' ') => Err(
            HttpError::InvalidRequest("the URL holds a space or a control character".into()),
        ),
        Some(rest) if rest.contains('#') => {
            Err(HttpError::InvalidRequest("the URL has a fragment".into()))
        }
        Some(rest) => {
            let authority = rest.split(['/', '?']).next().unwrap_or(rest);
            if authority.contains('@') {
                return Err(HttpError::InvalidRequest(
                    "the URL holds a user name or password".into(),
                ));
            }
            Ok(())
        }
    }
}

/// Converts the request headers. An error names the header but never its
/// value, which can be a token.
fn build_headers(headers: &[(String, String)]) -> Result<HeaderMap, HttpError> {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        let header = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
            HttpError::InvalidRequest(format!(
                "{} is not a valid header name",
                printable(&name.chars().take(40).collect::<String>())
            ))
        })?;
        let bad_value = value.trim() != value || value.chars().any(char::is_control);
        let mut value = match HeaderValue::from_str(value) {
            Ok(v) if !bad_value => v,
            _ => {
                return Err(HttpError::InvalidRequest(format!(
                    "the value of header {header} cannot be sent"
                )))
            }
        };
        value.set_sensitive(header == reqwest::header::AUTHORIZATION);
        map.append(header, value);
    }
    Ok(map)
}

fn plain_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect()
}

/// Checks made on the response head before any of the body is read.
fn check_head(
    status: u16,
    headers: &[(String, String)],
    content_length: Option<u64>,
    max_body: usize,
) -> Result<(), HttpError> {
    let header = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    if (300..400).contains(&status) {
        let location = header("location").map(|l| {
            let cut: String = l.chars().take(MAX_LOCATION_CHARS).collect();
            printable(&cut)
        });
        return Err(HttpError::Redirect { status, location });
    }
    let compressed = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        .any(|(_, v)| !v.trim().eq_ignore_ascii_case("identity"));
    if compressed {
        return Err(HttpError::Protocol(
            "the response body is compressed, which was not asked for".into(),
        ));
    }
    let odd_transfer_coding = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
        .flat_map(|(_, v)| v.split(','))
        .any(|coding| !coding.trim().eq_ignore_ascii_case("chunked"));
    if odd_transfer_coding {
        return Err(HttpError::Protocol(
            "the response uses a transfer coding other than chunked".into(),
        ));
    }
    if content_length.is_some_and(|n| n > max_body as u64) {
        return Err(HttpError::TooLarge { limit: max_body });
    }
    Ok(())
}

/// Reads a body of at most `limit` bytes. It stops as soon as the limit is
/// passed, so an oversized body is never held in memory, and gives up when
/// `expired` says the time for the body has run out.
fn read_capped<R: Read>(
    mut reader: R,
    limit: usize,
    expired: impl Fn() -> bool,
) -> Result<Vec<u8>, HttpError> {
    let mut body = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let n = match reader.read(&mut chunk) {
            Ok(0) => return Ok(body),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(from_read_error(&e)),
        };
        if body.len() + n > limit {
            return Err(HttpError::TooLarge { limit });
        }
        body.extend_from_slice(&chunk[..n]);
        if expired() {
            return Err(timed_out());
        }
    }
}

fn timed_out() -> HttpError {
    HttpError::Network("timed out waiting for the server".into())
}

fn from_read_error(e: &io::Error) -> HttpError {
    if let Some(inner) = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<reqwest::Error>())
    {
        return classify(&ErrorFacts::of(inner));
    }
    match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => timed_out(),
        _ => HttpError::closed_early(),
    }
}

/// What `classify` needs to know about a reqwest error. Most tests build
/// this by hand, because only a builder error can be made without a
/// connection.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ErrorFacts {
    builder: bool,
    timeout: bool,
    connect: bool,
    body: bool,
    /// `Display` text of each error in the source chain, outermost first,
    /// without reqwest's own top-level text (which holds the URL).
    messages: Vec<String>,
    /// Kind of every `io::Error` in the chain, including one wrapped inside
    /// another.
    io_kinds: Vec<io::ErrorKind>,
}

impl ErrorFacts {
    fn of(e: &reqwest::Error) -> Self {
        let (messages, io_kinds) = walk_chain(e.source());
        ErrorFacts {
            builder: e.is_builder(),
            timeout: e.is_timeout(),
            connect: e.is_connect(),
            body: e.is_body() || e.is_decode(),
            messages,
            io_kinds,
        }
    }

    fn mentions(&self, needle: &str) -> bool {
        self.messages.iter().any(|m| m.contains(needle))
    }

    /// The innermost message, which names the actual cause. It can quote
    /// names from the server certificate, so it is escaped.
    fn cause(&self) -> String {
        match self.messages.last() {
            Some(m) => printable(m),
            None => "no further detail".into(),
        }
    }
}

/// Collects the `Display` text of every error in a source chain, outermost
/// first, and the kind of every `io::Error` in it, including one that an
/// `io::Error` carries as its payload.
fn walk_chain(first: Option<&(dyn StdError + 'static)>) -> (Vec<String>, Vec<io::ErrorKind>) {
    let mut messages = Vec::new();
    let mut io_kinds = Vec::new();
    let mut source = first;
    while let Some(err) = source {
        messages.push(err.to_string());
        let mut io_err = err.downcast_ref::<io::Error>();
        while let Some(e) = io_err {
            io_kinds.push(e.kind());
            io_err = e
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<io::Error>());
        }
        source = err.source();
    }
    (messages, io_kinds)
}

/// Sorts a reqwest failure into an `HttpError`. Only `Network` is retried.
/// The texts matched here are the ones hyper and hyper-util print, seen with
/// reqwest 0.13.5; an error that matches nothing counts as a network error.
fn classify(facts: &ErrorFacts) -> HttpError {
    if facts.builder {
        return HttpError::InvalidRequest(facts.cause());
    }
    if facts.body {
        return classify_body(facts);
    }
    if facts.io_kinds.contains(&io::ErrorKind::InvalidData) {
        return HttpError::Tls(facts.cause());
    }
    if facts.mentions("tunnel error") || facts.mentions("unsupported scheme") {
        if facts.mentions("proxy authorization required") {
            return HttpError::Proxy("the proxy asked for credentials (HTTP 407)".into());
        }
        if facts.mentions("unsupported scheme") {
            return HttpError::Proxy(
                "the proxy URL has a scheme that is not supported; use http:// or https://".into(),
            );
        }
        if facts.timeout {
            return HttpError::Network("timed out connecting through the proxy".into());
        }
        if facts.mentions("failed to create underlying connection") {
            return HttpError::Network(format!(
                "could not connect to the proxy: {}",
                facts.cause()
            ));
        }
        if facts.mentions("unexpected end of file") {
            return HttpError::Network(
                "the proxy closed the connection before it answered the CONNECT request".into(),
            );
        }
        if facts.mentions("io error establishing tunnel") {
            return HttpError::Network(format!(
                "lost the connection to the proxy: {}",
                facts.cause()
            ));
        }
        return HttpError::Proxy(
            "the proxy did not open a tunnel to the server: it refused the CONNECT request \
             or gave an answer that is not HTTP"
                .into(),
        );
    }
    if facts.timeout {
        return timed_out();
    }
    if facts.connect {
        return HttpError::Network(facts.cause());
    }
    if facts.io_kinds.is_empty() && (facts.mentions("parsed") || facts.mentions("too large")) {
        return HttpError::Protocol(facts.cause());
    }
    if facts.io_kinds.contains(&io::ErrorKind::UnexpectedEof) {
        return HttpError::closed_early();
    }
    HttpError::Network(facts.cause())
}

/// A failure while reading the body. A stream that ends early is checked
/// first, because hyper words that case for a chunked body with the word
/// `chunk` too, and it must stay a retried network error. hyper's chunk
/// decoder reports malformed framing as `InvalidInput` or `InvalidData`.
fn classify_body(facts: &ErrorFacts) -> HttpError {
    if facts.timeout {
        return timed_out();
    }
    if facts.io_kinds.contains(&io::ErrorKind::UnexpectedEof) {
        return HttpError::closed_early();
    }
    let malformed = [io::ErrorKind::InvalidInput, io::ErrorKind::InvalidData]
        .iter()
        .any(|kind| facts.io_kinds.contains(kind));
    if malformed || facts.mentions("chunk") {
        return HttpError::Protocol(format!("in the response body: {}", facts.cause()));
    }
    HttpError::closed_early()
}

#[cfg(test)]
mod tests {
    use super::*;
    use io::ErrorKind;

    fn facts(messages: &[&str], io_kinds: &[ErrorKind]) -> ErrorFacts {
        ErrorFacts {
            messages: messages.iter().map(|m| m.to_string()).collect(),
            io_kinds: io_kinds.to_vec(),
            ..ErrorFacts::default()
        }
    }

    fn connect(messages: &[&str], io_kinds: &[ErrorKind]) -> ErrorFacts {
        ErrorFacts {
            connect: true,
            ..facts(messages, io_kinds)
        }
    }

    fn network_text(e: HttpError) -> String {
        match e {
            HttpError::Network(msg) => msg,
            other => panic!("expected a network error, got {other:?}"),
        }
    }

    #[test]
    fn a_refused_connection_and_a_failed_lookup_are_transient() {
        let refused = connect(
            &[
                "client error (Connect)",
                "tcp connect error",
                "Connection refused (os error 111)",
            ],
            &[ErrorKind::ConnectionRefused],
        );
        let e = classify(&refused);
        assert!(e.is_transient());
        assert_eq!(network_text(e), "Connection refused (os error 111)");
        let dns = connect(
            &[
                "client error (Connect)",
                "dns error",
                "error resolving DNS",
                "failed to lookup address information: Name or service not known",
            ],
            &[ErrorKind::Other],
        );
        assert!(classify(&dns).is_transient());
    }

    #[test]
    fn a_certificate_failure_is_a_tls_error_and_is_not_retried() {
        let unknown_issuer = connect(
            &[
                "client error (Connect)",
                "invalid peer certificate: UnknownIssuer",
            ],
            &[ErrorKind::Other, ErrorKind::InvalidData],
        );
        let e = classify(&unknown_issuer);
        assert!(!e.is_transient());
        match e {
            HttpError::Tls(msg) => assert_eq!(msg, "invalid peer certificate: UnknownIssuer"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_tls_error_wins_over_a_timeout_flag_and_escapes_certificate_text() {
        let mut f = connect(
            &["client error (Connect)", "bad name \u{1b}[2K\u{202e}"],
            &[ErrorKind::Other, ErrorKind::InvalidData],
        );
        f.timeout = true;
        match classify(&f) {
            HttpError::Tls(msg) => assert_eq!(msg, r"bad name \u{1b}[2K\u{202e}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_handshake_cut_short_is_transient() {
        let f = connect(
            &["client error (Connect)", "tls handshake eof"],
            &[ErrorKind::Other, ErrorKind::UnexpectedEof],
        );
        assert!(classify(&f).is_transient());
    }

    #[test]
    fn timeouts_are_transient_in_every_phase() {
        let mut connecting = connect(&["client error (Connect)", "operation timed out"], &[]);
        connecting.timeout = true;
        let mut reading = facts(&["operation timed out"], &[]);
        reading.timeout = true;
        reading.body = true;
        for f in [connecting, reading] {
            assert_eq!(
                network_text(classify(&f)),
                "timed out waiting for the server"
            );
        }
    }

    #[test]
    fn a_body_or_head_that_ends_early_is_transient() {
        let mut body = facts(
            &[
                "error reading a body from connection",
                "peer closed connection without sending TLS close_notify",
            ],
            &[ErrorKind::UnexpectedEof],
        );
        body.body = true;
        let head = facts(
            &[
                "client error (SendRequest)",
                "connection error",
                "peer closed connection without sending TLS close_notify",
            ],
            &[ErrorKind::UnexpectedEof],
        );
        let mut bare = facts(&["error reading a body from connection"], &[]);
        bare.body = true;
        for f in [body, head, bare] {
            assert_eq!(
                network_text(classify(&f)),
                network_text(HttpError::closed_early())
            );
        }
    }

    #[test]
    fn a_response_that_is_not_http_is_a_protocol_error() {
        let f = facts(
            &["client error (SendRequest)", "invalid HTTP version parsed"],
            &[],
        );
        let e = classify(&f);
        assert!(!e.is_transient());
        assert!(
            matches!(&e, HttpError::Protocol(m) if m == "invalid HTTP version parsed"),
            "{e:?}"
        );
        let too_large = facts(
            &["client error (SendRequest)", "message head is too large"],
            &[],
        );
        assert!(matches!(classify(&too_large), HttpError::Protocol(_)));
    }

    #[test]
    fn an_unrecognized_failure_counts_as_a_network_error() {
        let f = facts(&["client error (SendRequest)", "something new"], &[]);
        assert_eq!(network_text(classify(&f)), "something new");
        assert_eq!(
            network_text(classify(&ErrorFacts::default())),
            "no further detail"
        );
    }

    #[test]
    fn a_builder_error_is_an_invalid_request() {
        let f = ErrorFacts {
            builder: true,
            ..facts(&["URL scheme is not allowed"], &[])
        };
        assert!(
            matches!(classify(&f), HttpError::InvalidRequest(m) if m == "URL scheme is not allowed")
        );
    }

    #[test]
    fn proxy_refusals_are_proxy_errors_and_are_not_retried() {
        let auth = connect(
            &[
                "client error (Connect)",
                "tunnel error: proxy authorization required",
            ],
            &[],
        );
        let refused = connect(
            &["client error (Connect)", "tunnel error: unsuccessful"],
            &[],
        );
        let socks = connect(
            &[
                "client error (Connect)",
                "tunnel error: failed to create underlying connection",
                "unsupported scheme socks5",
            ],
            &[ErrorKind::Other],
        );
        for (f, word) in [(auth, "407"), (refused, "refused"), (socks, "scheme")] {
            let e = classify(&f);
            assert!(!e.is_transient(), "{e:?}");
            assert!(
                matches!(&e, HttpError::Proxy(m) if m.contains(word)),
                "{e:?}"
            );
        }
    }

    #[test]
    fn a_proxy_that_cannot_be_reached_is_transient() {
        let down = connect(
            &[
                "client error (Connect)",
                "tunnel error: failed to create underlying connection",
                "tcp connect error",
                "Connection refused (os error 111)",
            ],
            &[ErrorKind::ConnectionRefused],
        );
        assert_eq!(
            network_text(classify(&down)),
            "could not connect to the proxy: Connection refused (os error 111)"
        );
        let mut slow = connect(&["client error (Connect)", "tunnel error: timed out"], &[]);
        slow.timeout = true;
        assert!(classify(&slow).is_transient());
    }

    #[test]
    fn a_proxy_that_drops_the_connect_exchange_is_transient() {
        let closed = connect(
            &[
                "client error (Connect)",
                "tunnel error: unexpected end of file",
            ],
            &[],
        );
        let e = classify(&closed);
        assert!(e.is_transient(), "{e:?}");
        assert!(network_text(e).contains("proxy closed the connection"));
        let reset = connect(
            &[
                "client error (Connect)",
                "tunnel error: io error establishing tunnel",
                "Connection reset by peer (os error 104)",
            ],
            &[ErrorKind::ConnectionReset],
        );
        assert_eq!(
            network_text(classify(&reset)),
            "lost the connection to the proxy: Connection reset by peer (os error 104)"
        );
    }

    #[derive(Debug)]
    struct Link(&'static str, Option<Box<dyn StdError + 'static>>);

    impl std::fmt::Display for Link {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }

    impl StdError for Link {
        fn source(&self) -> Option<&(dyn StdError + 'static)> {
            self.1.as_deref()
        }
    }

    #[test]
    fn the_chain_walk_collects_every_message_and_io_kind() {
        assert_eq!(walk_chain(None), (Vec::new(), Vec::new()));

        let plain = Link(
            "outer",
            Some(Box::new(Link(
                "middle",
                Some(Box::new(Link("inner", None))),
            ))),
        );
        let (messages, kinds) = walk_chain(Some(&plain));
        assert_eq!(messages, ["outer", "middle", "inner"]);
        assert!(kinds.is_empty());

        let nested = io::Error::other(io::Error::new(
            ErrorKind::InvalidData,
            "invalid peer certificate: UnknownIssuer",
        ));
        let chain = Link("client error (Connect)", Some(Box::new(nested)));
        let (messages, kinds) = walk_chain(Some(&chain));
        assert_eq!(
            messages,
            [
                "client error (Connect)",
                "invalid peer certificate: UnknownIssuer"
            ]
        );
        assert_eq!(kinds, [ErrorKind::Other, ErrorKind::InvalidData]);

        let deep = Link(
            "a",
            Some(Box::new(Link(
                "b",
                Some(Box::new(io::Error::from(ErrorKind::UnexpectedEof))),
            ))),
        );
        let (messages, kinds) = walk_chain(Some(&deep));
        assert_eq!(messages.len(), 3);
        assert_eq!(kinds, [ErrorKind::UnexpectedEof]);
    }

    fn real_builder_error() -> reqwest::Error {
        ReqwestTransport::new()
            .unwrap()
            .http
            .get("https://exa%mple.invalid/secret-path")
            .build()
            .unwrap_err()
    }

    #[test]
    fn the_facts_of_a_real_builder_error_have_its_flag_and_cause_without_the_url() {
        let e = real_builder_error();
        let f = ErrorFacts::of(&e);
        assert!(f.builder);
        assert!(!f.timeout && !f.connect && !f.body);
        assert!(!f.messages.is_empty());
        assert!(f.io_kinds.is_empty());
        for m in &f.messages {
            assert!(!m.contains("exa%mple") && !m.contains("secret"), "{m}");
        }
        assert_eq!(f.messages.last().unwrap(), &e.source().unwrap().to_string());
        assert!(matches!(classify(&f), HttpError::InvalidRequest(_)));
    }

    #[test]
    fn a_read_error_that_carries_a_reqwest_error_is_classified_from_it() {
        let wrapped = io::Error::other(real_builder_error());
        let e = from_read_error(&wrapped);
        assert!(matches!(e, HttpError::InvalidRequest(_)), "{e:?}");
        let e = read_capped(
            Failing(Some(io::Error::other(real_builder_error())), 1),
            100,
            || false,
        )
        .unwrap_err();
        assert!(matches!(e, HttpError::InvalidRequest(_)), "{e:?}");

        for kind in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
            let e = from_read_error(&io::Error::from(kind));
            assert_eq!(network_text(e), "timed out waiting for the server");
        }
        for plain in [
            io::Error::from(ErrorKind::UnexpectedEof),
            io::Error::other("no payload of interest"),
        ] {
            assert_eq!(
                network_text(from_read_error(&plain)),
                network_text(HttpError::closed_early())
            );
        }
    }

    #[test]
    fn only_https_urls_pass_and_the_error_does_not_quote_the_url() {
        for ok in [
            "https://api.test/x?folder=Shared",
            "HTTPS://api.test",
            "https://api.test:8443/",
            "https://api.test/x?owner=a@b.test",
            "https://api.test/a@b",
            "https://api.test?q=a@b",
        ] {
            assert!(check_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://api.test/secret-path",
            "api.test/secret-path",
            "",
            "https://",
            "https:///secret-path",
            "https://api.test/secret path",
            "https://api.test/secret-path\r\nX: y",
            "ftp://é/secret-path",
            "https://user:secret-pw@api.test/x",
            "https://secret-user@api.test",
            "https://secret-user@api.test?x=1",
            "https://api.test/x#secret-fragment",
            "https://api.test#secret-fragment",
        ] {
            match check_url(bad) {
                Err(HttpError::InvalidRequest(msg)) => {
                    assert!(!msg.contains("secret"), "{msg}");
                }
                other => panic!("{bad:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn headers_pass_through_and_authorization_is_marked_sensitive() {
        let map = build_headers(&[
            ("Authorization".into(), "Bearer abc".into()),
            ("Accept".into(), "application/json".into()),
            ("X-Two".into(), "1".into()),
            ("x-two".into(), "2".into()),
        ])
        .unwrap();
        assert_eq!(map.get("authorization").unwrap(), "Bearer abc");
        assert!(map.get("authorization").unwrap().is_sensitive());
        assert!(!map.get("accept").unwrap().is_sensitive());
        let twos: Vec<_> = map.get_all("x-two").iter().collect();
        assert_eq!(twos, ["1", "2"]);
        assert!(!format!("{map:?}").contains("abc"));
    }

    #[test]
    fn a_bad_header_is_refused_without_quoting_its_value() {
        let cases = [
            ("Authorization", "Bearer tok-secret\r\nX-Evil: 1"),
            ("Authorization", " tok-secret"),
            ("Authorization", "tok-secret\u{7f}"),
            ("Bad Name", "tok-secret"),
            ("", "tok-secret"),
        ];
        for (name, value) in cases {
            match build_headers(&[(name.to_string(), value.to_string())]) {
                Err(HttpError::InvalidRequest(msg)) => {
                    assert!(!msg.contains("tok-secret"), "{msg}");
                }
                other => panic!("{name:?}: {other:?}"),
            }
        }
        let e = build_headers(&[("Bad\u{1b}Name".into(), "v".into())]).unwrap_err();
        assert!(e.to_string().contains(r"Bad\u{1b}Name"), "{e}");
    }

    #[test]
    fn response_headers_keep_every_value() {
        let mut map = HeaderMap::new();
        map.append("retry-after", HeaderValue::from_static("7"));
        map.append("set-cookie", HeaderValue::from_static("a=1"));
        map.append("set-cookie", HeaderValue::from_static("b=2"));
        map.append("x-latin", HeaderValue::from_bytes(b"caf\xe9").unwrap());
        let mut plain = plain_headers(&map);
        plain.sort();
        let expected = [
            ("retry-after", "7"),
            ("set-cookie", "a=1"),
            ("set-cookie", "b=2"),
            ("x-latin", "caf\u{fffd}"),
        ];
        let expected: Vec<_> = expected
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        assert_eq!(plain, expected);
    }

    fn head(status: u16, headers: &[(&str, &str)], len: Option<u64>) -> Result<(), HttpError> {
        let headers: Vec<_> = headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        check_head(status, &headers, len, 100)
    }

    #[test]
    fn every_3xx_is_a_redirect_error_with_an_escaped_cut_location() {
        for status in [300, 301, 302, 303, 304, 307, 308, 399] {
            let e = head(status, &[("Location", "https://other.test/x")], None).unwrap_err();
            assert!(!e.is_transient());
            match e {
                HttpError::Redirect {
                    status: s,
                    location,
                } => {
                    assert_eq!(s, status);
                    assert_eq!(location.as_deref(), Some("https://other.test/x"));
                }
                other => panic!("{other:?}"),
            }
        }
        let long = format!("\u{1b}{}", "a".repeat(500));
        match head(302, &[("location", &long)], None).unwrap_err() {
            HttpError::Redirect { location, .. } => {
                assert_eq!(location.unwrap(), format!(r"\u{{1b}}{}", "a".repeat(199)));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            head(302, &[], None),
            Err(HttpError::Redirect { location: None, .. })
        ));
        for status in [200, 204, 299, 400, 401, 404, 429, 500, 503] {
            assert!(head(status, &[], None).is_ok(), "{status}");
        }
    }

    #[test]
    fn a_compressed_body_is_a_protocol_error() {
        assert!(matches!(
            head(200, &[("Content-Encoding", "gzip")], None),
            Err(HttpError::Protocol(_))
        ));
        assert!(head(200, &[("content-encoding", " Identity ")], None).is_ok());
        let second_line = [
            ("Content-Encoding", "identity"),
            ("content-encoding", "gzip"),
        ];
        assert!(matches!(
            head(200, &second_line, None),
            Err(HttpError::Protocol(_))
        ));
        let both_plain = [
            ("Content-Encoding", "identity"),
            ("content-encoding", "Identity"),
        ];
        assert!(head(200, &both_plain, None).is_ok());
    }

    #[test]
    fn a_transfer_coding_other_than_chunked_is_a_protocol_error() {
        for value in ["gzip", "gzip, chunked", "chunked, deflate", "identity", ""] {
            let e = head(200, &[("Transfer-Encoding", value)], None).unwrap_err();
            assert!(!e.is_transient(), "{value}");
            assert!(matches!(e, HttpError::Protocol(_)), "{value}: {e:?}");
        }
        let second_line = [
            ("transfer-encoding", "chunked"),
            ("Transfer-Encoding", "gzip"),
        ];
        assert!(matches!(
            head(200, &second_line, None),
            Err(HttpError::Protocol(_))
        ));
        for value in ["chunked", " Chunked ", "chunked,chunked"] {
            assert!(head(200, &[("transfer-encoding", value)], None).is_ok());
        }
        let refused = receive(
            200,
            pairs(&[("transfer-encoding", "gzip, chunked")]),
            None,
            MustNotRead,
            100,
            || false,
        );
        assert!(matches!(refused, Err(HttpError::Protocol(_))));
    }

    #[test]
    fn a_declared_length_over_the_cap_fails_before_the_body_is_read() {
        assert!(head(200, &[], Some(100)).is_ok());
        assert!(matches!(
            head(200, &[], Some(101)),
            Err(HttpError::TooLarge { limit: 100 })
        ));
    }

    /// Hands out `chunk` bytes per read and counts how many were taken.
    struct Counting<'a> {
        left: usize,
        chunk: usize,
        taken: &'a std::cell::Cell<usize>,
    }

    impl Read for Counting<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.left.min(self.chunk).min(buf.len());
            buf[..n].fill(b'x');
            self.left -= n;
            self.taken.set(self.taken.get() + n);
            Ok(n)
        }
    }

    #[test]
    fn a_body_up_to_the_cap_is_returned_whole() {
        for chunk in [1, 7, 100, 100_000] {
            let taken = std::cell::Cell::new(0);
            let reader = Counting {
                left: 100,
                chunk,
                taken: &taken,
            };
            let body = read_capped(reader, 100, || false).unwrap();
            assert_eq!(body, vec![b'x'; 100]);
        }
        assert!(read_capped(io::empty(), 0, || false).unwrap().is_empty());
    }

    #[test]
    fn reading_stops_once_the_cap_is_passed() {
        let taken = std::cell::Cell::new(0);
        let reader = Counting {
            left: 10_000_000,
            chunk: 10,
            taken: &taken,
        };
        let e = read_capped(reader, 100, || false).unwrap_err();
        assert!(matches!(e, HttpError::TooLarge { limit: 100 }), "{e:?}");
        assert_eq!(taken.get(), 110);
        assert!(!e.is_transient());
        let taken = std::cell::Cell::new(0);
        let one_over = Counting {
            left: 101,
            chunk: 1,
            taken: &taken,
        };
        assert!(matches!(
            read_capped(one_over, 100, || false),
            Err(HttpError::TooLarge { limit: 100 })
        ));
        assert_eq!(taken.get(), 101);
    }

    #[test]
    fn a_body_read_that_runs_out_of_time_is_a_transient_timeout() {
        let taken = std::cell::Cell::new(0);
        let reader = Counting {
            left: 1000,
            chunk: 10,
            taken: &taken,
        };
        let e = read_capped(reader, 1000, || taken.get() >= 30).unwrap_err();
        assert_eq!(network_text(e), "timed out waiting for the server");
        assert_eq!(taken.get(), 30);
    }

    struct Failing(Option<io::Error>, usize);

    impl Read for Failing {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.1 > 0 {
                self.1 -= 1;
                buf[0] = b'a';
                return Ok(1);
            }
            Err(self.0.take().expect("read after the error"))
        }
    }

    #[test]
    fn a_read_error_is_transient_and_an_interrupted_read_is_repeated() {
        let cut = Failing(Some(io::Error::from(ErrorKind::UnexpectedEof)), 3);
        let e = read_capped(cut, 100, || false).unwrap_err();
        assert_eq!(network_text(e), network_text(HttpError::closed_early()));
        let slow = Failing(Some(io::Error::from(ErrorKind::TimedOut)), 0);
        let e = read_capped(slow, 100, || false).unwrap_err();
        assert_eq!(network_text(e), "timed out waiting for the server");

        struct Interrupted(u8);
        impl Read for Interrupted {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 => Err(io::Error::from(ErrorKind::Interrupted)),
                    2 => {
                        buf[0] = b'z';
                        Ok(1)
                    }
                    _ => Ok(0),
                }
            }
        }
        assert_eq!(read_capped(Interrupted(0), 100, || false).unwrap(), b"z");
    }

    /// The transport that keeps a connection open must never carry a
    /// write, which could land on a stale connection. It refuses one before
    /// any connection is opened.
    #[test]
    fn the_transport_for_reads_refuses_every_request_that_is_not_a_get() {
        let reads = ReqwestTransport::for_reads().unwrap();
        for req in [
            Request::post("https://api.test.invalid/x"),
            Request::put("https://api.test.invalid/x"),
            Request::delete("https://api.test.invalid/x"),
        ] {
            let e = reads.send(&req).unwrap_err();
            assert!(matches!(e, HttpError::InvalidRequest(_)), "{e:?}");
            assert_eq!(
                e.to_string(),
                "cannot send request: this transport sends GET requests only"
            );
            assert!(!e.is_transient());
        }
        let get = reads
            .build_request(&Request::get("https://api.test.invalid/x"))
            .unwrap();
        assert_eq!(get.method(), reqwest::Method::GET);
        // The usual transport builds every method.
        let any = ReqwestTransport::new().unwrap();
        assert!(any
            .build_request(&Request::delete("https://api.test.invalid/x"))
            .is_ok());
    }

    #[test]
    fn a_bad_request_fails_in_the_real_transport_without_a_connection() {
        let t = ReqwestTransport::new().unwrap();
        let cases = [
            Request::get("http://api.test.invalid/secret-path"),
            Request::get("https://api.test.invalid/x").header("Authorization", "tok-secret\n"),
            Request::put("https://exa%mple.invalid:port/secret-path"),
            Request::get("https://user:secret-pw@api.test.invalid/x"),
            Request::delete("https://api.test.invalid/x#secret-fragment"),
        ];
        for req in cases {
            let e = t.send(&req).unwrap_err();
            assert!(matches!(e, HttpError::InvalidRequest(_)), "{e:?}");
            assert!(!e.is_transient());
            let text = e.to_string();
            assert!(
                !text.contains("secret") && !text.contains("invalid:port"),
                "{text}"
            );
        }
    }

    #[test]
    fn a_url_with_user_info_or_a_fragment_never_becomes_a_request() {
        let t = ReqwestTransport::new().unwrap();
        let cases = [
            (
                "https://user:secret-pw@api.test.invalid/x",
                "the URL holds a user name or password",
            ),
            (
                "https://api.test.invalid/x#secret-fragment",
                "the URL has a fragment",
            ),
        ];
        for (url, message) in cases {
            match t.build_request(&Request::get(url)) {
                Err(HttpError::InvalidRequest(msg)) => assert_eq!(msg, message),
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn a_built_request_keeps_the_method_url_headers_and_body() {
        let t = ReqwestTransport::new().unwrap();
        let url = "https://api.test.invalid/config/v1/things?folder=Shared";
        let cases = [
            (Request::get(url), "GET", None),
            (Request::delete(url), "DELETE", None),
            (Request::post(url), "POST", Some(&b""[..])),
            (Request::put(url), "PUT", Some(&b""[..])),
        ];
        for (req, method, body) in cases {
            let built = t.build_request(&req).unwrap();
            assert_eq!(built.method().as_str(), method);
            assert_eq!(built.url().as_str(), url);
            assert_eq!(
                built.body().map(|b| b.as_bytes().unwrap()),
                body,
                "{method}"
            );
        }
        let payload = br#"{"name":"a"}"#.to_vec();
        let senders = [
            (Request::get(url), "GET"),
            (Request::post(url), "POST"),
            (Request::put(url), "PUT"),
            (Request::delete(url), "DELETE"),
        ];
        for (req, method) in senders {
            let mut req = req
                .header("Authorization", "Bearer abc")
                .header("Content-Type", "application/json")
                .header("X-Two", "1")
                .header("x-two", "2");
            req.body = payload.clone();
            let built = t.build_request(&req).unwrap();
            assert_eq!(built.method().as_str(), method);
            assert_eq!(
                built.body().and_then(|b| b.as_bytes()),
                Some(&payload[..]),
                "{method}"
            );
            let headers = built.headers();
            assert_eq!(headers.len(), 4, "{method}");
            assert_eq!(headers.get("authorization").unwrap(), "Bearer abc");
            assert!(headers.get("authorization").unwrap().is_sensitive());
            assert_eq!(headers.get("content-type").unwrap(), "application/json");
            let twos: Vec<_> = headers.get_all("x-two").iter().collect();
            assert_eq!(twos, ["1", "2"]);
        }
    }

    #[test]
    fn the_limits_match_the_documented_values() {
        assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(10));
        assert_eq!(TOTAL_TIMEOUT, Duration::from_secs(60));
        assert_eq!(MAX_BODY_BYTES, 64 * 1024 * 1024);
    }

    struct MustNotRead;

    impl Read for MustNotRead {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("the body was read after the head was refused");
        }
    }

    fn pairs(headers: &[(&str, &str)]) -> Vec<(String, String)> {
        headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn a_refused_head_fails_before_the_body_is_read() {
        let redirect = receive(
            302,
            pairs(&[("location", "https://other.test/")]),
            None,
            MustNotRead,
            100,
            || false,
        );
        assert!(matches!(
            redirect,
            Err(HttpError::Redirect { status: 302, .. })
        ));
        let compressed = receive(
            200,
            pairs(&[("content-encoding", "gzip")]),
            None,
            MustNotRead,
            100,
            || false,
        );
        assert!(matches!(compressed, Err(HttpError::Protocol(_))));
        let declared = receive(200, Vec::new(), Some(101), MustNotRead, 100, || false);
        assert!(matches!(declared, Err(HttpError::TooLarge { limit: 100 })));
    }

    #[test]
    fn an_accepted_response_keeps_status_headers_and_body() {
        let headers = pairs(&[("content-type", "application/json"), ("x-a", "b")]);
        let resp = receive(404, headers.clone(), Some(2), &b"{}"[..], 100, || false).unwrap();
        assert_eq!(resp.status, 404);
        assert_eq!(resp.headers, headers);
        assert_eq!(resp.body, b"{}");
    }

    #[test]
    fn the_body_cap_and_the_deadline_apply_to_a_received_body() {
        let taken = std::cell::Cell::new(0);
        let endless = Counting {
            left: 10_000_000,
            chunk: 10,
            taken: &taken,
        };
        let e = receive(200, Vec::new(), None, endless, 100, || false).unwrap_err();
        assert!(matches!(e, HttpError::TooLarge { limit: 100 }), "{e:?}");
        assert_eq!(taken.get(), 110);
        let taken = std::cell::Cell::new(0);
        let slow = Counting {
            left: 1000,
            chunk: 10,
            taken: &taken,
        };
        let e = receive(200, Vec::new(), None, slow, 1000, || true).unwrap_err();
        assert_eq!(network_text(e), "timed out waiting for the server");
        assert_eq!(taken.get(), 10);
    }

    #[test]
    fn a_client_that_cannot_be_built_is_a_tls_setup_error() {
        let f = ErrorFacts {
            builder: true,
            ..facts(
                &["unexpected error: No CA certificates were loaded from the system\u{1b}"],
                &[],
            )
        };
        let e = build_failure(&f);
        assert!(!e.is_transient());
        match e {
            HttpError::Tls(msg) => {
                assert!(msg.contains("No CA certificates were loaded"), "{msg}");
                assert!(msg.contains("SSL_CERT_FILE"), "{msg}");
                assert!(msg.contains(r"\u{1b}") && !msg.contains('\u{1b}'), "{msg}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_malformed_chunked_body_is_a_protocol_error_and_is_not_retried() {
        let mut bad_size = facts(
            &[
                "error reading a body from connection",
                "Invalid chunk size line: Invalid Size",
            ],
            &[ErrorKind::InvalidInput],
        );
        bad_size.body = true;
        let mut by_text = facts(
            &["error decoding response body", "Invalid chunk body CR"],
            &[],
        );
        by_text.body = true;
        for f in [bad_size, by_text] {
            let e = classify(&f);
            assert!(!e.is_transient(), "{e:?}");
            assert!(
                matches!(&e, HttpError::Protocol(m) if m.contains("Invalid chunk")),
                "{e:?}"
            );
        }
    }

    #[test]
    fn a_chunked_body_that_ends_early_is_transient() {
        for text in [
            "unexpected EOF during chunk size line",
            "unexpected EOF during chunk",
        ] {
            let mut f = facts(
                &["error reading a body from connection", text],
                &[ErrorKind::UnexpectedEof],
            );
            f.body = true;
            let e = classify(&f);
            assert!(e.is_transient(), "{text}: {e:?}");
            assert_eq!(network_text(e), network_text(HttpError::closed_early()));
        }
    }

    #[test]
    fn a_chunk_decoder_error_is_not_reported_as_a_tls_error() {
        for text in [
            "invalid chunk size: overflow",
            "chunk trailers bytes over limit",
        ] {
            let mut f = facts(
                &["error reading a body from connection", text],
                &[ErrorKind::InvalidData],
            );
            f.body = true;
            let e = classify(&f);
            assert!(!e.is_transient(), "{e:?}");
            assert!(
                matches!(&e, HttpError::Protocol(m) if m.contains(text)),
                "{e:?}"
            );
        }
    }
}
