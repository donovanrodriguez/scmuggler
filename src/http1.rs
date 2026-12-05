//! HTTP/1.1 message handling without any I/O of its own: URL splitting,
//! request encoding, and response parsing from any `Read`. `tls.rs` feeds it a
//! TLS stream; the tests feed it byte slices.
//!
//! Every request asks for `Connection: close` and `Accept-Encoding: identity`,
//! so a response is framed by `Content-Length`, by chunked transfer coding, or
//! by the end of the connection, and is never compressed.

use crate::http::{HttpError, Method, Request, Response};
use crate::text::printable;
use std::io::Read;

/// Status line plus header lines.
pub const MAX_HEAD_BYTES: usize = 64 * 1024;

/// Default cap on a decoded response body.
pub const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

const MAX_CHUNK_LINE_BYTES: usize = 1024;

/// Interim 1xx responses skipped before the final one.
const MAX_INTERIM: usize = 8;

const MAX_LOCATION_CHARS: usize = 200;

const USER_AGENT: &str = concat!("scmuggler/", env!("CARGO_PKG_VERSION"));

/// Headers the encoder writes itself, so a caller may not set them.
const RESERVED_HEADERS: &[&str] = &[
    "host",
    "user-agent",
    "accept-encoding",
    "connection",
    "content-length",
    "transfer-encoding",
    "te",
    "upgrade",
    "expect",
    "trailer",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    /// Lowercase host name or IPv4 address.
    pub host: String,
    pub port: u16,
    /// Path and query, starting with `/`.
    pub target: String,
}

fn invalid(msg: &str) -> HttpError {
    HttpError::InvalidRequest(msg.to_string())
}

fn protocol(msg: impl Into<String>) -> HttpError {
    HttpError::Protocol(msg.into())
}

impl Url {
    /// Splits an `https://host[:port]/path?query` URL. Messages never quote
    /// the URL.
    pub fn parse(url: &str) -> Result<Self, HttpError> {
        let rest = match url.strip_prefix("https://") {
            Some(rest) => rest,
            None if url.starts_with("http://") => {
                return Err(invalid("plain http URLs are not supported, use https"))
            }
            None => return Err(invalid("the URL must start with https://")),
        };
        let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(split);
        if authority.contains('@') {
            return Err(invalid("the URL must not contain user information"));
        }
        if authority.contains(['[', ']']) {
            return Err(invalid(
                "the URL has an invalid host name (IPv6 literals are not supported)",
            ));
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => {
                let digits = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
                match port.parse::<u16>() {
                    Ok(p) if digits && p != 0 => (host, p),
                    _ => return Err(invalid("the URL has an invalid port")),
                }
            }
            None => (authority, 443),
        };
        let host_ok = !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
        if !host_ok {
            return Err(invalid("the URL has an invalid host name"));
        }
        if !tail.bytes().all(|b| (0x21..=0x7e).contains(&b)) || tail.contains('#') {
            return Err(invalid(
                "the URL path or query holds a space, a control or non-ASCII character, or a \
                 fragment",
            ));
        }
        let target = match tail.as_bytes().first() {
            Some(b'/') => tail.to_string(),
            _ => format!("/{tail}"),
        };
        Ok(Self {
            host: host.to_ascii_lowercase(),
            port,
            target,
        })
    }

    /// Value of the `Host` header: the port is left out when it is 443.
    pub fn authority(&self) -> String {
        if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn is_token(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().copied().all(is_token_byte)
}

fn is_field_value_byte(b: u8) -> bool {
    b == b'\t' || (b >= 0x20 && b != 0x7f)
}

/// Serializes a request. Fails on a header that could split the message (a
/// CR, LF, or other control character) or that the encoder owns. Messages
/// name the header but never its value, which may be a credential.
pub fn encode_request(req: &Request, url: &Url) -> Result<Vec<u8>, HttpError> {
    let method = req.method.as_str();
    let mut head = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\n\
         Accept-Encoding: identity\r\nConnection: close\r\n",
        url.target,
        url.authority()
    );
    if !req
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("accept"))
    {
        head.push_str("Accept: */*\r\n");
    }
    for (i, (name, value)) in req.headers.iter().enumerate() {
        if !is_token(name.as_bytes()) {
            return Err(HttpError::InvalidRequest(format!(
                "request header {} has an invalid name",
                i + 1
            )));
        }
        if RESERVED_HEADERS
            .iter()
            .any(|r| name.eq_ignore_ascii_case(r))
        {
            return Err(HttpError::InvalidRequest(format!(
                "request header {name} is set by the client itself"
            )));
        }
        let trimmed = value.trim_matches([' ', '\t']);
        if trimmed.len() != value.len() || !value.bytes().all(is_field_value_byte) {
            return Err(HttpError::InvalidRequest(format!(
                "the value of request header {name} holds a control character or has \
                 surrounding whitespace"
            )));
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if matches!(req.method, Method::Post | Method::Put) || !req.body.is_empty() {
        head.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(&req.body);
    Ok(out)
}

struct Reader<R> {
    inner: R,
    buf: Vec<u8>,
    pos: usize,
}

impl<R: Read> Reader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            buf: Vec::new(),
            pos: 0,
        }
    }

    fn compact(&mut self) {
        self.buf.drain(..self.pos);
        self.pos = 0;
    }

    /// Reads more bytes into the buffer. Returns false at end of stream.
    fn fill(&mut self) -> Result<bool, HttpError> {
        let mut chunk = [0u8; 8192];
        loop {
            match self.inner.read(&mut chunk) {
                Ok(0) => return Ok(false),
                Ok(n) => {
                    self.buf.extend_from_slice(&chunk[..n]);
                    return Ok(true);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(HttpError::from_io(&e)),
            }
        }
    }

    /// Returns the next line without its CRLF and takes its length, CRLF
    /// included, off `budget`. A line that would exceed the budget fails
    /// before more than the budget is buffered.
    fn line(&mut self, budget: &mut usize, what: &str) -> Result<Vec<u8>, HttpError> {
        self.compact();
        let mut scanned = 0;
        loop {
            if let Some(i) = self.buf[scanned..].iter().position(|&b| b == b'\n') {
                let end = scanned + i;
                if end + 1 > *budget {
                    return Err(protocol(format!("{what} is too long")));
                }
                if end == 0 || self.buf[end - 1] != b'\r' {
                    return Err(protocol(format!("a line in {what} does not end with CRLF")));
                }
                let line = self.buf[..end - 1].to_vec();
                *budget -= end + 1;
                self.pos = end + 1;
                return Ok(line);
            }
            scanned = self.buf.len();
            if scanned >= *budget {
                return Err(protocol(format!("{what} is too long")));
            }
            if !self.fill()? {
                return Err(HttpError::closed_early());
            }
        }
    }

    fn take(&mut self, n: usize, out: &mut Vec<u8>) -> Result<(), HttpError> {
        let mut left = n;
        loop {
            let avail = (self.buf.len() - self.pos).min(left);
            out.extend_from_slice(&self.buf[self.pos..self.pos + avail]);
            self.pos += avail;
            left -= avail;
            if left == 0 {
                return Ok(());
            }
            self.compact();
            if !self.fill()? {
                return Err(HttpError::closed_early());
            }
        }
    }

    fn rest(&mut self, out: &mut Vec<u8>, max: usize) -> Result<(), HttpError> {
        loop {
            let avail = &self.buf[self.pos..];
            if avail.len() > max - out.len() {
                return Err(HttpError::TooLarge { limit: max });
            }
            out.extend_from_slice(avail);
            self.pos = self.buf.len();
            self.compact();
            if !self.fill()? {
                return Ok(());
            }
        }
    }
}

fn parse_status_line(line: &[u8]) -> Result<u16, HttpError> {
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))
        .ok_or_else(|| protocol("the status line does not start with HTTP/1.1 or HTTP/1.0"))?;
    let code_ok = rest.len() >= 3
        && rest[..3].iter().all(u8::is_ascii_digit)
        && matches!(rest.get(3), None | Some(b' '));
    if !code_ok {
        return Err(protocol("the status line has no three-digit status code"));
    }
    if !rest[3..].iter().copied().all(is_field_value_byte) {
        return Err(protocol("the status line holds a control character"));
    }
    let status = rest[..3]
        .iter()
        .fold(0u16, |n, d| n * 10 + u16::from(d - b'0'));
    if !(100..=599).contains(&status) {
        return Err(protocol(format!("status code {status} is out of range")));
    }
    Ok(status)
}

fn parse_header_line(line: &[u8]) -> Result<(String, String), HttpError> {
    if matches!(line.first(), Some(b' ' | b'\t')) {
        return Err(protocol("a header line is folded onto a second line"));
    }
    let colon = line
        .iter()
        .position(|&b| b == b':')
        .ok_or_else(|| protocol("a header line has no colon"))?;
    let (name, value) = (&line[..colon], &line[colon + 1..]);
    if !is_token(name) {
        return Err(protocol(
            "a header name is empty or has an invalid character",
        ));
    }
    if !value.iter().copied().all(is_field_value_byte) {
        return Err(protocol("a header value holds a control character"));
    }
    let value = String::from_utf8_lossy(value);
    Ok((
        String::from_utf8_lossy(name).into_owned(),
        value.trim_matches([' ', '\t']).to_string(),
    ))
}

struct Head {
    status: u16,
    headers: Vec<(String, String)>,
}

impl Head {
    fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn read_head<R: Read>(r: &mut Reader<R>) -> Result<Head, HttpError> {
    let mut budget = MAX_HEAD_BYTES;
    let what = "the response head";
    let status = parse_status_line(&r.line(&mut budget, what)?)?;
    let mut headers = Vec::new();
    loop {
        let line = r.line(&mut budget, what)?;
        if line.is_empty() {
            return Ok(Head { status, headers });
        }
        headers.push(parse_header_line(&line)?);
    }
}

#[derive(Debug, PartialEq)]
enum Framing {
    Empty,
    Length(usize),
    Chunked,
    UntilClose,
}

fn framing(head: &Head, max_body: usize) -> Result<Framing, HttpError> {
    if head.status == 204 {
        return Ok(Framing::Empty);
    }
    let codings: Vec<&str> = head.values("transfer-encoding").collect();
    let lengths: Vec<&str> = head
        .values("content-length")
        .flat_map(|v| v.split(','))
        .map(|v| v.trim_matches([' ', '\t']))
        .collect();
    if lengths
        .iter()
        .any(|v| v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(protocol("Content-Length is not a number"));
    }
    if lengths.iter().any(|v| *v != lengths[0]) {
        return Err(protocol(
            "the response has conflicting Content-Length values",
        ));
    }
    let length = lengths.first();
    if !codings.is_empty() {
        if length.is_some() {
            return Err(protocol(
                "the response has both Transfer-Encoding and Content-Length",
            ));
        }
        if codings.len() != 1 || !codings[0].eq_ignore_ascii_case("chunked") {
            return Err(protocol(
                "the response uses a Transfer-Encoding other than chunked",
            ));
        }
        return Ok(Framing::Chunked);
    }
    match length {
        None => Ok(Framing::UntilClose),
        Some(digits) => match digits.parse::<usize>() {
            Ok(n) if n <= max_body => Ok(Framing::Length(n)),
            _ => Err(HttpError::TooLarge { limit: max_body }),
        },
    }
}

fn read_chunked<R: Read>(r: &mut Reader<R>, max_body: usize) -> Result<Vec<u8>, HttpError> {
    let mut body = Vec::new();
    loop {
        let mut budget = MAX_CHUNK_LINE_BYTES;
        let line = r.line(&mut budget, "a chunk size line")?;
        let size = line.split(|&b| b == b';').next().unwrap_or(&[]);
        let size = match size.iter().rposition(|&b| b != b' ' && b != b'\t') {
            Some(last) => &size[..=last],
            None => size,
        };
        if size.is_empty() || !size.iter().all(u8::is_ascii_hexdigit) {
            return Err(protocol("a chunk size is not a hexadecimal number"));
        }
        let size = std::str::from_utf8(size)
            .ok()
            .and_then(|s| usize::from_str_radix(s, 16).ok())
            .filter(|&n| n <= max_body - body.len())
            .ok_or(HttpError::TooLarge { limit: max_body })?;
        if size == 0 {
            let mut budget = MAX_HEAD_BYTES;
            while !r.line(&mut budget, "the chunked trailer")?.is_empty() {}
            return Ok(body);
        }
        r.take(size, &mut body)?;
        let mut end = Vec::with_capacity(2);
        r.take(2, &mut end)?;
        if end != b"\r\n" {
            return Err(protocol("chunk data is not followed by CRLF"));
        }
    }
}

/// Reads one response. Interim 1xx responses are skipped, a 3xx is returned
/// as `HttpError::Redirect` without reading its body, and a body larger than
/// `max_body` (declared or actual) is `HttpError::TooLarge`.
pub fn read_response<R: Read>(stream: R, max_body: usize) -> Result<Response, HttpError> {
    let mut r = Reader::new(stream);
    let mut interim = 0;
    let head = loop {
        let head = read_head(&mut r)?;
        match head.status {
            101 => return Err(protocol("the server switched protocols (HTTP 101)")),
            100..=199 if interim == MAX_INTERIM => {
                return Err(protocol("too many interim 1xx responses"))
            }
            100..=199 => interim += 1,
            _ => break head,
        }
    };
    if (300..400).contains(&head.status) {
        let location = head.values("location").next().map(|l| {
            let text = printable(l);
            match text.char_indices().nth(MAX_LOCATION_CHARS) {
                Some((i, _)) => format!("{}...", &text[..i]),
                None => text,
            }
        });
        return Err(HttpError::Redirect {
            status: head.status,
            location,
        });
    }
    if head
        .values("content-encoding")
        .flat_map(|v| v.split(','))
        .any(|v| !v.trim_matches([' ', '\t']).eq_ignore_ascii_case("identity"))
    {
        return Err(protocol(
            "the body has a Content-Encoding although the request asked for identity",
        ));
    }
    let mut body = Vec::new();
    match framing(&head, max_body)? {
        Framing::Empty => {}
        Framing::Length(n) => r.take(n, &mut body)?,
        Framing::Chunked => body = read_chunked(&mut r, max_body)?,
        Framing::UntilClose => r.rest(&mut body, max_body)?,
    }
    Ok(Response {
        status: head.status,
        headers: head.headers,
        body,
    })
}

/// Reads a proxy's answer to CONNECT and returns its status. It reads one
/// byte at a time and stops at the blank line, so no byte of the tunneled
/// stream is consumed.
pub fn read_connect_reply<R: Read>(stream: &mut R) -> Result<u16, HttpError> {
    const MAX: usize = 16 * 1024;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() == MAX {
            return Err(protocol("the proxy's answer to CONNECT is too long"));
        }
        match stream.read(&mut byte) {
            Ok(0) => return Err(HttpError::closed_early()),
            Ok(_) => head.push(byte[0]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(HttpError::from_io(&e)),
        }
    }
    Ok(read_head(&mut Reader::new(&head[..]))?.status)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hands out the input a few bytes at a time, so parsing cannot depend on
    /// how the bytes are split across reads.
    struct Drip<'a> {
        data: &'a [u8],
        step: usize,
    }

    impl Read for Drip<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.step.min(buf.len()).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    fn parse(raw: &[u8]) -> Result<Response, HttpError> {
        let whole = read_response(raw, 1000);
        for step in [1, 2, 3, 7] {
            let dripped = read_response(Drip { data: raw, step }, 1000);
            assert_eq!(
                format!("{whole:?}"),
                format!("{dripped:?}"),
                "result depends on read size {step}"
            );
        }
        whole
    }

    fn body(raw: &str) -> String {
        String::from_utf8(parse(raw.as_bytes()).unwrap().body).unwrap()
    }

    fn protocol_error(raw: &str) -> String {
        match parse(raw.as_bytes()) {
            Err(HttpError::Protocol(msg)) => msg,
            other => panic!("expected a protocol error for {raw:?}, got {other:?}"),
        }
    }

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    fn url_error(s: &str) -> String {
        match Url::parse(s) {
            Err(HttpError::InvalidRequest(msg)) => msg,
            other => panic!("expected an error for {s:?}, got {other:?}"),
        }
    }

    #[test]
    fn url_splits_host_port_and_target() {
        let u = url("https://API.example.com/config/v1/tags?folder=Shared&limit=1");
        assert_eq!(u.host, "api.example.com");
        assert_eq!(u.port, 443);
        assert_eq!(u.target, "/config/v1/tags?folder=Shared&limit=1");
        assert_eq!(u.authority(), "api.example.com");

        let u = url("https://localhost:8443");
        assert_eq!((u.port, u.target.as_str()), (8443, "/"));
        assert_eq!(u.authority(), "localhost:8443");

        assert_eq!(url("https://h?x=1").target, "/?x=1");
        assert_eq!(url("https://h:443/").authority(), "h");
    }

    #[test]
    fn url_rejects_what_it_cannot_send_safely() {
        assert!(url_error("http://example.com/").contains("plain http"));
        assert!(url_error("ftp://example.com/").contains("https://"));
        assert!(url_error("example.com/").contains("https://"));
        assert!(url_error("https://user:pw@example.com/").contains("user information"));
        for bad in [
            "https://h:0/",
            "https://h:/",
            "https://h:65536/",
            "https://h:+1/",
        ] {
            assert!(url_error(bad).contains("port"), "{bad}");
        }
        for bad in [
            "https:///x",
            "https://[::1]/",
            "https://a b/",
            "https://a\r\nb/",
        ] {
            assert!(url_error(bad).contains("host"), "{bad}");
        }
        for bad in [
            "https://h/a b",
            "https://h/a\r\nHost: evil",
            "https://h/é",
            "https://h/a#frag",
            "https://h#frag",
        ] {
            assert!(url_error(bad).contains("path or query"), "{bad}");
        }
    }

    #[test]
    fn url_errors_do_not_quote_the_url() {
        for bad in [
            "https://user:hunter2@h/",
            "https://h/hunter2 x",
            "hunter2",
            "https://hunter2_/",
        ] {
            assert!(!url_error(bad).contains("hunter2"), "{bad}");
        }
    }

    #[test]
    fn get_request_has_exact_bytes() {
        let req = Request::get("https://api.example.com/v1/tags?folder=Shared")
            .header("Authorization", "Bearer abc");
        let bytes = encode_request(&req, &url(&req.url)).unwrap();
        let expected = format!(
            "GET /v1/tags?folder=Shared HTTP/1.1\r\n\
             Host: api.example.com\r\n\
             User-Agent: scmuggler/{}\r\n\
             Accept-Encoding: identity\r\n\
             Connection: close\r\n\
             Accept: */*\r\n\
             Authorization: Bearer abc\r\n\
             \r\n",
            env!("CARGO_PKG_VERSION")
        );
        assert_eq!(String::from_utf8(bytes).unwrap(), expected);
    }

    #[test]
    fn post_request_carries_content_length_and_body() {
        let req = Request::post("https://auth.example.com:8443/token")
            .header("Accept", "application/json")
            .form(&[("grant_type", "client_credentials")]);
        let text = String::from_utf8(encode_request(&req, &url(&req.url)).unwrap()).unwrap();
        assert!(text.starts_with("POST /token HTTP/1.1\r\nHost: auth.example.com:8443\r\n"));
        assert!(text.contains("\r\nAccept: application/json\r\n"));
        assert!(!text.contains("*/*"));
        assert!(text.ends_with(
            "Content-Type: application/x-www-form-urlencoded\r\n\
             Content-Length: 29\r\n\r\ngrant_type=client_credentials"
        ));

        let empty = Request::post("https://h/");
        let text = String::from_utf8(encode_request(&empty, &url(&empty.url)).unwrap()).unwrap();
        assert!(text.ends_with("Content-Length: 0\r\n\r\n"));
    }

    #[test]
    fn put_and_delete_requests_use_their_method_names() {
        let body = crate::json::json!({"name": "a"});
        let put = Request::put("https://h/config/objects/v1/addresses/1").json(&body);
        let text = String::from_utf8(encode_request(&put, &url(&put.url)).unwrap()).unwrap();
        assert!(text.starts_with("PUT /config/objects/v1/addresses/1 HTTP/1.1\r\n"));
        assert!(text.ends_with(
            "Content-Type: application/json\r\nContent-Length: 12\r\n\r\n{\"name\":\"a\"}"
        ));

        let empty = Request::put("https://h/x");
        let text = String::from_utf8(encode_request(&empty, &url(&empty.url)).unwrap()).unwrap();
        assert!(text.ends_with("Content-Length: 0\r\n\r\n"));

        let delete = Request::delete("https://h/config/objects/v1/addresses/1");
        let text = String::from_utf8(encode_request(&delete, &url(&delete.url)).unwrap()).unwrap();
        assert!(text.starts_with("DELETE /config/objects/v1/addresses/1 HTTP/1.1\r\n"));
        assert!(!text.contains("Content-Length"), "{text}");
        assert!(text.ends_with("\r\n\r\n"));
    }

    #[test]
    fn a_colon_in_the_path_is_sent_as_it_is() {
        let req = Request::post("https://h/config/security/v1/security-rules/1:move");
        let text = String::from_utf8(encode_request(&req, &url(&req.url)).unwrap()).unwrap();
        assert!(text.starts_with("POST /config/security/v1/security-rules/1:move HTTP/1.1\r\n"));
    }

    #[test]
    fn request_headers_cannot_split_the_message() {
        let u = url("https://h/");
        let error = |name: &str, value: &str| match encode_request(
            &Request::get("https://h/").header(name, value),
            &u,
        ) {
            Err(HttpError::InvalidRequest(msg)) => msg,
            other => panic!("expected an error for {name:?}: {value:?}, got {other:?}"),
        };
        for value in [
            "a\r\nX-Evil: 1",
            "a\nb",
            "a\rb",
            "a\0b",
            "a\u{7f}",
            " a",
            "a\t",
        ] {
            let msg = error("Authorization", value);
            assert!(msg.contains("Authorization"), "{msg}");
            assert!(!msg.contains("X-Evil"), "{msg}");
        }
        for name in ["", "a b", "a:b", "a\r\nb", "é"] {
            assert!(error(name, "v").contains("invalid name"), "{name:?}");
        }
        for name in ["Host", "content-length", "Transfer-Encoding", "CONNECTION"] {
            assert!(error(name, "v").contains("set by the client"), "{name}");
        }
    }

    #[test]
    fn request_header_errors_do_not_quote_the_value() {
        let req = Request::get("https://h/").header("Authorization", "Bearer hunter2\n");
        let msg = encode_request(&req, &url("https://h/"))
            .unwrap_err()
            .to_string();
        assert!(!msg.contains("hunter2"), "{msg}");
    }

    #[test]
    fn content_length_response() {
        let resp = parse(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        )
        .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"{}");
        assert_eq!(resp.header("content-type"), Some("application/json"));
        assert_eq!(resp.header("CONTENT-LENGTH"), Some("2"));
        assert_eq!(resp.header("x-missing"), None);
    }

    #[test]
    fn bytes_after_a_content_length_body_are_ignored() {
        assert_eq!(
            body("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nabEXTRA"),
            "ab"
        );
    }

    #[test]
    fn status_line_forms() {
        assert_eq!(
            parse(b"HTTP/1.1 404 Not Found\r\n\r\n").unwrap().status,
            404
        );
        assert_eq!(parse(b"HTTP/1.0 200 OK\r\n\r\nx").unwrap().body, b"x");
        assert_eq!(parse(b"HTTP/1.1 200 \r\n\r\n").unwrap().status, 200);
        assert_eq!(parse(b"HTTP/1.1 200\r\n\r\n").unwrap().status, 200);
        assert_eq!(parse(b"HTTP/1.1 599 x\r\n\r\n").unwrap().status, 599);
        for bad in [
            "HTTP/2 200 OK\r\n\r\n",
            "HTTP/1.2 200 OK\r\n\r\n",
            "http/1.1 200 OK\r\n\r\n",
            " HTTP/1.1 200 OK\r\n\r\n",
            "ICY 200 OK\r\n\r\n",
            "\r\nHTTP/1.1 200 OK\r\n\r\n",
        ] {
            assert!(
                protocol_error(bad).contains("does not start with"),
                "{bad:?}"
            );
        }
        for bad in [
            "HTTP/1.1 20 OK\r\n\r\n",
            "HTTP/1.1 2000 OK\r\n\r\n",
            "HTTP/1.1 2x0 OK\r\n\r\n",
            "HTTP/1.1  200 OK\r\n\r\n",
            "HTTP/1.1 +20 OK\r\n\r\n",
            "HTTP/1.1 \r\n\r\n",
        ] {
            assert!(protocol_error(bad).contains("three-digit"), "{bad:?}");
        }
        assert!(protocol_error("HTTP/1.1 099 x\r\n\r\n").contains("out of range"));
        assert!(protocol_error("HTTP/1.1 600 x\r\n\r\n").contains("out of range"));
        assert!(protocol_error("HTTP/1.1 200 O\u{1b}K\r\n\r\n").contains("control character"));
    }

    #[test]
    fn lines_must_end_with_crlf() {
        assert!(protocol_error("HTTP/1.1 200 OK\nContent-Length: 0\n\n").contains("CRLF"));
        assert!(protocol_error("HTTP/1.1 200 OK\r\nA: b\n\r\n").contains("CRLF"));
        assert!(protocol_error("\nHTTP/1.1 200 OK\r\n\r\n").contains("CRLF"));
    }

    #[test]
    fn header_syntax() {
        let resp =
            parse(b"HTTP/1.1 200 OK\r\nX-A:  padded \t\r\nx-empty:\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        assert_eq!(resp.header("x-a"), Some("padded"));
        assert_eq!(resp.header("X-Empty"), Some(""));

        let with = |line: &str| format!("HTTP/1.1 200 OK\r\n{line}\r\n\r\n");
        assert!(protocol_error(&with("no colon here")).contains("no colon"));
        assert!(protocol_error(&with(": no name")).contains("header name"));
        assert!(protocol_error(&with("Bad Name: x")).contains("header name"));
        assert!(protocol_error(&with("Name : x")).contains("header name"));
        assert!(protocol_error(&with("A: b\r\n folded")).contains("folded"));
        assert!(protocol_error(&with("A: b\r\n\tfolded")).contains("folded"));
        assert!(protocol_error(&with("A: b\rc")).contains("control character"));
        assert!(protocol_error(&with("A: b\0c")).contains("control character"));
    }

    #[test]
    fn chunked_response() {
        assert_eq!(
            body(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                 5\r\nhello\r\n1\r\n \r\nA\r\n0123456789\r\n0\r\n\r\n"
            ),
            "hello 0123456789"
        );
        assert_eq!(
            body("HTTP/1.1 200 OK\r\ntransfer-encoding: CHUNKED\r\n\r\n0\r\n\r\n"),
            ""
        );
    }

    #[test]
    fn chunk_extensions_and_trailers_are_skipped() {
        assert_eq!(
            body(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                 3;name=value\r\nabc\r\n3 \r\ndef\r\n0;last\r\nX-Trailer: 1\r\nY: 2\r\n\r\n"
            ),
            "abcdef"
        );
    }

    #[test]
    fn chunked_data_may_hold_crlf_and_binary() {
        let mut raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n".to_vec();
        raw.extend_from_slice(b"\r\n\0\xff\r\n");
        raw.extend_from_slice(b"\r\n0\r\n\r\n");
        assert_eq!(parse(&raw).unwrap().body, b"\r\n\0\xff\r\n");
    }

    #[test]
    fn malformed_chunks_are_rejected() {
        let with =
            |chunks: &str| format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{chunks}");
        for bad in [
            "xyz\r\nabc\r\n0\r\n\r\n",
            "\r\nabc\r\n0\r\n\r\n",
            "-1\r\nabc\r\n0\r\n\r\n",
            "+3\r\nabc\r\n0\r\n\r\n",
            "0x3\r\nabc\r\n0\r\n\r\n",
            " 3\r\nabc\r\n0\r\n\r\n",
            ";ext\r\nabc\r\n0\r\n\r\n",
        ] {
            assert!(
                protocol_error(&with(bad)).contains("hexadecimal"),
                "{bad:?}"
            );
        }
        assert!(protocol_error(&with("3\r\nabcd\r\n0\r\n\r\n")).contains("followed by CRLF"));
        assert!(protocol_error(&with("3\r\nabc\n0\r\n\r\n")).contains("followed by CRLF"));
        assert!(protocol_error(&with("3\nabc\r\n0\r\n\r\n")).contains("CRLF"));
        let long_line = format!("3;{}\r\nabc\r\n0\r\n\r\n", "x".repeat(2000));
        assert!(protocol_error(&with(&long_line)).contains("too long"));
    }

    #[test]
    fn a_stream_that_ends_early_is_a_transient_error() {
        for raw in [
            "",
            "HTTP/1.1 200",
            "HTTP/1.1 200 OK\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabcde",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n0\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX: 1\r\n",
            "HTTP/1.1 100 Continue\r\n\r\n",
        ] {
            match parse(raw.as_bytes()) {
                Err(e @ HttpError::Network(_)) => {
                    assert!(e.is_transient());
                    assert!(e.to_string().contains("closed before"), "{e}");
                }
                other => panic!("expected a network error for {raw:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn body_without_framing_runs_to_the_end_of_the_stream() {
        assert_eq!(
            body("HTTP/1.1 200 OK\r\nServer: x\r\n\r\nall of it\r\n"),
            "all of it\r\n"
        );
        assert_eq!(body("HTTP/1.1 500 Oops\r\n\r\n"), "");
    }

    #[test]
    fn status_204_has_no_body() {
        let resp = parse(b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\nabcde").unwrap();
        assert_eq!((resp.status, resp.body.len()), (204, 0));
    }

    #[test]
    fn interim_responses_are_skipped() {
        let resp = parse(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n\
              HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        )
        .unwrap();
        assert_eq!((resp.status, resp.body.as_slice()), (200, &b"ok"[..]));
        assert_eq!(resp.header("link"), None);

        let flood =
            "HTTP/1.1 100 Continue\r\n\r\n".repeat(MAX_INTERIM + 1) + "HTTP/1.1 200 OK\r\n\r\n";
        assert!(protocol_error(&flood).contains("interim"));
        let ok = "HTTP/1.1 100 Continue\r\n\r\n".repeat(MAX_INTERIM) + "HTTP/1.1 200 OK\r\n\r\n";
        assert_eq!(parse(ok.as_bytes()).unwrap().status, 200);
        assert!(protocol_error("HTTP/1.1 101 Switching Protocols\r\n\r\n").contains("101"));
    }

    #[test]
    fn redirects_are_errors_and_never_followed() {
        for status in [300, 301, 302, 303, 304, 307, 308, 399] {
            let raw = format!(
                "HTTP/1.1 {status} Moved\r\nLocation: https://elsewhere.example/x\r\n\
                 Content-Length: 4\r\n\r\nbody"
            );
            match parse(raw.as_bytes()) {
                Err(HttpError::Redirect {
                    status: s,
                    location,
                }) => {
                    assert_eq!(s, status);
                    assert_eq!(location.as_deref(), Some("https://elsewhere.example/x"));
                }
                other => panic!("expected a redirect error, got {other:?}"),
            }
        }
        let e = parse(b"HTTP/1.1 302 Found\r\n\r\n").unwrap_err();
        assert_eq!(
            e.to_string(),
            "server answered HTTP 302, a redirect; redirects are not followed"
        );
        assert!(!e.is_transient());
    }

    #[test]
    fn redirect_location_is_escaped_and_truncated() {
        let raw = format!(
            "HTTP/1.1 302 Found\r\nLocation: /a\u{202e}{}\r\n\r\n",
            "b".repeat(500)
        );
        let msg = parse(raw.as_bytes()).unwrap_err().to_string();
        assert!(msg.contains(r"/a\u{202e}bbb"), "{msg}");
        assert!(!msg.contains('\u{202e}'));
        assert!(msg.contains("b...;"), "{msg}");
        assert!(msg.len() < 320, "{}", msg.len());
    }

    #[test]
    fn content_length_must_be_one_plain_number() {
        let with = |headers: &str| format!("HTTP/1.1 200 OK\r\n{headers}\r\n\r\nabc");
        for bad in [
            "Content-Length: abc",
            "Content-Length: -3",
            "Content-Length: +3",
            "Content-Length: 3.0",
            "Content-Length: 0x3",
            "Content-Length:",
            "Content-Length: 3,",
            "Content-Length: 3 3",
        ] {
            assert!(protocol_error(&with(bad)).contains("not a number"), "{bad}");
        }
        assert!(
            protocol_error(&with("Content-Length: 3\r\nContent-Length: 4")).contains("conflicting")
        );
        assert!(protocol_error(&with("Content-Length: 3, 4")).contains("conflicting"));
        assert!(protocol_error(&with("Content-Length: 3, 03")).contains("conflicting"));
        assert_eq!(body(&with("Content-Length: 3\r\ncontent-length: 3")), "abc");
        assert_eq!(body(&with("Content-Length: 3, 3")), "abc");
        assert_eq!(body(&with("Content-Length: 003")), "abc");
    }

    #[test]
    fn transfer_encoding_must_be_chunked_alone() {
        let with = |headers: &str| format!("HTTP/1.1 200 OK\r\n{headers}\r\n\r\n0\r\n\r\n");
        for bad in [
            "Transfer-Encoding: gzip",
            "Transfer-Encoding: gzip, chunked",
            "Transfer-Encoding: chunked, chunked",
            "Transfer-Encoding: identity",
            "Transfer-Encoding:",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
        ] {
            assert!(
                protocol_error(&with(bad)).contains("other than chunked"),
                "{bad}"
            );
        }
        assert!(
            protocol_error(&with("Transfer-Encoding: chunked\r\nContent-Length: 5"))
                .contains("both")
        );
    }

    #[test]
    fn compressed_bodies_are_rejected() {
        for coding in ["gzip", "br", "identity, gzip", "deflate"] {
            let raw = format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: {coding}\r\nContent-Length: 1\r\n\r\nx"
            );
            assert!(
                protocol_error(&raw).contains("Content-Encoding"),
                "{coding}"
            );
        }
        assert_eq!(
            body("HTTP/1.1 200 OK\r\nContent-Encoding: Identity\r\nContent-Length: 1\r\n\r\nx"),
            "x"
        );
    }

    fn too_large(raw: &[u8], max: usize) {
        for step in [1, 5, 8192] {
            match read_response(Drip { data: raw, step }, max) {
                Err(HttpError::TooLarge { limit }) => assert_eq!(limit, max),
                other => panic!("expected TooLarge with step {step}, got {other:?}"),
            }
        }
    }

    #[test]
    fn body_size_cap_applies_to_every_framing() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789";
        assert_eq!(read_response(&ok[..], 10).unwrap().body.len(), 10);
        too_large(ok, 9);
        too_large(
            b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999999\r\n\r\n",
            10,
        );

        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n012345\r\n4\r\n6789\r\n0\r\n\r\n";
        assert_eq!(read_response(&chunked[..], 10).unwrap().body.len(), 10);
        too_large(chunked, 9);
        too_large(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffffffffffff\r\n",
            10,
        );
        too_large(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\nffffffffffffffff\r\n",
            10,
        );

        let close = b"HTTP/1.1 200 OK\r\n\r\n0123456789";
        assert_eq!(read_response(&close[..], 10).unwrap().body.len(), 10);
        too_large(close, 9);
    }

    #[test]
    fn response_head_size_is_capped() {
        let filler = format!("X-Fill: {}\r\n", "x".repeat(1000));
        let small = format!("HTTP/1.1 200 OK\r\n{}\r\n", filler.repeat(60));
        assert_eq!(read_response(small.as_bytes(), 10).unwrap().status, 200);
        let big = format!("HTTP/1.1 200 OK\r\n{}\r\n", filler.repeat(70));
        assert!(protocol_error(&big).contains("response head is too long"));
        let one_line = format!("HTTP/1.1 200 {}", "x".repeat(MAX_HEAD_BYTES + 10));
        assert!(protocol_error(&one_line).contains("response head is too long"));
        let endless = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n".to_string()
            + &filler.repeat(70);
        assert!(protocol_error(&endless).contains("trailer is too long"));
    }

    #[test]
    fn read_errors_are_classified() {
        struct Failing(std::io::ErrorKind);
        impl Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(self.0.into())
            }
        }
        for kind in [std::io::ErrorKind::TimedOut, std::io::ErrorKind::WouldBlock] {
            let e = read_response(Failing(kind), 10).unwrap_err();
            assert!(e.is_transient());
            assert!(e.to_string().contains("timed out"), "{e}");
        }
        let e = read_response(Failing(std::io::ErrorKind::ConnectionReset), 10).unwrap_err();
        assert!(e.is_transient());
        let e = read_response(Failing(std::io::ErrorKind::UnexpectedEof), 10).unwrap_err();
        assert!(e.to_string().contains("closed before"), "{e}");
    }

    #[test]
    fn connect_reply_stops_at_the_blank_line() {
        let mut stream: &[u8] =
            b"HTTP/1.1 200 Connection established\r\nVia: p\r\n\r\n\x16\x03\x01";
        assert_eq!(read_connect_reply(&mut stream).unwrap(), 200);
        assert_eq!(stream, b"\x16\x03\x01");

        let mut stream: &[u8] = b"HTTP/1.0 407 Proxy Authentication Required\r\n\r\n";
        assert_eq!(read_connect_reply(&mut stream).unwrap(), 407);
    }

    #[test]
    fn connect_reply_errors() {
        let mut stream: &[u8] = b"HTTP/1.1 200 OK\r\n";
        assert!(read_connect_reply(&mut stream).unwrap_err().is_transient());
        let mut stream: &[u8] = b"SSH-2.0-OpenSSH\r\n\r\n";
        assert!(matches!(
            read_connect_reply(&mut stream),
            Err(HttpError::Protocol(_))
        ));
        let long = format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "x".repeat(20_000));
        let mut stream = long.as_bytes();
        let msg = read_connect_reply(&mut stream).unwrap_err().to_string();
        assert!(msg.contains("too long"), "{msg}");
    }
}
