//! The real `Transport`: one TCP connection per request, TLS from rustls,
//! HTTP/1.1 from `http1.rs`.
//!
//! The server certificate is always verified against the Mozilla root set
//! compiled in from `webpki-roots`, and against the host name in the URL.
//! Nothing in this file or in the CLI turns that off, and
//! `tests/tls_policy.rs` fails if the rustls escape hatch for custom
//! verifiers shows up in `src/`.
//!
//! A proxy from `HTTPS_PROXY` is used through CONNECT. TLS still runs end to
//! end with the API host inside the tunnel, so the proxy sees only the host
//! name and port.

use crate::http::{base64_encode, HttpError, Request, Response, Transport};
use crate::http1::{self, Url};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// For each address a host name resolves to.
    pub connect: Duration,
    /// Longest wait for a single read or write to make progress.
    pub io: Duration,
    /// For the whole exchange after DNS: connect, handshake, request, and
    /// response.
    pub total: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            io: Duration::from_secs(30),
            total: Duration::from_secs(60),
        }
    }
}

/// A forward proxy reached over plain HTTP and used through CONNECT.
#[derive(Clone, PartialEq, Eq)]
pub struct Proxy {
    host: String,
    port: u16,
    /// Value for `Proxy-Authorization`, when the proxy URL carries a user.
    authorization: Option<String>,
}

impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let auth = self.authorization.as_ref().map(|_| "<redacted>");
        write!(f, "Proxy({}:{}, auth {auth:?})", self.host, self.port)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyConfig {
    proxy: Option<Proxy>,
    /// Lowercase `NO_PROXY` host names, without a leading `.` or `*.` and
    /// without a port; `*` matches all.
    no_proxy: Vec<String>,
}

fn proxy_error(msg: &str) -> HttpError {
    HttpError::Proxy(msg.to_string())
}

fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

impl ProxyConfig {
    /// Builds the proxy settings from the values of `HTTPS_PROXY` and
    /// `NO_PROXY`. An empty value counts as unset. Messages never quote the
    /// proxy URL, because it can hold a password.
    pub fn parse(https_proxy: Option<&str>, no_proxy: Option<&str>) -> Result<Self, HttpError> {
        let proxy = match https_proxy.map(str::trim).filter(|v| !v.is_empty()) {
            Some(value) => Some(parse_proxy_url(value)?),
            None => None,
        };
        let no_proxy = no_proxy
            .unwrap_or_default()
            .split(',')
            .map(no_proxy_host)
            .filter(|entry| !entry.is_empty())
            .collect();
        Ok(Self { proxy, no_proxy })
    }

    /// Reads `HTTPS_PROXY` (or `https_proxy`) and `NO_PROXY` (or `no_proxy`)
    /// through `lookup`, which stands in for `std::env::var_os`. The
    /// upper-case name wins, and an empty value counts as unset.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<OsString>) -> Result<Self, HttpError> {
        let read = |names: [&str; 2]| -> Result<Option<String>, HttpError> {
            for name in names {
                match lookup(name) {
                    Some(v) if v.is_empty() => {}
                    Some(v) => {
                        return v.into_string().map(Some).map_err(|_| {
                            HttpError::Proxy(format!("environment variable {name} is not UTF-8"))
                        })
                    }
                    None => {}
                }
            }
            Ok(None)
        };
        let proxy = read(["HTTPS_PROXY", "https_proxy"])?;
        let no_proxy = read(["NO_PROXY", "no_proxy"])?;
        Self::parse(proxy.as_deref(), no_proxy.as_deref())
    }

    /// The proxy to use for a host, or `None` for a direct connection. A
    /// `NO_PROXY` entry matches the host itself and its subdomains.
    pub fn for_host(&self, host: &str) -> Option<&Proxy> {
        let host = host.to_ascii_lowercase();
        let bypass = self.no_proxy.iter().any(|entry| {
            entry == "*"
                || host == *entry
                || host
                    .strip_suffix(entry.as_str())
                    .is_some_and(|rest| rest.ends_with('.'))
        });
        if bypass {
            None
        } else {
            self.proxy.as_ref()
        }
    }
}

/// The host name of one `NO_PROXY` entry. `.example.com`, `*.example.com`,
/// and `example.com:443` all mean `example.com`; the port is not compared.
fn no_proxy_host(entry: &str) -> String {
    let entry = entry.trim();
    let entry = match entry.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => entry,
    };
    let entry = match entry.strip_prefix('*') {
        Some(rest) if rest.starts_with('.') => rest,
        _ => entry,
    };
    entry.trim_start_matches('.').to_ascii_lowercase()
}

fn parse_proxy_url(value: &str) -> Result<Proxy, HttpError> {
    const HELP: &str = "HTTPS_PROXY must look like http://host:port or \
                        http://user:password@host:port";
    let rest =
        match value.split_once("://") {
            Some(("http", rest)) => rest,
            Some(("https", _)) => return Err(proxy_error(
                "HTTPS_PROXY names an https:// proxy; only http:// proxies (CONNECT over plain \
                 TCP) are supported",
            )),
            Some(_) => return Err(proxy_error(HELP)),
            None => value,
        };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (userinfo, authority) = match rest.rsplit_once('@') {
        Some((user, authority)) => (Some(user), authority),
        None => (None, rest),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => {
            let digits = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
            match port.parse::<u16>() {
                Ok(p) if digits && p != 0 => (host, p),
                _ => return Err(proxy_error(HELP)),
            }
        }
        None => (authority, 80),
    };
    let host_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    if !host_ok {
        return Err(proxy_error(HELP));
    }
    let authorization = match userinfo {
        None => None,
        Some(info) => {
            let (user, password) = info.split_once(':').unwrap_or((info, ""));
            let decoded = percent_decode(user).zip(percent_decode(password));
            let (user, password) = decoded.ok_or_else(|| proxy_error(HELP))?;
            let pair = format!("{user}:{password}");
            if pair.chars().any(char::is_control) {
                return Err(proxy_error(HELP));
            }
            Some(format!("Basic {}", base64_encode(pair.as_bytes())))
        }
    };
    Ok(Proxy {
        host: host.to_ascii_lowercase(),
        port,
        authorization,
    })
}

fn connect_request(url: &Url, proxy: &Proxy) -> Vec<u8> {
    let target = format!("{}:{}", url.host, url.port);
    let mut head = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(auth) = &proxy.authorization {
        head.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    head.push_str("\r\n");
    head.into_bytes()
}

/// Asks the proxy for a tunnel to the URL's host over an open connection.
fn open_tunnel<S: Read + Write>(sock: &mut S, url: &Url, proxy: &Proxy) -> Result<(), HttpError> {
    sock.write_all(&connect_request(url, proxy))
        .and_then(|()| sock.flush())
        .map_err(|e| HttpError::from_io(&e))?;
    match http1::read_connect_reply(sock)? {
        200..=299 => Ok(()),
        407 => Err(proxy_error(
            "the proxy asked for credentials (HTTP 407); put them in HTTPS_PROXY as \
             http://user:password@host:port",
        )),
        status @ (502..=504) => Err(HttpError::Network(format!(
            "the proxy could not reach {}:{} (HTTP {status} on CONNECT)",
            url.host, url.port
        ))),
        status => Err(HttpError::Proxy(format!(
            "the proxy refused CONNECT to {}:{} with HTTP {status}",
            url.host, url.port
        ))),
    }
}

/// TLS settings: certificates must chain to one of `roots`, and the host name
/// must match. Only HTTP/1.1 is offered.
fn client_config(roots: RootCertStore) -> Result<Arc<ClientConfig>, HttpError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| HttpError::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

fn public_roots() -> RootCertStore {
    RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
}

/// Runs the TLS handshake for `host` over `sock`, sends the encoded request,
/// and reads one response.
fn exchange<S: Read + Write>(
    config: &Arc<ClientConfig>,
    sock: S,
    host: &str,
    request: &[u8],
    max_body: usize,
) -> Result<Response, HttpError> {
    let name = ServerName::try_from(host.to_string()).map_err(|_| {
        HttpError::InvalidRequest("the URL's host is not a valid TLS server name".into())
    })?;
    let conn = ClientConnection::new(Arc::clone(config), name)
        .map_err(|e| HttpError::Tls(e.to_string()))?;
    let mut tls = StreamOwned::new(conn, sock);
    tls.write_all(request)
        .and_then(|()| tls.flush())
        .map_err(|e| HttpError::from_io(&e))?;
    let response = http1::read_response(&mut tls, max_body)?;
    tls.conn.send_close_notify();
    let _ = tls.conn.write_tls(&mut tls.sock);
    Ok(response)
}

/// How long one operation may take at `now`: the per-operation limit or the
/// time left until `deadline`, whichever is shorter. Once the deadline has
/// passed the operation must not start.
fn budget(deadline: Instant, limit: Duration, now: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(now);
    if left.is_zero() {
        Err(io::ErrorKind::TimedOut.into())
    } else {
        Ok(left.min(limit))
    }
}

/// The socket calls `Timed` needs, so a test can stand in for `TcpStream`.
pub trait SocketTimeouts {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
}

impl SocketTimeouts for TcpStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_write_timeout(self, timeout)
    }
}

/// A stream whose every read and write is bounded by the per-operation
/// timeout and by the deadline of the whole exchange.
pub struct Timed<S> {
    stream: S,
    io: Duration,
    deadline: Instant,
}

impl<S: SocketTimeouts> Timed<S> {
    fn budget(&self) -> io::Result<Duration> {
        budget(self.deadline, self.io, Instant::now())
    }
}

impl<S: Read + SocketTimeouts> Read for Timed<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.budget()?))?;
        self.stream.read(buf)
    }
}

impl<S: Write + SocketTimeouts> Write for Timed<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.budget()?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Tries each address in turn until one connects. Each attempt gets the
/// connect timeout or the time left until `deadline`, whichever is shorter.
fn connect_any<S>(
    addrs: impl IntoIterator<Item = SocketAddr>,
    connect_timeout: Duration,
    deadline: Instant,
    mut connect: impl FnMut(&SocketAddr, Duration) -> io::Result<S>,
) -> Result<S, String> {
    let mut last = None;
    for addr in addrs {
        let Ok(wait) = budget(deadline, connect_timeout, Instant::now()) else {
            break;
        };
        match connect(&addr, wait) {
            Ok(stream) => return Ok(stream),
            Err(e) => last = Some(e),
        }
    }
    Err(match last {
        Some(e) if e.kind() == io::ErrorKind::TimedOut => "timed out".to_string(),
        Some(e) => e.to_string(),
        None => "no address to try".to_string(),
    })
}

/// Opens the byte stream a request travels over. `TcpDialer` is the real
/// one; tests use an in-memory pipe.
pub trait Dialer {
    type Stream: Read + Write;

    fn dial(&self, host: &str, port: u16, timeouts: Timeouts) -> Result<Self::Stream, HttpError>;
}

pub struct TcpDialer;

impl Dialer for TcpDialer {
    type Stream = Timed<TcpStream>;

    /// Resolves the name with the system resolver, which has no timeout
    /// here, and only then starts the clock for `timeouts.total`.
    fn dial(&self, host: &str, port: u16, timeouts: Timeouts) -> Result<Self::Stream, HttpError> {
        let addrs = (host, port)
            .to_socket_addrs()
            .map_err(|e| HttpError::Network(format!("cannot resolve {host}: {e}")))?;
        let deadline = Instant::now() + timeouts.total;
        let stream = connect_any(addrs, timeouts.connect, deadline, |addr, wait| {
            TcpStream::connect_timeout(addr, wait)
        })
        .map_err(|why| HttpError::Network(format!("cannot connect to {host}:{port}: {why}")))?;
        let _ = stream.set_nodelay(true);
        Ok(Timed {
            stream,
            io: timeouts.io,
            deadline,
        })
    }
}

pub struct TlsTransport<D = TcpDialer> {
    config: Arc<ClientConfig>,
    proxy: ProxyConfig,
    timeouts: Timeouts,
    max_body: usize,
    dialer: D,
}

impl<D> TlsTransport<D> {
    #[cfg(test)]
    pub fn limits(&self) -> (Timeouts, usize) {
        (self.timeouts, self.max_body)
    }

    #[cfg(test)]
    pub fn proxy_for(&self, host: &str) -> Option<(&str, u16)> {
        let proxy = self.proxy.for_host(host)?;
        Some((proxy.host.as_str(), proxy.port))
    }
}

impl TlsTransport {
    /// Public roots, default timeouts, the body cap, and the proxy settings
    /// that `lookup` returns (`std::env::var_os` outside tests). Does not
    /// touch the network.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<OsString>) -> Result<Self, HttpError> {
        Ok(Self {
            config: client_config(public_roots())?,
            proxy: ProxyConfig::from_lookup(lookup)?,
            timeouts: Timeouts::default(),
            max_body: http1::MAX_BODY_BYTES,
            dialer: TcpDialer,
        })
    }
}

impl<D: Dialer> Transport for TlsTransport<D> {
    fn send(&self, req: &Request) -> Result<Response, HttpError> {
        let url = Url::parse(&req.url)?;
        let request = http1::encode_request(req, &url)?;
        let sock = match self.proxy.for_host(&url.host) {
            None => self.dialer.dial(&url.host, url.port, self.timeouts)?,
            Some(proxy) => {
                let mut sock = self.dialer.dial(&proxy.host, proxy.port, self.timeouts)?;
                open_tunnel(&mut sock, &url, proxy)?;
                sock
            }
        };
        exchange(&self.config, sock, &url.host, &request, self.max_body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection};
    use std::sync::mpsc::{channel, Receiver, Sender};
    use std::thread::JoinHandle;

    const CA: &[u8] = include_bytes!("../tests/fixtures/tls/ca.der");
    const LEAF: &[u8] = include_bytes!("../tests/fixtures/tls/leaf.der");
    const LEAF_KEY: &[u8] = include_bytes!("../tests/fixtures/tls/leaf.key.der");
    const HOST: &str = "api.test.invalid";

    /// One end of an in-memory byte pipe. Dropping it ends the other side's
    /// reads, like a closed socket.
    struct Pipe {
        rx: Receiver<Vec<u8>>,
        tx: Sender<Vec<u8>>,
        pending: Vec<u8>,
    }

    fn pipe() -> (Pipe, Pipe) {
        let (a_tx, b_rx) = channel();
        let (b_tx, a_rx) = channel();
        let end = |rx, tx| Pipe {
            rx,
            tx,
            pending: Vec::new(),
        };
        (end(a_rx, a_tx), end(b_rx, b_tx))
    }

    impl Read for Pipe {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pending.is_empty() {
                match self.rx.recv() {
                    Ok(bytes) => self.pending = bytes,
                    Err(_) => return Ok(0),
                }
            }
            let n = buf.len().min(self.pending.len());
            buf[..n].copy_from_slice(&self.pending[..n]);
            self.pending.drain(..n);
            Ok(n)
        }
    }

    impl Write for Pipe {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.tx
                .send(buf.to_vec())
                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn test_roots() -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(CA.to_vec())).unwrap();
        roots
    }

    /// A TLS server on the other end of a pipe, using the fixture
    /// certificate. It reads one request head, answers with `response`, and
    /// returns the request bytes it saw. With `close_notify` false it drops
    /// the connection without the TLS closing alert.
    fn server(pipe: Pipe, response: &'static [u8], close_notify: bool) -> JoinHandle<Vec<u8>> {
        std::thread::spawn(move || serve_tls(pipe, response, close_notify))
    }

    fn serve_tls(pipe: Pipe, response: &'static [u8], close_notify: bool) -> Vec<u8> {
        {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LEAF_KEY.to_vec()));
            let config = ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![CertificateDer::from(LEAF.to_vec())], key)
                .unwrap();
            let conn = ServerConnection::new(Arc::new(config)).unwrap();
            let mut tls = StreamOwned::new(conn, pipe);
            let mut seen = Vec::new();
            let mut buf = [0u8; 1024];
            while !seen.ends_with(b"\r\n\r\n") {
                match tls.read(&mut buf) {
                    Ok(0) | Err(_) => return seen,
                    Ok(n) => seen.extend_from_slice(&buf[..n]),
                }
            }
            let _ = tls.write_all(response);
            if close_notify {
                tls.conn.send_close_notify();
            }
            let _ = tls.flush();
            seen
        }
    }

    fn run(
        roots: RootCertStore,
        host: &str,
        response: &'static [u8],
        close_notify: bool,
    ) -> (Result<Response, HttpError>, Vec<u8>) {
        let (client_end, server_end) = pipe();
        let handle = server(server_end, response, close_notify);
        let config = client_config(roots).unwrap();
        let request = b"GET /x HTTP/1.1\r\nHost: api.test.invalid\r\n\r\n";
        let result = exchange(&config, client_end, host, request, 1000);
        (result, handle.join().unwrap())
    }

    const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";

    #[test]
    fn exchange_round_trips_through_real_tls() {
        let (result, seen) = run(test_roots(), HOST, OK, true);
        let resp = result.unwrap();
        assert_eq!((resp.status, resp.body.as_slice()), (200, &b"hello"[..]));
        assert_eq!(seen, b"GET /x HTTP/1.1\r\nHost: api.test.invalid\r\n\r\n");
    }

    #[test]
    fn a_certificate_from_an_unknown_issuer_is_rejected() {
        let (result, seen) = run(public_roots(), HOST, OK, true);
        match result {
            Err(e @ HttpError::Tls(_)) => {
                assert!(e.to_string().contains("UnknownIssuer"), "{e}");
                assert!(!e.is_transient());
            }
            other => panic!("expected a TLS error, got {other:?}"),
        }
        assert!(seen.is_empty(), "the request must not be sent");
    }

    #[test]
    fn a_certificate_for_another_host_is_rejected() {
        for host in [
            "other.test.invalid",
            "test.invalid",
            "x.api.test.invalid",
            "10.0.0.1",
        ] {
            let (result, seen) = run(test_roots(), host, OK, true);
            match result {
                Err(e @ HttpError::Tls(_)) => {
                    assert!(e.to_string().contains("not valid for name"), "{host}: {e}")
                }
                other => panic!("expected a TLS error for {host}, got {other:?}"),
            }
            assert!(seen.is_empty(), "the request must not be sent");
        }
    }

    #[test]
    fn the_production_roots_are_the_compiled_in_mozilla_set() {
        assert_eq!(public_roots().len(), webpki_roots::TLS_SERVER_ROOTS.len());
        assert!(public_roots().len() > 50);
    }

    #[test]
    fn a_body_cut_off_without_close_notify_is_an_error() {
        let truncated: &[u8] = b"HTTP/1.1 200 OK\r\n\r\npartial bo";
        let (result, _) = run(test_roots(), HOST, truncated, false);
        match result {
            Err(e @ HttpError::Network(_)) => {
                assert!(e.to_string().contains("closed before"), "{e}")
            }
            other => panic!("expected a network error, got {other:?}"),
        }
        let (result, _) = run(test_roots(), HOST, truncated, true);
        assert_eq!(result.unwrap().body, b"partial bo");
    }

    #[test]
    fn a_complete_response_does_not_need_close_notify() {
        let (result, _) = run(test_roots(), HOST, OK, false);
        assert_eq!(result.unwrap().body, b"hello");
    }

    #[test]
    fn a_host_that_is_no_server_name_is_refused_before_any_io() {
        let (client_end, _server_end) = pipe();
        let config = client_config(test_roots()).unwrap();
        let e = exchange(&config, client_end, "bad_host!", b"", 10).unwrap_err();
        assert!(matches!(e, HttpError::InvalidRequest(_)), "{e:?}");
    }

    fn proxy(value: &str) -> Proxy {
        ProxyConfig::parse(Some(value), None)
            .unwrap()
            .proxy
            .unwrap()
    }

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn proxy_url_forms() {
        let p = proxy("http://Proxy.Example.com:3128");
        assert_eq!((p.host.as_str(), p.port), ("proxy.example.com", 3128));
        assert_eq!(p.authorization, None);
        assert_eq!(proxy("http://proxy:3128/"), proxy("proxy:3128"));
        assert_eq!(proxy("http://proxy").port, 80);
        assert_eq!(proxy(" 10.1.2.3:8080 ").host, "10.1.2.3");
        assert_eq!(
            proxy("http://Aladdin:open%20sesame@proxy:3128")
                .authorization
                .as_deref(),
            Some("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==")
        );
        assert_eq!(
            proxy("http://user@proxy:3128").authorization,
            Some(format!("Basic {}", base64_encode(b"user:")))
        );
        assert_eq!(
            proxy("http://u:p%40ss@word@proxy:1").authorization,
            Some(format!("Basic {}", base64_encode(b"u:p@ss@word")))
        );
        assert_eq!(ProxyConfig::parse(None, None).unwrap().proxy, None);
        assert_eq!(ProxyConfig::parse(Some("  "), None).unwrap().proxy, None);
    }

    #[test]
    fn bad_proxy_urls_are_rejected_without_quoting_them() {
        for bad in [
            "https://hunter2@proxy:3128",
            "socks5://hunter2@proxy:1080",
            "http://u:hunter2@proxy:port",
            "http://u:hunter2@proxy:0",
            "http://u:hunter2@proxy:99999",
            "http://u:hunter2@",
            "http://u:hunter2@pro xy:1",
            "http://u:hunter2@proxy:1/path",
            "http://u:hunter2%zz@proxy:1",
            "http://u:hunter2%0d%0aX: y@proxy:1",
            "http://u:hunter2%ff@proxy:1",
            "http://u:hunter2@[::1]:3128",
        ] {
            match ProxyConfig::parse(Some(bad), None) {
                Err(e @ HttpError::Proxy(_)) => {
                    let msg = e.to_string();
                    assert!(msg.contains("HTTPS_PROXY"), "{msg}");
                    assert!(!msg.contains("hunter2"), "{msg}");
                    assert!(!e.is_transient());
                }
                other => panic!("expected an error for {bad}, got {other:?}"),
            }
        }
    }

    #[test]
    fn proxy_debug_output_hides_the_credentials() {
        let text = format!("{:?}", proxy("http://user:hunter2@proxy:3128"));
        assert_eq!(text, r#"Proxy(proxy:3128, auth Some("<redacted>"))"#);
    }

    #[test]
    fn no_proxy_matches_hosts_and_subdomains() {
        let config =
            |no_proxy| ProxyConfig::parse(Some("http://proxy:3128"), Some(no_proxy)).unwrap();
        let c = config("localhost, .Example.com ,,internal.test");
        for direct in [
            "localhost",
            "example.com",
            "api.example.com",
            "API.EXAMPLE.COM",
            "a.b.internal.test",
        ] {
            assert!(c.for_host(direct).is_none(), "{direct}");
        }
        for proxied in [
            "notexample.com",
            "example.com.evil.test",
            "local",
            "example.org",
        ] {
            assert!(c.for_host(proxied).is_some(), "{proxied}");
        }
        assert!(config("*").for_host("anything.test").is_none());
        assert!(config("").for_host("anything.test").is_some());
        let none = ProxyConfig::parse(None, Some("*")).unwrap();
        assert!(none.for_host("x").is_none());
    }

    #[test]
    fn connect_request_has_exact_bytes() {
        let u = url("https://api.example.com/v1/tags?folder=Shared");
        assert_eq!(
            connect_request(&u, &proxy("http://proxy:3128")),
            b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n"
        );
        let with_auth = connect_request(
            &url("https://h:8443/"),
            &proxy("http://Aladdin:open%20sesame@proxy:3128"),
        );
        assert_eq!(
            with_auth,
            b"CONNECT h:8443 HTTP/1.1\r\nHost: h:8443\r\n\
              Proxy-Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n\r\n"
        );
    }

    /// Replays a canned proxy answer and records what was written.
    struct Scripted {
        reply: &'static [u8],
        written: Vec<u8>,
    }

    impl Read for Scripted {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.reply.read(buf)
        }
    }

    impl Write for Scripted {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn tunnel(reply: &'static [u8]) -> (Result<(), HttpError>, Scripted) {
        let mut sock = Scripted {
            reply,
            written: Vec::new(),
        };
        let u = url("https://api.example.com/x?secret=1");
        let result = open_tunnel(&mut sock, &u, &proxy("http://proxy:3128"));
        (result, sock)
    }

    #[test]
    fn tunnel_opens_on_a_2xx_and_leaves_later_bytes_unread() {
        let (result, sock) = tunnel(b"HTTP/1.1 200 Connection established\r\n\r\nTLS");
        result.unwrap();
        assert_eq!(sock.reply, b"TLS");
        assert!(sock
            .written
            .starts_with(b"CONNECT api.example.com:443 HTTP/1.1\r\n"));
        let written = String::from_utf8(sock.written).unwrap();
        assert!(
            !written.contains("secret"),
            "the proxy must not see the path"
        );
    }

    #[test]
    fn tunnel_refusals_are_proxy_errors() {
        let (result, _) = tunnel(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\n\r\nnope");
        let msg = result.unwrap_err().to_string();
        assert_eq!(
            msg,
            "proxy error: the proxy refused CONNECT to api.example.com:443 with HTTP 403"
        );
        let (result, _) = tunnel(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
        let e = result.unwrap_err();
        assert!(e.to_string().contains("credentials"), "{e}");
        assert!(!e.is_transient());
        let (result, _) = tunnel(b"HTTP/1.1 500 Internal Server Error\r\n\r\n");
        let e = result.unwrap_err();
        assert!(matches!(e, HttpError::Proxy(_)) && !e.is_transient(), "{e}");
        let (result, _) = tunnel(b"");
        assert!(result.unwrap_err().is_transient());
    }

    #[test]
    fn percent_decoding() {
        assert_eq!(percent_decode("a%20b%2Fc%3a").as_deref(), Some("a b/c:"));
        assert_eq!(percent_decode("plain").as_deref(), Some("plain"));
        assert_eq!(percent_decode("%C3%A9").as_deref(), Some("é"));
        for bad in ["%", "%2", "%zz", "%+1", "%ff", "é%é1"] {
            assert_eq!(percent_decode(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_proxy_that_cannot_reach_the_host_is_a_transient_error() {
        for status in [502, 503, 504] {
            let reply: &'static [u8] = Box::leak(
                format!("HTTP/1.1 {status} Nope\r\n\r\n")
                    .into_bytes()
                    .into_boxed_slice(),
            );
            let e = tunnel(reply).0.unwrap_err();
            assert!(e.is_transient(), "{status}: {e}");
            assert_eq!(
                e.to_string(),
                HttpError::Network(format!(
                    "the proxy could not reach api.example.com:443 (HTTP {status} on CONNECT)"
                ))
                .to_string()
            );
        }
    }

    #[test]
    fn no_proxy_entries_may_carry_a_wildcard_prefix_or_a_port() {
        let config =
            |no_proxy| ProxyConfig::parse(Some("http://proxy:3128"), Some(no_proxy)).unwrap();
        let c = config("*.Example.com, internal.test:8443 , *.wild.test:443");
        for direct in [
            "example.com",
            "api.example.com",
            "internal.test",
            "a.internal.test",
            "x.wild.test",
        ] {
            assert!(c.for_host(direct).is_none(), "{direct}");
        }
        for proxied in ["notexample.com", "internal.test.evil.test", "other.test"] {
            assert!(c.for_host(proxied).is_some(), "{proxied}");
        }
        assert!(config("*:443").for_host("anything.test").is_none());
        assert!(config("*example.com").for_host("example.com").is_some());
        assert!(config("example.com:https")
            .for_host("example.com")
            .is_some());
    }

    fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<OsString> {
        move |name| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| OsString::from(v))
        }
    }

    fn proxy_host(pairs: &'static [(&'static str, &'static str)], host: &str) -> Option<String> {
        let config = ProxyConfig::from_lookup(env(pairs)).unwrap();
        config.for_host(host).map(|p| p.host.clone())
    }

    #[test]
    fn the_proxy_comes_from_https_proxy_in_either_case() {
        assert_eq!(proxy_host(&[], "h.test"), None);
        assert_eq!(
            proxy_host(&[("HTTPS_PROXY", "http://upper:1")], "h.test").as_deref(),
            Some("upper")
        );
        assert_eq!(
            proxy_host(&[("https_proxy", "http://lower:1")], "h.test").as_deref(),
            Some("lower")
        );
        let both = &[
            ("https_proxy", "http://lower:1"),
            ("HTTPS_PROXY", "http://upper:1"),
        ];
        assert_eq!(proxy_host(both, "h.test").as_deref(), Some("upper"));
        let empty_upper = &[("HTTPS_PROXY", ""), ("https_proxy", "http://lower:1")];
        assert_eq!(proxy_host(empty_upper, "h.test").as_deref(), Some("lower"));
    }

    #[test]
    fn other_proxy_variables_are_ignored() {
        let others = &[
            ("HTTP_PROXY", "http://plain:1"),
            ("http_proxy", "http://plain:1"),
            ("ALL_PROXY", "http://all:1"),
            ("all_proxy", "http://all:1"),
        ];
        assert_eq!(proxy_host(others, "h.test"), None);
    }

    #[test]
    fn the_bypass_list_comes_from_no_proxy_in_either_case() {
        let upper = &[("HTTPS_PROXY", "http://p:1"), ("NO_PROXY", "a.test")];
        assert_eq!(proxy_host(upper, "a.test"), None);
        assert_eq!(proxy_host(upper, "b.test").as_deref(), Some("p"));
        let lower = &[("HTTPS_PROXY", "http://p:1"), ("no_proxy", "a.test")];
        assert_eq!(proxy_host(lower, "a.test"), None);
        let both = &[
            ("HTTPS_PROXY", "http://p:1"),
            ("no_proxy", "a.test"),
            ("NO_PROXY", "b.test"),
        ];
        assert_eq!(proxy_host(both, "b.test"), None);
        assert_eq!(proxy_host(both, "a.test").as_deref(), Some("p"));
        let empty_upper = &[
            ("HTTPS_PROXY", "http://p:1"),
            ("NO_PROXY", ""),
            ("no_proxy", "a.test"),
        ];
        assert_eq!(proxy_host(empty_upper, "a.test"), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_proxy_variable_that_is_not_utf8_is_an_error_without_its_value() {
        use std::os::unix::ffi::OsStringExt;
        for name in ["HTTPS_PROXY", "NO_PROXY"] {
            let lookup = |asked: &str| {
                (asked == name).then(|| OsString::from_vec(b"http://hunter2\xff@p:1".to_vec()))
            };
            let e = ProxyConfig::from_lookup(lookup).unwrap_err();
            assert_eq!(
                e.to_string(),
                HttpError::Proxy(format!("environment variable {name} is not UTF-8")).to_string()
            );
        }
    }

    #[test]
    fn a_bad_proxy_url_from_the_environment_is_an_error() {
        let e = ProxyConfig::from_lookup(env(&[("HTTPS_PROXY", "socks5://p:1")])).unwrap_err();
        assert!(matches!(e, HttpError::Proxy(_)), "{e:?}");
    }

    #[test]
    fn the_production_transport_has_the_default_limits_and_the_proxy_from_the_environment() {
        let t = TlsTransport::from_lookup(env(&[
            ("HTTPS_PROXY", "http://proxy.test:3128"),
            ("NO_PROXY", "direct.test"),
        ]))
        .unwrap();
        assert_eq!(t.limits(), (Timeouts::default(), http1::MAX_BODY_BYTES));
        assert_eq!(http1::MAX_BODY_BYTES, 64 * 1024 * 1024);
        assert_eq!(t.proxy_for("api.test"), Some(("proxy.test", 3128)));
        assert_eq!(t.proxy_for("direct.test"), None);
        let secs = Duration::from_secs;
        let defaults = Timeouts::default();
        assert_eq!(
            (defaults.connect, defaults.io, defaults.total),
            (secs(10), secs(30), secs(60))
        );
        let none = TlsTransport::from_lookup(env(&[])).unwrap();
        assert_eq!(none.proxy_for("api.test"), None);
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn budget_is_the_shorter_of_the_limit_and_the_time_left() {
        let now = Instant::now();
        assert_eq!(budget(now + secs(60), secs(30), now).unwrap(), secs(30));
        assert_eq!(budget(now + secs(7), secs(30), now).unwrap(), secs(7));
        assert_eq!(budget(now + secs(30), secs(30), now).unwrap(), secs(30));
        let nearly = budget(now + Duration::from_nanos(1), secs(30), now).unwrap();
        assert_eq!(nearly, Duration::from_nanos(1));
    }

    #[test]
    fn budget_is_a_timeout_once_the_deadline_has_passed() {
        let now = Instant::now();
        for deadline in [now, now - Duration::from_millis(1)] {
            let e = budget(deadline, secs(30), now).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        }
    }

    /// Stands in for a socket: records the timeout set before each call.
    #[derive(Default)]
    struct Recorder {
        log: std::cell::RefCell<Vec<(&'static str, Duration)>>,
    }

    impl Recorder {
        fn note(&self, what: &'static str, d: Duration) {
            self.log.borrow_mut().push((what, d));
        }
    }

    impl SocketTimeouts for Recorder {
        fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
            self.note("read timeout", timeout.expect("a timeout must be set"));
            Ok(())
        }

        fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
            self.note("write timeout", timeout.expect("a timeout must be set"));
            Ok(())
        }
    }

    impl Read for Recorder {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            self.note("read", Duration::ZERO);
            Ok(0)
        }
    }

    impl Write for Recorder {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.note("write", Duration::ZERO);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn timed(io: Duration, total: Duration) -> Timed<Recorder> {
        Timed {
            stream: Recorder::default(),
            io,
            deadline: Instant::now() + total,
        }
    }

    #[test]
    fn each_read_and_write_sets_the_io_timeout_first() {
        let mut t = timed(secs(5), secs(3600));
        assert_eq!(t.read(&mut [0u8; 4]).unwrap(), 0);
        t.write_all(b"abc").unwrap();
        assert_eq!(
            *t.stream.log.borrow(),
            [
                ("read timeout", secs(5)),
                ("read", Duration::ZERO),
                ("write timeout", secs(5)),
                ("write", Duration::ZERO),
            ]
        );
    }

    #[test]
    fn the_total_deadline_shortens_the_socket_timeout() {
        let mut t = timed(secs(3600), secs(50));
        assert_eq!(t.read(&mut [0u8; 4]).unwrap(), 0);
        t.write_all(b"abc").unwrap();
        let log = t.stream.log.borrow();
        for (what, at) in [("read timeout", 0), ("write timeout", 2)] {
            let (name, d) = log[at];
            assert_eq!(name, what);
            assert!(d <= secs(50) && d > secs(40), "{what}: {d:?}");
        }
    }

    #[test]
    fn nothing_is_read_or_written_after_the_total_deadline() {
        let mut t = timed(secs(5), Duration::ZERO);
        let e = t.read(&mut [0u8; 4]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        let e = t.write(b"abc").unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(t.stream.log.borrow().is_empty());
        assert!(HttpError::from_io(&e).is_transient());
    }

    fn addrs(n: u8) -> Vec<SocketAddr> {
        (1..=n)
            .map(|i| SocketAddr::from(([192, 0, 2, i], 443)))
            .collect()
    }

    #[test]
    fn connect_tries_each_address_with_the_connect_timeout() {
        let mut tried = Vec::new();
        let deadline = Instant::now() + secs(3600);
        let got = connect_any(addrs(3), secs(10), deadline, |addr, wait| {
            tried.push((*addr, wait));
            if tried.len() < 2 {
                Err(io::Error::from(io::ErrorKind::ConnectionRefused))
            } else {
                Ok(tried.len())
            }
        });
        assert_eq!(got, Ok(2));
        let all = addrs(3);
        assert_eq!(tried, [(all[0], secs(10)), (all[1], secs(10))]);
    }

    #[test]
    fn the_total_deadline_shortens_a_connect_attempt() {
        let mut waits = Vec::new();
        let deadline = Instant::now() + secs(4);
        let got = connect_any(addrs(1), secs(10), deadline, |_, wait| {
            waits.push(wait);
            Ok(())
        });
        assert_eq!(got, Ok(()));
        assert!(waits[0] <= secs(4) && waits[0] > secs(3), "{waits:?}");
    }

    #[test]
    fn connect_reports_the_last_failure() {
        let far = Instant::now() + secs(3600);
        let refused = connect_any(addrs(2), secs(10), far, |_, _| {
            Err::<(), _>(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"))
        });
        assert_eq!(refused, Err("refused".to_string()));
        let timed_out = connect_any(addrs(2), secs(10), far, |_, _| {
            Err::<(), _>(io::Error::from(io::ErrorKind::TimedOut))
        });
        assert_eq!(timed_out, Err("timed out".to_string()));
    }

    #[test]
    fn connect_does_not_try_an_address_after_the_deadline() {
        let mut calls = 0;
        let got = connect_any(addrs(2), secs(10), Instant::now(), |_, _| {
            calls += 1;
            Ok(())
        });
        assert_eq!(got, Err("no address to try".to_string()));
        assert_eq!(calls, 0);
        let none = connect_any(Vec::new(), secs(10), Instant::now() + secs(60), |_, _| {
            Ok(())
        });
        assert_eq!(none, Err("no address to try".to_string()));
    }

    /// What one dialed connection saw: the CONNECT head, if the far end
    /// played a proxy, and the request head that arrived inside TLS.
    type Seen = (Vec<u8>, Vec<u8>);

    /// Hands out in-memory pipes. The far end plays the API server, or, when
    /// `proxy_replies` is set, a proxy that answers CONNECT with the next
    /// reply and then passes the TLS server through.
    struct PipeDialer {
        proxy_replies: Option<std::sync::Mutex<Vec<&'static [u8]>>>,
        response: &'static [u8],
        dialed: std::sync::Mutex<Vec<(String, u16, Timeouts)>>,
        servers: std::sync::Mutex<Vec<JoinHandle<Seen>>>,
    }

    impl PipeDialer {
        fn new(proxy_replies: Option<Vec<&'static [u8]>>, response: &'static [u8]) -> Self {
            Self {
                proxy_replies: proxy_replies.map(std::sync::Mutex::new),
                response,
                dialed: Default::default(),
                servers: Default::default(),
            }
        }

        fn dialed(&self) -> Vec<(String, u16)> {
            let dialed = self.dialed.lock().unwrap();
            dialed.iter().map(|(h, p, _)| (h.clone(), *p)).collect()
        }

        fn seen(&self) -> Vec<Seen> {
            let handles = std::mem::take(&mut *self.servers.lock().unwrap());
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        }
    }

    impl Dialer for PipeDialer {
        type Stream = Pipe;

        fn dial(&self, host: &str, port: u16, timeouts: Timeouts) -> Result<Pipe, HttpError> {
            let mut dialed = self.dialed.lock().unwrap();
            dialed.push((host.to_string(), port, timeouts));
            let reply = self
                .proxy_replies
                .as_ref()
                .map(|replies| replies.lock().unwrap().remove(0));
            let response = self.response;
            let (client_end, mut server_end) = pipe();
            let handle = std::thread::spawn(move || {
                let mut head = Vec::new();
                if let Some(reply) = reply {
                    let mut buf = [0u8; 1024];
                    while !head.ends_with(b"\r\n\r\n") {
                        match server_end.read(&mut buf) {
                            Ok(0) | Err(_) => return (head, Vec::new()),
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                        if head.len() >= 8 && !head.starts_with(b"CONNECT ") {
                            return (head, Vec::new());
                        }
                    }
                    let _ = server_end.write_all(reply);
                    if !reply.starts_with(b"HTTP/1.1 200") {
                        return (head, Vec::new());
                    }
                }
                (head, serve_tls(server_end, response, true))
            });
            self.servers.lock().unwrap().push(handle);
            Ok(client_end)
        }
    }

    const TUNNEL_OK: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";

    fn transport(
        proxy: ProxyConfig,
        max_body: usize,
        dialer: PipeDialer,
    ) -> TlsTransport<PipeDialer> {
        TlsTransport {
            config: client_config(test_roots()).unwrap(),
            proxy,
            timeouts: Timeouts::default(),
            max_body,
            dialer,
        }
    }

    fn api_request() -> Request {
        Request::get("https://api.test.invalid/v1/tags?folder=Shared")
    }

    #[test]
    fn send_without_a_proxy_dials_the_host_in_the_url() {
        let t = transport(ProxyConfig::default(), 1000, PipeDialer::new(None, OK));
        let resp = t.send(&api_request()).unwrap();
        assert_eq!((resp.status, resp.body.as_slice()), (200, &b"hello"[..]));
        assert_eq!(t.dialer.dialed(), [(HOST.to_string(), 443)]);
        assert_eq!(t.dialer.dialed.lock().unwrap()[0].2, Timeouts::default());
        let seen = t.dialer.seen();
        assert!(seen[0].0.is_empty());
        assert!(seen[0]
            .1
            .starts_with(b"GET /v1/tags?folder=Shared HTTP/1.1\r\n"));
    }

    #[test]
    fn send_with_a_proxy_dials_the_proxy_and_tunnels_tls_through_it() {
        let proxy = ProxyConfig::parse(Some("http://proxy.test:3128"), None).unwrap();
        let t = transport(proxy, 1000, PipeDialer::new(Some(vec![TUNNEL_OK]), OK));
        let resp = t.send(&api_request()).unwrap();
        assert_eq!(resp.body, b"hello");
        assert_eq!(t.dialer.dialed(), [("proxy.test".to_string(), 3128)]);
        let seen = t.dialer.seen();
        assert_eq!(
            seen[0].0,
            b"CONNECT api.test.invalid:443 HTTP/1.1\r\nHost: api.test.invalid:443\r\n\r\n"
        );
        assert!(seen[0]
            .1
            .starts_with(b"GET /v1/tags?folder=Shared HTTP/1.1\r\n"));
    }

    #[test]
    fn send_skips_the_proxy_for_a_no_proxy_host() {
        let proxy =
            ProxyConfig::parse(Some("http://proxy.test:3128"), Some("test.invalid")).unwrap();
        let t = transport(proxy, 1000, PipeDialer::new(None, OK));
        t.send(&api_request()).unwrap();
        assert_eq!(t.dialer.dialed(), [(HOST.to_string(), 443)]);
        t.dialer.seen();
    }

    #[test]
    fn send_applies_the_body_cap() {
        let t = transport(ProxyConfig::default(), 4, PipeDialer::new(None, OK));
        match t.send(&api_request()) {
            Err(HttpError::TooLarge { limit: 4 }) => {}
            other => panic!("expected TooLarge, got {other:?}"),
        }
        t.dialer.seen();
    }

    #[test]
    fn send_refused_by_the_proxy_never_starts_tls() {
        let refuse: &[u8] = b"HTTP/1.1 403 Forbidden\r\n\r\n";
        let proxy = ProxyConfig::parse(Some("http://proxy.test:3128"), None).unwrap();
        let t = transport(proxy, 1000, PipeDialer::new(Some(vec![refuse]), OK));
        let e = t.send(&api_request()).unwrap_err();
        assert!(matches!(e, HttpError::Proxy(_)), "{e:?}");
        assert!(t.dialer.seen()[0].1.is_empty());
    }

    struct NoWait(std::cell::Cell<usize>);

    impl crate::retry::RetryEnv for NoWait {
        fn sleep(&self, _: Duration) {
            self.0.set(self.0.get() + 1);
        }

        fn unix_now(&self) -> u64 {
            0
        }

        fn notice(&self, _: &str) {}
    }

    #[test]
    fn a_proxy_502_on_connect_is_retried_by_the_retry_layer() {
        use crate::retry::{RetryPolicy, RetryTransport};
        let unreachable: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\n\r\n";
        let busy: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\n\r\n";
        let proxy = ProxyConfig::parse(Some("http://proxy.test:3128"), None).unwrap();
        let dialer = PipeDialer::new(Some(vec![unreachable, busy, TUNNEL_OK]), OK);
        let retry = RetryTransport::with(
            transport(proxy, 1000, dialer),
            RetryPolicy::default(),
            Box::new(NoWait(Default::default())),
        );
        let resp = retry.send(&api_request()).unwrap();
        assert_eq!(resp.body, b"hello");
        assert_eq!(retry.inner().dialer.dialed().len(), 3);
        retry.inner().dialer.seen();
    }
}
