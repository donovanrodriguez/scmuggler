//! Minimal HTTP abstraction. Everything that talks to the network goes through
//! `Transport`, so tests can substitute a fake. The reqwest-backed transport is
//! temporary; roadmap item 6 replaces it with an in-tree HTTP/1.1 client.

use crate::text::printable;
use std::fmt;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: Method,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: Method::Get,
            url: url.into(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    pub fn post(url: impl Into<String>) -> Self {
        Self {
            method: Method::Post,
            ..Self::get(url)
        }
    }

    pub fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }

    pub fn form(mut self, fields: &[(&str, &str)]) -> Self {
        self.body = encode_pairs(fields).into_bytes();
        self.header("Content-Type", "application/x-www-form-urlencoded")
    }

    #[cfg(test)]
    pub fn header_value(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Response {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// Body as text for use in error messages: truncated, and escaped with
    /// `text::printable` because it ends up on the terminal.
    pub fn body_snippet(&self) -> String {
        const MAX: usize = 300;
        let text = String::from_utf8_lossy(&self.body);
        match text.char_indices().nth(MAX) {
            Some((i, _)) => format!("{}...", printable(&text[..i])),
            None => printable(&text),
        }
    }
}

#[derive(Debug)]
pub enum HttpError {
    /// The request never produced a response: DNS, connect, TLS, timeout.
    Network(String),
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpError::Network(msg) => write!(f, "network error: {msg}"),
        }
    }
}

impl std::error::Error for HttpError {}

pub trait Transport {
    fn send(&self, req: &Request) -> Result<Response, HttpError>;
}

pub struct ReqwestTransport {
    http: reqwest::blocking::Client,
}

impl ReqwestTransport {
    pub fn new() -> Result<Self, HttpError> {
        let http = reqwest::blocking::Client::builder()
            .user_agent(concat!("scmuggler/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| HttpError::Network(e.to_string()))?;
        Ok(Self { http })
    }
}

impl Transport for ReqwestTransport {
    fn send(&self, req: &Request) -> Result<Response, HttpError> {
        let method = match req.method {
            Method::Get => reqwest::Method::GET,
            Method::Post => reqwest::Method::POST,
        };
        let mut builder = self.http.request(method, &req.url);
        for (k, v) in &req.headers {
            builder = builder.header(k, v);
        }
        let resp = builder
            .body(req.body.clone())
            .send()
            .map_err(|e| HttpError::Network(e.to_string()))?;
        let status = resp.status().as_u16();
        let body = resp
            .bytes()
            .map_err(|e| HttpError::Network(e.to_string()))?
            .to_vec();
        Ok(Response { status, body })
    }
}

/// Percent-encode for form bodies and query strings. Only RFC 3986 unreserved
/// characters pass through; everything else, including space, becomes %XX.
pub fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn encode_pairs(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

pub fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 0x3F) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

pub fn basic_auth(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64_encode(format!("{user}:{password}").as_bytes())
    )
}

#[cfg(test)]
pub mod fake {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    /// Returns queued responses in order and records every request sent.
    /// Clones share state, so a test can keep one handle and give another away.
    #[derive(Clone, Default)]
    pub struct FakeTransport {
        responses: Rc<RefCell<VecDeque<Result<Response, HttpError>>>>,
        requests: Rc<RefCell<Vec<Request>>>,
    }

    impl FakeTransport {
        pub fn respond(&self, status: u16, body: &str) -> &Self {
            self.respond_bytes(status, body.as_bytes())
        }

        pub fn respond_bytes(&self, status: u16, body: &[u8]) -> &Self {
            self.responses.borrow_mut().push_back(Ok(Response {
                status,
                body: body.to_vec(),
            }));
            self
        }

        pub fn fail(&self, msg: &str) -> &Self {
            self.responses
                .borrow_mut()
                .push_back(Err(HttpError::Network(msg.to_string())));
            self
        }

        pub fn requests(&self) -> Vec<Request> {
            self.requests.borrow().clone()
        }
    }

    impl Transport for FakeTransport {
        fn send(&self, req: &Request) -> Result<Response, HttpError> {
            self.requests.borrow_mut().push(req.clone());
            self.responses
                .borrow_mut()
                .pop_front()
                .unwrap_or_else(|| panic!("unexpected request: {:?} {}", req.method, req.url))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648_vectors() {
        let cases = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (input, expected) in cases {
            assert_eq!(base64_encode(input.as_bytes()), expected, "input {input:?}");
        }
    }

    #[test]
    fn basic_auth_joins_user_and_password() {
        assert_eq!(
            basic_auth("Aladdin", "open sesame"),
            "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
    }

    #[test]
    fn percent_encode_keeps_unreserved_only() {
        assert_eq!(percent_encode("AZaz09-._~"), "AZaz09-._~");
        assert_eq!(percent_encode("tsg_id:123"), "tsg_id%3A123");
        assert_eq!(percent_encode("a b&c=d/é"), "a%20b%26c%3Dd%2F%C3%A9");
    }

    #[test]
    fn form_sets_body_and_content_type() {
        let req = Request::post("https://x")
            .form(&[("grant_type", "client_credentials"), ("scope", "tsg_id:1")]);
        assert_eq!(req.body, b"grant_type=client_credentials&scope=tsg_id%3A1");
        assert_eq!(
            req.header_value("content-type"),
            Some("application/x-www-form-urlencoded")
        );
    }

    #[test]
    fn body_snippet_truncates_long_bodies() {
        let resp = Response {
            status: 500,
            body: "x".repeat(1000).into_bytes(),
        };
        let s = resp.body_snippet();
        assert_eq!(s.len(), 303);
        assert!(s.ends_with("..."));
    }

    #[test]
    fn body_snippet_escapes_characters_unsafe_for_a_terminal() {
        let resp = Response {
            status: 500,
            body: "bad\u{1b}[2K\r\ngateway\u{202e}\u{9b}".as_bytes().to_vec(),
        };
        assert_eq!(
            resp.body_snippet(),
            r"bad\u{1b}[2K\u{d}\u{a}gateway\u{202e}\u{9b}"
        );
        let long = Response {
            status: 500,
            body: "\u{1b}".repeat(301).into_bytes(),
        };
        let s = long.body_snippet();
        assert_eq!(s, format!("{}...", r"\u{1b}".repeat(300)));
    }
}
