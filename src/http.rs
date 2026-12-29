//! Minimal HTTP abstraction. Everything that talks to the network goes through
//! `Transport`, so tests can substitute a fake. The real transport is
//! `reqwest_transport::ReqwestTransport`, wrapped in `retry::RetryTransport`.

use crate::json::Value;
use crate::text::printable;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Put => "PUT",
            Method::Patch => "PATCH",
            Method::Delete => "DELETE",
        }
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: Method,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Whether sending this request twice is harmless, so the retry layer may
    /// repeat it. True for GET; a POST, PUT, or DELETE must opt in with
    /// `retry_safe()`.
    pub retry_safe: bool,
}

impl Request {
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: Method::Get,
            url: url.into(),
            headers: Vec::new(),
            body: Vec::new(),
            retry_safe: true,
        }
    }

    pub fn post(url: impl Into<String>) -> Self {
        Self {
            method: Method::Post,
            retry_safe: false,
            ..Self::get(url)
        }
    }

    pub fn put(url: impl Into<String>) -> Self {
        Self {
            method: Method::Put,
            ..Self::post(url)
        }
    }

    pub fn patch(url: impl Into<String>) -> Self {
        Self {
            method: Method::Patch,
            ..Self::post(url)
        }
    }

    pub fn delete(url: impl Into<String>) -> Self {
        Self {
            method: Method::Delete,
            ..Self::post(url)
        }
    }

    pub fn retry_safe(mut self) -> Self {
        self.retry_safe = true;
        self
    }

    pub fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }

    pub fn form(mut self, fields: &[(&str, &str)]) -> Self {
        self.body = encode_pairs(fields).into_bytes();
        self.header("Content-Type", "application/x-www-form-urlencoded")
    }

    pub fn json(mut self, body: &Value) -> Self {
        self.body = body.to_string().into_bytes();
        self.header("Content-Type", "application/json")
    }

    /// Sets a body of another kind than JSON.
    pub fn body(mut self, kind: String, body: Vec<u8>) -> Self {
        self.body = body;
        self.header("Content-Type", kind)
    }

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
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    /// First value of a header, matched without regard to case.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// Body as text for use in error messages: truncated, and escaped with
    /// `text::printable` because it ends up on the terminal.
    #[cfg(test)]
    pub fn body_snippet(&self) -> String {
        self.body_snippet_hiding(&[])
    }

    /// `body_snippet` with every value of `hidden` replaced by `HIDDEN`
    /// before the text is cut, so a credential the server echoes back
    /// never reaches an error message.
    pub fn body_snippet_hiding(&self, hidden: &[String]) -> String {
        const MAX: usize = 300;
        let text = hide_values(&String::from_utf8_lossy(&self.body), hidden);
        let text = crate::snapshot::masked_text(&text);
        match text.char_indices().nth(MAX) {
            Some((i, _)) => format!("{}...", printable(&text[..i])),
            None => printable(&text),
        }
    }
}

#[derive(Debug)]
pub enum HttpError {
    /// The exchange failed in a way that may pass on its own: DNS, connect,
    /// timeout, or a connection that closed early. The retry layer repeats
    /// these.
    Network(String),
    /// The TLS handshake or record layer failed, including a certificate
    /// that does not verify.
    Tls(String),
    /// The server sent something that is not a valid HTTP response.
    Protocol(String),
    /// A 3xx answer. Redirects are never followed.
    Redirect {
        status: u16,
        location: Option<String>,
    },
    TooLarge {
        limit: usize,
    },
    /// The URL or a header cannot be sent. Nothing reached the network.
    InvalidRequest(String),
    Proxy(String),
}

impl HttpError {
    pub fn is_transient(&self) -> bool {
        matches!(self, HttpError::Network(_))
    }

    pub fn closed_early() -> Self {
        HttpError::Network("the connection closed before the response was complete".into())
    }
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpError::Network(msg) => write!(f, "network error: {msg}"),
            HttpError::Tls(msg) => write!(f, "TLS error: {msg}"),
            HttpError::Protocol(msg) => write!(f, "malformed HTTP response: {msg}"),
            HttpError::Redirect { status, location } => {
                write!(f, "server answered HTTP {status}, a redirect")?;
                if let Some(location) = location {
                    write!(f, " to {location}")?;
                }
                f.write_str("; redirects are not followed")
            }
            HttpError::TooLarge { limit } => {
                write!(f, "response body is larger than the {limit} byte limit")
            }
            HttpError::InvalidRequest(msg) => write!(f, "cannot send request: {msg}"),
            HttpError::Proxy(msg) => write!(f, "proxy error: {msg}"),
        }
    }
}

impl std::error::Error for HttpError {}

pub trait Transport {
    fn send(&self, req: &Request) -> Result<Response, HttpError>;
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

/// What a credential is replaced with in server text.
pub const HIDDEN: &str = "<hidden>";

/// What the whole server text is replaced with when it echoes a credential
/// in a form `hide_values` cannot cut out.
pub const HIDDEN_ANSWER: &str = "<server answer hidden: it echoed a credential>";

/// `text` with every non-empty value of `hidden` replaced by `HIDDEN`, the
/// longest first, so a value that holds another is hidden whole. Each value
/// is also looked for in the forms a server uses to echo it: escaped in a
/// JSON string, and percent-encoded with upper- or lower-case hex. When the
/// text still holds a value once decoded (`echoed_once_decoded`), compared in any
/// letter case, the whole text is `HIDDEN_ANSWER`.
pub fn hide_values(text: &str, hidden: &[String]) -> String {
    let mut values: Vec<String> = hidden
        .iter()
        .filter(|v| !v.is_empty())
        .flat_map(|v| echoed_forms(v))
        .collect();
    values.sort();
    values.dedup();
    values.sort_by_key(|v| std::cmp::Reverse(v.len()));
    let mut out = text.to_string();
    for value in values {
        if out.contains(value.as_str()) {
            out = out.replace(value.as_str(), HIDDEN);
        }
    }
    // A server may quote a value cut short (seen live for a passphrase
    // over the length limit): the start of a longer value is hidden with
    // as much of the value as follows it.
    for value in hidden.iter().filter(|v| v.chars().count() >= 12) {
        let head: String = value.chars().take(8).collect();
        if !out.contains(head.as_str()) {
            continue;
        }
        // Built in one pass, so the cost does not grow with the square of
        // a text that repeats the start of a value.
        let mut built = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(at) = rest.find(head.as_str()) {
            let run: usize = rest[at..]
                .chars()
                .zip(value.chars())
                .take_while(|(a, b)| a == b)
                .map(|(a, _)| a.len_utf8())
                .sum();
            built.push_str(&rest[..at]);
            built.push_str(HIDDEN);
            rest = &rest[at + run..];
        }
        built.push_str(rest);
        out = built;
    }
    let lowered: Vec<String> = hidden
        .iter()
        .filter(|v| !v.is_empty())
        .map(|v| v.to_lowercase())
        .collect();
    match echoed_once_decoded(&out, &lowered) {
        true => HIDDEN_ANSWER.to_string(),
        false => out,
    }
}

/// True when `text`, in lower case as it is or after one of three rounds of
/// decoding, holds one of `lowered`. A round decodes `%XX` escapes, HTML
/// character references (`html_unescape`), and the JSON escapes `\uXXXX`
/// and `\/`. It stops at the first match, so no more than two decoded
/// copies of the text are held at once.
fn echoed_once_decoded(text: &str, lowered: &[String]) -> bool {
    if lowered.is_empty() {
        return false;
    }
    let holds = |form: &str| lowered.iter().any(|v| form.contains(v.as_str()));
    let mut current = text.to_lowercase();
    if holds(&current) {
        return true;
    }
    for _ in 0..3 {
        if !current.contains(['%', '&', '\\']) {
            return false;
        }
        let next = json_unescape(&html_unescape(&percent_unescape(&current))).to_lowercase();
        if next == current {
            return false;
        }
        if holds(&next) {
            return true;
        }
        current = next;
    }
    false
}

fn percent_unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The named references `html_unescape` decodes: the five of XML and the
/// HTML5 names of ASCII punctuation a server may write for a credential.
const HTML_NAMES: &[(&str, char)] = &[
    ("amp", '&'),
    ("lt", '<'),
    ("gt", '>'),
    ("quot", '"'),
    ("apos", '\''),
    ("sol", '/'),
    ("plus", '+'),
    ("equals", '='),
    ("colon", ':'),
    ("num", '#'),
    ("percnt", '%'),
    ("quest", '?'),
    ("commat", '@'),
    ("period", '.'),
    ("lowbar", '_'),
    ("hyphen", '-'),
    ("dollar", '$'),
    ("excl", '!'),
    ("lpar", '('),
    ("rpar", ')'),
    ("lsqb", '['),
    ("rsqb", ']'),
    ("lcub", '{'),
    ("rcub", '}'),
    ("tab", '\t'),
    ("newline", '\n'),
    ("comma", ','),
    ("semi", ';'),
    ("ast", '*'),
    ("midast", '*'),
    ("bsol", '\\'),
    ("verbar", '|'),
    ("vert", '|'),
    ("verticalline", '|'),
    ("hat", '^'),
    ("grave", '`'),
    ("diacriticalgrave", '`'),
    ("underbar", '_'),
    ("lbrack", '['),
    ("rbrack", ']'),
    ("lbrace", '{'),
    ("rbrace", '}'),
];

/// The character and the length of the reference at the start of `rest`,
/// which begins with `&`. A named reference ends within 32 bytes; a numeric
/// one may have any number of leading zeros, then at most 8 digits.
fn html_reference(rest: &str) -> Option<(char, usize)> {
    let bytes = rest.as_bytes();
    if bytes.get(1) == Some(&b'#') {
        let hex = matches!(bytes.get(2), Some(b'x' | b'X'));
        let mut i = if hex { 3 } else { 2 };
        while bytes.get(i) == Some(&b'0') {
            i += 1;
        }
        let start = i;
        while i < bytes.len()
            && i - start <= 8
            && (bytes[i] as char).is_digit(if hex { 16 } else { 10 })
        {
            i += 1;
        }
        if bytes.get(i) != Some(&b';') || i - start > 8 || (i == start && bytes[start - 1] != b'0')
        {
            return None;
        }
        let digits = &rest[start..i];
        let value = match digits.is_empty() {
            true => 0,
            false => u32::from_str_radix(digits, if hex { 16 } else { 10 }).ok()?,
        };
        return char::from_u32(value).map(|c| (c, i + 1));
    }
    let end = rest.as_bytes()[..rest.len().min(32)]
        .iter()
        .position(|&b| b == b';')?;
    let name = rest.get(1..end)?.to_ascii_lowercase();
    HTML_NAMES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, c)| (*c, end + 1))
}

fn html_unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        match html_reference(rest) {
            Some((c, len)) => {
                out.push(c);
                rest = &rest[len..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn json_unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find('\\') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let unicode = rest
            .get(2..6)
            .filter(|_| rest[1..].starts_with('u'))
            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
            .and_then(char::from_u32);
        match (rest.as_bytes().get(1), unicode) {
            (_, Some(c)) => {
                out.push(c);
                rest = &rest[6..];
            }
            (Some(b'/'), _) => {
                out.push('/');
                rest = &rest[2..];
            }
            _ => {
                out.push('\\');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn echoed_forms(value: &str) -> Vec<String> {
    let json = value.replace('\\', "\\\\").replace('"', "\\\"");
    let json_slash = json.replace('/', "\\/");
    let upper = percent_encode(value);
    let lower = lower_hex_escapes(&upper);
    let mut out = vec![value.to_string(), json, json_slash, upper, lower];
    out.sort();
    out.dedup();
    out
}

fn lower_hex_escapes(encoded: &str) -> String {
    let mut out = String::with_capacity(encoded.len());
    let mut rest = encoded;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        let escape = rest.get(i..i + 3).unwrap_or(&rest[i..]);
        out.push_str(&escape.to_ascii_lowercase());
        rest = &rest[i + escape.len()..];
    }
    out.push_str(rest);
    out
}

/// The credentials an `Authorization` header value carries: the token of
/// `Bearer`, and the base64 text and the decoded `user:password` of
/// `Basic`, with the password alone.
pub fn credentials_of(authorization: &str) -> Vec<String> {
    let value = authorization.trim();
    let Some((scheme, rest)) = value.split_once(' ') else {
        return vec![value.to_string()];
    };
    let rest = rest.trim().to_string();
    let mut out = vec![rest.clone()];
    if scheme.eq_ignore_ascii_case("basic") {
        if let Some(decoded) = base64_decode(&rest).and_then(|b| String::from_utf8(b).ok()) {
            if let Some((_, password)) = decoded.split_once(':') {
                out.push(password.to_string());
            }
            out.push(decoded);
        }
    }
    out
}

/// Decodes standard base64 with padding; `None` for anything else.
pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let value = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (i, chunk) in bytes.chunks(4).enumerate() {
        let last = i + 1 == bytes.len() / 4;
        let pad = chunk.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0u32;
        for &c in &chunk[..4 - pad] {
            n = (n << 6) | value(c)?;
        }
        n <<= 6 * pad as u32;
        let decoded = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&decoded[..3 - pad]);
    }
    Some(out)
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
    ///
    /// Requests to a tenant-level API (the host and path prefix of an entry
    /// of `scope::TENANT_APIS` other than the setup API, so also Device
    /// Security and the posture checks on the config API's host) have a
    /// queue and a request list of their own, so a test of the folder
    /// config does not have to queue answers for them. With nothing queued,
    /// a GET to such a host is answered with HTTP 404, which is what a
    /// tenant without that product is taken to send, and any other request
    /// to it panics.
    ///
    /// Requests for a collection of `client::SHAPED_PATHS` (roadmap item
    /// 19) are kept apart in the same way: they have their own queue and
    /// request list, so a test of the standard collections queues nothing
    /// for them. With nothing queued, a GET of such a path gets the empty
    /// answer of its shape, and any other request to it panics. An answer
    /// queued with `respond_shaped_for` names its collection, and a request
    /// for another collection that takes it panics.
    #[derive(Clone, Default)]
    pub struct FakeTransport {
        responses: Rc<RefCell<VecDeque<Result<Response, HttpError>>>>,
        requests: Rc<RefCell<Vec<Request>>>,
        shaped_responses: Rc<RefCell<VecDeque<ShapedAnswer>>>,
        shaped_requests: Rc<RefCell<Vec<Request>>>,
        catalog_responses: Rc<RefCell<VecDeque<Result<Response, HttpError>>>>,
        catalog_requests: Rc<RefCell<Vec<Request>>>,
        catalog_size: Rc<std::cell::Cell<usize>>,
        not_served: Rc<RefCell<Vec<&'static str>>>,
        service_requests: Rc<RefCell<Vec<Request>>>,
        tenant_responses: Rc<RefCell<VecDeque<Result<Response, HttpError>>>>,
        tenant_requests: Rc<RefCell<Vec<Request>>>,
        setup_responses: Rc<RefCell<VecDeque<Result<Response, HttpError>>>>,
        setup_requests: Rc<RefCell<Vec<Request>>>,
        snippet_responses: Rc<RefCell<VecDeque<ShapedAnswer>>>,
        snippet_requests: Rc<RefCell<Vec<Request>>>,
        api_responses: Rc<RefCell<ApiAnswers>>,
        api_requests: Rc<RefCell<Vec<(&'static str, Request)>>>,
        detail_responses: Rc<RefCell<ApiAnswers>>,
        detail_requests: Rc<RefCell<Vec<Request>>>,
        session_responses: Rc<RefCell<ApiAnswers>>,
        session_requests: Rc<RefCell<Vec<Request>>>,
        subscription_responses: Rc<RefCell<VecDeque<Result<Response, HttpError>>>>,
        subscription_requests: Rc<RefCell<Vec<Request>>>,
        all_requests: Rc<RefCell<Vec<Request>>>,
    }

    /// The queued answers of each tenant-level API other than AIRS and the
    /// setup API, by API name.
    type ApiAnswers =
        std::collections::BTreeMap<&'static str, VecDeque<Result<Response, HttpError>>>;

    /// A queued answer for a shaped collection, and the collection it was
    /// queued for when the test said so.
    type ShapedAnswer = (Option<&'static str>, Result<Response, HttpError>);

    const CONFIG_API: &str = "https://api.strata.paloaltonetworks.com";

    /// The tenant-level API whose host and path prefix a URL is under,
    /// other than the setup API, which has a queue of its own.
    fn tenant_api(url: &str) -> Option<&'static str> {
        crate::scope::TENANT_APIS
            .iter()
            .filter(|a| a.name != crate::scope::SETUP.name)
            .find(|a| {
                let path = url.split('?').next().unwrap_or_default();
                path.strip_prefix(a.base_url)
                    .and_then(|rest| rest.strip_prefix(a.prefix))
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            })
            .map(|a| a.name)
    }

    /// The API of item 26 or later whose collection `req` reads an object
    /// of by id for its details (`TenantCollection::detail`). The setup
    /// API has a queue of its own.
    fn detail_read(req: &Request) -> Option<&'static str> {
        let path = req.url.split('?').next().unwrap_or_default();
        let api = crate::scope::api(tenant_api(&req.url)?)?;
        let by_id = api.collections.iter().any(|c| {
            !c.detail.keys.is_empty()
                && path
                    .strip_prefix(api.base_url)
                    .and_then(|rest| {
                        rest.strip_prefix(match c.detail.path {
                            "" => c.list_path,
                            path => path,
                        })
                    })
                    .and_then(|rest| rest.strip_prefix('/'))
                    .is_some_and(|id| !id.is_empty() && !id.contains('/'))
        });
        (req.method == Method::Get && by_id).then_some(api.name)
    }

    /// The API whose session call `req` is (`TenantApi::session_path`).
    fn session_call(req: &Request) -> Option<&'static str> {
        let path = req.url.split('?').next().unwrap_or_default();
        crate::scope::TENANT_APIS
            .iter()
            .find(|a| {
                req.method == Method::Get
                    && a.session_path
                        .is_some_and(|session| path.strip_prefix(a.base_url) == Some(session))
            })
            .map(|a| a.name)
    }

    /// The answer to a request of a tenant-level API with nothing queued.
    fn not_found(req: &Request) -> Result<Response, HttpError> {
        match req.method {
            Method::Get => Ok(Response {
                status: 404,
                headers: Vec::new(),
                body: b"\"not found\"".to_vec(),
            }),
            _ => panic!("unexpected request: {:?} {}", req.method, req.url),
        }
    }

    /// True for a request of the setup API (`scope::SETUP`, roadmap item
    /// 20) that a test of the folder config does not queue: everything
    /// under the list path of one of its collections, except the folders
    /// listing itself, which every pull starts with.
    fn is_setup(req: &Request) -> bool {
        let path = req.url.split('?').next().unwrap_or_default();
        let Some(path) = path.strip_prefix(CONFIG_API) else {
            return false;
        };
        let listing = req.method == Method::Get && path == crate::client::FOLDERS_PATH;
        !listing
            && crate::scope::SETUP.collections.iter().any(|c| {
                path.strip_prefix(c.list_path)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            })
    }

    /// The collection a list request with a `snippet` query asks for,
    /// unless it is a rulebase: the tests of snippet rules queue those
    /// answers themselves.
    fn snippet_listing(req: &Request) -> Option<&'static crate::client::Collection> {
        let (path, query) = req.url.split_once('?')?;
        let path = path.strip_prefix(CONFIG_API)?;
        if req.method != Method::Get || !query.split('&').any(|p| p.starts_with("snippet=")) {
            return None;
        }
        crate::client::all_collections().find(|c| c.path == path && c.rulebase().is_none())
    }

    fn empty_answer(answer: crate::client::Answer) -> Result<Response, HttpError> {
        let body: &[u8] = match answer {
            crate::client::Answer::Paged => {
                b"{\"data\": [], \"limit\": 200, \"offset\": 0, \"total\": 0}"
            }
            crate::client::Answer::Bare => b"[]",
            crate::client::Answer::Object => b"{}",
        };
        Ok(Response {
            status: 200,
            headers: Vec::new(),
            body: body.to_vec(),
        })
    }

    /// The shaped collection a URL asks for: its path, with or without an
    /// id behind it.
    fn shaped(url: &str) -> Option<&'static crate::client::Collection> {
        let path = url.split('?').next().unwrap_or_default();
        let path = path.strip_prefix("https://api.strata.paloaltonetworks.com")?;
        crate::client::SHAPED_PATHS.iter().find(|c| {
            path.strip_prefix(c.path)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
    }

    /// True for a folder listing of a collection that has a predefined
    /// catalog (`Collection::catalog`). Such a collection is read by
    /// default, after every other one, so its listings have a queue of
    /// their own and are empty when nothing is queued.
    fn catalog_listing(req: &Request) -> bool {
        let Some((path, query)) = req.url.split_once('?') else {
            return false;
        };
        let Some(path) = path.strip_prefix(CONFIG_API) else {
            return false;
        };
        req.method == Method::Get
            && query.split('&').any(|p| p.starts_with("folder="))
            && crate::client::ON_REQUEST_PATHS
                .iter()
                .any(|c| c.list.catalog.is_some() && c.path == path)
    }

    /// True for the request that asks how large a predefined catalog is:
    /// the listing of the snippet that holds it.
    fn catalog_size_request(req: &Request) -> bool {
        let Some((path, query)) = req.url.split_once('?') else {
            return false;
        };
        let Some(path) = path.strip_prefix(CONFIG_API) else {
            return false;
        };
        req.method == Method::Get
            && crate::client::ON_REQUEST_PATHS.iter().any(|c| {
                c.path == path
                    && c.list
                        .catalog
                        .is_some_and(|s| query.split('&').any(|p| p == format!("snippet={s}")))
            })
    }

    /// The collection a request asks about when it asks whether the tenant
    /// serves it at all (`ScmClient::serves`): one item, of no folder or
    /// snippet, of a collection that may not be served.
    fn service_request(req: &Request) -> Option<&'static crate::client::Collection> {
        let (path, query) = req.url.split_once('?')?;
        let path = path.strip_prefix(CONFIG_API)?;
        (req.method == Method::Get && query == "limit=1&offset=0")
            .then(|| crate::client::all_collections().find(|c| c.list.unserved && c.path == path))
            .flatten()
    }

    impl FakeTransport {
        /// Makes the tenant answer the path of `collection` like a path
        /// that does not exist.
        pub fn does_not_serve(&self, collection: &'static str) -> &Self {
            self.not_served.borrow_mut().push(collection);
            self
        }

        /// The requests that asked whether a collection is served.
        pub fn service_requests(&self) -> Vec<Request> {
            self.service_requests.borrow().clone()
        }

        /// Queues an answer for the next folder listing of a collection
        /// with a predefined catalog (`applications`).
        pub fn respond_catalog(&self, status: u16, body: &str) -> &Self {
            self.catalog_responses.borrow_mut().push_back(Ok(Response {
                status,
                headers: Vec::new(),
                body: body.as_bytes().to_vec(),
            }));
            self
        }

        /// Sets how many entries the predefined catalog has (0 when this
        /// is never called, so a folder is then listed from its start).
        pub fn catalog_of(&self, entries: usize) -> &Self {
            self.catalog_size.set(entries);
            self
        }

        /// The folder listings of collections with a predefined catalog.
        pub fn catalog_requests(&self) -> Vec<Request> {
            self.catalog_requests.borrow().clone()
        }

        /// Queues an answer for the next request for a shaped collection.
        pub fn respond_shaped(&self, status: u16, body: &str) -> &Self {
            self.queue_shaped(None, status, body)
        }

        /// As `respond_shaped`, for a request for the collection
        /// `collection`. The transport panics when the answer is taken by a
        /// request for another collection, so a test that queues one answer
        /// per collection cannot hand an answer to the wrong one.
        pub fn respond_shaped_for(
            &self,
            collection: &'static str,
            status: u16,
            body: &str,
        ) -> &Self {
            self.queue_shaped(Some(collection), status, body)
        }

        fn queue_shaped(&self, collection: Option<&'static str>, status: u16, body: &str) -> &Self {
            let response = Response {
                status,
                headers: Vec::new(),
                body: body.as_bytes().to_vec(),
            };
            self.shaped_responses
                .borrow_mut()
                .push_back((collection, Ok(response)));
            self
        }

        pub fn fail_shaped(&self, msg: &str) -> &Self {
            self.shaped_responses
                .borrow_mut()
                .push_back((None, Err(HttpError::Network(msg.to_string()))));
            self
        }

        /// The requests sent for shaped collections.
        pub fn shaped_requests(&self) -> Vec<Request> {
            self.shaped_requests.borrow().clone()
        }

        pub fn respond(&self, status: u16, body: &str) -> &Self {
            self.respond_bytes(status, body.as_bytes())
        }

        pub fn respond_bytes(&self, status: u16, body: &[u8]) -> &Self {
            self.respond_with_headers(status, &[], body)
        }

        pub fn respond_with_headers(
            &self,
            status: u16,
            headers: &[(&str, &str)],
            body: &[u8],
        ) -> &Self {
            self.responses.borrow_mut().push_back(Ok(Response {
                status,
                headers: headers
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                body: body.to_vec(),
            }));
            self
        }

        pub fn fail(&self, msg: &str) -> &Self {
            self.fail_with(HttpError::Network(msg.to_string()))
        }

        pub fn fail_with(&self, e: HttpError) -> &Self {
            self.responses.borrow_mut().push_back(Err(e));
            self
        }

        /// Queues an answer for the next request to a tenant-level API.
        pub fn respond_tenant(&self, status: u16, body: &str) -> &Self {
            self.tenant_responses.borrow_mut().push_back(Ok(Response {
                status,
                headers: Vec::new(),
                body: body.as_bytes().to_vec(),
            }));
            self
        }

        pub fn fail_tenant(&self, msg: &str) -> &Self {
            self.tenant_responses
                .borrow_mut()
                .push_back(Err(HttpError::Network(msg.to_string())));
            self
        }

        /// Queues an answer for the next request of the setup API that is
        /// not the folders listing. With nothing queued, a list request
        /// gets an empty list and a GET by id an empty object.
        pub fn respond_setup(&self, status: u16, body: &str) -> &Self {
            self.setup_responses.borrow_mut().push_back(Ok(Response {
                status,
                headers: Vec::new(),
                body: body.as_bytes().to_vec(),
            }));
            self
        }

        /// The requests of the setup API, without the folders listings.
        pub fn setup_requests(&self) -> Vec<Request> {
            self.setup_requests.borrow().clone()
        }

        /// Queues an answer for the next list request of `collection` with
        /// a `snippet` query. Only a collection that is no rulebase has
        /// this queue; with nothing queued the answer is an empty one. The
        /// transport panics when a request for another collection takes it.
        pub fn respond_snippet(&self, collection: &'static str, status: u16, body: &str) -> &Self {
            let response = Response {
                status,
                headers: Vec::new(),
                body: body.as_bytes().to_vec(),
            };
            self.snippet_responses
                .borrow_mut()
                .push_back((Some(collection), Ok(response)));
            self
        }

        /// The list requests with a `snippet` query for collections that
        /// are no rulebase.
        pub fn snippet_requests(&self) -> Vec<Request> {
            self.snippet_requests.borrow().clone()
        }

        /// The requests sent to the token host and the SCM config API.
        pub fn requests(&self) -> Vec<Request> {
            self.requests.borrow().clone()
        }

        /// The requests sent to the AIRS API.
        pub fn tenant_requests(&self) -> Vec<Request> {
            self.tenant_requests.borrow().clone()
        }

        /// Queues an answer for the next request to the tenant-level API
        /// called `api` (one of item 26; AIRS uses `respond_tenant`).
        pub fn respond_api(&self, api: &'static str, status: u16, body: &str) -> &Self {
            self.respond_api_with(api, status, &[], body)
        }

        /// As `respond_api`, with response headers.
        pub fn respond_api_with(
            &self,
            api: &'static str,
            status: u16,
            headers: &[(&str, &str)],
            body: &str,
        ) -> &Self {
            assert!(
                crate::scope::api(api).is_some() && api != "airs" && api != "setup",
                "no queue for {api}"
            );
            self.api_responses
                .borrow_mut()
                .entry(api)
                .or_default()
                .push_back(Ok(Response {
                    status,
                    headers: headers
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .collect(),
                    body: body.as_bytes().to_vec(),
                }));
            self
        }

        /// Queues a network failure for the next request to `api`.
        pub fn fail_api(&self, api: &'static str, msg: &str) -> &Self {
            self.api_responses
                .borrow_mut()
                .entry(api)
                .or_default()
                .push_back(Err(HttpError::Network(msg.to_string())));
            self
        }

        /// Queues an answer to the subscription's instance listing. With
        /// nothing queued it is answered with HTTP 404, so a pull does not
        /// know which products the tenant has and asks every API.
        pub fn respond_subscription(&self, status: u16, body: &str) -> &Self {
            self.subscription_responses
                .borrow_mut()
                .push_back(Ok(Response {
                    status,
                    headers: Vec::new(),
                    body: body.as_bytes().to_vec(),
                }));
            self
        }

        /// The requests to the subscription API, in order.
        pub fn subscription_requests(&self) -> Vec<Request> {
            self.subscription_requests.borrow().clone()
        }

        /// Queues an answer for the next session call of `api` (the
        /// profile call of Prisma SD-WAN). With nothing queued such a call
        /// is answered with HTTP 200 and `{}`, and it never takes an answer
        /// queued with `respond_api`.
        pub fn respond_session(&self, api: &'static str, status: u16, body: &str) -> &Self {
            self.session_responses
                .borrow_mut()
                .entry(api)
                .or_default()
                .push_back(Ok(Response {
                    status,
                    headers: Vec::new(),
                    body: body.as_bytes().to_vec(),
                }));
            self
        }

        /// Queues an answer for the next read by id of an object of `api`
        /// whose collection takes details from that answer
        /// (`TenantCollection::detail`). With nothing queued such a read is
        /// answered with HTTP 200 and `{}`, and it never takes an answer
        /// queued with `respond_api`.
        pub fn respond_detail(&self, api: &'static str, status: u16, body: &str) -> &Self {
            self.detail_responses
                .borrow_mut()
                .entry(api)
                .or_default()
                .push_back(Ok(Response {
                    status,
                    headers: Vec::new(),
                    body: body.as_bytes().to_vec(),
                }));
            self
        }

        /// The reads by id that `respond_detail` answers.
        pub fn detail_requests(&self) -> Vec<Request> {
            self.detail_requests.borrow().clone()
        }

        /// The session calls that were sent.
        pub fn session_requests(&self) -> Vec<Request> {
            self.session_requests.borrow().clone()
        }

        /// The requests sent to the tenant-level API called `api`.
        pub fn api_requests(&self, api: &str) -> Vec<Request> {
            let requests = self.api_requests.borrow();
            let mine = requests.iter().filter(|(name, _)| *name == api);
            mine.map(|(_, req)| req.clone()).collect()
        }

        /// Every request in the order it was sent.
        pub fn all_requests(&self) -> Vec<Request> {
            self.all_requests.borrow().clone()
        }
    }

    impl Transport for FakeTransport {
        fn send(&self, req: &Request) -> Result<Response, HttpError> {
            self.all_requests.borrow_mut().push(req.clone());
            let subscription = format!(
                "{}{}",
                crate::client::SUBSCRIPTION_BASE,
                crate::client::SUBSCRIPTION_INSTANCES
            );
            if req.url.split('?').next() == Some(subscription.as_str()) {
                self.subscription_requests.borrow_mut().push(req.clone());
                let queued = self.subscription_responses.borrow_mut().pop_front();
                return queued.unwrap_or_else(|| not_found(req));
            }
            if let Some(api) = session_call(req) {
                self.session_requests.borrow_mut().push(req.clone());
                let queued = self
                    .session_responses
                    .borrow_mut()
                    .get_mut(api)
                    .and_then(VecDeque::pop_front);
                return queued.unwrap_or_else(|| {
                    Ok(Response {
                        status: 200,
                        headers: Vec::new(),
                        body: b"{}".to_vec(),
                    })
                });
            }
            if let Some(text) = crate::scope::fixtures::download_at(&req.method, &req.url) {
                self.detail_requests.borrow_mut().push(req.clone());
                return Ok(Response {
                    status: 200,
                    headers: Vec::new(),
                    body: text.as_bytes().to_vec(),
                });
            }
            if let Some(api) = detail_read(req) {
                self.detail_requests.borrow_mut().push(req.clone());
                let queued = self
                    .detail_responses
                    .borrow_mut()
                    .get_mut(api)
                    .and_then(VecDeque::pop_front);
                // With nothing queued the answer is the detail fixture of
                // the collection, so no test reads an answer it did not
                // choose without one being written down.
                return queued.unwrap_or_else(|| {
                    let path = req.url.split('?').next().unwrap_or_default();
                    let base = crate::scope::api(api).map_or("", |a| a.base_url);
                    let path = path.strip_prefix(base).unwrap_or(path);
                    let body = crate::scope::fixtures::detail_at(api, path).unwrap_or_else(|| {
                        panic!(
                            "no detail answer queued and no detail fixture for {}",
                            req.url
                        )
                    });
                    Ok(Response {
                        status: 200,
                        headers: Vec::new(),
                        body: body.as_bytes().to_vec(),
                    })
                });
            }
            match tenant_api(&req.url) {
                Some("airs") => {
                    self.tenant_requests.borrow_mut().push(req.clone());
                    let queued = self.tenant_responses.borrow_mut().pop_front();
                    return queued.unwrap_or_else(|| not_found(req));
                }
                Some(api) => {
                    self.api_requests.borrow_mut().push((api, req.clone()));
                    let queued = self
                        .api_responses
                        .borrow_mut()
                        .get_mut(api)
                        .and_then(VecDeque::pop_front);
                    return queued.unwrap_or_else(|| not_found(req));
                }
                None => {}
            }
            if is_setup(req) {
                self.setup_requests.borrow_mut().push(req.clone());
                let queued = self.setup_responses.borrow_mut().pop_front();
                let by_id = !crate::scope::SETUP.collections.iter().any(|c| {
                    req.url.split('?').next() == Some(&format!("{CONFIG_API}{}", c.list_path))
                });
                return queued.unwrap_or_else(|| match (req.method, by_id) {
                    (Method::Get, false) => empty_answer(crate::client::Answer::Paged),
                    // The answer by id of a folder has `description` and
                    // `labels` always (seen live), and an answer without
                    // any detail key is no answer the client takes.
                    (Method::Get, true) => Ok(Response {
                        status: 200,
                        headers: Vec::new(),
                        body: br#"{"description": "", "labels": []}"#.to_vec(),
                    }),
                    _ => panic!("unexpected request: {:?} {}", req.method, req.url),
                });
            }
            if let Some(c) = service_request(req) {
                self.service_requests.borrow_mut().push(req.clone());
                let (status, body) = match self.not_served.borrow().contains(&c.name) {
                    true => (404, r#"{"statusCode": 404, "error": "Not Found"}"#),
                    false => (200, r#"{"data": [], "limit": 1, "offset": 0, "total": 0}"#),
                };
                return Ok(Response {
                    status,
                    headers: Vec::new(),
                    body: body.as_bytes().to_vec(),
                });
            }
            if catalog_size_request(req) {
                return Ok(Response {
                    status: 200,
                    headers: Vec::new(),
                    body: format!(
                        "{{\"data\": [], \"limit\": 1, \"offset\": 0, \"total\": {}}}",
                        self.catalog_size.get()
                    )
                    .into_bytes(),
                });
            }
            if let Some(c) = snippet_listing(req) {
                self.snippet_requests.borrow_mut().push(req.clone());
                // The answers are queued per collection, and a snippet is
                // asked for many collections, so the first answer queued
                // for this collection is the one taken.
                let mut queue = self.snippet_responses.borrow_mut();
                let at = queue.iter().position(|(name, _)| *name == Some(c.name));
                let queued = at.and_then(|at| queue.remove(at)).map(|(_, answer)| answer);
                return queued.unwrap_or_else(|| empty_answer(c.list.answer));
            }
            if catalog_listing(req) {
                self.catalog_requests.borrow_mut().push(req.clone());
                let queued = self.catalog_responses.borrow_mut().pop_front();
                return queued.unwrap_or_else(|| empty_answer(crate::client::Answer::Paged));
            }
            if let Some(c) = shaped(&req.url) {
                self.shaped_requests.borrow_mut().push(req.clone());
                let queued = self.shaped_responses.borrow_mut().pop_front();
                if let Some((Some(expected), _)) = &queued {
                    assert_eq!(
                        *expected, c.name,
                        "the answer queued for {expected} was taken by {:?} {}",
                        req.method, req.url
                    );
                }
                let queued = queued.map(|(_, answer)| answer);
                return queued.unwrap_or_else(|| match (req.method, c.list.answer) {
                    (Method::Get, crate::client::Answer::Paged) => Ok(Response {
                        status: 200,
                        headers: Vec::new(),
                        body: b"{\"data\": [], \"limit\": 200, \"offset\": 0, \"total\": 0}"
                            .to_vec(),
                    }),
                    (Method::Get, crate::client::Answer::Bare) => Ok(Response {
                        status: 200,
                        headers: Vec::new(),
                        body: b"[]".to_vec(),
                    }),
                    (Method::Get, crate::client::Answer::Object) => Ok(Response {
                        status: 200,
                        headers: Vec::new(),
                        body: b"{}".to_vec(),
                    }),
                    _ => panic!("unexpected request: {:?} {}", req.method, req.url),
                });
            }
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
    fn a_value_is_hidden_raw_json_escaped_and_percent_encoded_in_either_case() {
        let hidden = vec![r#"a/b+c="d"#.to_string()];
        for text in [
            r#"x a/b+c="d y"#,
            r#"x a\/b+c=\"d y"#,
            r#"x a/b+c=\"d y"#,
            "x a%2Fb%2Bc%3D%22d y",
            "x a%2fb%2bc%3d%22d y",
        ] {
            assert_eq!(
                hide_values(text, &hidden),
                format!("x {HIDDEN} y"),
                "{text}"
            );
        }
    }

    #[test]
    fn a_value_echoed_in_a_decoded_form_hides_the_whole_text() {
        let hidden = vec!["k?>?w+/=".to_string()];
        for text in [
            "x k?&gt;?w+/= y",
            "x k?&#x3E;?w&#43;&#x2F;= y",
            "x k%253F%253E%253Fw%252B%252F%253D y",
            r"x k?\u003e?w\u002B\/= y",
            "x K?>?W+/= y",
        ] {
            assert_eq!(hide_values(text, &hidden), HIDDEN_ANSWER, "{text}");
        }
        assert_eq!(hide_values("x k?>?w y", &hidden), "x k?>?w y");
    }

    #[test]
    #[should_panic(expected = "the answer queued for bgp-routing was taken by")]
    fn a_shaped_answer_taken_for_another_collection_panics() {
        let t = fake::FakeTransport::default();
        t.respond_shaped_for("bgp-routing", 200, "{}");
        let url =
            "https://api.strata.paloaltonetworks.com/config/device/v1/tcp-settings?folder=All";
        let _ = t.send(&Request::get(url));
    }

    #[test]
    fn a_shaped_answer_is_given_to_the_collection_it_was_queued_for() {
        let t = fake::FakeTransport::default();
        t.respond_shaped_for("bgp-routing", 200, r#"{"x": 1}"#);
        let url = "https://api.strata.paloaltonetworks.com/config/deployment/v1/bgp-routing";
        let answer = t.send(&Request::get(url)).unwrap();
        assert_eq!(answer.body, br#"{"x": 1}"#);
    }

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
    fn only_get_is_retry_safe_by_default() {
        assert!(Request::get("https://x").retry_safe);
        assert!(!Request::post("https://x").retry_safe);
        assert!(!Request::put("https://x").retry_safe);
        assert!(!Request::delete("https://x").retry_safe);
        let body = crate::json::json!({"a": 1});
        assert!(!Request::post("https://x").json(&body).retry_safe);
        assert!(!Request::put("https://x").json(&body).retry_safe);
        assert!(!Request::post("https://x").form(&[("a", "b")]).retry_safe);
        assert!(Request::post("https://x").retry_safe().retry_safe);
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
    fn constructors_set_the_method_and_its_name() {
        let cases = [
            (Request::get("https://x"), Method::Get, "GET"),
            (Request::post("https://x"), Method::Post, "POST"),
            (Request::put("https://x"), Method::Put, "PUT"),
            (Request::patch("https://x"), Method::Patch, "PATCH"),
            (Request::delete("https://x"), Method::Delete, "DELETE"),
        ];
        for (req, method, name) in cases {
            assert_eq!(req.method, method);
            assert_eq!(req.method.as_str(), name);
            assert_eq!(req.method.to_string(), name);
            assert!(req.body.is_empty() && req.headers.is_empty());
        }
    }

    #[test]
    fn json_sets_compact_body_and_content_type() {
        let body = crate::json::json!({"name": "a", "folder": "Shared"});
        let req = Request::post("https://x").json(&body);
        assert_eq!(req.body, br#"{"folder":"Shared","name":"a"}"#);
        assert_eq!(req.header_value("content-type"), Some("application/json"));
    }

    #[test]
    fn base64_round_trips_and_credentials_are_found_in_both_schemes() {
        for input in ["", "a", "ab", "abc", "svc@1.example:s3cret"] {
            let encoded = base64_encode(input.as_bytes());
            assert_eq!(base64_decode(&encoded).unwrap(), input.as_bytes());
        }
        assert_eq!(base64_decode("abc"), None);
        assert_eq!(base64_decode("a=bc"), None);
        assert_eq!(credentials_of("Bearer tok-1"), vec!["tok-1"]);
        let basic = basic_auth("id", "pw");
        let found = credentials_of(&basic);
        assert!(found.contains(&"pw".to_string()) && found.contains(&"id:pw".to_string()));
        assert!(found.contains(&basic.trim_start_matches("Basic ").to_string()));
        let resp = Response {
            status: 400,
            headers: Vec::new(),
            body: b"echo: Bearer tok-1 and tok-12".to_vec(),
        };
        let hidden = ["tok-1".to_string(), "tok-12".to_string()];
        assert_eq!(
            resp.body_snippet_hiding(&hidden),
            "echo: Bearer <hidden> and <hidden>"
        );
    }

    #[test]
    fn body_snippet_truncates_long_bodies() {
        let resp = Response {
            status: 500,
            headers: Vec::new(),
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
            headers: Vec::new(),
            body: "bad\u{1b}[2K\r\ngateway\u{202e}\u{9b}".as_bytes().to_vec(),
        };
        assert_eq!(
            resp.body_snippet(),
            r"bad\u{1b}[2K\u{d}\u{a}gateway\u{202e}\u{9b}"
        );
        let long = Response {
            status: 500,
            headers: Vec::new(),
            body: "\u{1b}".repeat(301).into_bytes(),
        };
        let s = long.body_snippet();
        assert_eq!(s, format!("{}...", r"\u{1b}".repeat(300)));
    }
}

#[cfg(test)]
mod fix34c_bug {
    use super::*;

    /// `html_unescape` (one round of `decoded_forms`) looks for the `;` of
    /// a character reference with `rest.find(';')` over the whole rest of
    /// the text and only then checks that it is within ten bytes, so a
    /// text with many `&` and no `;` near them costs time quadratic in its
    /// length. `hide_values` runs it on every response body the trace sees
    /// (`without_credentials`, at every level, also when nothing is
    /// hidden) and on the whole body of every error answer
    /// (`body_snippet_hiding`), before the 300 characters are cut. Measured
    /// in a debug build: 800 KB of `a&` takes about 6 s and 1.6 MB about
    /// 23 s, where 1.6 MB of `ab` takes 12 ms. A listing whose items hold
    /// URLs with query strings (`&` and no `;`) is such a body.
    #[test]
    fn fix34c_hiding_a_body_with_many_ampersands_stays_linear() {
        let body = "a&".repeat(400_000);
        let hidden = vec!["a-token-that-is-not-there".to_string()];
        let started = std::time::Instant::now();
        let shown = hide_values(&body, &hidden);
        let took = started.elapsed();
        assert_eq!(shown.len(), body.len());
        assert!(
            took < std::time::Duration::from_secs(2),
            "hiding credentials in 800 KB of `a&` took {took:?}"
        );
    }
}

/// Security review of the third fix pass of item 34 (fix34c-sec). Each
/// test fails as long as the finding it names stands.
#[cfg(test)]
mod fix34csec {
    use super::*;

    /// `html_unescape` looks for the `;` of each `&` with `rest.find(';')`,
    /// which scans to the end of the text when no `;` follows, and only
    /// then checks that it is within 10 bytes. A text of many `&` and no
    /// `;` takes time that grows with the square of its length. Since this
    /// pass `hide_values` decodes every text it gets: the whole body of
    /// every error answer (`body_snippet_hiding` hides before it cuts to
    /// 300 characters, and a body may be 64 MiB), and, with `-vv`, the whole
    /// body of every answer (`trace::without_credentials` now calls it for
    /// each one) and every string of a parsed error answer. A server (or a
    /// proxy the environment names) that answers a 64 MiB body of `&`
    /// keeps the command busy for hours, and a large traced listing with
    /// many `&` (URLs with queries) and no `;` slows `-vv` down a lot.
    /// 400,000 bytes take seconds here; a linear scan takes milliseconds.
    #[test]
    fn fix34csec_decoding_a_text_of_many_ampersands_takes_linear_time() {
        let text = "&".repeat(400_000);
        let hidden = vec!["a-token-value".to_string()];
        let started = std::time::Instant::now();
        let shown = hide_values(&text, &hidden);
        let took = started.elapsed();
        assert_eq!(shown.len(), text.len());
        assert!(
            took < std::time::Duration::from_millis(1500),
            "hide_values took {took:?} for 400,000 `&`"
        );
    }

    /// `html_unescape` knows `&gt;`, `&lt;`, `&amp;`, `&quot;`, and numeric
    /// references. PHP's `htmlentities($s, ENT_QUOTES | ENT_HTML5)` writes
    /// `/` as `&sol;`, `+` as `&plus;`, and `=` as `&equals;`, the three
    /// characters of base64 that are no letter or digit, so an error page
    /// that echoes the Basic credential this way keeps most of it readable:
    /// the run up to the first `/` is printed in `AuthError`. The same holds
    /// for a numeric reference with more than 7 digits (`&#x000002F;` is 11
    /// bytes to its `;`, past the 10 `html_unescape` takes).
    #[test]
    fn fix34csec_a_credential_echoed_with_html5_named_references_is_hidden() {
        let hidden = vec!["c3ZjQDEuZXhhbXBsZTprPz4/d35+fg==".to_string()];
        let mut leaked = Vec::new();
        for text in [
            "<pre>Authorization: Basic c3ZjQDEuZXhhbXBsZTprPz4&sol;d35&plus;fg&equals;&equals;</pre>",
            "<pre>Authorization: Basic c3ZjQDEuZXhhbXBsZTprPz4&#x0000002F;d35&#x0000002B;fg&#x0000003D;&#x0000003D;</pre>",
        ] {
            let shown = hide_values(text, &hidden);
            if shown.contains("c3ZjQDEuZXhhbXBsZTprPz4") {
                leaked.push(shown);
            }
        }
        assert!(
            leaked.is_empty(),
            "the credential reached the text: {leaked:?}"
        );
    }
}

/// Bug review of the fourth fix pass of item 34 (fix34d-bug).
#[cfg(test)]
mod fix34d_bug {
    use super::*;

    /// Informational. `HTML_NAMES` says it holds "the HTML5 names of ASCII
    /// punctuation a server may write for a credential", but of those names
    /// it lacks `&comma;`, `&semi;`, `&ast;` (and `&midast;`), `&bsol;`,
    /// `&verbar;` (and `&vert;`), `&Hat;`, `&grave;`, `&lbrack;`,
    /// `&rbrack;`, `&lbrace;`, and `&rbrace;`. A credential with one of
    /// these characters, echoed in that form, keeps the rest readable. A
    /// Basic header (base64) never holds them; a client secret or token
    /// of another alphabet may.
    #[test]
    fn fix34d_every_html5_name_of_ascii_punctuation_is_decoded() {
        let cases = [
            ("&comma;", ','),
            ("&semi;", ';'),
            ("&ast;", '*'),
            ("&midast;", '*'),
            ("&bsol;", '\\'),
            ("&verbar;", '|'),
            ("&vert;", '|'),
            ("&Hat;", '^'),
            ("&grave;", '`'),
            ("&lbrack;", '['),
            ("&rbrack;", ']'),
            ("&lbrace;", '{'),
            ("&rbrace;", '}'),
        ];
        let missing: Vec<&str> = cases
            .iter()
            .filter(|(name, c)| html_unescape(name) != c.to_string())
            .map(|(name, _)| *name)
            .collect();
        assert!(missing.is_empty(), "not decoded: {missing:?}");
    }
}

/// Security review of the fourth fix pass of item 34 (fix34d-sec).
#[cfg(test)]
mod fix34dsec {
    use super::*;

    /// `HTML_NAMES` holds the HTML5 names of some ASCII punctuation, but not
    /// of all of it: `&ast;` (`*`), `&comma;` (`,`), `&semi;` (`;`),
    /// `&bsol;` (`\`), `&verbar;` and `&vert;` (`|`), `&Hat;` (`^`),
    /// `&grave;` (`` ` ``), and the aliases `&lbrace;`, `&rbrace;`,
    /// `&lbrack;`, `&rbrack;`, and `&midast;` are HTML5 references too. The
    /// Basic credential's base64 needs only `+`, `/`, and `=`, which are
    /// covered, but `credentials_of` also hides the decoded password (the
    /// client secret, whose alphabet is not known) alone. An error page
    /// that echoes a secret holding one of these characters through an
    /// HTML5 encoder keeps every run between them readable.
    #[test]
    fn fix34dsec_every_html5_name_of_ascii_punctuation_is_decoded() {
        let secret = "Ab3*xY9,qR7;mN2\\pL5|kJ8^hG4`fD6{sA1}zX0[cV3]bN";
        let hidden = vec![secret.to_string()];
        let echoed = "<pre>client_secret=Ab3&ast;xY9&comma;qR7&semi;mN2&bsol;pL5&verbar;\
                      kJ8&Hat;hG4&grave;fD6&lbrace;sA1&rbrace;zX0&lbrack;cV3&rbrack;bN</pre>";
        let shown = hide_values(echoed, &hidden);
        assert_eq!(
            shown, HIDDEN_ANSWER,
            "a secret echoed with HTML5 named references was printed: {shown}"
        );
    }
}

#[cfg(test)]
mod rev2s;
