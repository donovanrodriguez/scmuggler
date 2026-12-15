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
            !c.detail.is_empty()
                && path
                    .strip_prefix(api.base_url)
                    .and_then(|rest| {
                        rest.strip_prefix(match c.detail_path {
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

    impl FakeTransport {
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
            if let Some(c) = snippet_listing(req) {
                self.snippet_requests.borrow_mut().push(req.clone());
                // The answers are queued per collection, and a snippet is
                // asked for many collections, so the first answer queued
                // for this collection is the one taken.
                let mut queue = self.snippet_responses.borrow_mut();
                let at = queue.iter().position(|(name, _)| *name == Some(c.name));
                let queued = at.and_then(|at| queue.remove(at)).map(|(_, answer)| answer);
                return queued.unwrap_or_else(|| empty_answer(c.answer));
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
                return queued.unwrap_or_else(|| match (req.method, c.answer) {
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
