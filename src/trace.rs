//! `-v`, `-vv`, `-vvv`: a trace of every HTTP exchange, made to be handed
//! to someone else.
//!
//! `Traced` wraps the innermost transport, below the retry layer, so each
//! attempt is one record, and every worker thread of `ScmClient::prefetch`
//! writes to the same `Sink`. A record is one JSON object on one line. On
//! stderr each line starts with `trace: `; in a `--trace-file` it does not.
//!
//! Level 1 (`-v`) holds the sequence number, the time, the method, the URL
//! with its query, the status or the transport error, and whether the
//! request repeats the one before it. Level 2 (`-vv`) adds the names of the
//! request headers, three response headers, and the shape of each body (key
//! names, JSON types, array lengths). Level 3 (`-vvv`) writes the bodies
//! whole, except the values under keys that look like secrets.
//!
//! At every level a trace never holds a token or the value of an
//! `Authorization` header, and of the token exchange it holds only the
//! method, the host and path, and the status. The text of an error answer
//! is kept at every level, cut and with long digit runs, UUIDs, and email
//! addresses replaced.

use crate::error::{Context, Result};
use crate::http::{HttpError, Method, Request, Response, Transport};
use crate::json::{self, Value};
use crate::text::printable;
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// What every trace line on stderr starts with.
pub const PREFIX: &str = "trace: ";

/// The highest level; more `v`s mean the same.
pub const MAX_LEVEL: u8 = 3;

/// The level from which bodies are written whole.
pub const VALUES_LEVEL: u8 = 3;

/// How much of an error answer's text a record keeps, in characters.
const ERROR_TEXT_CHARS: usize = 2000;

/// What stands in a body of level 3 for a value under a key that looks
/// like a secret.
const HIDDEN: &str = "<hidden>";

/// A key whose name holds one of these, in any letter case, has its value
/// hidden in a body of level 3.
const SECRET_WORDS: [&str; 11] = [
    "secret",
    "password",
    "passphrase",
    "token",
    "key",
    "psk",
    "community",
    "credential",
    "serial",
    "pin",
    "authorization",
];

struct State {
    out: Option<Box<dyn Write + Send>>,
    seq: u64,
}

/// Where the records go. One sink is shared by every transport of a run.
pub struct Sink {
    started: Instant,
    level: u8,
    /// Put in front of each line (`PREFIX` on stderr, nothing in a file).
    prefix: &'static str,
    state: Mutex<State>,
}

static CURRENT: OnceLock<Arc<Sink>> = OnceLock::new();

/// Makes `sink` the trace of this process. Every transport that
/// `client::ScmClient::for_tenant` builds afterwards writes to it.
pub fn install(sink: Arc<Sink>) {
    let _ = CURRENT.set(sink);
}

/// The trace of this process, when `-v` was given.
pub fn current() -> Option<Arc<Sink>> {
    CURRENT.get().cloned()
}

impl Sink {
    /// A trace on stderr, each line behind `PREFIX`.
    pub fn stderr(level: u8) -> Arc<Sink> {
        Self::to(Box::new(std::io::stderr()), level, PREFIX)
    }

    /// A trace in a file, which is created or emptied. On Unix the file
    /// gets mode 600, also when it existed with another mode. A symbolic
    /// link at the path is refused, so a link someone else put there cannot
    /// point the trace at another file.
    pub fn create(path: &Path, level: u8) -> Result<Arc<Sink>> {
        let shown = printable(&path.display().to_string());
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                crate::error::bail!(
                    "--trace-file {shown}: the path is a symbolic link, which scmuggler does \
                     not write a trace through; name the file itself"
                );
            }
            if !meta.is_file() {
                crate::error::bail!("--trace-file {shown}: the path exists and is no regular file");
            }
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(path)
            .with_context(|| format!("--trace-file {shown}: cannot create the trace file"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("--trace-file {shown}: cannot make the file private"))?;
        }
        Ok(Self::to(Box::new(file), level, ""))
    }

    /// A sink that writes to `out`. A level outside 1 to `MAX_LEVEL` is
    /// taken as the nearest of them.
    pub fn to(out: Box<dyn Write + Send>, level: u8, prefix: &'static str) -> Arc<Sink> {
        Arc::new(Sink {
            started: Instant::now(),
            level: level.clamp(1, MAX_LEVEL),
            prefix,
            state: Mutex::new(State {
                out: Some(out),
                seq: 0,
            }),
        })
    }

    /// True while records are still written.
    #[cfg(test)]
    fn is_open(&self) -> bool {
        self.state.lock().is_ok_and(|state| state.out.is_some())
    }

    /// Writes one record. A record that cannot be written ends the trace
    /// with one warning; the command goes on as if there were none.
    fn write(&self, fields: Vec<(&'static str, Value)>) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if state.out.is_none() {
            return;
        }
        state.seq += 1;
        let mut line = format!("{}{{\"seq\":{}", self.prefix, state.seq);
        for (key, value) in fields {
            line.push_str(&format!(",{}:{value}", Value::from(key)));
        }
        line.push_str("}\n");
        let written = state
            .out
            .as_mut()
            .map(|out| out.write_all(line.as_bytes()).and_then(|()| out.flush()));
        if let Some(Err(e)) = written {
            state.out = None;
            // Stderr may be what failed, so this warning may be lost too.
            let _ = writeln!(
                std::io::stderr(),
                "warning: the trace could not be written ({e}); no more requests are traced, \
                 and the command goes on"
            );
        }
    }

    /// Records one exchange: `req`, what came back, when it was sent
    /// (since the trace began), how long it took, and whether it repeats
    /// the request before it.
    fn record(
        &self,
        req: &Request,
        result: &std::result::Result<Response, HttpError>,
        at: Duration,
        took: Duration,
        retry: bool,
    ) {
        let millis = |d: Duration| Value::from(u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let token = is_token_exchange(req);
        let url = match token {
            true => without_query(&req.url),
            false => printable(&req.url),
        };
        let mut fields: Vec<(&'static str, Value)> = vec![
            ("ms", millis(at)),
            ("took_ms", millis(took)),
            ("method", Value::from(req.method.as_str())),
            ("url", Value::from(url)),
        ];
        if token {
            fields.push(("token_exchange", Value::Bool(true)));
        }
        match result {
            Ok(resp) => fields.push(("status", Value::from(u64::from(resp.status)))),
            Err(e) => fields.push(("error", Value::from(printable(&e.to_string())))),
        }
        fields.push(("retry", Value::Bool(retry)));
        // Of the token exchange nothing else is written, at any level.
        if token {
            return self.write(fields);
        }
        if self.level >= 2 {
            let names = req
                .headers
                .iter()
                .map(|(name, _)| Value::from(name.as_str()));
            fields.push(("request_headers", Value::Array(names.collect())));
            let mut shown = json::Map::new();
            for (name, value) in &req.headers {
                if shows_value(name) {
                    shown.insert(name.to_ascii_lowercase(), Value::from(printable(value)));
                }
            }
            if !shown.is_empty() {
                fields.push(("request_header_values", Value::Object(shown)));
            }
            if !req.body.is_empty() {
                fields.push(self.body("request_shape", "request_body", &req.body));
            }
            if let Ok(resp) = result {
                let mut headers = json::Map::new();
                for name in ["content-type", "content-length", "retry-after"] {
                    if let Some(value) = resp.header(name) {
                        headers.insert(name.to_string(), Value::from(printable(value)));
                    }
                }
                fields.push(("response_headers", Value::Object(headers)));
                fields.push(("etag", Value::Bool(resp.header("etag").is_some())));
                fields.push(self.body("response_shape", "response_body", &resp.body));
            }
        }
        if let Ok(resp) = result {
            if resp.status >= 400 {
                fields.push(("error_text", Value::from(error_text(&resp.body))));
            }
        }
        self.write(fields);
    }

    /// A body as the trace holds it: its shape, or at level 3 the body with
    /// the values under secret-like keys hidden. A body that is no JSON is
    /// described by its length at either level.
    fn body(
        &self,
        shape_key: &'static str,
        value_key: &'static str,
        body: &[u8],
    ) -> (&'static str, Value) {
        match json::parse_bytes(body) {
            Ok(parsed) if self.level >= VALUES_LEVEL => (value_key, hidden(&parsed)),
            Ok(parsed) => (shape_key, Value::from(crate::probe::shape(&parsed))),
            Err(_) => (
                shape_key,
                Value::from(format!("(no JSON, {} bytes)", body.len())),
            ),
        }
    }
}

/// True for the request that trades the client secret for an access token:
/// the token URL, a Basic `Authorization`, or a form body.
fn is_token_exchange(req: &Request) -> bool {
    let header = |name: &str| {
        req.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    let basic = header("authorization").is_some_and(|v| {
        v.get(..6)
            .is_some_and(|start| start.eq_ignore_ascii_case("basic "))
    });
    let form = header("content-type").is_some_and(|v| v.contains("x-www-form-urlencoded"));
    without_query(&req.url) == crate::auth::TOKEN_URL || basic || form
}

/// `url` up to its query or fragment, escaped for a terminal.
fn without_query(url: &str) -> String {
    printable(url.split(['?', '#']).next().unwrap_or_default())
}

/// True for a request header whose value a trace holds: `Content-Type` and
/// the header that names the tenant's region.
fn shows_value(name: &str) -> bool {
    let region = crate::scope::TENANT_APIS
        .iter()
        .filter_map(|api| api.region_header)
        .any(|header| header.eq_ignore_ascii_case(name));
    region || name.eq_ignore_ascii_case("content-type")
}

/// `v` with `<hidden>` in place of every value under a key that looks like
/// a secret, at any depth.
fn hidden(v: &Value) -> Value {
    match v {
        Value::Array(members) => Value::Array(members.iter().map(hidden).collect()),
        Value::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(key, value)| {
                    let lower = key.to_lowercase();
                    match SECRET_WORDS.iter().any(|word| lower.contains(word)) {
                        true => (key.clone(), Value::from(HIDDEN)),
                        false => (key.clone(), hidden(value)),
                    }
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// The text of an error answer as a trace holds it: without email
/// addresses, UUIDs, and runs of eight or more digits (a server's error
/// text names tenants and objects by id), cut, and escaped.
fn error_text(body: &[u8]) -> String {
    let text = redact(&String::from_utf8_lossy(body));
    match text.char_indices().nth(ERROR_TEXT_CHARS) {
        Some((cut, _)) => format!("{}...", printable(&text[..cut])),
        None => printable(&text),
    }
}

/// `text` with `<email>`, `<uuid>`, and `<digits>` in place of every email
/// address, UUID, and run of eight or more digits.
pub fn redact(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let chars = without_emails(&chars);
    let chars = without_uuids(&chars);
    without_digit_runs(&chars).into_iter().collect()
}

fn without_emails(chars: &[char]) -> Vec<char> {
    let local = |c: char| c.is_alphanumeric() || "._%+-".contains(c);
    let domain = |c: char| c.is_alphanumeric() || ".-".contains(c);
    // The ranges of the addresses, each around one `@`.
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (at, _) in chars.iter().enumerate().filter(|(_, c)| **c == '@') {
        let mut start = at;
        while start > 0 && local(chars[start - 1]) {
            start -= 1;
        }
        let mut end = at + 1;
        while end < chars.len() && domain(chars[end]) {
            end += 1;
        }
        while end > at + 1 && ".-".contains(chars[end - 1]) {
            end -= 1;
        }
        let host = &chars[at + 1..end];
        let floor = ranges.last().map_or(0, |(_, last)| *last);
        if start < at && host.contains(&'.') && start >= floor {
            ranges.push((start, end));
        }
    }
    replace(chars, &ranges, "<email>")
}

fn without_uuids(chars: &[char]) -> Vec<char> {
    let is_uuid = |at: usize| {
        chars.len() >= at + 36
            && chars[at..at + 36].iter().enumerate().all(|(i, c)| match i {
                8 | 13 | 18 | 23 => *c == '-',
                _ => c.is_ascii_hexdigit(),
            })
    };
    let mut ranges = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        if is_uuid(at) {
            ranges.push((at, at + 36));
            at += 36;
        } else {
            at += 1;
        }
    }
    replace(chars, &ranges, "<uuid>")
}

fn without_digit_runs(chars: &[char]) -> Vec<char> {
    let mut ranges = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        let mut end = at;
        while end < chars.len() && chars[end].is_ascii_digit() {
            end += 1;
        }
        if end - at >= 8 {
            ranges.push((at, end));
        }
        at = end.max(at + 1);
    }
    replace(chars, &ranges, "<digits>")
}

/// `chars` with `with` in place of each of `ranges`, which are in order
/// and do not overlap.
fn replace(chars: &[char], ranges: &[(usize, usize)], with: &str) -> Vec<char> {
    let mut out = Vec::with_capacity(chars.len());
    let mut from = 0;
    for (start, end) in ranges {
        out.extend_from_slice(&chars[from..*start]);
        out.extend(with.chars());
        from = *end;
    }
    out.extend_from_slice(&chars[from..]);
    out
}

/// A transport that records each exchange of `inner` in a sink, when there
/// is one. What `inner` answers is passed on unchanged.
pub struct Traced<T> {
    inner: T,
    sink: Option<Arc<Sink>>,
    /// The request sent before, when it ended in a way the retry layer
    /// repeats (a transport error, HTTP 429, or a 5xx).
    failed: Mutex<Option<(Method, String)>>,
}

impl<T: Transport> Traced<T> {
    pub fn new(inner: T, sink: Option<Arc<Sink>>) -> Self {
        Self {
            inner,
            sink,
            failed: Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub fn inner(&self) -> &T {
        &self.inner
    }
}

impl<T: Transport> Transport for Traced<T> {
    fn send(&self, req: &Request) -> std::result::Result<Response, HttpError> {
        let Some(sink) = &self.sink else {
            return self.inner.send(req);
        };
        let at = sink.started.elapsed();
        let sent = Instant::now();
        let result = self.inner.send(req);
        // A retry is the same request right after one that failed. This
        // transport does not see the retry layer above it, so it tells by
        // what it sent last.
        let repeatable = match &result {
            Ok(resp) => resp.status == 429 || resp.status >= 500,
            Err(_) => true,
        };
        let retry = match self.failed.lock() {
            Ok(mut failed) => {
                let same = failed
                    .as_ref()
                    .is_some_and(|(method, url)| *method == req.method && *url == req.url);
                *failed = repeatable.then(|| (req.method, req.url.clone()));
                same
            }
            Err(_) => false,
        };
        sink.record(req, &result, at, sent.elapsed(), retry);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;
    use crate::retry::{RetryEnv, RetryPolicy, RetryTransport};
    use crate::scratch::Scratch;
    use std::cell::RefCell;
    use std::collections::VecDeque;

    /// The text of the fixtures' secrets, which no trace below level 3 may
    /// hold, and no trace at all under a key that looks like a secret.
    const SECRET: &str = "example-secret-value";

    /// A writer whose bytes a test reads back.
    #[derive(Clone, Default)]
    struct Shared(Arc<Mutex<Vec<u8>>>);

    impl Write for Shared {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Shared {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }

        fn records(&self) -> Vec<Value> {
            let text = self.text();
            assert!(text.is_empty() || text.ends_with('\n'), "{text}");
            text.lines().map(|l| json::parse(l).unwrap()).collect()
        }
    }

    /// Answers in order, like a server.
    struct Canned(RefCell<VecDeque<std::result::Result<Response, HttpError>>>);

    impl Canned {
        fn new(answers: Vec<std::result::Result<Response, HttpError>>) -> Self {
            Canned(RefCell::new(answers.into()))
        }
    }

    impl Transport for Canned {
        fn send(&self, _: &Request) -> std::result::Result<Response, HttpError> {
            self.0.borrow_mut().pop_front().expect("an answer")
        }
    }

    fn answer(status: u16, headers: &[(&str, &str)], body: &str) -> Response {
        Response {
            status,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn traced(
        level: u8,
        answers: Vec<std::result::Result<Response, HttpError>>,
    ) -> (Traced<Canned>, Shared) {
        let out = Shared::default();
        let sink = Sink::to(Box::new(out.clone()), level, "");
        (Traced::new(Canned::new(answers), Some(sink)), out)
    }

    fn keys(v: &Value) -> Vec<String> {
        v.as_object().unwrap().keys().cloned().collect()
    }

    fn listing() -> String {
        json!({"data": [
            {"name": "web-01", "ip_netmask": "10.1.2.3/32", "password": SECRET,
                "tags": ["prod", "dmz"], "nested": {"count": 3, "on": true, "none": null}},
            {"name": "web-02"}
        ], "total": 2, "limit": 200, "offset": 0})
        .to_string()
    }

    const LISTED: &str =
        "https://api.example.test/config/objects/v1/addresses?folder=Shared&limit=200";

    fn get() -> Request {
        Request::get(LISTED).header("Authorization", "Bearer tok-abc")
    }

    fn post() -> Request {
        Request::post("https://api.example.test/config/objects/v1/addresses")
            .header("Authorization", "Bearer tok-abc")
            .header("x-panw-region", "americas")
            .json(
                &json!({"name": "web-03", "folder": "Shared", "password": SECRET,
                "members": ["a", "b", "c"]}),
            )
    }

    fn two_answers() -> Vec<std::result::Result<Response, HttpError>> {
        vec![
            Ok(answer(
                200,
                &[
                    ("Content-Type", "application/json"),
                    ("content-length", "321"),
                    ("ETag", "W/\"abc123\""),
                    ("x-request-id", "req-1"),
                ],
                &listing(),
            )),
            Ok(answer(201, &[], r#"{"id": "new-1", "name": "web-03"}"#)),
        ]
    }

    /// Level 1 is one line per exchange with the method, the URL, the
    /// status, and the times, and nothing of a header or a body.
    #[test]
    fn level_one_holds_the_request_line_and_the_status_only() {
        let (t, out) = traced(1, two_answers());
        let body = t.send(&get()).unwrap().body;
        assert_eq!(
            body,
            listing().into_bytes(),
            "the answer is passed on unchanged"
        );
        t.send(&post()).unwrap();
        let records = out.records();
        assert_eq!(records.len(), 2);
        for record in &records {
            assert_eq!(
                keys(record),
                ["method", "ms", "retry", "seq", "status", "took_ms", "url"]
            );
            assert_eq!(record["retry"], json!(false));
        }
        assert_eq!(records[0]["seq"], json!(1));
        assert_eq!(records[0]["method"], "GET");
        assert_eq!(records[0]["url"], LISTED);
        assert_eq!(records[0]["status"], json!(200));
        assert_eq!(records[1]["seq"], json!(2));
        assert_eq!(records[1]["method"], "POST");
        assert_eq!(records[1]["status"], json!(201));
        let text = out.text();
        for gone in [
            SECRET,
            "web-0",
            "tok-abc",
            "Authorization",
            "americas",
            "data",
            "shape",
        ] {
            assert!(!text.contains(gone), "{gone} in {text}");
        }
        // The fields of a record come in a fixed order.
        let line = text.lines().next().unwrap();
        assert!(
            line.starts_with(r#"{"seq":1,"ms":"#)
                && line.contains(r#","method":"GET","url":""#)
                && line.ends_with(r#","status":200,"retry":false}"#),
            "{line}"
        );
    }

    /// Level 2 adds the header names and the shape of each body: key
    /// names, types, and array lengths, and no value of it.
    #[test]
    fn level_two_adds_header_names_and_shapes_and_no_value() {
        let (t, out) = traced(2, two_answers());
        t.send(&get()).unwrap();
        t.send(&post()).unwrap();
        let text = out.text();
        for gone in [
            SECRET, "web-01", "10.1.2.3", "prod", "tok-abc", "Bearer", "abc123", "req-1", "new-1",
        ] {
            assert!(!text.contains(gone), "{gone} in {text}");
        }
        let records = out.records();
        let first = &records[0];
        assert_eq!(first["url"], LISTED);
        assert_eq!(first["request_headers"], json!(["Authorization"]));
        assert!(first.get("request_header_values").is_none());
        assert!(first.get("request_shape").is_none(), "a GET has no body");
        assert_eq!(first["status"], json!(200));
        assert_eq!(
            first["response_headers"],
            json!({"content-type": "application/json", "content-length": "321"})
        );
        assert_eq!(first["etag"], json!(true));
        assert_eq!(
            first["response_shape"],
            "{data: [2: {ip_netmask: string, name: string, nested: {count: number, none: null, \
             on: bool}, password: string, tags: [2: string]}], limit: number, offset: number, \
             total: number}"
        );
        assert!(first.get("error_text").is_none() && first.get("response_body").is_none());
        assert!(first["ms"].as_u64().is_some() && first["took_ms"].as_u64().is_some());

        let second = &records[1];
        assert_eq!(
            second["request_headers"],
            json!(["Authorization", "x-panw-region", "Content-Type"])
        );
        assert_eq!(
            second["request_header_values"],
            json!({"content-type": "application/json", "x-panw-region": "americas"})
        );
        assert_eq!(
            second["request_shape"],
            "{folder: string, members: [3: string], name: string, password: string}"
        );
        assert_eq!(second["etag"], json!(false));
        assert_eq!(second["response_shape"], "{id: string, name: string}");
    }

    /// A level outside 1 to 3 is the nearest of them, and a line on stderr
    /// has the prefix that a file line lacks.
    #[test]
    fn more_vs_than_three_mean_three_and_stderr_lines_have_a_prefix() {
        for (given, bodies) in [(0, false), (1, false), (3, true), (9, true)] {
            let out = Shared::default();
            let sink = Sink::to(Box::new(out.clone()), given, PREFIX);
            let t = Traced::new(Canned::new(two_answers()), Some(sink));
            t.send(&get()).unwrap();
            let text = out.text();
            assert!(text.starts_with("trace: {\"seq\":1,"), "{text}");
            assert_eq!(text.matches(PREFIX).count(), 1);
            assert_eq!(text.contains("response_body"), bodies, "{given}");
        }
        assert_eq!((PREFIX, MAX_LEVEL, VALUES_LEVEL), ("trace: ", 3, 3));
    }

    /// Of the token exchange a trace holds the method, the host and path,
    /// and the status, at every level: no header name, no body, no shape.
    #[test]
    fn the_token_exchange_is_recorded_as_method_path_and_status_only() {
        for level in 1..=3 {
            let token = r#"{"access_token": "tok-very-secret", "token_type": "Bearer",
                "expires_in": 899, "scope": "tsg_id:1234567890"}"#;
            let (t, out) = traced(
                level,
                vec![
                    Ok(answer(200, &[("content-type", "application/json")], token)),
                    Ok(answer(
                        401,
                        &[],
                        r#"{"error": "invalid_client 1234567890"}"#,
                    )),
                    Err(HttpError::Network("connect timed out".into())),
                ],
            );
            let req = Request::post(format!("{}?debug=tsg-1234567890", crate::auth::TOKEN_URL))
                .header(
                    "Authorization",
                    crate::http::basic_auth(
                        "svc@1234567890.iam.panserviceaccount.com",
                        "s3cret-pw",
                    ),
                )
                .form(&[
                    ("grant_type", "client_credentials"),
                    ("scope", "tsg_id:1234567890"),
                ])
                .retry_safe();
            t.send(&req).unwrap();
            t.send(&req).unwrap();
            t.send(&req).unwrap_err();
            let text = out.text();
            for gone in [
                "tok-",
                "Basic",
                "s3cret",
                "1234567890",
                "grant_type",
                "invalid_client",
                "Authorization",
                "expires_in",
                "shape",
                "body",
                "headers",
                "error_text",
                "debug",
            ] {
                assert!(!text.contains(gone), "{level}: {gone} in {text}");
            }
            let records = out.records();
            assert_eq!(
                keys(&records[0]),
                [
                    "method",
                    "ms",
                    "retry",
                    "seq",
                    "status",
                    "token_exchange",
                    "took_ms",
                    "url"
                ]
            );
            assert_eq!(records[0]["url"], crate::auth::TOKEN_URL);
            assert_eq!(records[0]["method"], "POST");
            assert_eq!(records[0]["status"], json!(200));
            assert_eq!(records[1]["status"], json!(401));
            assert_eq!(records[2]["error"], "network error: connect timed out");
        }
        // A request to another host that carries Basic credentials or a
        // form body is treated the same way.
        for req in [
            Request::post("https://other.example.test/token?x=1")
                .header("authorization", "basic dXNlcjpwdw=="),
            Request::post("https://other.example.test/token?x=1")
                .form(&[("client_secret", SECRET)]),
        ] {
            let (t, out) = traced(3, vec![Ok(answer(200, &[], r#"{"access_token": "t"}"#))]);
            t.send(&req).unwrap();
            let text = out.text();
            assert!(text.contains(r#""token_exchange":true"#), "{text}");
            assert!(
                !text.contains("dXNlcjpwdw") && !text.contains(SECRET),
                "{text}"
            );
            assert!(
                !text.contains("x=1") && !text.contains("access_token"),
                "{text}"
            );
        }
    }

    /// The request the client really sends for a token is recognized, and
    /// the listing after it is traced with the bearer token left out.
    #[test]
    fn a_client_behind_a_trace_records_its_token_request_without_the_token() {
        use crate::auth::test_support::{authenticator, token_body, FakeClock};
        use crate::http::fake::FakeTransport;
        for level in 1..=3 {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-from-the-server", 900));
            t.respond(
                200,
                r#"{"data": [{"id": "f1", "name": "All", "parent": "", "type": "container"}],
                    "limit": 200, "offset": 0, "total": 1}"#,
            );
            let out = Shared::default();
            let sink = Sink::to(Box::new(out.clone()), level, "");
            let traced = Traced::new(t.clone(), Some(sink));
            let mut client =
                crate::client::ScmClient::new(Box::new(traced), authenticator(&FakeClock::new()));
            assert_eq!(client.list_folders().unwrap().len(), 1);
            let sent = t.requests();
            let basic = sent[0].header_value("authorization").unwrap().to_string();
            let text = out.text();
            assert!(!text.contains("tok-from-the-server"), "{text}");
            assert!(
                !text.contains(&basic) && !text.contains("grant_type"),
                "{text}"
            );
            let records = out.records();
            assert_eq!(records.len(), 2);
            assert_eq!(records[0]["token_exchange"], json!(true));
            assert_eq!(records[0]["url"], crate::auth::TOKEN_URL);
            assert!(records[1].get("token_exchange").is_none());
            assert_eq!(records[1]["status"], json!(200));
            if level >= 2 {
                assert_eq!(records[1]["request_headers"], json!(["Authorization"]));
            }
        }
    }

    /// The value of `Authorization` is in no record of any level, and
    /// neither is any other header value but the content type and region.
    #[test]
    fn no_authorization_value_is_ever_recorded() {
        for level in 1..=3 {
            let (t, out) = traced(level, vec![Ok(answer(200, &[], "[]"))]);
            let req = Request::get("https://api.example.test/x")
                .header("authorization", "Bearer tok-abc")
                .header("X-PANW-Region", "de")
                .header("etag", "\"7\"")
                .header("x-prisma-browser-preview", "application-tags");
            t.send(&req).unwrap();
            let text = out.text();
            assert!(
                !text.contains("tok-abc") && !text.contains("Bearer"),
                "{text}"
            );
            assert!(
                !text.contains("application-tags") && !text.contains("\\\"7\\\""),
                "{text}"
            );
            if level == 1 {
                assert!(!text.contains("authorization"), "{text}");
                continue;
            }
            let record = &out.records()[0];
            assert_eq!(
                record["request_headers"],
                json!([
                    "authorization",
                    "X-PANW-Region",
                    "etag",
                    "x-prisma-browser-preview"
                ])
            );
            assert_eq!(
                record["request_header_values"],
                json!({"x-panw-region": "de"})
            );
        }
    }

    /// The text of an error answer is kept at every level, without the ids
    /// and addresses a server puts into it, cut, and escaped for a terminal.
    #[test]
    fn an_error_answer_keeps_its_text_without_ids_and_addresses() {
        let body = "{\"_errors\":[{\"code\":\"E006\",\"message\":\"tsg 1234567890 has no folder \
                    for jo.doe+x@corp.example.com (object 6ba7b810-9dad-11d1-80b4-00c04fd430c8, \
                    serial 012345678901234, port 8443, year 2026)\\u001b[31m\"}],\
                    \"_request_id\":\"0f0e0d0c-0b0a-4000-8000-0123456789AB\"}";
        for level in [1, 2] {
            let (t, out) = traced(
                level,
                vec![
                    Ok(answer(400, &[("Retry-After", "7")], body)),
                    Ok(answer(
                        503,
                        &[],
                        &format!("<html>{}</html>", "x".repeat(3000)),
                    )),
                    Ok(answer(404, &[], "")),
                ],
            );
            for _ in 0..3 {
                t.send(&Request::get("https://api.example.test/x")).unwrap();
            }
            let records = out.records();
            assert_eq!(
                records[0]["error_text"],
                "{\"_errors\":[{\"code\":\"E006\",\"message\":\"tsg <digits> has no folder for \
                 <email> (object <uuid>, serial <digits>, port 8443, year 2026)\\u001b[31m\"}],\
                 \"_request_id\":\"<uuid>\"}"
            );
            let long = records[1]["error_text"].as_str().unwrap();
            assert_eq!(long.chars().count(), ERROR_TEXT_CHARS + 3);
            assert!(long.ends_with("..."));
            assert_eq!(records[2]["error_text"], "");
            if level == 2 {
                assert_eq!(records[0]["response_headers"], json!({"retry-after": "7"}));
                assert_eq!(
                    records[0]["response_shape"],
                    "{_errors: [1: {code: string, message: string}], _request_id: string}"
                );
                assert_eq!(records[1]["response_shape"], "(no JSON, 3013 bytes)");
            } else {
                assert!(records[0].get("response_shape").is_none());
            }
            let text = out.text();
            for gone in ["1234567890", "corp.example", "6ba7b810", "0123456789AB"] {
                assert!(!text.contains(gone), "{gone} in {text}");
            }
        }
        // A raw control character of a body never reaches the output.
        let (t, out) = traced(1, vec![Ok(answer(500, &[], "bad \u{1b}[31m \u{202e}"))]);
        t.send(&Request::get("https://api.example.test/x")).unwrap();
        assert!(!out.text().contains('\u{1b}') && !out.text().contains('\u{202e}'));
    }

    #[test]
    fn redact_replaces_emails_uuids_and_long_digit_runs_only() {
        assert_eq!(
            redact("no ids: 1234567 and v1.2.3"),
            "no ids: 1234567 and v1.2.3"
        );
        assert_eq!(redact("12345678"), "<digits>");
        assert_eq!(redact("a12345678b 999999999999"), "a<digits>b <digits>");
        assert_eq!(
            redact("a@b.co, x.y-z@sub.example.org."),
            "<email>, <email>."
        );
        assert_eq!(redact("svc@1234567890.iam.example.com"), "<email>");
        assert_eq!(redact("@ alone, a@b, @b.co"), "@ alone, a@b, @b.co");
        assert_eq!(
            redact("id=6BA7B810-9DAD-11D1-80B4-00C04FD430C8;"),
            "id=<uuid>;"
        );
        assert_eq!(
            redact("6ba7b810-9dad-11d1-80b4-00c04fd430c"),
            "6ba7b810-9dad-11d1-80b4-00c04fd430c"
        );
        assert_eq!(redact("größe 12345678 日本"), "größe <digits> 日本");
        assert_eq!(redact(""), "");
    }

    /// The retry layer sits above the trace, so each attempt is a record,
    /// and each repeat says that it is one.
    #[test]
    fn every_attempt_of_a_retried_request_is_recorded_as_a_retry() {
        struct Quiet;
        impl RetryEnv for Quiet {
            fn sleep(&self, _: Duration) {}
            fn unix_now(&self) -> u64 {
                0
            }
            fn notice(&self, _: &str) {}
        }
        let (t, out) = traced(
            2,
            vec![
                Ok(answer(503, &[], "busy")),
                Err(HttpError::Network("reset".into())),
                Ok(answer(429, &[("retry-after", "1")], "slow down")),
                Ok(answer(200, &[], r#"{"data": []}"#)),
                // The same URL again after a success is a new request, and
                // another URL after a failure is one too.
                Ok(answer(500, &[], "broken")),
                Ok(answer(200, &[], "[]")),
                Ok(answer(404, &[], "gone")),
                Ok(answer(404, &[], "gone")),
            ],
        );
        let retrying = RetryTransport::with(t, RetryPolicy::default(), Box::new(Quiet));
        let url = "https://api.example.test/x";
        let resp = retrying.send(&Request::get(url)).unwrap();
        assert_eq!(resp.status, 200);
        // A write is sent once, so its 500 comes back as it is.
        assert_eq!(retrying.send(&Request::post(url)).unwrap().status, 500);
        retrying
            .send(&Request::get("https://api.example.test/y"))
            .unwrap();
        retrying.send(&Request::get(url)).unwrap();
        retrying.send(&Request::get(url)).unwrap();
        let records = out.records();
        let seen: Vec<(u64, Option<u64>, bool)> = records
            .iter()
            .map(|r| {
                (
                    r["seq"].as_u64().unwrap(),
                    r["status"].as_u64(),
                    r["retry"] == json!(true),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                (1, Some(503), false),
                (2, None, true),
                (3, Some(429), true),
                (4, Some(200), true),
                (5, Some(500), false),
                (6, Some(200), false),
                (7, Some(404), false),
                (8, Some(404), false),
            ]
        );
        assert_eq!(records[1]["error"], "network error: reset");
        assert!(records[1].get("response_shape").is_none());
        assert_eq!(records[2]["response_headers"], json!({"retry-after": "1"}));
        assert_eq!(records[3]["response_shape"], "{data: []}");
    }

    /// At level 3 a body is written whole, but for the values under keys
    /// that look like secrets, at any depth and in any letter case.
    #[test]
    fn level_three_writes_bodies_and_hides_secret_like_keys() {
        let body = json!({"name": "gw-1", "folder": "Shared",
            "authentication": {"pre_shared_key": {"key": SECRET}, "mode": "psk-mode"},
            "bind_Password": SECRET, "api_TOKEN": SECRET, "passphrase": SECRET,
            "snmp": [{"community_string": SECRET, "version": "v2c"}],
            "has_credentials": {"rdp": true}, "serial_number": "000000000000001",
            "ppk": {"PSK": [SECRET, SECRET]}, "client_secret": {"deep": {"er": SECRET}},
            "pin": 1234, "Authorization": SECRET, "private_key": null, "kept": [1, "two", null]});
        let (t, out) = traced(
            3,
            vec![
                Ok(answer(200, &[], &body.to_string())),
                Ok(answer(
                    400,
                    &[],
                    r#"{"message": "tsg 1234567890", "token": "abc"}"#,
                )),
                Ok(answer(200, &[], "plain text example-secret-value")),
            ],
        );
        t.send(&Request::put("https://api.example.test/x").json(&body))
            .unwrap();
        t.send(&Request::get("https://api.example.test/x")).unwrap();
        t.send(&Request::get("https://api.example.test/x")).unwrap();
        let text = out.text();
        assert!(!text.contains(SECRET), "{text}");
        assert!(
            !text.contains("000000000000001") && !text.contains("1234,"),
            "{text}"
        );
        let records = out.records();
        let expected = json!({"name": "gw-1", "folder": "Shared",
            "authentication": {"pre_shared_key": HIDDEN, "mode": "psk-mode"},
            "bind_Password": HIDDEN, "api_TOKEN": HIDDEN, "passphrase": HIDDEN,
            "snmp": [{"community_string": HIDDEN, "version": "v2c"}],
            "has_credentials": HIDDEN, "serial_number": HIDDEN,
            "ppk": {"PSK": HIDDEN}, "client_secret": HIDDEN,
            "pin": HIDDEN, "Authorization": HIDDEN, "private_key": HIDDEN,
            "kept": [1, "two", null]});
        assert_eq!(records[0]["request_body"], expected);
        assert_eq!(records[0]["response_body"], expected);
        assert!(records[0].get("request_shape").is_none());
        assert!(records[0].get("response_shape").is_none());
        assert_eq!(records[0]["request_headers"], json!(["Content-Type"]));
        // An error answer keeps its redacted text next to the body.
        assert_eq!(
            records[1]["response_body"],
            json!({"message": "tsg 1234567890", "token": HIDDEN})
        );
        assert_eq!(
            records[1]["error_text"],
            r#"{"message": "tsg <digits>", "token": "abc"}"#
        );
        // A body that is no JSON is never written out.
        assert_eq!(records[2]["response_shape"], "(no JSON, 31 bytes)");
        for word in SECRET_WORDS {
            let mut fields = json::Map::new();
            fields.insert(format!("x_{}_y", word.to_uppercase()), Value::from("v"));
            let v = hidden(&Value::Object(fields));
            assert!(v.to_string().contains(HIDDEN), "{word}");
        }
    }

    #[test]
    fn a_transport_without_a_sink_changes_nothing() {
        let t = Traced::new(
            Canned::new(vec![
                Ok(answer(200, &[], "ok")),
                Err(HttpError::closed_early()),
            ]),
            None,
        );
        assert_eq!(
            t.send(&Request::get("https://x.test/")).unwrap().body,
            b"ok"
        );
        assert!(t.send(&Request::get("https://x.test/")).is_err());
        assert!(
            current().is_none(),
            "no test installs a trace for the process"
        );
    }

    /// A record that cannot be written ends the trace, and the answers of
    /// the transport are what they were.
    #[test]
    fn a_trace_that_cannot_be_written_stops_and_the_requests_go_on() {
        struct Full(Arc<Mutex<usize>>);
        impl Write for Full {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                *self.0.lock().unwrap() += 1;
                Err(std::io::Error::other("disk full"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let tries = Arc::new(Mutex::new(0));
        let sink = Sink::to(Box::new(Full(tries.clone())), 2, "");
        let t = Traced::new(
            Canned::new(vec![
                Ok(answer(200, &[], "one")),
                Ok(answer(201, &[], "two")),
                Err(HttpError::closed_early()),
            ]),
            Some(sink.clone()),
        );
        assert!(sink.is_open());
        assert_eq!(
            t.send(&Request::get("https://x.test/")).unwrap().body,
            b"one"
        );
        assert!(!sink.is_open());
        assert_eq!(
            t.send(&Request::get("https://x.test/")).unwrap().status,
            201
        );
        assert!(t.send(&Request::get("https://x.test/")).is_err());
        assert_eq!(
            *tries.lock().unwrap(),
            1,
            "nothing is written after the failure"
        );
    }

    /// Worker threads share one sink: every record is one whole line, and
    /// the sequence numbers are 1 to n in output order.
    #[test]
    fn threads_share_a_sink_and_each_record_is_one_line() {
        struct Echo;
        impl Transport for Echo {
            fn send(&self, req: &Request) -> std::result::Result<Response, HttpError> {
                Ok(Response {
                    status: 200,
                    headers: Vec::new(),
                    body: format!("{{\"url\": \"{}\"}}", req.url).into_bytes(),
                })
            }
        }
        fn shared<T: Send + Sync>() {}
        shared::<Sink>();
        shared::<Arc<Sink>>();
        let out = Shared::default();
        let sink = Sink::to(Box::new(out.clone()), 2, "");
        std::thread::scope(|scope| {
            for worker in 0..8 {
                let sink = sink.clone();
                scope.spawn(move || {
                    let t = Traced::new(Echo, Some(sink));
                    for n in 0..50 {
                        t.send(&Request::get(format!("https://x.test/{worker}/{n}")))
                            .unwrap();
                    }
                });
            }
        });
        let records = out.records();
        assert_eq!(records.len(), 400);
        let seqs: Vec<u64> = records.iter().map(|r| r["seq"].as_u64().unwrap()).collect();
        assert_eq!(seqs, (1..=400).collect::<Vec<u64>>());
        let mut urls: Vec<&str> = records.iter().map(|r| r["url"].as_str().unwrap()).collect();
        urls.sort_unstable();
        urls.dedup();
        assert_eq!(urls.len(), 400);
    }

    /// The file is created private, an existing file is emptied and made
    /// private, and a path that cannot be a trace file is an error.
    #[test]
    fn the_trace_file_is_created_private_and_a_link_is_refused() {
        let dir = Scratch::new("trace-file");
        std::fs::create_dir_all(dir.join("")).unwrap();
        let path = dir.join("trace.jsonl");
        let sink = Sink::create(&path, 1).unwrap();
        let t = Traced::new(Canned::new(vec![Ok(answer(200, &[], "[]"))]), Some(sink));
        t.send(&Request::get("https://x.test/")).unwrap();
        let first = std::fs::read_to_string(&path).unwrap();
        assert!(
            first.starts_with("{\"seq\":1,") && first.ends_with("}\n"),
            "a file line has no prefix: {first}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            // An older file that others can read is emptied and closed to them.
            let open = dir.join("open.jsonl");
            std::fs::write(&open, "old content\n").unwrap();
            std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).unwrap();
            drop(Sink::create(&open, 3).unwrap());
            assert_eq!(mode(&open), 0o600);
            assert_eq!(std::fs::read_to_string(&open).unwrap(), "");
            // A link is not followed, also not a dangling one.
            let target = dir.join("target.txt");
            std::fs::write(&target, "keep me\n").unwrap();
            for (name, to) in [("link", target.clone()), ("dangling", dir.join("nowhere"))] {
                let link = dir.join(name);
                std::os::unix::fs::symlink(&to, &link).unwrap();
                let err = Sink::create(&link, 1).err().expect("a link is refused");
                assert!(format!("{err:#}").contains("symbolic link"), "{err:#}");
            }
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep me\n");
            assert!(!dir.join("nowhere").exists());
        }
        let err = Sink::create(&dir.join("no-such-dir/trace"), 1)
            .err()
            .unwrap();
        assert!(
            format!("{err:#}").contains("cannot create the trace file"),
            "{err:#}"
        );
        let err = Sink::create(&dir.join("."), 1).err().unwrap();
        assert!(format!("{err:#}").contains("no regular file"), "{err:#}");
    }
}
