//! `-vv`, `-vvv`, `-vvvv`: a trace of every HTTP exchange, made to be handed
//! to someone else.
//!
//! `Traced` wraps the innermost transport, below the retry layer, so each
//! attempt is one record, and every worker thread of `ScmClient::prefetch`
//! writes to the same `Sink`. A record is one JSON object on one line. On
//! stderr each line starts with `trace: `; in a `--trace-file` it does not.
//!
//! Level 1 (`-vv`) holds the sequence number, the time, the method, the URL
//! with its query, the status or the transport error, and whether the
//! request repeats the one before it. Level 2 (`-vvv`) adds the names of the
//! request headers, three response headers, and the shape of each body (key
//! names, JSON types, array lengths). Level 3 (`-vvvv`) writes the bodies
//! whole, except what the registries and the key names call a secret.
//!
//! At every level a trace never holds a token or the value of an
//! `Authorization` header, and of the token exchange it holds only the
//! method, the host and path, and the status. The text of an error answer
//! is kept at every level, cut and with long digit runs, UUIDs, and email
//! addresses replaced; an answer that is JSON first loses what level 3
//! hides.
//!
//! What level 3 hides in a body (`Rules`): every value at a secret path of
//! the registries (the paths of the collection the request URL names, or of
//! every collection for a URL this version does not know), every value
//! under a key that looks like a secret, every URL with user info, and the
//! `name` of a device entry of the folders listing, which is a serial
//! number. Strings and keys are escaped for a terminal.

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

/// `O_NOFOLLOW` of `open(2)`: fail when the last part of the path is a
/// symbolic link. The crate has no `libc` dependency, so the number is
/// written out for the targets whose value was read in the `libc` crate
/// (0.2.191): Linux on x86 and x86-64 (`0x20000`, also in glibc's
/// `bits/fcntl-linux.h`), Linux on ARM and AArch64 (`0x8000`), and macOS
/// and the BSDs (`0x100`). On any other target the open has no such flag
/// and the check before it is the only one.
#[cfg(all(target_os = "linux", any(target_arch = "x86", target_arch = "x86_64")))]
const O_NOFOLLOW: Option<i32> = Some(0x20000);
#[cfg(all(target_os = "linux", any(target_arch = "arm", target_arch = "aarch64")))]
const O_NOFOLLOW: Option<i32> = Some(0x8000);
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const O_NOFOLLOW: Option<i32> = Some(0x100);
#[cfg(all(
    unix,
    not(all(
        target_os = "linux",
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "arm",
            target_arch = "aarch64"
        )
    )),
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))
))]
const O_NOFOLLOW: Option<i32> = None;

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

/// The trace of this process, when `-vv` or more was given.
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
    /// point the trace at another file. The file is opened without being
    /// emptied, and it is emptied only when it is a regular file with one
    /// link (a hard link is a second name of another file) and the mode
    /// could be set, which only its owner can do.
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
        options.write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
            // The check above and the open are two steps, and a link put
            // there in between would be followed. With `O_NOFOLLOW` the
            // open itself fails on a link (`ELOOP`).
            if let Some(flag) = O_NOFOLLOW {
                options.custom_flags(flag);
            }
        }
        let file = options.open(path).with_context(|| {
            format!(
                "--trace-file {shown}: cannot create the trace file (a symbolic link at the \
                 path is never followed)"
            )
        })?;
        // What was opened must be a regular file, whatever the path was
        // when it was checked.
        let opened = file
            .metadata()
            .with_context(|| format!("--trace-file {shown}: cannot check the opened file"))?;
        if !opened.is_file() {
            crate::error::bail!("--trace-file {shown}: the path is no regular file");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if opened.nlink() != 1 {
                crate::error::bail!(
                    "--trace-file {shown}: the file has {} names (hard links), so writing the \
                     trace would change another file; name a new file",
                    opened.nlink()
                );
            }
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .with_context(|| {
                    format!(
                        "--trace-file {shown}: cannot make the file private (it may belong to \
                         another user)"
                    )
                })?;
        }
        file.set_len(0)
            .with_context(|| format!("--trace-file {shown}: cannot empty the file"))?;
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
        // A stored secret is never traced, wherever a server echoes it.
        let line = crate::snapshot::masked_text(&line);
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
        let mut rules = Rules::of(&req.url);
        // An answer that echoes the request (a proxy or gateway error page)
        // can hold the credential the request carried.
        let mut hidden = req
            .header_value("authorization")
            .map(crate::http::credentials_of)
            .unwrap_or_default();
        // And what the request body carried under a key named like a
        // secret (the key file and passphrase of a certificate import):
        // an API words a refusal with part of the request (seen live).
        if let Ok(sent) = json::parse_bytes(&req.body) {
            sent_secrets(&sent, false, &mut hidden);
            // And whatever sits at a secret path of the registries, under
            // any key name and of any length: a secret of a converted
            // Panorama config goes out as its text.
            hidden.extend(crate::snapshot::secrets_to_hide(
                &sent,
                rules.secrets,
                rules.listed,
            ));
        }
        rules.credentials = hidden.clone();
        let answer = result
            .as_ref()
            .ok()
            .map(|resp| without_credentials(&resp.body, &hidden));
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
                fields.push(self.body("request_shape", "request_body", &req.body, &rules));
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
                let body = answer.as_deref().unwrap_or_default();
                fields.push(self.body("response_shape", "response_body", body, &rules));
            }
        }
        if let (Ok(resp), Some(body)) = (result, answer.as_deref()) {
            if resp.status >= 400 {
                fields.push(("error_text", Value::from(error_text(body, &rules))));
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
        rules: &Rules,
    ) -> (&'static str, Value) {
        match json::parse_bytes(body) {
            Ok(parsed) if self.level >= VALUES_LEVEL => (value_key, escaped(rules.hide(&parsed))),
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

/// What a body of one request is hidden by, besides the key names of
/// `SECRET_WORDS`: the secret paths of the registries, and whether the body
/// is the folders listing, whose device entries are named by their serial
/// number.
struct Rules {
    secrets: &'static [&'static str],
    /// The paths among `secrets` whose values the API lists as plain
    /// text, where only a longer text is hidden in an answer.
    listed: &'static [&'static str],
    devices: bool,
    /// For an answer of which only these keys may show (the subscription's
    /// instance listing, which holds keys, auth codes, serials, and email
    /// addresses next to the `app_id` scmuggler reads): every other value
    /// of every object is hidden.
    keep_only: Option<&'static [&'static str]>,
    /// The credentials the request carried, hidden in every string of a
    /// parsed body too, because JSON can spell them with escapes the raw
    /// bytes do not match.
    credentials: Vec<String>,
}

/// The secret paths of a tenant-level collection: its `secrets`, and the
/// paths its secret flags stand for, and what an update carries from the
/// tenant's listing (serial numbers of firewalls).
fn tenant_paths(c: &crate::scope::TenantCollection) -> impl Iterator<Item = &'static str> {
    let flagged = c.secret.flags.iter().map(|(_, path)| *path);
    let objects = c.secret.flag_objects.iter().map(|(_, path)| *path);
    let carried = c.body.carried.iter().copied();
    let secrets = c.secret.paths.iter().copied();
    secrets.chain(flagged).chain(objects).chain(carried)
}

/// Every secret path of every registry, for a body whose request names no
/// collection this version knows.
fn every_secret_path() -> &'static [&'static str] {
    static ALL: OnceLock<Vec<&'static str>> = OnceLock::new();
    ALL.get_or_init(|| {
        let folders = crate::client::all_collections().flat_map(|c| c.secret.paths.iter().copied());
        let tenant = crate::scope::TENANT_APIS
            .iter()
            .flat_map(|api| api.collections.iter())
            .flat_map(tenant_paths);
        let all: std::collections::BTreeSet<&'static str> = folders.chain(tenant).collect();
        all.into_iter().collect()
    })
}

/// Every secret path the registries mark as listed as plain text.
fn every_listed_path() -> &'static [&'static str] {
    static ALL: OnceLock<Vec<&'static str>> = OnceLock::new();
    ALL.get_or_init(|| {
        let folders =
            crate::client::all_collections().flat_map(|c| c.secret.listed.iter().copied());
        let tenant = crate::scope::TENANT_APIS
            .iter()
            .flat_map(|api| api.collections.iter())
            .flat_map(|c| c.secret.listed.iter().copied());
        let all: std::collections::BTreeSet<&'static str> = folders.chain(tenant).collect();
        all.into_iter().collect()
    })
}

/// The path of the folders listing, whose entries of devices are named by
/// their serial number.
const FOLDERS_PATH: &str = "/config/setup/v1/folders";

impl Rules {
    /// The rules for the bodies of a request to `url`: the secret paths of
    /// the folder collection whose path the URL has on the config API's
    /// host, or of every collection of the tenant-level API whose host and
    /// prefix it has, or, for any other URL, of every collection there is.
    fn of(url: &str) -> Rules {
        type Paths = Vec<&'static str>;
        static KNOWN: OnceLock<Vec<(String, Paths, Paths)>> = OnceLock::new();
        let known = KNOWN.get_or_init(|| {
            let mut known: Vec<(String, Paths, Paths)> = Vec::new();
            for c in crate::client::all_collections() {
                let start = format!("{}{}", crate::client::BASE_URL, c.path);
                match known.iter_mut().find(|(s, _, _)| *s == start) {
                    Some((_, paths, listed)) => {
                        paths.extend(c.secret.paths);
                        listed.extend(c.secret.listed);
                    }
                    None => known.push((start, c.secret.paths.to_vec(), c.secret.listed.to_vec())),
                }
            }
            for api in crate::scope::TENANT_APIS {
                let start = format!("{}{}", api.base_url, api.prefix);
                let paths = api.collections.iter().flat_map(tenant_paths).collect();
                let listed = api.collections.iter().flat_map(|c| c.secret.listed);
                known.push((start, paths, listed.copied().collect()));
            }
            // The longest start first, so `/x/rules` wins over `/x`.
            known.sort_by_key(|(start, _, _)| std::cmp::Reverse(start.len()));
            known
        });
        let address = url.split(['?', '#']).next().unwrap_or_default();
        let path = address
            .split_once("://")
            .and_then(|(_, rest)| rest.find('/').map(|at| &rest[at..]))
            .unwrap_or_default();
        let found = known.iter().find(|(start, _, _)| {
            address
                .strip_prefix(start.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', ':']))
        });
        Rules {
            secrets: match found {
                Some((_, paths, _)) => paths.as_slice(),
                None => every_secret_path(),
            },
            listed: match found {
                Some((_, _, listed)) => listed.as_slice(),
                None => every_listed_path(),
            },
            devices: path == FOLDERS_PATH || path.starts_with(&format!("{FOLDERS_PATH}/")),
            keep_only: address
                .starts_with(crate::client::SUBSCRIPTION_BASE)
                .then_some(path)
                .filter(|p| p.starts_with("/subscription/"))
                .map(|_| &["app_id", "status"][..]),
            credentials: Vec::new(),
        }
    }

    /// `v` as a trace of level 3 holds it. Hidden are: every value at one
    /// of the secret paths, counted from any object of the body, because a
    /// listing, a single object, and an error answer that echoes an object
    /// hold it at different depths; every value under a key that looks like
    /// a secret; every value under a `device` key that names a device,
    /// whatever its shape, because it holds a serial number; every URL a `secret_urls` field would hide; the `name` of a
    /// device entry of the folders listing; and the credentials of the
    /// request inside any string.
    fn hide(&self, v: &Value) -> Value {
        match v {
            Value::Array(members) => Value::Array(members.iter().map(|m| self.hide(m)).collect()),
            Value::Object(_) => {
                let mut at_paths = v.clone();
                crate::snapshot::hide_secret_values(&mut at_paths, self.secrets);
                let device = self.devices && crate::folders::is_device(v);
                let Value::Object(fields) = at_paths else {
                    return Value::from(HIDDEN);
                };
                let fields = fields.into_iter().map(|(key, value)| {
                    let lower = key.to_lowercase();
                    let by_name = SECRET_WORDS.iter().any(|word| lower.contains(word));
                    let kept = self
                        .keep_only
                        .is_none_or(|keep| keep.contains(&key.as_str()));
                    let hidden = by_name
                        || !kept
                        || (device && key == "name")
                        || (key == "device" && crate::export::names_a_device(Some(&value)))
                        || value.as_str() == Some(crate::snapshot::SECRET_PLACEHOLDER);
                    match hidden {
                        true => (key, Value::from(HIDDEN)),
                        false => (key, self.hide(&value)),
                    }
                });
                Value::Object(fields.collect())
            }
            Value::String(s) if is_secret_url(s) => Value::from(HIDDEN),
            Value::String(s) => Value::from(crate::http::hide_values(s, &self.credentials)),
            other => other.clone(),
        }
    }
}

/// `v` with every string and every key escaped for a terminal: JSON
/// escapes the C0 controls and leaves DEL, the C1 controls, and the bidi
/// format characters as they are.
fn escaped(v: Value) -> Value {
    match v {
        Value::String(s) => Value::from(printable(&s)),
        Value::Array(members) => Value::Array(members.into_iter().map(escaped).collect()),
        Value::Object(fields) => Value::Object(
            fields
                .into_iter()
                .map(|(key, value)| (printable(&key), escaped(value)))
                .collect(),
        ),
        other => other,
    }
}

/// True for a string a snapshot hides at a `secret_urls` place: a URL with
/// user info or with a credential parameter (`scope::is_secret_url`). A
/// string without a scheme and without a leading `//` counts as one with
/// user info only when the part before `@` holds a `:` (a password), so an
/// email address or a `user@domain` name is no URL. Text with whitespace is
/// no URL.
fn is_secret_url(s: &str) -> bool {
    if s.contains(char::is_whitespace) {
        return false;
    }
    let schemed = s.starts_with("//")
        || s.split_once(':').is_some_and(|(scheme, rest)| {
            let mut chars = scheme.chars();
            chars.next().is_some_and(|c| c.is_ascii_alphabetic())
                && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
                && rest.starts_with('/')
        });
    if schemed {
        return crate::scope::is_secret_url(s);
    }
    let authority = s.split(['/', '?', '#']).next().unwrap_or_default();
    let password = authority
        .rsplit_once('@')
        .is_some_and(|(user, _)| user.contains(':'));
    password || crate::scope::has_query_secret(s)
}

/// `v` hidden as the body of a request this version knows no collection
/// for.
#[cfg(test)]
fn hidden(v: &Value) -> Value {
    Rules::of("").hide(v)
}

/// The text of an error answer as a trace holds it. An answer that is JSON
/// goes through the hiding of level 3 first, at every level, because a
/// server can echo the object it refused. Then email addresses, UUIDs, and
/// runs of eight or more digits go (a server's error text names tenants and
/// objects by id), and the text is cut and escaped.
/// `body` with every value of `hidden` replaced by `http::HIDDEN`; a body
/// that holds none is returned as it is.
fn without_credentials<'b>(body: &'b [u8], hidden: &[String]) -> std::borrow::Cow<'b, [u8]> {
    let text = String::from_utf8_lossy(body);
    let shown = crate::http::hide_values(&text, hidden);
    match shown == text {
        true => std::borrow::Cow::Borrowed(body),
        false => std::borrow::Cow::Owned(shown.into_bytes()),
    }
}

/// The strings of four or more characters that a request body holds
/// under a key whose name contains one of `SECRET_WORDS`, at any depth
/// (a secret of a converted Panorama config goes out as its text),
/// and every string under a key whose name holds `pass`: a passphrase the
/// user typed for a key file can be one character long.
fn sent_secrets(v: &Value, under_secret: bool, out: &mut Vec<String>) {
    match v {
        Value::String(s) if under_secret && s.len() >= 8 => out.push(s.clone()),
        Value::Array(members) => members
            .iter()
            .for_each(|m| sent_secrets(m, under_secret, out)),
        Value::Object(map) => {
            for (key, inner) in map.iter() {
                let lower = key.to_lowercase();
                let named = SECRET_WORDS.iter().any(|word| lower.contains(word));
                sent_secrets(inner, under_secret || named, out);
            }
        }
        _ => {}
    }
}

fn error_text(body: &[u8], rules: &Rules) -> String {
    let text = match json::parse_bytes(body) {
        Ok(parsed) => redact(&rules.hide(&parsed).to_string()),
        // An answer of which only some keys may show cannot be hidden key by
        // key when it is no JSON, so none of it is written.
        Err(_) if rules.keep_only.is_some() => format!("(no JSON, {} bytes)", body.len()),
        Err(_) => redact(&String::from_utf8_lossy(body)),
    };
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

    /// Security review of 2026-12-18: an error answer of the subscription
    /// API that is no valid JSON (cut off, or with a stray character) goes
    /// to `error_text` as raw text, where `keep_only` does not apply.
    mod rev38_sec {
        use super::*;

        #[test]
        fn rev38_sec_a_subscription_error_that_is_no_json_shows_no_instance_field() {
            let rules =
                Rules::of("https://api.sase.paloaltonetworks.com/subscription/v1/instances");
            let body = br#"{"error": "bad", "instance": {"app_id": "dlp", "auth_code": "I886699",
                "wildfire_api_key": "wfkeyABCDEF", "sales_account_name": "Acme Corp","#;
            let text = error_text(body, &rules);
            for value in ["I886699", "wfkeyABCDEF", "Acme Corp"] {
                assert!(!text.contains(value), "{value} in {text}");
            }
        }

        #[test]
        fn rev38_sec_keep_only_matches_the_subscription_paths_of_its_host_only() {
            let base = "https://api.sase.paloaltonetworks.com";
            for url in [
                format!("{base}/subscription/v1/instances"),
                format!("{base}/subscription/v1/instances/"),
                format!("{base}/subscription/v1/instances?limit=5"),
                format!("{base}/subscription/v1/instances/x"),
            ] {
                assert!(Rules::of(&url).keep_only.is_some(), "{url}");
            }
            for url in [
                format!("{base}/aisec/subscription/v1/instances"),
                "https://api.strata.paloaltonetworks.com/subscription/v1/instances".to_string(),
            ] {
                assert!(Rules::of(&url).keep_only.is_none(), "{url}");
            }
        }
    }

    /// Tests of the security review of 2026-12-15. Each fails as long as the
    /// finding it names stands.
    /// Tests of the mutation review of the instance listing rule (2026-12-18).
    #[cfg(test)]
    mod rev38_mut {
        use super::*;
        use crate::json::json;

        /// Only the subscription host gets the instance listing rule: the same
        /// path on the config API's host keeps the usual rules.
        #[test]
        fn mut38_a_subscription_path_on_another_host_keeps_the_usual_rules() {
            let rules =
                Rules::of("https://api.strata.paloaltonetworks.com/subscription/v1/instances");
            let shown = rules.hide(&json!([{"app_id": "dlp", "created_by": "someone"}]));
            assert_eq!(shown[0]["created_by"], json!("someone"));
        }
    }

    /// The subscription's instance listing holds keys, auth codes, serial
    /// numbers, and email addresses next to the `app_id` scmuggler reads,
    /// so a trace shows only `app_id` and `status` of it. Another path of
    /// that host keeps the usual rules.
    #[test]
    fn the_instance_listing_shows_only_the_app_id_and_status() {
        let body = json!([{
            "app_id": "dlp",
            "status": "running",
            "auth_code": "I886699",
            "created_by": "user@example.com",
            "serial_number": "5566",
            "extra": {"wildfire_api_key": "abc", "sales_account_name": "Acme"}
        }]);
        let rules = Rules::of("https://api.sase.paloaltonetworks.com/subscription/v1/instances");
        let shown = rules.hide(&body);
        assert_eq!(shown[0]["app_id"], json!("dlp"));
        assert_eq!(shown[0]["status"], json!("running"));
        for key in ["auth_code", "created_by", "serial_number", "extra"] {
            assert_eq!(shown[0][key], json!(HIDDEN), "{key}");
        }
        let other = Rules::of("https://api.sase.paloaltonetworks.com/aisec/v1/mgmt/topics");
        let shown = other.hide(&json!({"created_by": "someone"}));
        assert_eq!(shown["created_by"], json!("someone"));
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
            r#"{"message":"tsg <digits>","token":"<hidden>"}"#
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

    // Tests of the test review of 2026-12-15.

    /// The token URL alone marks the token exchange, whatever the request
    /// carries: a request to it without Basic credentials and without a
    /// form body is recorded like the real one, at every level.
    #[test]
    fn mutation_review_a_request_to_the_token_url_is_a_token_exchange_whatever_it_carries() {
        for level in 1..=3 {
            let answer_body = r#"{"access_token": "tok-from-json"}"#;
            let (t, out) = traced(level, vec![Ok(answer(400, &[], answer_body))]);
            let req = Request::post(format!("{}?client=abc", crate::auth::TOKEN_URL))
                .header("Authorization", "Bearer tok-abc")
                .json(&json!({"client_secret": SECRET}));
            t.send(&req).unwrap();
            let text = out.text();
            let record = &out.records()[0];
            assert_eq!(record["token_exchange"], json!(true), "{text}");
            assert_eq!(
                keys(record),
                [
                    "method",
                    "ms",
                    "retry",
                    "seq",
                    "status",
                    "token_exchange",
                    "took_ms",
                    "url"
                ],
                "{level}"
            );
            for gone in [SECRET, "tok-", "client=abc", "Bearer", "body", "shape"] {
                assert!(!text.contains(gone), "{level}: {gone} in {text}");
            }
        }
    }

    /// A request body that is no JSON is described by its length at level
    /// 2 and at level 3, and its text is in neither.
    #[test]
    fn mutation_review_a_request_body_that_is_no_json_is_never_written_out() {
        for level in [2, 3] {
            let (t, out) = traced(level, vec![Ok(answer(200, &[], "{}"))]);
            let mut req = Request::post("https://api.example.test/upload");
            req.body = format!("password={SECRET}\n").into_bytes();
            t.send(&req).unwrap();
            let text = out.text();
            assert!(
                !text.contains(SECRET) && !text.contains("password"),
                "{text}"
            );
            let record = &out.records()[0];
            assert_eq!(record["request_shape"], "(no JSON, 30 bytes)", "{level}");
            assert!(record.get("request_body").is_none());
        }
    }

    /// The retry mark needs the same method and the same URL with its
    /// query: another page of the same path after a failure is a new
    /// request, and so is another method on the same URL.
    #[test]
    fn mutation_review_a_retry_is_the_same_method_and_the_same_url_with_its_query() {
        let (t, out) = traced(
            1,
            vec![
                Ok(answer(503, &[], "")),
                Ok(answer(200, &[], "[]")),
                Ok(answer(429, &[], "")),
                Ok(answer(200, &[], "{}")),
                Ok(answer(429, &[], "")),
                Ok(answer(200, &[], "[]")),
                Ok(answer(404, &[], "")),
                Ok(answer(200, &[], "[]")),
            ],
        );
        let page = |offset: u32| format!("https://api.example.test/x?offset={offset}");
        t.send(&Request::get(page(0))).unwrap();
        t.send(&Request::get(page(200))).unwrap();
        t.send(&Request::get(page(0))).unwrap();
        t.send(&Request::delete(page(0))).unwrap();
        t.send(&Request::get(page(0))).unwrap();
        t.send(&Request::get(page(0))).unwrap();
        // A 404 is no failure the retry layer repeats.
        t.send(&Request::get(page(0))).unwrap();
        t.send(&Request::get(page(0))).unwrap();
        let retries: Vec<bool> = out
            .records()
            .iter()
            .map(|r| r["retry"] == json!(true))
            .collect();
        assert_eq!(
            retries,
            [false, false, false, false, false, true, false, false]
        );
    }

    /// Nothing a server or a caller controls reaches the output raw: a
    /// bidi control in a URL, in a transport error, and in an error text
    /// that is long enough to be cut is written as an escape. (The JSON
    /// string escapes C0 controls itself, so only the characters
    /// `printable` knows beyond those show that it was called.)
    #[test]
    fn mutation_review_bidi_controls_in_a_url_an_error_and_a_cut_text_are_escaped() {
        let long = format!("bad \u{202e}reversed {}", "x".repeat(ERROR_TEXT_CHARS + 50));
        let (t, out) = traced(
            1,
            vec![
                Ok(answer(500, &[], &long)),
                Err(HttpError::Network("reset by \u{202e}peer\u{2066}".into())),
            ],
        );
        t.send(&Request::get("https://api.example.test/x?name=a\u{202e}b"))
            .unwrap();
        t.send(&Request::get("https://api.example.test/y"))
            .unwrap_err();
        let text = out.text();
        for raw in ['\u{202e}', '\u{2066}'] {
            assert!(!text.contains(raw), "{raw:?} is raw in {text}");
        }
        let records = out.records();
        assert_eq!(
            records[0]["url"],
            "https://api.example.test/x?name=a\\u{202e}b"
        );
        let cut = records[0]["error_text"].as_str().unwrap();
        assert!(cut.starts_with("bad \\u{202e}reversed xxx"), "{cut}");
        assert!(cut.ends_with("..."));
        assert_eq!(
            records[1]["error"],
            "network error: reset by \\u{202e}peer\\u{2066}"
        );
    }

    /// A key of a body is written into a shape, and a server chooses it:
    /// a bidi control in a key is escaped like one in a value. A URL is
    /// cut at its fragment as at its query.
    #[test]
    fn mutation_review_a_key_in_a_shape_is_escaped_and_a_fragment_is_cut() {
        let body = "{\"a\u{202e}b\": [{\"c\u{2066}d\": 1}]}";
        let (t, out) = traced(2, vec![Ok(answer(200, &[], body))]);
        t.send(&Request::get("https://api.example.test/x")).unwrap();
        let text = out.text();
        assert!(
            !text.contains('\u{202e}') && !text.contains('\u{2066}'),
            "{text}"
        );
        assert_eq!(
            out.records()[0]["response_shape"],
            "{a\\u{202e}b: [1: {c\\u{2066}d: number}]}"
        );
        assert_eq!(
            without_query("https://h.example.test/p#frag"),
            "https://h.example.test/p"
        );
        assert_eq!(
            without_query("https://h.example.test/p?q=1#frag"),
            "https://h.example.test/p"
        );
    }

    /// Review finding (2026-12-15), fixed since: `error_text` was the body
    /// of an error answer with only email addresses, UUIDs, and digit runs
    /// replaced, so an error answer that echoed a value under a key that
    /// looks like a secret put that value into the trace at every level.
    /// An answer that is JSON now goes through the hiding of level 3 first
    /// (`error_text`), and `level_three_writes_bodies_and_hides_secret_like_keys`
    /// pins `"token":"<hidden>"` where it pinned the leak.
    #[test]
    fn mutation_review_an_error_answer_that_echoes_a_secret_does_not_put_it_into_the_trace() {
        for level in 1..=3 {
            let echoed = json!({"_errors": [{"code": "E003", "message": "invalid object",
                "details": {"bind_password": SECRET}}]});
            let (t, out) = traced(level, vec![Ok(answer(400, &[], &echoed.to_string()))]);
            t.send(&Request::get("https://api.example.test/x")).unwrap();
            let text = out.text();
            assert!(!text.contains(SECRET), "level {level}: {text}");
        }
    }
}

/// Tests of the security review of 2026-12-15. Each fails as long as the
/// finding it names stands.
#[cfg(test)]
mod sec_review {
    use super::*;
    use crate::json::json;
    use std::collections::VecDeque;
    use std::sync::Mutex as M;

    const SECRET: &str = "example-secret-value";

    #[derive(Clone, Default)]
    struct Shared(Arc<M<Vec<u8>>>);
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
    }

    struct Canned(M<VecDeque<Response>>);
    impl Transport for Canned {
        fn send(&self, _: &Request) -> std::result::Result<Response, HttpError> {
            Ok(self.0.lock().unwrap().pop_front().expect("an answer"))
        }
    }

    fn traced(level: u8, answers: Vec<(u16, String)>) -> (Traced<Canned>, Shared) {
        let out = Shared::default();
        let sink = Sink::to(Box::new(out.clone()), level, "");
        let answers = answers
            .into_iter()
            .map(|(status, body)| Response {
                status,
                headers: Vec::new(),
                body: body.into_bytes(),
            })
            .collect();
        (Traced::new(Canned(M::new(answers)), Some(sink)), out)
    }

    /// `error_text` is written at every level from the raw body, so a value
    /// under a key that level 3 hides is written out at `-vv`.
    #[test]
    fn sec_review_error_text_writes_a_value_under_a_secret_like_key_at_every_level() {
        let body = json!({"_errors": [{"code": "E003", "message": "invalid object",
            "details": {"object": {"name": "gw", "pre_shared_key": {"key": SECRET},
            "bind_password": SECRET}}}]})
        .to_string();
        for level in [1, 2, 3] {
            let (t, out) = traced(level, vec![(400, body.clone())]);
            t.send(&Request::post("https://api.example.test/x"))
                .unwrap();
            assert!(
                !out.text().contains(SECRET),
                "level {level} writes a secret of an error answer: {}",
                out.text()
            );
        }
    }

    /// A body of level 3 is JSON-escaped only, which leaves DEL, the C1
    /// controls, and the bidi format characters as they are.
    #[test]
    fn sec_review_level_three_bodies_reach_the_terminal_without_printable() {
        let body = json!({"data": [{"name": "a\u{202e}b", "description": "x\u{9b}31my\u{7f}",
            "k\u{2066}ey": 1}]})
        .to_string();
        let (t, out) = traced(3, vec![(200, body)]);
        t.send(&Request::get("https://api.example.test/x")).unwrap();
        let text = out.text();
        let raw: Vec<char> = text
            .chars()
            .filter(|c| crate::text::is_unsafe_for_terminal(*c) && *c != '\n')
            .collect();
        assert!(raw.is_empty(), "unescaped in the trace: {raw:?}");
    }

    /// An object with `value` at `path` (a registry secret path).
    fn at(path: &str, value: &str) -> Value {
        let path = path.split("@!").next().unwrap();
        let mut v = Value::from(value);
        for part in path.rsplit('.') {
            let key = if part == "*" { "anything" } else { part };
            let mut fields = json::Map::new();
            fields.insert(key.to_string(), v);
            v = Value::Object(fields);
        }
        v
    }

    /// Every path the registries call a secret must be hidden at level 3.
    #[test]
    fn sec_review_level_three_hides_every_secret_path_of_the_registries() {
        let mut escaped = Vec::new();
        for c in crate::client::all_collections() {
            for path in c.secret.paths {
                let value = match path.strip_suffix("@url") {
                    Some(plain) => at(plain, &format!("https://u:{SECRET}@feeds.example/l.txt")),
                    None => at(path, SECRET),
                };
                if hidden(&value).to_string().contains(SECRET) {
                    escaped.push(format!("{}: {path}", c.name));
                }
            }
        }
        for api in crate::scope::TENANT_APIS {
            for c in api.collections {
                let flagged = c.secret.flags.iter().map(|(_, path)| path);
                let objects = c.secret.flag_objects.iter().map(|(_, path)| path);
                for path in c.secret.paths.iter().chain(flagged).chain(objects) {
                    if hidden(&at(path, SECRET)).to_string().contains(SECRET) {
                        escaped.push(format!("{}/{}: {path}", api.name, c.name));
                    }
                }
            }
        }
        escaped.sort();
        escaped.dedup();
        assert!(
            escaped.is_empty(),
            "{} secret paths are written at -vvvv:\n{}",
            escaped.len(),
            escaped.join("\n")
        );
    }

    /// The request URL picks the secret paths: the collection of a folder
    /// listing, every collection of a tenant-level API, and every path of
    /// every registry for a URL this version does not know. A path of
    /// another collection is not applied to a known one.
    #[test]
    fn the_request_url_picks_the_secret_paths_of_its_collection() {
        let strata = "https://api.strata.paloaltonetworks.com";
        // No word of `SECRET_WORDS` is in these keys, so only the paths
        // of the registry hide the value.
        let profile = json!({"data": [{"name": "h", "format": {"traffic": {
            "url_format": SECRET}}}]});
        let known = Rules::of(&format!(
            "{strata}/config/objects/v1/http-server-profiles?folder=All&limit=200"
        ));
        assert!(!known.hide(&profile).to_string().contains(SECRET));
        let by_id = Rules::of(&format!(
            "{strata}/config/objects/v1/http-server-profiles/00000000-0000-4000-8000-000000000001"
        ));
        assert!(!by_id.hide(&profile).to_string().contains(SECRET));
        let other = Rules::of(&format!("{strata}/config/objects/v1/addresses?folder=All"));
        assert!(other.hide(&profile).to_string().contains(SECRET));
        let unknown = Rules::of("https://api.example.test/somewhere");
        assert!(!unknown.hide(&profile).to_string().contains(SECRET));
        // A rulebase path has a move request behind a colon.
        let moved = Rules::of(&format!(
            "{strata}/config/security/v1/security-rules/00000000-0000-4000-8000-000000000001:move"
        ));
        assert!(moved.secrets.len() < every_secret_path().len());
        // A tenant-level API is known by its host and prefix.
        let edl = json!({"data": [{"name": "e", "url": "https://h.example/l",
            "auth": {"basic": {"user": "u", "word": SECRET}}}]});
        for api in crate::scope::TENANT_APIS {
            let url = format!("{}{}/x", api.base_url, api.prefix);
            let rules = Rules::of(&url);
            let own: Vec<&str> = api.collections.iter().flat_map(tenant_paths).collect();
            assert_eq!(rules.secrets, own.as_slice(), "{}", api.name);
            assert_eq!(rules.hide(&edl), edl, "{}", api.name);
        }
        // Only the folders listing hides the name of a device entry.
        let device = json!({"name": "n", "type": "on-prem"});
        assert_eq!(other.hide(&device), device);
        let folders = Rules::of(&format!("{strata}/config/setup/v1/folders?limit=200"));
        assert_eq!(
            folders.hide(&device),
            json!({"name": HIDDEN, "type": "on-prem"})
        );
    }

    /// The folders listing names a firewall by its serial number, which
    /// level 3 writes although it hides `serial_number`.
    #[test]
    fn sec_review_level_three_writes_the_serial_number_that_names_a_device() {
        let body = json!({"data": [{"id": "i", "name": "007951000123456", "parent": "All",
            "type": "on-prem", "serial_number": "007951000123456", "model": "PA-440",
            "device_only": true}], "limit": 200, "offset": 0, "total": 1})
        .to_string();
        let (t, out) = traced(3, vec![(200, body)]);
        t.send(&Request::get(
            "https://api.example.test/config/setup/v1/folders?limit=200",
        ))
        .unwrap();
        assert!(!out.text().contains("007951000123456"), "{}", out.text());
    }

    /// A URL with user info is a secret in the registries (`secret_urls`,
    /// `url_format`); level 3 writes it.
    #[test]
    fn sec_review_level_three_writes_a_url_with_user_info() {
        let body = json!({"data": [{"name": "edl", "url": "https://user:hunter2@host.example/l"}]})
            .to_string();
        let (t, out) = traced(3, vec![(200, body)]);
        t.send(&Request::get("https://api.example.test/x")).unwrap();
        assert!(!out.text().contains("hunter2"), "{}", out.text());
    }

    /// The check for a symbolic link and the open are two steps, and the
    /// open follows a link that is put there in between. This scans the
    /// source, because a race cannot be run in a test.
    #[test]
    fn sec_review_the_trace_file_is_opened_without_following_a_link() {
        let source = include_str!("trace.rs");
        let create = source
            .split("pub fn create(")
            .nth(1)
            .and_then(|rest| rest.split("pub fn to(").next())
            .unwrap();
        assert!(
            create.contains("custom_flags") || create.contains("create_new(true)"),
            "Sink::create opens the path with neither O_NOFOLLOW nor create_new"
        );
    }
}

/// Tests of the transport security audit of 2026-12-17. Each fails as long
/// as the finding it names stands.
#[cfg(test)]
mod audit {
    use super::*;
    use crate::scratch::Scratch;
    use std::collections::VecDeque;
    use std::sync::Mutex as M;

    #[derive(Clone, Default)]
    struct Shared(Arc<M<Vec<u8>>>);
    impl Write for Shared {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct Canned(M<VecDeque<Response>>);
    impl Transport for Canned {
        fn send(&self, _: &Request) -> std::result::Result<Response, HttpError> {
            Ok(self.0.lock().unwrap().pop_front().expect("an answer"))
        }
    }

    /// A server, a WAF, or an intercepting proxy that answers an error page
    /// which echoes the request headers puts the bearer token into
    /// `error_text`, which is written at every level, `-vv` included. The
    /// trace knows the token (it holds the request) and could take it out.
    #[test]
    fn audit_an_error_answer_that_reflects_the_bearer_token_is_not_traced() {
        const TOKEN: &str = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzdmMifQ.c2lnbmF0dXJlLXJlZmxlY3RlZA";
        let bodies = [
            // HTML of a proxy debug page.
            format!(
                "<html><body><h1>400 Bad Request</h1><pre>GET /config/objects/v1/addresses\n\
                 Authorization: Bearer {TOKEN}\nUser-Agent: scmuggler/0.1.0</pre></body></html>"
            ),
            // JSON whose key is no secret-like word.
            format!(r#"{{"message": "token rejected", "request": {{"auth": "Bearer {TOKEN}"}}}}"#),
        ];
        for level in 1..=3 {
            for body in &bodies {
                let out = Shared::default();
                let sink = Sink::to(Box::new(out.clone()), level, "");
                let answers = VecDeque::from([Response {
                    status: 400,
                    headers: Vec::new(),
                    body: body.clone().into_bytes(),
                }]);
                let t = Traced::new(Canned(M::new(answers)), Some(sink));
                let req = Request::get(
                    "https://api.strata.paloaltonetworks.com/config/objects/v1/addresses?folder=All",
                )
                .header("Authorization", format!("Bearer {TOKEN}"));
                t.send(&req).unwrap();
                let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
                assert!(
                    !text.contains("c2lnbmF0dXJlLXJlZmxlY3RlZA"),
                    "level {level}: the trace holds the access token: {text}"
                );
            }
        }
    }

    /// `Sink::create` refuses a symbolic link but opens, truncates, chmods,
    /// and writes through a hard link. In a shared directory a name that is
    /// a second link to another file of the user's (on systems without
    /// `fs.protected_hardlinks`, or for a link the user made by mistake)
    /// makes `--trace-file` empty that file and replace it with tenant
    /// config. The opened file should have one link and belong to the user.
    #[cfg(unix)]
    #[test]
    fn audit_a_trace_file_path_that_is_a_hard_link_is_refused() {
        let dir = Scratch::new("audit-trace-hardlink");
        std::fs::create_dir_all(dir.join("")).unwrap();
        let precious = dir.join("precious.toml");
        std::fs::write(&precious, "keep me\n").unwrap();
        let link = dir.join("trace.jsonl");
        std::fs::hard_link(&precious, &link).unwrap();
        let result = Sink::create(&link, 1);
        assert_eq!(
            std::fs::read_to_string(&precious).unwrap(),
            "keep me\n",
            "the file behind a hard link was emptied"
        );
        assert!(
            result.is_err(),
            "a trace file path that is a hard link to another file is accepted"
        );
    }
}

/// Security review of the fix pass of 2026-12-17 (fix34-sec). Each test
/// fails as long as the finding it names stands.
#[cfg(test)]
mod fix34sec {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex as M;

    #[derive(Clone, Default)]
    struct Shared(Arc<M<Vec<u8>>>);
    impl Write for Shared {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct Canned(M<VecDeque<Response>>);
    impl Transport for Canned {
        fn send(&self, _: &Request) -> std::result::Result<Response, HttpError> {
            Ok(self.0.lock().unwrap().pop_front().expect("an answer"))
        }
    }

    /// Sends one GET of `url` at `level` with a bearer token, answered
    /// with `status` and `body`, and gives the trace text.
    fn traced(level: u8, url: &str, token: &str, status: u16, body: &str) -> String {
        let out = Shared::default();
        let sink = Sink::to(Box::new(out.clone()), level, "");
        let answers = VecDeque::from([Response {
            status,
            headers: Vec::new(),
            body: body.as_bytes().to_vec(),
        }]);
        let t = Traced::new(Canned(M::new(answers)), Some(sink));
        let req = Request::get(url).header("Authorization", format!("Bearer {token}"));
        t.send(&req).unwrap();
        let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
        text
    }

    /// `without_credentials` hides the token in the raw bytes, and then
    /// `error_text` (every level) and the level-3 body parse the JSON and
    /// write it out again. A JSON string that spells one character of the
    /// token as a `\u` escape is not matched in the raw bytes, and the
    /// parse decodes it, so the trace writes the token in clear.
    #[test]
    fn fix34sec_a_json_escaped_token_is_not_decoded_into_the_trace() {
        const TOKEN: &str = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzdmMifQ.c2VjcmV0LXNpZ25hdHVyZQ";
        // A backslash, `u0065` (the letter e), then the rest of the token.
        let escaped = format!("{}u0065{}", char::from(92u8), &TOKEN[1..]);
        assert!(!escaped.contains(TOKEN));
        let body = format!(r#"{{"message": "denied", "echo": "Bearer {escaped}"}}"#);
        let url = "https://api.strata.paloaltonetworks.com/config/objects/v1/tags?folder=All";
        for level in 1..=3 {
            let text = traced(level, url, TOKEN, 400, &body);
            assert!(
                !text.contains("c2VjcmV0LXNpZ25hdHVyZQ"),
                "level {level}: the decoded token is in the trace: {text}"
            );
        }
    }

    /// A `secret_urls` field (the URL of a resolver EDL) with a credential
    /// in its query is hidden in a snapshot since the fix pass
    /// (`scope::is_secret_url`), but level 3 of the trace hides only a
    /// URL with user info (`is_url_with_user_info`), so it writes the
    /// token the snapshot leaves out.
    #[test]
    fn fix34sec_level_three_hides_a_url_whose_query_holds_a_credential() {
        let body = r#"{"data": [{"id": "1", "name": "feed", "url": "https://feeds.example/list.txt?token=feedsecret0123456789"}], "limit": 200, "offset": 0, "total": 1}"#;
        let url = "https://api.strata.paloaltonetworks.com/adns-resolver/v1/edls";
        let text = traced(3, url, "tok-1", 200, body);
        assert!(
            !text.contains("feedsecret0123456789"),
            "the level-3 trace holds the query credential of an EDL URL: {text}"
        );
    }

    /// The fix pass leaves every item with a `device` key out of a folder
    /// listing before anything is stored, because the device is a serial
    /// number. Level 3 of the trace writes the raw listing and hides a
    /// device's `name` only in the folders listing, so the serial of a
    /// device-scoped object of a collection listing reaches the trace.
    #[test]
    fn fix34sec_level_three_does_not_write_the_serial_of_a_device_scoped_item() {
        let serial = "007951000123456";
        let body = format!(
            r#"{{"data": [{{"id": "00000000-0000-4000-8000-000000000001", "name": "fw-local", "device": "{serial}"}}], "limit": 200, "offset": 0, "total": 1}}"#
        );
        let url =
            "https://api.strata.paloaltonetworks.com/config/objects/v1/tags?folder=All&limit=200&offset=0";
        let text = traced(3, url, "tok-1", 200, &body);
        assert!(
            !text.contains(serial),
            "the level-3 trace holds the device serial of a device-scoped item: {text}"
        );
    }
}

/// Security review of the second fix pass of item 34 (fix34b-sec). Each
/// test fails as long as the finding it names stands.
#[cfg(test)]
mod fix34bsec {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex as M;

    #[derive(Clone, Default)]
    struct Shared(Arc<M<Vec<u8>>>);
    impl Write for Shared {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct Canned(M<VecDeque<Response>>);
    impl Transport for Canned {
        fn send(&self, _: &Request) -> std::result::Result<Response, HttpError> {
            Ok(self.0.lock().unwrap().pop_front().expect("an answer"))
        }
    }

    fn traced(level: u8, url: &str, status: u16, body: &str) -> String {
        let out = Shared::default();
        let sink = Sink::to(Box::new(out.clone()), level, "");
        let answers = VecDeque::from([Response {
            status,
            headers: Vec::new(),
            body: body.as_bytes().to_vec(),
        }]);
        let t = Traced::new(Canned(M::new(answers)), Some(sink));
        let req = Request::get(url).header("Authorization", "Bearer tok-1");
        t.send(&req).unwrap();
        let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
        text
    }

    /// The fix hides a string under a key named exactly `device`. A
    /// `device` that holds a list of serials or an object with the serial
    /// under `name` passes into a level-3 trace.
    /// The export leaves such items out whatever the value is
    /// (`names_a_device`), so the trace is the one place they show.
    #[test]
    fn fix34bsec_level_three_hides_a_device_serial_in_any_shape() {
        let serial = "007951000123456";
        let url =
            "https://api.strata.paloaltonetworks.com/config/objects/v1/tags?folder=All&limit=200&offset=0";
        let mut leaked = Vec::new();
        for (shape, device) in [
            ("list", format!(r#""device": ["{serial}"]"#)),
            ("object", format!(r#""device": {{"name": "{serial}"}}"#)),
        ] {
            let body = format!(
                r#"{{"data": [{{"id": "00000000-0000-4000-8000-000000000001", "name": "fw-local", {device}}}], "limit": 200, "offset": 0, "total": 1}}"#
            );
            if traced(3, url, 200, &body).contains(serial) {
                leaked.push(shape);
            }
        }
        assert!(
            leaked.is_empty(),
            "the serial reached the trace as: {leaked:?}"
        );
    }

    /// `is_secret_url` of the trace still requires `://`, while
    /// `scope::is_secret_url`, which hides the value in a snapshot, also
    /// takes a scheme-relative URL (`//user:pw@host`) and a URL without a
    /// scheme (`user:pw@host/path`). A level-3 trace of a tenant listing
    /// therefore writes a password that the snapshot of the same listing
    /// hides.
    #[test]
    fn fix34bsec_level_three_hides_a_url_with_user_info_but_no_scheme() {
        let url = "https://api.strata.paloaltonetworks.com/adns-resolver/v1/edls";
        let mut leaked = Vec::new();
        for feed in [
            "//feeduser:feedpw0123456789@feeds.example/l.txt",
            "feeduser:feedpw0123456789@feeds.example/l.txt",
        ] {
            assert!(crate::scope::is_secret_url(feed), "{feed}");
            let body = format!(
                r#"{{"data": [{{"id": "1", "name": "feed", "url": "{feed}"}}], "limit": 200, "offset": 0, "total": 1}}"#
            );
            if traced(3, url, 200, &body).contains("feedpw0123456789") {
                leaked.push(feed);
            }
        }
        assert!(
            leaked.is_empty(),
            "the level-3 trace holds the password of: {leaked:?}"
        );
    }
}

#[cfg(test)]
mod fix34c_bug {
    use super::*;
    use crate::json::json;

    /// The third pass dropped the `://` requirement of the trace's
    /// `is_secret_url`, so a URL with user info but no scheme is hidden at
    /// level 3. `scope::has_user_info` takes everything before the first
    /// `/`, `?`, or `#` for the authority, so every plain email address and
    /// every `user@domain` account name is now taken for a URL with user
    /// info and hidden in a level-3 body: the recipients of an email log
    /// forwarding profile, the account names of a DLP endpoint policy or a
    /// SaaS user list. `docs/tracing.md` lists URLs that hold a user name or
    /// password (`user:pw@host/path`), not addresses; a level-3 trace is
    /// the one place where a user sees a body as it is.
    #[test]
    fn fix34c_an_email_address_in_a_level_three_body_is_no_url_with_user_info() {
        let body = json!({"recipients": ["ops@example.com"], "upn": "jdoe@corp.example"});
        let shown = hidden(&body).to_string();
        assert!(
            shown.contains("ops@example.com") && shown.contains("jdoe@corp.example"),
            "plain addresses were hidden as URLs with user info: {shown}"
        );
        let url = json!({"u": "user:pw@feeds.example/l.txt"});
        assert!(!hidden(&url).to_string().contains("pw@"));
    }
}

/// Security review of item 52 (stored secrets). Each test fails as long as
/// the finding it names stands.
#[cfg(test)]
mod rev52_sec {
    use super::*;
    use crate::json::json;
    use std::collections::VecDeque;
    use std::sync::Mutex as M;

    const STORED: &str =
        "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

    #[derive(Clone, Default)]
    struct Shared(Arc<M<Vec<u8>>>);
    impl Write for Shared {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct Canned(M<VecDeque<Response>>);
    impl Transport for Canned {
        fn send(&self, _: &Request) -> std::result::Result<Response, HttpError> {
            Ok(self.0.lock().unwrap().pop_front().expect("an answer"))
        }
    }

    /// Item 59: a list URL with a credential is now kept and sent (before,
    /// such a list was never written). The trace and the client hide the
    /// sent URL only as one whole string, so a refusal that names the
    /// authority or the credential parameter of the URL, and not the whole
    /// URL, shows the password in `error_text` at every level. The header
    /// value and the app setting of the same change are hidden.
    #[test]
    fn rev59_sec_a_refusal_that_names_part_of_a_sent_list_url_is_not_traced() {
        let base = "https://api.strata.paloaltonetworks.com/config";
        let cases = [
            (
                format!("{base}/objects/v1/http-server-profiles"),
                json!({"folder": "All", "name": "h", "format": {"system": {
                    "url_format": "Uf9-zz1-long",
                    "headers": [{"name": "A", "value": "Hv7-qq2-long"}],
                    "params": [{"name": "p", "value": "Pv3"}]}}}),
                "bad Uf9-zz1-long and Hv7-qq2-long and Pv3".to_string(),
                // A value under eight characters at a key that is not named
                // like a secret (`Pv3`) is left, so that an error text
                // stays readable (bug review of item 59).
                vec!["Uf9-zz1-long", "Hv7-qq2-long"],
            ),
            (
                format!("{base}/mobile-agent/v1/agent-profiles?folder=Mobile%20Users"),
                json!({"name": "a", "gp_app_config": {"config": [
                    {"name": "connect-method", "value": "user-logon"},
                    {"name": "uninstall", "value": "Un1-pw9-long"}]}}),
                "uninstall Un1-pw9-long is invalid".to_string(),
                vec!["Un1-pw9-long"],
            ),
            (
                format!("{base}/objects/v1/external-dynamic-lists"),
                json!({"folder": "All", "name": "e", "type": {"ip": {
                    "url": "https://feeduser:Ed1-pw77@feeds.example/l.txt?token=Tk9-zz8812"}}}),
                "cannot reach feeduser:Ed1-pw77@feeds.example (token=Tk9-zz8812)".to_string(),
                vec!["Ed1-pw77", "Tk9-zz8812"],
            ),
        ];
        for (url, sent, message, secrets) in cases {
            let body = json!({"_errors": [{"code": "API_I00013", "message": (message),
                "details": {}}]})
            .to_string();
            for level in 1..=3 {
                let out = Shared::default();
                let sink = Sink::to(Box::new(out.clone()), level, "");
                let answers = VecDeque::from([Response {
                    status: 400,
                    headers: Vec::new(),
                    body: body.clone().into_bytes(),
                }]);
                let t = Traced::new(Canned(M::new(answers)), Some(sink));
                let req = Request::post(&url)
                    .header("Authorization", "Bearer tok-1")
                    .json(&sent);
                t.send(&req).unwrap();
                let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
                for secret in &secrets {
                    assert!(
                        !text.contains(secret),
                        "level {level}: the trace holds {secret}: {text}"
                    );
                }
            }
        }
    }

    /// End-of-round review: `sent_secrets` takes every string under a key
    /// whose name holds `credential` (or `community`, `pass`, `secret`,
    /// `psk`) for a secret of any length, and `http::hide_values` hides a
    /// whole answer that holds such a text in another letter case. A URL
    /// access profile lists URL categories under `credential_enforcement`,
    /// so the trace of its write shows nothing of the answer.
    #[test]
    fn final_bug_a_category_under_credential_enforcement_does_not_blank_the_answer() {
        let url = "https://api.strata.paloaltonetworks.com/config/security/v1/url-access-profiles";
        let sent = json!({"folder": "All", "name": "block-malware",
            "description": "Blocks Malware and phishing sites",
            "block": ["malware", "phishing"],
            "credential_enforcement": {"mode": {"ip_user": {}}, "log_severity": "medium",
                "block": ["malware"]}});
        let refusal = json!({"_errors": [{"code": "API_I00013", "message":
            "block -> malware 'malware' is not a valid reference", "details": {}}]});
        for (status, body, wanted) in [
            (201, sent.to_string(), "\"response_body\":{"),
            (
                400,
                refusal.to_string(),
                "'malware' is not a valid reference",
            ),
        ] {
            let out = Shared::default();
            let sink = Sink::to(Box::new(out.clone()), 3, "");
            let answers = VecDeque::from([Response {
                status,
                headers: Vec::new(),
                body: body.into_bytes(),
            }]);
            let t = Traced::new(Canned(M::new(answers)), Some(sink));
            let req = Request::post(url)
                .header("Authorization", "Bearer tok-1")
                .json(&sent);
            t.send(&req).unwrap();
            let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
            assert!(
                text.contains(wanted),
                "status {status}: the trace hides the answer: {text}"
            );
            assert!(
                text.contains("\"name\":\"block-malware\""),
                "status {status}: the trace hides the name of the profile: {text}"
            );
        }
    }

    /// End-of-round review: the bug review of item 59 raised the length
    /// from which a text at a registry secret path is hidden in an echo to
    /// eight characters, for the kept texts of that item. A SCEP challenge
    /// is a real secret under a key that is not named like one
    /// (`scep_challenge.fixed`, the case of `rev58_sec`), so one of seven
    /// characters that the API echoes is traced at every level again.
    #[test]
    fn final_bug_a_short_secret_at_a_registry_secret_path_is_not_traced_when_echoed() {
        let url = "https://api.strata.paloaltonetworks.com/config/identity/v1/scep-profiles";
        let secret = "Zq7-xyz";
        let sent = json!({"folder": "All", "name": "s", "scep_challenge": {"fixed": secret}});
        let body = json!({"_errors": [{"code": "API_I00013", "message":
            (format!("value '{secret}' is invalid")), "details": {}}]})
        .to_string();
        for level in 1..=3 {
            let out = Shared::default();
            let sink = Sink::to(Box::new(out.clone()), level, "");
            let answers = VecDeque::from([Response {
                status: 400,
                headers: Vec::new(),
                body: body.clone().into_bytes(),
            }]);
            let t = Traced::new(Canned(M::new(answers)), Some(sink));
            let req = Request::post(url)
                .header("Authorization", "Bearer tok-1")
                .json(&sent);
            t.send(&req).unwrap();
            let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
            assert!(
                !text.contains(secret),
                "level {level}: the trace holds the sent secret: {text}"
            );
        }
    }

    /// Item 58: a create now carries the text of a converted secret. The
    /// trace finds what the request sent by key NAME (`sent_secrets`), and
    /// two registry secret paths end in a key with none of `SECRET_WORDS`:
    /// `scep_challenge.fixed` (which `convert` fills from a `p` field) and
    /// `format.*.headers.value`. An API words a refusal with part of the
    /// request (seen live), so such a secret that the answer echoes inside
    /// a message is in `error_text` at every level. A secret of fewer than
    /// four characters under `secret` gets through the same way.
    #[test]
    fn rev58_sec_a_plain_secret_under_a_key_without_a_secret_word_is_not_traced_when_echoed() {
        for (url, sent, secret) in [
            (
                "https://api.strata.paloaltonetworks.com/config/identity/v1/scep-profiles",
                json!({"folder": "All", "name": "s",
                    "scep_challenge": {"fixed": "Chall3nge-Zq7"}}),
                "Chall3nge-Zq7",
            ),
            (
                "https://api.strata.paloaltonetworks.com/config/identity/v1/radius-server-profiles",
                json!({"folder": "All", "name": "r",
                    "server": [{"name": "r1", "secret": "Zq7"}]}),
                "Zq7",
            ),
        ] {
            let body = json!({"_errors": [{"code": "API_I00013", "message":
                (format!("value '{secret}' is invalid")), "details": {}}]})
            .to_string();
            for level in 1..=3 {
                let out = Shared::default();
                let sink = Sink::to(Box::new(out.clone()), level, "");
                let answers = VecDeque::from([Response {
                    status: 400,
                    headers: Vec::new(),
                    body: body.clone().into_bytes(),
                }]);
                let t = Traced::new(Canned(M::new(answers)), Some(sink));
                let req = Request::post(url)
                    .header("Authorization", "Bearer tok-1")
                    .json(&sent);
                t.send(&req).unwrap();
                let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
                assert!(
                    !text.contains(secret),
                    "level {level}: the trace holds the sent secret: {text}"
                );
            }
        }
    }

    /// Item 57: a passphrase the user typed for a key file has 1 to 31
    /// characters, and `sent_secrets` hides only strings of eight or more.
    /// The API words a refusal with part of the request (seen live for the
    /// key file), so a short passphrase it echoes is in `error_text` at
    /// every level and in the level-3 `response_body`.
    #[test]
    fn rev57_sec_a_short_typed_passphrase_that_the_api_echoes_is_not_traced() {
        let sent = json!({"folder": "All", "name": "c", "format": "pem",
            "certificate_file": "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg==",
            "key_file": "TFMwdExTMUNSVWRKVGlCRlRrTlNXVkJVUlVRPQ==", "passphrase": "Zq7!xW"});
        let body = json!({"_errors": [{"code": "API_I00035", "message": "Invalid Request Payload",
            "details": ["\"passphrase\" is invalid, value: Zq7!xW"]}]})
        .to_string();
        for level in 1..=3 {
            let out = Shared::default();
            let sink = Sink::to(Box::new(out.clone()), level, "");
            let answers = VecDeque::from([Response {
                status: 400,
                headers: Vec::new(),
                body: body.clone().into_bytes(),
            }]);
            let t = Traced::new(Canned(M::new(answers)), Some(sink));
            let req = Request::post(
                "https://api.strata.paloaltonetworks.com/config/identity/v1/certificates:import",
            )
            .header("Authorization", "Bearer tok-1")
            .json(&sent);
            t.send(&req).unwrap();
            let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
            assert!(
                !text.contains("Zq7!xW"),
                "level {level}: the trace holds the typed passphrase: {text}"
            );
        }
    }

    /// The certificate import sends the private key as base64 under
    /// `key_file` and a passphrase, and the API words a refusal with part
    /// of the request (seen live). `masked_text` knows a PEM key block and
    /// a passphrase scmuggler made; it does not know the base64 of a key
    /// file or a passphrase of another form, and the trace sits below the
    /// client, which hides both by value. So `error_text` (every level)
    /// and the level-3 `response_body` hold them.
    #[test]
    fn rev54_sec_an_import_refusal_that_echoes_the_key_file_or_passphrase_is_not_traced() {
        let key = format!(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\n{}\n-----END ENCRYPTED PRIVATE KEY-----\n",
            "MIIFHDBOBgkqhkiG9w0BBQ0wQTApBgkqhkiG9w0BBQww".repeat(4)
        );
        let b64 = crate::http::base64_encode(key.as_bytes());
        let sent = json!({"folder": "All", "name": "c", "format": "pem",
            "certificate_file": "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg==",
            "key_file": (b64.clone()), "passphrase": "Typed-Pass-Phrase-9"});
        let bodies = [
            json!({"_errors": [{"code": "API_I00035", "message": "Invalid Request Payload",
                "details": [(format!("\"key_file\" is invalid, value: {b64}"))]}]})
            .to_string(),
            json!({"_errors": [{"code": "API_I00035", "message": "Invalid Request Payload",
                "details": ["\"passphrase\" is invalid, value: Typed-Pass-Phrase-9"]}]})
            .to_string(),
        ];
        for level in 1..=3 {
            for body in &bodies {
                let out = Shared::default();
                let sink = Sink::to(Box::new(out.clone()), level, "");
                let answers = VecDeque::from([Response {
                    status: 400,
                    headers: Vec::new(),
                    body: body.clone().into_bytes(),
                }]);
                let t = Traced::new(Canned(M::new(answers)), Some(sink));
                let req = Request::post(
                    "https://api.strata.paloaltonetworks.com/config/identity/v1/certificates:import",
                )
                .header("Authorization", "Bearer tok-1")
                .json(&sent);
                t.send(&req).unwrap();
                let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
                assert!(
                    !text.contains(&b64[..40]) && !text.contains("Typed-Pass-Phrase-9"),
                    "level {level}: the trace holds what the import request sent: {text}"
                );
            }
        }
    }

    /// Since item 52 a write carries a stored secret. The config API words
    /// a refusal with the refused value inside the message text (seen live:
    /// `'$ethernet1_1.102' is invalid`, `ip-address $INTERNAL-GW is an
    /// invalid ipv4/v6 address`), so a refused secret comes back in a
    /// string that is at no secret path. `ScmClient::send_with` takes the
    /// stored secrets of the sent body out of the `ClientError`
    /// (`stored_secrets_anywhere`); the trace does not, so `error_text`
    /// (every level, `-vv` included, on stderr or in the trace file) and
    /// the level-3 `response_body` hold the secret.
    #[test]
    fn rev52_sec_an_error_answer_that_names_the_sent_stored_secret_is_not_traced() {
        let sent = json!({"folder": "All", "name": "r", "protocol": {"PAP": {}},
            "server": [{"name": "s1", "ip_address": "192.0.2.11", "port": 1812, "secret": STORED}]});
        let bodies = [
            json!({"_errors": [{"code": "API_I00013", "message": "Invalid Object",
                "details": {"errorType": "Invalid Object", "message": [
                    (format!("server -> s1 -> secret '{STORED}' is invalid"))]}}],
                "_request_id": "x"})
            .to_string(),
            format!("<html><pre>secret '{STORED}' is invalid</pre></html>"),
        ];
        for level in 1..=3 {
            for body in &bodies {
                let out = Shared::default();
                let sink = Sink::to(Box::new(out.clone()), level, "");
                let answers = VecDeque::from([Response {
                    status: 400,
                    headers: Vec::new(),
                    body: body.clone().into_bytes(),
                }]);
                let t = Traced::new(Canned(M::new(answers)), Some(sink));
                let req = Request::post(
                    "https://api.strata.paloaltonetworks.com/config/identity/v1/radius-server-profiles",
                )
                .header("Authorization", "Bearer tok-1")
                .json(&sent);
                t.send(&req).unwrap();
                let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
                assert!(
                    !text.contains("BBBBBBBBBBBBBBBBBBBB"),
                    "level {level}: the trace holds the stored secret the request sent: {text}"
                );
            }
        }
    }
}

/// Mutation review of item 58: a sent secret of four characters is hidden
/// in a server answer, because a converted secret goes out as its text.
#[cfg(test)]
mod rev58_mut {
    use super::*;
    use crate::json::json;

    #[test]
    fn rev58_mut_a_sent_secret_of_four_characters_is_hidden_and_one_of_three_is_not() {
        let sent = json!({"name": "radius-one", "server": [
            {"name": "s1", "secret": "abcd"}, {"name": "s2", "secret": "abc"}],
            "bind_password": "x"});
        let mut hidden = Vec::new();
        sent_secrets(&sent, false, &mut hidden);
        hidden.sort();
        // Since the end-of-round review the key names find only texts of
        // eight or more characters; a short secret is found by its
        // registry path (`snapshot::secrets_to_hide`).
        assert!(hidden.is_empty(), "{hidden:?}");
        let mut under = Vec::new();
        sent_secrets(&json!(["abcdefgh", "abc"]), true, &mut under);
        assert_eq!(under, ["abcdefgh"]);
        let radius = crate::client::collection_named("radius-server-profiles")
            .unwrap()
            .1;
        let mut placed = crate::snapshot::secrets_to_hide(&sent, radius.secret.paths, &[]);
        placed.sort();
        assert_eq!(placed, ["abc", "abcd"]);
    }
}

/// End-of-round security review (items 52 to 61).
#[cfg(test)]
mod final_sec {
    use super::*;
    use crate::json::json;
    use std::collections::VecDeque;
    use std::sync::Mutex as M;

    #[derive(Clone, Default)]
    struct Shared(Arc<M<Vec<u8>>>);
    impl Write for Shared {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct Canned(M<VecDeque<Response>>);
    impl Transport for Canned {
        fn send(&self, _: &Request) -> std::result::Result<Response, HttpError> {
            Ok(self.0.lock().unwrap().pop_front().expect("an answer"))
        }
    }

    /// A refusal that names a sent secret cut short (seen live for a
    /// passphrase over the limit) puts its start into `error_text` at
    /// every level: the sent texts are hidden only as whole strings.
    #[test]
    fn final_sec_a_cut_echo_of_a_sent_secret_is_not_traced() {
        let secret = "Sup3rSecretRadiusKey-0123456789abcdefXYZ";
        let sent = json!({"folder": "All", "name": "r",
            "server": [{"name": "r1", "secret": (secret)}]});
        let body = json!({"_errors": [{"code": "API_I00013", "message":
            (format!("secret '{}' Node can be at most 31 characters", &secret[..31])),
            "details": {}}]})
        .to_string();
        for level in 1..=3 {
            let out = Shared::default();
            let sink = Sink::to(Box::new(out.clone()), level, "");
            let answers = VecDeque::from([Response {
                status: 400,
                headers: Vec::new(),
                body: body.clone().into_bytes(),
            }]);
            let t = Traced::new(Canned(M::new(answers)), Some(sink));
            let req = Request::post(
                "https://api.strata.paloaltonetworks.com/config/identity/v1/radius-server-profiles",
            )
            .header("Authorization", "Bearer tok-1")
            .json(&sent);
            t.send(&req).unwrap();
            let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
            assert!(
                !text.contains(&secret[..12]),
                "level {level}: the trace holds the start of the sent secret: {text}"
            );
        }
    }
}

/// Security review of item 72.
#[cfg(test)]
mod rev72_sec {
    use super::*;
    use crate::json::json;
    use std::sync::Mutex as M;

    #[derive(Clone, Default)]
    struct Shared(Arc<M<Vec<u8>>>);
    impl Write for Shared {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct Canned(String);
    impl Transport for Canned {
        fn send(&self, _: &Request) -> std::result::Result<Response, HttpError> {
            Ok(Response {
                status: 200,
                headers: Vec::new(),
                body: self.0.clone().into_bytes(),
            })
        }
    }

    fn traced(req: &Request, answer: &str) -> String {
        let out = Shared::default();
        let sink = Sink::to(Box::new(out.clone()), 3, "");
        let t = Traced::new(Canned(answer.to_string()), Some(sink));
        t.send(req).unwrap();
        let text = out.0.lock().unwrap().clone();
        String::from_utf8(text).unwrap()
    }

    /// An export now reads each red teaming target by id. The answer
    /// repeats the request as a command line (`curl`), headers included:
    /// a snapshot drops it, and the trace writes it with its key, next to
    /// the same headers it hides.
    #[test]
    fn rev72_sec_the_command_line_of_a_target_is_not_traced_with_its_key() {
        let answer = json!({"name": "t", "connection_params": {
            "request_headers": {"X-Api-Key": "tok-33-ww"},
            "curl": "curl -H 'X-Api-Key: tok-33-ww' https://target.example.com"}});
        let url = "https://api.sase.paloaltonetworks.com/ai-red-teaming/mgmt-plane/v1/target/1";
        let text = traced(&Request::get(url), &answer.to_string());
        assert!(!text.contains("tok-33-ww"), "{text}");
    }

    /// The update of a network segment carries the serial numbers of its
    /// firewalls, which every other place of the trace hides.
    #[test]
    fn rev72_sec_the_serial_numbers_an_update_carries_are_not_traced() {
        let url = "https://api.strata.paloaltonetworks.com/iot/pub/v1/networkSegment";
        let body = json!([{"segmentId": "c1", "firewallsList": ["007951000012345"]}]);
        let text = traced(&Request::put(url).json(&body), "{}");
        assert!(!text.contains("007951000012345"), "{text}");
    }
}

#[cfg(test)]
mod rev2s;
