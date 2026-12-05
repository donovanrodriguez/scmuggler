//! Minimal Strata Cloud Manager REST client.
//!
//! Base URL: https://api.strata.paloaltonetworks.com
//! Config endpoints are versioned per domain, e.g.
//!   GET /config/objects/v1/addresses?folder=Shared&limit=200&offset=0
//!   GET /config/security/v1/security-rules?folder=Shared&position=pre
//!
//! The paths in EXPORT_PATHS and the list response shape were verified against
//! a live tenant (see "SCM API facts" in CLAUDE.md). Verify new collections the
//! same way, or against the pan.dev OpenAPI specs, before adding them.

use crate::auth::{AuthError, Authenticator, Secret, SystemClock, TokenInfo};
use crate::config::Tenant;
use crate::error;
use crate::http::{self, HttpError, Request, Response, Transport};
use crate::json::{self, Value};
use crate::retry::RetryTransport;
use crate::tls::TlsTransport;
use std::fmt;

const BASE_URL: &str = "https://api.strata.paloaltonetworks.com";

pub const FOLDERS_PATH: &str = "/config/setup/v1/folders";

/// Documented default page size for SCM list calls.
const PAGE_SIZE: usize = 200;

/// Upper bound on pages per listing, so a server that ignores `offset` or
/// reports an inflated `total` cannot keep `list_all` requesting forever.
const MAX_PAGES: usize = 10_000;

/// One exported collection: snapshot file name, API path, and query pairs that
/// select it (besides `folder` and paging).
#[derive(Debug)]
pub struct Collection {
    /// Snapshot file name; keep it filesystem-safe.
    pub name: &'static str,
    pub path: &'static str,
    pub query: &'static [(&'static str, &'static str)],
}

const SECURITY_RULES: &str = "/config/security/v1/security-rules";

const fn collection(name: &'static str, path: &'static str) -> Collection {
    Collection {
        name,
        path,
        query: &[],
    }
}

/// Config collections exported per snapshot, in dependency order (objects
/// before the policies that reference them). Security rules are split by
/// `position` because the API lists the pre and post rulebases separately.
pub const EXPORT_PATHS: &[Collection] = &[
    collection("addresses", "/config/objects/v1/addresses"),
    collection("address-groups", "/config/objects/v1/address-groups"),
    collection("services", "/config/objects/v1/services"),
    collection("service-groups", "/config/objects/v1/service-groups"),
    collection("tags", "/config/objects/v1/tags"),
    Collection {
        name: "security-rules",
        path: SECURITY_RULES,
        query: &[("position", "pre")],
    },
    Collection {
        name: "security-rules-post",
        path: SECURITY_RULES,
        query: &[("position", "post")],
    },
];

#[derive(Debug)]
pub enum ClientError {
    Auth(AuthError),
    Network {
        path: String,
        source: HttpError,
    },
    /// The API answered 401 even with a freshly fetched token.
    Unauthorized {
        path: String,
        body: String,
    },
    Status {
        path: String,
        status: u16,
        body: String,
    },
    InvalidJson {
        path: String,
        msg: String,
    },
    /// Pagination did not add up, so the listing would be incomplete or wrong.
    Pagination {
        path: String,
        msg: String,
    },
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Auth(e) => write!(f, "{e}"),
            ClientError::Network { path, source } => write!(f, "GET {path}: {source}"),
            ClientError::Unauthorized { path, body } => write!(
                f,
                "GET {path}: HTTP 401 with a fresh token; the service account may lack \
                 permission for this API. Server said: {body}"
            ),
            ClientError::Status { path, status, body } => {
                write!(f, "GET {path}: HTTP {status}: {body}")
            }
            ClientError::InvalidJson { path, msg } => write!(f, "GET {path}: invalid JSON: {msg}"),
            ClientError::Pagination { path, msg } => write!(f, "GET {path}: pagination: {msg}"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            // Auth displays the AuthError's own text, so skip it in the chain.
            ClientError::Auth(e) => e.source(),
            ClientError::Network { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<AuthError> for ClientError {
    fn from(e: AuthError) -> Self {
        ClientError::Auth(e)
    }
}

/// The transport the CLI uses: the TLS client with the proxy settings from
/// `lookup` (the environment), wrapped in the retry layer.
fn production_transport(
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<RetryTransport<TlsTransport>, HttpError> {
    Ok(RetryTransport::new(TlsTransport::from_lookup(lookup)?))
}

pub struct ScmClient {
    transport: Box<dyn Transport>,
    auth: Authenticator,
    page_size: usize,
    max_pages: usize,
}

impl ScmClient {
    /// Builds a client for a configured tenant without contacting the network.
    pub fn for_tenant(tenant: &Tenant) -> error::Result<Self> {
        let auth = Authenticator::new(
            &tenant.client_id,
            Secret::new(tenant.client_secret()?),
            &tenant.tsg_id,
            Box::new(SystemClock),
        );
        let transport = production_transport(|name| std::env::var_os(name))?;
        Ok(Self::new(Box::new(transport), auth))
    }

    /// Builds a client and fetches a token, so bad credentials fail early.
    pub fn connect(tenant: &Tenant) -> error::Result<Self> {
        let mut client = Self::for_tenant(tenant)?;
        client.authenticate()?;
        Ok(client)
    }

    pub fn new(transport: Box<dyn Transport>, auth: Authenticator) -> Self {
        Self {
            transport,
            auth,
            page_size: PAGE_SIZE,
            max_pages: MAX_PAGES,
        }
    }

    /// Fetches a new token unconditionally.
    pub fn authenticate(&mut self) -> Result<TokenInfo, ClientError> {
        Ok(self.auth.fetch(self.transport.as_ref())?)
    }

    /// GET a config collection, following offset pagination, returning all items.
    ///
    /// List responses carry `total` (verified live), so paging continues until
    /// `total` items have arrived even if the server returns short pages.
    /// Without `total`, a short page ends the listing. A listing that cannot be
    /// complete is an error rather than a short result, because a missing object
    /// would show up as a delete in diff and import: an empty page before
    /// `total` is reached, an echoed `offset` that differs from the request, a
    /// page identical to the previous one, or more than `max_pages` pages.
    /// Offset paging shifts if objects are created or deleted mid-listing, so a
    /// `total` that changes between pages or an `id` seen twice is also an
    /// error; the caller can retry the whole listing.
    /// An item in `data` that is not a JSON object is an error too, because a
    /// snapshot holding one could not be read back.
    ///
    /// `extra` query pairs go between `folder` and the paging parameters.
    pub fn list_all(
        &mut self,
        path: &str,
        folder: &str,
        extra: &[(&str, &str)],
    ) -> Result<Vec<Value>, ClientError> {
        let fail = |msg: String| ClientError::Pagination {
            path: path.to_string(),
            msg,
        };
        let mut items = Vec::new();
        let mut prev: Vec<Value> = Vec::new();
        let mut first_total: Option<u64> = None;
        let mut seen_ids = std::collections::HashSet::new();
        for _ in 0..self.max_pages {
            let offset = items.len();
            let limit = self.page_size.to_string();
            let off = offset.to_string();
            let mut query = vec![("folder", folder)];
            query.extend_from_slice(extra);
            query.extend([("limit", limit.as_str()), ("offset", off.as_str())]);
            let mut body = self.get_json(path, &query)?;
            let total = body.get("total").and_then(Value::as_u64);
            match (first_total, total) {
                (None, Some(t)) => first_total = Some(t),
                (Some(first), Some(t)) if first != t => {
                    return Err(fail(format!(
                        "total changed from {first} to {t} during the listing; the collection \
                         changed while it was being read, so retry"
                    )))
                }
                _ => {}
            }
            if let Some(echoed) = body.get("offset").and_then(Value::as_u64) {
                if echoed != offset as u64 {
                    return Err(fail(format!(
                        "requested offset {offset} but the response says offset {echoed}"
                    )));
                }
            }
            let page = match body.get_mut("data").map(Value::take) {
                Some(Value::Array(page)) => page,
                _ => {
                    return Err(ClientError::InvalidJson {
                        path: path.to_string(),
                        msg: "response has no \"data\" array".to_string(),
                    })
                }
            };
            if page.is_empty() {
                return match total {
                    Some(t) if (offset as u64) < t => Err(fail(format!(
                        "server returned an empty page after {offset} of {t} items"
                    ))),
                    _ => Ok(items),
                };
            }
            if page == prev {
                return Err(fail(format!(
                    "page at offset {offset} repeats the previous page; the server may be \
                     ignoring offset"
                )));
            }
            for id in page
                .iter()
                .filter_map(|i| i.get("id").and_then(Value::as_str))
            {
                if !seen_ids.insert(id.to_string()) {
                    return Err(fail(format!(
                        "an item id appeared more than once by offset {offset}; the collection \
                         changed while it was being read, so retry"
                    )));
                }
            }
            if let Some(i) = page.iter().position(|v| v.as_object().is_none()) {
                return Err(ClientError::InvalidJson {
                    path: path.to_string(),
                    msg: format!("item {} in \"data\" is not an object", offset + i),
                });
            }
            let got = page.len();
            items.extend_from_slice(&page);
            let done = match total {
                Some(total) => items.len() as u64 >= total,
                None => got < self.page_size,
            };
            if done {
                return Ok(items);
            }
            prev = page;
        }
        Err(fail(format!(
            "stopped after {} pages and {} items without reaching the end",
            self.max_pages,
            items.len()
        )))
    }

    /// GET one URL and parse the body as JSON, without pagination.
    pub fn get_json(&mut self, path: &str, query: &[(&str, &str)]) -> Result<Value, ClientError> {
        let url = if query.is_empty() {
            format!("{BASE_URL}{path}")
        } else {
            format!("{BASE_URL}{path}?{}", http::encode_pairs(query))
        };
        let resp = self.get(path, &url)?;
        json::parse_bytes(&resp.body).map_err(|e| ClientError::InvalidJson {
            path: path.to_string(),
            msg: e.to_string(),
        })
    }

    /// Sends an authenticated GET. On 401, drops the cached token and retries once.
    fn get(&mut self, path: &str, url: &str) -> Result<Response, ClientError> {
        let mut retried = false;
        loop {
            let token = self.auth.token(self.transport.as_ref())?;
            let req = Request::get(url).header("Authorization", format!("Bearer {token}"));
            let resp = self
                .transport
                .send(&req)
                .map_err(|source| ClientError::Network {
                    path: path.to_string(),
                    source,
                })?;
            match resp.status {
                401 if !retried => {
                    self.auth.invalidate();
                    retried = true;
                }
                401 => {
                    return Err(ClientError::Unauthorized {
                        path: path.to_string(),
                        body: resp.body_snippet(),
                    })
                }
                _ if resp.is_success() => return Ok(resp),
                status => {
                    return Err(ClientError::Status {
                        path: path.to_string(),
                        status,
                        body: resp.body_snippet(),
                    })
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;
    use crate::json::json;

    const PATH: &str = "/config/objects/v1/addresses";

    #[test]
    fn the_production_transport_retries_with_the_default_policy() {
        use crate::retry::RetryPolicy;
        use std::ffi::OsString;
        use std::time::Duration;
        let lookup = |name: &str| (name == "HTTPS_PROXY").then(|| OsString::from("http://p:1"));
        let transport = production_transport(lookup).unwrap();
        let policy = transport.policy();
        assert_eq!(policy, RetryPolicy::default());
        assert_eq!(policy.max_attempts, 4);
        assert_eq!(policy.base_delay, Duration::from_millis(500));
        assert_eq!(policy.max_delay, Duration::from_secs(30));
        assert_eq!(policy.max_retry_after, Duration::from_secs(60));
        assert_eq!(transport.inner().proxy_for("api.test"), Some(("p", 1)));
        let bad = |name: &str| (name == "HTTPS_PROXY").then(|| OsString::from("socks5://p:1"));
        assert!(matches!(
            production_transport(bad),
            Err(HttpError::Proxy(_))
        ));
    }

    fn client(t: &FakeTransport, page_size: usize) -> ScmClient {
        let mut c = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        c.page_size = page_size;
        c
    }

    fn page(names: &[&str]) -> String {
        let data: Vec<_> = names.iter().map(|n| json!({ "name": (*n) })).collect();
        json!({ "data": data }).to_string()
    }

    fn names(items: &[Value]) -> Vec<&str> {
        items.iter().map(|v| v["name"].as_str().unwrap()).collect()
    }

    #[test]
    fn list_all_sends_bearer_token_and_query() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &page(&["a"]));
        client(&t, 2).list_all(PATH, "Shared", &[]).unwrap();

        let req = &t.requests()[1];
        assert_eq!(
            req.url,
            "https://api.strata.paloaltonetworks.com/config/objects/v1/addresses?folder=Shared&limit=2&offset=0"
        );
        assert_eq!(req.header_value("authorization"), Some("Bearer tok-1"));
    }

    #[test]
    fn list_all_follows_pagination() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &page(&["a", "b"]))
            .respond(200, &page(&["c", "d"]))
            .respond(200, &page(&["e"]));
        let items = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap();

        assert_eq!(names(&items), ["a", "b", "c", "d", "e"]);
        let urls: Vec<_> = t.requests().iter().skip(1).map(|r| r.url.clone()).collect();
        assert!(urls[1].ends_with("offset=2"));
        assert!(urls[2].ends_with("offset=4"));
    }

    #[test]
    fn list_all_stops_on_empty_page_after_full_page() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &page(&["a", "b"]))
            .respond(200, &page(&[]));
        let items = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap();
        assert_eq!(names(&items), ["a", "b"]);
    }

    #[test]
    fn expired_token_mid_export_is_refreshed_and_request_retried() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(401, "expired")
            .respond(200, &token_body("tok-2", 900))
            .respond(200, &page(&["a"]));
        let items = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap();

        assert_eq!(names(&items), ["a"]);
        let reqs = t.requests();
        assert_eq!(reqs[3].header_value("authorization"), Some("Bearer tok-2"));
    }

    #[test]
    fn second_401_is_unauthorized_not_a_loop() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(401, "no")
            .respond(200, &token_body("tok-2", 900))
            .respond(401, "still no");
        let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(matches!(err, ClientError::Unauthorized { .. }), "{err:?}");
        assert_eq!(t.requests().len(), 4);
    }

    #[test]
    fn non_success_status_is_reported_with_body() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(404, "no such path");
        let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(
            matches!(err, ClientError::Status { status: 404, .. }),
            "{err:?}"
        );
        assert!(err.to_string().contains("no such path"));
    }

    #[test]
    fn invalid_json_is_reported() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, "<html>");
        let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(matches!(err, ClientError::InvalidJson { .. }), "{err:?}");
    }

    fn api_fixture(file: &str) -> String {
        let path = format!("{}/tests/fixtures/api/{file}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
    }

    fn fixture_for(collection: &str) -> String {
        match collection {
            "security-rules" => api_fixture("security-rules-pre.json"),
            other => api_fixture(&format!("{other}.json")),
        }
    }

    #[test]
    fn body_that_is_not_utf8_is_invalid_json() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond_bytes(200, b"{\"data\": [{\"name\": \"a\xffb\"}]}");
        let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(matches!(err, ClientError::InvalidJson { .. }), "{err:?}");
        assert!(err.to_string().contains("UTF-8"), "{err}");
    }

    #[test]
    fn every_export_path_fixture_parses_through_list_all() {
        for c in EXPORT_PATHS {
            let (name, path) = (c.name, c.path);
            let body = fixture_for(name);
            let fixture = json::parse(&body).unwrap();
            let total = fixture["total"].as_u64().unwrap() as usize;

            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900))
                .respond(200, &body);
            let items = client(&t, 200).list_all(path, "Shared", c.query).unwrap();

            assert_eq!(items.len(), total, "{name}");
            assert!(
                items.iter().all(|i| i["name"].as_str().is_some()),
                "{name}: every item has a name"
            );
            assert_eq!(t.requests().len(), 2, "{name}: one page is enough");
        }
    }

    #[test]
    fn post_rules_fixture_parses_through_list_all() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &api_fixture("security-rules-post.json"));
        let items = client(&t, 200)
            .list_all("/config/security/v1/security-rules", "Shared", &[])
            .unwrap();
        assert_eq!(names(&items), ["example-web-security-rule"]);
        assert_eq!(items[0]["position"], "post");
    }

    #[test]
    fn folders_fixture_parses_through_get_json() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &api_fixture("folders.json"));
        let body = client(&t, 200)
            .get_json(FOLDERS_PATH, &[("limit", "200")])
            .unwrap();

        let folders = body["data"].as_array().unwrap();
        assert_eq!(
            names(folders),
            [
                "All",
                "example-firewalls",
                "example-branch",
                "example-cloud",
                "000000000000001"
            ]
        );
        assert!(
            !names(folders).contains(&"Shared"),
            "the live listing has no Shared folder"
        );
        assert_eq!(folders[0]["parent"], "");
        assert!(folders[0].get("display_name").is_none());
        assert_eq!(folders[2]["snippets"], json!(["example-snippet"]));
        assert_eq!(folders[3]["type"], "cloud");
        let device = &folders[4];
        assert_eq!(device["type"], "on-prem");
        assert_eq!(device["device_only"], true);
        assert!(device["model"].as_str().is_some() && device["serial_number"].as_str().is_some());
        assert_eq!(
            t.requests()[1].url,
            "https://api.strata.paloaltonetworks.com/config/setup/v1/folders?limit=200"
        );
    }

    #[test]
    fn response_without_data_array_is_an_error_not_an_empty_list() {
        for body in [r#"{"total": 3}"#, r#"{"data": {"name": "x"}}"#, "[]"] {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900)).respond(200, body);
            let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
            assert!(matches!(err, ClientError::InvalidJson { .. }), "{body}");
            assert!(err.to_string().contains("data"), "{err}");
        }
    }

    #[test]
    fn item_that_is_not_an_object_is_an_error() {
        for (pages, index) in [
            (vec![r#"{"data": [1], "total": 1}"#], 0),
            (vec![r#"{"data": [{"name": "a"}, "stray"], "total": 2}"#], 1),
            (
                vec![
                    r#"{"data": [{"name": "a"}, {"name": "b"}], "total": 4}"#,
                    r#"{"data": [{"name": "c"}, null], "total": 4}"#,
                ],
                3,
            ),
            (vec![r#"{"data": [[{"name": "a"}]], "total": 1}"#], 0),
        ] {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            for body in &pages {
                t.respond(200, body);
            }
            let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
            assert!(matches!(err, ClientError::InvalidJson { .. }), "{err:?}");
            let text = err.to_string();
            assert!(text.contains(PATH), "{text}");
            assert!(text.contains(&format!("item {index} ")), "{text}");
            assert!(!text.contains("stray"), "{text}");
        }
    }

    fn page_with_total(names: &[&str], total: usize) -> String {
        let data: Vec<_> = names.iter().map(|n| json!({ "name": (*n) })).collect();
        json!({ "data": data, "total": total }).to_string()
    }

    #[test]
    fn short_pages_continue_until_total_is_reached() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &page_with_total(&["a", "b"], 5))
            .respond(200, &page_with_total(&["c", "d"], 5))
            .respond(200, &page_with_total(&["e"], 5));
        let items = client(&t, 200).list_all(PATH, "Shared", &[]).unwrap();

        assert_eq!(names(&items), ["a", "b", "c", "d", "e"]);
        let urls: Vec<_> = t.requests().iter().skip(1).map(|r| r.url.clone()).collect();
        assert!(urls[1].ends_with("offset=2"), "{urls:?}");
        assert!(urls[2].ends_with("offset=4"), "{urls:?}");
    }

    #[test]
    fn full_last_page_with_total_needs_no_extra_request() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &page_with_total(&["a", "b"], 4))
            .respond(200, &page_with_total(&["c", "d"], 4));
        let items = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap();
        assert_eq!(names(&items), ["a", "b", "c", "d"]);
        assert_eq!(t.requests().len(), 3);
    }

    #[test]
    fn empty_page_before_total_is_reached_is_an_error() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &page_with_total(&["a"], 3))
            .respond(200, &page_with_total(&[], 3));
        let err = client(&t, 200).list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(matches!(err, ClientError::Pagination { .. }), "{err:?}");
        let msg = err.to_string();
        assert!(msg.contains("1 of 3"), "{msg}");
        assert_eq!(t.requests().len(), 3, "no request after the empty page");
    }

    #[test]
    fn repeated_page_is_an_error_not_a_long_loop() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        for _ in 0..5 {
            t.respond(200, &page_with_total(&["a"], 1_000_000));
        }
        let err = client(&t, 200).list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(matches!(err, ClientError::Pagination { .. }), "{err:?}");
        assert!(err.to_string().contains("repeats"), "{err}");
        assert_eq!(t.requests().len(), 3);
    }

    #[test]
    fn echoed_offset_that_does_not_match_the_request_is_an_error() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(
                200,
                &json!({"data": [{"name": "a"}], "offset": 0, "total": 3}).to_string(),
            )
            .respond(
                200,
                &json!({"data": [{"name": "b"}], "offset": 0, "total": 3}).to_string(),
            );
        let err = client(&t, 200).list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(matches!(err, ClientError::Pagination { .. }), "{err:?}");
        assert!(err.to_string().contains("offset"), "{err}");
    }

    #[test]
    fn total_that_changes_between_pages_is_an_error() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &page_with_total(&["a", "b"], 4))
            .respond(200, &page_with_total(&["c", "d", "e"], 5));
        let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(matches!(err, ClientError::Pagination { .. }), "{err:?}");
        assert!(err.to_string().contains("changed from 4 to 5"), "{err}");
    }

    #[test]
    fn id_repeated_across_pages_is_an_error() {
        let item = |id: &str, n: &str| json!({"id": id, "name": n});
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(
                200,
                &json!({"data": [(item("1", "a")), (item("2", "b"))], "total": 4}).to_string(),
            )
            .respond(
                200,
                &json!({"data": [(item("2", "b")), (item("3", "c"))], "total": 4}).to_string(),
            );
        let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(matches!(err, ClientError::Pagination { .. }), "{err:?}");
        assert!(err.to_string().contains("more than once"), "{err}");
    }

    #[test]
    fn extra_query_goes_between_folder_and_paging() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &page(&["a"]));
        client(&t, 2)
            .list_all(PATH, "Shared", &[("position", "post")])
            .unwrap();
        assert!(
            t.requests()[1]
                .url
                .ends_with("?folder=Shared&position=post&limit=2&offset=0"),
            "{}",
            t.requests()[1].url
        );
    }

    #[test]
    fn page_count_is_capped() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        for n in ["a", "b", "c", "d"] {
            t.respond(200, &page_with_total(&[n], 1_000_000));
        }
        let mut c = client(&t, 200);
        c.max_pages = 3;
        let err = c.list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(matches!(err, ClientError::Pagination { .. }), "{err:?}");
        assert!(err.to_string().contains("3 pages"), "{err}");
        assert_eq!(t.requests().len(), 4);
    }

    #[test]
    fn auth_error_message_is_not_repeated_in_the_source_chain() {
        let t = FakeTransport::default();
        t.respond(401, "invalid_client");
        let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
        let top = err.to_string();
        let mut source = std::error::Error::source(&err);
        while let Some(e) = source {
            assert_ne!(e.to_string(), top, "duplicate message in chain");
            source = e.source();
        }
    }

    #[test]
    fn auth_failure_surfaces_as_auth_error() {
        let t = FakeTransport::default();
        t.respond(401, "invalid_client");
        let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(
            matches!(err, ClientError::Auth(AuthError::Rejected { .. })),
            "{err:?}"
        );
    }

    #[test]
    fn error_text_escapes_control_and_bidi_characters_from_the_server_body() {
        for status in [401, 500] {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            t.respond(status, "oops\u{1b}[31m\u{202e}\u{2028}end");
            if status == 401 {
                t.respond(200, &token_body("tok-2", 900));
                t.respond(status, "oops\u{1b}[31m\u{202e}\u{2028}end");
            }
            let err = client(&t, 200).list_all(PATH, "Shared", &[]).unwrap_err();
            let text = err.to_string();
            assert!(
                text.ends_with(r"oops\u{1b}[31m\u{202e}\u{2028}end"),
                "{text:?}"
            );
            assert!(
                !text.chars().any(crate::text::is_unsafe_for_terminal),
                "{text:?}"
            );
        }
    }
}
