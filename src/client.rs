//! Minimal Strata Cloud Manager REST client.
//!
//! Base URL: https://api.strata.paloaltonetworks.com
//! Config endpoints are versioned per domain, e.g.
//!   GET /config/objects/v1/addresses?folder=Shared&limit=200&offset=0
//!   GET /config/security/v1/security-rules?folder=Shared&position=pre
//!
//! NOTE: endpoint paths and pagination behavior must be verified against the
//! current SCM API reference (https://pan.dev/scm/) before extending EXPORT_PATHS.

use crate::auth::{AuthError, Authenticator, Secret, SystemClock, TokenInfo};
use crate::config::Tenant;
use crate::http::{self, HttpError, Request, ReqwestTransport, Response, Transport};
use serde_json::Value;
use std::fmt;

const BASE_URL: &str = "https://api.strata.paloaltonetworks.com";

/// Documented default page size for SCM list calls.
const PAGE_SIZE: usize = 200;

/// Config collections exported per snapshot, in dependency order (objects
/// before the policies that reference them). Each entry: (name, path).
/// Keep names filesystem-safe; they become snapshot file names.
pub const EXPORT_PATHS: &[(&str, &str)] = &[
    ("addresses", "/config/objects/v1/addresses"),
    ("address-groups", "/config/objects/v1/address-groups"),
    ("services", "/config/objects/v1/services"),
    ("service-groups", "/config/objects/v1/service-groups"),
    ("tags", "/config/objects/v1/tags"),
    ("security-rules", "/config/security/v1/security-rules"),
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
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ClientError::Auth(e) => Some(e),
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

pub struct ScmClient {
    transport: Box<dyn Transport>,
    auth: Authenticator,
    page_size: usize,
}

impl ScmClient {
    /// Builds a client for a configured tenant without contacting the network.
    pub fn for_tenant(tenant: &Tenant) -> anyhow::Result<Self> {
        let auth = Authenticator::new(
            &tenant.client_id,
            Secret::new(tenant.client_secret()?),
            &tenant.tsg_id,
            Box::new(SystemClock),
        );
        Ok(Self::new(Box::new(ReqwestTransport::new()?), auth))
    }

    /// Builds a client and fetches a token, so bad credentials fail early.
    pub fn connect(tenant: &Tenant) -> anyhow::Result<Self> {
        let mut client = Self::for_tenant(tenant)?;
        client.authenticate()?;
        Ok(client)
    }

    pub fn new(transport: Box<dyn Transport>, auth: Authenticator) -> Self {
        Self {
            transport,
            auth,
            page_size: PAGE_SIZE,
        }
    }

    /// Fetches a new token unconditionally.
    pub fn authenticate(&mut self) -> Result<TokenInfo, ClientError> {
        Ok(self.auth.fetch(self.transport.as_ref())?)
    }

    /// GET a config collection, following offset pagination, returning all items.
    pub fn list_all(&mut self, path: &str, folder: &str) -> Result<Vec<Value>, ClientError> {
        let mut items = Vec::new();
        let mut offset = 0usize;
        loop {
            let query = http::encode_pairs(&[
                ("folder", folder),
                ("limit", &self.page_size.to_string()),
                ("offset", &offset.to_string()),
            ]);
            let resp = self.get(path, &format!("{BASE_URL}{path}?{query}"))?;
            let body: Value =
                serde_json::from_slice(&resp.body).map_err(|e| ClientError::InvalidJson {
                    path: path.to_string(),
                    msg: e.to_string(),
                })?;
            let page = body
                .get("data")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let got = page.len();
            items.extend(page);
            if got < self.page_size {
                break;
            }
            offset += self.page_size;
        }
        Ok(items)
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
    use serde_json::json;

    const PATH: &str = "/config/objects/v1/addresses";

    fn client(t: &FakeTransport, page_size: usize) -> ScmClient {
        let mut c = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        c.page_size = page_size;
        c
    }

    fn page(names: &[&str]) -> String {
        let data: Vec<_> = names.iter().map(|n| json!({ "name": n })).collect();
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
        client(&t, 2).list_all(PATH, "Shared").unwrap();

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
        let items = client(&t, 2).list_all(PATH, "Shared").unwrap();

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
        let items = client(&t, 2).list_all(PATH, "Shared").unwrap();
        assert_eq!(names(&items), ["a", "b"]);
    }

    #[test]
    fn expired_token_mid_export_is_refreshed_and_request_retried() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(401, "expired")
            .respond(200, &token_body("tok-2", 900))
            .respond(200, &page(&["a"]));
        let items = client(&t, 2).list_all(PATH, "Shared").unwrap();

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
        let err = client(&t, 2).list_all(PATH, "Shared").unwrap_err();
        assert!(matches!(err, ClientError::Unauthorized { .. }), "{err:?}");
        assert_eq!(t.requests().len(), 4);
    }

    #[test]
    fn non_success_status_is_reported_with_body() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(404, "no such path");
        let err = client(&t, 2).list_all(PATH, "Shared").unwrap_err();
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
        let err = client(&t, 2).list_all(PATH, "Shared").unwrap_err();
        assert!(matches!(err, ClientError::InvalidJson { .. }), "{err:?}");
    }

    #[test]
    fn auth_failure_surfaces_as_auth_error() {
        let t = FakeTransport::default();
        t.respond(401, "invalid_client");
        let err = client(&t, 2).list_all(PATH, "Shared").unwrap_err();
        assert!(
            matches!(err, ClientError::Auth(AuthError::Rejected { .. })),
            "{err:?}"
        );
    }
}
