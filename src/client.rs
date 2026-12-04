//! Minimal Strata Cloud Manager REST client.
//!
//! Base URL: https://api.strata.paloaltonetworks.com
//! Config endpoints are versioned per domain, e.g.
//!   GET /config/objects/v1/addresses?folder=Shared&limit=200&offset=0
//!   GET /config/security/v1/security-rules?folder=Shared&position=pre
//!
//! NOTE: endpoint paths and pagination behavior must be verified against the
//! current SCM API reference (https://pan.dev/scm/) before extending EXPORT_PATHS.

use crate::auth;
use crate::config::Tenant;
use anyhow::{Context, Result};
use serde_json::Value;

const BASE_URL: &str = "https://api.strata.paloaltonetworks.com";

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

pub struct ScmClient {
    http: reqwest::blocking::Client,
    token: String,
}

impl ScmClient {
    pub fn connect(tenant: &Tenant) -> Result<Self> {
        let http = reqwest::blocking::Client::builder()
            .user_agent(concat!("scmuggler/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let token = auth::fetch_token(&http, tenant)?;
        Ok(Self { http, token })
    }

    /// GET a config collection, following offset pagination, returning all items.
    pub fn list_all(&self, path: &str, folder: &str) -> Result<Vec<Value>> {
        let mut items = Vec::new();
        let mut offset = 0usize;
        const LIMIT: usize = 200;
        loop {
            let url = format!("{BASE_URL}{path}");
            let resp: Value = self
                .http
                .get(&url)
                .bearer_auth(&self.token)
                .query(&[
                    ("folder", folder),
                    ("limit", &LIMIT.to_string()),
                    ("offset", &offset.to_string()),
                ])
                .send()
                .with_context(|| format!("GET {path} failed"))?
                .error_for_status()
                .with_context(|| format!("GET {path} rejected"))?
                .json()
                .with_context(|| format!("GET {path}: invalid JSON"))?;

            let page = resp
                .get("data")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let got = page.len();
            items.extend(page);
            if got < LIMIT {
                break;
            }
            offset += LIMIT;
        }
        Ok(items)
    }
}
