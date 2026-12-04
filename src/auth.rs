//! OAuth2 client-credentials flow against the Palo Alto Networks identity service.
//!
//! Token endpoint: POST https://auth.apps.paloaltonetworks.com/am/oauth2/access_token
//! Basic auth: client_id / client_secret
//! Body: grant_type=client_credentials&scope=tsg_id:<TSG_ID>
//!
//! Tokens are short-lived (~15 min); cache and refresh on 401.

use crate::config::Tenant;
use anyhow::{Context, Result};
use serde::Deserialize;

const TOKEN_URL: &str = "https://auth.apps.paloaltonetworks.com/am/oauth2/access_token";

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    #[allow(dead_code)]
    expires_in: Option<u64>,
}

pub fn fetch_token(http: &reqwest::blocking::Client, tenant: &Tenant) -> Result<String> {
    let secret = tenant.client_secret()?;
    let resp = http
        .post(TOKEN_URL)
        .basic_auth(&tenant.client_id, Some(&secret))
        .form(&[
            ("grant_type", "client_credentials"),
            ("scope", &format!("tsg_id:{}", tenant.tsg_id)),
        ])
        .send()
        .context("token request failed")?
        .error_for_status()
        .context("token request rejected")?;
    let tok: TokenResponse = resp.json().context("invalid token response")?;
    Ok(tok.access_token)
}
