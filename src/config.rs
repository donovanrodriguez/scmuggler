//! Local configuration: tenants and their OAuth2 credentials.
//!
//! Lives at `~/.config/scmuggler/config.toml` (never in the repo):
//!
//! ```toml
//! [tenants.prod]
//! tsg_id = "1234567890"
//! client_id = "svc-scmuggler@1234567890.iam.panserviceaccount.com"
//! client_secret_env = "SCMUGGLER_PROD_SECRET"   # read from env, not stored here
//!
//! [tenants.lab]
//! tsg_id = "0987654321"
//! client_id = "..."
//! client_secret_env = "SCMUGGLER_LAB_SECRET"
//! ```

use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Debug, Deserialize)]
pub struct Config {
    pub tenants: BTreeMap<String, Tenant>,
}

#[derive(Debug, Deserialize)]
pub struct Tenant {
    pub tsg_id: String,
    pub client_id: String,
    /// Name of the environment variable holding the client secret.
    pub client_secret_env: String,
}

impl Config {
    pub fn tenant_names(&self) -> impl Iterator<Item = &String> {
        self.tenants.keys()
    }

    pub fn tenant(&self, name: &str) -> Result<&Tenant> {
        self.tenants
            .get(name)
            .with_context(|| format!("tenant '{name}' not found in config"))
    }
}

impl Tenant {
    pub fn client_secret(&self) -> Result<String> {
        std::env::var(&self.client_secret_env)
            .with_context(|| format!("env var {} not set", self.client_secret_env))
    }
}

pub fn load() -> Result<Config> {
    let dirs = directories::ProjectDirs::from("", "", "scmuggler")
        .context("cannot resolve config directory")?;
    let path = dirs.config_dir().join("config.toml");
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("cannot read {}", path.display()))?;
    toml::from_str(&raw).context("invalid config.toml")
}
