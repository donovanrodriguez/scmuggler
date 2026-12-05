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

use crate::error::{Context, Error, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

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

pub fn default_path() -> Result<PathBuf> {
    let dirs = directories::ProjectDirs::from("", "", "scmuggler")
        .context("cannot resolve config directory")?;
    Ok(dirs.config_dir().join("config.toml"))
}

/// Loads `path` if given, otherwise the default location.
pub fn load(path: Option<&Path>) -> Result<Config> {
    let path = match path {
        Some(p) => p.to_path_buf(),
        None => default_path()?,
    };
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("cannot read config file {}", path.display()))?;
    toml::from_str(&raw).map_err(|e| {
        Error::msg(format!(
            "invalid config file {}: TOML error at {} (details are not shown because the file \
             may hold secrets)",
            path.display(),
            location(&raw, e.span())
        ))
    })
}

/// Line and column of a byte offset. toml's own error text quotes the
/// offending source line and values, which could be a secret if `-c` points at
/// the wrong file, so only the position is reported.
fn location(raw: &str, span: Option<std::ops::Range<usize>>) -> String {
    let Some(start) = span.map(|s| s.start.min(raw.len())) else {
        return "an unknown position".to_string();
    };
    let before = raw.get(..start).unwrap_or(raw);
    let line = before.matches('\n').count() + 1;
    let column = before.rsplit('\n').next().unwrap_or("").chars().count() + 1;
    format!("line {line}, column {column}")
}
