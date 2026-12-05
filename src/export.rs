//! Export: pull every collection in client::EXPORT_PATHS and write a snapshot.

use crate::client::{ScmClient, EXPORT_PATHS};
use crate::config::Config;
use crate::snapshot::{self, Manifest};
use anyhow::Result;
use std::path::Path;

/// Folders exported by default. TODO: discover folders via the API instead.
const FOLDERS: &[&str] = &["Shared"];

pub fn run(cfg: &Config, tenant_name: &str, out: &str) -> Result<()> {
    let tenant = cfg.tenant(tenant_name)?;
    let mut client = ScmClient::connect(tenant)?;
    let out = Path::new(out);

    for folder in FOLDERS {
        let dir = out.join(folder);
        for (name, path) in EXPORT_PATHS {
            eprint!("exporting {folder}/{name} ... ");
            let items = snapshot::canonicalize(client.list_all(path, folder)?);
            eprintln!("{}", items.len());
            snapshot::write_collection(&dir, name, &items)?;
        }
    }

    snapshot::write_manifest(
        out,
        &Manifest {
            tsg_id: tenant.tsg_id.clone(),
            exported_at: chrono_free_timestamp(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            folders: FOLDERS.iter().map(|s| s.to_string()).collect(),
        },
    )?;
    eprintln!("snapshot written to {}", out.display());
    Ok(())
}

/// RFC3339-ish UTC timestamp without pulling in chrono.
fn chrono_free_timestamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
}
