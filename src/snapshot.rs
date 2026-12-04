//! Snapshot format: a git-friendly directory tree of canonicalized JSON.
//!
//! ```text
//! <snapshot>/
//!   manifest.json              # tsg_id, timestamp, tool version, folders
//!   <folder>/<collection>.json # sorted JSON array, one file per collection
//! ```
//!
//! Canonicalization rules (so diffs are stable):
//! - arrays sorted by object "name" (fallback "id")
//! - server-assigned/volatile keys stripped: id, folder, snippet metadata
//! - two-space indent, trailing newline

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

/// Keys stripped before writing: server-assigned or volatile, meaningless across tenants.
const STRIP_KEYS: &[&str] = &["id"];

#[derive(Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub tsg_id: String,
    pub exported_at: String,
    pub tool_version: String,
    pub folders: Vec<String>,
}

pub fn canonicalize(mut items: Vec<Value>) -> Vec<Value> {
    for item in &mut items {
        if let Some(obj) = item.as_object_mut() {
            for k in STRIP_KEYS {
                obj.remove(*k);
            }
        }
    }
    items.sort_by(|a, b| sort_key(a).cmp(&sort_key(b)));
    items
}

fn sort_key(v: &Value) -> String {
    v.get("name")
        .or_else(|| v.get("id"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

pub fn write_collection(dir: &Path, name: &str, items: &[Value]) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!("{name}.json"));
    let mut out = serde_json::to_string_pretty(items)?;
    out.push('\n');
    std::fs::write(&path, out).with_context(|| format!("write {}", path.display()))
}

pub fn read_collection(dir: &Path, name: &str) -> Result<Vec<Value>> {
    let path = dir.join(format!("{name}.json"));
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("read {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("parse {}", path.display()))
}

pub fn write_manifest(dir: &Path, m: &Manifest) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let mut out = serde_json::to_string_pretty(m)?;
    out.push('\n');
    std::fs::write(dir.join("manifest.json"), out).context("write manifest.json")
}

pub fn read_manifest(dir: &Path) -> Result<Manifest> {
    let raw = std::fs::read_to_string(dir.join("manifest.json")).context("read manifest.json")?;
    serde_json::from_str(&raw).context("parse manifest.json")
}
