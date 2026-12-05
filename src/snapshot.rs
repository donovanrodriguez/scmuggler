//! Snapshot format: a git-friendly directory tree of canonicalized JSON.
//!
//! ```text
//! <snapshot>/
//!   manifest.json              # tsg_id, timestamp, tool version, folders
//!   <folder>/<collection>.json # sorted JSON array, one file per collection
//! ```
//!
//! Canonicalization rules (so diffs are stable):
//! - arrays sorted by "name", then "folder", then "snippet", then the whole
//!   item's JSON text, so ties and nameless items never keep server order
//! - server-assigned keys stripped: id only (`folder` and `snippet` are kept;
//!   see roadmap item 10)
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
    items.sort_by_cached_key(sort_key);
    items
}

/// Sort key computed after stripping, so it depends only on content that is
/// written out. serde_json's map is ordered by key, so the JSON text is stable.
fn sort_key(v: &Value) -> (String, String, String, String) {
    let field = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    (
        field("name"),
        field("folder"),
        field("snippet"),
        v.to_string(),
    )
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
    let raw = std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn scratch_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("scmuggler-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn canonicalize_strips_ids() {
        let out = canonicalize(vec![json!({"id": "abc-123", "name": "web-01"})]);
        assert_eq!(out, vec![json!({"name": "web-01"})]);
    }

    #[test]
    fn canonicalize_sorts_by_name() {
        let out = canonicalize(vec![
            json!({"name": "web-02"}),
            json!({"name": "app-01"}),
            json!({"name": "db-01"}),
        ]);
        let names: Vec<_> = out.iter().map(|v| v["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["app-01", "db-01", "web-02"]);
    }

    #[test]
    fn same_state_in_any_order_writes_identical_bytes() {
        let a = vec![
            json!({"id": "1", "name": "web-01", "ip_netmask": "10.0.0.1/32"}),
            json!({"id": "2", "name": "db-01", "ip_netmask": "10.0.0.2/32"}),
        ];
        let b = vec![
            json!({"id": "9", "name": "db-01", "ip_netmask": "10.0.0.2/32"}),
            json!({"id": "8", "name": "web-01", "ip_netmask": "10.0.0.1/32"}),
        ];
        let dir = scratch_dir("determinism");
        write_collection(&dir.join("a"), "addresses", &canonicalize(a)).unwrap();
        write_collection(&dir.join("b"), "addresses", &canonicalize(b)).unwrap();
        let bytes_a = std::fs::read(dir.join("a/addresses.json")).unwrap();
        let bytes_b = std::fs::read(dir.join("b/addresses.json")).unwrap();
        assert_eq!(bytes_a, bytes_b);
        assert!(bytes_a.ends_with(b"\n"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn canonical_bytes(items: Vec<Value>) -> String {
        serde_json::to_string(&canonicalize(items)).unwrap()
    }

    #[test]
    fn nameless_items_sort_the_same_in_any_order() {
        let a = vec![json!({"id": "1", "v": 1}), json!({"id": "2", "v": 2})];
        let b = vec![json!({"id": "2", "v": 2}), json!({"id": "1", "v": 1})];
        assert_eq!(canonical_bytes(a), canonical_bytes(b));
    }

    #[test]
    fn same_name_items_sort_the_same_in_any_order() {
        let all = json!({"name": "x", "folder": "All", "value": "a"});
        let shared = json!({"name": "x", "folder": "Shared", "value": "b"});
        let snip = json!({"name": "x", "folder": "Shared", "snippet": "s", "value": "c"});
        let a = vec![all.clone(), shared.clone(), snip.clone()];
        let b = vec![snip, shared, all];
        let out = canonical_bytes(a);
        assert_eq!(out, canonical_bytes(b));
        let folders: Vec<Value> = serde_json::from_str::<Vec<Value>>(&out)
            .unwrap()
            .into_iter()
            .map(|v| v["folder"].clone())
            .collect();
        assert_eq!(folders, [json!("All"), json!("Shared"), json!("Shared")]);
    }

    #[test]
    fn collection_round_trips() {
        let items = canonicalize(vec![json!({"name": "prod", "color": "Red"})]);
        let dir = scratch_dir("roundtrip");
        write_collection(&dir, "tags", &items).unwrap();
        assert_eq!(read_collection(&dir, "tags").unwrap(), items);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_round_trips() {
        let m = Manifest {
            tsg_id: "1234567890".into(),
            exported_at: "unix:0".into(),
            tool_version: "0.1.0".into(),
            folders: vec!["Shared".into()],
        };
        let dir = scratch_dir("manifest");
        write_manifest(&dir, &m).unwrap();
        let back = read_manifest(&dir).unwrap();
        assert_eq!(back.tsg_id, m.tsg_id);
        assert_eq!(back.folders, m.folders);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
