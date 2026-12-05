//! Diff two snapshots: per-collection, object-level (added / removed / changed),
//! with a unified JSON text diff for changed objects.

use crate::client::EXPORT_PATHS;
use crate::config::Config;
use crate::snapshot;
use anyhow::{bail, Result};
use serde_json::Value;
use similar::TextDiff;
use std::collections::BTreeMap;
use std::path::Path;

pub fn run(_cfg: &Config, a: &str, b: &str) -> Result<()> {
    // tenant:<name> sides (live diff) are not implemented yet; export first, then diff.
    for side in [a, b] {
        if side.starts_with("tenant:") {
            bail!("live tenant diff not implemented yet; run `scmuggler export` first and diff the snapshots");
        }
    }
    let (a, b) = (Path::new(a), Path::new(b));
    let man_a = snapshot::read_manifest(a)?;
    let man_b = snapshot::read_manifest(b)?;
    println!("--- {} (tsg {})", a.display(), man_a.tsg_id);
    println!("+++ {} (tsg {})", b.display(), man_b.tsg_id);

    let mut dirty = false;
    for folder in man_a.folders.iter().chain(man_b.folders.iter()) {
        for c in EXPORT_PATHS {
            let name = c.name;
            let la = load(a, folder, name)?;
            let lb = load(b, folder, name)?;
            dirty |= diff_collection(folder, &format!("{folder}/{name}"), la, lb);
        }
    }
    if !dirty {
        println!("no differences");
    }
    Ok(())
}

/// Identifies an object within one collection file. A folder listing also
/// returns objects inherited from ancestor folders and snippets, so the same
/// name can appear once per defining `folder`/`snippet`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    name: String,
    folder: Option<String>,
    snippet: Option<String>,
}

impl Key {
    fn of(v: &Value) -> Self {
        let field = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
        Key {
            name: field("name").unwrap_or_else(|| "?".to_string()),
            folder: field("folder"),
            snippet: field("snippet"),
        }
    }

    /// Object name, qualified when it is defined outside the listed folder.
    fn label(&self, listed_folder: &str) -> String {
        let mut quals = Vec::new();
        if let Some(f) = self.folder.as_deref().filter(|f| *f != listed_folder) {
            quals.push(format!("folder {f}"));
        }
        if let Some(s) = &self.snippet {
            quals.push(format!("snippet {s}"));
        }
        if quals.is_empty() {
            self.name.clone()
        } else {
            format!("{} ({})", self.name, quals.join(", "))
        }
    }
}

fn load(root: &Path, folder: &str, name: &str) -> Result<BTreeMap<Key, Value>> {
    let mut map = BTreeMap::new();
    for v in snapshot::read_collection(&root.join(folder), name).unwrap_or_default() {
        let k = Key::of(&v);
        if map.contains_key(&k) {
            bail!(
                "{}: duplicate object {folder}/{name}/{} in one collection; diff cannot tell the copies apart",
                root.display(),
                k.label(folder)
            );
        }
        map.insert(k, v);
    }
    Ok(map)
}

fn diff_collection(
    folder: &str,
    label: &str,
    a: BTreeMap<Key, Value>,
    b: BTreeMap<Key, Value>,
) -> bool {
    let mut dirty = false;
    for (k, vb) in &b {
        match a.get(k) {
            None => {
                println!("A {label}/{}", k.label(folder));
                dirty = true;
            }
            Some(va) if va != vb => {
                println!("M {label}/{}", k.label(folder));
                let ta = serde_json::to_string_pretty(va).unwrap_or_default();
                let tb = serde_json::to_string_pretty(vb).unwrap_or_default();
                let text = TextDiff::from_lines(&ta, &tb)
                    .unified_diff()
                    .context_radius(2)
                    .to_string();
                for line in text.lines() {
                    println!("  {line}");
                }
                dirty = true;
            }
            _ => {}
        }
    }
    for k in a.keys() {
        if !b.contains_key(k) {
            println!("D {label}/{}", k.label(folder));
            dirty = true;
        }
    }
    dirty
}
