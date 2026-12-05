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
        for (name, _) in EXPORT_PATHS {
            let la = load(a, folder, name);
            let lb = load(b, folder, name);
            dirty |= diff_collection(&format!("{folder}/{name}"), la, lb);
        }
    }
    if !dirty {
        println!("no differences");
    }
    Ok(())
}

fn load(root: &Path, folder: &str, name: &str) -> BTreeMap<String, Value> {
    snapshot::read_collection(&root.join(folder), name)
        .unwrap_or_default()
        .into_iter()
        .map(|v| (key(&v), v))
        .collect()
}

fn key(v: &Value) -> String {
    v.get("name")
        .and_then(Value::as_str)
        .unwrap_or("?")
        .to_string()
}

fn diff_collection(label: &str, a: BTreeMap<String, Value>, b: BTreeMap<String, Value>) -> bool {
    let mut dirty = false;
    for (k, vb) in &b {
        match a.get(k) {
            None => {
                println!("A {label}/{k}");
                dirty = true;
            }
            Some(va) if va != vb => {
                println!("M {label}/{k}");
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
            println!("D {label}/{k}");
            dirty = true;
        }
    }
    dirty
}
