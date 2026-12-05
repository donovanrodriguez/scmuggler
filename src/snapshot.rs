//! Snapshot format: a git-friendly directory tree of canonicalized YAML.
//!
//! ```text
//! <snapshot>/
//!   manifest.yaml              # tsg_id, timestamp, tool version, folders
//!   <folder>/<collection>.yaml # sorted sequence, one file per collection
//! ```
//!
//! Canonicalization rules (so diffs are stable):
//! - arrays sorted by "name", then "folder", then "snippet", then the whole
//!   item's JSON text, so ties and nameless items never keep server order
//! - server-assigned keys stripped: id only (`folder` and `snippet` are kept;
//!   see roadmap item 10)
//! - written by `yaml::emit`: sorted keys, two-space indent, one trailing
//!   newline, and quotes around any string YAML could read as another type

use crate::error::{bail, Context, Result};
use crate::json::{self, Value};
use crate::text;
use crate::yaml;
use std::path::Path;

/// Keys stripped before writing: server-assigned or volatile, meaningless across tenants.
const STRIP_KEYS: &[&str] = &["id"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub tsg_id: String,
    pub exported_at: String,
    pub tool_version: String,
    pub folders: Vec<String>,
}

impl Manifest {
    fn to_value(&self) -> Value {
        let mut m = json::Map::new();
        m.insert("tsg_id".into(), self.tsg_id.as_str().into());
        m.insert("exported_at".into(), self.exported_at.as_str().into());
        m.insert("tool_version".into(), self.tool_version.as_str().into());
        let folders = self.folders.iter().map(|f| f.as_str().into()).collect();
        m.insert("folders".into(), Value::Array(folders));
        Value::Object(m)
    }

    /// Unknown keys are ignored so newer manifests stay readable.
    fn from_value(v: &Value) -> Result<Self> {
        let field = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .map(str::to_string)
                .with_context(|| format!("missing or non-string \"{k}\""))
        };
        let m = Manifest {
            tsg_id: field("tsg_id")?,
            exported_at: field("exported_at")?,
            tool_version: field("tool_version")?,
            folders: v
                .get("folders")
                .and_then(Value::as_array)
                .and_then(|a| a.iter().map(|f| f.as_str().map(str::to_string)).collect())
                .context("missing \"folders\" array of strings")?,
        };
        check_folder_names(&m.folders)?;
        Ok(m)
    }
}

/// A folder name becomes a directory name under the snapshot root and is
/// printed by `diff`, so it must be a single plain path component without
/// characters that `text::printable` would escape. A re-export deletes the
/// directories the previous manifest lists, so a name that starts with `.`
/// (`.git`) or is a manifest file name is refused as well. The error gives
/// the index, not the name, because the name may hold such characters.
fn check_folder_names(folders: &[String]) -> Result<()> {
    for (i, f) in folders.iter().enumerate() {
        let plain = !f.is_empty()
            && !f.starts_with('.')
            && !f.eq_ignore_ascii_case(MANIFEST)
            && !f.eq_ignore_ascii_case(OLD_MANIFEST)
            && !f
                .chars()
                .any(|c| c == '/' || c == '\\' || text::is_unsafe_for_terminal(c));
        if !plain {
            bail!(
                "folders[{i}] is not a plain folder name: it is empty, starts with `.`, \
                 is a manifest file name, or has a path separator, control character, \
                 line separator, or bidi format character"
            );
        }
    }
    Ok(())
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
/// written out. The last part is the item as compact JSON, which is stable
/// because object keys are always serialized in sorted order.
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

pub const MANIFEST: &str = "manifest.yaml";

/// Manifest file name of snapshots written before item 5.
pub const OLD_MANIFEST: &str = "manifest.json";

fn collection_path(dir: &Path, name: &str) -> std::path::PathBuf {
    dir.join(format!("{name}.yaml"))
}

pub fn write_collection(dir: &Path, name: &str, items: &[Value]) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = collection_path(dir, name);
    let out = yaml::emit(&Value::Array(items.to_vec()));
    std::fs::write(&path, out).with_context(|| format!("write {}", path.display()))
}

#[cfg(test)]
pub fn read_collection(dir: &Path, name: &str) -> Result<Vec<Value>> {
    let path = collection_path(dir, name);
    let raw = std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    parse_collection(&path, &raw)
}

/// Like `read_collection`, but a missing file is `Ok(None)`. Every other read
/// or parse error is returned, so a corrupt file never reads as an empty one.
/// A missing file next to a `<name>.json` from an older version is an error
/// too, so a half-converted snapshot does not read as empty.
pub fn read_collection_if_present(dir: &Path, name: &str) -> Result<Option<Vec<Value>>> {
    let path = collection_path(dir, name);
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let old = dir.join(format!("{name}.json"));
            if old.is_file() {
                bail!(
                    "read {}: not found, but {} is there, so this folder holds JSON files \
                     from an older scmuggler; snapshots are YAML now, so export it again",
                    path.display(),
                    old.display()
                );
            }
            return Ok(None);
        }
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    parse_collection(&path, &raw).map(Some)
}

fn parse_collection(path: &Path, raw: &str) -> Result<Vec<Value>> {
    let Value::Array(items) =
        yaml::parse(raw).with_context(|| format!("parse {}", path.display()))?
    else {
        bail!(
            "parse {}: expected a YAML sequence of mappings",
            path.display()
        );
    };
    if let Some(i) = items.iter().position(|v| v.as_object().is_none()) {
        bail!(
            "parse {}: expected a YAML sequence of mappings, but item {i} is not a mapping",
            path.display()
        );
    }
    Ok(items)
}

pub fn write_manifest(dir: &Path, m: &Manifest) -> Result<()> {
    check_folder_names(&m.folders).context("write manifest.yaml")?;
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join(MANIFEST), yaml::emit(&m.to_value())).context("write manifest.yaml")
}

pub fn read_manifest(dir: &Path) -> Result<Manifest> {
    let path = dir.join(MANIFEST);
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && dir.join(OLD_MANIFEST).is_file() => {
            bail!(
                "read {}: not found, but {OLD_MANIFEST} is there, so this is a JSON snapshot \
                 from an older scmuggler; snapshots are YAML now, so export it again",
                path.display()
            );
        }
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    let parse_context = || format!("parse {}", path.display());
    let v = yaml::parse(&raw).with_context(parse_context)?;
    Manifest::from_value(&v).with_context(parse_context)
}

/// Reads the manifest of a snapshot written before item 5 (`manifest.json`).
/// Collections of such a snapshot are not readable any more; this exists so
/// `export` can tell an old snapshot from an unrelated directory.
pub fn read_old_manifest(dir: &Path) -> Result<Manifest> {
    let path = dir.join(OLD_MANIFEST);
    let raw = std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let parse_context = || format!("parse {}", path.display());
    let v = json::parse(&raw).with_context(parse_context)?;
    Manifest::from_value(&v).with_context(parse_context)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;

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
        let bytes_a = std::fs::read(dir.join("a/addresses.yaml")).unwrap();
        let bytes_b = std::fs::read(dir.join("b/addresses.yaml")).unwrap();
        assert_eq!(bytes_a, bytes_b);
        assert!(bytes_a.ends_with(b"\n"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn canonical_bytes(items: Vec<Value>) -> String {
        json::to_string(&Value::Array(canonicalize(items)))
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
        let parsed = json::parse(&out).unwrap();
        let folders: Vec<Value> = parsed
            .as_array()
            .unwrap()
            .iter()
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
    fn collection_file_is_block_yaml_with_one_trailing_newline() {
        let dir = scratch_dir("collection-bytes");
        let items = vec![
            json!({"name": "prod", "color": "Red"}),
            json!({"name": "web", "tag": ["a", "b"], "count": 1, "on": "yes"}),
        ];
        write_collection(&dir, "tags", &items).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("tags.yaml")).unwrap(),
            "- color: Red\n  name: prod\n- count: 1\n  name: web\n  \"on\": \"yes\"\n  tag:\n    \
             - a\n    - b\n"
        );
        write_collection(&dir, "empty", &[]).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("empty.yaml")).unwrap(),
            "[]\n"
        );
        assert!(read_collection(&dir, "empty").unwrap().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn values_yaml_could_mistype_survive_a_collection_round_trip() {
        let items = canonicalize(vec![json!({
            "name": "007",
            "description": "yes",
            "comments": "line one\nline two: with # and trailing space ",
            "tag": ["null", "~", "1e3", "0x1F", "", " padded ", "- dash", "2026-12-04"],
            "port": 443,
            "ratio": (json::parse("1.50").unwrap()),
            "enabled": true,
            "nothing": null,
            "nested": {"off": "on", "list": [], "map": {}}
        })]);
        let dir = scratch_dir("mistype");
        write_collection(&dir, "tags", &items).unwrap();
        assert_eq!(read_collection(&dir, "tags").unwrap(), items);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_round_trips() {
        let m = Manifest {
            tsg_id: "1234567890".into(),
            exported_at: "2026-12-04T10:20:30Z".into(),
            tool_version: "0.1.0".into(),
            folders: vec!["Shared".into(), "Mobile Users".into()],
        };
        let dir = scratch_dir("manifest");
        write_manifest(&dir, &m).unwrap();
        assert_eq!(read_manifest(&dir).unwrap(), m);
        assert_eq!(
            std::fs::read_to_string(dir.join("manifest.yaml")).unwrap(),
            "exported_at: \"2026-12-04T10:20:30Z\"\nfolders:\n  - Shared\n  - Mobile Users\n\
             tool_version: \"0.1.0\"\ntsg_id: \"1234567890\"\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_in_any_key_order_with_extra_keys_is_read() {
        let dir = scratch_dir("manifest-order");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("manifest.yaml"),
            "tsg_id: \"1\"\nfuture_field:\n  x: 1\nfolders:\n  - Shared\n  - All\n\
             tool_version: \"0.0.9\"\nexported_at: \"2026-12-04T10:20:30Z\"\n",
        )
        .unwrap();
        let m = read_manifest(&dir).unwrap();
        assert_eq!(m.tsg_id, "1");
        assert_eq!(m.folders, ["Shared", "All"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_with_missing_or_mistyped_fields_is_an_error() {
        let dir = scratch_dir("manifest-bad");
        std::fs::create_dir_all(&dir).unwrap();
        for (body, needle) in [
            ("exported_at: x\ntool_version: x\nfolders: []\n", "tsg_id"),
            (
                "tsg_id: 1\nexported_at: x\ntool_version: x\nfolders: []\n",
                "tsg_id",
            ),
            (
                "tsg_id: \"1\"\nexported_at: x\ntool_version: x\nfolders:\n  - 1\n",
                "folders",
            ),
            ("[]\n", "tsg_id"),
            ("tsg_id: \"1\n", "line 1, column 9"),
        ] {
            std::fs::write(dir.join("manifest.yaml"), body).unwrap();
            let e = read_manifest(&dir).unwrap_err();
            let path = dir.join("manifest.yaml");
            assert_eq!(e.to_string(), format!("parse {}", path.display()), "{body}");
            assert!(format!("{e:#}").contains(needle), "{body}: {e:#}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_collection_is_absent_but_a_corrupt_one_is_an_error() {
        let dir = scratch_dir("if-present");
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(read_collection_if_present(&dir, "tags").unwrap(), None);
        std::fs::write(dir.join("tags.yaml"), "[]\n").unwrap();
        assert_eq!(
            read_collection_if_present(&dir, "tags").unwrap(),
            Some(vec![])
        );
        std::fs::write(dir.join("tags.yaml"), "- name: a\n- name: \"b\n").unwrap();
        let e = read_collection_if_present(&dir, "tags").unwrap_err();
        assert!(format!("{e:#}").contains("line 2, column 9"), "{e:#}");
        std::fs::write(dir.join("tags.yaml"), "{}\n").unwrap();
        assert!(read_collection_if_present(&dir, "tags").is_err());
        std::fs::write(dir.join("tags.yaml"), "").unwrap();
        let e = read_collection_if_present(&dir, "tags").unwrap_err();
        assert!(format!("{e:#}").contains("empty document"), "{e:#}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn json_collection_file_without_a_yaml_file_is_an_error_not_an_empty_collection() {
        let dir = scratch_dir("old-json-collection");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("tags.json"), "[]\n").unwrap();
        let text = read_collection_if_present(&dir, "tags")
            .unwrap_err()
            .to_string();
        assert!(text.contains("tags.json"), "{text}");
        assert!(text.contains("export it again"), "{text}");
        assert_eq!(read_collection_if_present(&dir, "addresses").unwrap(), None);
        std::fs::write(dir.join("tags.yaml"), "[]\n").unwrap();
        assert_eq!(
            read_collection_if_present(&dir, "tags").unwrap(),
            Some(vec![])
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_manifest_error_names_the_file() {
        let dir = scratch_dir("manifest-missing");
        let e = read_manifest(&dir).unwrap_err();
        let path = dir.join("manifest.yaml");
        assert_eq!(e.to_string(), format!("read {}", path.display()));
    }

    #[test]
    fn json_snapshot_from_before_yaml_is_named_as_such() {
        let dir = scratch_dir("manifest-old-json");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("manifest.json"),
            r#"{"tsg_id": "1", "exported_at": "unix:0", "tool_version": "0.1.0", "folders": ["Shared"]}"#,
        )
        .unwrap();
        let text = read_manifest(&dir).unwrap_err().to_string();
        assert!(text.contains("manifest.yaml"), "{text}");
        assert!(text.contains("JSON snapshot"), "{text}");
        assert!(text.contains("export it again"), "{text}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn collection_read_error_other_than_missing_is_an_error() {
        let dir = scratch_dir("if-present-unreadable");
        std::fs::create_dir_all(dir.join("tags.yaml")).unwrap();
        let e = read_collection_if_present(&dir, "tags").unwrap_err();
        assert!(e.to_string().starts_with("read "), "{e}");
        assert!(e.to_string().contains("tags.yaml"), "{e}");
        std::fs::remove_dir(dir.join("tags.yaml")).unwrap();

        std::fs::write(dir.join("tags.yaml"), b"- name: \xff\n").unwrap();
        let e = read_collection_if_present(&dir, "tags").unwrap_err();
        assert!(e.to_string().starts_with("read "), "{e}");
        assert!(e.to_string().contains("tags.yaml"), "{e}");
        assert!(format!("{e:#}").contains("UTF-8"), "{e:#}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn collection_that_is_not_a_sequence_is_an_error() {
        let dir = scratch_dir("not-array");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("tags.yaml"), "name: x\n").unwrap();
        let e = read_collection(&dir, "tags").unwrap_err();
        assert!(e.to_string().contains("expected a YAML sequence"), "{e}");
        std::fs::write(dir.join("tags.yaml"), "- name: x\n   color: Red\n").unwrap();
        let e = read_collection(&dir, "tags").unwrap_err();
        assert!(format!("{e:#}").contains("line 2, column 4"), "{e:#}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn collection_item_that_is_not_a_mapping_is_an_error() {
        let dir = scratch_dir("not-objects");
        std::fs::create_dir_all(&dir).unwrap();
        for (body, index) in [
            ("- oops\n", 0),
            ("- name: a\n- null\n", 1),
            ("- name: a\n- name: b\n- - name: c\n", 2),
            ("- name: a\n- 7\n- x\n", 1),
        ] {
            std::fs::write(dir.join("tags.yaml"), body).unwrap();
            for e in [
                read_collection(&dir, "tags").unwrap_err(),
                read_collection_if_present(&dir, "tags").unwrap_err(),
            ] {
                let text = e.to_string();
                assert!(text.contains("tags.yaml"), "{body}: {text}");
                assert!(text.contains(&format!("item {index} ")), "{body}: {text}");
                assert!(!text.contains("oops"), "{text}");
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn manifest_with_folders(folders: &[&str]) -> Manifest {
        Manifest {
            tsg_id: "1".into(),
            exported_at: "2026-12-04T10:20:30Z".into(),
            tool_version: "0.1.0".into(),
            folders: folders.iter().map(|f| f.to_string()).collect(),
        }
    }

    #[test]
    fn manifest_folder_that_is_not_a_plain_name_is_rejected() {
        let dir = scratch_dir("manifest-folders");
        std::fs::create_dir_all(&dir).unwrap();
        for bad in [
            "",
            ".",
            "..",
            "/etc",
            "../other",
            "a/b",
            r"a\\b",
            r"C:\\x",
            r"a\u001b[2Kb",
            r"a\u0000b",
            r"a\u009bb",
            r"Sh\u202ederah",
            r"a\u2028b",
            r"a\u2029b",
            r"a\u2066b",
            r"a\u200fb",
            r"a\u061cb",
            ".git",
            ".gitignore",
            ".hidden",
            "manifest.yaml",
            "manifest.json",
        ] {
            let body = format!(
                "tsg_id: \"1\"\nexported_at: x\ntool_version: x\nfolders:\n  - Shared\n  - \"{bad}\"\n"
            );
            std::fs::write(dir.join("manifest.yaml"), body).unwrap();
            let e = read_manifest(&dir).unwrap_err();
            let text = format!("{e:#}");
            assert!(text.contains("folders[1]"), "{bad:?}: {text}");
            assert!(
                !text.chars().any(text::is_unsafe_for_terminal),
                "{bad:?}: {text:?}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_folder_names_seen_live_are_accepted() {
        let dir = scratch_dir("manifest-folders-ok");
        let m = manifest_with_folders(&["Shared", "All", "ngfw-shared", "Mobile Users", "a.b_c"]);
        write_manifest(&dir, &m).unwrap();
        assert_eq!(read_manifest(&dir).unwrap(), m);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_manifest_refuses_a_folder_that_is_not_a_plain_name() {
        let dir = scratch_dir("manifest-write-bad");
        for bad in ["..", "a/b", "/abs", "", ".git", "manifest.yaml"] {
            let e = write_manifest(&dir, &manifest_with_folders(&[bad])).unwrap_err();
            assert!(format!("{e:#}").contains("folders[0]"), "{bad:?}: {e:#}");
        }
        assert!(!dir.join("manifest.yaml").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
