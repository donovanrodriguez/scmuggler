//! Snapshot format: a git-friendly directory tree of canonicalized YAML.
//!
//! ```text
//! <snapshot>/
//!   manifest.yaml              # tsg_id, timestamp, tool version, folders
//!   <dir>/<collection>.yaml    # sorted sequence, one file per collection
//! ```
//!
//! `<dir>` is the folder's directory name; the manifest maps each folder
//! name to it:
//!
//! ```text
//! folders:
//!   - dir: Mobile Users
//!     name: Mobile Users
//! ```
//!
//! Canonicalization rules (so diffs are stable):
//! - items sorted by "name", then "folder", then "snippet", then the whole
//!   item's JSON text, so ties and nameless items never keep server order
//! - the rulebases (`Collection::ordered`) are not sorted: they keep the
//!   server's order, and the manifest lists them under `ordered_collections`
//! - server-assigned keys stripped from the top level of each item: `id`
//!   and `override_id` everywhere, plus the collection's own
//!   `Collection::strip` keys (`position` on security rules). A key with one
//!   of these names deeper inside an item is kept
//! - arrays inside an item keep the server's order, except the ones the
//!   collection lists in `Collection::sets`, whose members are sorted
//! - object ids are not written; `IdMap` keeps them in memory for import
//! - written by `yaml::emit`: sorted keys, two-space indent, one trailing
//!   newline, and quotes around any string YAML could read as another type

use crate::client::Collection;
use crate::error::{bail, Context, Result};
use crate::json::{self, Value};
use crate::text;
use crate::yaml;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Top-level keys stripped from every item before writing. Both are UUIDs
/// the server assigns: `id` names the object itself, and `override_id` (seen
/// on a tag) is the `id` of the same-named object it overrides. Neither
/// means anything in another tenant. A collection can add keys of its own
/// (`Collection::strip`). `folder`, `snippet`, `override_loc`, and
/// `override_type` stay: they say where the object is defined and what it
/// overrides, and `diff` keys objects by the first two.
const STRIP_KEYS: &[&str] = &["id", "override_id"];

/// One exported folder: its name in the tenant and the directory that holds
/// its collection files. The two differ when the name is not usable as a
/// directory name (see `folders::dir_name`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderEntry {
    pub name: String,
    pub dir: String,
    /// The folder's name in the tenant's folders listing, when it differs
    /// from `name` (`Prisma Access` for `Shared`). `diff --folder` accepts it.
    pub listed_as: Option<String>,
    /// Collections the API refused to list for this folder. They have no
    /// file, and that does not mean the collection is empty, so `diff` does
    /// not compare them.
    pub unavailable: Vec<String>,
}

impl FolderEntry {
    /// A folder whose name is also its directory name.
    #[cfg(test)]
    pub fn plain(name: &str) -> Self {
        FolderEntry {
            name: name.to_string(),
            dir: name.to_string(),
            listed_as: None,
            unavailable: Vec::new(),
        }
    }

    fn to_value(&self) -> Value {
        let mut m = json::Map::new();
        m.insert("name".into(), self.name.as_str().into());
        m.insert("dir".into(), self.dir.as_str().into());
        if let Some(listed) = &self.listed_as {
            m.insert("listed_as".into(), listed.as_str().into());
        }
        if !self.unavailable.is_empty() {
            m.insert("unavailable".into(), strings(&self.unavailable));
        }
        Value::Object(m)
    }

    /// A bare string is the form written before item 8: the name is the
    /// directory name.
    fn from_value(v: &Value) -> Option<Self> {
        if let Some(name) = v.as_str() {
            return Some(FolderEntry {
                name: name.to_string(),
                dir: name.to_string(),
                listed_as: None,
                unavailable: Vec::new(),
            });
        }
        v.as_object()?;
        Some(FolderEntry {
            name: v.get("name")?.as_str()?.to_string(),
            dir: v.get("dir")?.as_str()?.to_string(),
            listed_as: match v.get("listed_as") {
                None => None,
                Some(listed) => Some(listed.as_str()?.to_string()),
            },
            unavailable: match v.get("unavailable") {
                None => Vec::new(),
                Some(list) => string_list(list)?,
            },
        })
    }
}

fn strings(items: &[String]) -> Value {
    Value::Array(items.iter().map(|s| s.as_str().into()).collect())
}

fn string_list(v: &Value) -> Option<Vec<String>> {
    v.as_array()?
        .iter()
        .map(|s| s.as_str().map(str::to_string))
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub tsg_id: String,
    pub exported_at: String,
    pub tool_version: String,
    /// Exported folders, parents before children.
    pub folders: Vec<FolderEntry>,
    /// Folders the tenant lists but the API refused every collection for.
    /// They have no directory, and `diff` does not compare them.
    pub skipped_folders: Vec<String>,
    /// The folders the export was limited to with `--folder`; empty for an
    /// export of every folder. A folder that a filtered snapshot does not
    /// list was not exported, which says nothing about the tenant.
    pub filter: Vec<String>,
    /// Collections whose files keep the order the server listed them in
    /// (the rulebases). Empty in a snapshot written before item 9, which
    /// sorted every collection by name, so its files say nothing about
    /// rule order and `diff` does not compare it.
    pub ordered_collections: Vec<String>,
    /// Every collection the export asked for in each folder. A listed
    /// collection has a file in every folder that does not name it under
    /// `unavailable`, so a missing file means a damaged snapshot. Empty in
    /// a snapshot written before item 11; there a missing file can also
    /// mean the export did not know the collection, so `diff` does not
    /// compare it.
    pub collections: Vec<String>,
    /// True when `folders` was read in the form used before item 8, a list
    /// of bare strings. Such an export covered only the folders it lists,
    /// so, as with `filter`, a folder it lacks was not exported. Never
    /// written: `to_value` always writes the mapping form.
    pub before_discovery: bool,
}

impl Manifest {
    fn to_value(&self) -> Value {
        let mut m = json::Map::new();
        m.insert("tsg_id".into(), self.tsg_id.as_str().into());
        m.insert("exported_at".into(), self.exported_at.as_str().into());
        m.insert("tool_version".into(), self.tool_version.as_str().into());
        let folders = self.folders.iter().map(FolderEntry::to_value).collect();
        m.insert("folders".into(), Value::Array(folders));
        if !self.skipped_folders.is_empty() {
            m.insert("skipped_folders".into(), strings(&self.skipped_folders));
        }
        if !self.filter.is_empty() {
            m.insert("filter".into(), strings(&self.filter));
        }
        if !self.ordered_collections.is_empty() {
            m.insert(
                "ordered_collections".into(),
                strings(&self.ordered_collections),
            );
        }
        if !self.collections.is_empty() {
            m.insert("collections".into(), strings(&self.collections));
        }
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
        let before_discovery = v
            .get("folders")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|e| e.as_str().is_some()));
        let m = Manifest {
            before_discovery,
            tsg_id: field("tsg_id")?,
            exported_at: field("exported_at")?,
            tool_version: field("tool_version")?,
            folders: v
                .get("folders")
                .and_then(Value::as_array)
                .and_then(|a| a.iter().map(FolderEntry::from_value).collect())
                .context(
                    "missing \"folders\" list, or an entry in it is neither a string nor a \
                     mapping with string \"name\" and \"dir\" (and, when present, a string \
                     \"listed_as\" and a list of strings \"unavailable\")",
                )?,
            skipped_folders: match v.get("skipped_folders") {
                None => Vec::new(),
                Some(list) => {
                    string_list(list).context("\"skipped_folders\" is not a list of strings")?
                }
            },
            filter: match v.get("filter") {
                None => Vec::new(),
                Some(list) => string_list(list).context("\"filter\" is not a list of strings")?,
            },
            ordered_collections: match v.get("ordered_collections") {
                None => Vec::new(),
                Some(list) => {
                    string_list(list).context("\"ordered_collections\" is not a list of strings")?
                }
            },
            collections: match v.get("collections") {
                None => Vec::new(),
                Some(list) => {
                    string_list(list).context("\"collections\" is not a list of strings")?
                }
            },
        };
        check_folders(&m.folders)?;
        Ok(m)
    }

    /// False only when the manifest lists its collections and `collection`
    /// is not one of them.
    pub fn may_hold(&self, collection: &str) -> bool {
        self.collections.is_empty() || self.collections.iter().any(|c| c == collection)
    }

    /// True when the file of `collection` is in the server's order.
    pub fn keeps_order_of(&self, collection: &str) -> bool {
        self.ordered_collections.iter().any(|c| c == collection)
    }

    /// The entry for the folder called `name` in the tenant.
    pub fn folder(&self, name: &str) -> Option<&FolderEntry> {
        self.folders.iter().find(|f| f.name == name)
    }
}

/// A folder's `dir` becomes a directory name under the snapshot root, so it
/// may hold only what `folders::dir_name` writes: ASCII letters, digits,
/// `-`, `_`, `%`, and a space or `.` that is neither first nor last. That
/// leaves out path separators, a Windows drive prefix (`C:x`, which
/// `Path::join` would take as a new base), and every character
/// `text::printable` would escape. A re-export deletes the directories the
/// previous manifest lists, so a `dir` that starts with `.` (`.git`) or is a
/// manifest file name is refused as well. Two entries may not share a name,
/// and their directories must differ in more than letter case, so that no
/// two folders read or replace the same directory. The error gives the
/// index, not the text, because the text may hold such characters.
fn check_folders(folders: &[FolderEntry]) -> Result<()> {
    for (i, entry) in folders.iter().enumerate() {
        let f = &entry.dir;
        let edge = |c: Option<char>| matches!(c, None | Some(' ' | '.'));
        let plain = !edge(f.chars().next())
            && !edge(f.chars().last())
            && !f.eq_ignore_ascii_case(MANIFEST)
            && !f.eq_ignore_ascii_case(OLD_MANIFEST)
            && f.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_% .".contains(c));
        if !plain {
            bail!(
                "folders[{i}] has no plain directory name: it is empty, starts or ends \
                 with `.` or a space, is a manifest file name, or has a character other \
                 than ASCII letters, digits, `-`, `_`, `%`, space, and `.` (a path \
                 separator, `:`, a control character, or a character outside ASCII, \
                 for example)"
            );
        }
        if entry.name.is_empty() {
            bail!("folders[{i}] has an empty name");
        }
        for (j, earlier) in folders[..i].iter().enumerate() {
            if earlier.name == entry.name {
                bail!("folders[{i}] has the same name as folders[{j}]");
            }
            if earlier.dir.to_lowercase() == entry.dir.to_lowercase() {
                bail!(
                    "folders[{i}] has the same directory as folders[{j}], or one that \
                     differs only in letter case"
                );
            }
        }
    }
    Ok(())
}

/// Canonical form of one listing: strips `STRIP_KEYS` and the collection's
/// own `strip` keys from the top level of each item, sorts the members of
/// the arrays the collection declares as `sets` at any depth, and, unless
/// the collection is `ordered`, sorts the items. An ordered collection (a
/// rulebase) keeps the order the server listed it in, because that order is
/// part of the config.
pub fn canonicalize(mut items: Vec<Value>, c: &Collection) -> Vec<Value> {
    for item in &mut items {
        if let Some(obj) = item.as_object_mut() {
            for k in STRIP_KEYS.iter().chain(c.strip) {
                obj.remove(*k);
            }
        }
        sort_sets(item, &mut Vec::new(), c.sets);
    }
    if !c.ordered {
        items.sort_by_cached_key(sort_key);
    }
    items
}

/// Sorts the members of every array whose path is in `sets`. `path` holds
/// the object keys from the item down to `v`; an array adds no part, so
/// `entries.tag` names the `tag` array of each object in `entries`. Only an
/// array of strings is sorted (by code point, duplicates kept); any other
/// content is left as it is.
fn sort_sets<'a>(v: &'a mut Value, path: &mut Vec<&'a str>, sets: &[&str]) {
    match v {
        Value::Object(map) => {
            for (k, child) in map.iter_mut() {
                path.push(k);
                sort_sets(child, path, sets);
                path.pop();
            }
        }
        Value::Array(members) => {
            let is_set = sets.iter().any(|s| s.split('.').eq(path.iter().copied()));
            if is_set && members.iter().all(|m| m.as_str().is_some()) {
                members.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
            }
            for m in members {
                sort_sets(m, path, sets);
            }
        }
        _ => {}
    }
}

/// Identifies an object within one collection file. A folder listing also
/// returns objects inherited from ancestor folders and snippets, so the same
/// name can appear once per defining `folder`/`snippet`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObjectKey {
    /// `None` for an object without a string `name`.
    pub name: Option<String>,
    pub folder: String,
    pub snippet: Option<String>,
}

impl ObjectKey {
    /// An object without a string `folder` counts as defined in the listed
    /// folder, so it pairs with a copy that names that folder.
    pub fn of(v: &Value, listed_folder: &str) -> Self {
        let field = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
        ObjectKey {
            name: field("name"),
            folder: field("folder").unwrap_or_else(|| listed_folder.to_string()),
            snippet: field("snippet"),
        }
    }
}

/// What `IdMap::get` knows about an object.
#[derive(Debug, PartialEq, Eq)]
pub enum IdLookup<'a> {
    /// Every listing that held the object gave this id.
    Known(&'a str),
    /// The listings gave more than one id for this key, so the id does not
    /// say which object is meant.
    Ambiguous,
    /// No listing held the object with a string `id` (predefined services
    /// have none).
    Unknown,
}

/// The ids the tenant gave its objects, by collection and object key. It is
/// built from the raw listings while they are exported and lives in memory
/// only: `canonicalize` strips `id`, so no snapshot file holds one.
#[derive(Debug, Default)]
pub struct IdMap {
    ids: BTreeMap<(String, ObjectKey), BTreeSet<String>>,
}

impl IdMap {
    /// Records the string `id` of each item of one raw listing of
    /// `listed_folder`. An inherited object is listed in every descendant
    /// folder under the same key, and all of those listings feed one entry.
    pub fn record(&mut self, collection: &str, listed_folder: &str, items: &[Value]) {
        for item in items {
            if let Some(id) = item.get("id").and_then(Value::as_str) {
                self.ids
                    .entry((collection.to_string(), ObjectKey::of(item, listed_folder)))
                    .or_default()
                    .insert(id.to_string());
            }
        }
    }

    /// The id to address `key` with in `collection`. Nothing in the CLI
    /// asks yet (the import planner, item 12, will).
    #[allow(dead_code)]
    pub fn get(&self, collection: &str, key: &ObjectKey) -> IdLookup<'_> {
        let ids = self.ids.get(&(collection.to_string(), key.clone()));
        let mut ids = ids.into_iter().flatten();
        match (ids.next(), ids.next()) {
            (None, _) => IdLookup::Unknown,
            (Some(id), None) => IdLookup::Known(id),
            (Some(_), Some(_)) => IdLookup::Ambiguous,
        }
    }

    /// Number of objects with a known or ambiguous id.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// Number of keys the listings gave more than one id for.
    pub fn ambiguous(&self) -> usize {
        self.ids.values().filter(|ids| ids.len() > 1).count()
    }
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

/// A path as error messages print it, with control and bidi characters
/// escaped.
fn shown(path: impl AsRef<Path>) -> String {
    text::printable(&path.as_ref().display().to_string())
}

fn collection_path(dir: &Path, name: &str) -> std::path::PathBuf {
    dir.join(format!("{name}.yaml"))
}

pub fn write_collection(dir: &Path, name: &str, items: &[Value]) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = collection_path(dir, name);
    let out = yaml::emit(&Value::Array(items.to_vec()));
    std::fs::write(&path, out).with_context(|| format!("write {}", shown(&path)))
}

#[cfg(test)]
pub fn read_collection(dir: &Path, name: &str) -> Result<Vec<Value>> {
    let path = collection_path(dir, name);
    let raw = std::fs::read_to_string(&path).with_context(|| format!("read {}", shown(&path)))?;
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
                    shown(&path),
                    shown(&old)
                );
            }
            return Ok(None);
        }
        Err(e) => return Err(e).with_context(|| format!("read {}", shown(&path))),
    };
    parse_collection(&path, &raw).map(Some)
}

fn parse_collection(path: &Path, raw: &str) -> Result<Vec<Value>> {
    let Value::Array(items) = yaml::parse(raw).with_context(|| format!("parse {}", shown(path)))?
    else {
        bail!(
            "parse {}: expected a YAML sequence of mappings",
            shown(path)
        );
    };
    if let Some(i) = items.iter().position(|v| v.as_object().is_none()) {
        bail!(
            "parse {}: expected a YAML sequence of mappings, but item {i} is not a mapping",
            shown(path)
        );
    }
    Ok(items)
}

pub fn write_manifest(dir: &Path, m: &Manifest) -> Result<()> {
    check_folders(&m.folders).context("write manifest.yaml")?;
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
                shown(&path)
            );
        }
        Err(e) => return Err(e).with_context(|| format!("read {}", shown(&path))),
    };
    let parse_context = || format!("parse {}", shown(&path));
    let v = yaml::parse(&raw).with_context(parse_context)?;
    Manifest::from_value(&v).with_context(parse_context)
}

/// Reads the manifest of a snapshot written before item 5 (`manifest.json`).
/// Collections of such a snapshot are not readable any more; this exists so
/// `export` can tell an old snapshot from an unrelated directory.
pub fn read_old_manifest(dir: &Path) -> Result<Manifest> {
    let path = dir.join(OLD_MANIFEST);
    let raw = std::fs::read_to_string(&path).with_context(|| format!("read {}", shown(&path)))?;
    let parse_context = || format!("parse {}", shown(&path));
    let v = json::parse(&raw).with_context(parse_context)?;
    Manifest::from_value(&v).with_context(parse_context)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;

    const PLAIN: Collection = Collection {
        name: "things",
        path: "",
        query: &[],
        ordered: false,
        strip: &[],
        sets: &[],
    };

    const RULEBASE: Collection = Collection {
        name: "rules",
        path: "",
        query: &[],
        ordered: true,
        strip: &["position"],
        sets: &["source", "profile.members", "entries.tag"],
    };

    fn scratch_dir(name: &str) -> crate::scratch::Scratch {
        crate::scratch::Scratch::new(name)
    }

    #[test]
    fn canonicalize_strips_ids() {
        let out = canonicalize(vec![json!({"id": "abc-123", "name": "web-01"})], &PLAIN);
        assert_eq!(out, vec![json!({"name": "web-01"})]);
    }

    fn canon_one(item: Value, c: &Collection) -> Value {
        canonicalize(vec![item], c).remove(0)
    }

    #[test]
    fn canonicalize_strips_the_server_ids_and_keeps_the_location_fields() {
        let out = canon_one(
            json!({
                "id": "11111111-1111-4111-8111-111111111111",
                "override_id": "22222222-2222-4222-8222-222222222222",
                "override_loc": "default",
                "override_type": "snippet",
                "folder": "Shared",
                "snippet": "optional-default",
                "name": "prod",
                "position": "pre"
            }),
            &PLAIN,
        );
        assert_eq!(
            out,
            json!({
                "override_loc": "default",
                "override_type": "snippet",
                "folder": "Shared",
                "snippet": "optional-default",
                "name": "prod",
                "position": "pre"
            })
        );
    }

    #[test]
    fn strip_keys_are_removed_from_the_top_level_only() {
        let out = canon_one(
            json!({
                "id": "a",
                "name": "r",
                "position": "pre",
                "nested": {"id": "kept", "override_id": "kept", "position": "kept"},
                "entries": [{"id": "kept", "position": "1"}]
            }),
            &RULEBASE,
        );
        assert_eq!(
            out,
            json!({
                "name": "r",
                "nested": {"id": "kept", "override_id": "kept", "position": "kept"},
                "entries": [{"id": "kept", "position": "1"}]
            })
        );
    }

    #[test]
    fn a_collection_strips_its_own_keys_and_other_collections_keep_them() {
        let item = json!({"name": "r", "position": "post"});
        assert_eq!(canon_one(item.clone(), &RULEBASE), json!({"name": "r"}));
        assert_eq!(canon_one(item.clone(), &PLAIN), item);
    }

    #[test]
    fn set_arrays_are_sorted_and_other_arrays_keep_their_order() {
        let out = canon_one(
            json!({
                "name": "r",
                "source": ["web", "Db", "app", "10.0.0.0"],
                "source_hip": ["zeta", "alpha"]
            }),
            &RULEBASE,
        );
        assert_eq!(out["source"], json!(["10.0.0.0", "Db", "app", "web"]));
        assert_eq!(out["source_hip"], json!(["zeta", "alpha"]));
    }

    #[test]
    fn a_collection_without_sets_keeps_every_array_as_listed() {
        let item = json!({"name": "g", "source": ["b", "a"], "static": ["z", "y"]});
        assert_eq!(canon_one(item.clone(), &PLAIN), item);
    }

    #[test]
    fn set_arrays_are_found_at_any_depth_by_their_path() {
        let out = canon_one(
            json!({
                "name": "r",
                "profile": {"members": ["b", "a"], "source": ["b", "a"]},
                "entries": [
                    {"tag": ["y", "x"], "members": ["b", "a"]},
                    {"tag": ["d", "c"]}
                ],
                "members": ["b", "a"]
            }),
            &RULEBASE,
        );
        assert_eq!(
            out,
            json!({
                "name": "r",
                "profile": {"members": ["a", "b"], "source": ["b", "a"]},
                "entries": [
                    {"tag": ["x", "y"], "members": ["b", "a"]},
                    {"tag": ["c", "d"]}
                ],
                "members": ["b", "a"]
            })
        );
    }

    #[test]
    fn a_key_with_a_dot_is_not_taken_for_a_nested_path() {
        let item = json!({"name": "r", "profile.members": ["b", "a"]});
        assert_eq!(canon_one(item.clone(), &RULEBASE), item);
    }

    #[test]
    fn a_set_keeps_duplicates_and_a_set_with_a_member_that_is_not_a_string_is_left_alone() {
        let out = canon_one(json!({"name": "r", "source": ["b", "a", "b"]}), &RULEBASE);
        assert_eq!(out["source"], json!(["a", "b", "b"]));
        let mixed = json!({"name": "r", "source": ["b", 1, "a"]});
        assert_eq!(canon_one(mixed.clone(), &RULEBASE), mixed);
        let objects = json!({"name": "r", "source": [{"n": "b"}, {"n": "a"}]});
        assert_eq!(canon_one(objects.clone(), &RULEBASE), objects);
    }

    #[test]
    fn the_order_of_set_members_does_not_change_the_bytes() {
        let text = |c: &Collection, items| yaml::emit(&Value::Array(canonicalize(items, c)));
        for c in [
            &RULEBASE,
            &Collection {
                ordered: false,
                ..RULEBASE
            },
        ] {
            let a = vec![
                json!({"id": "1", "name": "r1", "source": ["a", "b", "c"], "profile": {"members": ["x", "y"]}}),
                json!({"id": "2", "name": "r2", "source": ["k"], "position": "pre"}),
            ];
            let b = vec![
                json!({"id": "9", "name": "r1", "source": ["c", "a", "b"], "profile": {"members": ["y", "x"]}}),
                json!({"id": "8", "name": "r2", "source": ["k"]}),
            ];
            assert_eq!(text(c, a), text(c, b));
        }
    }

    #[test]
    fn items_that_differ_only_in_set_order_sort_the_same_way_from_either_input_order() {
        let sorted = Collection {
            ordered: false,
            ..RULEBASE
        };
        let x = json!({"name": "same", "source": ["b", "a"], "note": "x"});
        let y = json!({"name": "same", "source": ["a", "c"], "note": "y"});
        let one = canonicalize(vec![x.clone(), y.clone()], &sorted);
        let two = canonicalize(vec![y, x], &sorted);
        assert_eq!(one, two);
        assert_eq!(one[0]["note"], "x");
    }

    #[test]
    fn an_ordered_collection_keeps_item_order_while_its_sets_are_sorted() {
        let out = canonicalize(
            vec![
                json!({"name": "zz", "source": ["b", "a"]}),
                json!({"name": "aa", "source": ["d", "c"]}),
            ],
            &RULEBASE,
        );
        assert_eq!(
            out,
            vec![
                json!({"name": "zz", "source": ["a", "b"]}),
                json!({"name": "aa", "source": ["c", "d"]}),
            ]
        );
    }

    #[test]
    fn canonicalize_is_idempotent() {
        let items = vec![
            json!({"id": "1", "name": "b", "source": ["z", "a"], "position": "pre"}),
            json!({"id": "2", "name": "a", "entries": [{"tag": ["q", "p"]}]}),
        ];
        for c in [&RULEBASE, &PLAIN] {
            let once = canonicalize(items.clone(), c);
            assert_eq!(canonicalize(once.clone(), c), once);
        }
    }

    fn key(name: &str, folder: &str) -> ObjectKey {
        ObjectKey {
            name: Some(name.to_string()),
            folder: folder.to_string(),
            snippet: None,
        }
    }

    #[test]
    fn the_id_map_gives_the_id_of_an_object_by_collection_and_key() {
        let mut ids = IdMap::default();
        ids.record(
            "addresses",
            "Shared",
            &[
                json!({"id": "id-web", "name": "web", "folder": "Shared"}),
                json!({"id": "id-all", "name": "web", "folder": "All"}),
                json!({"id": "id-snip", "name": "web", "folder": "All", "snippet": "office"}),
            ],
        );
        ids.record(
            "tags",
            "Shared",
            &[json!({"id": "id-tag", "name": "web", "folder": "Shared"})],
        );
        assert_eq!(
            ids.get("addresses", &key("web", "Shared")),
            IdLookup::Known("id-web")
        );
        assert_eq!(
            ids.get("addresses", &key("web", "All")),
            IdLookup::Known("id-all")
        );
        let snip = ObjectKey {
            snippet: Some("office".into()),
            ..key("web", "All")
        };
        assert_eq!(ids.get("addresses", &snip), IdLookup::Known("id-snip"));
        assert_eq!(
            ids.get("tags", &key("web", "Shared")),
            IdLookup::Known("id-tag")
        );
        assert_eq!(
            ids.get("services", &key("web", "Shared")),
            IdLookup::Unknown
        );
        assert_eq!(
            ids.get("addresses", &key("db", "Shared")),
            IdLookup::Unknown
        );
        assert_eq!(ids.len(), 4);
        assert_eq!(ids.ambiguous(), 0);
    }

    #[test]
    fn the_id_map_takes_an_inherited_copy_from_every_listing_as_one_object() {
        let mut ids = IdMap::default();
        let inherited = json!({"id": "id-1", "name": "web", "folder": "All"});
        ids.record("addresses", "All", std::slice::from_ref(&inherited));
        ids.record("addresses", "Shared", std::slice::from_ref(&inherited));
        assert_eq!(ids.len(), 1);
        assert_eq!(
            ids.get("addresses", &key("web", "All")),
            IdLookup::Known("id-1")
        );
    }

    #[test]
    fn an_object_without_a_folder_is_recorded_under_the_listed_folder() {
        let mut ids = IdMap::default();
        ids.record(
            "addresses",
            "Shared",
            &[json!({"id": "id-1", "name": "web"})],
        );
        assert_eq!(
            ids.get("addresses", &key("web", "Shared")),
            IdLookup::Known("id-1")
        );
    }

    #[test]
    fn an_object_without_a_string_id_is_unknown_to_the_id_map() {
        let mut ids = IdMap::default();
        ids.record(
            "services",
            "All",
            &[
                json!({"name": "predefined"}),
                json!({"id": 7, "name": "numbered"}),
            ],
        );
        assert_eq!(
            ids.get("services", &key("predefined", "All")),
            IdLookup::Unknown
        );
        assert_eq!(
            ids.get("services", &key("numbered", "All")),
            IdLookup::Unknown
        );
        assert_eq!(ids.len(), 0);
    }

    #[test]
    fn two_ids_for_one_key_are_ambiguous_whichever_listing_they_come_from() {
        let mut ids = IdMap::default();
        ids.record(
            "addresses",
            "All",
            &[
                json!({"id": "id-1", "name": "twin", "folder": "All"}),
                json!({"id": "id-2", "name": "twin", "folder": "All"}),
            ],
        );
        ids.record(
            "addresses",
            "All",
            &[json!({"id": "id-3", "name": "moved", "folder": "All"})],
        );
        ids.record(
            "addresses",
            "Shared",
            &[json!({"id": "id-4", "name": "moved", "folder": "All"})],
        );
        assert_eq!(
            ids.get("addresses", &key("twin", "All")),
            IdLookup::Ambiguous
        );
        assert_eq!(
            ids.get("addresses", &key("moved", "All")),
            IdLookup::Ambiguous
        );
        assert_eq!(ids.ambiguous(), 2);
    }

    #[test]
    fn canonicalize_sorts_by_name() {
        let out = canonicalize(
            vec![
                json!({"name": "web-02"}),
                json!({"name": "app-01"}),
                json!({"name": "db-01"}),
            ],
            &PLAIN,
        );
        let names: Vec<_> = out.iter().map(|v| v["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["app-01", "db-01", "web-02"]);
    }

    #[test]
    fn an_ordered_collection_keeps_the_given_order_and_still_strips_ids() {
        let rules = vec![
            json!({"id": "1", "name": "web-02"}),
            json!({"id": "2", "name": "app-01"}),
            json!({"id": "3", "name": "db-01"}),
        ];
        let out = canonicalize(rules, &RULEBASE);
        assert_eq!(
            out,
            vec![
                json!({"name": "web-02"}),
                json!({"name": "app-01"}),
                json!({"name": "db-01"}),
            ]
        );
    }

    #[test]
    fn an_ordered_collection_writes_identical_bytes_for_the_same_order() {
        let a = vec![
            json!({"id": "1", "name": "web", "action": "allow"}),
            json!({"id": "2", "name": "app", "action": "deny"}),
        ];
        let b = vec![
            json!({"action": "allow", "name": "web", "id": "8"}),
            json!({"action": "deny", "name": "app", "id": "9"}),
        ];
        let text = |items| yaml::emit(&Value::Array(canonicalize(items, &RULEBASE)));
        let (text_a, text_b) = (text(a), text(b.clone()));
        assert_eq!(text_a, text_b);
        assert_eq!(
            text_a,
            "- action: allow\n  name: web\n- action: deny\n  name: app\n"
        );
        let mut swapped = b;
        swapped.reverse();
        assert_ne!(text(swapped), text_a);
    }

    #[test]
    fn manifest_records_the_ordered_collections() {
        let dir = scratch_dir("manifest-ordered");
        let mut m = Manifest {
            tsg_id: "1".into(),
            exported_at: "2026-12-04T00:00:00Z".into(),
            tool_version: "0.1.0".into(),
            folders: vec![FolderEntry::plain("Shared")],
            skipped_folders: Vec::new(),
            filter: Vec::new(),
            ordered_collections: vec!["security-rules".into(), "security-rules-post".into()],
            collections: Vec::new(),
            before_discovery: false,
        };
        write_manifest(&dir, &m).unwrap();
        let text = std::fs::read_to_string(dir.join(MANIFEST)).unwrap();
        assert!(
            text.contains("ordered_collections:\n  - security-rules\n  - security-rules-post\n"),
            "{text}"
        );
        assert_eq!(read_manifest(&dir).unwrap(), m);

        m.ordered_collections.clear();
        write_manifest(&dir, &m).unwrap();
        let text = std::fs::read_to_string(dir.join(MANIFEST)).unwrap();
        assert!(!text.contains("ordered_collections"), "{text}");
        assert_eq!(read_manifest(&dir).unwrap(), m);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_with_ordered_collections_that_is_not_a_list_of_strings_fails() {
        let dir = scratch_dir("manifest-ordered-bad");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(MANIFEST),
            "exported_at: \"2026-12-04T00:00:00Z\"\nfolders:\n  - Shared\n\
             ordered_collections: security-rules\ntool_version: \"0.1.0\"\ntsg_id: \"1\"\n",
        )
        .unwrap();
        let err = format!("{:#}", read_manifest(&dir).unwrap_err());
        assert!(
            err.contains("\"ordered_collections\" is not a list of strings"),
            "{err}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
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
        write_collection(&dir.join("a"), "addresses", &canonicalize(a, &PLAIN)).unwrap();
        write_collection(&dir.join("b"), "addresses", &canonicalize(b, &PLAIN)).unwrap();
        let bytes_a = std::fs::read(dir.join("a/addresses.yaml")).unwrap();
        let bytes_b = std::fs::read(dir.join("b/addresses.yaml")).unwrap();
        assert_eq!(bytes_a, bytes_b);
        assert!(bytes_a.ends_with(b"\n"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn canonical_bytes(items: Vec<Value>) -> String {
        json::to_string(&Value::Array(canonicalize(items, &PLAIN)))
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
        let items = canonicalize(vec![json!({"name": "prod", "color": "Red"})], &PLAIN);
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
        let items = canonicalize(
            vec![json!({
                "name": "007",
                "description": "yes",
                "comments": "line one\nline two: with # and trailing space ",
                "tag": ["null", "~", "1e3", "0x1F", "", " padded ", "- dash", "2026-12-04"],
                "port": 443,
                "ratio": (json::parse("1.50").unwrap()),
                "enabled": true,
                "nothing": null,
                "nested": {"off": "on", "list": [], "map": {}}
            })],
            &PLAIN,
        );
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
            folders: vec![
                FolderEntry {
                    listed_as: Some("Prisma Access".into()),
                    ..FolderEntry::plain("Shared")
                },
                FolderEntry {
                    name: "a/b".into(),
                    dir: "a%2Fb".into(),
                    listed_as: None,
                    unavailable: vec!["security-rules".into(), "security-rules-post".into()],
                },
            ],
            skipped_folders: vec!["Colo Connect".into()],
            filter: vec!["Shared".into(), "a/b".into()],
            ordered_collections: Vec::new(),
            collections: vec!["addresses".into(), "tags".into()],
            before_discovery: false,
        };
        let dir = scratch_dir("manifest");
        write_manifest(&dir, &m).unwrap();
        assert_eq!(read_manifest(&dir).unwrap(), m);
        assert_eq!(
            std::fs::read_to_string(dir.join("manifest.yaml")).unwrap(),
            "collections:\n  - addresses\n  - tags\n\
             exported_at: \"2026-12-04T10:20:30Z\"\nfilter:\n  - Shared\n  - a/b\n\
             folders:\n  - dir: Shared\n    listed_as: Prisma Access\n    name: Shared\n  \
             - dir: a%2Fb\n    name: a/b\n    unavailable:\n      - security-rules\n      \
             - security-rules-post\nskipped_folders:\n  - Colo Connect\n\
             tool_version: \"0.1.0\"\ntsg_id: \"1234567890\"\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_without_skips_has_no_optional_keys() {
        let dir = scratch_dir("manifest-minimal");
        write_manifest(&dir, &manifest_with_folders(&["All"])).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("manifest.yaml")).unwrap(),
            "exported_at: \"2026-12-04T10:20:30Z\"\nfolders:\n  - dir: All\n    name: All\n\
             tool_version: \"0.1.0\"\ntsg_id: \"1\"\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_from_before_item_8_lists_folders_as_strings() {
        let dir = scratch_dir("manifest-strings");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("manifest.yaml"),
            "exported_at: x\nfolders:\n  - Shared\n  - dir: m%2Fu\n    name: m/u\n\
             tool_version: x\ntsg_id: \"1\"\n",
        )
        .unwrap();
        let m = read_manifest(&dir).unwrap();
        assert_eq!(
            m.folders,
            [
                FolderEntry::plain("Shared"),
                FolderEntry {
                    name: "m/u".into(),
                    dir: "m%2Fu".into(),
                    listed_as: None,
                    unavailable: vec![]
                }
            ]
        );
        assert_eq!(m.folder("m/u").unwrap().dir, "m%2Fu");
        assert!(m.folder("m%2Fu").is_none());
        assert!(m.skipped_folders.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_folder_entries_must_be_well_formed_and_distinct() {
        let dir = scratch_dir("manifest-entries");
        std::fs::create_dir_all(&dir).unwrap();
        let head = "exported_at: x\ntool_version: x\ntsg_id: \"1\"\n";
        for (tail, needle) in [
            ("folders:\n  - name: a\n", "\"folders\" list"),
            ("folders:\n  - dir: a\n", "\"folders\" list"),
            ("folders:\n  - dir: a\n    name: 7\n", "\"folders\" list"),
            ("folders:\n  - dir: 7\n    name: a\n", "\"folders\" list"),
            ("folders:\n  - - a\n", "\"folders\" list"),
            (
                "folders:\n  - dir: a\n    name: a\n    unavailable: tags\n",
                "\"folders\" list",
            ),
            (
                "folders:\n  - dir: a\n    name: a\n    unavailable:\n      - 1\n",
                "\"folders\" list",
            ),
            (
                "folders:\n  - dir: a\n    name: \"\"\n",
                "folders[0] has an empty name",
            ),
            (
                "folders:\n  - dir: a/b\n    name: x\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - dir: \"..\"\n    name: x\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - dir: .git\n    name: x\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - dir: \"C:x\"\n    name: x\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - dir: \"a:b\"\n    name: x\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - dir: a.\n    name: x\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - dir: \"a \"\n    name: x\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - dir: \" a\"\n    name: x\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - dir: \"\"\n    name: x\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - dir: caf\u{e9}\n    name: x\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - \"a:b\"\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - a\n  - dir: b\n    name: a\n",
                "folders[1] has the same name as folders[0]",
            ),
            (
                "folders:\n  - a\n  - x\n  - dir: a\n    name: b\n",
                "folders[2] has the same directory as folders[0]",
            ),
            (
                "folders:\n  - Shared\n  - dir: shared\n    name: other\n",
                "folders[1] has the same directory as folders[0]",
            ),
            ("folders: []\nskipped_folders: x\n", "skipped_folders"),
            ("folders: []\nfilter: x\n", "filter"),
            ("folders: []\nfilter:\n  - 1\n", "filter"),
            (
                "folders:\n  - dir: a\n    name: a\n    listed_as: 1\n",
                "listed_as",
            ),
            ("folders: []\nskipped_folders:\n  - 1\n", "skipped_folders"),
        ] {
            std::fs::write(dir.join("manifest.yaml"), format!("{head}{tail}")).unwrap();
            let e = read_manifest(&dir).unwrap_err();
            assert!(format!("{e:#}").contains(needle), "{tail}: {e:#}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_folder_name_may_hold_anything_when_its_directory_is_plain() {
        let dir = scratch_dir("manifest-odd-name");
        let mut m = manifest_with_folders(&["All"]);
        for (i, name) in ["../x", ".git", "a\u{1b}[2K", "manifest.yaml", "x\u{202e}y"]
            .iter()
            .enumerate()
        {
            m.folders.push(FolderEntry {
                name: name.to_string(),
                dir: format!("d{i}"),
                listed_as: None,
                unavailable: vec![],
            });
        }
        write_manifest(&dir, &m).unwrap();
        assert_eq!(read_manifest(&dir).unwrap(), m);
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
        assert_eq!(
            m.folders,
            [FolderEntry::plain("Shared"), FolderEntry::plain("All")]
        );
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
            folders: folders.iter().map(|f| FolderEntry::plain(f)).collect(),
            skipped_folders: Vec::new(),
            filter: Vec::new(),
            ordered_collections: Vec::new(),
            collections: Vec::new(),
            before_discovery: false,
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
                !text.chars().any(crate::text::is_unsafe_for_terminal),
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

    #[test]
    fn every_directory_name_the_export_writes_passes_the_manifest_check() {
        for name in [
            "Shared",
            "Mobile Users",
            "a/b",
            "..",
            ".git",
            "C:\\x",
            "a:b",
            "trailing.",
            " padded ",
            "caf\u{e9}",
            "100%",
            "v1.2_x-y",
        ] {
            let entry = FolderEntry {
                dir: crate::folders::dir_name(name).unwrap(),
                ..FolderEntry::plain(name)
            };
            check_folders(&[entry]).unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }

    #[test]
    fn a_bare_string_folder_list_marks_a_manifest_from_before_folder_discovery() {
        let head = "tsg_id: \"1\"\nexported_at: x\ntool_version: x\n";
        let dir = scratch_dir("manifest-legacy");
        std::fs::create_dir_all(&dir).unwrap();
        for (folders, expected) in [
            ("folders:\n  - Shared\n", true),
            ("folders:\n  - Shared\n  - dir: All\n    name: All\n", true),
            ("folders:\n  - dir: Shared\n    name: Shared\n", false),
            ("folders: []\n", false),
        ] {
            std::fs::write(dir.join("manifest.yaml"), format!("{head}{folders}")).unwrap();
            let m = read_manifest(&dir).unwrap();
            assert_eq!(m.before_discovery, expected, "{folders}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
