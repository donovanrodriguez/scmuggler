//! Snapshot format: a git-friendly directory tree of canonicalized YAML.
//!
//! ```text
//! <snapshot>/
//!   manifest.yaml              # tsg_id, timestamp, tool version, folders
//!   <dir>/<collection>.yaml    # sorted sequence, one file per collection
//!   snippets/<dir>/<collection>.yaml     # the objects and rules of one snippet
//!   tenant/<api>/<collection>.yaml       # tenant-level config of one API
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
//!   `Collection::strip` keys (`position` on the rulebases). A key with one
//!   of these names deeper inside an item is kept
//! - arrays inside an item keep the server's order, except the ones the
//!   collection lists in `Collection::sets`, whose members are sorted
//! - object ids are not written; `IdMap` keeps them in memory for import
//! - written by `yaml::emit`: sorted keys, two-space indent, one trailing
//!   newline, and quotes around any string YAML could read as another type

use crate::client::Collection;
use crate::json::Value;
use crate::scope;
use std::collections::{BTreeMap, BTreeSet};

mod files;
mod manifest;
mod secrets;

pub use files::*;
pub use manifest::*;
pub use secrets::*;

/// Top-level keys stripped from every item before writing. Both are UUIDs
/// the server assigns: `id` names the object itself, and `override_id` (seen
/// on a tag) is the `id` of the same-named object it overrides. Neither
/// means anything in another tenant. A collection can add keys of its own
/// (`Collection::strip`). `folder`, `snippet`, `override_loc`, and
/// `override_type` stay: they say where the object is defined and what it
/// overrides, and `diff` keys objects by the first two.
pub const STRIP_KEYS: &[&str] = &["id", "override_id"];

/// The collections a snapshot from before item 11 can hold; its manifest
/// does not list them.
pub const FIRST_COLLECTIONS: &[&str] = &[
    "addresses",
    "address-groups",
    "services",
    "service-groups",
    "tags",
    "security-rules",
    "security-rules-post",
];

/// The `snippet` value of the predefined catalog entries that a collection
/// with `drop_predefined` leaves out.
const PREDEFINED_SNIPPET: &str = "predefined-snippet";

/// Canonical form of one listing: leaves out the predefined catalog entries
/// of a collection that says so, strips `STRIP_KEYS` and the collection's
/// own `strip` keys from the top level of each item (a dotted `strip` key
/// only at its path inside the item), puts
/// `SECRET_PLACEHOLDER` in place of every value at a `secrets` path, sorts
/// the members of the arrays the collection declares as `sets` at any
/// depth, and, unless the collection is `ordered`, sorts the items. An
/// ordered collection (a rulebase) keeps the order the server listed it in,
/// because that order is part of the config.
pub fn canonicalize(items: Vec<Value>, c: &Collection) -> Vec<Value> {
    canonicalize_keeping(items, c, false)
}

/// As `canonicalize`; with `keep_secrets` a value at a `secrets` path
/// stays when it is in the stored form (`is_stored_secret`). Every other
/// value there is still replaced by the placeholder.
pub fn canonicalize_keeping(
    mut items: Vec<Value>,
    c: &Collection,
    keep_secrets: bool,
) -> Vec<Value> {
    if c.list.drop_predefined {
        items.retain(|i| i.get("snippet").and_then(Value::as_str) != Some(PREDEFINED_SNIPPET));
    }
    for item in &mut items {
        if let Some(obj) = item.as_object_mut() {
            for k in STRIP_KEYS {
                obj.remove(*k);
            }
        }
        if item.as_object().is_some() {
            for k in c.canon.strip {
                let parts: Vec<&str> = k.split('.').collect();
                strip_path(item, &parts);
            }
        }
        if !c.secret.paths.is_empty() {
            let kept: &dyn Fn(&Value) -> bool = &is_kept_secret;
            hide_below(
                item,
                &mut Vec::new(),
                c.secret.paths,
                None,
                keep_secrets.then_some(kept),
            );
        }
        sort_sets(item, &mut Vec::new(), c.canon.sets);
    }
    if !c.is_ordered() {
        items.sort_by_cached_key(sort_key);
    }
    items
}

/// Removes the key a dotted strip key names from inside an item: `parts`
/// are the object keys from `v` down, and an array on the way adds no part,
/// so `members.id` names the `id` of each object in `members`.
fn strip_path(v: &mut Value, parts: &[&str]) {
    match v {
        Value::Array(members) => members.iter_mut().for_each(|m| strip_path(m, parts)),
        Value::Object(map) => match parts {
            [last] => {
                map.remove(*last);
            }
            [first, rest @ ..] => {
                if let Some(child) = map.get_mut(*first) {
                    strip_path(child, rest);
                }
            }
            [] => {}
        },
        _ => {}
    }
}

/// Takes out of `item` what the dotted strip keys of `strip` name. A
/// snapshot from before such a key was stripped still holds the value,
/// and a side that reads it leaves it out as an export does now.
pub fn strip_nested(item: &mut Value, strip: &[&str]) {
    for key in strip.iter().filter(|k| k.contains('.')) {
        strip_path(item, &key.split('.').collect::<Vec<_>>());
    }
}

/// True when `item` holds the key a strip key names: a top-level key, or
/// for a dotted strip key the key at that path, where an array on the way
/// adds no part.
pub fn holds_strip_key(item: &Value, key: &str) -> bool {
    fn walk(v: &Value, parts: &[&str]) -> bool {
        match v {
            Value::Array(members) => members.iter().any(|m| walk(m, parts)),
            Value::Object(map) => match parts {
                [last] => map.contains_key(*last),
                [first, rest @ ..] => map.get(*first).is_some_and(|c| walk(c, rest)),
                [] => false,
            },
            _ => false,
        }
    }
    match item {
        Value::Object(_) => walk(item, &key.split('.').collect::<Vec<_>>()),
        _ => false,
    }
}

/// Takes the `snippet` key off the settings a folder holds as its own.
/// The API lists them with the snippet their inherited form comes from
/// (seen live for the decryption settings: `folder` is the folder itself
/// and `snippet` is `default`, which is attached to the root). An item
/// whose snippet is attached to this very folder is the snippet's own and
/// stays as it is, and so is one that names another folder.
pub fn own_settings(item: &mut Value, folder: &str, attached_here: &[String]) {
    let own = item.get("folder").and_then(Value::as_str) == Some(folder);
    let from = item.get("snippet").and_then(Value::as_str);
    let of_this_folder = from.is_some_and(|s| attached_here.iter().any(|a| a == s));
    if own && from.is_some() && !of_this_folder {
        if let Some(fields) = item.as_object_mut() {
            fields.remove("snippet");
        }
    }
}

/// The first version whose exports store a folder's own settings of a
/// collection that is addressed by its folder as the folder's own object.
/// An older snapshot may lack them although the tenant had them.
pub const OWN_SETTINGS_SINCE: (u32, u32) = (0, 2);

/// Whether a snapshot of `tool_version` was written by a version from
/// `OWN_SETTINGS_SINCE` on.
pub fn stores_own_settings(tool_version: &str) -> bool {
    written_since(tool_version, OWN_SETTINGS_SINCE)
}

/// Whether `tool_version` is `since` or later. A version that cannot be
/// read counts as old.
pub fn written_since(tool_version: &str, since: (u32, u32)) -> bool {
    let mut parts = tool_version.split('.').map(|p| p.parse::<u32>().ok());
    match (parts.next().flatten(), parts.next().flatten()) {
        (Some(major), Some(minor)) => (major, minor) >= since,
        _ => false,
    }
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

    /// The key of an object of the collection `collection`, which says what
    /// identifies its objects (`Collection::key_of`): the name, another
    /// field, or nothing but the folder for a settings object. A collection
    /// the registry does not know is keyed by `name`.
    pub fn keyed(collection: &str, v: &Value, listed_folder: &str) -> Self {
        let mut key = Self::of(v, listed_folder);
        if let Some((_, c)) = crate::client::collection_named(collection) {
            key.name = c.key_of(v);
        }
        key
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
    /// The ids of the snippet markers in the rule listings, by collection
    /// and key. A marker is not addressed by a write; a rule can be moved
    /// to right below one (seen live).
    markers: BTreeMap<(String, ObjectKey), BTreeSet<String>>,
    /// The revisions the tenant listed for each tenant-level object, by
    /// API, collection, and name, lowest revision first.
    tenant: BTreeMap<(String, String, String), Vec<scope::Listed>>,
}

impl IdMap {
    /// Records the string `id` of each item of one raw listing of
    /// `listed_folder`. An inherited object is listed in every descendant
    /// folder under the same key, and all of those listings feed one entry.
    pub fn record(&mut self, collection: &str, listed_folder: &str, items: &[Value]) {
        for item in items {
            if let Some(id) = item.get("id").and_then(Value::as_str) {
                self.ids
                    .entry((
                        collection.to_string(),
                        ObjectKey::keyed(collection, item, listed_folder),
                    ))
                    .or_default()
                    .insert(id.to_string());
            }
        }
    }

    /// Records the id of each snippet marker in `items`, one raw rule
    /// listing of `listed_folder`.
    pub fn record_markers(&mut self, collection: &str, listed_folder: &str, items: &[Value]) {
        for item in items {
            if let Some(id) = item.get("id").and_then(Value::as_str) {
                let key = ObjectKey::keyed(collection, item, listed_folder);
                let ids = self.markers.entry((collection.to_string(), key));
                ids.or_default().insert(id.to_string());
            }
        }
    }

    /// The id of the marker `key` in `collection`, when every listing gave
    /// the same one.
    pub fn marker(&self, collection: &str, key: &ObjectKey) -> Option<&str> {
        let ids = self.markers.get(&(collection.to_string(), key.clone()))?;
        match ids.len() {
            1 => ids.iter().next().map(String::as_str),
            _ => None,
        }
    }

    /// The id to address `key` with in `collection`. The import planner
    /// asks for the target of an update, a delete, and a move.
    pub fn get(&self, collection: &str, key: &ObjectKey) -> IdLookup<'_> {
        let ids = self.ids.get(&(collection.to_string(), key.clone()));
        let mut ids = ids.into_iter().flatten();
        match (ids.next(), ids.next()) {
            (None, _) => IdLookup::Unknown,
            (Some(id), None) => IdLookup::Known(id),
            (Some(_), Some(_)) => IdLookup::Ambiguous,
        }
    }

    /// Drops what was recorded for one tenant-level collection.
    pub fn forget_tenant(&mut self, api: &str, collection: &str) {
        self.tenant
            .retain(|(a, c, _), _| a != api || c != collection);
    }

    /// Records one listed revision of a tenant-level object.
    pub fn record_tenant(&mut self, api: &str, collection: &str, listed: scope::Listed) {
        let key = (api.to_string(), collection.to_string(), listed.name.clone());
        let revisions = self.tenant.entry(key).or_default();
        revisions.push(listed);
        revisions.sort_by_key(|l| l.revision);
    }

    /// Every revision the tenant listed for a tenant-level object, lowest
    /// first; the last one is the current object. Empty when the tenant did
    /// not list the name with an id.
    pub fn revisions(&self, api: &str, collection: &str, name: &str) -> &[scope::Listed] {
        let key = (api.to_string(), collection.to_string(), name.to_string());
        self.tenant.get(&key).map_or(&[], Vec::as_slice)
    }

    /// Every tenant-level object of one collection with the revisions the
    /// tenant listed for it.
    pub fn tenant_objects<'a>(
        &'a self,
        api: &'a str,
        collection: &'a str,
    ) -> impl Iterator<Item = (&'a str, &'a [scope::Listed])> {
        self.tenant
            .iter()
            .filter(move |((a, c, _), _)| a == api && c == collection)
            .map(|((_, _, name), revisions)| (name.as_str(), revisions.as_slice()))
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

#[cfg(test)]
mod tests;

#[cfg(test)]
mod audit_parsers_sec;

/// Security review of the fix pass of 2026-12-17 (fix34-sec). Each test
/// fails as long as the finding it names stands.
#[cfg(test)]
mod fix34sec;

/// Security review of the second fix pass of item 34 (fix34b-sec). Each
/// test fails as long as the finding it names stands.
#[cfg(test)]
mod fix34bsec;

#[cfg(test)]
mod files_list;

#[cfg(test)]
mod rev35sec;

/// Bug review of item 52.
#[cfg(test)]
mod rev52_bugs;

/// Security review of item 52 (stored secrets). Each test fails as long as
/// the finding it names stands.
#[cfg(test)]
mod rev52_sec;

/// Mutation review of item 52 (stored secrets): the cases the tests of the
/// change did not tell from a mutant.
#[cfg(test)]
mod rev52_mut;

/// Security review of item 53 (password hashes and tenant-level secrets).
#[cfg(test)]
mod rev53_sec;

#[cfg(test)]
mod rev53_bugs;

#[cfg(test)]
mod rev53_mut;

#[cfg(test)]
mod rev54_sec;

/// Bug review of item 54 (certificates with private keys).
#[cfg(test)]
mod rev54_bugs;

// Goes at the end of src/snapshot.rs, as a new top-level module after `mod rev53_mut`.
#[cfg(test)]
mod rev54_mut;

/// Mutation review of items 55 and 56.
#[cfg(test)]
mod rev56_mut;

/// Mutation review of item 58: the plain form in printed text, what a
/// converted snapshot hands out, and a plain secret outside a secret path.
#[cfg(test)]
mod rev58_mut;

/// Security review of item 59: texts the API lists at a secret path.
#[cfg(test)]
mod rev59_sec;

/// Mutation review of item 59 (texts the API lists at a secret field):
/// what `encode_listed_secrets` puts into the plain form and what it
/// leaves alone.
#[cfg(test)]
mod rev59_mut;

/// Mutation review of item 66 (`each_secret_mut`).
#[cfg(test)]
mod rev66_mut;

/// Review of the fixes of 2026-12-29.
#[cfg(test)]
mod revrel;

/// The one definition of a secret that cannot be compared (`Unseen`).
#[cfg(test)]
mod unseen;

/// Final review of the fix pass before 1.0.0-rc1.
#[cfg(test)]
mod revfin;

/// Review of the one rule for an unseen secret (release review 5).
#[cfg(test)]
mod rev5b;
