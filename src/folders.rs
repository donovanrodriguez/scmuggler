//! Folder discovery: which folders of a tenant are exported, in which order,
//! and which directory name each one gets inside a snapshot.

use crate::client::ScmClient;
use crate::config::Config;
use crate::error::{bail, Context, Result};
use crate::json::Value;
use crate::text::printable;
use std::collections::{BTreeMap, BTreeSet};

/// Folder types that hold config. `on-prem` entries are devices.
const CONFIG_TYPES: &[&str] = &["container", "cloud"];

const DEVICE_TYPE: &str = "on-prem";

/// Keys the folder schema of the setup spec gives a device entry only:
/// `serial_number` and `model` ("only for on-prem type") and `device_only`.
/// What `type` a firewall resource such as a Cloud NGFW has in the listing
/// is not known, so any of these keys marks an entry as a device.
const DEVICE_KEYS: &[&str] = &["serial_number", "model", "device_only"];

/// True for a device entry of the folders listing: type `on-prem`, or any
/// type with a value in one of `DEVICE_KEYS` other than null, `false`, or an
/// empty string. Its name can be a serial number, so it is never printed.
pub fn is_device(item: &Value) -> bool {
    let marks =
        |v: &Value| !matches!(v, Value::Null | Value::Bool(false)) && v.as_str() != Some("");
    item.get("type").and_then(Value::as_str) == Some(DEVICE_TYPE)
        || DEVICE_KEYS.iter().any(|k| item.get(k).is_some_and(marks))
}

/// True for an entry of the folders listing that is a config folder: a
/// `container` or `cloud` entry that is no device. Discovery, the folder
/// definitions of `scope::SETUP`, and `probe` all ask this.
pub fn is_config_folder(item: &Value) -> bool {
    let kind = item.get("type").and_then(Value::as_str);
    kind.is_some_and(|t| CONFIG_TYPES.contains(&t)) && !is_device(item)
}

/// The config API's name for the folder the listing calls `Prisma Access`.
/// A list request accepts either name and returns the same objects, and the
/// objects defined there carry `folder: Shared` (see "SCM API facts" in
/// CLAUDE.md), so that folder is exported as `Shared`.
pub const SHARED: &str = "Shared";

/// The listed name of the folder that is exported as `Shared`.
pub const SHARED_LISTED_AS: &str = "Prisma Access";

/// Longest directory name `dir_name` returns, in bytes. Common filesystems
/// allow 255.
const MAX_DIR_NAME: usize = 240;

/// Deepest level `scmuggler folders` indents.
const MAX_INDENT_LEVELS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folder {
    /// The name config requests and objects use for the folder.
    pub name: String,
    /// The name in the folders listing, when it differs from `name`.
    pub listed_as: Option<String>,
    /// Number of ancestors among the discovered folders.
    pub depth: usize,
    /// Names of the snippets attached to the folder, in listed order.
    pub snippets: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Discovery {
    /// Config folders, every parent before its children, siblings by name.
    pub folders: Vec<Folder>,
    /// `type` values other than `container`, `cloud`, and `on-prem`, sorted.
    /// Entries of these types are left out.
    pub unknown_types: Vec<String>,
}

/// `scmuggler folders`: prints the tenant's config folders in export order,
/// one per line, indented by depth. These are the names `--folder` takes.
pub fn run(cfg: &Config, tenant_name: &str) -> Result<()> {
    let mut client = ScmClient::connect(cfg.tenant(tenant_name)?)?;
    print!("{}", tree(&mut client)?);
    Ok(())
}

/// The text `scmuggler folders` prints for the tenant behind `client`.
fn tree(client: &mut ScmClient) -> Result<String> {
    let listing = client.list_folders().context("list the tenant's folders")?;
    Ok(render(&discover(&listing)?))
}

/// Indent is two spaces per level up to `MAX_INDENT_LEVELS`; a deeper folder
/// keeps that indent and shows its depth as a number, so the output grows
/// with the number of folders and not with its square.
fn render(found: &Discovery) -> String {
    let mut out = String::new();
    for f in &found.folders {
        out.push_str(&"  ".repeat(f.depth.min(MAX_INDENT_LEVELS)));
        if f.depth > MAX_INDENT_LEVELS {
            out.push_str(&format!("(depth {}) ", f.depth));
        }
        out.push_str(&printable(&f.name));
        if let Some(listed) = &f.listed_as {
            out.push_str(&format!(" (listed as {})", printable(listed)));
        }
        out.push('\n');
    }
    for kind in &found.unknown_types {
        out.push_str(&format!(
            "note: entries of type `{}` are not listed\n",
            printable(kind)
        ));
    }
    out
}

/// Picks the config folders out of a `/config/setup/v1/folders` listing and
/// orders them so that every parent comes before its children. Siblings are
/// sorted by name, so the order does not depend on the server's.
///
/// A folder whose `parent` is empty or names no config folder in the listing
/// is a root. The folder listed as `Prisma Access` is returned as `Shared`,
/// unless the listing has an entry named `Shared` of its own. Error messages give the item index, because a name can hold
/// anything.
pub fn discover(items: &[Value]) -> Result<Discovery> {
    let has_shared = items
        .iter()
        .any(|i| is_config_folder(i) && i.get("name").and_then(Value::as_str) == Some(SHARED));
    let rename = |listed| {
        if listed == SHARED_LISTED_AS && !has_shared {
            SHARED
        } else {
            listed
        }
    };
    let mut parents: BTreeMap<&str, &str> = BTreeMap::new();
    let mut attached: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut unknown_types = BTreeSet::new();
    for (i, item) in items.iter().enumerate() {
        let Some(kind) = item.get("type").and_then(Value::as_str) else {
            bail!("folders listing: item {i} has no string `type`");
        };
        if is_device(item) {
            continue;
        }
        if !is_config_folder(item) {
            unknown_types.insert(kind.to_string());
            continue;
        }
        let name = match item.get("name").and_then(Value::as_str) {
            Some(name) if !name.is_empty() => rename(name),
            _ => bail!("folders listing: item {i} has no `name`, or an empty one"),
        };
        let parent = match item.get("parent") {
            None | Some(Value::Null) => "",
            Some(Value::String(p)) => rename(p.as_str()),
            Some(_) => bail!("folders listing: item {i} has a `parent` that is not a string"),
        };
        if parents.insert(name, parent).is_some() {
            bail!("folders listing: item {i} repeats the name of an earlier folder");
        }
        let snippets = item.get("snippets").and_then(Value::as_array);
        let snippets = snippets.into_iter().flatten().filter_map(Value::as_str);
        let named = snippets.filter(|s| !s.is_empty());
        attached.insert(name, named.map(str::to_string).collect());
    }

    let mut children: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut roots = Vec::new();
    for (name, parent) in &parents {
        if parents.contains_key(parent) && parent != name {
            children.entry(parent).or_default().push(name);
        } else if parent == name {
            bail!("folders listing: a folder names itself as its parent");
        } else {
            roots.push(*name);
        }
    }

    let mut folders = Vec::with_capacity(parents.len());
    let mut stack: Vec<(&str, usize)> = roots.into_iter().rev().map(|r| (r, 0)).collect();
    while let Some((name, depth)) = stack.pop() {
        let renamed = name == SHARED && !has_shared;
        folders.push(Folder {
            name: name.to_string(),
            listed_as: renamed.then(|| SHARED_LISTED_AS.to_string()),
            depth,
            snippets: attached.remove(name).unwrap_or_default(),
        });
        if let Some(kids) = children.get(name) {
            stack.extend(kids.iter().rev().map(|k| (*k, depth + 1)));
        }
    }
    if folders.len() != parents.len() {
        bail!(
            "folders listing: {} folders have parents that form a loop",
            parents.len() - folders.len()
        );
    }
    Ok(Discovery {
        folders,
        unknown_types: unknown_types.into_iter().collect(),
    })
}

/// All of `found` when `wanted` is empty, otherwise exactly the folders
/// `wanted` names, still in discovery order; `with_descendants` adds the
/// folders below them, which `export` and `diff` do unless `--no-children`
/// is given. A folder can be named
/// by its listed name too (`Prisma Access` for `Shared`). A name that matches
/// nothing is an error that lists the names that exist.
pub fn select(found: &[Folder], wanted: &[String]) -> Result<Vec<Folder>> {
    if wanted.is_empty() {
        return Ok(found.to_vec());
    }
    let canonical = |w: &str| -> String {
        let by_listed_name = found.iter().find(|f| f.listed_as.as_deref() == Some(w));
        by_listed_name.map_or(w, |f| f.name.as_str()).to_string()
    };
    let wanted: BTreeSet<String> = wanted.iter().map(|w| canonical(w)).collect();
    let missing: Vec<String> = wanted
        .iter()
        .filter(|w| !found.iter().any(|f| f.name == **w))
        .map(|w| format!("`{}`", printable(w)))
        .collect();
    if !missing.is_empty() {
        let known: Vec<String> = found.iter().map(|f| printable(&f.name)).collect();
        bail!(
            "--folder {} is not a config folder of this tenant; names are case-sensitive. \
             Folders: {}",
            missing.join(", "),
            known.join(", ")
        );
    }
    Ok(found
        .iter()
        .filter(|f| wanted.contains(&f.name))
        .cloned()
        .collect())
}

/// `selected` plus every folder below one of them, in discovery order.
/// `found` must be in the order `discover` returns, where the folders below
/// one follow it directly and are deeper than it.
pub fn with_descendants(found: &[Folder], selected: &[Folder]) -> Vec<Folder> {
    let mut below: Option<usize> = None;
    let mut kept = Vec::new();
    for folder in found {
        if below.is_some_and(|depth| folder.depth <= depth) {
            below = None;
        }
        let named = selected.iter().any(|s| s.name == folder.name);
        if named && below.is_none() {
            below = Some(folder.depth);
        }
        if named || below.is_some() {
            kept.push(folder.clone());
        }
    }
    kept
}

/// A walk from a folder up to its root (`Tree::up`).
pub struct Up<'a> {
    tree: &'a Tree,
    next: Option<&'a str>,
    given: usize,
}

impl<'a> Iterator for Up<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        let at = self.next.take()?;
        self.given += 1;
        if self.given <= self.tree.parents.len() {
            self.next = self.tree.parents.get(at).map(String::as_str);
        }
        Some(at)
    }
}

/// Which folder is below which in a tenant, from one folders listing.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Tree {
    parents: BTreeMap<String, String>,
    /// The folders without a parent, so a root without children is known.
    roots: BTreeSet<String>,
}

impl Tree {
    /// `found` must be in the order `discover` returns: the parent of a
    /// folder is the nearest earlier folder that is one level less deep.
    pub fn of(found: &[Folder]) -> Tree {
        let mut parents = BTreeMap::new();
        let mut roots = BTreeSet::new();
        let mut path: Vec<&str> = Vec::new();
        for folder in found {
            path.truncate(folder.depth);
            match path.last() {
                Some(parent) => {
                    parents.insert(folder.name.clone(), parent.to_string());
                }
                None => {
                    roots.insert(folder.name.clone());
                }
            }
            path.push(&folder.name);
        }
        Tree { parents, roots }
    }

    /// A tree from `(folder, parent)` pairs; a pair with an empty parent
    /// adds nothing, and the folders on a loop of parents lose their
    /// parent, so no folder counts as below itself.
    #[cfg(test)]
    pub fn from_parents<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Tree {
        let mut tree = Tree::from_pairs_with_loops(pairs);
        for folder in tree.on_loops() {
            tree.parents.remove(&folder);
            tree.roots.insert(folder);
        }
        tree
    }

    /// The same tree as `from_parents`, or `None` when the pairs hold a loop
    /// of parents, so a caller can leave such a tree out with a note.
    pub fn from_parents_without_loops<'a>(
        pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Option<Tree> {
        let tree = Tree::from_pairs_with_loops(pairs);
        tree.on_loops().is_empty().then_some(tree)
    }

    fn from_pairs_with_loops<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Tree {
        let mut tree = Tree::default();
        for (name, parent) in pairs {
            if parent.is_empty() || name == parent {
                tree.roots.insert(name.to_string());
            } else {
                tree.parents.insert(name.to_string(), parent.to_string());
            }
        }
        tree.roots.retain(|r| !tree.parents.contains_key(r));
        tree
    }

    /// The folders that are on a loop of parents, in linear time: each walk
    /// stops at a folder an earlier walk settled.
    fn on_loops(&self) -> Vec<String> {
        let mut settled: BTreeMap<&str, usize> = BTreeMap::new();
        let mut looped = Vec::new();
        for (walk, start) in self.parents.keys().enumerate() {
            let mut path: Vec<&str> = Vec::new();
            let mut at = start.as_str();
            loop {
                if let Some(&seen) = settled.get(at) {
                    if seen == walk {
                        let from = path.iter().position(|p| *p == at).unwrap_or(0);
                        looped.extend(path[from..].iter().map(|p| p.to_string()));
                    }
                    break;
                }
                settled.insert(at, walk);
                path.push(at);
                match self.parents.get(at) {
                    Some(parent) => at = parent,
                    None => break,
                }
            }
        }
        looped
    }

    /// True when the tree has a folder of this name: one with a parent, a
    /// root, or a folder another one names as its parent.
    pub fn holds(&self, name: &str) -> bool {
        self.parents.contains_key(name)
            || self.roots.contains(name)
            || self.parents.values().any(|p| p == name)
    }

    /// Every folder the tree knows: each folder with a parent, each root,
    /// and each folder another one names as its parent.
    pub fn names(&self) -> BTreeSet<&str> {
        let below = self
            .parents
            .iter()
            .flat_map(|(n, p)| [n.as_str(), p.as_str()]);
        below.chain(self.roots.iter().map(String::as_str)).collect()
    }

    /// Every folder that is below one of `names`, sorted by name. The
    /// named folders themselves are in the result only when they are below
    /// another named one.
    pub fn below(&self, names: &[String]) -> Vec<String> {
        let mut children: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (folder, parent) in &self.parents {
            children.entry(parent).or_default().push(folder);
        }
        let mut found = BTreeSet::new();
        let mut stack: Vec<&str> = names.iter().map(String::as_str).collect();
        while let Some(at) = stack.pop() {
            for child in children.get(at).into_iter().flatten() {
                if found.insert(child.to_string()) {
                    stack.push(child);
                }
            }
        }
        found.into_iter().collect()
    }

    /// This tree with the folder `name` added below `parent`.
    pub fn with(mut self, name: &str, parent: &str) -> Tree {
        self.parents.insert(name.to_string(), parent.to_string());
        self.roots.remove(name);
        self
    }

    /// The folder itself, then its parent, and so on up to its root.
    pub fn lineage<'a>(&'a self, folder: &'a str) -> Vec<&'a str> {
        self.up(folder).collect()
    }

    /// What `lineage` holds, one folder at a time and without a list of
    /// them. A walk ends after one step more than the tree has parents,
    /// so a loop of parents ends it too.
    pub fn up<'a>(&'a self, folder: &'a str) -> Up<'a> {
        Up {
            tree: self,
            next: Some(folder),
            given: 0,
        }
    }

    /// The folder right above `folder`, when it has one.
    pub fn parent(&self, folder: &str) -> Option<&str> {
        self.parents.get(folder).map(String::as_str)
    }

    /// True when an object defined in `defining` is listed in `folder`:
    /// the two are the same folder, or `folder` is below `defining`.
    pub fn sees(&self, folder: &str, defining: &str) -> bool {
        self.up(folder).any(|at| at == defining)
    }

    #[cfg(test)]
    pub fn from_pairs(pairs: &[(&str, &str)]) -> Tree {
        Tree::from_pairs_with_loops(pairs.iter().copied())
    }
}

/// The directory name a folder gets inside a snapshot.
///
/// ASCII letters, digits, `-`, and `_` are kept, and so are a space and a
/// `.` that are neither the first nor the last character. Every other
/// character becomes `%XX` for each of its UTF-8 bytes, `%` included, so two
/// different names never give the same result and the result has no path
/// separator, no leading `.`, and only printable ASCII. A name Windows
/// reserves (`CON`, `NUL`, `COM1`, ...) or that equals a manifest file name
/// or the snippet or tenant directory (`snippets`, `tenant`) gets its first
/// character encoded.
pub fn dir_name(name: &str) -> Result<String> {
    if name.is_empty() {
        bail!("a folder name is empty, so it cannot become a directory name");
    }
    let last = name.chars().count() - 1;
    let mut out = String::with_capacity(name.len());
    for (i, c) in name.chars().enumerate() {
        let edge = i == 0 || i == last;
        let keep =
            c.is_ascii_alphanumeric() || c == '-' || c == '_' || ((c == ' ' || c == '.') && !edge);
        if keep {
            out.push(c);
        } else {
            push_encoded(&mut out, c);
        }
    }
    if is_reserved(&out) {
        let first = out.remove(0);
        let mut head = String::new();
        push_encoded(&mut head, first);
        out.insert_str(0, &head);
    }
    if out.len() > MAX_DIR_NAME {
        bail!(
            "a folder name needs a directory name of {} bytes, and the limit is {MAX_DIR_NAME}",
            out.len()
        );
    }
    Ok(out)
}

fn push_encoded(out: &mut String, c: char) {
    let mut buf = [0u8; 4];
    for b in c.encode_utf8(&mut buf).bytes() {
        out.push_str(&format!("%{b:02X}"));
    }
}

/// Names that cannot be used as they are: the manifest files, the
/// directories that hold the snippet rules and the tenant-level config, and
/// the device names Windows reserves with or without an extension.
fn is_reserved(dir: &str) -> bool {
    if dir.eq_ignore_ascii_case(crate::snapshot::MANIFEST)
        || dir.eq_ignore_ascii_case(crate::snapshot::OLD_MANIFEST)
        || dir.eq_ignore_ascii_case(crate::snapshot::SNIPPETS_DIR)
        || dir.eq_ignore_ascii_case(crate::snapshot::TENANT_DIR)
    {
        return true;
    }
    is_windows_device(dir)
}

/// True for a device name Windows reserves (`CON`, `NUL`, `COM1`, ...), in
/// any letter case and with or without an extension.
pub fn is_windows_device(dir: &str) -> bool {
    let stem = dir.split('.').next().unwrap_or(dir).trim_end_matches(' ');
    let stem = stem.to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    let b = stem.as_bytes();
    b.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")) && b[3].is_ascii_digit()
}

/// Directory names for `names`, in the same order. Fails when two of them
/// differ only in letter case, because they would be one directory on a
/// file system that ignores case.
pub fn dir_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<Vec<String>> {
    let mut seen: BTreeMap<String, &str> = BTreeMap::new();
    let mut dirs = Vec::new();
    for name in names {
        let dir = dir_name(name)?;
        if let Some(other) = seen.insert(dir.to_ascii_lowercase(), name) {
            bail!(
                "folders `{}` and `{}` would share one snapshot directory on a file system \
                 that ignores letter case; export them separately with --folder",
                printable(other),
                printable(name)
            );
        }
        dirs.push(dir);
    }
    Ok(dirs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;
    use crate::json::{self, json};

    fn folder(name: &str, parent: &str, kind: &str) -> Value {
        json!({"id": "x", "name": name, "parent": parent, "type": kind})
    }

    fn names(d: &Discovery) -> Vec<(&str, usize)> {
        d.folders
            .iter()
            .map(|f| (f.name.as_str(), f.depth))
            .collect()
    }

    #[test]
    fn discover_keeps_the_snippets_attached_to_each_folder() {
        let with = |name: &str, parent: &str, snippets: Value| {
            let mut f = folder(name, parent, "container");
            let fields = f.as_object_mut().unwrap();
            fields.insert("snippets".to_string(), snippets);
            f
        };
        let shared = with("Prisma Access", "All", json!(["office365", "rbi"]));
        let all = with("All", "", json!(["default", 7, ""]));
        let odd = with("odd", "All", json!("default"));
        let d = discover(&[shared, odd, all]).unwrap();
        let attached: Vec<(&str, Vec<&str>)> = d
            .folders
            .iter()
            .map(|f| {
                (
                    f.name.as_str(),
                    f.snippets.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            attached,
            [
                ("All", vec!["default"]),
                ("Shared", vec!["office365", "rbi"]),
                ("odd", vec![]),
            ]
        );
    }

    #[test]
    fn the_tree_knows_which_folder_is_below_which() {
        let listing = [
            folder("leaf", "mid", "cloud"),
            folder("zeta", "All", "container"),
            folder("mid", "alpha", "container"),
            folder("All", "", "container"),
            folder("alpha", "All", "container"),
            folder("Prisma Access", "All", "container"),
            folder("Mobile", "Prisma Access", "container"),
            folder("lonely", "", "container"),
        ];
        let tree = Tree::of(&discover(&listing).unwrap().folders);
        assert_eq!(tree.lineage("leaf"), ["leaf", "mid", "alpha", "All"]);
        assert_eq!(tree.lineage("Mobile"), ["Mobile", "Shared", "All"]);
        assert_eq!(tree.lineage("All"), ["All"]);
        assert_eq!(tree.lineage("lonely"), ["lonely"]);
        assert_eq!(tree.lineage("unknown"), ["unknown"]);
        assert!(tree.sees("leaf", "leaf") && tree.sees("leaf", "alpha") && tree.sees("mid", "All"));
        assert!(!tree.sees("alpha", "leaf") && !tree.sees("zeta", "alpha"));
        assert!(!tree.sees("lonely", "All") && !tree.sees("leaf", "zeta"));
        assert_eq!(
            tree,
            Tree::from_pairs(&[
                ("alpha", "All"),
                ("mid", "alpha"),
                ("leaf", "mid"),
                ("zeta", "All"),
                ("Shared", "All"),
                ("Mobile", "Shared"),
                ("All", ""),
                ("lonely", ""),
            ])
        );
    }

    #[test]
    fn parents_come_before_children_and_siblings_are_sorted() {
        let listing = [
            folder("leaf", "mid", "cloud"),
            folder("zeta", "All", "container"),
            folder("mid", "alpha", "container"),
            folder("All", "", "container"),
            folder("alpha", "All", "container"),
        ];
        let d = discover(&listing).unwrap();
        assert_eq!(
            names(&d),
            [
                ("All", 0),
                ("alpha", 1),
                ("mid", 2),
                ("leaf", 3),
                ("zeta", 1)
            ]
        );
        assert!(d.unknown_types.is_empty());
    }

    #[test]
    fn the_order_does_not_depend_on_the_listing_order() {
        let mut listing = vec![
            folder("All", "", "container"),
            folder("b", "All", "container"),
            folder("a", "All", "cloud"),
            folder("a1", "a", "cloud"),
            folder("B", "All", "container"),
        ];
        let first = discover(&listing).unwrap();
        listing.reverse();
        assert_eq!(discover(&listing).unwrap(), first);
        listing.swap(1, 3);
        assert_eq!(discover(&listing).unwrap(), first);
        assert_eq!(
            names(&first),
            [("All", 0), ("B", 1), ("a", 1), ("a1", 2), ("b", 1)]
        );
    }

    #[test]
    fn devices_are_left_out_and_other_types_are_reported() {
        let listing = [
            folder("All", "", "container"),
            folder("000000000000001", "All", "on-prem"),
            folder("odd", "All", "example-new-type"),
            folder("odd2", "All", "example-new-type"),
            folder("under-device", "000000000000001", "container"),
        ];
        let d = discover(&listing).unwrap();
        assert_eq!(names(&d), [("All", 0), ("under-device", 0)]);
        assert_eq!(d.unknown_types, ["example-new-type"]);
    }

    #[test]
    fn an_entry_with_a_device_field_is_never_a_config_folder_whatever_its_type() {
        let device = |kind: &str, field: (&str, Value)| {
            let mut v = folder("000000000000009", "All", kind);
            v.as_object_mut().unwrap().insert(field.0.into(), field.1);
            v
        };
        let listing = [
            folder("All", "", "container"),
            folder("plain-cloud", "All", "cloud"),
            device("cloud", ("serial_number", json!("000000000000009"))),
            device("container", ("device_only", json!(true))),
            device("example-new-type", ("model", json!("example-model"))),
            folder("under-resource", "000000000000009", "container"),
        ];
        let d = discover(&listing).unwrap();
        assert_eq!(
            names(&d),
            [("All", 0), ("plain-cloud", 1), ("under-resource", 0)]
        );
        assert!(d.unknown_types.is_empty(), "{:?}", d.unknown_types);

        for (field, value) in [
            ("serial_number", json!("000000000000009")),
            ("model", json!("example-model")),
            ("device_only", json!(true)),
            ("device_only", json!("yes")),
        ] {
            assert!(!is_config_folder(&device("cloud", (field, value.clone()))));
            assert!(is_device(&device("cloud", (field, value))));
        }
        for (field, value) in [
            ("serial_number", Value::Null),
            ("serial_number", json!("")),
            ("model", Value::Null),
            ("device_only", json!(false)),
            ("device_only", Value::Null),
        ] {
            assert!(
                is_config_folder(&device("cloud", (field, value.clone()))),
                "{field}: {value:?}"
            );
        }
        assert!(is_device(&folder("x", "All", "on-prem")));
        assert!(!is_config_folder(&folder("x", "All", "on-prem")));
        assert!(!is_config_folder(&folder("x", "All", "example-new-type")));
        assert!(!is_config_folder(&json!({"name": "x"})));
    }

    fn client_answering(status: u16, body: &str) -> (ScmClient, FakeTransport) {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.respond(status, body);
        let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        (client, t)
    }

    #[test]
    fn the_folders_command_lists_the_tenant_and_prints_the_tree() {
        let listing = include_str!("../tests/fixtures/api/folders.json");
        let (mut client, t) = client_answering(200, listing);

        let text = tree(&mut client).unwrap();

        assert_eq!(
            text,
            "All\n  example-cloud\n  example-firewalls\n    example-branch\n"
        );
        let requests = t.requests();
        assert_eq!(requests.len(), 2);
        assert!(requests[1]
            .url
            .ends_with("/config/setup/v1/folders?limit=200&offset=0"));
    }

    #[test]
    fn the_folders_command_reports_a_failed_listing() {
        let (mut client, _) = client_answering(403, "{}");
        let err = tree(&mut client).unwrap_err();
        assert!(
            format!("{err:#}").starts_with("list the tenant's folders: "),
            "{err:#}"
        );
    }

    #[test]
    fn the_fixture_listing_gives_the_config_folders_in_tree_order() {
        let raw = include_str!("../tests/fixtures/api/folders.json");
        let body = json::parse(raw).unwrap();
        let d = discover(body["data"].as_array().unwrap()).unwrap();
        assert_eq!(
            names(&d),
            [
                ("All", 0),
                ("example-cloud", 1),
                ("example-firewalls", 1),
                ("example-branch", 2)
            ]
        );
    }

    #[test]
    fn the_tree_is_printed_indented_and_escaped() {
        let listing = [
            folder("All", "", "container"),
            folder("kid\u{1b}[2K", "All", "cloud"),
            folder("grandkid", "kid\u{1b}[2K", "cloud"),
            folder("odd", "All", "new\u{202e}type"),
        ];
        assert_eq!(
            render(&discover(&listing).unwrap()),
            "All\n  kid\\u{1b}[2K\n    grandkid\n\
             note: entries of type `new\\u{202e}type` are not listed\n"
        );
    }

    #[test]
    fn a_missing_or_null_parent_makes_a_root() {
        let listing = [
            json!({"name": "a", "type": "container"}),
            json!({"name": "b", "parent": null, "type": "container"}),
            folder("c", "gone", "container"),
        ];
        assert_eq!(
            names(&discover(&listing).unwrap()),
            [("a", 0), ("b", 0), ("c", 0)]
        );
    }

    #[test]
    fn malformed_listings_are_errors_that_do_not_quote_names() {
        let cases: Vec<(Vec<Value>, &str)> = vec![
            (
                vec![json!({"name": "secret-a", "parent": ""})],
                "item 0 has no string `type`",
            ),
            (
                vec![json!({"name": "secret-a", "parent": "", "type": 3})],
                "item 0 has no string `type`",
            ),
            (
                vec![
                    folder("All", "", "container"),
                    json!({"parent": "", "type": "cloud"}),
                ],
                "item 1 has no `name`",
            ),
            (vec![folder("", "", "container")], "item 0 has no `name`"),
            (
                vec![json!({"name": 7, "parent": "", "type": "cloud"})],
                "item 0 has no `name`",
            ),
            (
                vec![json!({"name": "secret-a", "parent": 1, "type": "cloud"})],
                "item 0 has a `parent` that is not a string",
            ),
            (
                vec![
                    folder("secret-a", "", "container"),
                    folder("secret-a", "", "cloud"),
                ],
                "item 1 repeats the name",
            ),
            (
                vec![folder("secret-a", "secret-a", "container")],
                "names itself as its parent",
            ),
            (
                vec![
                    folder("All", "", "container"),
                    folder("secret-a", "secret-b", "container"),
                    folder("secret-b", "secret-a", "container"),
                ],
                "2 folders have parents that form a loop",
            ),
        ];
        for (listing, needle) in cases {
            let text = discover(&listing).unwrap_err().to_string();
            assert!(text.contains(needle), "{text}");
            assert!(!text.contains("secret"), "{text}");
        }
    }

    #[test]
    fn a_device_with_a_name_that_is_not_a_string_is_still_skipped() {
        let listing = [json!({"name": 5, "type": "on-prem"})];
        assert!(discover(&listing).unwrap().folders.is_empty());
    }

    #[test]
    fn a_deep_chain_does_not_overflow_the_stack() {
        let mut listing = vec![folder("f0", "", "container")];
        for i in 1..20_000 {
            listing.push(folder(
                &format!("f{i}"),
                &format!("f{}", i - 1),
                "container",
            ));
        }
        let d = discover(&listing).unwrap();
        assert_eq!(d.folders.len(), 20_000);
        assert_eq!(d.folders[19_999].depth, 19_999);
    }

    fn found(names: &[&str]) -> Vec<Folder> {
        names
            .iter()
            .map(|n| Folder {
                name: n.to_string(),
                listed_as: None,
                depth: 0,
                snippets: Vec::new(),
            })
            .collect()
    }

    #[test]
    fn with_descendants_adds_every_folder_below_a_selected_one() {
        let tree: Vec<Folder> = [
            ("All", 0),
            ("A", 1),
            ("A1", 2),
            ("A1x", 3),
            ("A2", 2),
            ("B", 1),
            ("B1", 2),
            ("Root2", 0),
        ]
        .iter()
        .map(|(name, depth)| Folder {
            name: name.to_string(),
            listed_as: None,
            depth: *depth,
            snippets: Vec::new(),
        })
        .collect();
        let below = |names: &[&str]| -> Vec<String> {
            let selected: Vec<Folder> = tree
                .iter()
                .filter(|f| names.contains(&f.name.as_str()))
                .cloned()
                .collect();
            with_descendants(&tree, &selected)
                .into_iter()
                .map(|f| f.name)
                .collect()
        };
        assert_eq!(below(&["A"]), ["A", "A1", "A1x", "A2"]);
        assert_eq!(below(&["A1", "B1"]), ["A1", "A1x", "B1"]);
        assert_eq!(below(&["A", "A1x"]), ["A", "A1", "A1x", "A2"]);
        assert_eq!(below(&["A2", "Root2"]), ["A2", "Root2"]);
        assert_eq!(below(&["All"]).len(), 7);
        assert_eq!(below(&[]), [""; 0]);
    }

    #[test]
    fn a_tree_names_the_folders_below_the_named_ones() {
        let tree = Tree::from_parents([
            ("A", "All"),
            ("A1", "A"),
            ("A1x", "A1"),
            ("B", "All"),
            ("Root", ""),
            ("Self", "Self"),
        ]);
        let names = |n: &[&str]| -> Vec<String> { n.iter().map(|s| s.to_string()).collect() };
        assert_eq!(tree.below(&names(&["A"])), ["A1", "A1x"]);
        assert_eq!(tree.below(&names(&["A1", "B"])), ["A1x"]);
        assert_eq!(tree.below(&names(&["A", "A1"])), ["A1", "A1x"]);
        assert_eq!(tree.below(&names(&["All"])), ["A", "A1", "A1x", "B"]);
        assert_eq!(tree.below(&names(&["A1x", "Nowhere"])), [""; 0]);
        assert_eq!(tree.below(&[]), [""; 0]);
        assert!(tree.holds("All") && tree.holds("A1x"));
        assert!(tree.holds("Root") && tree.holds("Self") && !tree.holds("Nowhere"));
    }

    #[test]
    fn a_listed_name_selects_the_folder_and_its_descendants_come_along() {
        let mut all = found(&["All", "Shared", "Mobile Users", "ngfw"]);
        all[1].listed_as = Some(SHARED_LISTED_AS.to_string());
        (all[1].depth, all[2].depth, all[3].depth) = (1, 2, 1);
        let named = select(&all, &[SHARED_LISTED_AS.to_string()]).unwrap();
        let names: Vec<String> = with_descendants(&all, &named)
            .into_iter()
            .map(|f| f.name)
            .collect();
        assert_eq!(names, ["Shared", "Mobile Users"]);
    }

    fn selected(all: &[&str], wanted: &[&str]) -> Result<Vec<String>> {
        let wanted: Vec<String> = wanted.iter().map(|w| w.to_string()).collect();
        Ok(select(&found(all), &wanted)?
            .into_iter()
            .map(|f| f.name)
            .collect())
    }

    #[test]
    fn no_filter_selects_every_folder() {
        assert_eq!(
            selected(&["All", "a", "b"], &[]).unwrap(),
            ["All", "a", "b"]
        );
    }

    #[test]
    fn a_filter_keeps_discovery_order_and_ignores_repeats() {
        assert_eq!(
            selected(&["All", "a", "b", "c"], &["c", "All", "c"]).unwrap(),
            ["All", "c"]
        );
    }

    #[test]
    fn a_filter_does_not_include_children() {
        let all = discover(&[
            folder("All", "", "container"),
            folder("kid", "All", "container"),
        ])
        .unwrap()
        .folders;
        let got = select(&all, &["All".to_string()]).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].name, "All");
    }

    #[test]
    fn an_unknown_filter_name_is_an_error_that_lists_the_folders() {
        let text = selected(&["All", "Mobile Users"], &["all", "Nope\u{1b}[2K"])
            .unwrap_err()
            .to_string();
        assert!(text.contains("`all`"), "{text}");
        assert!(text.contains(r"`Nope\u{1b}[2K`"), "{text}");
        assert!(text.contains("Folders: All, Mobile Users"), "{text}");
        assert!(!text.contains('\u{1b}'), "{text:?}");
    }

    #[test]
    fn the_folder_listed_as_prisma_access_is_exported_as_shared() {
        let listing = [
            folder("All", "", "container"),
            folder("ngfw-shared", "All", "container"),
            folder("Prisma Access", "All", "container"),
            folder("Remote Networks", "Prisma Access", "cloud"),
            folder("Aaa", "All", "container"),
        ];
        let d = discover(&listing).unwrap();
        assert_eq!(
            names(&d),
            [
                ("All", 0),
                ("Aaa", 1),
                ("Shared", 1),
                ("Remote Networks", 2),
                ("ngfw-shared", 1)
            ]
        );
        let listed: Vec<_> = d.folders.iter().map(|f| f.listed_as.as_deref()).collect();
        assert_eq!(listed, [None, None, Some("Prisma Access"), None, None]);
        assert_eq!(
            render(&d),
            "All\n  Aaa\n  Shared (listed as Prisma Access)\n    Remote Networks\n  ngfw-shared\n"
        );
    }

    #[test]
    fn a_listing_with_its_own_shared_entry_keeps_both_names() {
        let listing = [
            folder("Prisma Access", "", "container"),
            folder("Shared", "", "container"),
            folder("kid", "Prisma Access", "container"),
        ];
        let d = discover(&listing).unwrap();
        assert_eq!(names(&d), [("Prisma Access", 0), ("kid", 1), ("Shared", 0)]);
        assert!(d.folders.iter().all(|f| f.listed_as.is_none()));

        let device = [
            folder("Prisma Access", "", "container"),
            folder("Shared", "", "on-prem"),
        ];
        let d = discover(&device).unwrap();
        assert_eq!(names(&d), [("Shared", 0)]);
    }

    #[test]
    fn a_listing_without_prisma_access_has_no_shared_folder() {
        let d = discover(&[folder("All", "", "container")]).unwrap();
        assert_eq!(names(&d), [("All", 0)]);
    }

    #[test]
    fn a_filter_accepts_the_listed_name_of_a_renamed_folder() {
        let all = discover(&[
            folder("All", "", "container"),
            folder("Prisma Access", "All", "container"),
        ])
        .unwrap()
        .folders;
        for wanted in [
            vec!["Shared"],
            vec!["Prisma Access"],
            vec!["Shared", "Prisma Access"],
        ] {
            let wanted: Vec<String> = wanted.iter().map(|w| w.to_string()).collect();
            let got = select(&all, &wanted).unwrap();
            assert_eq!(got.len(), 1, "{wanted:?}");
            assert_eq!(got[0].name, "Shared");
        }
        assert!(select(&all, &["prisma access".to_string()]).is_err());
        assert!(selected(&["All"], &["Shared"]).is_err());
    }

    #[test]
    fn names_seen_live_are_their_own_directory_names() {
        for name in [
            "All",
            "Shared",
            "Prisma Access",
            "ngfw-shared",
            "Mobile Users Explicit Proxy",
            "AWS-USE1",
            "a.b_c",
            "v1.2.3",
        ] {
            assert_eq!(dir_name(name).unwrap(), name);
        }
    }

    #[test]
    fn unsafe_names_are_encoded() {
        for (name, dir) in [
            ("a/b", "a%2Fb"),
            ("..", "%2E%2E"),
            (".", "%2E"),
            ("../etc", "%2E.%2Fetc"),
            ("/abs", "%2Fabs"),
            (r"a\b", "a%5Cb"),
            (r"C:\x", "C%3A%5Cx"),
            (".git", "%2Egit"),
            ("trail.", "trail%2E"),
            (" pad ", "%20pad%20"),
            (" ", "%20"),
            ("100%", "100%25"),
            ("a%2Fb", "a%252Fb"),
            ("caf\u{e9}", "caf%C3%A9"),
            ("e\u{301}", "e%CC%81"),
            ("a\u{1b}[2K", "a%1B%5B2K"),
            ("x\u{202e}y", "x%E2%80%AEy"),
            ("a\nb", "a%0Ab"),
            ("a\0b", "a%00b"),
            ("a:b*c?d\"e<f>g|h", "a%3Ab%2Ac%3Fd%22e%3Cf%3Eg%7Ch"),
            ("manifest.yaml", "%6Danifest.yaml"),
            ("Manifest.JSON", "%4Danifest.JSON"),
            ("snippets", "%73nippets"),
            ("Snippets", "%53nippets"),
            ("tenant", "%74enant"),
            ("Tenant", "%54enant"),
            ("CON", "%43ON"),
            ("nul", "%6Eul"),
            ("com1.txt", "%63om1.txt"),
            ("LPT9", "%4CPT9"),
            ("aux .x", "%61ux .x"),
            ("\u{1f600}", "%F0%9F%98%80"),
        ] {
            assert_eq!(dir_name(name).unwrap(), dir, "{name:?}");
        }
        for plain in ["CONSOLE", "COM10", "COM", "manifest.yml", "nullable"] {
            assert_eq!(dir_name(plain).unwrap(), plain);
        }
    }

    #[test]
    fn a_directory_name_is_one_plain_component() {
        let mut names: Vec<String> = (0u32..0x3000)
            .filter_map(char::from_u32)
            .flat_map(|c| {
                [
                    c.to_string(),
                    format!("a{c}b"),
                    format!("{c}{c}"),
                    format!("{c}x"),
                    format!("x{c}"),
                ]
            })
            .collect();
        names.extend(["../../etc/passwd", "..\\..", "~", "-rf", "a b"].map(String::from));
        let mut seen = BTreeMap::new();
        for name in &names {
            let dir = dir_name(name).unwrap();
            assert!(!dir.is_empty());
            assert!(
                dir.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_ .%".contains(&b)),
                "{name:?} -> {dir:?}"
            );
            assert!(!dir.starts_with('.') && !dir.ends_with('.'), "{dir:?}");
            assert!(!dir.starts_with(' ') && !dir.ends_with(' '), "{dir:?}");
            assert!(!is_reserved(&dir), "{dir:?}");
            let mut parts = std::path::Path::new(&dir).components();
            assert!(matches!(
                parts.next(),
                Some(std::path::Component::Normal(_))
            ));
            assert!(parts.next().is_none(), "{dir:?}");
            if let Some(other) = seen.insert(dir.clone(), name) {
                assert_eq!(other, name, "both give {dir:?}");
            }
        }
    }

    #[test]
    fn a_plain_name_and_its_encoded_spelling_do_not_collide() {
        for (a, b) in [
            ("a/b", "a%2Fb"),
            ("CON", "%43ON"),
            (".git", "%2Egit"),
            ("a b", "a%20b"),
            ("x ", "x%20"),
        ] {
            assert_ne!(dir_name(a).unwrap(), dir_name(b).unwrap(), "{a:?} {b:?}");
        }
    }

    #[test]
    fn empty_and_overlong_names_are_refused() {
        assert!(dir_name("").is_err());
        assert_eq!(dir_name(&"a".repeat(240)).unwrap().len(), 240);
        let text = dir_name(&"a".repeat(241)).unwrap_err().to_string();
        assert!(text.contains("241 bytes"), "{text}");
        assert!(dir_name(&"/".repeat(81)).is_err());
        assert!(dir_name(&"/".repeat(80)).is_ok());
    }

    #[test]
    fn names_that_differ_only_in_case_are_refused_together() {
        assert_eq!(
            dir_names(["All", "a/b", "Mobile Users"]).unwrap(),
            ["All", "a%2Fb", "Mobile Users"]
        );
        let text = dir_names(["Shared", "x", "shared"])
            .unwrap_err()
            .to_string();
        assert!(text.contains("`Shared` and `shared`"), "{text}");
        let text = dir_names(["a\u{1b}", "A\u{1b}"]).unwrap_err().to_string();
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(dir_names(["a/b", "a%2fb"]).is_ok());
        assert!(dir_names(["caf\u{c9}", "caf\u{e9}"]).is_ok());
    }

    #[test]
    fn a_filter_by_listed_name_selects_the_renamed_folder() {
        let mut folders = found(&["All", "Shared"]);
        folders[1].listed_as = Some(SHARED_LISTED_AS.to_string());
        let picked = select(&folders, &["Prisma Access".to_string()]).unwrap();
        assert_eq!(picked, [folders[1].clone()]);
    }

    #[test]
    fn the_tree_stops_indenting_at_the_limit_and_shows_the_depth_instead() {
        let at = |depth| Folder {
            name: format!("f{depth}"),
            listed_as: None,
            depth,
            snippets: Vec::new(),
        };
        let d = Discovery {
            folders: vec![at(1), at(MAX_INDENT_LEVELS), at(MAX_INDENT_LEVELS + 1)],
            unknown_types: Vec::new(),
        };
        let pad = "  ".repeat(MAX_INDENT_LEVELS);
        assert_eq!(render(&d), format!("  f1\n{pad}f32\n{pad}(depth 33) f33\n"));
    }

    #[test]
    fn the_tree_of_a_deep_chain_stays_small() {
        let mut listing = vec![folder("f0", "", "container")];
        for i in 1..20_000 {
            listing.push(folder(
                &format!("f{i}"),
                &format!("f{}", i - 1),
                "container",
            ));
        }
        let text = render(&discover(&listing).unwrap());
        assert_eq!(text.lines().count(), 20_000);
        assert!(text.len() < 20_000 * 100, "{}", text.len());
    }

    #[test]
    fn audit_an_entry_named_shared_that_is_no_config_folder_keeps_the_rename() {
        // `has_shared` counts every item of the listing, also the entries
        // discovery leaves out (devices and unknown types), so one of them
        // named `Shared` stops `Prisma Access` from becoming `Shared`, and the
        // folder is exported under a name its objects (`folder: Shared`) do
        // not carry.
        let listing = [
            folder("All", "", "container"),
            folder("Prisma Access", "All", "container"),
            folder("Mobile Users", "Prisma Access", "container"),
            folder("Shared", "All", "future-kind"),
        ];
        let d = discover(&listing).unwrap();
        let got: Vec<&str> = d.folders.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(got, ["All", "Shared", "Mobile Users"]);
        assert_eq!(d.folders[1].listed_as.as_deref(), Some("Prisma Access"));
    }

    #[test]
    fn a_tree_knows_a_root_without_children_and_drops_a_loop() {
        let tree = Tree::of(
            &discover(&[folder("Leaf", "", "container")])
                .unwrap()
                .folders,
        );
        assert!(tree.holds("Leaf") && !tree.holds("Other"));
        let tree = Tree::from_parents([("x", "a"), ("a", "b"), ("b", "a"), ("c", "")]);
        assert_eq!(tree.lineage("x"), ["x", "a"]);
        assert!(tree.holds("c") && tree.holds("b"));
        assert_eq!(tree.below(&["a".to_string()]), ["x"]);
        assert!(Tree::from_parents_without_loops([("a", "b"), ("b", "a")]).is_none());
        assert!(Tree::from_parents_without_loops([("a", "b"), ("b", "")]).is_some());
    }

    /// The form of `lineage` before `Tree::up`, which built a list.
    fn listed_lineage<'a>(tree: &'a Tree, folder: &'a str) -> Vec<&'a str> {
        let mut line = vec![folder];
        let mut at = folder;
        while let Some(parent) = tree.parents.get(at) {
            if line.len() > tree.parents.len() {
                break;
            }
            line.push(parent);
            at = parent;
        }
        line
    }

    #[test]
    fn the_walk_up_gives_the_lineage_without_a_list_also_on_a_loop() {
        let looped = Tree {
            parents: [("a", "b"), ("b", "c"), ("c", "a"), ("x", "a"), ("s", "s")]
                .iter()
                .map(|(n, p)| (n.to_string(), p.to_string()))
                .collect(),
            roots: BTreeSet::new(),
        };
        let plain = Tree::from_parents([("b", "a"), ("c", "b"), ("d", "c"), ("e", "z"), ("r", "")]);
        for tree in [&looped, &plain, &Tree::default()] {
            let mut names: Vec<&str> = tree.names().into_iter().collect();
            names.push("unknown");
            for folder in &names {
                let line = listed_lineage(tree, folder);
                assert_eq!(tree.up(folder).collect::<Vec<_>>(), line);
                assert_eq!(tree.lineage(folder), line);
                assert_eq!(tree.parent(folder), line.get(1).copied());
                for defining in &names {
                    assert_eq!(tree.sees(folder, defining), line.contains(defining));
                }
            }
        }
        // The walk holds two references and a count: nothing it owns.
        assert!(std::mem::size_of::<Up>() <= 5 * std::mem::size_of::<usize>());
        assert!(!std::mem::needs_drop::<Up>());
    }

    #[test]
    fn below_takes_every_level_and_a_named_folder_below_another() {
        let tree = Tree::from_parents([("b", "a"), ("c", "b"), ("d", "c"), ("e", "z")]);
        assert_eq!(tree.below(&["a".to_string()]), ["b", "c", "d"]);
        assert_eq!(
            tree.below(&["a".to_string(), "c".to_string()]),
            ["b", "c", "d"]
        );
        assert!(tree.below(&["d".to_string()]).is_empty());
    }
}

#[cfg(test)]
mod audit_parsers_sec {
    use super::*;
    use std::time::{Duration, Instant};

    /// `Tree::below` walks the lineage of every folder, so a chain of
    /// folders (from a hostile `tenant/setup/folders.yaml`, which
    /// `Tree::from_parents` takes without the loop and size checks of
    /// `discover`) costs the square of its length.
    #[test]
    fn audit_tree_below_is_not_quadratic_in_a_long_chain() {
        let n = 8_000;
        let names: Vec<String> = (0..n).map(|i| format!("f{i}")).collect();
        let pairs: Vec<(&str, &str)> = (1..n)
            .map(|i| (names[i].as_str(), names[i - 1].as_str()))
            .collect();
        let tree = Tree::from_parents(pairs);
        let started = Instant::now();
        let below = tree.below(&[names[n - 1].clone()]);
        let took = started.elapsed();
        assert!(below.is_empty());
        assert!(took < Duration::from_secs(2), "took {took:?}");
    }

    /// A loop in the pairs `Tree::from_parents` takes is kept, so
    /// `lineage` of each folder walks the whole loop and `below` costs the
    /// square of the loop length.
    #[test]
    fn audit_tree_from_parents_refuses_a_loop() {
        let tree = Tree::from_parents([("a", "b"), ("b", "c"), ("c", "a")]);
        let line = tree.lineage("a");
        assert!(
            line.len() <= 1,
            "a loop of parents was kept: lineage {line:?}"
        );
    }
}
