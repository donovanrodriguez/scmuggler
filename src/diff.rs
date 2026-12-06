//! Diff two sides, each a snapshot directory or a live tenant
//! (`tenant:<name>`): per collection and object (added / removed / changed),
//! with a unified diff of the YAML text for changed objects, and a change of
//! order (`O`) for the ordered collections (the rulebases).
//!
//! `compare` computes a `Report` (data) and `render` turns it into text, so
//! nothing is printed until both sides were read without an error. A tenant
//! side is pulled with `export::pull`, the code `export` writes its files
//! from, and is held in memory; no file is written for it.

use crate::client::{Collection, ScmClient, EXPORT_PATHS};
use crate::error::{bail, Context, Result};
use crate::export::{self, Pulled, Purpose};
use crate::json::{self, Value};
use crate::linediff;
use crate::snapshot::{self, FolderEntry, Manifest, ObjectKey};
use crate::text::printable;
use crate::yaml;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Prefix of a side that names a tenant from the config file instead of a
/// snapshot directory. A directory with such a name can be given as
/// `./tenant:x`.
const TENANT_PREFIX: &str = "tenant:";

/// Unchanged lines printed around each change in a unified diff.
const CONTEXT_LINES: usize = 2;

/// Gives a connected client and the `tsg_id` for a tenant name. `main` loads
/// the config file inside it, so a diff of two directories needs no config.
pub type Connect<'a> = dyn FnMut(&str) -> Result<(ScmClient, String)> + 'a;

/// Diffs the folders named in `only`, or every folder either side lists when
/// `only` is empty, and writes the report to `out`. Returns true when the
/// two sides were compared in full and no difference was found. Warnings go
/// to stderr.
pub fn run(
    a: &str,
    b: &str,
    only: &[String],
    connect: &mut Connect,
    out: &mut dyn Write,
) -> Result<bool> {
    // Directories are opened first, so a bad path costs no token request.
    let mut sides: [Option<Snapshot>; 2] = [None, None];
    for (slot, arg) in sides.iter_mut().zip([a, b]) {
        if !arg.starts_with(TENANT_PREFIX) {
            *slot = Some(Snapshot::open(Path::new(arg))?);
        }
    }
    // Every tenant side connects before the first one is read, so a wrong
    // name or secret for the second costs no listing request on the first.
    let mut clients = [None, None];
    for (slot, arg) in clients.iter_mut().zip([a, b]) {
        if let Some(name) = arg.strip_prefix(TENANT_PREFIX) {
            if name.is_empty() {
                bail!("`{TENANT_PREFIX}` needs a tenant name from the config file after the colon");
            }
            *slot = Some((name, connect(name)?));
        }
    }
    let scope = match only {
        [] if clients.iter().any(Option::is_some) => {
            sides.iter().flatten().find_map(Snapshot::limited_to)
        }
        _ => None,
    };
    if let Some((shown, folders)) = &scope {
        let names: Vec<String> = folders.iter().map(|f| printable(f)).collect();
        eprintln!(
            "note: {shown} holds only {}, so no other folder is read from the tenant",
            names.join(", ")
        );
    }
    let wanted = scope.as_ref().map_or(only, |(_, folders)| folders);
    for ((slot, client), arg) in sides.iter_mut().zip(clients).zip([a, b]) {
        if let Some((name, (mut client, tsg_id))) = client {
            let pulled = export::pull(&mut client, &tsg_id, wanted, Purpose::Diff)
                .with_context(|| format!("read tenant {}", printable(name)))?;
            *slot = Some(Snapshot::pulled(arg, pulled));
        }
    }
    let [Some(a), Some(b)] = sides else {
        unreachable!("both sides were opened above");
    };
    let report = compare(&a, &b, only)?;
    for w in &report.warnings {
        eprintln!("warning: {w}");
    }
    // A reader that stops early (`| head`) does not change what was found.
    match out.write_all(render(&report).as_bytes()) {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => {
            return Err(e).context("write the diff")
        }
        _ => {}
    }
    Ok(report.clean())
}

/// One side of a diff: a manifest and the collections it describes.
pub struct Snapshot {
    shown: String,
    manifest: Manifest,
    source: Source,
}

enum Source {
    /// A snapshot directory; collection files are read when asked for.
    Dir(PathBuf),
    /// Collections by folder directory name and collection name.
    Memory(BTreeMap<(String, String), Vec<Value>>),
}

impl Snapshot {
    /// Reads the manifest of a snapshot directory and checks that every
    /// folder it lists has its directory.
    pub fn open(root: &Path) -> Result<Self> {
        let manifest = snapshot::read_manifest(root)?;
        let shown = printable(&root.display().to_string());
        for folder in &manifest.folders {
            if !root.join(&folder.dir).is_dir() {
                bail!(
                    "{shown}: manifest.yaml lists folder {}, but the snapshot has no directory \
                     {} for it; the snapshot is incomplete, so export it again",
                    printable(&folder.name),
                    printable(&folder.dir)
                );
            }
        }
        Ok(Snapshot {
            shown,
            manifest,
            source: Source::Dir(root.to_path_buf()),
        })
    }

    /// The folders of a snapshot that does not cover its whole tenant (an
    /// export limited with `--folder`, or one from before folder
    /// discovery), with the name the snapshot is shown by.
    pub fn limited_to(&self) -> Option<(String, Vec<String>)> {
        let m = &self.manifest;
        let folders = if !m.filter.is_empty() {
            m.filter.clone()
        } else if m.before_discovery {
            m.folders.iter().map(|f| f.name.clone()).collect()
        } else {
            return None;
        };
        Some((self.shown.clone(), folders))
    }

    /// A tenant's config as `export::pull` returned it.
    pub fn pulled(shown: &str, pulled: Pulled) -> Self {
        Snapshot {
            shown: printable(shown),
            manifest: pulled.manifest,
            source: Source::Memory(
                pulled
                    .files
                    .into_iter()
                    .map(|(dir, name, items)| ((dir, name.to_string()), items))
                    .collect(),
            ),
        }
    }

    /// The name this side is shown by, already escaped.
    pub fn shown(&self) -> &str {
        &self.shown
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// The items of one collection of `folder` in file order, or `None`
    /// when this side does not list the folder or holds no data for the
    /// collection there.
    pub fn listing(&self, folder: &str, collection: &str) -> Result<Option<Vec<Value>>> {
        let Some(entry) = self.manifest.folder(folder) else {
            return Ok(None);
        };
        if entry.unavailable.iter().any(|u| u == collection) || !self.manifest.may_hold(collection)
        {
            return Ok(None);
        }
        self.items(entry, collection)
    }

    /// This side with folders renamed: each `(from, to)` pair gives the
    /// folder called `from` the name `to`, in the manifest and in the
    /// `folder` field of every object, inherited copies included. The
    /// collections are read into memory; nothing on disk changes. A `from`
    /// this side does not list, a `from` named twice, and a rename that
    /// gives two folders one name are errors. So is a `to` that objects of
    /// this side already name as their folder without the side listing it
    /// (copies inherited from an ancestor an export with `--folder` left
    /// out): the renamed folder's objects would look like those copies.
    pub fn renamed(self, renames: &[(String, String)]) -> Result<Snapshot> {
        if renames.is_empty() {
            return Ok(self);
        }
        let target = |name: &str| -> String {
            renames
                .iter()
                .find(|(from, _)| from == name)
                .map_or(name, |(_, to)| to.as_str())
                .to_string()
        };
        for (i, (from, _)) in renames.iter().enumerate() {
            if self.manifest.folder(from).is_none() {
                let known: Vec<String> = self
                    .manifest
                    .folders
                    .iter()
                    .map(|f| printable(&f.name))
                    .collect();
                bail!(
                    "{} has no folder `{}` to rename; names are case-sensitive. Folders: {}",
                    self.shown,
                    printable(from),
                    known.join(", ")
                );
            }
            if renames[..i].iter().any(|(earlier, _)| earlier == from) {
                bail!("folder `{}` is renamed twice", printable(from));
            }
        }
        let taken = |name: &str| renames.iter().any(|(from, to)| to == name && from != name);
        let mut files = BTreeMap::new();
        let mut inherited: BTreeMap<String, usize> = BTreeMap::new();
        for entry in &self.manifest.folders {
            for c in EXPORT_PATHS {
                let Some(mut items) = self.items(entry, c.name)? else {
                    continue;
                };
                for item in &mut items {
                    let folder = item.get("folder").and_then(Value::as_str);
                    if let Some(name) = folder.filter(|f| taken(f) && target(f) == *f) {
                        *inherited.entry(name.to_string()).or_default() += 1;
                    }
                    let renamed = folder.map(&target).map(Value::from);
                    if let (Some(to), Some(fields)) = (renamed, item.as_object_mut()) {
                        fields.insert("folder".to_string(), to);
                    }
                }
                files.insert((entry.dir.clone(), c.name.to_string()), items);
            }
        }
        let mut manifest = self.manifest;
        for entry in &mut manifest.folders {
            let to = target(&entry.name);
            if to != entry.name {
                entry.name = to;
                entry.listed_as = None;
            }
        }
        for name in manifest
            .skipped_folders
            .iter_mut()
            .chain(&mut manifest.filter)
        {
            *name = target(name);
        }
        for (i, entry) in manifest.folders.iter().enumerate() {
            if manifest.folders[..i].iter().any(|e| e.name == entry.name) {
                bail!(
                    "the renames give two folders of {} the name `{}`",
                    self.shown,
                    printable(&entry.name)
                );
            }
        }
        if let Some((name, count)) = inherited.iter().next() {
            bail!(
                "cannot rename a folder of {0} to `{1}`: {0} holds {count} object(s) inherited \
                 from a folder of that name, and they could not be told apart from the renamed \
                 folder's own objects; choose another target folder",
                self.shown,
                printable(name)
            );
        }
        Ok(Snapshot {
            shown: self.shown,
            manifest,
            source: Source::Memory(files),
        })
    }

    /// The items of one collection of a folder this side lists, or `None`
    /// when it has no file for it. An unreadable or malformed file is an
    /// error.
    fn items(&self, entry: &FolderEntry, name: &str) -> Result<Option<Vec<Value>>> {
        match &self.source {
            Source::Dir(root) => snapshot::read_collection_if_present(&root.join(&entry.dir), name),
            Source::Memory(files) => Ok(files.get(&(entry.dir.clone(), name.to_string())).cloned()),
        }
    }

    /// Only `NotInTenant` says something about the tenant; the others
    /// mean this side has no data for the folder, so its objects must
    /// not be reported as added or deleted.
    fn why_absent(&self, folder: &str) -> Absent {
        if self.manifest.skipped_folders.iter().any(|s| s == folder) {
            Absent::Skipped
        } else if !self.manifest.filter.is_empty() {
            Absent::NotSelected
        } else if self.manifest.before_discovery {
            Absent::BeforeDiscovery
        } else {
            Absent::NotInTenant
        }
    }

    /// What this side holds for one collection of `folder`. A folder the
    /// manifest does not list has no objects.
    fn have(&self, folder: &str, c: &Collection, warnings: &mut Vec<String>) -> Result<Have> {
        let Some(entry) = self.manifest.folder(folder) else {
            return Ok(Have::Items(Loaded::default()));
        };
        if entry.unavailable.iter().any(|u| u == c.name) {
            return Ok(Have::Not(NoData::Refused));
        }
        if !self.manifest.may_hold(c.name) {
            return Ok(Have::Not(NoData::NotExported));
        }
        let Some(items) = self.items(entry, c.name)? else {
            if self.manifest.collections.is_empty() {
                return Ok(Have::Not(NoData::NoFile));
            }
            bail!(
                "{}: manifest.yaml lists the collection {}, but folder {} has no file for it; \
                 the snapshot is incomplete, so export it again",
                self.shown,
                c.name,
                printable(folder)
            );
        };
        let mut loaded = Loaded::default();
        let mut copies: BTreeMap<String, usize> = BTreeMap::new();
        let mut nameless = 0usize;
        for v in items {
            let object = ObjectKey::of(&v, folder);
            let content = match object.name {
                Some(_) => None,
                None => {
                    nameless += 1;
                    let text = v.to_string();
                    let seen = copies.entry(text.clone()).or_default();
                    *seen += 1;
                    Some((text, *seen - 1))
                }
            };
            let k = Key { object, content };
            if loaded.objects.contains_key(&k) {
                bail!(
                    "{}: duplicate object {}/{}/{} in one collection; diff cannot tell the copies apart",
                    self.shown,
                    printable(folder),
                    c.name,
                    k.label(folder)
                );
            }
            loaded.order.push(k.clone());
            loaded.objects.insert(k, v);
        }
        if nameless > 0 {
            warnings.push(format!(
                "{}: {}/{} holds {nameless} object(s) without a name; they are matched by \
                 their whole content, so a changed one is reported as deleted and added",
                self.shown,
                printable(folder),
                c.name
            ));
        }
        Ok(Have::Items(loaded))
    }
}

/// Why a side has no entry for a folder the other side lists.
enum Absent {
    /// The export recorded it under `skipped_folders`.
    Skipped,
    /// The export was limited with `--folder` to other folders.
    NotSelected,
    /// The snapshot was written before item 8, when an export covered only
    /// the folders its manifest lists.
    BeforeDiscovery,
    /// The side covers every folder and the tenant did not list this one.
    NotInTenant,
}

/// What one side holds for a collection of a folder.
enum Have {
    Items(Loaded),
    Not(NoData),
}

/// Why a side has no data for a collection in a folder it lists. None of
/// these says the collection is empty, so the other side's objects are not
/// reported as added or deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoData {
    /// The manifest names it under the folder's `unavailable`.
    Refused,
    /// The manifest lists its collections and this is not one of them.
    NotExported,
    /// No file, and the manifest is from before item 11 and does not list
    /// its collections, so the file may never have been written or may be
    /// lost.
    NoFile,
}

/// The first or the second side of a diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    A,
    B,
}

/// A collection of a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub folder: String,
    pub collection: &'static str,
}

/// Where a rule sits in its rulebase file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Position {
    /// 1-based.
    pub index: usize,
    pub of: usize,
    /// Label of the rule right above; `None` at the top.
    pub after: Option<String>,
}

/// Why something was left out of the comparison. The side is the one that
/// lacks the data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    FolderSkipped(Which),
    FolderNotSelected(Which),
    FolderBeforeDiscovery(Which),
    Collection(NoData, Which),
    /// The side does not record rule order; `None` when neither does.
    OrderNotRecorded(Option<Which>),
}

/// One line (or block) of a diff report.
#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    /// A folder, or one collection of a folder.
    NotCompared {
        folder: String,
        collection: Option<&'static str>,
        why: Why,
    },
    FolderOnlyIn {
        folder: String,
        side: Which,
    },
    Added {
        place: Place,
        key: Key,
        value: Value,
        position: Option<Position>,
    },
    Deleted {
        place: Place,
        key: Key,
        value: Value,
        position: Option<Position>,
    },
    Modified {
        place: Place,
        key: Key,
        before: Value,
        after: Value,
    },
    /// The rules of each side from top to bottom, one line per rule.
    OrderChanged {
        place: Place,
        before: Vec<String>,
        after: Vec<String>,
    },
}

/// What a diff found, before any of it is printed.
#[derive(Debug)]
pub struct Report {
    /// Display name and `tsg_id` of each side.
    pub a: (String, String),
    pub b: (String, String),
    pub items: Vec<Item>,
    pub warnings: Vec<String>,
}

impl Report {
    pub fn differences(&self) -> usize {
        self.items.len() - self.not_compared()
    }

    pub fn not_compared(&self) -> usize {
        self.items
            .iter()
            .filter(|i| matches!(i, Item::NotCompared { .. }))
            .count()
    }

    /// True when everything was compared and nothing differs.
    pub fn clean(&self) -> bool {
        self.items.is_empty()
    }
}

/// Compares the folders named in `only`, or every folder either side lists.
pub fn compare(a: &Snapshot, b: &Snapshot, only: &[String]) -> Result<Report> {
    let (man_a, man_b) = (&a.manifest, &b.manifest);
    let folders = folders_to_diff(man_a, man_b, only)?;
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    for folder in folders {
        let (entry_a, entry_b) = (man_a.folder(folder), man_b.folder(folder));
        let one_sided = match (entry_a, entry_b) {
            (Some(_), None) => Some((Which::A, b, Which::B)),
            (None, Some(_)) => Some((Which::B, a, Which::A)),
            _ => None,
        };
        if let Some((has, lacks, lacks_side)) = one_sided {
            let why = match lacks.why_absent(folder) {
                Absent::Skipped => Some(Why::FolderSkipped(lacks_side)),
                Absent::NotSelected => Some(Why::FolderNotSelected(lacks_side)),
                Absent::BeforeDiscovery => Some(Why::FolderBeforeDiscovery(lacks_side)),
                Absent::NotInTenant => None,
            };
            if let Some(why) = why {
                items.push(Item::NotCompared {
                    folder: folder.to_string(),
                    collection: None,
                    why,
                });
                continue;
            }
            items.push(Item::FolderOnlyIn {
                folder: folder.to_string(),
                side: has,
            });
        }
        for c in EXPORT_PATHS {
            let place = Place {
                folder: folder.to_string(),
                collection: c.name,
            };
            // A folder only one side lists gets no note per collection.
            let lacking = |items: &mut Vec<Item>, no: NoData, side: Which| {
                if one_sided.is_none() {
                    items.push(Item::NotCompared {
                        folder: folder.to_string(),
                        collection: Some(c.name),
                        why: Why::Collection(no, side),
                    });
                }
            };
            let have_a = a.have(folder, c, &mut warnings)?;
            let have_b = b.have(folder, c, &mut warnings)?;
            let (mut la, mut lb) = match (have_a, have_b) {
                (Have::Items(la), Have::Items(lb)) => (la, lb),
                (Have::Not(_), Have::Not(_)) => continue,
                (Have::Not(no), Have::Items(_)) => {
                    lacking(&mut items, no, Which::A);
                    continue;
                }
                (Have::Items(_), Have::Not(no)) => {
                    lacking(&mut items, no, Which::B);
                    continue;
                }
            };
            if c.ordered {
                pair_copies(&mut la, &mut lb);
            }
            let recorded = |s: &Snapshot| c.ordered && s.manifest.keeps_order_of(c.name);
            diff_collection(&place, &la, &lb, (recorded(a), recorded(b)), &mut items);
            if !c.ordered {
                continue;
            }
            match (recorded(a), recorded(b)) {
                (true, true) => diff_order(&place, &la, &lb, &mut items),
                (in_a, in_b) if la.shared_with(&lb).len() >= 2 => {
                    let side = match (in_a, in_b) {
                        (false, true) => Some(Which::A),
                        (true, false) => Some(Which::B),
                        _ => None,
                    };
                    items.push(Item::NotCompared {
                        folder: folder.to_string(),
                        collection: Some(c.name),
                        why: Why::OrderNotRecorded(side),
                    });
                }
                _ => {}
            }
        }
    }
    Ok(Report {
        a: (a.shown.clone(), man_a.tsg_id.clone()),
        b: (b.shown.clone(), man_b.tsg_id.clone()),
        items,
        warnings,
    })
}

/// Folder names to compare, each once: those of `a` in manifest order, then
/// the ones only `b` lists. With `only`, the names it holds are kept. A name
/// in `only` may also be a folder's `listed_as` name. A name neither
/// manifest lists is an error, with its own wording when an export skipped
/// that folder.
fn folders_to_diff<'a>(a: &'a Manifest, b: &'a Manifest, only: &[String]) -> Result<Vec<&'a str>> {
    let mut names: Vec<&str> = Vec::new();
    for entry in a.folders.iter().chain(&b.folders) {
        if !names.contains(&entry.name.as_str()) {
            names.push(&entry.name);
        }
    }
    if only.is_empty() {
        return Ok(names);
    }
    let mut wanted: Vec<&str> = Vec::new();
    for o in only {
        if let Some(name) = names.iter().find(|n| *n == o) {
            wanted.push(name);
            continue;
        }
        let by_listed_name = a
            .folders
            .iter()
            .chain(&b.folders)
            .find(|e| e.listed_as.as_deref() == Some(o.as_str()));
        if let Some(entry) = by_listed_name {
            wanted.push(&entry.name);
            continue;
        }
        if a.skipped_folders
            .iter()
            .chain(&b.skipped_folders)
            .any(|s| s == o)
        {
            bail!(
                "--folder `{}` was skipped by the export (the API listed no collection for \
                 it), so neither side has anything to compare",
                printable(o)
            );
        }
        let known: Vec<String> = names.iter().map(|n| printable(n)).collect();
        bail!(
            "--folder `{}` is on neither side; names are case-sensitive. Folders: {}",
            printable(o),
            known.join(", ")
        );
    }
    names.retain(|n| wanted.contains(n));
    Ok(names)
}

/// Identifies an object within one collection: its name, defining folder,
/// and snippet. An object without a string `name` has nothing else to go
/// by, so its key also holds its whole content as compact JSON and which
/// copy of that content it is (0 for the first). Such an object pairs only
/// with an identical one on the other side, whatever the order of the two
/// files, and never collides with another object.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub object: ObjectKey,
    pub content: Option<(String, usize)>,
}

impl Key {
    /// Object name, qualified when it is defined outside the listed folder.
    pub fn label(&self, listed_folder: &str) -> String {
        let mut quals = Vec::new();
        if self.object.folder != listed_folder {
            quals.push(format!("folder {}", self.object.folder));
        }
        if let Some(s) = &self.object.snippet {
            quals.push(format!("snippet {s}"));
        }
        let name = self.object.name.as_deref().unwrap_or("(no name)");
        let label = if quals.is_empty() {
            name.to_string()
        } else {
            format!("{name} ({})", quals.join(", "))
        };
        printable(&label)
    }

    /// The key as compact JSON with sorted keys. `folder` is left out when it
    /// is the listed folder. Unlike `label`, no two keys give the same text.
    fn as_json(&self, listed_folder: &str) -> String {
        let quote = |s: &str| json::to_string(&Value::from(s));
        let mut fields = Vec::new();
        if let Some((content, copy)) = &self.content {
            fields.push(format!("\"content\":{content}"));
            if *copy > 0 {
                fields.push(format!("\"copy\":{copy}"));
            }
        }
        if self.object.folder != listed_folder {
            fields.push(format!("\"folder\":{}", quote(&self.object.folder)));
        }
        let name = self
            .object
            .name
            .as_deref()
            .map_or("null".to_string(), quote);
        fields.push(format!("\"name\":{name}"));
        if let Some(s) = &self.object.snippet {
            fields.push(format!("\"snippet\":{}", quote(s)));
        }
        format!("{{{}}}", fields.join(","))
    }
}

/// One collection: its objects by key, and the keys in file order.
#[derive(Default)]
struct Loaded {
    objects: BTreeMap<Key, Value>,
    order: Vec<Key>,
}

impl Loaded {
    /// The keys `other` holds too, in this file's order.
    fn shared_with(&self, other: &Loaded) -> Vec<&Key> {
        self.order
            .iter()
            .filter(|k| other.objects.contains_key(k))
            .collect()
    }

    /// Where `key` sits in this file, for the line of an added or deleted
    /// rule: its 1-based position and the rule right above it.
    fn position(&self, key: &Key, folder: &str) -> Option<Position> {
        let at = self.order.iter().position(|k| k == key)?;
        Some(Position {
            index: at + 1,
            of: self.order.len(),
            after: at.checked_sub(1).map(|i| self.order[i].label(folder)),
        })
    }
}

/// What identical nameless objects have in common: everything in the key
/// but the copy number.
type Twin = (ObjectKey, Option<String>);

fn twin(key: &Key) -> Twin {
    let content = key.content.as_ref().map(|(text, _)| text.clone());
    (key.object.clone(), content)
}

impl Loaded {
    /// Gives each nameless object the copy number in `numbers`, or the next
    /// free one from `next` where that holds `None`.
    fn renumber(&mut self, numbers: Vec<Option<usize>>, mut next: BTreeMap<Twin, usize>) {
        let mut objects = BTreeMap::new();
        for (key, number) in self.order.iter_mut().zip(numbers) {
            let value = self.objects.remove(key);
            let kind = twin(key);
            if let Some((_, copy)) = &mut key.content {
                *copy = number.unwrap_or_else(|| {
                    let free = next.entry(kind).or_default();
                    *free += 1;
                    *free - 1
                });
            }
            objects.extend(value.map(|v| (key.clone(), v)));
        }
        self.objects = objects;
    }
}

/// Renumbers the copies of identical nameless rules in a rulebase. `have`
/// numbers them in file order, which pairs the first copy of one side with
/// the first of the other even when that one was deleted or added. Here
/// the copies that a shortest edit script leaves in place are paired, so a
/// deleted or added copy is reported at its own place and the rest do not
/// look moved. Copies left over on both sides still pair, as a move.
fn pair_copies(a: &mut Loaded, b: &mut Loaded) {
    let has_copies = |l: &Loaded| {
        l.order
            .iter()
            .any(|k| matches!(k.content, Some((_, copy)) if copy > 0))
    };
    if !has_copies(a) && !has_copies(b) {
        return;
    }
    let twins = |l: &Loaded| l.order.iter().map(twin).collect::<Vec<Twin>>();
    let (ta, tb) = (twins(a), twins(b));
    let mut numbers_a = vec![None; ta.len()];
    let mut numbers_b = vec![None; tb.len()];
    let mut next: BTreeMap<Twin, usize> = BTreeMap::new();
    let (mut i, mut j) = (0, 0);
    for op in linediff::edit_script(&ta, &tb) {
        match op {
            linediff::Op::Equal => {
                let free = next.entry(ta[i].clone()).or_default();
                numbers_a[i] = Some(*free);
                numbers_b[j] = Some(*free);
                *free += 1;
                i += 1;
                j += 1;
            }
            linediff::Op::Delete => i += 1,
            linediff::Op::Insert => j += 1,
        }
    }
    a.renumber(numbers_a, next.clone());
    b.renumber(numbers_b, next);
}

/// The rules of both sides as text, one per line from top to bottom. A line
/// is the rule's label. Two different keys can print the same label (a rule
/// without a name and a rule named `(no name)`, for example); those lines
/// also carry the key as JSON, so a swap of two such rules is visible. A
/// rule whose label equals such a longer line gets its key appended too, and
/// so on until no two rules share a line.
fn order_lines(folder: &str, a: &Loaded, b: &Loaded) -> (Vec<String>, Vec<String>) {
    let keys: BTreeSet<&Key> = a.order.iter().chain(&b.order).collect();
    let line = |k: &Key, with_key: bool| {
        let label = k.label(folder);
        if with_key {
            format!("{label} {}\n", printable(&k.as_json(folder)))
        } else {
            label + "\n"
        }
    };
    let mut with_key: BTreeSet<&Key> = BTreeSet::new();
    loop {
        let mut by_line: BTreeMap<String, Vec<&Key>> = BTreeMap::new();
        for k in &keys {
            by_line
                .entry(line(k, with_key.contains(k)))
                .or_default()
                .push(k);
        }
        let before = with_key.len();
        with_key.extend(by_line.into_values().filter(|ks| ks.len() > 1).flatten());
        if with_key.len() == before {
            break;
        }
    }
    let lines = |side: &Loaded| -> Vec<String> {
        side.order
            .iter()
            .map(|k| line(k, with_key.contains(k)))
            .collect()
    };
    (lines(a), lines(b))
}

/// Records a change of order in an ordered collection (a rulebase). The
/// order changed when the objects both sides hold are not in the same
/// sequence, so an added or deleted rule alone is not an order change. The
/// place of an added or deleted rule is on its own `Added` or `Deleted`
/// item.
fn diff_order(place: &Place, a: &Loaded, b: &Loaded, items: &mut Vec<Item>) {
    if a.shared_with(b) == b.shared_with(a) {
        return;
    }
    let (before, after) = order_lines(&place.folder, a, b);
    items.push(Item::OrderChanged {
        place: place.clone(),
        before,
        after,
    });
}

/// Added and modified objects in key order, then the deleted ones.
/// `recorded` says which sides keep rule order, so that a place in the file
/// means a place in the rulebase.
fn diff_collection(
    place: &Place,
    a: &Loaded,
    b: &Loaded,
    recorded: (bool, bool),
    items: &mut Vec<Item>,
) {
    let position = |side: &Loaded, recorded: bool, k: &Key| {
        recorded.then(|| side.position(k, &place.folder)).flatten()
    };
    for (k, vb) in &b.objects {
        match a.objects.get(k) {
            None => items.push(Item::Added {
                place: place.clone(),
                key: k.clone(),
                value: vb.clone(),
                position: position(b, recorded.1, k),
            }),
            Some(va) if va != vb => items.push(Item::Modified {
                place: place.clone(),
                key: k.clone(),
                before: va.clone(),
                after: vb.clone(),
            }),
            _ => {}
        }
    }
    for (k, va) in &a.objects {
        if !b.objects.contains_key(k) {
            items.push(Item::Deleted {
                place: place.clone(),
                key: k.clone(),
                value: va.clone(),
                position: position(a, recorded.0, k),
            });
        }
    }
}

/// Why something was not compared, as the text after the subject of a `?`
/// line. `shown` gives the display name of a side.
pub fn why_not_compared<'a>(why: &Why, shown: &dyn Fn(&Which) -> &'a str) -> String {
    match why {
        Why::FolderSkipped(s) => format!(
            "skipped by the export of {} (the API listed no collection for it), \
                 not compared",
            shown(s)
        ),
        Why::FolderNotSelected(s) => format!(
            "not exported to {} (that export was limited with --folder), not compared",
            shown(s)
        ),
        Why::FolderBeforeDiscovery(s) => format!(
            "not exported to {} (written before folder discovery, when an export \
                 covered only the folders it lists), not compared",
            shown(s)
        ),
        Why::Collection(NoData::Refused, s) => format!(
            "not available in {} (the API did not list it), not compared",
            shown(s)
        ),
        Why::Collection(NoData::NotExported, s) => format!(
            "not exported to {} (its manifest does not list this collection), \
                 not compared",
            shown(s)
        ),
        Why::Collection(NoData::NoFile, s) => format!(
            "no file in {} (its manifest is from before collections were listed, \
                 so the file was never written or is lost), not compared",
            shown(s)
        ),
        Why::OrderNotRecorded(Some(s)) => format!(
            "order not compared ({} was exported before rule order was kept; \
                 export it again)",
            shown(s)
        ),
        Why::OrderNotRecorded(None) => "order not compared (neither snapshot \
                                            records rule order; export them again)"
            .to_string(),
    }
}

/// The report as text. Everything that comes from a snapshot or a tenant
/// goes through `printable`, so it cannot send escape sequences to the
/// terminal or reorder a line.
pub fn render(report: &Report) -> String {
    let shown = |side: &Which| match side {
        Which::A => report.a.0.as_str(),
        Which::B => report.b.0.as_str(),
    };
    let mut out = format!(
        "--- {} (tsg {})\n+++ {} (tsg {})\n",
        report.a.0,
        printable(&report.a.1),
        report.b.0,
        printable(&report.b.1)
    );
    let label = |place: &Place, key: &Key| {
        format!(
            "{}/{}/{}",
            printable(&place.folder),
            place.collection,
            key.label(&place.folder)
        )
    };
    let at = |position: &Option<Position>, was: &str| match position {
        None => String::new(),
        Some(p) => {
            let above = match &p.after {
                None => "at the top".to_string(),
                Some(label) => format!("after {label}"),
            };
            format!(" [{was}position {} of {}, {above}]", p.index, p.of)
        }
    };
    // An object without a name has a label that says nothing, so its
    // content is printed under the line.
    let body = |key: &Key, value: &Value, sign: char| -> String {
        match key.content {
            None => String::new(),
            Some(_) => yaml::emit(value)
                .lines()
                .map(|l| format!("  {sign}{}\n", printable(l)))
                .collect(),
        }
    };
    let indented = |text: &str, escape: bool| -> String {
        text.lines()
            .map(|l| match escape {
                true => format!("  {}\n", printable(l)),
                false => format!("  {l}\n"),
            })
            .collect()
    };
    for item in &report.items {
        match item {
            Item::NotCompared {
                folder,
                collection,
                why,
            } => {
                let subject = match collection {
                    None => printable(folder),
                    Some(c) => format!("{}/{c}", printable(folder)),
                };
                let reason = why_not_compared(why, &shown);
                out.push_str(&format!("? {subject}: {reason}\n"));
            }
            Item::FolderOnlyIn { folder, side } => {
                out.push_str(&format!(
                    "folder {} is only in {}\n",
                    printable(folder),
                    shown(side)
                ));
            }
            Item::Added {
                place,
                key,
                value,
                position,
            } => {
                out.push_str(&format!("A {}{}\n", label(place, key), at(position, "")));
                out.push_str(&body(key, value, '+'));
            }
            Item::Deleted {
                place,
                key,
                value,
                position,
            } => {
                out.push_str(&format!(
                    "D {}{}\n",
                    label(place, key),
                    at(position, "was ")
                ));
                out.push_str(&body(key, value, '-'));
            }
            Item::Modified {
                place,
                key,
                before,
                after,
            } => {
                out.push_str(&format!("M {}\n", label(place, key)));
                let text =
                    linediff::unified(&yaml::emit(before), &yaml::emit(after), CONTEXT_LINES);
                out.push_str(&indented(&text, true));
            }
            Item::OrderChanged {
                place,
                before,
                after,
            } => {
                out.push_str(&format!(
                    "O {}/{}: order changed\n",
                    printable(&place.folder),
                    place.collection
                ));
                let text = linediff::unified(&before.concat(), &after.concat(), CONTEXT_LINES);
                out.push_str(&indented(&text, false));
            }
        }
    }
    match (report.differences(), report.not_compared()) {
        (0, 0) => out.push_str("no differences\n"),
        (0, n) => out.push_str(&format!(
            "no differences in what was compared; {n} marked `?` not compared\n"
        )),
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;
    use crate::http::Method;
    use crate::json::json;
    use crate::scratch::Scratch;

    /// What a fake tenant answers: its folders as `(name, parent)` pairs,
    /// and the items of a collection in a folder (empty when not given).
    #[derive(Clone, Default)]
    struct Tenant {
        folders: Vec<(&'static str, &'static str)>,
        items: Vec<(&'static str, &'static str, Vec<Value>)>,
        refused: Vec<(&'static str, &'static str)>,
    }

    const REFUSAL: &str = include_str!("../tests/fixtures/api/error-folder-pattern.json");

    impl Tenant {
        fn shared(collection: &'static str, items: Vec<Value>) -> Self {
            Tenant {
                folders: vec![("Shared", "")],
                items: vec![("Shared", collection, items)],
                refused: Vec::new(),
            }
        }

        /// A client with the answers for one pull of `folders`, in request
        /// order, and the transport that records what was sent.
        fn client(&self, folders: &[&str]) -> (ScmClient, FakeTransport) {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            let listing: Vec<Value> = self
                .folders
                .iter()
                .map(|(name, parent)| json!({"name": (*name), "parent": (*parent), "type": "container"}))
                .collect();
            let total = listing.len();
            t.respond(
                200,
                &json!({"data": listing, "limit": 200, "offset": 0, "total": total}).to_string(),
            );
            for folder in folders {
                for c in EXPORT_PATHS {
                    if self.refused.contains(&(*folder, c.name)) {
                        t.respond(400, REFUSAL);
                        continue;
                    }
                    let mut data = self
                        .items
                        .iter()
                        .find(|(f, n, _)| f == folder && *n == c.name)
                        .map(|(_, _, items)| items.clone())
                        .unwrap_or_default();
                    if c.name == "security-rules-post" {
                        for item in &mut data {
                            if let Value::Object(fields) = item {
                                fields.insert("position".to_string(), Value::from("post"));
                            }
                        }
                    }
                    let total = data.len();
                    t.respond(200, &json!({"data": data, "total": total}).to_string());
                }
            }
            let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
            (client, t)
        }
    }

    /// Runs `diff` with tenant sides answered by `clients`, by tenant name.
    fn run_with(
        a: &str,
        b: &str,
        only: &[&str],
        clients: Vec<(&str, ScmClient)>,
    ) -> (Result<bool>, String) {
        let mut clients: Vec<(String, Option<ScmClient>)> = clients
            .into_iter()
            .map(|(n, c)| (n.to_string(), Some(c)))
            .collect();
        let mut connect = |name: &str| -> Result<(ScmClient, String)> {
            let Some((_, slot)) = clients.iter_mut().find(|(n, _)| n == name) else {
                bail!("tenant `{name}` is not in the config");
            };
            let client = slot.take().expect("each tenant side connects once");
            Ok((client, format!("tsg-{name}")))
        };
        let only: Vec<String> = only.iter().map(|s| s.to_string()).collect();
        let mut out = Vec::new();
        let result = run(a, b, &only, &mut connect, &mut out);
        (result, String::from_utf8(out).unwrap())
    }

    fn scratch(name: &str) -> Scratch {
        Scratch::new(&format!("diff-{name}"))
    }

    /// Every path under `dir` with the bytes of each file, sorted.
    fn tree(dir: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
        let mut out = Vec::new();
        let mut todo = vec![dir.to_path_buf()];
        while let Some(d) = todo.pop() {
            for entry in std::fs::read_dir(&d).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    out.push((path.clone(), None));
                    todo.push(path);
                } else {
                    let bytes = std::fs::read(&path).unwrap();
                    out.push((path, Some(bytes)));
                }
            }
        }
        out.sort();
        out
    }

    fn lines(text: &str) -> Vec<&str> {
        text.lines().collect()
    }

    fn rules() -> Vec<Value> {
        vec![
            json!({"id": "11111111-1111-4111-8111-111111111111", "name": "web", "folder": "Shared",
                   "action": "allow", "source": ["b", "a"]}),
            json!({"id": "22222222-2222-4222-8222-222222222222", "name": "deny-all", "folder": "Shared",
                   "action": "deny", "source": ["any"]}),
        ]
    }

    #[test]
    fn a_snapshot_against_the_tenant_it_was_exported_from_has_no_differences() {
        let tenant = Tenant {
            folders: vec![("All", ""), ("Shared", "All")],
            items: vec![
                (
                    "All",
                    "tags",
                    vec![json!({"id": "t1", "name": "prod", "folder": "All"})],
                ),
                (
                    "Shared",
                    "tags",
                    vec![json!({"id": "t1", "name": "prod", "folder": "All"})],
                ),
                ("Shared", "security-rules", rules()),
            ],
            refused: vec![("All", "security-rules"), ("All", "security-rules-post")],
        };
        let base = scratch("round-trip");
        let snap = base.join("snap");
        let (mut exporter, _) = tenant.client(&["All", "Shared"]);
        export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();
        let before = tree(&base);

        let (client, t) = tenant.client(&["All", "Shared"]);
        let side = snap.to_str().unwrap();
        let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);

        assert!(result.unwrap(), "{out}");
        assert_eq!(
            lines(&out),
            [
                format!("--- {side} (tsg tsg-lab)").as_str(),
                "+++ tenant:lab (tsg tsg-lab)",
                "no differences"
            ]
        );
        assert_eq!(tree(&base), before, "a tenant side writes no file");
        let requests = t.requests();
        assert_eq!(requests.len(), 2 + 2 * EXPORT_PATHS.len());
        assert!(requests[1..].iter().all(|r| r.method == Method::Get));
        std::fs::remove_dir_all(base).unwrap();
    }

    /// The tenant side goes through the same canonical form as an export:
    /// ids are dropped, set arrays are sorted, and server order outside a
    /// rulebase does not matter.
    #[test]
    fn two_tenants_with_the_same_config_in_another_order_have_no_differences() {
        let a = Tenant {
            folders: vec![("Shared", "")],
            items: vec![
                ("Shared", "security-rules", rules()),
                (
                    "Shared",
                    "tags",
                    vec![
                        json!({"id": "1", "name": "a"}),
                        json!({"id": "2", "name": "b"}),
                    ],
                ),
            ],
            refused: Vec::new(),
        };
        let mut other_rules = rules();
        other_rules[0] = json!({"id": "99999999-9999-4999-8999-999999999999", "name": "web",
                                "folder": "Shared", "action": "allow", "source": ["a", "b"]});
        let b = Tenant {
            folders: vec![("Shared", "")],
            items: vec![
                ("Shared", "security-rules", other_rules),
                (
                    "Shared",
                    "tags",
                    vec![
                        json!({"id": "8", "name": "b"}),
                        json!({"id": "7", "name": "a"}),
                    ],
                ),
            ],
            refused: Vec::new(),
        };
        let (result, out) = run_with(
            "tenant:lab",
            "tenant:prod",
            &[],
            vec![
                ("lab", a.client(&["Shared"]).0),
                ("prod", b.client(&["Shared"]).0),
            ],
        );
        assert!(result.unwrap(), "{out}");
        assert_eq!(
            lines(&out),
            [
                "--- tenant:lab (tsg tsg-lab)",
                "+++ tenant:prod (tsg tsg-prod)",
                "no differences"
            ]
        );
    }

    #[test]
    fn two_tenants_that_differ_are_reported_with_adds_changes_deletes_and_order() {
        let a = Tenant {
            folders: vec![("Shared", "")],
            items: vec![
                ("Shared", "security-rules", rules()),
                (
                    "Shared",
                    "tags",
                    vec![
                        json!({"name": "gone"}),
                        json!({"name": "kept", "color": "Red"}),
                    ],
                ),
            ],
            refused: Vec::new(),
        };
        let mut moved = rules();
        moved.reverse();
        let b = Tenant {
            folders: vec![("Shared", "")],
            items: vec![
                ("Shared", "security-rules", moved),
                (
                    "Shared",
                    "tags",
                    vec![
                        json!({"name": "kept", "color": "Blue"}),
                        json!({"name": "new"}),
                    ],
                ),
            ],
            refused: Vec::new(),
        };
        let (result, out) = run_with(
            "tenant:lab",
            "tenant:prod",
            &[],
            vec![
                ("lab", a.client(&["Shared"]).0),
                ("prod", b.client(&["Shared"]).0),
            ],
        );
        assert!(!result.unwrap());
        assert_eq!(
            lines(&out)[2..],
            [
                "M Shared/tags/kept",
                "  @@ -1,2 +1,2 @@",
                "  -color: Red",
                "  +color: Blue",
                "   name: kept",
                "A Shared/tags/new",
                "D Shared/tags/gone",
                "O Shared/security-rules: order changed",
                "  @@ -1,2 +1,2 @@",
                "  -web",
                "   deny-all",
                "  +web",
            ]
        );
    }

    /// A folder only one tenant has is a real difference, with or without
    /// `--folder`, because a tenant side looked for every folder asked for.
    #[test]
    fn a_folder_only_one_tenant_lists_is_reported_also_when_it_is_named_with_the_filter() {
        let a = Tenant {
            folders: vec![("Shared", ""), ("Branch", "Shared")],
            items: vec![(
                "Branch",
                "tags",
                vec![json!({"name": "t", "folder": "Branch"})],
            )],
            refused: Vec::new(),
        };
        let b = Tenant {
            folders: vec![("Shared", "")],
            ..Tenant::default()
        };
        for only in [&[][..], &["Branch"][..]] {
            let (pull_a, pull_b): (&[&str], &[&str]) = match only.is_empty() {
                true => (&["Shared", "Branch"], &["Shared"]),
                false => (&["Branch"], &[]),
            };
            let (client_b, t) = b.client(pull_b);
            let (result, out) = run_with(
                "tenant:lab",
                "tenant:prod",
                only,
                vec![("lab", a.client(pull_a).0), ("prod", client_b)],
            );
            assert!(!result.unwrap());
            assert_eq!(
                lines(&out)[2..],
                ["folder Branch is only in tenant:lab", "D Branch/tags/t"]
            );
            assert_eq!(t.requests().len(), 2 + pull_b.len() * EXPORT_PATHS.len());
        }
    }

    #[test]
    fn a_folder_no_side_has_is_an_error_and_nothing_is_printed() {
        let tenant = Tenant {
            folders: vec![("Shared", "")],
            ..Tenant::default()
        };
        let (result, out) = run_with(
            "tenant:lab",
            "tenant:prod",
            &["Nope"],
            vec![
                ("lab", tenant.client(&[]).0),
                ("prod", tenant.client(&[]).0),
            ],
        );
        let e = result.unwrap_err().to_string();
        assert!(e.contains("--folder `Nope` is on neither side"), "{e}");
        assert_eq!(out, "");
    }

    /// The live tenant refuses the rule collections of one folder. On a
    /// tenant side that is recorded as in an export, so the snapshot's
    /// rules are not reported as deleted.
    #[test]
    fn a_collection_the_tenant_refuses_is_not_compared() {
        let full = Tenant::shared("security-rules", rules());
        let refusing = Tenant {
            folders: vec![("Shared", "")],
            items: Vec::new(),
            refused: vec![
                ("Shared", "security-rules"),
                ("Shared", "security-rules-post"),
            ],
        };
        let (result, out) = run_with(
            "tenant:lab",
            "tenant:prod",
            &[],
            vec![
                ("lab", full.client(&["Shared"]).0),
                ("prod", refusing.client(&["Shared"]).0),
            ],
        );
        assert!(!result.unwrap(), "a `?` line is not a clean diff");
        assert_eq!(
            lines(&out)[2..],
            [
                "? Shared/security-rules: not available in tenant:prod (the API did not list \
                 it), not compared",
                "? Shared/security-rules-post: not available in tenant:prod (the API did not \
                 list it), not compared",
                "no differences in what was compared; 2 marked `?` not compared",
            ]
        );
    }

    /// A folder the API refuses entirely fails an `export --folder`. A
    /// tenant side records it as skipped instead, so `diff` gives its own
    /// message for the name.
    #[test]
    fn a_folder_named_with_the_filter_that_the_tenant_refuses_is_reported_as_skipped() {
        let tenant = Tenant {
            folders: vec![("Shared", ""), ("Links", "Shared")],
            items: Vec::new(),
            refused: EXPORT_PATHS.iter().map(|c| ("Links", c.name)).collect(),
        };
        let (result, out) = run_with(
            "tenant:lab",
            "tenant:prod",
            &["Links"],
            vec![
                ("lab", tenant.client(&["Links"]).0),
                ("prod", tenant.client(&["Links"]).0),
            ],
        );
        let e = format!("{:#}", result.unwrap_err());
        assert!(e.starts_with("--folder `Links` was skipped"), "{e}");
        assert_eq!(out, "");
    }

    #[test]
    fn a_failed_request_on_a_tenant_side_fails_the_diff_and_prints_nothing() {
        let good = Tenant::shared("tags", vec![json!({"name": "a"})]);
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.respond(403, "forbidden");
        let failing = ScmClient::new(Box::new(t), authenticator(&FakeClock::new()));
        let (result, out) = run_with(
            "tenant:lab",
            "tenant:prod",
            &[],
            vec![("lab", good.client(&["Shared"]).0), ("prod", failing)],
        );
        let e = format!("{:#}", result.unwrap_err());
        assert!(e.starts_with("read tenant prod: "), "{e}");
        assert!(e.contains("403"), "{e}");
        assert_eq!(out, "");
    }

    #[test]
    fn a_bad_directory_side_fails_before_any_tenant_is_contacted() {
        let missing = scratch("missing");
        let mut connected = false;
        let mut connect = |_: &str| -> Result<(ScmClient, String)> {
            connected = true;
            bail!("no tenant here")
        };
        let mut out = Vec::new();
        let result = run(
            "tenant:lab",
            missing.to_str().unwrap(),
            &[],
            &mut connect,
            &mut out,
        );
        assert!(result.is_err());
        assert!(!connected);
        assert!(out.is_empty());
    }

    #[test]
    fn an_unknown_tenant_is_an_error() {
        let (result, out) = run_with("tenant:nope", "tenant:nope", &[], Vec::new());
        let e = result.unwrap_err().to_string();
        assert!(e.contains("`nope` is not in the config"), "{e}");
        assert_eq!(out, "");
    }

    /// A side held in memory with one folder, `Shared`, and its tags.
    fn memory(shown: &str, tags: Vec<Value>) -> Snapshot {
        memory_of(shown, "tags", tags)
    }

    /// A side held in memory with one folder, `Shared`, and one collection.
    fn memory_of(shown: &str, collection: &'static str, tags: Vec<Value>) -> Snapshot {
        let entries = vec![FolderEntry {
            name: "Shared".to_string(),
            dir: "Shared".to_string(),
            listed_as: None,
            unavailable: Vec::new(),
        }];
        let files = vec![("Shared".to_string(), collection, tags)];
        let names = |ordered_only: bool| {
            EXPORT_PATHS
                .iter()
                .filter(|c| c.ordered || !ordered_only)
                .map(|c| c.name.to_string())
                .collect()
        };
        let manifest = Manifest {
            tsg_id: "1".to_string(),
            exported_at: "2026-12-05T00:00:00Z".to_string(),
            tool_version: "0".to_string(),
            folders: entries,
            skipped_folders: Vec::new(),
            filter: Vec::new(),
            ordered_collections: names(true),
            collections: files.iter().map(|(_, c, _)| c.to_string()).collect(),
            before_discovery: false,
        };
        Snapshot::pulled(
            shown,
            Pulled {
                manifest,
                files,
                ids: Default::default(),
                tree: Default::default(),
            },
        )
    }

    /// `compare` gives data that can be inspected without parsing text.
    #[test]
    fn compare_returns_the_changes_as_data() {
        let a = memory(
            "left",
            vec![json!({"name": "x", "v": 1}), json!({"name": "old"})],
        );
        let b = memory(
            "right",
            vec![json!({"name": "x", "v": 2}), json!({"name": "new"})],
        );
        let report = compare(&a, &b, &[]).unwrap();
        assert_eq!(report.a, ("left".to_string(), "1".to_string()));
        assert_eq!((report.differences(), report.not_compared()), (3, 0));
        assert!(!report.clean());
        let place = Place {
            folder: "Shared".to_string(),
            collection: "tags",
        };
        let key = |name: &str| Key {
            object: ObjectKey::of(&json!({"name": name}), "Shared"),
            content: None,
        };
        assert_eq!(
            report.items,
            [
                Item::Added {
                    place: place.clone(),
                    key: key("new"),
                    value: json!({"name": "new"}),
                    position: None,
                },
                Item::Modified {
                    place: place.clone(),
                    key: key("x"),
                    before: json!({"name": "x", "v": 1}),
                    after: json!({"name": "x", "v": 2}),
                },
                Item::Deleted {
                    place,
                    key: key("old"),
                    value: json!({"name": "old"}),
                    position: None,
                },
            ]
        );
        let same = compare(&a, &a, &[]).unwrap();
        assert!(same.clean());
        assert!(same.items.is_empty());
    }

    /// `render` needs nothing but a `Report`.
    #[test]
    fn render_prints_a_report_built_by_hand() {
        let place = Place {
            folder: "F\u{1b}".to_string(),
            collection: "security-rules",
        };
        let key = Key {
            object: ObjectKey::of(&json!({"name": "r2"}), "F\u{1b}"),
            content: None,
        };
        let report = Report {
            a: ("left".to_string(), "1".to_string()),
            b: ("right".to_string(), "2".to_string()),
            items: vec![
                Item::Added {
                    place: place.clone(),
                    key,
                    value: json!({"name": "r2"}),
                    position: Some(Position {
                        index: 2,
                        of: 2,
                        after: Some("r1".to_string()),
                    }),
                },
                Item::NotCompared {
                    folder: "G".to_string(),
                    collection: None,
                    why: Why::FolderSkipped(Which::B),
                },
            ],
            warnings: Vec::new(),
        };
        assert_eq!(
            render(&report),
            "--- left (tsg 1)\n+++ right (tsg 2)\n\
             A F\\u{1b}/security-rules/r2 [position 2 of 2, after r1]\n\
             ? G: skipped by the export of right (the API listed no collection for it), \
             not compared\n"
        );
        let empty = Report {
            items: Vec::new(),
            ..report
        };
        assert_eq!(
            render(&empty),
            "--- left (tsg 1)\n+++ right (tsg 2)\nno differences\n"
        );
    }

    /// Nameless objects never collide, and stderr is told how they were
    /// matched.
    #[test]
    fn nameless_objects_get_their_own_keys_and_a_warning() {
        let items = vec![json!({"v": 1}), json!({"v": 1}), json!({"v": 2})];
        let a = memory("left", items.clone());
        let b = memory("right", items[1..].to_vec());
        let report = compare(&a, &b, &[]).unwrap();
        assert_eq!(report.items.len(), 1);
        let Item::Deleted { key, value, .. } = &report.items[0] else {
            panic!("{:?}", report.items);
        };
        assert_eq!(key.content, Some(("{\"v\":1}".to_string(), 1)));
        assert_eq!(value, &json!({"v": 1}));
        assert_eq!(
            report.warnings,
            [
                "left: Shared/tags holds 3 object(s) without a name; they are matched by their \
                 whole content, so a changed one is reported as deleted and added",
                "right: Shared/tags holds 2 object(s) without a name; they are matched by their \
                 whole content, so a changed one is reported as deleted and added",
            ]
        );
    }

    /// The copy numbers of identical nameless rules follow the pairing that
    /// keeps the rulebase in sequence, so deleting the first of two copies
    /// is one delete at the top and no change of order.
    #[test]
    fn deleting_the_first_of_two_identical_nameless_rules_is_not_an_order_change() {
        let twin = json!({"action": "allow"});
        let (r, z) = (json!({"name": "r"}), json!({"name": "z"}));
        let a = memory_of(
            "left",
            "security-rules",
            vec![twin.clone(), r.clone(), twin.clone(), z.clone()],
        );
        let b = memory_of("right", "security-rules", vec![r, twin, z]);

        let report = compare(&a, &b, &[]).unwrap();
        assert_eq!(report.items.len(), 1, "{:?}", report.items);
        let Item::Deleted { position, .. } = &report.items[0] else {
            panic!("{:?}", report.items);
        };
        assert_eq!(
            position,
            &Some(Position {
                index: 1,
                of: 4,
                after: None
            })
        );

        let report = compare(&b, &a, &[]).unwrap();
        assert_eq!(report.items.len(), 1, "{:?}", report.items);
        let Item::Added { position, .. } = &report.items[0] else {
            panic!("{:?}", report.items);
        };
        assert_eq!(position.as_ref().map(|p| p.index), Some(1));
    }

    /// A copy that sits elsewhere on the other side is still a move.
    #[test]
    fn an_identical_nameless_rule_that_moved_is_an_order_change() {
        let twin = json!({"action": "allow"});
        let (r, z) = (json!({"name": "r"}), json!({"name": "z"}));
        let a = memory_of(
            "left",
            "security-rules",
            vec![twin.clone(), r.clone(), z.clone()],
        );
        let b = memory_of("right", "security-rules", vec![r, z, twin]);
        let report = compare(&a, &b, &[]).unwrap();
        assert_eq!(report.items.len(), 1, "{:?}", report.items);
        assert!(
            matches!(report.items[0], Item::OrderChanged { .. }),
            "{:?}",
            report.items
        );
    }

    fn two_folder_tenant() -> Tenant {
        Tenant {
            folders: vec![("All", ""), ("Shared", "All")],
            items: vec![
                ("All", "tags", vec![json!({"name": "top", "folder": "All"})]),
                (
                    "Shared",
                    "tags",
                    vec![json!({"name": "prod", "folder": "Shared"})],
                ),
            ],
            refused: Vec::new(),
        }
    }

    /// An export limited with `--folder` records its selection, and a
    /// tenant side reads only those folders when the diff names none.
    #[test]
    fn a_tenant_side_reads_only_the_folders_a_filtered_snapshot_holds() {
        let tenant = two_folder_tenant();
        let base = scratch("filtered");
        let snap = base.join("snap");
        let (mut exporter, _) = tenant.client(&["Shared"]);
        export::export(&mut exporter, "tsg-lab", &snap, &["Shared".to_string()]).unwrap();

        let side = snap.to_str().unwrap();
        for (a, b) in [(side, "tenant:lab"), ("tenant:lab", side)] {
            let (client, t) = tenant.client(&["Shared"]);
            let (result, out) = run_with(a, b, &[], vec![("lab", client)]);
            assert!(result.unwrap(), "{out}");
            assert_eq!(lines(&out).len(), 3, "{out}");
            assert_eq!(lines(&out)[2], "no differences");
            assert_eq!(t.requests().len(), 2 + EXPORT_PATHS.len());
        }
        std::fs::remove_dir_all(base).unwrap();
    }

    /// A snapshot from before folder discovery lists its folders as bare
    /// strings and covered only those, so a tenant side reads no other.
    #[test]
    fn a_tenant_side_reads_only_the_folders_a_snapshot_from_before_discovery_holds() {
        let tenant = two_folder_tenant();
        let base = scratch("before-discovery");
        let snap = base.join("snap");
        let (mut exporter, _) = tenant.client(&["Shared"]);
        export::export(&mut exporter, "tsg-lab", &snap, &["Shared".to_string()]).unwrap();
        let old = "exported_at: \"2026-12-04T00:00:00Z\"\nfolders:\n  - Shared\n\
                   tool_version: \"0.1.0\"\ntsg_id: tsg-lab\n";
        std::fs::write(snap.join("manifest.yaml"), old).unwrap();
        let manifest = snapshot::read_manifest(&snap).unwrap();
        assert!(manifest.before_discovery && manifest.filter.is_empty());

        let side = snap.to_str().unwrap();
        for (a, b) in [(side, "tenant:lab"), ("tenant:lab", side)] {
            let (client, t) = tenant.client(&["Shared"]);
            let (result, out) = run_with(a, b, &[], vec![("lab", client)]);
            assert!(result.unwrap(), "{out}");
            assert_eq!(lines(&out).len(), 3, "{out}");
            assert_eq!(lines(&out)[2], "no differences");
            assert_eq!(t.requests().len(), 2 + EXPORT_PATHS.len());
        }
    }

    /// The folders listing calls the `Shared` folder `Prisma Access`, and
    /// `--folder` takes either name on a tenant side too.
    #[test]
    fn a_tenant_side_accepts_the_listed_name_of_a_folder() {
        let tenant = Tenant {
            folders: vec![("All", ""), ("Prisma Access", "All")],
            items: vec![
                ("All", "tags", vec![json!({"name": "top", "folder": "All"})]),
                (
                    "Shared",
                    "tags",
                    vec![json!({"name": "prod", "folder": "Shared"})],
                ),
            ],
            refused: Vec::new(),
        };
        let base = scratch("listed-name");
        let snap = base.join("snap");
        let (mut exporter, _) = tenant.client(&["All", "Shared"]);
        export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();
        assert_eq!(
            snapshot::read_collection(&snap.join("Shared"), "tags").unwrap(),
            vec![json!({"name": "prod", "folder": "Shared"})]
        );

        let side = snap.to_str().unwrap();
        for only in [&["Prisma Access"][..], &["Shared"][..]] {
            for (a, b) in [(side, "tenant:lab"), ("tenant:lab", side)] {
                let (client, t) = tenant.client(&["Shared"]);
                let (result, out) = run_with(a, b, only, vec![("lab", client)]);
                assert!(result.unwrap(), "{out}");
                assert_eq!(lines(&out)[2..], ["no differences"], "{out}");
                assert_eq!(t.requests().len(), 2 + EXPORT_PATHS.len());
                let asked = &t.requests()[2].url;
                assert!(asked.contains("folder=Shared"), "{asked}");
            }
        }
    }

    /// A tenant side records no `filter`, so a named folder it does not
    /// list is a difference, also when it lists another named folder.
    #[test]
    fn a_named_folder_one_tenant_lacks_is_a_difference_when_it_lists_another_named_one() {
        let lab = two_folder_tenant();
        let prod = Tenant {
            folders: vec![("All", "")],
            items: vec![("All", "tags", vec![json!({"name": "top", "folder": "All"})])],
            refused: Vec::new(),
        };
        let (client_b, t) = prod.client(&["All"]);
        let (result, out) = run_with(
            "tenant:lab",
            "tenant:prod",
            &["All", "Shared"],
            vec![
                ("lab", lab.client(&["All", "Shared"]).0),
                ("prod", client_b),
            ],
        );
        assert!(!result.unwrap());
        assert_eq!(
            lines(&out)[2..],
            ["folder Shared is only in tenant:lab", "D Shared/tags/prod"],
            "{out}"
        );
        assert_eq!(t.requests().len(), 2 + EXPORT_PATHS.len());
    }

    /// A `--folder` given to `diff` decides what a tenant side reads, also
    /// when the other side is a snapshot limited to other folders.
    #[test]
    fn a_named_folder_wins_over_the_scope_of_a_filtered_snapshot() {
        let tenant = two_folder_tenant();
        let base = scratch("filter-and-only");
        let snap = base.join("snap");
        let (mut exporter, _) = tenant.client(&["Shared"]);
        export::export(&mut exporter, "tsg-lab", &snap, &["Shared".to_string()]).unwrap();

        let (client, t) = tenant.client(&["All"]);
        let (result, out) = run_with(
            snap.to_str().unwrap(),
            "tenant:lab",
            &["All"],
            vec![("lab", client)],
        );
        assert!(!result.unwrap(), "{out}");
        let body = &lines(&out)[2..];
        assert_eq!(body.len(), 2, "{out}");
        assert!(body[0].starts_with("? All: not exported to "), "{out}");
        assert!(
            body[1].starts_with("no differences in what was compared; 1 "),
            "{out}"
        );
        assert_eq!(t.requests().len(), 2 + EXPORT_PATHS.len());
        let asked = &t.requests()[2].url;
        assert!(asked.contains("folder=All"), "{asked}");
    }

    /// The manifest an export writes lists its collections, so a collection
    /// file that is lost afterwards fails the diff.
    #[test]
    fn a_collection_file_lost_from_an_export_fails_the_diff() {
        let tenant = two_folder_tenant();
        let base = scratch("lost-file");
        let (mut exporter, _) = tenant.client(&["All", "Shared"]);
        export::export(&mut exporter, "tsg-lab", &base.join("a"), &[]).unwrap();
        let (mut exporter, _) = tenant.client(&["All", "Shared"]);
        export::export(&mut exporter, "tsg-lab", &base.join("b"), &[]).unwrap();
        std::fs::remove_file(base.join("b/Shared/tags.yaml")).unwrap();

        let (a, b) = (base.join("a"), base.join("b"));
        let (result, out) = run_with(a.to_str().unwrap(), b.to_str().unwrap(), &[], Vec::new());
        let e = result.unwrap_err().to_string();
        assert!(
            e.contains("lists the collection tags, but folder Shared has no file"),
            "{e}"
        );
        assert_eq!(out, "");
        std::fs::remove_dir_all(base).unwrap();
    }

    /// `export` refuses a tenant that lists no config folder, and a diff
    /// must not read the same answer as "every folder was deleted".
    #[test]
    fn a_tenant_that_lists_no_config_folder_fails_the_diff() {
        let tenant = two_folder_tenant();
        let base = scratch("empty-listing");
        let snap = base.join("snap");
        let (mut exporter, _) = tenant.client(&["All", "Shared"]);
        export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();

        let empty = Tenant::default();
        let (client, _) = empty.client(&[]);
        let (result, out) = run_with(
            snap.to_str().unwrap(),
            "tenant:lab",
            &[],
            vec![("lab", client)],
        );
        let e = format!("{:#}", result.unwrap_err());
        assert!(e.starts_with("read tenant lab: "), "{e}");
        assert!(e.contains("no container or cloud folder"), "{e}");
        assert_eq!(out, "");
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_tenant_whose_every_folder_is_refused_fails_the_diff() {
        let refused = Tenant {
            folders: vec![("Shared", "")],
            items: Vec::new(),
            refused: EXPORT_PATHS.iter().map(|c| ("Shared", c.name)).collect(),
        };
        let (result, out) = run_with(
            "tenant:lab",
            "tenant:prod",
            &[],
            vec![
                ("lab", refused.client(&["Shared"]).0),
                ("prod", refused.client(&["Shared"]).0),
            ],
        );
        let e = format!("{:#}", result.unwrap_err());
        assert!(e.contains("lists no collection for any"), "{e}");
        assert_eq!(out, "");
    }

    /// A wrong name or secret for the second tenant is reported before the
    /// first tenant is asked for anything.
    #[test]
    fn every_tenant_side_connects_before_the_first_one_is_read() {
        let (client, t) = two_folder_tenant().client(&["All", "Shared"]);
        let mut first = Some(client);
        let mut connect = |name: &str| -> Result<(ScmClient, String)> {
            match name {
                "lab" => Ok((first.take().unwrap(), "tsg-lab".to_string())),
                _ => bail!("tenant `{name}` is not in the config"),
            }
        };
        let mut out = Vec::new();
        let result = run("tenant:lab", "tenant:typo", &[], &mut connect, &mut out);
        let e = result.unwrap_err().to_string();
        assert!(e.contains("`typo` is not in the config"), "{e}");
        assert!(t.requests().is_empty(), "{:?}", t.requests().len());
    }

    struct ClosedPipe;

    impl Write for ClosedPipe {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct FullDisk;

    impl Write for FullDisk {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::StorageFull.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// `diff a b | head -1` closes the pipe early. The comparison still
    /// ran, so the result is the one the report calls for.
    #[test]
    fn a_reader_that_closes_the_pipe_does_not_turn_the_result_into_an_error() {
        let base = scratch("pipe");
        let tenant = two_folder_tenant();
        let (mut exporter, _) = tenant.client(&["All", "Shared"]);
        export::export(&mut exporter, "tsg-lab", &base.join("a"), &[]).unwrap();
        let mut other = tenant.clone();
        other.items.pop();
        let (mut exporter, _) = other.client(&["All", "Shared"]);
        export::export(&mut exporter, "tsg-lab", &base.join("b"), &[]).unwrap();
        let (a, b) = (base.join("a"), base.join("b"));
        let (a, b) = (a.to_str().unwrap(), b.to_str().unwrap());
        let mut connect = |_: &str| -> Result<(ScmClient, String)> { bail!("no tenant") };

        let differ = run(a, b, &[], &mut connect, &mut ClosedPipe);
        assert!(!differ.unwrap());
        let same = run(a, a, &[], &mut connect, &mut ClosedPipe);
        assert!(same.unwrap());
        let failed = run(a, b, &[], &mut connect, &mut FullDisk);
        assert_eq!(failed.unwrap_err().to_string(), "write the diff");
        std::fs::remove_dir_all(base).unwrap();
    }
}
