//! Diff two sides, each a snapshot directory or a live tenant
//! (`tenant:<name>`): per collection and object (added / removed / changed),
//! with a unified diff of the YAML text for changed objects, and a change of
//! order (`O`) for the ordered collections (the rulebases).
//!
//! `compare` computes a `Report` (data) and `render` turns it into text, so
//! nothing is printed until both sides were read without an error. A tenant
//! side is pulled with `export::pull`, the code `export` writes its files
//! from, and is held in memory; no file is written for it.

use crate::client::{self, Collection, ScmClient, EXPORT_PATHS};
use crate::error::{bail, Context, Result};
use crate::export::{self, Pulled, Purpose};
use crate::folders;
use crate::json::{self, Value};
use crate::linediff;
use crate::scope::{self, TenantApi, TenantCollection};
use crate::snapshot::{self, FolderEntry, Manifest, ObjectKey, Shipped, SnippetEntry};
use crate::text::printable;
use crate::yaml;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// Prefix of a side that names a tenant from the config file instead of a
/// snapshot directory. A directory with such a name can be given as
/// `./tenant:x`.
const TENANT_PREFIX: &str = "tenant:";

/// More collections than this that one side's snippets lack get one `?`
/// line together.
const MANY_COLLECTIONS: usize = 3;

/// Unchanged lines printed around each change in a unified diff.
const CONTEXT_LINES: usize = 2;

/// Gives a connected client and the `tsg_id` for a tenant name. `main` loads
/// the config file inside it, so a diff of two directories needs no config.
pub type Connect<'a> = dyn FnMut(&str) -> Result<(ScmClient, String)> + 'a;

/// Diffs the folders named in `only`, or every folder either side lists when
/// `only` is empty, and writes the report to `out`. Returns true when the
/// two sides were compared in full and no difference was found. Warnings go
/// to stderr.
#[cfg(test)]
pub fn run(
    a: &str,
    b: &str,
    only: &[String],
    connect: &mut Connect,
    out: &mut dyn Write,
) -> Result<bool> {
    run_in(a, b, only, &[], &[], connect, out)
}

/// What `--folder`, `--no-children`, `--collection`, and `--snippet` limit
/// a diff to.
#[derive(Clone, Copy, Default)]
pub struct Limits<'a> {
    pub folders: &'a [String],
    /// Compare exactly the named folders and not the folders below them.
    pub exact: bool,
    pub collections: &'a [String],
    pub snippets: &'a [String],
    /// Read a tenant side without what SCM ships with, when every snapshot
    /// directory of the diff left that content out too (the default of the
    /// command; `--with-predefined` clears it). A snapshot that holds
    /// predefined content is always compared with a tenant read in full.
    pub leave_out_predefined: bool,
}

/// As `run`, with the comparison limited to the collections `collections`
/// names (`--collection`) when it is not empty, and to the snippets
/// `snippets` names (`--snippet`) and the folders of `only` when that is not
/// empty.
#[cfg(test)]
pub fn run_in(
    a: &str,
    b: &str,
    only: &[String],
    collections: &[String],
    only_snippets: &[String],
    connect: &mut Connect,
    out: &mut dyn Write,
) -> Result<bool> {
    let limits = Limits {
        folders: only,
        exact: false,
        collections,
        snippets: only_snippets,
        leave_out_predefined: false,
    };
    run_limited(a, b, limits, connect, out)
}

/// As `run_in`. Unless `limits.exact` is set, a named folder brings every
/// folder below it: in the tree of a tenant side, and in the folder
/// definitions of a snapshot side that holds them. When no side says which
/// folder is below which, one note on stderr says so and the named folders
/// alone are compared.
#[cfg(test)]
pub fn run_limited(
    a: &str,
    b: &str,
    limits: Limits,
    connect: &mut Connect,
    out: &mut dyn Write,
) -> Result<bool> {
    run_listing(a, b, limits, connect, out, true)
}

/// As `run_limited`, with every `?` and `=` line printed when `all` is set
/// (`-v`) and only the differences and a count of the rest otherwise.
pub fn run_listing(
    a: &str,
    b: &str,
    limits: Limits,
    connect: &mut Connect,
    out: &mut dyn Write,
    all: bool,
) -> Result<bool> {
    let (only, collections, only_snippets) = (limits.folders, limits.collections, limits.snippets);
    let named = match collections {
        [] => None,
        names => Some(client::select_collections(names).map_err(crate::error::Error::msg)?),
    };
    if let (false, Some(named)) = (only_snippets.is_empty(), &named) {
        if client::snippet_collections(named).is_empty() {
            bail!("{NO_SNIPPET_COLLECTION}");
        }
    }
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
    // `--tenant-api` reaches a tenant side through its client; the snapshot
    // sides drop the other APIs the same way.
    let tenant_apis: Vec<String> = clients
        .iter()
        .flatten()
        .flat_map(|(_, (client, _))| client.tenant_apis().iter().cloned())
        .collect();
    for side in sides.iter_mut() {
        if let Some(snapshot) = side.take() {
            *side = Some(snapshot.with_tenant_apis(&tenant_apis));
        }
    }
    let scope = match only {
        [] if clients.iter().any(Option::is_some) && only_snippets.is_empty() => {
            sides.iter().flatten().find_map(Snapshot::limited_to)
        }
        _ => None,
    };
    // A snapshot whose filter took the folders below along covers those
    // subtrees, so the tenant side reads them too, also a folder added
    // there since.
    let scope_children = scope.is_some()
        && sides
            .iter()
            .flatten()
            .find(|s| s.limited_to().is_some())
            .is_some_and(|s| s.filter_children);
    // A tenant side reads the snippets that were named, or else the ones a
    // snapshot on the other side is limited to.
    let limited: Vec<String> = match only_snippets {
        [] => {
            let held = sides.iter().flatten();
            held.flat_map(|s| s.manifest.snippet_filter.iter().cloned())
                .collect()
        }
        named => named.to_vec(),
    };
    let alone = sides.iter().flatten().find(|s| s.snippets_alone());
    if let (Some(side), [], []) = (alone, only_snippets, only) {
        let names: Vec<String> = limited.iter().map(|n| printable(n)).collect();
        match clients.iter().any(Option::is_some) {
            true => eprintln!(
                "note: {} holds only the snippet(s) {}, so nothing else is read from the tenant",
                side.shown,
                names.join(", ")
            ),
            false => eprintln!(
                "note: {} holds only the snippet(s) {}, so only those snippets and their \
                 definitions are compared, and no folder or other tenant-level config",
                side.shown,
                names.join(", ")
            ),
        }
    }
    if let Some((shown, folders)) = &scope {
        let names: Vec<String> = folders.iter().map(|f| printable(f)).collect();
        match scope_children {
            true => eprintln!(
                "note: {shown} holds only {} and the folders below them, so no other folder is \
                 read from the tenant",
                names.join(", ")
            ),
            false => eprintln!(
                "note: {shown} holds only {}, so no other folder is read from the tenant",
                names.join(", ")
            ),
        }
    }
    // The folders below the named ones, as far as the snapshot sides say:
    // a tenant side is asked for them by name, and adds the folders its
    // own tree has below any of them.
    let with_children = !only.is_empty() && !limits.exact;
    let mut asked: Vec<String> = only.to_vec();
    if with_children {
        let held: Vec<&Snapshot> = sides.iter().flatten().collect();
        for name in children_of(&held, only)? {
            if !asked.contains(&name) {
                asked.push(name);
            }
        }
    }
    let wanted = scope
        .as_ref()
        .map_or(asked.as_slice(), |(_, folders)| folders);
    // A tenant side reads the collections that were named, or else the ones
    // a snapshot on the other side holds, so an older snapshot is compared
    // without reading what it never had.
    let held = sides.iter().flatten().next().map(Snapshot::collections);
    let to_read: Vec<&'static Collection> = match (&named, held) {
        (Some(named), _) => named.clone(),
        (None, Some(held)) => {
            if client::default_collections().any(|c| !held.contains(&c.name))
                && clients.iter().any(Option::is_some)
            {
                eprintln!(
                    "note: the snapshot holds {} of the {} collections, so no other \
                     collection is read from the tenant",
                    held.len(),
                    client::default_collections().count()
                );
            }
            client::all_collections()
                .filter(|c| held.contains(&c.name))
                .collect()
        }
        (None, None) => client::default_collections().collect(),
    };
    // Tenant-level config is in no collection, so it is read unless the
    // comparison is limited to fewer collections than the default set. A
    // snapshot that holds fewer collections does not limit it: an older
    // snapshot can still hold tenant-level files.
    // A snippet is read for the collections the snapshot's snippets hold.
    let snippets = match &named {
        Some(_) => None,
        None => sides
            .iter()
            .flatten()
            .find(|s| s.manifest.snippets.is_some())
            .map(Snapshot::snippet_collections),
    };
    if let (Some(held), true) = (&snippets, clients.iter().any(Option::is_some)) {
        let usual = client::snippet_collections(&to_read).len();
        if held.len() < usual {
            eprintln!(
                "note: the snippets of the snapshot hold {} of the {usual} collections, so no \
                 other collection is read from the tenant's snippets",
                held.len()
            );
        }
    }
    let mut parents = BTreeMap::new();
    for side in sides.iter().flatten() {
        if side.manifest.converted_from.is_some() {
            parents.extend(side.defined_parents()?);
        }
    }
    let reading = export::Wanted {
        tenant_level: named.as_deref().is_none_or(client::covers_default),
        collections: to_read,
        snippets,
        tenant_with_folders: sides.iter().flatten().any(Snapshot::limited_with_tenant),
        only_snippets: Vec::new(),
        // A converted snapshot names folders the tenant may lack; the
        // first folder above each that the tenant has is read too, because
        // its listing shows what a folder above provides there.
        parents: parents.clone(),
        // The folders a snapshot is limited to are read as they are named,
        // unless its filter took the folders below along.
        exact_folders: !with_children && !scope_children,
        // A tenant side follows the snapshot it is compared with.
        predefined: !limits.leave_out_predefined
            || sides
                .iter()
                .flatten()
                .any(|s| s.manifest.without_predefined.is_none()),
    }
    .with_snippets(&limited);
    // A tenant side keeps the stored secrets when the snapshot it is
    // compared with holds them, so a changed secret is a difference.
    let keep_secrets = sides.iter().flatten().all(Snapshot::keeps_secrets);
    for ((slot, client), arg) in sides.iter_mut().zip(clients).zip([a, b]) {
        if let Some((name, (client, tsg_id))) = client {
            let mut client = client.with_stored_secrets(keep_secrets);
            let pulled = export::pull(&mut client, &tsg_id, wanted, &reading, Purpose::Diff)
                .with_context(|| format!("read tenant {}", printable(name)))?;
            let side = Snapshot::pulled(arg, pulled);
            let read_above = above_read(&side, wanted, &parents);
            *slot = Some(
                side.asked_for_folders(!wanted.is_empty())
                    .with_lookup_only(read_above),
            );
        }
    }
    let [Some(a), Some(b)] = sides else {
        unreachable!("both sides were opened above");
    };
    let a = a.covered_by(&b)?;
    let b = b.covered_by(&a)?;
    let (a_keeps, b_keeps) = (a.keeps_secrets(), b.keeps_secrets());
    if a_keeps != b_keeps {
        let (with, without) = match a_keeps {
            true => (&a.shown, &b.shown),
            false => (&b.shown, &a.shown),
        };
        eprintln!(
            "note: {with} holds stored secrets and {without} does not, so \
             secrets are not compared"
        );
    }
    let (mut a, mut b) = (a.secrets_as(b_keeps), b.secrets_as(a_keeps));
    // Each tenant encrypts under a key of its own (seen live), so the
    // stored secrets of two tenants differ whether the secrets do or not.
    let converted = [&a, &b].iter().any(|s| s.manifest.converted_from.is_some());
    if a_keeps && b_keeps && !converted && a.manifest.tsg_id != b.manifest.tsg_id {
        eprintln!(
            "note: {} and {} are of two different tenants, each of which stores its secrets \
             in a form of its own, so stored secrets are not compared",
            a.shown, b.shown
        );
        let foreign = || {
            std::sync::Arc::new(MissingSecrets {
                foreign: true,
                ..Default::default()
            })
        };
        (a, b) = (
            a.with_missing_secrets(foreign()),
            b.with_missing_secrets(foreign()),
        );
    }
    let (a_holds, b_holds) = (a.holds_tenant_secrets(), b.holds_tenant_secrets());
    let (a, b) = (a.tenant_secrets_as(b_holds), b.tenant_secrets_as(a_holds));
    let compared = match with_children {
        true => {
            let (compared, notes) = with_folders_below(&a, &b, only)?;
            for note in notes {
                eprintln!("note: {note}");
            }
            compared
        }
        false => only.to_vec(),
    };
    let report = compare_with(&a, &b, &compared, only_snippets, named.as_deref())?;
    for w in &report.warnings {
        eprintln!("warning: {w}");
    }
    // A reader that stops early (`| head`) does not change what was found.
    match out.write_all(render_listing(&report, all).as_bytes()) {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => {
            return Err(e).context("write the diff")
        }
        _ => {}
    }
    Ok(report.clean())
}

/// The folders a tenant side holds only because the pull went up from a
/// named folder it lacks, by `parents`, to the first folder it has.
fn above_read(
    side: &Snapshot,
    wanted: &[String],
    parents: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for name in wanted {
        let (mut at, mut steps) = (name.as_str(), 0);
        while side.manifest.folder(at).is_none() && steps <= parents.len() {
            match parents.get(at) {
                Some(parent) => (at, steps) = (parent.as_str(), steps + 1),
                None => break,
            }
        }
        if steps > 0 && side.manifest.folder(at).is_some() && !wanted.iter().any(|w| w == at) {
            found.insert(at.to_string());
        }
    }
    found
}

/// `name` as the manifests of `sides` call the folder: the config name of
/// a folder that one of them lists under `name` (`Prisma Access`).
fn config_name(sides: &[&Snapshot], name: &str) -> String {
    let entries = sides.iter().flat_map(|s| &s.manifest.folders);
    let listed = entries.clone().any(|e| e.name == name);
    let by_listed_name = entries
        .filter(|_| !listed)
        .find(|e| e.listed_as.as_deref() == Some(name));
    by_listed_name.map_or(name, |e| &e.name).to_string()
}

/// The folders below the folders `named`, by every tree the sides offer,
/// sorted by name.
fn children_of(sides: &[&Snapshot], named: &[String]) -> Result<BTreeSet<String>> {
    let named: Vec<String> = named.iter().map(|n| config_name(sides, n)).collect();
    let mut below = BTreeSet::new();
    for side in sides {
        if let Some(tree) = side.folder_tree()? {
            below.extend(tree.below(&named));
        }
    }
    Ok(below)
}

/// The folders `--folder` named and, after them, every folder below one of
/// them that a side lists. A folder below that no side lists (one the API
/// refused on both sides, or one a limited snapshot left out) has nothing
/// to compare and gets no line, as in a diff of every folder. When neither
/// side says which folder is below which, a note says that only the named
/// folders are compared. Returns the folders and the notes for stderr.
fn with_folders_below(
    a: &Snapshot,
    b: &Snapshot,
    named: &[String],
) -> Result<(Vec<String>, Vec<String>)> {
    let sides = [a, b];
    let trees = [a.folder_tree()?, b.folder_tree()?];
    let mut notes = Vec::new();
    if trees.iter().all(Option::is_none) {
        let note = "neither side records which folder is below which (a snapshot holds that \
                    only when it was exported without --folder), so only the named folders are \
                    compared and not the folders below them; name those with --folder too";
        notes.push(note.to_string());
        return Ok((named.to_vec(), notes));
    }
    let mut compared = named.to_vec();
    for name in children_of(&sides, named)? {
        let listed = |s: &&Snapshot| s.manifest.folder(&name).is_some();
        if compared.contains(&name) || !sides.iter().any(listed) {
            continue;
        }
        // A tenant side read the folders below the named ones in its own
        // tree. A folder it has somewhere else was not read, so nothing
        // can be said about it.
        let unread = sides.iter().zip(&trees).find(|(side, tree)| {
            side.asked_folders
                && !listed(side)
                && !side.manifest.skipped_folders.contains(&name)
                && tree.as_ref().is_some_and(|t| t.holds(&name))
        });
        if let Some((side, _)) = unread {
            notes.push(format!(
                "folder `{}` is below a named folder on the other side and somewhere \
                 else in {}, where it was not read; it is not compared. Name it with --folder \
                 to compare it",
                printable(&name),
                side.shown
            ));
            continue;
        }
        compared.push(name);
    }
    Ok((compared, notes))
}

/// What a side holds for one collection of a tenant-level API.
enum TenantHave {
    Items(Vec<Value>),
    /// The manifest has no `tenant` key: an older snapshot, or an export
    /// limited with `--folder`.
    NoTenantData,
    /// The manifest has tenant-level data, but none of this API.
    ApiNotExported,
    Not(NoData),
}

/// The rules of one snippet, per rule collection.
pub type SnippetRules = Vec<(&'static Collection, Vec<Value>)>;

/// `SnippetRules` with each list as its side keeps it.
type SharedRules = Vec<(&'static Collection, SharedItems)>;

/// What a side holds for the rules of one snippet.
enum SnippetState {
    Held(SharedRules),
    /// The export recorded it under `skipped_snippets`.
    Skipped,
    /// The manifest does not name the snippet.
    Absent,
}

/// Why a side has no entry for a folder the other side lists.
enum Absent {
    /// The export recorded it under `skipped_folders`.
    Skipped,
    /// The export was limited with `--folder` to other folders.
    NotSelected,
    /// The export was limited with `--snippet` and holds no folder.
    SnippetsAlone,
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
    /// The collection is bound to other folders (`Collection::bound_to`).
    /// Such a place is not compared and gets no line.
    Unserved,
    /// The collection is bound to folders and this folder was renamed, so
    /// it no longer is the one an export read the collection for. The
    /// place is not compared. The flag says whether the side holds an
    /// object of the collection that is left out this way.
    Moved(bool),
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

/// The kind of place config lives in (see `scope.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    Folder,
    Snippet,
    /// A tenant-level API; the place's `folder` holds the API's name.
    Tenant,
}

/// A collection of a folder, the rules of a snippet, or a collection of a
/// tenant-level API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// The folder's name, the snippet's, or the tenant-level API's.
    pub folder: String,
    pub collection: &'static str,
    pub scope: Scope,
}

impl Place {
    /// The folder an object of this place counts as defined in when it
    /// names none. A snippet's rules and tenant-level objects name no
    /// folder.
    pub fn listed(&self) -> &str {
        match self.scope {
            Scope::Folder => &self.folder,
            Scope::Snippet | Scope::Tenant => "",
        }
    }

    /// The folder name, `snippet <name>`, or `tenant <api>`, escaped.
    pub fn shown(&self) -> String {
        match self.scope {
            Scope::Folder => printable(&self.folder),
            Scope::Snippet => format!("snippet {}", printable(&self.folder)),
            Scope::Tenant => tenant_subject(&self.folder, None),
        }
    }

    /// The tenant-level collection this place is, if it is one.
    pub fn tenant_collection(&self) -> Option<&'static TenantCollection> {
        match self.scope {
            Scope::Tenant => scope::api(&self.folder)?.collection(self.collection),
            _ => None,
        }
    }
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
    /// The side holds snippets and no folder (an export limited with
    /// `--snippet` alone).
    FolderInNoSnippetExport(Which),
    FolderBeforeDiscovery(Which),
    Collection(NoData, Which),
    /// The side does not record rule order; `None` when neither does.
    OrderNotRecorded(Option<Which>),
    /// The side was written before snippet rules were exported.
    SnippetsNotExported(Which),
    /// The side was converted from a Panorama config, which holds no
    /// snippet.
    SnippetsNotConverted(Which),
    /// The side holds no snippet data because its `--collection` selection
    /// named no rulebase at a time when only the rules of a snippet were
    /// exported.
    SnippetsNotSelected(Which),
    /// The side holds snippet rules, but not of this snippet: its export
    /// did not read it, because it is attached to no folder that export
    /// covered.
    SnippetNotHeld(Which),
    /// The side's export recorded the snippet under `skipped_snippets`.
    SnippetSkipped(Which),
    /// The side was limited with `--snippet` to other snippets.
    SnippetNotSelected(Which),
    /// A snippet that was named with `--snippet` and that neither side
    /// holds.
    SnippetOnNeitherSide,
    /// The side holds snippet rules, but none of this rule collection: it
    /// was written before item 18, or its export did not read that
    /// rulebase.
    SnippetCollectionNotExported(Which),
    /// As `SnippetCollectionNotExported`, for more collections than get a
    /// line each: how many the side lacks, and how many the other holds.
    SnippetCollectionsNotExported(Which, usize, usize),
    /// The side holds no tenant-level config at all: it was written before
    /// that was exported, or by an export limited with `--folder`.
    TenantNotExported(Which),
    /// The side holds tenant-level config, but its export did not know
    /// this API.
    TenantApiNotExported(Which),
    /// The side was written by a version whose exports held only a part of
    /// each object of this collection (`TenantCollection::whole_since`).
    TenantOlderForm(Which),
    /// The side holds files of a tenant-level API that this version does
    /// not know, so they are not read.
    TenantApiUnknown(Which),
    /// The side holds the folder under another name (`--map-folder`), and
    /// the collection exists only in the folders named here, so it is not
    /// carried to another folder.
    FolderRenamed(Which, &'static [&'static str]),
    /// The side was converted from another source (`convert`) and holds
    /// only what it converted, so the objects only the other side holds
    /// here are not compared: how many there are.
    OnlyInOther(Which, usize),
}

/// Why content is in an `Item::ShippedOnOneSide`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OneSided {
    /// `holder` holds the tenant-level object as its own, and the other
    /// side left it out or holds it locked (or locks its parent).
    Locked { holder: Which },
    /// `side` left out predefined content and does not record which
    /// objects of the collection (`why`), so the `count` objects only the
    /// other side holds are not compared.
    Unrecorded {
        side: Which,
        count: usize,
        why: String,
    },
    /// `holder` holds the snippet, or copies of its objects in folders, as
    /// a custom snippet, and the other side counts it as predefined or
    /// read-only.
    Snippet { holder: Which },
    /// `side` did not read the collection for the parent object `parent`,
    /// whose listing was refused, so the `count` objects the other side
    /// holds below that parent are not compared.
    ParentUnread {
        side: Which,
        parent: String,
        count: usize,
    },
    /// `side` did not read `collections` for the object `parent` of the
    /// collection `of` of `api`, which it holds and the other side does not, so
    /// what belongs to that object there is not in `side`.
    ParentOnlyUnread {
        side: Which,
        api: &'static str,
        of: &'static str,
        parent: String,
        collections: Vec<&'static str>,
    },
    /// `side` holds the id of an object of `collection` where the other
    /// side names an object below a parent that `side` did not read
    /// `collection` for, so the difference says nothing about the object.
    NamesUnread {
        side: Which,
        collection: &'static str,
    },
    /// Only `side` holds the object, and it holds the id of an object of
    /// `collection` where a name belongs, because `side` did not read
    /// `collection` for every parent. It is no object to write or delete.
    OnlyNamesUnread {
        side: Which,
        collection: &'static str,
        /// The API, the collection, and the key of the object itself.
        api: &'static str,
        of: &'static str,
        key: String,
    },
}

/// The error for `--snippet` next to a `--collection` selection of which a
/// snippet holds nothing.
pub const NO_SNIPPET_COLLECTION: &str =
    "--snippet was given, and none of the collections named with --collection exists in a \
     snippet, so there is nothing to compare or plan";

/// What a `?` line says about a selected collection neither side holds.
pub const NOT_HELD: &str = "neither side holds this collection, not compared";

/// An object a provided rule names that the other side holds otherwise:
/// its collection on the converted side, its name, and the collection the
/// other side holds the name in (another one for a partner clash).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct OtherObject {
    pub collection: &'static str,
    pub name: String,
    pub held_in: &'static str,
}

impl OtherObject {
    /// The other side holds the name in the partner collection, which
    /// `--use-inherited` does not accept.
    pub fn partner(&self) -> bool {
        self.collection != self.held_in
    }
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
    /// A collection that `--collection` names and neither side holds.
    NotHeld {
        collection: &'static str,
    },
    /// A collection that `--collection` names and that is bound to folders
    /// of which none is compared.
    NotServed {
        collection: &'static str,
    },
    /// The rules of one snippet, or of every snippet when `snippet` is
    /// `None`.
    SnippetNotCompared {
        snippet: Option<String>,
        /// One rule collection of the snippets, or `None` for all of them.
        collection: Option<&'static str>,
        why: Why,
    },
    /// A tenant-level API, or one collection of it.
    TenantNotCompared {
        api: String,
        collection: Option<&'static str>,
        why: Why,
    },
    /// `side` left out what SCM ships with and the other side holds it, so
    /// that content is not compared: how many objects of predefined
    /// snippets in folder listings, how many predefined snippets, and how
    /// many locked tenant-level objects the other side holds in the scope
    /// of the comparison.
    PredefinedNotCompared {
        side: Which,
        folder_objects: usize,
        snippets: usize,
        tenant_objects: usize,
    },
    /// Content that one side counts as shipped and the other side holds as
    /// its own, or that a side does not record leaving out, so it is not
    /// compared. `subject` is what the line names (`tenant <api>/<c>/<key>`,
    /// `tenant <api>/<c>`, or `snippet <name>`), already escaped.
    ShippedOnOneSide {
        subject: String,
        why: OneSided,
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
    /// An object that only a converted side holds in a folder, while the
    /// other side lists an object of that name there (or, for a folder it
    /// lacks, in the nearest folder above that it has) that is defined in
    /// a folder above or in a snippet. `by` is that object, and
    /// `by_collection` its collection: the place's own, or one that shares
    /// its names (`client::SHARED_NAMES`). `same` is true when the two are
    /// equal as a write sends them, which is no difference.
    Provided {
        place: Place,
        key: Key,
        value: Value,
        by: Value,
        by_collection: &'static str,
        side: Which,
        same: bool,
        /// `by` is an object of a predefined or read-only snippet.
        locked: bool,
        /// For other content: the labels of the converted side's objects
        /// that name this one, which an import holds back with it.
        named_by: Vec<String>,
        /// For a settings object: the other objects the folder lists from
        /// above next to `by`.
        also: Vec<Value>,
        /// For a rule the other side holds with the same content (`same`
        /// is then false all the same): the objects it names that the
        /// other side provides with other content or in the partner
        /// collection, so the
        /// other side's rule does not mean what the converted one means.
        /// Empty for a rule that is only below such a rule in its folder.
        /// An import takes such a rule as provided only when the tenant's
        /// objects are accepted (`--use-inherited`).
        names_other: Option<Vec<OtherObject>>,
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
        self.items.len() - self.not_compared() - self.provided()
    }

    /// The objects of a converted side that a folder above provides with
    /// the same content.
    pub fn provided(&self) -> usize {
        let same = |i: &&Item| matches!(i, Item::Provided { same: true, .. });
        self.items.iter().filter(same).count()
    }

    pub fn not_compared(&self) -> usize {
        self.items
            .iter()
            .filter(|i| {
                matches!(
                    i,
                    Item::NotCompared { .. }
                        | Item::NotHeld { .. }
                        | Item::NotServed { .. }
                        | Item::SnippetNotCompared { .. }
                        | Item::TenantNotCompared { .. }
                        | Item::PredefinedNotCompared { .. }
                        | Item::ShippedOnOneSide { .. }
                )
            })
            .count()
    }

    /// True when everything was compared and nothing differs.
    pub fn clean(&self) -> bool {
        self.differences() == 0 && self.not_compared() == 0
    }
}

mod compare;
mod provided;
mod render;
#[path = "snapshot.rs"]
mod side;

pub use compare::*;

/// True when `compare_selected` with no folder selection compares the
/// tenant level of `a` and `b` as a whole: every collection is in scope
/// (`whole`) and neither `snippets` nor a side of snippets alone limits
/// the comparison to snippets.
pub(crate) fn compares_tenant_level(
    a: &Snapshot,
    b: &Snapshot,
    snippets: &[String],
    whole: bool,
) -> bool {
    whole && snippets.is_empty() && !a.snippets_alone() && !b.snippets_alone()
}

/// True when a comparison takes the objects `a` and `b` of `place` for
/// different ones. An import asks this for a pair that was handed on for
/// a secret of the file of missing secrets alone.
pub(crate) fn seen_to_differ(place: &Place, a: &Value, b: &Value) -> bool {
    compare::differ(place, a, b)
}
pub use provided::*;
pub use render::*;
pub use side::*;

#[cfg(test)]
mod revrf;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod rev35;

/// What the server adds on its own to an object is no difference.
#[cfg(test)]
mod same_object;

/// Review of the comparison of server-added values (release review 5).
#[cfg(test)]
mod rev5b;

/// Mutation review of item 52 (stored secrets): the print sites of a
/// provided object.
#[cfg(test)]
mod rev52_mut;

/// Mutation review of item 59 (texts the API lists at a secret field): the
/// pairwise comparison of the secret places in `differ`.
#[cfg(test)]
mod rev59_mut;
