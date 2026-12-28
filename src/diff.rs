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
    let (a, b) = (a.secrets_as(b_keeps), b.secrets_as(a_keeps));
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

/// One side of a diff: a manifest and the collections it describes.
pub struct Snapshot {
    shown: String,
    manifest: Manifest,
    source: Source,
    /// The folders `renamed` gave another name, each with the name it had
    /// when the side was read. A collection that is bound to named folders
    /// is not compared in them: the folder it belongs to is the one the
    /// export read. A folder that a later rename gives its first name
    /// again is not in the map.
    renamed: BTreeMap<String, String>,
    /// True for a tenant side that was read for named folders. Such a side
    /// can hold no folder, when the tenant lists none of them, and is still
    /// no side of snippets alone: a folder it lacks is not in the tenant.
    asked_folders: bool,
    /// Which folder is below which in the tenant this side was read from.
    /// A snapshot directory has no such tree of its own (`folder_tree`).
    tree: Option<folders::Tree>,
    /// What this side recorded of the tenant-level objects it left out as
    /// predefined content, by API (`snapshot::LEFT_OUT_FILE`). An API it
    /// has no entry for left nothing out: a side that holds predefined
    /// content, or a tenant read into memory, which keeps its listings
    /// whole.
    left_out: BTreeMap<String, Recorded>,
    /// Folders a tenant side read only to see what they list for a folder
    /// it lacks (`Wanted::parents`); they are not compared.
    lookup_only: BTreeSet<String>,
    /// True for a snapshot whose `filter` took the folders below it along
    /// (`snapshot::FILTER_CHILDREN`).
    filter_children: bool,
    /// For such a snapshot, the folders below its `filter` by the tree of
    /// the other side (`covered_by`): a folder of these that it lacks was in
    /// its scope, so it is not in its tenant, and not merely not exported.
    covered_below: BTreeSet<String>,
    /// The collections a tenant side was found not to serve at all.
    unserved: BTreeSet<&'static str>,
    /// For a tenant side read for an import, the items scoped to a device
    /// that the folder listings held (`Pulled::device_scoped`). No
    /// comparison sees them; the import's delete check does.
    device_scoped: Vec<crate::export::DeviceScoped>,
    /// Whether the items of this side are handed out with the placeholder
    /// at every secret path, whatever the files or the pull hold. Off only
    /// for a side that keeps stored secrets (`Manifest::secrets_kept`)
    /// while the side it is compared with keeps them too
    /// (`secrets_as`).
    hide_secrets: bool,
    /// True when this side hands out its tenant-level items with the
    /// placeholder at their secret paths: unless its manifest has
    /// `tenant_secrets` and the side it is compared with has too.
    hide_tenant: bool,
    /// For an import: this side hands out the tenant-level secrets the API
    /// listed as text in the plain form (`snapshot::listed_form`), because
    /// both sides hold them.
    send_tenant: bool,
    /// For an import: how this side hands out the secrets no request can
    /// carry as the snapshot holds them (`MissingSecrets`).
    missing: Option<std::sync::Arc<MissingSecrets>>,
    /// The directory this side was opened from, also after a rename of
    /// its folders put its files into memory.
    root: Option<PathBuf>,
}

/// The secrets of a snapshot that a tenant does not take as the snapshot
/// holds them: the stored form of another tenant (seen live on
/// 2026-12-24: a tenant stores another tenant's `-AQ==` text as the
/// literal secret, or refuses it for its length), and a secret a
/// conversion could not read. Such a secret is handed out as the value
/// the user wrote into `missing-secrets.yaml` for its place, in the plain
/// form, or as the placeholder, which keeps its object from being written.
#[derive(Debug, Default)]
pub struct MissingSecrets {
    /// The values of the file, by place.
    pub values: BTreeMap<String, String>,
    /// True when the stored form is another tenant's.
    pub foreign: bool,
    /// True for the snapshot side, whose places are recorded.
    pub records: bool,
    /// The places that have no value in the file, each with the label
    /// of its object as a plan shows it.
    pub lacking: std::sync::Mutex<BTreeMap<String, String>>,
    /// The places that got their value from the file, with the label.
    pub filled: std::sync::Mutex<BTreeMap<String, String>>,
    /// The certificates that got their private key from a file in this
    /// run, by container and name: the plan is made again with them, so
    /// that what uses such a certificate is written in the same run.
    pub(crate) keyed: std::sync::Mutex<BTreeSet<(String, String)>>,
}

impl MissingSecrets {
    /// Records that the certificate `name` of `container` got its private
    /// key from a file in this run.
    pub fn key_from_file(&self, container: &str, name: &str) {
        let mut keyed = self.keyed.lock().unwrap_or_else(|e| e.into_inner());
        keyed.insert((container.to_string(), name.to_string()));
    }

    /// The certificates that got their key from a file, by container and
    /// name.
    pub fn keys_from_files(&self) -> BTreeSet<(String, String)> {
        self.keyed.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// The keys of the tenant-level objects of one API a side left out, by
/// collection, or why they are not known: a snapshot whose `left_out.yaml`
/// is missing or unreadable, such as one written by the first version of
/// item 32. A comparison then compares no object of that API that only
/// the other side holds.
#[derive(Debug, Clone)]
enum Recorded {
    Known(BTreeMap<String, BTreeSet<String>>),
    Unknown(String),
}

enum Source {
    /// A snapshot directory; collection files are read when asked for.
    Dir(PathBuf),
    /// Collections by folder directory name and collection name.
    Memory(BTreeMap<(String, String), Vec<Value>>),
}

impl Snapshot {
    /// Reads the manifest of a snapshot directory and checks that every
    /// folder it lists has its directory. A folder that holds no file,
    /// because none of the exported collections is served for it, needs
    /// none.
    pub fn open(root: &Path) -> Result<Self> {
        let (manifest, filter_children) = snapshot::read_manifest_marked(root)?;
        let shown = printable(&root.display().to_string());
        for folder in &manifest.folders {
            // `real_dir` runs for every place, so a linked directory is
            // refused also where no file is listed in it.
            let present = snapshot::real_dir(root, &folder.dir)?;
            if manifest.expects_files_in(folder) && !present {
                bail!(
                    "{shown}: manifest.yaml lists folder {}, but the snapshot has no directory \
                     {} for it; the snapshot is incomplete, so export it again",
                    printable(&folder.name),
                    printable(&folder.dir)
                );
            }
        }
        let listed = |rel: &str| manifest.files.is_none() || manifest.lists_files_in(rel);
        for snippet in manifest.snippets.iter().flat_map(|s| &s.exported) {
            let rel = snapshot::snippet_dir(&snippet.dir);
            let present = snapshot::real_dir(root, &rel)?;
            if listed(&rel) && !present {
                bail!(
                    "{shown}: manifest.yaml lists the snippet {}, but the snapshot has no \
                     directory {} for it; the snapshot is incomplete, so export it again",
                    printable(&snippet.name),
                    printable(&snapshot::snippet_dir(&snippet.dir))
                );
            }
        }
        for entry in manifest.tenant.iter().flatten().filter(|t| t.has_dir()) {
            let rel = snapshot::tenant_dir(&entry.api);
            let present = snapshot::real_dir(root, &rel)?;
            if listed(&rel) && !present {
                bail!(
                    "{shown}: manifest.yaml lists tenant-level config of {}, but the snapshot has \
                     no directory {} for it; the snapshot is incomplete, so export it again",
                    printable(&entry.api),
                    printable(&snapshot::tenant_dir(&entry.api))
                );
            }
        }
        let mut left_out = BTreeMap::new();
        let entries = manifest.tenant.iter().flatten().filter(|t| t.has_dir());
        for entry in entries.filter(|_| manifest.without_predefined.is_some()) {
            let dir = snapshot::tenant_dir(&entry.api);
            let recorded = match snapshot::read_left_out(&root.join(&dir)) {
                Ok(Some(keys)) => Recorded::Known(keys),
                Ok(None) => Recorded::Unknown(format!(
                    "it has no file {}/{}.yaml",
                    printable(&dir),
                    snapshot::LEFT_OUT_FILE
                )),
                Err(e) => Recorded::Unknown(format!("{e:#}")),
            };
            left_out.insert(entry.api.clone(), recorded);
        }
        let manifest_keeps = manifest.secrets_kept;
        let tenant_held = manifest.tenant_secrets;
        Ok(Snapshot {
            shown,
            manifest,
            source: Source::Dir(root.to_path_buf()),
            renamed: BTreeMap::new(),
            asked_folders: false,
            lookup_only: BTreeSet::new(),
            tree: None,
            left_out,
            hide_secrets: !manifest_keeps,
            hide_tenant: !tenant_held,
            send_tenant: false,
            missing: None,
            root: None,
            filter_children,
            unserved: BTreeSet::new(),
            covered_below: BTreeSet::new(),
            device_scoped: Vec::new(),
        })
    }

    /// True when this side holds secrets in their stored form: a snapshot
    /// that an export wrote with them, or a tenant read for one.
    pub fn keeps_secrets(&self) -> bool {
        self.manifest.secrets_kept
    }

    /// This side as it is compared with a side that keeps stored secrets
    /// (`other_keeps`) or does not: the stored secrets stay only when both
    /// sides keep them, so a side with the placeholder is never compared
    /// with a side that holds the secret.
    pub fn secrets_as(mut self, other_keeps: bool) -> Snapshot {
        self.hide_secrets = !(self.manifest.secrets_kept && other_keeps);
        self
    }

    /// This side as it is compared with a side whose tenant-level files
    /// hold their secrets (`other_holds`) or do not. An import passes
    /// `false`: it never sends a tenant-level secret.
    pub fn tenant_secrets_as(mut self, other_holds: bool) -> Snapshot {
        self.hide_tenant = !(self.manifest.tenant_secrets && other_holds);
        self
    }

    /// This side for an import, whose tenant-level secrets are sent when
    /// this side and the other (`other_holds`) both hold them.
    pub fn tenant_secrets_sent(mut self, other_holds: bool) -> Snapshot {
        self.send_tenant = self.manifest.tenant_secrets && other_holds;
        self
    }

    /// This side with the secrets no request can carry handed out as
    /// `missing` says.
    pub fn with_missing_secrets(mut self, missing: std::sync::Arc<MissingSecrets>) -> Snapshot {
        self.missing = Some(missing);
        self
    }

    /// True when this side is a tenant that does not serve `collection`
    /// at all, so that it holds no object of it anywhere.
    pub fn does_not_serve(&self, collection: &str) -> bool {
        self.unserved.contains(collection)
    }

    /// How this side hands out the secrets no request can carry, when an
    /// import set that.
    pub fn missing_secrets(&self) -> Option<&MissingSecrets> {
        self.missing.as_deref()
    }

    /// The directory of a snapshot side that was opened from one.
    pub fn dir(&self) -> Option<&Path> {
        match &self.source {
            Source::Dir(root) => Some(root),
            Source::Memory(_) => self.root.as_deref(),
        }
    }

    /// True when the tenant-level files of this side hold their secrets.
    pub fn holds_tenant_secrets(&self) -> bool {
        self.manifest.tenant_secrets
    }

    /// `items` as this side hands them out (`hide_secrets`).
    fn handed_out(&self, name: &str, listed: &str, mut items: Vec<Value>) -> Vec<Value> {
        let secrets = client::collection_named(name).map_or(&[][..], |(_, c)| c.secrets);
        for item in &mut items {
            match self.hide_secrets {
                // What `convert` decrypted or carried over is handed out
                // whatever the manifest says of secrets.
                true if self.manifest.converted_from.is_some() => {
                    snapshot::converted_only(item, secrets)
                }
                true => snapshot::without_stored(item, secrets),
                // Password hashes are compared only between two sides
                // that both hold them (`secrets: all`).
                false if self.hide_tenant => snapshot::keep_sendable_only(item, secrets),
                false => snapshot::keep_stored_only(item, secrets),
            }
            if let Some(missing) = &self.missing {
                self.fill_missing(missing, name, listed, item, secrets);
            }
        }
        items
    }

    /// Hands out the secrets of `item` that no request can carry as they
    /// are: the value of the file for the place, in the plain form, or
    /// the placeholder. The secrets a create makes anew and the key of a
    /// certificate have their own ways and are left alone.
    fn fill_missing(
        &self,
        missing: &MissingSecrets,
        name: &str,
        listed: &str,
        item: &mut Value,
        secrets: &[&str],
    ) {
        let Some((_, c)) = client::collection_named(name) else {
            return;
        };
        let text = |key: &str| item.get(key).and_then(Value::as_str).map(str::to_string);
        let (snippet, folder) = (text("snippet"), text("folder"));
        // Only what this side holds as its own takes a value of the file
        // and is recorded: a copy of an object of a folder the snapshot
        // does not hold is not written from it. An object that names no
        // place (a service connection) is the one of the listed place.
        let (place, own) = match (&snippet, &folder) {
            (Some(snippet), _) => {
                let held = self
                    .manifest
                    .snippets
                    .as_ref()
                    .is_some_and(|s| s.entry(snippet).is_some());
                (format!("snippet {snippet}"), held)
            }
            (None, Some(folder)) => (folder.clone(), self.manifest.folder(folder).is_some()),
            (None, None) => (listed.to_string(), true),
        };
        let records = missing.records && own;
        let object = c.key_of(item).unwrap_or_default();
        let mut skip: Vec<&str> = c.new_secret.into_iter().collect();
        if let Some(keyed) = c.keyed {
            skip.extend([keyed.key, keyed.passphrase]);
        }
        let converted = self.manifest.converted_from.is_some();
        snapshot::each_secret_mut(item, secrets, &skip, &mut |path, value| {
            let stored = snapshot::is_stored_secret(value);
            let unread = value.as_str() == Some(snapshot::SECRET_PLACEHOLDER);
            if !(unread || (stored && missing.foreign)) {
                return None;
            }
            let key = format!("{place}/{name}/{object}/{path}");
            let label = format!("{}/{name}/{}", printable(&place), printable(&object));
            match missing.values.get(&key).filter(|v| !v.is_empty()) {
                Some(given) if records => {
                    missing.filled.lock().unwrap().insert(key, label);
                    Some(Value::from(snapshot::plain(given)))
                }
                _ => {
                    // A secret another tenant stored, or one a conversion
                    // could not read, is one the user can give.
                    if records && (stored || converted) {
                        missing.lacking.lock().unwrap().insert(key, label);
                    }
                    Some(Value::from(snapshot::SECRET_PLACEHOLDER))
                }
            }
        });
        // A text in the stored form outside the secret fields the
        // registry knows (a description, or a secret field it does not
        // list) is another tenant's too, and no request may carry it.
        if missing.foreign {
            snapshot::hide_stored_anywhere(item);
        }
    }

    /// The folders this side lacks that are still in its scope: for a
    /// snapshot whose `filter` took the folders below along, every folder
    /// that `other`'s tree has below one of the `filter` folders.
    fn covered_by(mut self, other: &Snapshot) -> Result<Snapshot> {
        if self.filter_children {
            if let Some(tree) = other.folder_tree()? {
                self.covered_below = tree.below(&self.manifest.filter).into_iter().collect();
            }
        }
        Ok(self)
    }

    /// The folders of a snapshot that does not cover its whole tenant (an
    /// export limited with `--folder`, or one from before folder
    /// discovery), with the name the snapshot is shown by.
    /// True for a converted snapshot (`converted_from`) that is limited to
    /// its folders (`filter`) and holds tenant-level files: a tenant side
    /// compared with it reads the tenant level too. A manifest that has
    /// `filter` and `tenant` without `converted_from` does not count.
    pub fn limited_with_tenant(&self) -> bool {
        let m = &self.manifest;
        m.converted_from.is_some() && !m.filter.is_empty() && m.tenant.is_some()
    }

    /// True for a side that holds snippets and no folder: an export
    /// limited with `--snippet` and not with `--folder`, or a tenant that
    /// was read for such a comparison. A tenant that was read for named
    /// folders and lists none of them is no such side.
    pub fn snippets_alone(&self) -> bool {
        let m = &self.manifest;
        !m.snippet_filter.is_empty()
            && !self.asked_folders
            && m.filter.is_empty()
            && m.folders.is_empty()
            && m.skipped_folders.is_empty()
    }

    /// False when this side was limited with `--snippet` to other snippets
    /// than `name`, so it says nothing about that one.
    pub fn covers_snippet(&self, name: &str) -> bool {
        let limit = &self.manifest.snippet_filter;
        limit.is_empty() || limit.iter().any(|n| n == name)
    }

    /// Which folder is below which on this side: the tree of the tenant
    /// for a side that was read from one, and for a snapshot the tree its
    /// folder definitions (`tenant/setup/folders.yaml`) give, with the
    /// config names of the folders. `None` for a snapshot without the
    /// definitions (one limited with `--folder`, `--collection`, or
    /// `--snippet`, or from before they were exported).
    pub fn folder_tree(&self) -> Result<Option<folders::Tree>> {
        if self.tree.is_some() {
            return Ok(self.tree.clone());
        }
        let Some(c) = scope::SETUP.collections.iter().find(|c| c.is_folders) else {
            return Ok(None);
        };
        let Some(defined) = self.tenant_listing(&scope::SETUP, c)? else {
            return Ok(None);
        };
        let name_of = |item: &Value, key: &str| -> Option<String> {
            let listed = item.get(key)?.as_str()?;
            Some(config_name(&[self], listed))
        };
        let pairs: Vec<(String, String)> = defined
            .iter()
            .filter_map(|item| Some((name_of(item, "name")?, name_of(item, "parent")?)))
            .collect();
        let pairs = pairs.iter().map(|(n, p)| (n.as_str(), p.as_str()));
        match folders::Tree::from_parents_without_loops(pairs) {
            Some(tree) => Ok(Some(tree)),
            None => bail!(
                "the folder definitions of {} (tenant/setup/folders.yaml) form a loop of parents",
                self.shown
            ),
        }
    }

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

    /// Names of the collections this side can hold, from its manifest.
    pub fn collections(&self) -> Vec<&str> {
        client::all_collections()
            .map(|c| c.name)
            .filter(|c| self.manifest.may_hold(c))
            .collect()
    }

    /// A tenant's config as `export::pull` returned it.
    /// The items scoped to a device that a tenant side read for an import
    /// left out of its listings, by folder and collection.
    pub fn device_scoped(&self) -> &[crate::export::DeviceScoped] {
        &self.device_scoped
    }

    pub fn pulled(shown: &str, pulled: Pulled) -> Self {
        let left_out = pulled.left_out.into_iter().map(|(api, keys)| {
            let keys = keys
                .into_iter()
                .map(|(c, names)| (c, names.into_iter().collect()))
                .collect();
            (api, Recorded::Known(keys))
        });
        Snapshot {
            hide_secrets: !pulled.manifest.secrets_kept,
            hide_tenant: !pulled.manifest.tenant_secrets,
            send_tenant: false,
            missing: None,
            root: None,
            device_scoped: pulled.device_scoped,
            left_out: left_out.collect(),
            tree: Some(pulled.tree),
            renamed: BTreeMap::new(),
            asked_folders: false,
            lookup_only: BTreeSet::new(),
            filter_children: false,
            covered_below: BTreeSet::new(),
            unserved: pulled.unserved,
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

    /// This tenant side with the rule files of snippets it did not read
    /// because they are locked (`export::read_snippet_rules`): each name
    /// with its rule files becomes a snippet this side holds, with an empty
    /// file for every other collection its snippets hold, and a name the
    /// API refused (`None`) is recorded as skipped. Only a side read into
    /// memory takes them; a snapshot directory is returned as it is.
    pub fn with_snippet_rules(
        mut self,
        read: Vec<(String, Option<crate::export::RuleFiles>)>,
    ) -> Snapshot {
        let held = self.snippet_collections();
        let (Source::Memory(files), Some(data)) = (&mut self.source, &mut self.manifest.snippets)
        else {
            return self;
        };
        for (i, (name, rules)) in read.into_iter().enumerate() {
            if data.entry(&name).is_some() || data.skipped.contains(&name) {
                continue;
            }
            let Some(rules) = rules else {
                data.skipped.push(name);
                continue;
            };
            // `#` is in no directory name an export writes, so the key is
            // apart from every other snippet's.
            let dir = format!("#predefined-{i}");
            for c in &held {
                let found = rules.iter().find(|(n, _)| *n == c.name);
                let items = found.map(|(_, items)| items.clone()).unwrap_or_default();
                files.insert((snapshot::snippet_dir(&dir), c.name.to_string()), items);
            }
            data.exported.push(SnippetEntry { name, dir });
        }
        self
    }

    /// Marks folders this side read only for the listings of folders the
    /// other side defines and it lacks; they are not compared.
    /// The side with no tenant-level API but the ones `names` holds and the
    /// setup API, for a comparison limited with `--tenant-api`: a tenant
    /// side reads only those, so the others of a snapshot are no part of
    /// it, and no `?` line names them. No names: the side as it is.
    pub fn with_tenant_apis(mut self, names: &[String]) -> Self {
        if let (false, Some(entries)) = (names.is_empty(), &mut self.manifest.tenant) {
            entries.retain(|e| e.api == scope::SETUP.name || names.contains(&e.api));
        }
        self
    }

    /// This snapshot limited to the folders `names` and, unless `exact`,
    /// the folders below them, as an export with `--folder` would have
    /// written it (`import --folder`, item 50): only those folders, the
    /// names as its `filter`, the snippets attached to them or to a folder
    /// above, and no tenant-level config. Which folder is below which comes
    /// from the snapshot's folder definitions; the second value is false
    /// when the folders below were wanted and the snapshot has none, so
    /// only the named folders were taken. A name the snapshot does not
    /// hold is an error that lists its folders.
    pub fn only_folders(mut self, names: &[String], exact: bool) -> Result<(Self, bool)> {
        if names.is_empty() {
            return Ok((self, true));
        }
        if self.manifest.converted_from.is_some() {
            bail!(
                "--folder cannot take folders out of {}, which was converted from a Panorama \
                 config: its folders hold copies of what the folders above them define. \
                 Convert the device groups you want with `convert --device-group`",
                self.shown
            );
        }
        let mut kept: Vec<String> = Vec::new();
        for name in names {
            let found = self
                .manifest
                .folders
                .iter()
                .find(|e| e.name == *name || e.listed_as.as_deref() == Some(name.as_str()));
            let Some(entry) = found else {
                let all: Vec<String> = self
                    .manifest
                    .folders
                    .iter()
                    .map(|e| e.name.clone())
                    .collect();
                bail!(
                    "--folder `{}` is no folder that {} holds; names are case-sensitive. \
                     Folders: {}",
                    printable(name),
                    self.shown,
                    printable(&all.join(", "))
                );
            };
            if !kept.contains(&entry.name) {
                kept.push(entry.name.clone());
            }
        }
        let tree = self.folder_tree()?;
        if let (false, Some(tree)) = (exact, &tree) {
            for below in tree.below(&kept) {
                if !kept.contains(&below) {
                    kept.push(below);
                }
            }
        }
        // The snippets an export of these folders reads: the ones attached
        // to one of them or to a folder above it, and the ones with a marker
        // in a rule listing of one of them (which is how a snippet attached
        // above shows in a snapshot without folder definitions).
        let mut wanted: BTreeSet<String> = BTreeSet::new();
        if let Some(snippets) = &self.manifest.snippets {
            for folder in &kept {
                let line = match &tree {
                    Some(tree) => tree.lineage(folder),
                    None => vec![folder.as_str()],
                };
                for at in line {
                    let attached = snippets.attached.get(at).into_iter().flatten();
                    wanted.extend(attached.cloned());
                }
            }
            let rulebases = client::all_collections()
                .filter(|c| c.rulebase() == Some(client::Rulebase::Pre))
                .filter(|c| self.manifest.may_hold(c.name));
            for c in rulebases {
                for folder in &kept {
                    for item in self.listing(folder, c.name)?.unwrap_or_default() {
                        if self.manifest.is_marker(&item, folder) {
                            wanted.extend(item["name"].as_str().map(str::to_string));
                        }
                    }
                }
            }
        }
        if let Some(snippets) = &mut self.manifest.snippets {
            snippets.exported.retain(|e| wanted.contains(&e.name));
            snippets.skipped.retain(|name| wanted.contains(name));
        }
        self.manifest.folders.retain(|e| kept.contains(&e.name));
        self.manifest.skipped_folders.retain(|f| kept.contains(f));
        self.manifest.filter = self
            .manifest
            .folders
            .iter()
            .map(|e| e.name.clone())
            .collect();
        self.manifest.tenant = None;
        // An export with `--folder` names no snippet: the snippets follow
        // the folders.
        self.manifest.snippet_filter = Vec::new();
        self.left_out.clear();
        self.filter_children = false;
        self.covered_below.clear();
        Ok((self, exact || tree.is_some()))
    }

    pub fn with_lookup_only(mut self, folders: BTreeSet<String>) -> Self {
        self.lookup_only = folders;
        self
    }

    /// Marks a tenant side that `export::pull` read for named folders
    /// (`asked` is false when no folder was named).
    pub fn asked_for_folders(mut self, asked: bool) -> Self {
        self.asked_folders = asked;
        self
    }

    /// True when `--map-folder` gave a folder of this side the name `name`.
    pub fn was_renamed(&self, name: &str) -> bool {
        self.renamed.contains_key(name)
    }

    /// The name this side is shown by, already escaped.
    pub fn shown(&self) -> &str {
        &self.shown
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// True when this side can hold `c` for `folder`: the collection is
    /// not bound to other folders, and a bound one is not looked for in a
    /// folder that was renamed.
    fn serves(&self, c: &Collection, folder: &str) -> bool {
        c.serves(folder) && (c.bound_to.is_empty() || !self.renamed.contains_key(folder))
    }

    /// For a bound collection in a folder that was renamed: whether this
    /// side holds an object of it there, read under the folder's first
    /// name. `None` for any other place.
    fn moved(&self, c: &Collection, entry: &FolderEntry) -> Result<Option<bool>> {
        let Some(first) = self.renamed.get(&entry.name) else {
            return Ok(None);
        };
        if c.bound_to.is_empty() {
            return Ok(None);
        }
        let readable = c.serves(first)
            && self.manifest.may_hold(c.name)
            && !entry.unavailable.iter().any(|u| u == c.name);
        let holds = readable && self.items(entry, c.name)?.is_some_and(|i| !i.is_empty());
        Ok(Some(holds))
    }

    /// The parent of each folder this side defines (`tenant/setup`).
    pub fn defined_parents(&self) -> Result<BTreeMap<String, String>> {
        let mut parents = BTreeMap::new();
        let Some(c) = scope::SETUP.collections.iter().find(|c| c.is_folders) else {
            return Ok(parents);
        };
        for item in self.tenant_listing(&scope::SETUP, c)?.unwrap_or_default() {
            let name = item.get("name").and_then(Value::as_str);
            let parent = c
                .parent_key
                .and_then(|k| item.get(k))
                .and_then(Value::as_str);
            if let (Some(name), Some(parent)) = (name, parent) {
                parents.insert(name.to_string(), parent.to_string());
            }
        }
        Ok(parents)
    }

    /// The items of one collection of `folder` in file order, or `None`
    /// when this side does not list the folder or holds no data for the
    /// collection there.
    pub fn listing(&self, folder: &str, collection: &str) -> Result<Option<Vec<Value>>> {
        let Some(entry) = self.manifest.folder(folder) else {
            return Ok(None);
        };
        let unserved =
            client::collection_named(collection).is_some_and(|(_, c)| !self.serves(c, folder));
        if entry.unavailable.iter().any(|u| u == collection)
            || !self.manifest.may_hold(collection)
            || unserved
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
        self.rename_with(renames, true)
    }

    /// As `renamed`, for the names a tenant's folders listing shows
    /// (`Prisma Access`) in place of the config names (`Shared`). The
    /// folder definitions keep the listed names, as the API gives them.
    pub fn with_config_names(self, renames: &[(String, String)]) -> Result<Snapshot> {
        self.rename_with(renames, false)
    }

    /// This side with the folder definitions renamed: each pair gives the
    /// folder a `--map-folder` target names by its config name (`Shared`)
    /// the name the tenant's folders listing has for it (`Prisma Access`),
    /// so that it pairs with the tenant's definition of that folder.
    pub fn with_listed_definitions(mut self, pairs: &[(String, String)]) -> Result<Snapshot> {
        if pairs.is_empty() {
            return Ok(self);
        }
        let mut files = match std::mem::replace(&mut self.source, Source::Memory(BTreeMap::new())) {
            Source::Memory(files) => files,
            dir @ Source::Dir(_) => {
                self.source = dir;
                return Ok(self);
            }
        };
        for api in scope::TENANT_APIS {
            for c in api.collections.iter().filter(|c| c.is_folders) {
                let key = (snapshot::tenant_dir(api.name), c.name.to_string());
                for item in files.get_mut(&key).into_iter().flatten() {
                    for field in [Some(c.name_key), c.parent_key].into_iter().flatten() {
                        let now = item.get(field).and_then(Value::as_str);
                        let to = now.and_then(|n| pairs.iter().find(|(config, _)| config == n));
                        if let (Some((_, listed)), Some(fields)) = (to, item.as_object_mut()) {
                            let listed = Value::from(listed.as_str());
                            fields.insert(field.to_string(), listed);
                        }
                    }
                }
            }
        }
        self.source = Source::Memory(files);
        Ok(self)
    }

    fn rename_with(self, renames: &[(String, String)], definitions: bool) -> Result<Snapshot> {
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
            for c in client::all_collections() {
                let Some(mut items) = self.items(entry, c.name)? else {
                    continue;
                };
                for item in &mut items {
                    let folder = item.get("folder").and_then(Value::as_str);
                    if let Some(name) = folder.filter(|f| taken(f) && target(f) == *f) {
                        *inherited.entry(name.to_string()).or_default() += 1;
                    }
                    let renamed = folder.map(target).map(Value::from);
                    if let (Some(to), Some(fields)) = (renamed, item.as_object_mut()) {
                        fields.insert("folder".to_string(), to);
                    }
                }
                files.insert((entry.dir.clone(), c.name.to_string()), items);
            }
        }
        for entry in self.manifest.snippets.iter().flat_map(|s| &s.exported) {
            for c in self.snippet_collections() {
                let items = self.snippet_items(entry, c.name)?;
                files.insert(
                    (snapshot::snippet_dir(&entry.dir), c.name.to_string()),
                    items,
                );
            }
        }
        // The folder definitions carry the names of the folders listing,
        // so a folder is looked up by its config name before it is renamed.
        let config_name = |listed: &str| -> String {
            let entries = self.manifest.folders.iter();
            let found = entries
                .into_iter()
                .find(|f| f.listed_as.as_deref() == Some(listed));
            found.map_or(listed, |f| f.name.as_str()).to_string()
        };
        for api in scope::TENANT_APIS {
            for c in api.collections {
                let TenantHave::Items(mut items) = self.tenant_have(api, c)? else {
                    continue;
                };
                for item in items.iter_mut().filter(|_| c.is_folders && definitions) {
                    for key in [Some(c.name_key), c.parent_key].into_iter().flatten() {
                        let Some(now) = item.get(key).and_then(Value::as_str) else {
                            continue;
                        };
                        let known = config_name(now);
                        let to = target(&known);
                        if let (true, Some(fields)) = (to != known, item.as_object_mut()) {
                            fields.insert(key.to_string(), Value::from(to));
                        }
                    }
                }
                files.insert((snapshot::tenant_dir(api.name), c.name.to_string()), items);
            }
        }
        let root = self.dir().map(Path::to_path_buf);
        let mut manifest = self.manifest;
        if let Some(snippets) = &mut manifest.snippets {
            let mut attached: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for (folder, names) in std::mem::take(&mut snippets.attached) {
                attached.entry(target(&folder)).or_default().extend(names);
            }
            snippets.attached = attached;
        }
        // Every folder is looked up under the name it has before this call,
        // so two folders that swap names do not take each other's entry.
        let mut renamed = BTreeMap::new();
        for entry in &mut manifest.folders {
            let to = target(&entry.name);
            let first = self.renamed.get(&entry.name).unwrap_or(&entry.name);
            if *first != to {
                renamed.insert(to.clone(), first.clone());
            }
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
            renamed,
            asked_folders: self.asked_folders,
            lookup_only: self.lookup_only,
            // The tree has the names from before the renames; only `diff`
            // reads it, and it renames nothing. The same holds for the
            // folders covered below a filter.
            tree: None,
            left_out: self.left_out,
            hide_secrets: self.hide_secrets,
            hide_tenant: self.hide_tenant,
            send_tenant: self.send_tenant,
            missing: self.missing.clone(),
            root,
            filter_children: self.filter_children,
            covered_below: BTreeSet::new(),
            unserved: self.unserved,
            device_scoped: self.device_scoped,
        })
    }

    /// The items of one collection of a folder this side lists, or `None`
    /// when it has no file for it. An unreadable or malformed file is an
    /// error.
    fn items(&self, entry: &FolderEntry, name: &str) -> Result<Option<Vec<Value>>> {
        let mut held = self.items_as_held(entry, name)?;
        // A snapshot from before the own settings of a folder were stored
        // as its own object holds them as the API lists them, with the
        // snippet their inherited form comes from.
        let by_folder = client::collection_named(name)
            .is_some_and(|(_, c)| c.address == client::Address::Folder);
        if let (true, Some(items)) = (by_folder, held.as_mut()) {
            let attached = self
                .manifest
                .snippets
                .as_ref()
                .and_then(|s| s.attached.get(&entry.name))
                .map(Vec::as_slice)
                .unwrap_or_default();
            items
                .iter_mut()
                .for_each(|item| snapshot::own_settings(item, &entry.name, attached));
        }
        // What an export strips at a path today is no part of an older
        // snapshot either. A converted snapshot keeps it, so that a plan
        // can say what it does not write.
        let strip = client::collection_named(name).map_or(&[][..], |(_, c)| c.strip);
        if let (None, Some(items)) = (&self.manifest.converted_from, held.as_mut()) {
            items
                .iter_mut()
                .for_each(|item| snapshot::strip_nested(item, strip));
        }
        Ok(held.map(|items| self.handed_out(name, &entry.name, items)))
    }

    fn items_as_held(&self, entry: &FolderEntry, name: &str) -> Result<Option<Vec<Value>>> {
        match &self.source {
            Source::Dir(root) => {
                let held = self.manifest.may_hold(name)
                    && !entry.unavailable.iter().any(|u| u == name)
                    && client::collection_named(name).is_some_and(|(_, c)| c.serves(&entry.name));
                let files = self.manifest.files.as_deref();
                snapshot::read_listed(root, &entry.dir, name, files, held)
            }
            Source::Memory(files) => Ok(files.get(&(entry.dir.clone(), name.to_string())).cloned()),
        }
    }

    /// The collections this side holds a file of for every exported
    /// snippet, in rank order. A name the registry does not know is left
    /// out.
    pub fn snippet_collections(&self) -> Vec<&'static Collection> {
        let Some(data) = &self.manifest.snippets else {
            return Vec::new();
        };
        let held = data.held();
        client::all_collections()
            .filter(|c| held.contains(&c.name) && c.in_snippets())
            .collect()
    }

    /// The rules of one rulebase of a snippet this side's manifest lists.
    /// A missing file means a damaged snapshot.
    fn snippet_items(&self, entry: &SnippetEntry, name: &str) -> Result<Vec<Value>> {
        let dir = snapshot::snippet_dir(&entry.dir);
        let found = match &self.source {
            Source::Dir(root) => {
                snapshot::read_listed(root, &dir, name, self.manifest.files.as_deref(), true)?
            }
            Source::Memory(files) => files.get(&(dir, name.to_string())).cloned(),
        };
        let listed = format!("snippet {}", entry.name);
        let found = found.map(|items| self.handed_out(name, &listed, items));
        found.with_context(|| {
            format!(
                "{}: manifest.yaml lists the snippet {}, but the snapshot has no {name} file \
                 for it; the snapshot is incomplete, so export it again",
                self.shown,
                printable(&entry.name)
            )
        })
    }

    /// The rules of the snippet `name` in listed order, one list per rule
    /// collection this side holds, or `None` when this side does not hold
    /// the snippet.
    pub fn snippet_rules(&self, name: &str) -> Result<Option<SnippetRules>> {
        let Some(entry) = self.manifest.snippets.as_ref().and_then(|s| s.entry(name)) else {
            return Ok(None);
        };
        let mut rules = Vec::new();
        for c in self.snippet_collections() {
            rules.push((c, self.snippet_items(entry, c.name)?));
        }
        Ok(Some(rules))
    }

    /// The objects of one collection of the snippet `name` in file order,
    /// or `None` when this side does not hold the snippet or holds no file
    /// of that collection for its snippets.
    pub fn snippet_listing(&self, name: &str, collection: &str) -> Result<Option<Vec<Value>>> {
        let Some(entry) = self.manifest.snippets.as_ref().and_then(|s| s.entry(name)) else {
            return Ok(None);
        };
        if !self
            .snippet_collections()
            .iter()
            .any(|c| c.name == collection)
        {
            return Ok(None);
        }
        self.snippet_items(entry, collection).map(Some)
    }

    /// The tenant's snippet definitions as this side holds them (the
    /// `snippets` collection of `scope::SETUP`), or `None` when it has
    /// none. A side with definitions read every snippet that is not locked,
    /// so a snippet it does not define is not in its tenant.
    pub fn snippet_definitions(&self) -> Result<Option<Vec<Value>>> {
        match scope::SETUP.collection(scope::SETUP_SNIPPETS) {
            Some(c) => self.tenant_listing(&scope::SETUP, c),
            None => Ok(None),
        }
    }

    /// True when this side's tenant has no snippet called `name`: the side
    /// holds the snippet definitions, and none has that name.
    fn lacks_snippet(&self, name: &str) -> Result<bool> {
        if !self.covers_snippet(name) {
            return Ok(false);
        }
        let Some(defined) = self.snippet_definitions()? else {
            return Ok(false);
        };
        let named = |v: &Value| v.get("name").and_then(Value::as_str) == Some(name);
        Ok(!defined.iter().any(named))
    }

    /// What this side holds for one collection of a tenant-level API. A
    /// collection the manifest says it holds must have its file.
    fn tenant_have(&self, api: &TenantApi, c: &TenantCollection) -> Result<TenantHave> {
        if self.manifest.tenant.is_none() {
            return Ok(TenantHave::NoTenantData);
        }
        let Some(entry) = self.manifest.tenant_entry(api.name) else {
            return Ok(TenantHave::ApiNotExported);
        };
        if entry.unavailable.iter().any(|u| u == c.name) {
            return Ok(TenantHave::Not(NoData::Refused));
        }
        if !entry.collections.iter().any(|n| n == c.name) {
            return Ok(TenantHave::Not(NoData::NotExported));
        }
        let dir = snapshot::tenant_dir(api.name);
        let found = match &self.source {
            Source::Dir(root) => {
                snapshot::read_listed(root, &dir, c.name, self.manifest.files.as_deref(), true)?
            }
            Source::Memory(files) => files.get(&(dir, c.name.to_string())).cloned(),
        };
        let items = found.with_context(|| {
            format!(
                "{}: manifest.yaml lists the tenant-level collection {}/{}, but the snapshot has \
                 no file for it; the snapshot is incomplete, so export it again",
                self.shown, api.name, c.name
            )
        })?;
        Ok(TenantHave::Items(match self.hide_tenant {
            _ if self.send_tenant => items
                .into_iter()
                .map(|i| c.with_listed_secrets(i))
                .collect(),
            true => items.into_iter().map(|i| c.without_secrets(i)).collect(),
            false => items,
        }))
    }

    /// The current objects of one tenant-level collection, or `None` when
    /// this side holds no data for it.
    pub fn tenant_listing(
        &self,
        api: &TenantApi,
        c: &TenantCollection,
    ) -> Result<Option<Vec<Value>>> {
        Ok(match self.tenant_have(api, c)? {
            TenantHave::Items(items) => Some(items),
            _ => None,
        })
    }

    /// The snippets whose rules matter for a comparison of `folders`: with
    /// `marked_only`, the ones attached to one of those folders or with a
    /// marker in one of its rule listings, otherwise every snippet the
    /// manifest names. A manifest does not record which folder is above
    /// which, so a snippet that is attached to a folder above and has no
    /// marker is not in the scope of a folder selection.
    fn snippets_in_scope(&self, folders: &[&str], marked_only: bool) -> Result<BTreeSet<String>> {
        let Some(data) = &self.manifest.snippets else {
            return Ok(BTreeSet::new());
        };
        if !marked_only {
            let held = data.exported.iter().map(|e| e.name.clone());
            return Ok(held.chain(data.skipped.iter().cloned()).collect());
        }
        let mut names = BTreeSet::new();
        for folder in folders {
            if self.manifest.folder(folder).is_some() {
                names.extend(data.attached.get(*folder).into_iter().flatten().cloned());
            }
            for c in EXPORT_PATHS.iter().filter(|c| c.ordered) {
                for item in self.listing(folder, c.name)?.unwrap_or_default() {
                    if self.manifest.is_marker(&item, folder) {
                        names.extend(item.get("name").and_then(Value::as_str).map(String::from));
                    }
                }
            }
        }
        Ok(names)
    }

    fn snippet_state(&self, name: &str) -> Result<SnippetState> {
        let Some(data) = &self.manifest.snippets else {
            return Ok(SnippetState::Absent);
        };
        if data.entry(name).is_some() {
            let rules = self.snippet_rules(name)?.unwrap_or_default();
            return Ok(SnippetState::Held(rules));
        }
        Ok(match data.skipped.iter().any(|s| s == name) {
            true => SnippetState::Skipped,
            false => SnippetState::Absent,
        })
    }

    /// Only `NotInTenant` says something about the tenant; the others
    /// mean this side has no data for the folder, so its objects must
    /// not be reported as added or deleted.
    fn why_absent(&self, folder: &str) -> Absent {
        if self.manifest.skipped_folders.iter().any(|s| s == folder) {
            Absent::Skipped
        } else if self.snippets_alone() {
            Absent::SnippetsAlone
        } else if !self.manifest.filter.is_empty() && !self.covered_below.contains(folder) {
            Absent::NotSelected
        } else if self.manifest.before_discovery {
            Absent::BeforeDiscovery
        } else {
            Absent::NotInTenant
        }
    }

    /// What this side holds for one collection of `folder`. A folder the
    /// manifest does not list has no objects.
    fn have(
        &self,
        folder: &str,
        c: &Collection,
        flag_markers: bool,
        shipped: Option<(&Shipped, &mut LeftOut)>,
        warnings: &mut Vec<String>,
    ) -> Result<Have> {
        let Some(entry) = self.manifest.folder(folder) else {
            return Ok(Have::Items(Loaded::default()));
        };
        if let Some(holds) = self.moved(c, entry)? {
            return Ok(Have::Moved(holds));
        }
        if !self.serves(c, folder) {
            return Ok(Have::Unserved);
        }
        // A tenant that does not serve the collection at all holds no
        // object of it, which is something known: what the other side
        // holds there is a difference.
        if self.does_not_serve(c.name) {
            return Ok(Have::Items(Loaded::default()));
        }
        if entry.unavailable.iter().any(|u| u == c.name) {
            return Ok(Have::Not(NoData::Refused));
        }
        // An older export read such a collection for the root folder alone.
        let elsewhere = c.everywhere_since.is_some_and(|since| {
            folder != "All" && !snapshot::written_since(&self.manifest.tool_version, since)
        });
        if elsewhere || !self.manifest.may_hold(c.name) {
            return Ok(Have::Not(NoData::NotExported));
        }
        let Some(mut items) = self.items(entry, c.name)? else {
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
        if let Some((shipped, left_out)) = shipped {
            // An object of a snippet this side itself counts as shipped is
            // counted; one of a snippet only the other side locks is the
            // user's, and the snippet gets a line of its own.
            items.retain(|item| {
                if !shipped.folder_item(item) {
                    return true;
                }
                match left_out.own.folder_item(item) {
                    true => left_out.folder_objects += 1,
                    false => {
                        let name = item.get("snippet").and_then(Value::as_str);
                        left_out.foreign.extend(name.map(str::to_string));
                    }
                }
                false
            });
        }
        let place = Place {
            folder: folder.to_string(),
            collection: c.name,
            scope: Scope::Folder,
        };
        self.load(items, &place, flag_markers && c.ordered, warnings)
            .map(Have::Items)
    }

    /// The items of one file by key. Two named objects with one key are an
    /// error, and objects without a name give a warning. With
    /// `flag_markers`, a snippet marker gets a key of its own.
    fn load(
        &self,
        items: Vec<Value>,
        place: &Place,
        flag_markers: bool,
        warnings: &mut Vec<String>,
    ) -> Result<Loaded> {
        let mut loaded = Loaded::default();
        let mut copies: BTreeMap<String, usize> = BTreeMap::new();
        let mut nameless = 0usize;
        // Tenant-level keys that more than one locked object holds: such
        // copies are never written, so they are matched by their content.
        let mut by_content: BTreeSet<String> = BTreeSet::new();
        if let Some(c) = place.tenant_collection() {
            let mut seen: BTreeMap<String, (usize, bool)> = BTreeMap::new();
            for v in &items {
                if let Some(key) = c.key_of(v) {
                    let entry = seen.entry(key).or_insert((0, true));
                    entry.0 += 1;
                    entry.1 &= c.is_locked(v);
                }
            }
            by_content = seen
                .into_iter()
                .filter(|(_, (n, locked))| *n > 1 && *locked)
                .map(|(key, _)| key)
                .collect();
        }
        for v in items {
            let mut object = match place.tenant_collection() {
                // A tenant-level object has its own key and no folder.
                Some(c) => ObjectKey {
                    name: c.key_of(&v),
                    folder: String::new(),
                    snippet: None,
                },
                None => ObjectKey::keyed(place.collection, &v, place.listed()),
            };
            // Every rule of a snippet's file names that snippet.
            if place.scope == Scope::Snippet
                && object.snippet.as_deref() == Some(place.folder.as_str())
            {
                object.snippet = None;
            }
            let content = match &object.name {
                Some(key) if by_content.contains(key) => {
                    let text = v.to_string();
                    let seen = copies.entry(text.clone()).or_default();
                    *seen += 1;
                    Some((text, *seen - 1))
                }
                Some(_) => None,
                None => {
                    nameless += 1;
                    let text = v.to_string();
                    let seen = copies.entry(text.clone()).or_default();
                    *seen += 1;
                    Some((text, *seen - 1))
                }
            };
            let k = Key {
                object,
                content,
                marker: flag_markers && self.manifest.is_marker(&v, place.listed()),
            };
            if loaded.objects.contains_key(&k) {
                bail!(
                    "{}: duplicate object {}/{}/{} in one collection; diff cannot tell the copies apart",
                    self.shown,
                    place.shown(),
                    place.collection,
                    k.label(place.listed())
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
                place.shown(),
                place.collection
            ));
        }
        Ok(loaded)
    }
}

/// What a comparison left out of one side because the other side holds no
/// predefined content.
#[derive(Debug, Default)]
struct LeftOut {
    /// Objects of predefined snippets in the listings of folders.
    folder_objects: usize,
    /// Predefined snippets the side holds.
    snippets: BTreeSet<String>,
    /// Locked tenant-level objects.
    tenant_objects: usize,
    /// The snippets this side itself counts as shipped: the ones its
    /// manifest left out, the ones its own definitions lock, and the fixed
    /// names.
    own: Shipped,
    /// Snippets whose objects or folder copies this side holds as its own
    /// and that only the other side counts as shipped. Each gets a line.
    foreign: BTreeSet<String>,
}

impl Snapshot {
    /// What counts as shipped content in a comparison of `a` and `b`, or
    /// `None` when both sides hold that content and it is compared. The
    /// locked snippets are the ones either manifest recorded when it left
    /// them out and the ones the snippet definitions of either side lock.
    /// Each side's `LeftOut` starts with the snippets that side itself
    /// counts as shipped.
    fn shipped_between(a: &Snapshot, b: &Snapshot) -> Result<Option<(Shipped, [LeftOut; 2])>> {
        let left_out = |s: &Snapshot| s.manifest.without_predefined.is_some();
        if !left_out(a) && !left_out(b) {
            return Ok(None);
        }
        // `None` for a side that cannot say which snippets it counts as
        // shipped: it holds predefined content and no snippet definitions
        // (an export limited with --folder, or an older one). Such a side
        // is taken to agree with the other.
        let own = |side: &Snapshot| -> Result<Option<BTreeSet<String>>> {
            let recorded = side.manifest.without_predefined.as_ref();
            let defined = side.snippet_definitions()?;
            if recorded.is_none() && defined.is_none() {
                return Ok(None);
            }
            let mut names: BTreeSet<String> = recorded.into_iter().flatten().cloned().collect();
            names.extend(Shipped::locked_snippets(&defined.unwrap_or_default()));
            Ok(Some(names))
        };
        let (own_a, own_b) = (own(a)?, own(b)?);
        let names: BTreeSet<String> = own_a.iter().chain(&own_b).flatten().cloned().collect();
        let side = |own: Option<BTreeSet<String>>| LeftOut {
            own: Shipped::with(own.unwrap_or_else(|| names.clone())),
            ..LeftOut::default()
        };
        Ok(Some((
            Shipped::with(names.clone()),
            [side(own_a), side(own_b)],
        )))
    }

    /// The keys this side recorded of the objects of the tenant-level
    /// collection `collection` of `api` it left out, or why they are not
    /// known. A side with no entry for the API left nothing out of it.
    fn recorded(
        &self,
        api: &str,
        collection: &str,
    ) -> std::result::Result<BTreeSet<String>, String> {
        match self.left_out.get(api) {
            None => Ok(BTreeSet::new()),
            Some(Recorded::Unknown(why)) => Err(why.clone()),
            Some(Recorded::Known(keys)) => keys.get(collection).cloned().ok_or_else(|| {
                format!(
                    "its {}/{}.yaml has no entry for this collection",
                    snapshot::tenant_dir(api),
                    snapshot::LEFT_OUT_FILE
                )
            }),
        }
    }

    /// The names of the locked objects of `parent` this side lists.
    fn locked_parents(
        &self,
        api: &TenantApi,
        parent: &TenantCollection,
    ) -> Result<BTreeSet<String>> {
        let listed = self.tenant_listing(api, parent)?.unwrap_or_default();
        Ok(parent.locked_names(&listed))
    }
}

/// `items_a` and `items_b`, the objects of the tenant-level collection `c`
/// on the two sides, without what either side left out or holds as
/// shipped content. An object a side ships itself is counted in its
/// `LeftOut`. An object a side holds as its own whose key the other side
/// left out, or holds locked, or that belongs to a parent the other side
/// left out or locks, is not compared and gets a line of its own: the lock
/// differs between the sides, and comparing it would make it an add or a
/// delete. When a side does not record what it left out of `c` (`Recorded::
/// Unknown`), no object that only the other side holds is compared, and
/// one line says so.
#[allow(clippy::too_many_arguments)]
fn split_shipped(
    a: &Snapshot,
    b: &Snapshot,
    api: &TenantApi,
    c: &TenantCollection,
    items: [Vec<Value>; 2],
    shipped: &Shipped,
    left_out: &mut [LeftOut; 2],
    report: &mut Vec<Item>,
) -> Result<[Vec<Value>; 2]> {
    let sides = [a, b];
    let parent = c.within.and_then(|within| api.collection(within.parent));
    let mut locked_parents: [BTreeSet<String>; 2] = Default::default();
    if let Some(parent) = parent {
        for (side, set) in sides.iter().zip(&mut locked_parents) {
            *set = side.locked_parents(api, parent)?;
        }
    }
    let recorded = [a.recorded(api.name, c.name), b.recorded(api.name, c.name)];
    // The keys and parents no side compares.
    let mut keys: BTreeSet<String> = BTreeSet::new();
    for ((held, parents), rec) in items.iter().zip(&locked_parents).zip(&recorded) {
        let own = held.iter().filter(|v| c.ships(v, parents));
        keys.extend(own.filter_map(|v| c.key_of(v)));
        keys.extend(rec.iter().flatten().cloned());
    }
    let definitions = scope::SETUP.collection(scope::SETUP_SNIPPETS);
    if definitions.is_some_and(|d| std::ptr::eq(d, c)) {
        keys.extend(shipped.names().map(str::to_string));
    }
    let mut parents: BTreeSet<String> = locked_parents.iter().flatten().cloned().collect();
    if let Some(parent) = parent {
        for side in sides {
            parents.extend(side.recorded(api.name, parent.name).unwrap_or_default());
        }
    }
    let held_keys: [BTreeSet<String>; 2] = [0, 1].map(|i| {
        let named = items[i].iter().filter_map(|v| c.key_of(v));
        named.collect()
    });
    let subject = |key: &str| {
        format!(
            "{}/{}",
            tenant_subject(api.name, Some(c.name)),
            printable(key)
        )
    };
    let [items_a, items_b] = items;
    let mut kept: [Vec<Value>; 2] = [Vec::new(), Vec::new()];
    for (i, held) in [items_a, items_b].into_iter().enumerate() {
        let (side, other) = ([Which::A, Which::B][i], 1 - i);
        let mut unrecorded = 0;
        for v in held {
            if c.ships(&v, &locked_parents[i]) {
                left_out[i].tenant_objects += 1;
                continue;
            }
            let key = c.key_of(&v);
            let below = c.within.and_then(|within| v.get(within.key)?.as_str());
            let named_out = key.as_ref().is_some_and(|k| keys.contains(k));
            if named_out || below.is_some_and(|p| parents.contains(p)) {
                report.push(Item::ShippedOnOneSide {
                    subject: subject(key.as_deref().unwrap_or("?")),
                    why: OneSided::Locked { holder: side },
                });
                continue;
            }
            let only_here = key.as_ref().is_some_and(|k| !held_keys[other].contains(k));
            if recorded[other].is_err() && only_here {
                unrecorded += 1;
                continue;
            }
            kept[i].push(v);
        }
        if let (Err(why), true) = (&recorded[other], unrecorded > 0) {
            report.push(Item::ShippedOnOneSide {
                subject: tenant_subject(api.name, Some(c.name)),
                why: OneSided::Unrecorded {
                    side: [Which::A, Which::B][other],
                    count: unrecorded,
                    why: why.clone(),
                },
            });
        }
    }
    Ok(kept)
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

/// What a side holds for the rules of one snippet.
enum SnippetState {
    Held(SnippetRules),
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

/// The subject of a line about tenant-level config: `tenant <api>` or
/// `tenant <api>/<collection>`.
pub fn tenant_subject(api: &str, collection: Option<&str>) -> String {
    match collection {
        None => format!("tenant {}", printable(api)),
        Some(c) => format!("tenant {}/{c}", printable(api)),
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

/// The folders a bound collection exists in, as text for a `?` line.
fn bound_folders(folders: &[&str]) -> String {
    let names: Vec<String> = folders.iter().map(|f| format!("`{f}`")).collect();
    let noun = if names.len() == 1 {
        "folder"
    } else {
        "folders"
    };
    format!("the {noun} {}", names.join(", "))
}

/// What a `?` line says about a selected collection that none of the
/// compared folders has.
pub fn not_served(collection: &str) -> String {
    let bound = client::collection_named(collection).map_or(&[][..], |(_, c)| c.bound_to);
    format!(
        "none of the compared folders has this collection (it exists only in {}), not compared",
        bound_folders(bound)
    )
}

/// The text of a `?` line for `Item::PredefinedNotCompared`, with its
/// subject; `None` for any other item.
pub fn predefined_not_compared<'a>(
    item: &Item,
    shown: &dyn Fn(&Which) -> &'a str,
) -> Option<String> {
    let Item::PredefinedNotCompared {
        side,
        folder_objects,
        snippets,
        tenant_objects,
    } = item
    else {
        return None;
    };
    let mut parts: Vec<String> = Vec::new();
    if *folder_objects > 0 {
        parts.push(format!(
            "{folder_objects} object(s) of predefined snippets in folders"
        ));
    }
    if *snippets > 0 {
        parts.push(format!("{snippets} predefined snippet(s)"));
    }
    if *tenant_objects > 0 {
        parts.push(format!("{tenant_objects} locked tenant-level object(s)"));
    }
    let list = match parts.as_slice() {
        [one] => one.clone(),
        [first, second] => format!("{first} and {second}"),
        _ => format!("{}, {}, and {}", parts[0], parts[1], parts[2]),
    };
    Some(format!(
        "predefined content: {} leaves out what SCM ships with, so the {list} that {} holds \
         are not compared (export with --with-predefined to compare them)",
        shown(side),
        shown(&other_side(*side))
    ))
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
}

/// The text of a `?` line for `Item::ShippedOnOneSide`, with its subject;
/// `None` for any other item.
pub fn shipped_on_one_side<'a>(item: &Item, shown: &dyn Fn(&Which) -> &'a str) -> Option<String> {
    let Item::ShippedOnOneSide { subject, why } = item else {
        return None;
    };
    Some(match why {
        OneSided::Locked { holder } => format!(
            "{subject}: {} holds it as its own object, and {} left it out as content SCM ships \
             with (it is predefined or locked there, or belongs to an object that is), so it is \
             not compared",
            shown(holder),
            shown(&other_side(*holder))
        ),
        OneSided::Unrecorded { side, count, why } => format!(
            "{subject}: {} left out what SCM ships with and does not record which objects of \
             this collection it left out ({}), so the {count} object(s) that only {} holds are \
             not compared; export {} again",
            shown(side),
            printable(why),
            shown(&other_side(*side)),
            shown(side)
        ),
        OneSided::Snippet { holder } => format!(
            "{subject}: {} holds it as a custom snippet, and {} leaves it out as a predefined \
             or read-only snippet, so its objects and their copies in folders are not compared",
            shown(holder),
            shown(&other_side(*holder))
        ),
    })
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

/// Compares the folders named in `only`, or every folder either side lists.
#[cfg(test)]
pub fn compare(a: &Snapshot, b: &Snapshot, only: &[String]) -> Result<Report> {
    compare_in(a, b, only, None)
}

/// As `compare`, limited to `collections` when it is given. Snippet rules
/// are compared when a rule collection is among them. Tenant-level config,
/// which is in no collection, is compared unless the selection is narrower
/// than the default set, as an export decides it. A selected collection
/// that neither side holds gets one `NotHeld` item, so a narrow comparison
/// of nothing does not end in `no differences`.
#[cfg(test)]
pub fn compare_in(
    a: &Snapshot,
    b: &Snapshot,
    only: &[String],
    collections: Option<&[&'static Collection]>,
) -> Result<Report> {
    compare_with(a, b, only, &[], collections)
}

/// As `compare_in`, limited to the snippets `snippets` names when it is not
/// empty (see `compare_selected`).
pub fn compare_with(
    a: &Snapshot,
    b: &Snapshot,
    only: &[String],
    snippets: &[String],
    collections: Option<&[&'static Collection]>,
) -> Result<Report> {
    let every: Vec<&'static Collection> = client::all_collections().collect();
    let whole = collections.is_none_or(client::covers_default);
    compare_selected(a, b, only, snippets, collections.unwrap_or(&every), whole)
}

/// Compares the collections `in_scope`, and tenant-level config when
/// `whole` is set and no folder is named. Without `whole`, a collection in
/// scope that neither side holds gets a `NotHeld` item. Inside a snippet
/// the collections of `in_scope` that exist in one are compared
/// (`client::snippet_collections`).
/// With a selection of snippets: when `snippets` holds
/// a name, or a side holds snippets and no folder (an export limited with
/// `--snippet` alone, whose names then are the selection), the comparison
/// covers those snippets, their definitions when `whole` is set, and the
/// folders `only` names: no folder when `only` is empty, and nothing else
/// of the tenant level. What the selection leaves out gets no line. A
/// selected snippet neither side holds gets a `?` line.
pub fn compare_selected(
    a: &Snapshot,
    b: &Snapshot,
    only: &[String],
    snippets: &[String],
    in_scope: &[&'static Collection],
    whole: bool,
) -> Result<Report> {
    let of_snippets = client::snippet_collections(in_scope);
    let (man_a, man_b) = (&a.manifest, &b.manifest);
    let implied: BTreeSet<String> = [a, b]
        .into_iter()
        .filter(|side| side.snippets_alone())
        .flat_map(|side| side.manifest.snippet_filter.iter().cloned())
        .collect();
    let chosen: Option<BTreeSet<String>> = match (snippets, implied.is_empty()) {
        ([], true) => None,
        ([], false) => Some(implied),
        (named, _) => Some(named.iter().cloned().collect()),
    };
    // A selection that only follows from a side of snippets alone does not
    // drop the folders a side was limited to with `--folder`: that side
    // holds them, and the other side must say why it does not.
    let folders = match (&chosen, only) {
        (Some(_), []) if !snippets.is_empty() => Vec::new(),
        (Some(_), []) => {
            let mut names: Vec<&str> = Vec::new();
            for m in [man_a, man_b].into_iter().filter(|m| !m.filter.is_empty()) {
                for entry in &m.folders {
                    if !names.contains(&entry.name.as_str()) {
                        names.push(&entry.name);
                    }
                }
            }
            names
        }
        _ => folders_to_diff(man_a, man_b, only)?,
    };
    let folders: Vec<&str> = folders
        .into_iter()
        .filter(|f| {
            let only_read = |side: &Snapshot, other: &Manifest| {
                side.lookup_only.contains(*f) && other.folder(f).is_none()
            };
            !only_read(a, man_b) && !only_read(b, man_a)
        })
        .collect();
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    // When a side left out what SCM ships with, that content is taken out
    // of both sides, so it is never an add or a delete.
    let (shipped, mut left_out) = match Snapshot::shipped_between(a, b)? {
        Some((shipped, left_out)) => (Some(shipped), left_out),
        None => (None, [LeftOut::default(), LeftOut::default()]),
    };
    if !whole {
        for c in in_scope {
            if !man_a.may_hold(c.name) && !man_b.may_hold(c.name) {
                items.push(Item::NotHeld { collection: c.name });
            } else if !c.bound_to.is_empty()
                && !folders.iter().any(|f| c.serves(f))
                && (chosen.is_none() || of_snippets.is_empty())
            {
                items.push(Item::NotServed { collection: c.name });
            }
        }
    }
    // A marker and a rule can share a name. Both sides must know their
    // markers for a marker key to pair with the same item on the other side.
    let flag_markers = man_a.snippets.is_some() && man_b.snippets.is_some();
    for folder in folders.iter().copied() {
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
                Absent::SnippetsAlone => Some(Why::FolderInNoSnippetExport(lacks_side)),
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
        for &c in in_scope {
            let place = Place {
                folder: folder.to_string(),
                collection: c.name,
                scope: Scope::Folder,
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
            let [out_a, out_b] = &mut left_out;
            let have_a = a.have(
                folder,
                c,
                flag_markers,
                shipped.as_ref().map(|s| (s, out_a)),
                &mut warnings,
            )?;
            let have_b = b.have(
                folder,
                c,
                flag_markers,
                shipped.as_ref().map(|s| (s, out_b)),
                &mut warnings,
            )?;
            // A bound collection of a renamed folder is not compared. Data
            // that either side holds of it must not vanish without a line.
            let moved = match (&have_a, &have_b) {
                (Have::Moved(holds), other) => Some((Which::A, *holds, other)),
                (other, Have::Moved(holds)) => Some((Which::B, *holds, other)),
                _ => None,
            };
            if let Some((side, holds, other)) = moved {
                let other_holds = match other {
                    Have::Items(loaded) => !loaded.objects.is_empty(),
                    Have::Moved(holds) => *holds,
                    _ => false,
                };
                if (holds || other_holds) && one_sided.is_none() {
                    items.push(Item::NotCompared {
                        folder: folder.to_string(),
                        collection: Some(c.name),
                        why: Why::FolderRenamed(side, c.bound_to),
                    });
                }
                continue;
            }
            let (mut la, mut lb) = match (have_a, have_b) {
                (Have::Items(la), Have::Items(lb)) => (la, lb),
                (Have::Moved(_), _) | (_, Have::Moved(_)) => continue,
                (Have::Unserved, _) | (_, Have::Unserved) => continue,
                (Have::Not(_), Have::Not(_)) => continue,
                // A snapshot of a tenant that does not serve a collection
                // records it as refused for every folder. Against a side
                // that holds nothing there, there is nothing to say.
                (Have::Not(NoData::Refused), Have::Items(held))
                | (Have::Items(held), Have::Not(NoData::Refused))
                    if c.unserved && held.order.is_empty() =>
                {
                    continue
                }
                (Have::Not(no), Have::Items(_)) => {
                    lacking(&mut items, no, Which::A);
                    continue;
                }
                (Have::Items(_), Have::Not(no)) => {
                    lacking(&mut items, no, Which::B);
                    continue;
                }
            };
            if c.server_named {
                pair_server_names(&la, &mut lb);
            }
            // Each side's one entry is the same entry under another name.
            if c.one_entry {
                if let ([one], [other]) = (la.order.as_slice(), lb.order.as_slice()) {
                    if one != other {
                        let renamed = BTreeMap::from([(other.clone(), one.clone())]);
                        rename_entries(&mut lb, &renamed);
                    }
                }
            }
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
    if !of_snippets.is_empty() {
        compare_snippets(
            a,
            b,
            &folders,
            !only.is_empty(),
            chosen.as_ref(),
            &of_snippets,
            shipped.as_ref().map(|s| (s, &mut left_out)),
            &mut items,
            &mut warnings,
        )?;
    }
    // Tenant-level config belongs to no folder and no collection, so a
    // comparison limited to some of either leaves it out. A selection of
    // snippets takes the definitions of those snippets along.
    let tenant_shipped = shipped.as_ref().map(|s| (s, &mut left_out));
    match &chosen {
        Some(names) if whole => {
            compare_definitions(a, b, names, tenant_shipped, &mut items, &mut warnings)?
        }
        Some(_) => {}
        None if only.is_empty() && whole => {
            compare_tenant(a, b, tenant_shipped, &mut items, &mut warnings)?
        }
        None => {}
    }
    // What was taken out of a side that holds predefined content gets one
    // line. A side that left it out itself (a tenant read that way keeps
    // the full listings in memory) gets none.
    // A snippet a side holds as its own and only the other side counts as
    // shipped gets a line whatever the sides hold.
    for (side, out) in [(Which::A, &left_out[0]), (Which::B, &left_out[1])] {
        for name in &out.foreign {
            items.push(Item::ShippedOnOneSide {
                subject: format!("snippet {}", printable(name)),
                why: OneSided::Snippet { holder: side },
            });
        }
    }
    for (side, other, out) in [(Which::A, b, &left_out[1]), (Which::B, a, &left_out[0])] {
        let holder_kept = other.manifest.without_predefined.is_none();
        let n = out.folder_objects + out.snippets.len() + out.tenant_objects;
        if holder_kept && n > 0 {
            items.push(Item::PredefinedNotCompared {
                side,
                folder_objects: out.folder_objects,
                snippets: out.snippets.len(),
                tenant_objects: out.tenant_objects,
            });
        }
    }
    let converted = |m: &Manifest| m.converted_from.is_some();
    match (converted(man_a), converted(man_b)) {
        (true, false) => {
            items = only_converted(
                without_providers(provided_above(items, Which::A, a, b)?),
                Which::A,
            )
        }
        (false, true) => {
            items = only_converted(
                without_providers(provided_above(items, Which::B, a, b)?),
                Which::B,
            )
        }
        _ => {}
    }
    Ok(Report {
        a: (a.shown.clone(), man_a.tsg_id.clone()),
        b: (b.shown.clone(), man_b.tsg_id.clone()),
        items,
        warnings,
    })
}

fn other_side(w: Which) -> Which {
    match w {
        Which::A => Which::B,
        Which::B => Which::A,
    }
}

/// The source a converted snapshot comes from, as a `?` line names it.
fn converted_source() -> &'static str {
    "a Panorama config"
}

/// The items of a comparison with a converted snapshot on side `conv`: an
/// object only the other side holds is no difference of the converted
/// config, which describes only what it holds. Such objects are counted per
/// place and become one `?` line each, so `import` never plans their delete.
fn only_converted(items: Vec<Item>, conv: Which) -> Vec<Item> {
    let mut kept = Vec::new();
    let mut dropped: BTreeMap<(Scope, String, &'static str), usize> = BTreeMap::new();
    for item in items {
        let place = match (&item, conv) {
            (Item::Added { place, .. }, Which::A) | (Item::Deleted { place, .. }, Which::B) => {
                place.clone()
            }
            _ => {
                kept.push(item);
                continue;
            }
        };
        *dropped
            .entry((place.scope, place.folder, place.collection))
            .or_default() += 1;
    }
    for ((scope, folder, collection), n) in dropped {
        let why = Why::OnlyInOther(conv, n);
        // A converted snapshot holds no snippet data, so only folder and
        // tenant places come here; any other place still drops its items.
        kept.push(match scope {
            Scope::Tenant => Item::TenantNotCompared {
                api: folder,
                collection: Some(collection),
                why,
            },
            _ => Item::NotCompared {
                folder,
                collection: Some(collection),
                why,
            },
        });
    }
    kept
}

/// The items without the other side's objects that an `Item::Provided` of
/// the same place names as its provider: the `=` or `~` line accounts for
/// them, so they are not counted again among what only that side holds.
fn without_providers(items: Vec<Item>) -> Vec<Item> {
    let providers: BTreeSet<(String, &'static str, ObjectKey)> = items
        .iter()
        .filter_map(|i| match i {
            Item::Provided {
                place,
                by,
                by_collection,
                also,
                ..
            } => Some(std::iter::once(by).chain(also).map(move |by| {
                (
                    place.folder.clone(),
                    *by_collection,
                    ObjectKey::keyed(by_collection, by, &place.folder),
                )
            })),
            _ => None,
        })
        .flatten()
        .collect();
    if providers.is_empty() {
        return items;
    }
    items
        .into_iter()
        .filter(|i| match i {
            Item::Added { place, key, .. } | Item::Deleted { place, key, .. } => {
                let at = (place.folder.clone(), place.collection, key.object.clone());
                place.scope != Scope::Folder || !providers.contains(&at)
            }
            _ => true,
        })
        .collect()
}

/// One listing of a side with its objects by name, read once per
/// comparison.
struct Indexed {
    items: Vec<Value>,
    by_name: HashMap<String, Vec<usize>>,
}

/// The listings of one side that `provided_above` reads, each loaded once.
struct Listings<'s> {
    side: &'s Snapshot,
    cache: HashMap<(String, &'static str), Option<Rc<Indexed>>>,
}

impl<'s> Listings<'s> {
    fn new(side: &'s Snapshot) -> Self {
        Listings {
            side,
            cache: HashMap::new(),
        }
    }

    fn get(&mut self, folder: &str, collection: &'static str) -> Result<Option<Rc<Indexed>>> {
        let key = (folder.to_string(), collection);
        if let Some(found) = self.cache.get(&key) {
            return Ok(found.clone());
        }
        let loaded = self.side.listing(folder, collection)?.map(|items| {
            let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
            for (i, v) in items.iter().enumerate() {
                if let Some(name) = ObjectKey::keyed(collection, v, folder).name {
                    by_name.entry(name).or_default().push(i);
                }
            }
            Rc::new(Indexed { items, by_name })
        });
        self.cache.insert(key, loaded.clone());
        Ok(loaded)
    }
}

/// (collection, name) to the (folder, label) of each converted object that
/// names it.
type Referrers = HashMap<(&'static str, String), Vec<(String, String)>>;

/// What `provided_above` needs of a comparison, read once.
struct Lookup<'s> {
    mine: Listings<'s>,
    other: Listings<'s>,
    /// The parents the converted side defines.
    parents: BTreeMap<String, String>,
    /// The other side's folder tree, when it has one.
    tree: Option<folders::Tree>,
    /// The snippets the other side has locked (predefined or read-only).
    locked: BTreeSet<String>,
    /// The converted side's own objects by what they name: (collection,
    /// name) to (folder, label) of each object that names it.
    referrers: Option<Referrers>,
    /// The other providers of the settings object `provider` found last.
    also: Vec<Value>,
    /// `provided_prefix` by folder, collection, and kind.
    prefixes: HashMap<(String, &'static str, bool), BTreeSet<String>>,
}

/// The items of a comparison with a converted snapshot on side `conv`, with
/// each object only that side holds in a folder turned into an
/// `Item::Provided` when the other side already lists an object of its name
/// there that a folder above or a snippet defines. For a folder the other
/// side lacks, its listing of the nearest folder above is used, by the
/// parents the converted side defines, and only when the other side has
/// that folder below the parent the converted side gives it. Rules
/// that no snippet holds (`rule_provider`), settings objects that are never
/// written, entries the server names, nameless objects, objects
/// with a value at a secret path on either side, and an object whose own
/// side lists such an object too (the converted config overrides it on
/// purpose) are left as they are. Each listing is read once.
fn provided_above(items: Vec<Item>, conv: Which, a: &Snapshot, b: &Snapshot) -> Result<Vec<Item>> {
    let (mine, other) = match conv {
        Which::A => (a, b),
        Which::B => (b, a),
    };
    let snippets = scope::SETUP.collection(scope::SETUP_SNIPPETS);
    let mut locked: BTreeSet<String> = client::LOCKED_SNIPPETS
        .iter()
        .map(|n| n.to_string())
        .collect();
    if let (Some(c), Some(defined)) = (snippets, other.snippet_definitions()?) {
        let names = defined.iter().filter(|v| c.is_locked(v));
        locked.extend(names.filter_map(|v| c.name_of(v)).map(str::to_string));
    }
    let mut lookup = Lookup {
        mine: Listings::new(mine),
        other: Listings::new(other),
        parents: mine.defined_parents()?,
        tree: other.folder_tree()?,
        locked,
        referrers: None,
        also: Vec::new(),
        prefixes: HashMap::new(),
    };
    let mut out = Vec::with_capacity(items.len());
    // The provided rules, for `without_other_objects`.
    let mut rules: Vec<usize> = Vec::new();
    for item in items {
        let candidate = match (&item, conv) {
            (
                Item::Added {
                    place, key, value, ..
                },
                Which::B,
            )
            | (
                Item::Deleted {
                    place, key, value, ..
                },
                Which::A,
            ) => Some((place, key, value)),
            _ => None,
        };
        let found = match candidate {
            Some((place, key, value)) => provider(&mut lookup, place, key, value)?,
            None => None,
        };
        match (found, candidate) {
            (Some((by, by_collection, same)), Some((place, key, value))) => {
                let named_by = match same {
                    true => Vec::new(),
                    false => lookup.named_by(place, key)?,
                };
                let locked = by["snippet"]
                    .as_str()
                    .is_some_and(|s| lookup.locked.contains(s));
                let also = std::mem::take(&mut lookup.also);
                let ordered =
                    client::collection_named(place.collection).is_some_and(|(_, c)| c.ordered);
                if ordered {
                    rules.push(out.len());
                }
                out.push(Item::Provided {
                    place: place.clone(),
                    key: key.clone(),
                    value: value.clone(),
                    by,
                    by_collection,
                    side: conv,
                    same,
                    locked,
                    named_by,
                    also,
                    names_other: None,
                })
            }
            _ => out.push(item),
        }
    }
    without_other_objects(&mut lookup, &mut out, rules)?;
    Ok(out)
}

/// Marks the provided rules whose text is the same and whose meaning is
/// not (`Item::Provided::names_other`): a rule with the same content as the
/// other side's rule that names an object the other side provides with
/// other content (or under a name a partner collection holds) matches what
/// that side's object says, not what the converted one says. A provided
/// rule with the same content below it in the converted listing of its
/// folder is marked too, because it would be evaluated above a rule that
/// was above it once that rule is created.
fn without_other_objects(lookup: &mut Lookup, out: &mut [Item], rules: Vec<usize>) -> Result<()> {
    if rules.is_empty() {
        return Ok(());
    }
    let mut naming_other: BTreeMap<String, BTreeSet<OtherObject>> = BTreeMap::new();
    for item in out.iter() {
        if let Item::Provided {
            place,
            key,
            by_collection,
            same: false,
            named_by,
            ..
        } = item
        {
            // A copy a lower folder lists is the same object again.
            let object = OtherObject {
                collection: place.collection,
                name: key.object.name.clone().unwrap_or_default(),
                held_in: by_collection,
            };
            for referrer in named_by {
                let entry = naming_other.entry(referrer.clone()).or_default();
                entry.insert(object.clone());
            }
        }
    }
    // The first rule to mark per place, by its index in the converted
    // listing of the folder.
    let mut first: HashMap<(String, &'static str), usize> = HashMap::new();
    let mut at: Vec<(usize, String)> = Vec::with_capacity(rules.len());
    for index in &rules {
        let Item::Provided {
            place, key, same, ..
        } = &out[*index]
        else {
            at.push((0, String::new()));
            continue;
        };
        let name = key.object.name.as_deref().unwrap_or_default();
        let listing = lookup.mine.get(&place.folder, place.collection)?;
        let position = listing.and_then(|l| l.by_name.get(name)?.first().copied());
        let position = position.unwrap_or(0);
        let label = format!("{}/{}/{}", place.folder, place.collection, name);
        if *same && naming_other.contains_key(&label) {
            let entry = first
                .entry((place.folder.clone(), place.collection))
                .or_insert(usize::MAX);
            *entry = (*entry).min(position);
        }
        at.push((position, label));
    }
    for (index, (position, label)) in rules.into_iter().zip(at) {
        let Item::Provided {
            place,
            same,
            names_other,
            ..
        } = &mut out[index]
        else {
            continue;
        };
        let from = first.get(&(place.folder.clone(), place.collection));
        if *same && from.is_some_and(|from| position >= *from) {
            *same = false;
            let objects = naming_other.get(&label);
            *names_other = Some(objects.into_iter().flatten().cloned().collect());
        }
    }
    Ok(())
}

impl Lookup<'_> {
    /// The folder the other side lists for `folder`, or the nearest one
    /// above it by the converted side's parents, when the other side has it
    /// below the parent the converted side gives it.
    fn listed_folder(&self, folder: &str) -> Option<String> {
        let side = self.other.side;
        let has = |name: &str| -> Option<String> {
            let entries = side.manifest.folders.iter();
            let found = entries
                .into_iter()
                .find(|e| e.name == name || e.listed_as.as_deref() == Some(name));
            found.map(|e| e.name.clone())
        };
        let mut at = folder;
        let mut steps = 0;
        loop {
            if let Some(name) = has(at) {
                let wanted = self.parents.get(at).map(|p| config_name(&[side], p));
                let tenant = self.tree.as_ref().and_then(|t| {
                    let line = t.lineage(&name);
                    line.get(1).map(|p| p.to_string())
                });
                return match (wanted, tenant) {
                    (Some(wanted), Some(tenant)) if wanted != tenant => None,
                    _ => Some(name),
                };
            }
            match self.parents.get(at) {
                Some(parent) if steps <= self.parents.len() => {
                    (at, steps) = (parent.as_str(), steps + 1)
                }
                _ => return None,
            }
        }
    }

    /// The labels of the converted side's own objects that name the object
    /// of `key` from `place.folder` or a folder below it.
    fn named_by(&mut self, place: &Place, key: &Key) -> Result<Vec<String>> {
        if self.referrers.is_none() {
            let mut map: Referrers = HashMap::new();
            let side = self.mine.side;
            let folders: Vec<String> = side
                .manifest
                .folders
                .iter()
                .map(|f| f.name.clone())
                .collect();
            let held: Vec<&'static Collection> = client::all_collections()
                .filter(|c| side.manifest.may_hold(c.name))
                .collect();
            for folder in &folders {
                for c in &held {
                    let Some(listing) = self.mine.get(folder, c.name)? else {
                        continue;
                    };
                    for v in &listing.items {
                        let own = ObjectKey::keyed(c.name, v, folder);
                        if own.folder != *folder || own.snippet.is_some() {
                            continue;
                        }
                        let label = format!(
                            "{}/{}/{}",
                            folder,
                            c.name,
                            own.name.as_deref().unwrap_or("(no name)")
                        );
                        for (reference, name) in crate::import::references(c.name, v) {
                            for to in reference.to {
                                map.entry((*to, name.to_string()))
                                    .or_default()
                                    .push((folder.clone(), label.clone()));
                            }
                        }
                    }
                }
            }
            self.referrers = Some(map);
        }
        let Some(name) = key.object.name.clone() else {
            return Ok(Vec::new());
        };
        let map = self.referrers.as_ref().expect("filled above");
        let found = map.get(&(place.collection, name)).map(Vec::as_slice);
        let mut labels: Vec<String> = found
            .unwrap_or_default()
            .iter()
            .filter(|(folder, _)| self.sees(folder, &place.folder))
            .map(|(_, label)| label.clone())
            .collect();
        labels.sort();
        labels.dedup();
        Ok(labels)
    }

    /// True when the converted folder `folder` is `above` or below it, by
    /// the parents the converted side defines.
    fn sees(&self, folder: &str, above: &str) -> bool {
        let mut at = folder;
        for _ in 0..=self.parents.len() {
            if at == above {
                return true;
            }
            match self.parents.get(at) {
                Some(parent) => at = parent,
                None => return false,
            }
        }
        false
    }
}

/// The object the other side lists under the name of `value` at `place`
/// that a folder above or a snippet defines, with its collection and
/// whether it is the same as `value` as a write sends it (see
/// `provided_above`).
fn provider(
    lookup: &mut Lookup,
    place: &Place,
    key: &Key,
    value: &Value,
) -> Result<Option<(Value, &'static str, bool)>> {
    lookup.also.clear();
    if place.scope != Scope::Folder || key.content.is_some() {
        return Ok(None);
    }
    let Some((_, c)) = client::collection_named(place.collection) else {
        return Ok(None);
    };
    if c.server_named {
        return Ok(None);
    }
    // A settings object that is never written keeps its own note: no flag
    // could create it.
    let single = c.identity == client::Identity::Single;
    if single && matches!(c.writes, client::Writes::Never(_)) {
        return Ok(None);
    }
    // An object that gets a fresh secret when it is created (a local
    // user) is written although its secret cannot be sent, so it is looked
    // up like any other.
    if c.holds_unsendable_secret(value) && c.new_secret.is_none() {
        return Ok(None);
    }
    let Some(name) = key.object.name.as_deref() else {
        return Ok(None);
    };
    if c.ordered {
        // The copy of a rule a converted folder above defines is that
        // folder's rule, and is looked up at its own place.
        if key.object.folder != place.folder || key.object.snippet.is_some() {
            return Ok(None);
        }
        return rule_provider(lookup, place, c, name, value);
    }
    let elsewhere = |collection: &str, listed: &str, v: &Value| {
        let found = ObjectKey::keyed(collection, v, listed);
        found.name.as_deref() == Some(name) && found != key.object
    };
    let own = lookup.mine.get(&place.folder, c.name)?;
    let overridden = own.as_ref().is_some_and(|l| {
        let at = l.by_name.get(name).map(Vec::as_slice).unwrap_or_default();
        at.iter()
            .any(|&i| elsewhere(c.name, &place.folder, &l.items[i]))
    });
    if overridden {
        return Ok(None);
    }
    let Some(folder) = lookup.listed_folder(&place.folder) else {
        return Ok(None);
    };
    if let Some(listing) = lookup.other.get(&folder, c.name)? {
        let at = listing
            .by_name
            .get(name)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let mut above = at
            .iter()
            .map(|&i| &listing.items[i])
            .filter(|v| elsewhere(c.name, &folder, v));
        if let Some(first) = above.next() {
            // A folder can list a settings object from more than one place
            // above it, and which one is in effect was never seen: the
            // converted object has the same content only when all of them
            // have it. The one shown differs when any does, and among
            // those (or among all, when none differs) one of a predefined
            // or read-only snippet comes first, so its warning is printed.
            let rest: Vec<&Value> = match single {
                true => above.collect(),
                false => Vec::new(),
            };
            let Some(ours) = written_form(c, value) else {
                return Ok(None);
            };
            let all: Vec<&Value> = std::iter::once(first).chain(rest).collect();
            let mut differs = Vec::with_capacity(all.len());
            for by in &all {
                let secret = c.holds_unsendable_secret(by);
                // A named object with a secret provides nothing: the
                // secret note of the write applies. A settings object with
                // one cannot be compared, so it counts as other content:
                // a create would take its place, secret included, and that
                // is never planned without a word (second review of item
                // 42). Its written form holds the placeholder.
                // When the converted object itself can be written (its
                // secret was read from the Panorama config), the object
                // above counts as other content, so that nothing is
                // created over it without a word (review of item 58).
                // The same holds for an object that gets a fresh secret
                // when it is created (a local user): no secret note stops
                // that create (end-of-round review).
                if secret && !single && c.holds_unsendable_secret(value) && c.new_secret.is_none() {
                    return Ok(None);
                }
                // An entry of a predefined catalog has no written form and
                // provides nothing.
                let Some(theirs) = written_form(c, by) else {
                    return Ok(None);
                };
                // A private key that only one side carries is no part of
                // the content: no listing holds it (as in `differ`).
                let listed = |v: &Value| {
                    let mut v = v.clone();
                    if let (Some(k), Some(fields)) = (c.keyed, v.as_object_mut()) {
                        fields.remove(k.key);
                        fields.remove(k.passphrase);
                    }
                    v
                };
                differs.push(secret || listed(&theirs) != listed(&ours));
            }
            let same = !differs.contains(&true);
            let locked = |v: &Value| {
                let snippet = v["snippet"].as_str();
                snippet.is_some_and(|s| lookup.locked.contains(s))
            };
            let rank = |i: usize| (differs[i] == same, !locked(all[i]), i);
            let shown = (0..all.len()).min_by_key(|&i| rank(i)).expect("not empty");
            let by = all[shown].clone();
            let also: Vec<Value> = all
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != shown)
                .map(|(_, v)| (*v).clone())
                .collect();
            lookup.also = also;
            return Ok(Some((by, c.name, same)));
        }
    }
    let partners = client::SHARED_NAMES.iter().filter(|g| g.contains(&c.name));
    for partner in partners.flat_map(|g| g.iter()).filter(|p| **p != c.name) {
        let Some(listing) = lookup.other.get(&folder, partner)? else {
            continue;
        };
        let at = listing
            .by_name
            .get(name)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let found = at.iter().map(|&i| &listing.items[i]).find(|v| {
            let at = ObjectKey::keyed(partner, v, &folder);
            at.folder != place.folder || at.snippet.is_some()
        });
        if let Some(by) = found {
            return Ok(Some((by.clone(), partner, false)));
        }
    }
    Ok(None)
}

/// Keys the server gives a rule of a collection when a create leaves them
/// out (seen on the lab tenant, "Item 21 findings"), with the value it
/// gives. A provider's rule that has one of them where the converted rule
/// has nothing holds it from the server, not from its author.
const RULE_SERVER_DEFAULTS: &[(&str, &str, &str)] = &[
    ("security-rules", "policy_type", "\"Security\""),
    ("security-rules", "log_end", "true"),
    ("security-rules", "log_setting", "\"Cortex Data Lake\""),
    ("security-rules-post", "policy_type", "\"Security\""),
    ("security-rules-post", "log_end", "true"),
    ("security-rules-post", "log_setting", "\"Cortex Data Lake\""),
    (
        "authentication-rules",
        "authentication_enforcement",
        "\"default-no-captive-portal\"",
    ),
    (
        "authentication-rules-post",
        "authentication_enforcement",
        "\"default-no-captive-portal\"",
    ),
    ("pbf-rules", "source_user", "[\"any\"]"),
    ("pbf-rules-post", "source_user", "[\"any\"]"),
];

/// `theirs` without the keys of `RULE_SERVER_DEFAULTS` for `collection`
/// that hold the server's value and that `ours` does not have.
fn without_server_defaults(collection: &str, theirs: &Value, ours: &Value) -> Value {
    let Value::Object(map) = theirs else {
        return theirs.clone();
    };
    let mut map = map.clone();
    for (c, k, v) in RULE_SERVER_DEFAULTS {
        if *c != collection || ours[*k] != Value::Null {
            continue;
        }
        let default = crate::json::parse(v).expect("a JSON literal");
        if map.get(*k) == Some(&default) {
            map.remove(*k);
        }
    }
    Value::Object(map)
}

/// The parent of each folder that the folder definitions of `side`
/// (`tenant/setup/folders.yaml`, or the setup listing of a tenant side)
/// name, by config name; empty when the side holds no definitions.
fn other_parents(side: &Snapshot) -> Result<BTreeMap<String, String>> {
    let Some(c) = scope::SETUP.collections.iter().find(|c| c.is_folders) else {
        return Ok(BTreeMap::new());
    };
    let Some(defined) = side.tenant_listing(&scope::SETUP, c)? else {
        return Ok(BTreeMap::new());
    };
    let name_of = |item: &Value, key: &str| -> Option<String> {
        let listed = item.get(key)?.as_str()?;
        Some(config_name(&[side], listed))
    };
    Ok(defined
        .iter()
        .filter_map(|item| Some((name_of(item, "name")?, name_of(item, "parent")?)))
        .collect())
}

/// The rule of `name` that the other side already evaluates above the own
/// rules of the folder of `place`, with whether it is the same as `value`
/// as a write sends it: a rule of a snippet attached to the folder or to a
/// folder above it, or a rule of a folder above, whichever that side lists first.
/// For a snippet: a snippet holds one list of rules
/// per rulebase path, under the pre collection, and its marker sits in the
/// pre rulebase, so only a rule of a pre rulebase is looked up. A skipped
/// rule is evaluated where the snippet's marker is, above the folder's own
/// rules, so a rule counts only when every rule above it in the converted
/// listing of its folder is in that snippet too, with the same content and
/// in the same order: otherwise skipping it would change what matches first.
/// A snippet the other side did not read (a locked one, read without
/// predefined content) provides nothing.
fn rule_provider(
    lookup: &mut Lookup,
    place: &Place,
    c: &'static Collection,
    name: &str,
    value: &Value,
) -> Result<Option<(Value, &'static str, bool)>> {
    if c.rulebase() != Some(client::Rulebase::Pre) {
        return Ok(None);
    }
    let of_snippet = snippet_rule(lookup, place, c, name, value)?;
    let above = above_rule(lookup, place, c, name, value)?;
    // When a snippet and a folder above both hold a rule of the name, the
    // one the other side lists first is the one it evaluates first.
    let folder_first = match (&of_snippet, &above) {
        (Some(s), Some(a)) => {
            marker_index(lookup, place, c, &s.snippet)?.is_some_and(|marker| a.index < marker)
        }
        (None, Some(_)) => true,
        _ => false,
    };
    let (by, same) = match (folder_first, of_snippet, above) {
        (true, _, Some(a)) => (a.by, a.same),
        (false, Some(s), _) => (s.by, s.same),
        _ => return Ok(None),
    };
    // A rule of this name with other content is said whatever is above it:
    // it is never created without a word under a rule of its name.
    if !same {
        return Ok(Some((by, c.name, false)));
    }
    let key = (place.folder.clone(), c.name, folder_first);
    if !lookup.prefixes.contains_key(&key) {
        let names = provided_prefix(lookup, place, c, folder_first)?;
        lookup.prefixes.insert(key.clone(), names);
    }
    match lookup.prefixes[&key].contains(name) {
        true => Ok(Some((by, c.name, true))),
        false => Ok(None),
    }
}

/// The names of the rules at the top of the converted listing of the folder
/// of `place` that the other side already evaluates in that order, with the
/// same content: all in one snippet, or (`above`) all in the folders above.
/// The other side's pre listing of a folder holds the rules of the folders
/// above it first, in the order they are evaluated, and then the folder's
/// own, so a rule of a folder above is evaluated above every rule the
/// folder itself defines, as a snippet's rule is at the snippet's marker.
/// A rule below one that is not provided this way would be evaluated above
/// a rule that was above it, so the run ends at the first such rule; a run
/// is never a mix of snippet rules and rules of folders above. It is
/// computed once for a folder and collection (item 47 bug review: per rule
/// it was quadratic).
fn provided_prefix(
    lookup: &mut Lookup,
    place: &Place,
    c: &'static Collection,
    above: bool,
) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    let Some(own) = lookup.mine.get(&place.folder, c.name)? else {
        return Ok(names);
    };
    let mut last: Option<usize> = None;
    let mut snippet: Option<String> = None;
    for v in &own.items {
        let Some(name) = v["name"].as_str() else {
            break;
        };
        let index = match above {
            true => match above_rule(lookup, place, c, name, v)? {
                Some(m) if m.same => m.index,
                _ => break,
            },
            false => match snippet_rule(lookup, place, c, name, v)? {
                Some(m) if m.same && snippet.as_ref().is_none_or(|s| *s == m.snippet) => {
                    snippet = Some(m.snippet);
                    m.index
                }
                _ => break,
            },
        };
        if last.is_some_and(|l| index <= l) {
            break;
        }
        last = Some(index);
        names.insert(name.to_string());
    }
    Ok(names)
}

/// Where the other side's listing for the folder of `place` holds the
/// marker of `snippet`, which is where it evaluates that snippet's rules.
fn marker_index(
    lookup: &mut Lookup,
    place: &Place,
    c: &'static Collection,
    snippet: &str,
) -> Result<Option<usize>> {
    let Some(folder) = lookup.listed_folder(&place.folder) else {
        return Ok(None);
    };
    let Some(listing) = lookup.other.get(&folder, c.name)? else {
        return Ok(None);
    };
    let side = lookup.other.side;
    let at = listing.by_name.get(snippet).map(Vec::as_slice);
    let found = at
        .unwrap_or_default()
        .iter()
        .find(|&&i| side.manifest.is_marker(&listing.items[i], &folder));
    Ok(found.copied())
}

/// A rule of a folder above that `rule_provider` found in the
/// other side's listing: its place in that listing, the rule, and whether
/// it has the converted rule's content.
struct AboveRule {
    index: usize,
    by: Value,
    same: bool,
}

/// The rule of `name` that the other side lists for the folder of `place`
/// and that a folder above defines. A snippet marker, a rule without the
/// content every rule of its rulebase carries (a marker of a side without
/// snippet data, or a stub), and the folder's own rule are no such rule.
fn above_rule(
    lookup: &mut Lookup,
    place: &Place,
    c: &'static Collection,
    name: &str,
    value: &Value,
) -> Result<Option<AboveRule>> {
    let Some(folder) = lookup.listed_folder(&place.folder) else {
        return Ok(None);
    };
    let Some(listing) = lookup.other.get(&folder, c.name)? else {
        return Ok(None);
    };
    let side = lookup.other.side;
    let at = listing.by_name.get(name).map(Vec::as_slice);
    for &index in at.unwrap_or_default() {
        let by = &listing.items[index];
        let marker = side.manifest.is_marker(by, &folder);
        let stub = c.content_key.is_some_and(|key| by.get(key).is_none());
        if marker || stub || by.get("snippet").is_some() {
            continue;
        }
        // In the listing of the folder itself, its own rule is the same
        // rule and not one above it.
        let from = by["folder"].as_str().unwrap_or(folder.as_str());
        if folder == place.folder && from == place.folder {
            continue;
        }
        if c.holds_unsendable_secret(by) {
            return Ok(None);
        }
        let (Some(theirs), Some(ours)) = (written_form(c, by), written_form(c, value)) else {
            return Ok(None);
        };
        let theirs = without_server_defaults(c.name, &theirs, &ours);
        return Ok(Some(AboveRule {
            index,
            by: by.clone(),
            same: theirs == ours,
        }));
    }
    Ok(None)
}

/// A rule of a snippet that `rule_provider` found: the snippet, the rule's
/// place in the snippet's list, the rule (with its snippet), and whether it
/// has the converted rule's content.
struct SnippetRule {
    snippet: String,
    index: usize,
    by: Value,
    same: bool,
}

/// The first rule of `name` in the snippets the other side attaches to the
/// folder of `place` or to a folder above it, nearest folder first.
fn snippet_rule(
    lookup: &mut Lookup,
    place: &Place,
    c: &'static Collection,
    name: &str,
    value: &Value,
) -> Result<Option<SnippetRule>> {
    let Some(of_snippet) = c.snippet_collection() else {
        return Ok(None);
    };
    let Some(folder) = lookup.listed_folder(&place.folder) else {
        return Ok(None);
    };
    let side = lookup.other.side;
    let Some(snippets) = side.manifest.snippets.as_ref() else {
        return Ok(None);
    };
    // The other side's tree can know only the folders that side read (an
    // import pull limited to the snapshot's folders), so the line goes on
    // with that side's folder definitions and then with the parents the
    // converted side defines.
    let defined = other_parents(side)?;
    let mut line = vec![folder.clone()];
    for _ in 0..=(defined.len() + lookup.parents.len()) {
        let at = line.last().expect("never empty").clone();
        let from_tree = lookup
            .tree
            .as_ref()
            .and_then(|t| t.lineage(&at).get(1).map(|p| p.to_string()));
        let parent = from_tree
            .or_else(|| defined.get(&at).cloned())
            .or_else(|| lookup.parents.get(&at).map(|p| config_name(&[side], p)));
        match parent {
            Some(parent) if !parent.is_empty() && !line.contains(&parent) => line.push(parent),
            _ => break,
        }
    }
    for at in &line {
        for snippet in snippets.attached.get(at).into_iter().flatten() {
            let Some(rules) = side.snippet_listing(snippet, of_snippet.name)? else {
                continue;
            };
            let Some(index) = rules.iter().position(|v| v["name"].as_str() == Some(name)) else {
                continue;
            };
            let by = &rules[index];
            if c.holds_unsendable_secret(by) {
                return Ok(None);
            }
            let (Some(theirs), Some(ours)) = (written_form(c, by), written_form(c, value)) else {
                return Ok(None);
            };
            let theirs = without_server_defaults(c.name, &theirs, &ours);
            let mut by = by.clone();
            if by["snippet"] == Value::Null {
                if let Value::Object(map) = &mut by {
                    map.insert("snippet".to_string(), Value::String(snippet.clone()));
                }
            }
            return Ok(Some(SnippetRule {
                snippet: snippet.clone(),
                index,
                by,
                same: theirs == ours,
            }));
        }
    }
    Ok(None)
}

/// Compares the rules of the snippets in scope (see `snippets_in_scope`),
/// by name. Rules a side does not hold are never reported as added or
/// deleted: a side written before snippet rules were exported gets one
/// `SnippetNotCompared` item for all of them, and a snippet one side holds
/// and the other skipped or does not name gets one of its own.
#[allow(clippy::too_many_arguments)]
fn compare_snippets(
    a: &Snapshot,
    b: &Snapshot,
    folders: &[&str],
    marked_only: bool,
    chosen: Option<&BTreeSet<String>>,
    of_snippets: &[&'static Collection],
    mut shipped: Option<(&Shipped, &mut [LeftOut; 2])>,
    items: &mut Vec<Item>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    // With a selection, the snippets that follow the compared folders and
    // the selected ones; without folders, the selected ones alone.
    let mut names = match (chosen, folders) {
        (Some(_), []) => BTreeSet::new(),
        _ => {
            let mut names = a.snippets_in_scope(folders, marked_only)?;
            names.extend(b.snippets_in_scope(folders, marked_only)?);
            names
        }
    };
    names.extend(chosen.into_iter().flatten().cloned());
    let on_neither_side = |name: &String| Item::SnippetNotCompared {
        snippet: Some(name.clone()),
        collection: None,
        why: Why::SnippetOnNeitherSide,
    };
    let lacking = match (&a.manifest.snippets, &b.manifest.snippets) {
        (Some(_), Some(_)) => None,
        (None, None) => {
            items.extend(chosen.into_iter().flatten().map(on_neither_side));
            return Ok(());
        }
        (None, Some(_)) => Some(Which::A),
        (Some(_), None) => Some(Which::B),
    };
    if let Some(side) = lacking {
        // A manifest that lists its collections and no rulebase among them
        // comes from an export limited with `--collection`, not from the
        // time before snippet rules were exported.
        let listed = match side {
            Which::A => &a.manifest.collections,
            Which::B => &b.manifest.collections,
        };
        let is_rulebase =
            |name: &String| client::collection_named(name).is_some_and(|(_, c)| c.ordered);
        let converted = match side {
            Which::A => a.manifest.converted_from.is_some(),
            Which::B => b.manifest.converted_from.is_some(),
        };
        let why = match (
            converted,
            !listed.is_empty() && !listed.iter().any(is_rulebase),
        ) {
            (true, _) => Why::SnippetsNotConverted(side),
            (false, true) => Why::SnippetsNotSelected(side),
            (false, false) => Why::SnippetsNotExported(side),
        };
        if !names.is_empty() {
            items.push(Item::SnippetNotCompared {
                snippet: None,
                collection: None,
                why,
            });
        }
        return Ok(());
    }
    // A rule collection only one side's snippets hold is never compared.
    let (held_a, held_b) = (a.snippet_collections(), b.snippet_collections());
    let holds = |held: &[&Collection], c: &Collection| held.iter().any(|h| h.name == c.name);
    let mut both: Vec<&'static Collection> = Vec::new();
    let mut lacking: Vec<(&'static Collection, Which)> = Vec::new();
    for &c in of_snippets {
        match (holds(&held_a, c), holds(&held_b, c)) {
            (true, true) => both.push(c),
            (false, true) => lacking.push((c, Which::A)),
            (true, false) => lacking.push((c, Which::B)),
            (false, false) => {}
        }
    }
    // A snapshot from before item 20 holds only the rules of its snippets,
    // so it lacks more than a hundred collections. Those get one line.
    for side in [Which::A, Which::B] {
        let mine: Vec<&'static Collection> = lacking
            .iter()
            .filter(|(_, s)| *s == side)
            .map(|(c, _)| *c)
            .collect();
        if names.is_empty() {
            continue;
        }
        if mine.len() > MANY_COLLECTIONS {
            let other = match side {
                Which::A => held_b.len(),
                Which::B => held_a.len(),
            };
            items.push(Item::SnippetNotCompared {
                snippet: None,
                collection: None,
                why: Why::SnippetCollectionsNotExported(side, mine.len(), other),
            });
            continue;
        }
        for c in mine {
            items.push(Item::SnippetNotCompared {
                snippet: None,
                collection: Some(c.name),
                why: Why::SnippetCollectionNotExported(side),
            });
        }
    }
    for name in names {
        let not_compared = |why: Why| Item::SnippetNotCompared {
            snippet: Some(name.clone()),
            collection: None,
            why,
        };
        let states = (a.snippet_state(&name)?, b.snippet_state(&name)?);
        // A snippet SCM ships with is not compared when a side left that
        // content out: the side that holds it is counted.
        if let Some((_, left_out)) = shipped.as_mut().filter(|(s, _)| s.snippet(&name)) {
            let held = [
                matches!(states.0, SnippetState::Held(_)),
                matches!(states.1, SnippetState::Held(_)),
            ];
            for (out, _) in left_out.iter_mut().zip(held).filter(|(_, held)| *held) {
                match out.own.snippet(&name) {
                    true => out.snippets.insert(name.clone()),
                    false => out.foreign.insert(name.clone()),
                };
            }
            if held.contains(&true) {
                continue;
            }
        }
        let (rules_a, rules_b) = match states {
            (SnippetState::Held(rules_a), SnippetState::Held(rules_b)) => (rules_a, rules_b),
            (SnippetState::Held(_), SnippetState::Skipped) => {
                items.push(not_compared(Why::SnippetSkipped(Which::B)));
                continue;
            }
            (SnippetState::Skipped, SnippetState::Held(_)) => {
                items.push(not_compared(Why::SnippetSkipped(Which::A)));
                continue;
            }
            // A snippet the other side's tenant does not have is a real
            // difference: its objects are compared with nothing.
            (SnippetState::Held(rules), SnippetState::Absent) if b.lacks_snippet(&name)? => {
                (rules, SnippetRules::new())
            }
            (SnippetState::Absent, SnippetState::Held(rules)) if a.lacks_snippet(&name)? => {
                (SnippetRules::new(), rules)
            }
            (SnippetState::Held(_), SnippetState::Absent) => {
                items.push(not_compared(match b.covers_snippet(&name) {
                    true => Why::SnippetNotHeld(Which::B),
                    false => Why::SnippetNotSelected(Which::B),
                }));
                continue;
            }
            (SnippetState::Absent, SnippetState::Held(_)) => {
                items.push(not_compared(match a.covers_snippet(&name) {
                    true => Why::SnippetNotHeld(Which::A),
                    false => Why::SnippetNotSelected(Which::A),
                }));
                continue;
            }
            _ => {
                if chosen.is_some_and(|names| names.contains(&name)) {
                    items.push(on_neither_side(&name));
                }
                continue;
            }
        };
        let of = |rules: &SnippetRules, c: &Collection| -> Vec<Value> {
            let found = rules.iter().find(|(held, _)| held.name == c.name);
            found.map(|(_, items)| items.clone()).unwrap_or_default()
        };
        for c in &both {
            let place = Place {
                folder: name.clone(),
                collection: c.name,
                scope: Scope::Snippet,
            };
            let mut la = a.load(of(&rules_a, c), &place, false, warnings)?;
            let mut lb = b.load(of(&rules_b, c), &place, false, warnings)?;
            if !c.ordered {
                diff_collection(&place, &la, &lb, (false, false), items);
                continue;
            }
            pair_copies(&mut la, &mut lb);
            diff_collection(&place, &la, &lb, (true, true), items);
            diff_order(&place, &la, &lb, items);
        }
    }
    Ok(())
}

/// Compares the definitions of the snippets `names` holds, which is the
/// tenant-level part of a comparison limited to some snippets. A side
/// without the definitions gets one `?` line when the other side defines
/// one of those snippets.
fn compare_definitions(
    a: &Snapshot,
    b: &Snapshot,
    names: &BTreeSet<String>,
    shipped: Option<(&Shipped, &mut [LeftOut; 2])>,
    items: &mut Vec<Item>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let api = &scope::SETUP;
    let Some(c) = api.collection(scope::SETUP_SNIPPETS) else {
        return Ok(());
    };
    let selected = |found: Vec<Value>| -> Vec<Value> {
        let named = |v: &Value| {
            c.name_of(v)
                .is_some_and(|n| names.contains(n) && a.covers_snippet(n) && b.covers_snippet(n))
        };
        found.into_iter().filter(named).collect()
    };
    let lack = |have: &TenantHave, side: Which| match have {
        TenantHave::NoTenantData => (None, Why::TenantNotExported(side)),
        TenantHave::ApiNotExported => (None, Why::TenantApiNotExported(side)),
        TenantHave::Not(no) => (Some(c.name), Why::Collection(*no, side)),
        TenantHave::Items(_) => (Some(c.name), Why::Collection(NoData::NotExported, side)),
    };
    let (items_a, items_b) = match (a.tenant_have(api, c)?, b.tenant_have(api, c)?) {
        (TenantHave::Items(items_a), TenantHave::Items(items_b)) => (items_a, items_b),
        (have_a, have_b) => {
            let one_sided = match (have_a, have_b) {
                (TenantHave::Items(held), other) => Some((held, other, Which::B)),
                (other, TenantHave::Items(held)) => Some((held, other, Which::A)),
                _ => None,
            };
            if let Some((held, other, side)) = one_sided {
                if !selected(held).is_empty() {
                    let (collection, why) = lack(&other, side);
                    items.push(Item::TenantNotCompared {
                        api: api.name.to_string(),
                        collection,
                        why,
                    });
                }
            }
            return Ok(());
        }
    };
    let place = Place {
        folder: api.name.to_string(),
        collection: c.name,
        scope: Scope::Tenant,
    };
    let (mut items_a, mut items_b) = (selected(items_a), selected(items_b));
    if let Some((shipped, left_out)) = shipped {
        [items_a, items_b] =
            split_shipped(a, b, api, c, [items_a, items_b], shipped, left_out, items)?;
    }
    let la = a.load(items_a, &place, false, warnings)?;
    let lb = b.load(items_b, &place, false, warnings)?;
    diff_collection(&place, &la, &lb, (false, false), items);
    Ok(())
}

/// Compares the collections of every tenant-level API by object name. Data
/// a side does not hold is never reported as added or deleted: a side
/// without any tenant-level data, or without this API, gets one
/// `TenantNotCompared` item for the API when the other side holds
/// something of it, and a collection only one side holds gets one of its
/// own. Nothing is reported for data both sides lack.
fn compare_tenant(
    a: &Snapshot,
    b: &Snapshot,
    mut shipped: Option<(&Shipped, &mut [LeftOut; 2])>,
    items: &mut Vec<Item>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    for api in scope::TENANT_APIS {
        let mut held: Vec<(&'static TenantCollection, TenantHave, TenantHave)> = Vec::new();
        for c in api.collections {
            held.push((c, a.tenant_have(api, c)?, b.tenant_have(api, c)?));
        }
        // The first collection says whether a side has the API at all.
        let whole = |have: &TenantHave, side: Which| match have {
            TenantHave::NoTenantData => Some(Why::TenantNotExported(side)),
            TenantHave::ApiNotExported => Some(Why::TenantApiNotExported(side)),
            _ => None,
        };
        let holds = |pick: &dyn Fn(&(&TenantCollection, TenantHave, TenantHave)) -> bool| {
            held.iter().any(pick)
        };
        let Some((_, first_a, first_b)) = held.first() else {
            continue;
        };
        let lacking = match (whole(first_a, Which::A), whole(first_b, Which::B)) {
            (Some(_), Some(_)) => continue,
            (Some(why), None) => Some((why, holds(&|h| matches!(h.2, TenantHave::Items(_))))),
            (None, Some(why)) => Some((why, holds(&|h| matches!(h.1, TenantHave::Items(_))))),
            (None, None) => None,
        };
        if let Some((why, other_holds)) = lacking {
            if other_holds {
                items.push(Item::TenantNotCompared {
                    api: api.name.to_string(),
                    collection: None,
                    why,
                });
            }
            continue;
        }
        for (c, have_a, have_b) in held {
            let lack = |have: &TenantHave| match have {
                TenantHave::Not(no) => *no,
                _ => NoData::NotExported,
            };
            let (items_a, items_b) = match (have_a, have_b) {
                (TenantHave::Items(items_a), TenantHave::Items(items_b)) => (items_a, items_b),
                (TenantHave::Items(_), other) => {
                    items.push(Item::TenantNotCompared {
                        api: api.name.to_string(),
                        collection: Some(c.name),
                        why: Why::Collection(lack(&other), Which::B),
                    });
                    continue;
                }
                (other, TenantHave::Items(_)) => {
                    items.push(Item::TenantNotCompared {
                        api: api.name.to_string(),
                        collection: Some(c.name),
                        why: Why::Collection(lack(&other), Which::A),
                    });
                    continue;
                }
                _ => continue,
            };
            // Two older snapshots hold the same part and are compared.
            let old = |side: &Snapshot| {
                !snapshot::written_since(&side.manifest.tool_version, c.whole_since)
            };
            if c.whole_since > (0, 0) && old(a) != old(b) {
                items.push(Item::TenantNotCompared {
                    api: api.name.to_string(),
                    collection: Some(c.name),
                    why: Why::TenantOlderForm(if old(a) { Which::A } else { Which::B }),
                });
                continue;
            }
            let place = Place {
                folder: api.name.to_string(),
                collection: c.name,
                scope: Scope::Tenant,
            };
            // A side that was limited with `--snippet` defines only the
            // snippets it names, so no other definition is compared.
            let definitions = scope::SETUP.collection(scope::SETUP_SNIPPETS);
            let (items_a, items_b) = match definitions.is_some_and(|d| std::ptr::eq(d, c)) {
                false => (items_a, items_b),
                true => {
                    let covered = |v: &Value| {
                        c.name_of(v)
                            .is_none_or(|n| a.covers_snippet(n) && b.covers_snippet(n))
                    };
                    let keep = |found: Vec<Value>| found.into_iter().filter(covered).collect();
                    (keep(items_a), keep(items_b))
                }
            };
            let (items_a, items_b) = match shipped.as_mut() {
                None => (items_a, items_b),
                Some((shipped, left_out)) => {
                    let [items_a, items_b] =
                        split_shipped(a, b, api, c, [items_a, items_b], shipped, left_out, items)?;
                    (items_a, items_b)
                }
            };
            let items_b = match a.manifest.tsg_id == b.manifest.tsg_id {
                true => items_b,
                false => same_but_files(c, &items_a, items_b),
            };
            let la = a.load(items_a, &place, false, warnings)?;
            let lb = b.load(items_b, &place, false, warnings)?;
            diff_collection(&place, &la, &lb, (false, false), items);
        }
    }
    // Files of an API this version does not know are not read, and that
    // must not look like agreement.
    let mut unknown: Vec<(&str, Which)> = Vec::new();
    for (snapshot, side) in [(a, Which::A), (b, Which::B)] {
        for entry in snapshot.manifest.tenant.iter().flatten() {
            let known = scope::api(&entry.api).is_some();
            if !known && entry.has_dir() && !unknown.iter().any(|(api, _)| *api == entry.api) {
                unknown.push((&entry.api, side));
            }
        }
    }
    for (api, side) in unknown {
        items.push(Item::TenantNotCompared {
            api: api.to_string(),
            collection: None,
            why: Why::TenantApiUnknown(side),
        });
    }
    Ok(())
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
    /// True for a snippet marker in a rulebase when both sides record
    /// their snippets, so that a rule with the marker's name has another
    /// key.
    pub marker: bool,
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
        if self.marker {
            fields.push("\"marker\":true".to_string());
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

/// Pairs the entries of a collection whose new entries the server names
/// itself (`Collection::server_named`). An entry whose key only `b` holds
/// and one whose key only `a` holds are one entry when they are equal
/// without `name`, because the same entry gets another name in each tenant
/// and when it is made again by hand. Entries pair in the order given, the
/// first free partner first. The result maps each paired key of `b` to its
/// partner in `a`. The import planner uses it for the order check too.
pub fn pair_by_content<K: Ord + Clone>(a: &[(K, &Value)], b: &[(K, &Value)]) -> BTreeMap<K, K> {
    let without_name = |v: &Value| {
        let mut v = v.clone();
        if let Some(fields) = v.as_object_mut() {
            fields.remove("name");
        }
        v
    };
    let in_a: BTreeSet<&K> = a.iter().map(|(k, _)| k).collect();
    let in_b: BTreeSet<&K> = b.iter().map(|(k, _)| k).collect();
    let mut free: Vec<(&K, Value)> = a
        .iter()
        .filter(|(k, _)| !in_b.contains(k))
        .map(|(k, v)| (k, without_name(v)))
        .collect();
    let mut pairs = BTreeMap::new();
    for (k, v) in b.iter().filter(|(k, _)| !in_a.contains(k)) {
        let v = without_name(v);
        if let Some(at) = free.iter().position(|(_, other)| *other == v) {
            let (partner, _) = free.remove(at);
            pairs.insert(k.clone(), partner.clone());
        }
    }
    pairs
}

/// Gives each entry of `b` that `pair_by_content` pairs with an entry of
/// `a` the key and the name of that entry, so the pair is no difference and
/// keeps its place for the order comparison.
fn pair_server_names(a: &Loaded, b: &mut Loaded) {
    let side = |l: &Loaded| -> Vec<(Key, Value)> {
        l.order
            .iter()
            .filter_map(|k| l.objects.get(k).map(|v| (k.clone(), v.clone())))
            .collect()
    };
    let (sa, sb) = (side(a), side(b));
    let ra: Vec<(Key, &Value)> = sa.iter().map(|(k, v)| (k.clone(), v)).collect();
    let rb: Vec<(Key, &Value)> = sb.iter().map(|(k, v)| (k.clone(), v)).collect();
    let renamed = pair_by_content(&ra, &rb);
    rename_entries(b, &renamed);
}

/// Gives each entry of `b` that `renamed` names the key and the name it maps
/// to.
fn rename_entries(b: &mut Loaded, renamed: &BTreeMap<Key, Key>) {
    for (old, new) in renamed {
        let Some(mut value) = b.objects.remove(old) else {
            continue;
        };
        if let (Some(fields), Some(name)) = (value.as_object_mut(), &new.object.name) {
            fields.insert("name".to_string(), Value::from(name.as_str()));
        }
        b.objects.insert(new.clone(), value);
    }
    for k in &mut b.order {
        if let Some(new) = renamed.get(k) {
            *k = new.clone();
        }
    }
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
            format!(
                "{label} {}\n",
                printable(&snapshot::masked_text(&k.as_json(folder)))
            )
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
    let (before, after) = order_lines(place.listed(), a, b);
    items.push(Item::OrderChanged {
        place: place.clone(),
        before,
        after,
    });
}

/// The items of the second side, where an object that differs from the
/// first side's object of its key only in the ids of uploaded files
/// (`scope::Asset`) is that object. Each tenant gives an uploaded file an
/// id of its own and never gives the file back, so between two tenants
/// such ids say nothing: a file in the same place on both sides is no
/// difference. A place that only one side fills is one.
fn same_but_files(c: &TenantCollection, first: &[Value], second: Vec<Value>) -> Vec<Value> {
    if c.assets.is_empty() {
        return second;
    }
    let by_key: BTreeMap<String, &Value> = first
        .iter()
        .filter_map(|v| Some((c.key_of(v)?, v)))
        .collect();
    let places =
        |v: &Value| -> Vec<String> { c.assets_of(v).into_iter().map(|(at, ..)| at).collect() };
    second
        .into_iter()
        .map(|item| {
            let twin = c.key_of(&item).and_then(|key| by_key.get(&key).copied());
            match twin {
                Some(twin)
                    if *twin != item
                        && !c.holds_no_id_at_a_file(twin)
                        && !c.holds_no_id_at_a_file(&item)
                        && places(twin) == places(&item)
                        && c.without_assets(twin) == c.without_assets(&item) =>
                {
                    twin.clone()
                }
                _ => item,
            }
        })
        .collect()
}

/// The secret paths of the collection of `place`. Whatever a printed
/// object holds there is masked, whatever its form.
fn secret_paths(place: &Place) -> &'static [&'static str] {
    match place.scope {
        Scope::Tenant => place.tenant_collection().map_or(&[][..], |c| c.secrets),
        _ => client::collection_named(place.collection).map_or(&[][..], |(_, c)| c.secrets),
    }
}

/// True when two objects of one key differ. The keys only an export adds
/// to an object with a private key (`client::Keyed`) are no part of the
/// comparison: no listing holds them, and the API encrypts a key anew for
/// every export.
fn differ(place: &Place, a: &Value, b: &Value) -> bool {
    if a == b {
        return false;
    }
    // A secret a converted snapshot holds as plain text cannot be compared
    // with what a tenant lists in its place, so the secret fields are no
    // part of the comparison of such a pair.
    // The same holds for a text an export kept against a snapshot from
    // before such texts were kept. Two plain texts are compared.
    let plain = |v: &Value| snapshot::plain_outside_secrets(v, &[]);
    if plain(a) || plain(b) {
        let secrets = secret_paths(place);
        let (at_a, at_b) = (
            snapshot::secret_values(a, secrets),
            snapshot::secret_values(b, secrets),
        );
        let hidden = |v: &Value| v.as_str() == Some(snapshot::SECRET_PLACEHOLDER);
        let unknown = |x: &Value, y: &Value| {
            (hidden(x) && snapshot::plain_text(y).is_some())
                || (hidden(y) && snapshot::plain_text(x).is_some())
        };
        if at_a.len() != at_b.len()
            || at_a
                .iter()
                .zip(&at_b)
                .any(|(x, y)| x != y && !unknown(x, y))
        {
            return true;
        }
        let (mut a, mut b) = (a.clone(), b.clone());
        snapshot::hide_secret_values(&mut a, secrets);
        snapshot::hide_secret_values(&mut b, secrets);
        if plain(&a) || plain(&b) {
            return true;
        }
        return differ(place, &a, &b);
    }
    let keyed = match place.scope {
        Scope::Tenant => None,
        _ => client::collection_named(place.collection).and_then(|(_, c)| c.keyed),
    };
    match keyed {
        // A `null` under the key is how the tenant side of an import says
        // that the object was asked and has no key.
        Some(keyed) => {
            let lost = matches!(a.get(keyed.key), Some(Value::Null)) && b.get(keyed.key).is_some();
            lost || keyed.as_listed(a) != keyed.as_listed(b)
        }
        None => true,
    }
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
        recorded.then(|| side.position(k, place.listed())).flatten()
    };
    for (k, vb) in &b.objects {
        match a.objects.get(k) {
            None => items.push(Item::Added {
                place: place.clone(),
                key: k.clone(),
                value: vb.clone(),
                position: position(b, recorded.1, k),
            }),
            Some(va) if differ(place, va, vb) => items.push(Item::Modified {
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
        Why::FolderInNoSnippetExport(s) => format!(
            "not exported to {} (that export was limited with --snippet and holds no folder), \
             not compared",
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
        Why::SnippetsNotConverted(s) => format!(
            "not in {}, which was converted from a Panorama config and holds no snippet, not \
             compared",
            shown(s)
        ),
        Why::SnippetsNotExported(s) => format!(
            "not exported to {} (written before snippet rules were exported), not compared",
            shown(s)
        ),
        Why::SnippetsNotSelected(s) => format!(
            "not exported to {} (it was limited with --collection to no rulebase, and when it \
             was written an export read only the rules of a snippet), not compared",
            shown(s)
        ),
        Why::SnippetNotHeld(s) => format!(
            "not exported to {} (the snippet is attached to no folder that export covers, and \
             that export did not read the snippets that are attached to none), not compared",
            shown(s)
        ),
        Why::SnippetSkipped(s) => format!(
            "not available in {} (the API did not list it), not compared",
            shown(s)
        ),
        Why::SnippetNotSelected(s) => format!(
            "not exported to {} (that export was limited with --snippet to other snippets), \
             not compared",
            shown(s)
        ),
        Why::SnippetOnNeitherSide => "neither side holds this snippet, not compared".to_string(),
        Why::SnippetCollectionNotExported(s) => format!(
            "not exported to {} (its snippets hold no file of this collection), not compared",
            shown(s)
        ),
        Why::SnippetCollectionsNotExported(s, lacks, of) => format!(
            "{lacks} of the {of} collections of a snippet are not exported to {} (it holds only \
             the rules of its snippets, or was limited with --collection), not compared",
            shown(s)
        ),
        Why::TenantNotExported(s) => format!(
            "not exported to {} (written before tenant-level config was exported, or limited \
             with --folder), not compared",
            shown(s)
        ),
        Why::TenantApiNotExported(s) => format!(
            "not exported to {} (its manifest does not list this API), not compared",
            shown(s)
        ),
        Why::TenantOlderForm(s) => format!(
            "{} was written by an older version, whose exports held only a part of these \
             objects, so they are not compared (export again to compare or import them)",
            shown(s)
        ),
        Why::TenantApiUnknown(s) => format!(
            "{} holds it, and this version of scmuggler does not know that API, not compared",
            shown(s)
        ),
        Why::OnlyInOther(s, n) => format!(
            "{n} object(s) that {} holds and {} lacks are not compared, because {} was converted \
             from {} and holds only what it converted",
            shown(&other_side(*s)),
            shown(s),
            shown(s),
            converted_source()
        ),
        Why::FolderRenamed(s, bound) => format!(
            "{} holds this folder under another name (--map-folder), and this collection \
             exists only in {}, not compared",
            shown(s),
            bound_folders(bound)
        ),
    }
}

/// The subject of a `?` line about snippet rules, escaped: every snippet,
/// one rule collection of every snippet, one snippet, or one rule
/// collection of one snippet.
pub fn snippet_subject(snippet: &Option<String>, collection: Option<&str>, why: &Why) -> String {
    if matches!(
        why,
        Why::SnippetCollectionsNotExported(..)
            | Why::SnippetsNotSelected(_)
            | Why::SnippetsNotConverted(_)
    ) {
        return "snippets".to_string();
    }
    match (snippet, collection) {
        (None, None) => "snippet rules".to_string(),
        (None, Some(c)) if client::collection_named(c).is_some_and(|(_, c)| c.ordered) => {
            format!("snippet rules/{c}")
        }
        (None, Some(c)) => format!("snippets/{c}"),
        (Some(name), None) => format!("snippet {}", printable(name)),
        (Some(name), Some(c)) => format!("snippet {}/{c}", printable(name)),
    }
}

/// The report as text, every line included. Everything that comes from a
/// snapshot or a tenant goes through `printable`, so it cannot send escape
/// sequences to the terminal or reorder a line.
#[cfg(test)]
pub fn render(report: &Report) -> String {
    render_listing(report, true)
}

/// Whether a line is left out of the short form of the report: a `?` line
/// or a `=` line, which say what was not compared and what a folder above
/// or a snippet already provides, and change nothing. A `=` line of a
/// predefined or read-only provider stays, because it says that content
/// updates can change the provider.
fn listed_only(item: &Item) -> bool {
    matches!(
        item,
        Item::NotCompared { .. }
            | Item::NotHeld { .. }
            | Item::NotServed { .. }
            | Item::SnippetNotCompared { .. }
            | Item::TenantNotCompared { .. }
            | Item::PredefinedNotCompared { .. }
            | Item::ShippedOnOneSide { .. }
            | Item::Provided {
                same: true,
                locked: false,
                ..
            }
    )
}

/// The report as text. With `all` false (the default of the command), the
/// `?` and `=` lines are left out and a last line counts the differences and
/// what was left out; `-v` gives `all`.
pub fn render_listing(report: &Report, all: bool) -> String {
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
            place.shown(),
            place.collection,
            key.label(place.listed())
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
    let body = |place: &Place, key: &Key, value: &Value, sign: char| -> String {
        let secrets = secret_paths(place);
        match key.content {
            None => String::new(),
            Some(_) => yaml::emit(&snapshot::masked(&snapshot::disguised(value, secrets)))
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
        if !all && listed_only(item) {
            continue;
        }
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
            Item::NotHeld { collection } => {
                out.push_str(&format!("? {collection}: {NOT_HELD}\n"));
            }
            Item::PredefinedNotCompared { .. } => {
                let line = predefined_not_compared(item, &shown).unwrap_or_default();
                out.push_str(&format!("? {line}\n"));
            }
            Item::ShippedOnOneSide { .. } => {
                let line = shipped_on_one_side(item, &shown).unwrap_or_default();
                out.push_str(&format!("? {line}\n"));
            }
            Item::NotServed { collection } => {
                out.push_str(&format!("? {collection}: {}\n", not_served(collection)));
            }
            Item::SnippetNotCompared {
                snippet,
                collection,
                why,
            } => {
                let reason = why_not_compared(why, &shown);
                let subject = snippet_subject(snippet, *collection, why);
                out.push_str(&format!("? {subject}: {reason}\n"));
            }
            Item::TenantNotCompared {
                api,
                collection,
                why,
            } => {
                let reason = why_not_compared(why, &shown);
                out.push_str(&format!(
                    "? {}: {reason}\n",
                    tenant_subject(api, *collection)
                ));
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
                out.push_str(&body(place, key, value, '+'));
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
                out.push_str(&body(place, key, value, '-'));
            }
            Item::Modified {
                place,
                key,
                before,
                after,
            } => {
                out.push_str(&format!("M {}\n", label(place, key)));
                let secrets = secret_paths(place);
                let (before, after) = (
                    snapshot::disguised(before, secrets),
                    snapshot::disguised(after, secrets),
                );
                let (before, after) = snapshot::shown_pair(&before, &after);
                let text =
                    linediff::unified(&yaml::emit(&before), &yaml::emit(&after), CONTEXT_LINES);
                out.push_str(&indented(&text, true));
            }
            Item::Provided {
                place,
                key,
                value,
                by,
                by_collection,
                side,
                same,
                locked,
                named_by,
                names_other,
                ..
            } => {
                let label = label(place, key);
                let at = provided_by(by, *locked);
                if let Some(objects) = names_other {
                    out.push_str(&format!(
                        "~ {label}: {at} has a rule of this name with the same content, {}; \
                         an import plans it like any rule of this folder unless --use-inherited \
                         is given\n",
                        names_other_text(objects)
                    ));
                } else if *same {
                    out.push_str(&format!(
                        "= {label}: already provided by {at} with the same content\n"
                    ));
                } else if *by_collection != place.collection {
                    out.push_str(&format!(
                        "~ {label}: {at} has an object of this name in {by_collection}, and the \
                         API refuses a name that {by_collection} holds in the same folder (across \
                         folders this was not tried), so it cannot be created here\n"
                    ));
                    out.push_str(&named_by_line(named_by));
                } else {
                    let c = client::collection_named(place.collection).map(|(_, c)| c);
                    let rule = c.is_some_and(|c| c.ordered);
                    if rule {
                        out.push_str(&format!(
                            "~ {label}: {at} has a rule of this name with other content, which \
                             the tenant evaluates above this folder's own rules, so the converted \
                             rule's policy is not in the tenant\n"
                        ));
                    } else {
                        out.push_str(&format!(
                            "~ {label}: {at} has this object with other content, and creating \
                             it here would override it\n"
                        ));
                    }
                    out.push_str(&named_by_line(named_by));
                    let form = |v: &Value| match c {
                        Some(c) => written_form(c, v).unwrap_or_else(|| v.clone()),
                        None => v.clone(),
                    };
                    let ours = form(value);
                    let theirs = without_server_defaults(place.collection, &form(by), &ours);
                    let (before, after) = match side {
                        Which::A => (ours, theirs),
                        Which::B => (theirs, ours),
                    };
                    let (before, after) = snapshot::shown_pair(&before, &after);
                    let text =
                        linediff::unified(&yaml::emit(&before), &yaml::emit(&after), CONTEXT_LINES);
                    out.push_str(&indented(&text, true));
                }
            }
            Item::OrderChanged {
                place,
                before,
                after,
            } => {
                out.push_str(&format!(
                    "O {}/{}: order changed\n",
                    place.shown(),
                    place.collection
                ));
                let text = linediff::unified(&before.concat(), &after.concat(), CONTEXT_LINES);
                out.push_str(&indented(&text, false));
            }
        }
    }
    if !all {
        out.push_str(&short_summary(report));
        return out;
    }
    match (
        report.differences(),
        report.not_compared(),
        report.provided(),
    ) {
        (0, 0, 0) => out.push_str("no differences\n"),
        (0, n, p) => {
            let mut parts = Vec::new();
            if p > 0 {
                parts.push(format!("{p} provided by a folder above"));
            }
            if n > 0 {
                parts.push(format!("{n} marked `?` not compared"));
            }
            out.push_str(&format!(
                "no differences in what was compared; {}\n",
                parts.join(", ")
            ));
        }
        _ => {}
    }
    out
}

/// The last line of the short form of the report: the number of
/// differences, and what the short form left out with the flag that lists
/// it.
fn short_summary(report: &Report) -> String {
    let n = report.not_compared();
    // A folder only one side has is counted only when none of its objects
    // is: its objects are the differences, and an empty one is one.
    let listed = |folder: &str| {
        report.items.iter().any(|i| match i {
            Item::Added { place, .. } | Item::Deleted { place, .. } => {
                place.scope == Scope::Folder && place.folder == folder
            }
            _ => false,
        })
    };
    let covered = report
        .items
        .iter()
        .filter(|i| matches!(i, Item::FolderOnlyIn { folder, .. } if listed(folder)))
        .count();
    let d = report.differences() - covered;
    let p = report.items.iter().filter(|i| listed_only(i)).count() - n;
    let mut left_out = Vec::new();
    if p > 0 {
        left_out.push(format!("{p} already provided"));
    }
    if n > 0 {
        left_out.push(format!("{n} marked `?` not compared"));
    }
    let hidden = match left_out.is_empty() {
        true => String::new(),
        false => format!("{} (-v lists them)", left_out.join(", ")),
    };
    match (d, hidden.is_empty()) {
        (0, true) => "no differences\n".to_string(),
        (0, false) => format!("no differences in what was compared; {hidden}\n"),
        (d, true) => format!("{d} difference(s)\n"),
        (d, false) => format!("{d} difference(s); {hidden}\n"),
    }
}

/// The line under a `~` line that names the converted objects that name
/// the object, which an import holds back with it; empty when none does.
fn named_by_line(names: &[String]) -> String {
    if names.is_empty() {
        return String::new();
    }
    format!(
        "  named by {}, which an import holds back too unless --use-inherited is given\n",
        short_names(names, 5)
    )
}

/// At most `most` names in backticks, escaped, and a count of the rest.
pub fn short_names(names: &[String], most: usize) -> String {
    let mut shown: Vec<String> = names
        .iter()
        .take(most)
        .map(|n| format!("`{}`", printable(n)))
        .collect();
    if names.len() > most {
        shown.push(format!("and {} more", names.len() - most));
    }
    shown.join(", ")
}

/// Why a rule the other side holds with the same content is not taken as
/// provided (`Item::Provided::names_other`).
pub fn names_other_text(objects: &[OtherObject]) -> String {
    if objects.is_empty() {
        return "but a rule above it in this folder is not taken as provided".to_string();
    }
    let mut parts = Vec::new();
    let other: Vec<String> = objects
        .iter()
        .filter(|o| !o.partner())
        .map(|o| format!("`{}` ({})", printable(&o.name), o.collection))
        .collect();
    if !other.is_empty() {
        parts.push(format!(
            "{}, which the tenant holds with other content than the converted one",
            other.join(", ")
        ));
    }
    for o in objects.iter().filter(|o| o.partner()) {
        parts.push(format!(
            "`{}`, which the tenant holds in {} where the converted one is in {}",
            printable(&o.name),
            o.held_in,
            o.collection
        ));
    }
    format!(
        "but it names {}, so the tenant's rule does not mean the same",
        parts.join(", and ")
    )
}

/// Where the object of an `Item::Provided` is defined, as its line says it.
/// An object of a predefined or read-only snippet (`locked`) can change
/// with a content update of the tenant.
pub fn provided_by(by: &Value, locked: bool) -> String {
    match (by["snippet"].as_str(), by["folder"].as_str()) {
        (Some(snippet), _) if locked => format!(
            "snippet `{}` (predefined; it can change with content updates)",
            printable(snippet)
        ),
        (Some(snippet), _) => format!("snippet `{}`", printable(snippet)),
        (None, Some(folder)) => format!("folder `{}`", printable(folder)),
        (None, None) => "a folder above".to_string(),
    }
}

/// The unified diff of a converted object (`-`) against the object the
/// tenant provides in its place (`+`), both as a write sends them, indented
/// and escaped for a terminal.
pub fn provided_diff(collection: &str, converted: &Value, tenants: &Value) -> String {
    let c = client::collection_named(collection).map(|(_, c)| c);
    let form = |v: &Value| match c {
        Some(c) => written_form(c, v).unwrap_or_else(|| v.clone()),
        None => v.clone(),
    };
    let ours = form(converted);
    let theirs = without_server_defaults(collection, &form(tenants), &ours);
    let (ours, theirs) = snapshot::shown_pair(&ours, &theirs);
    let text = linediff::unified(&yaml::emit(&ours), &yaml::emit(&theirs), CONTEXT_LINES);
    text.lines()
        .map(|l| format!("  {}\n", printable(l)))
        .collect()
}

/// The keys an import leaves out of every write body.
pub const NOT_WRITTEN: &[&str] = &["override_loc", "override_type"];

/// An object as a write sends it, without the container it names: the
/// canonical form without `folder`, `snippet`, and the keys no write
/// carries. Two objects of one collection with the same form give the same
/// object wherever they are defined. `None` for an item `canonicalize`
/// leaves out (an entry of a predefined catalog), which no write sends.
pub fn written_form(c: &Collection, value: &Value) -> Option<Value> {
    let mut body = snapshot::canonicalize_keeping(vec![value.clone()], c, true).pop()?;
    if let Some(fields) = body.as_object_mut() {
        for key in NOT_WRITTEN.iter().chain(&["folder", "snippet"]) {
            fields.remove(*key);
        }
    }
    c.drop_refused_empties(&mut body);
    Some(body)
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
                // So have the listings behind a predefined catalog.
                for c in client::ON_REQUEST_PATHS
                    .iter()
                    .filter(|c| c.catalog.is_some())
                {
                    if self.refused.contains(&(*folder, c.name)) {
                        t.respond_catalog(400, REFUSAL);
                    } else {
                        let data = self
                            .items
                            .iter()
                            .find(|(f, n, _)| f == folder && *n == c.name)
                            .map(|(_, _, items)| items.clone())
                            .unwrap_or_default();
                        let total = data.len();
                        t.respond_catalog(200, &json!({"data": data, "total": total}).to_string());
                    }
                }
                // The shaped collections have a queue of their own.
                for c in client::SHAPED_PATHS.iter().filter(|c| c.serves(folder)) {
                    if self.refused.contains(&(*folder, c.name)) {
                        t.respond_shaped_for(c.name, 400, REFUSAL);
                        continue;
                    }
                    let data = self
                        .items
                        .iter()
                        .find(|(f, n, _)| f == folder && *n == c.name)
                        .map(|(_, _, items)| items.clone())
                        .unwrap_or_default();
                    t.respond_shaped_for(c.name, 200, &client::answer_of(c, &data));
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
        run_as(a, b, only, false, clients)
    }

    /// As `run_with`; with `exact`, as `--no-children` runs it.
    fn run_as(
        a: &str,
        b: &str,
        only: &[&str],
        exact: bool,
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
        let limits = Limits {
            folders: &only,
            exact,
            ..Limits::default()
        };
        let result = run_limited(a, b, limits, &mut connect, &mut out);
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
            // Without `--folder` the folder definitions are compared too.
            let mut expected = vec!["folder Branch is only in tenant:lab", "D Branch/tags/t"];
            if only.is_empty() {
                expected.push("D tenant setup/folders/Branch");
            }
            assert_eq!(lines(&out)[2..], expected);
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
            refused: client::default_collections()
                .map(|c| ("Links", c.name))
                .collect(),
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
            snippets: None,
            tenant: None,
            converted_from: None,
            snippet_filter: Vec::new(),
            without_predefined: None,
            secrets_kept: false,
            tenant_secrets: false,
            files: None,
        };
        Snapshot::pulled(
            shown,
            Pulled {
                device_scoped: Vec::new(),
                manifest,
                files,
                ids: Default::default(),
                tree: Default::default(),
                warnings: Vec::new(),
                tenant_warnings: Vec::new(),
                refused_parents: Vec::new(),
                unserved: Default::default(),
                left_out: Default::default(),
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
            scope: Scope::Folder,
        };
        let key = |name: &str| Key {
            object: ObjectKey::of(&json!({"name": name}), "Shared"),
            content: None,
            marker: false,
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
    /// Item 33: an object a folder above provides with the same content is
    /// no difference, and the closing line counts it; one with other content
    /// is a `~` line with the objects that name it. Driven through the
    /// provider lookup of a converted snapshot against a model tenant.
    #[test]
    fn a_provided_object_is_counted_and_is_no_difference() {
        use crate::sim::{Home, Sim};
        let base = Scratch::new("diff-provided");
        let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All"), ("F", "ngfw-shared")]);
        for (name, fqdn) in [("x", "x.example.com"), ("y", "tenant.example.com")] {
            sim.seed(
                "addresses",
                Home::folder("All"),
                &json!({"name": name, "fqdn": fqdn}),
            );
        }
        let root = crate::xml::parse(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG'><address><entry name='x'><fqdn>x.example.com</fqdn></entry>\
             <entry name='y'><fqdn>y.example.com</fqdn></entry></address><address-group>\
             <entry name='g'><static><member>y</member></static></entry></address-group>\
             </entry></device-group></entry></devices></config>",
        )
        .unwrap();
        let opts = crate::panorama::Options {
            shared_folder: "All".to_string(),
            device_groups: vec![("DG".to_string(), "F".to_string())],
            ..Default::default()
        };
        let c = crate::panorama::convert(&root, &opts).unwrap();
        let dir = base.join("converted");
        export::write_built(&dir, &c.manifest, &c.files).unwrap();
        let conv = Snapshot::open(&dir).unwrap();
        let only = ["F".to_string()];
        let reading = export::Wanted::for_export(client::default_collections().collect());
        let pulled =
            export::pull(&mut sim.client(), "tsg-lab", &only, &reading, Purpose::Diff).unwrap();
        let live = Snapshot::pulled("tenant:lab", pulled);
        let report = compare(&conv, &live, &only).unwrap();
        assert_eq!(report.provided(), 1, "{:?}", report.items);
        let text = render(&report);
        assert!(
            text.contains(
                "= F/addresses/x: already provided by folder `All` with the same content\n"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "~ F/addresses/y: folder `All` has this object with other content, and \
                 creating it here would override it\n  named by `F/address-groups/g`, which \
                 an import holds back too unless --use-inherited is given\n"
            ),
            "{text}"
        );
        assert!(
            text.contains("  -fqdn: y.example.com\n  +fqdn: tenant.example.com\n"),
            "{text}"
        );
        assert!(!report.clean());
        let provided = report
            .items
            .iter()
            .filter(|i| matches!(i, Item::Provided { .. }))
            .count();
        assert_eq!(
            report.differences(),
            report.items.len() - report.not_compared() - 1
        );
        assert_eq!(provided, 2);
        // Only same-content items leave the comparison clean.
        let same: Vec<Item> = report
            .items
            .iter()
            .filter(|i| matches!(i, Item::Provided { same: true, .. }))
            .cloned()
            .collect();
        let clean = Report {
            items: same,
            warnings: Vec::new(),
            ..report
        };
        assert!(clean.clean());
        assert!(render(&clean)
            .ends_with("no differences in what was compared; 1 provided by a folder above\n"));
    }

    /// Review of item 40 (security): a `=` line whose provider is an object
    /// of a predefined or read-only snippet carries the warning that its
    /// content can change with content updates. The short form of `diff`
    /// drops every `=` line and counts it as "provided by a folder above",
    /// so that warning is gone from the default output.
    #[test]
    fn rev40v_sec_the_short_form_keeps_the_warning_of_a_predefined_provider() {
        use crate::sim::{Home, Sim};
        let base = Scratch::new("diff-rev40v-sec");
        let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All"), ("F", "ngfw-shared")]);
        for (name, fqdn) in [("x", "x.example.com"), ("y", "tenant.example.com")] {
            sim.seed(
                "addresses",
                Home::folder("All"),
                &json!({"name": name, "fqdn": fqdn}),
            );
        }
        let root = crate::xml::parse(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG'><address><entry name='x'><fqdn>x.example.com</fqdn></entry>\
             <entry name='y'><fqdn>y.example.com</fqdn></entry></address><address-group>\
             <entry name='g'><static><member>y</member></static></entry></address-group>\
             </entry></device-group></entry></devices></config>",
        )
        .unwrap();
        let opts = crate::panorama::Options {
            shared_folder: "All".to_string(),
            device_groups: vec![("DG".to_string(), "F".to_string())],
            ..Default::default()
        };
        let c = crate::panorama::convert(&root, &opts).unwrap();
        let dir = base.join("converted");
        export::write_built(&dir, &c.manifest, &c.files).unwrap();
        let conv = Snapshot::open(&dir).unwrap();
        let only = ["F".to_string()];
        let reading = export::Wanted::for_export(client::default_collections().collect());
        let pulled =
            export::pull(&mut sim.client(), "tsg-lab", &only, &reading, Purpose::Diff).unwrap();
        let live = Snapshot::pulled("tenant:lab", pulled);
        let report = compare(&conv, &live, &only).unwrap();
        let mut items: Vec<Item> = report
            .items
            .iter()
            .filter(|i| matches!(i, Item::Provided { same: true, .. }))
            .cloned()
            .collect();
        for i in &mut items {
            if let Item::Provided { locked, by, .. } = i {
                *locked = true;
                *by = json!({"name": "x", "snippet": "default"});
            }
        }
        let locked = Report {
            items,
            warnings: Vec::new(),
            ..report
        };
        assert!(render_listing(&locked, true).contains("predefined"));
        let short = render_listing(&locked, false);
        assert!(short.contains("predefined"), "{short}");
    }

    /// Security audit: a snapshot file can hold an item of a collection that
    /// leaves out the predefined catalog (`regions`, `applications`) with
    /// `snippet: predefined-snippet` (hand-edited, or a shared file). When
    /// the other side is a converted snapshot that holds an object of that
    /// name in the folder, the provider lookup calls `written_form`, whose
    /// `canonicalize` drops the item, and `.expect("canonicalize keeps every
    /// item")` panics: `diff` ends with status 101 and prints nothing. The
    /// import planner's `body` has the same `expect`.
    #[test]
    fn audit_a_predefined_catalog_item_in_a_listing_does_not_crash_the_comparison() {
        let mut conv = memory_of(
            "converted",
            "regions",
            vec![json!({"name": "r", "folder": "Shared", "address": ["10.0.0.0/8"]})],
        );
        conv.manifest.converted_from = Some("panorama".to_string());
        let other = memory_of(
            "other",
            "regions",
            vec![json!({"name": "r", "folder": "All", "snippet": "predefined-snippet"})],
        );
        let run = std::panic::catch_unwind(|| compare(&conv, &other, &[]).map(|r| render(&r)));
        assert!(
            run.is_ok(),
            "diff panicked on an item of the predefined catalog in the other side's listing"
        );
    }

    #[test]
    fn render_prints_a_report_built_by_hand() {
        let place = Place {
            folder: "F\u{1b}".to_string(),
            collection: "security-rules",
            scope: Scope::Folder,
        };
        let key = Key {
            object: ObjectKey::of(&json!({"name": "r2"}), "F\u{1b}"),
            content: None,
            marker: false,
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

    /// Mutation review of item 40: the short form leaves out every kind of
    /// `?` line and a `=` line, keeps a `~` line, and counts what it left
    /// out; `-v` lists them all.
    #[test]
    fn rev40v_mut_the_short_form_leaves_out_every_kind_of_question_line() {
        let place = Place {
            folder: "Shared".to_string(),
            collection: "addresses",
            scope: Scope::Folder,
        };
        let key = |name: &str| Key {
            object: ObjectKey::of(&json!({"name": name}), "Shared"),
            content: None,
            marker: false,
        };
        let provided = |name: &str, same: bool| Item::Provided {
            place: place.clone(),
            key: key(name),
            value: json!({"name": name, "fqdn": "a.example"}),
            by: json!({"name": name, "folder": "All", "fqdn": "b.example"}),
            by_collection: "addresses",
            side: Which::B,
            same,
            locked: false,
            named_by: Vec::new(),
            also: Vec::new(),
            names_other: None,
        };
        let report = Report {
            a: ("left".to_string(), "1".to_string()),
            b: ("right".to_string(), "2".to_string()),
            items: vec![
                Item::NotCompared {
                    folder: "G".to_string(),
                    collection: None,
                    why: Why::FolderSkipped(Which::B),
                },
                Item::NotHeld {
                    collection: "addresses",
                },
                Item::NotServed {
                    collection: "remote-networks",
                },
                Item::SnippetNotCompared {
                    snippet: None,
                    collection: None,
                    why: Why::SnippetsNotExported(Which::B),
                },
                Item::TenantNotCompared {
                    api: "airs".to_string(),
                    collection: None,
                    why: Why::FolderSkipped(Which::B),
                },
                Item::PredefinedNotCompared {
                    side: Which::B,
                    folder_objects: 1,
                    snippets: 0,
                    tenant_objects: 0,
                },
                Item::ShippedOnOneSide {
                    subject: "tenant x/y/z".to_string(),
                    why: OneSided::Locked { holder: Which::A },
                },
                provided("same", true),
                provided("other", false),
            ],
            warnings: Vec::new(),
        };
        let short = render_listing(&report, false);
        assert!(
            !short
                .lines()
                .any(|l| l.starts_with("? ") || l.starts_with("= ")),
            "{short}"
        );
        assert!(short.lines().any(|l| l.starts_with("~ ")), "{short}");
        assert!(
            short.ends_with(
                "\n1 difference(s); 1 already provided, 7 marked `?` not compared \
                 (-v lists them)\n"
            ),
            "{short}"
        );
        let all = render_listing(&report, true);
        assert_eq!(
            all.lines().filter(|l| l.starts_with("? ")).count(),
            7,
            "{all}"
        );
        assert_eq!(
            all.lines().filter(|l| l.starts_with("= ")).count(),
            1,
            "{all}"
        );
    }

    /// Mutation review of item 40: a converted side without snippets gets
    /// its own line, also when its collections name no rulebase, and on
    /// either side of the comparison.
    #[test]
    fn rev40v_mut_a_converted_side_without_snippets_says_so_on_either_side() {
        let new = snippet_side(
            "new",
            shared_rules(),
            vec![("s-all", Some(vec![snippet_rule("r", "s-all", "allow")]))],
        );
        let mut conv = memory_of(
            "conv",
            "addresses",
            vec![json!({"name": "a", "folder": "Shared", "fqdn": "a.example"})],
        );
        conv.manifest.converted_from = Some("panorama".to_string());
        assert!(conv.manifest.snippets.is_none());
        let line = "? snippets: not in conv, which was converted from a Panorama config \
                    and holds no snippet, not compared\n";
        for text in [rendered(&conv, &new, &[]), rendered(&new, &conv, &[])] {
            assert!(text.contains(line), "{text}");
        }
    }

    /// Bug review of item 40: the short summary counts the line
    /// `folder X is only in ...` as a difference next to the `A` lines of
    /// that folder's objects, so one added object reads as `2 difference(s)`.
    #[test]
    fn rev40v_bug_a_folder_only_in_one_side_is_not_counted_on_top_of_its_objects() {
        let place = Place {
            folder: "New".to_string(),
            collection: "addresses",
            scope: Scope::Folder,
        };
        let key = Key {
            object: ObjectKey::of(&json!({"name": "a1"}), "New"),
            content: None,
            marker: false,
        };
        let report = Report {
            a: ("left".to_string(), "1".to_string()),
            b: ("right".to_string(), "2".to_string()),
            items: vec![
                Item::FolderOnlyIn {
                    folder: "New".to_string(),
                    side: Which::B,
                },
                Item::Added {
                    place,
                    key,
                    value: json!({"name": "a1"}),
                    position: None,
                },
            ],
            warnings: Vec::new(),
        };
        let text = render_listing(&report, false);
        assert!(text.ends_with("\n1 difference(s)\n"), "{text}");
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
        snapshot::write_every_file(&snap);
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
            // Such a manifest lists no collections, so the tenant side
            // reads the seven that exports of that time wrote.
            assert_eq!(t.requests().len(), 2 + snapshot::FIRST_COLLECTIONS.len());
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
        let (result, out) = run_as(
            snap.to_str().unwrap(),
            "tenant:lab",
            &["All"],
            true,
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

    /// Item 31: a folder named with `--folder` brings the folders below it.
    mod children {
        use super::*;

        fn tag(name: &str, folder: &str) -> Value {
            json!({"name": name, "folder": folder})
        }

        /// `All` with `Mid` and `Other` below it and `Leaf` below `Mid`,
        /// each with one tag of its own. `leaf_tag` names the tag of `Leaf`.
        fn deep(leaf_tag: &str) -> Tenant {
            Tenant {
                folders: vec![
                    ("All", ""),
                    ("Mid", "All"),
                    ("Leaf", "Mid"),
                    ("Other", "All"),
                ],
                items: vec![
                    ("Mid", "tags", vec![tag("mid", "Mid")]),
                    ("Leaf", "tags", vec![tag(leaf_tag, "Leaf")]),
                    ("Other", "tags", vec![tag("other", "Other")]),
                ],
                refused: Vec::new(),
            }
        }

        const EVERY: &[&str] = &["All", "Mid", "Leaf", "Other"];

        /// A snapshot of every folder of `tenant`, so with its definitions.
        fn whole(tenant: &Tenant, dir: &Path) -> String {
            let (mut exporter, _) = tenant.client(EVERY);
            export::export(&mut exporter, "tsg-lab", dir, &[]).unwrap();
            dir.to_str().unwrap().to_string()
        }

        /// A snapshot of the named folders alone, so without definitions.
        fn limited(tenant: &Tenant, dir: &Path, folders: &[&str]) -> String {
            let (mut exporter, _) = tenant.client(folders);
            let only: Vec<String> = folders.iter().map(|f| f.to_string()).collect();
            export::export_exact(&mut exporter, "tsg-lab", dir, &only).unwrap();
            dir.to_str().unwrap().to_string()
        }

        fn folders_asked(t: &FakeTransport) -> Vec<String> {
            let mut asked: Vec<String> = Vec::new();
            for r in t.requests() {
                let Some(rest) = r.url.split("?folder=").nth(1) else {
                    continue;
                };
                let name = rest.split('&').next().unwrap().replace("%20", " ");
                if asked.last() != Some(&name) {
                    asked.push(name);
                }
            }
            asked
        }

        #[test]
        fn a_tenant_side_is_read_and_compared_for_the_folders_below_the_named_one() {
            let base = scratch("children-tenant");
            let snap = limited(&deep("old"), &base.join("snap"), &["Mid", "Leaf"]);
            let now = deep("new");
            for (a, b) in [(snap.as_str(), "tenant:lab"), ("tenant:lab", snap.as_str())] {
                let (client, t) = now.client(&["Mid", "Leaf"]);

                let (result, out) = run_with(a, b, &["Mid"], vec![("lab", client)]);

                assert!(!result.unwrap(), "{out}");
                assert_eq!(folders_asked(&t), ["Mid", "Leaf"]);
                assert!(out.contains(" Leaf/tags/new"), "{out}");
                assert!(out.contains(" Leaf/tags/old"), "{out}");
                assert!(!out.contains("Other") && !out.contains("All/"), "{out}");
            }
        }

        #[test]
        fn without_children_the_named_folder_alone_is_read_and_compared() {
            let base = scratch("children-exact");
            let snap = limited(&deep("old"), &base.join("snap"), &["Mid", "Leaf"]);
            let now = deep("new");
            let (client, t) = now.client(&["Mid"]);

            let (result, out) = run_as(&snap, "tenant:lab", &["Mid"], true, vec![("lab", client)]);

            assert!(result.unwrap(), "{out}");
            assert_eq!(folders_asked(&t), ["Mid"]);
            assert_eq!(lines(&out)[2..], ["no differences"]);
        }

        /// Two snapshots of whole tenants hold the folder definitions,
        /// which say what is below the named folder.
        #[test]
        fn two_snapshots_with_folder_definitions_compare_the_folders_below() {
            let base = scratch("children-definitions");
            let a = whole(&deep("old"), &base.join("a"));
            let b = whole(&deep("new"), &base.join("b"));

            let (result, out) = run_with(&a, &b, &["Mid"], Vec::new());

            assert!(!result.unwrap(), "{out}");
            assert!(out.contains("D Leaf/tags/old"), "{out}");
            assert!(out.contains("A Leaf/tags/new"), "{out}");
            assert!(!out.contains("Other"), "{out}");

            let (result, out) = run_as(&a, &b, &["Mid"], true, Vec::new());
            assert!(result.unwrap(), "{out}");
        }

        /// One side with definitions is enough, and the other side says
        /// why it lacks a folder below.
        #[test]
        fn the_definitions_of_one_snapshot_give_the_folders_below() {
            let base = scratch("children-one-tree");
            let a = whole(&deep("x"), &base.join("a"));
            let b = limited(&deep("x"), &base.join("b"), &["Mid"]);

            let (result, out) = run_with(&a, &b, &["Mid"], Vec::new());

            assert!(!result.unwrap(), "{out}");
            let body = &lines(&out)[2..];
            assert_eq!(body.len(), 2, "{out}");
            assert!(body[0].starts_with("? Leaf: not exported to "), "{out}");
        }

        /// Snapshots limited with `--folder` hold no definitions: the named
        /// folders alone are compared, and a note says so.
        #[test]
        fn without_a_tree_the_named_folders_are_compared_and_a_note_says_so() {
            let base = scratch("children-no-tree");
            let a = limited(&deep("old"), &base.join("a"), &["Mid", "Leaf"]);
            let b = limited(&deep("new"), &base.join("b"), &["Mid", "Leaf"]);
            let (a, b) = (Snapshot::open(Path::new(&a)), Snapshot::open(Path::new(&b)));
            let (a, b) = (a.unwrap(), b.unwrap());
            assert!(a.folder_tree().unwrap().is_none());

            let named = vec!["Mid".to_string()];
            let (compared, notes) = with_folders_below(&a, &b, &named).unwrap();

            assert_eq!(compared, ["Mid"]);
            assert_eq!(notes.len(), 1, "{notes:?}");
            assert!(
                notes[0].starts_with("neither side records which folder is below which"),
                "{notes:?}"
            );
            assert!(notes[0].contains("only the named folders"), "{notes:?}");
        }

        #[test]
        fn a_snapshot_tree_and_no_note_when_a_side_holds_definitions() {
            let base = scratch("children-tree-note");
            let a = whole(&deep("x"), &base.join("a"));
            let a = Snapshot::open(Path::new(&a)).unwrap();
            let tree = a.folder_tree().unwrap().unwrap();
            assert_eq!(tree.lineage("Leaf"), ["Leaf", "Mid", "All"]);

            let named = vec!["All".to_string()];
            let (compared, notes) = with_folders_below(&a, &a, &named).unwrap();

            assert_eq!(compared, ["All", "Leaf", "Mid", "Other"]);
            assert!(notes.is_empty(), "{notes:?}");
        }

        /// The folder the listing calls `Prisma Access` is defined under
        /// that name and compared as `Shared`; both names select it and
        /// what is below it.
        #[test]
        fn the_listed_name_brings_the_children_from_definitions_and_from_a_tenant() {
            let tenant = |leaf: &str| Tenant {
                folders: vec![
                    ("All", ""),
                    ("Prisma Access", "All"),
                    ("Mobile", "Prisma Access"),
                ],
                items: vec![("Mobile", "tags", vec![tag(leaf, "Mobile")])],
                refused: Vec::new(),
            };
            let base = scratch("children-listed");
            let (mut exporter, _) = tenant("old").client(&["All", "Shared", "Mobile"]);
            let a = base.join("a");
            export::export(&mut exporter, "tsg-lab", &a, &[]).unwrap();
            let (mut exporter, _) = tenant("new").client(&["All", "Shared", "Mobile"]);
            let b = base.join("b");
            export::export(&mut exporter, "tsg-lab", &b, &[]).unwrap();
            let (a, b) = (a.to_str().unwrap(), b.to_str().unwrap());

            for name in ["Prisma Access", "Shared"] {
                let (result, out) = run_with(a, b, &[name], Vec::new());
                assert!(!result.unwrap(), "{out}");
                assert!(out.contains("D Mobile/tags/old"), "{name}: {out}");

                let (client, t) = tenant("new").client(&["Shared", "Mobile"]);
                let (result, out) = run_with(a, "tenant:lab", &[name], vec![("lab", client)]);
                assert!(!result.unwrap(), "{out}");
                assert!(out.contains("D Mobile/tags/old"), "{name}: {out}");
                assert_eq!(t.requests().len(), 2 + 2 * EXPORT_PATHS.len());
            }
        }

        /// A folder the snapshot has below the named one is asked of the
        /// tenant by name, also where the tenant has it somewhere else.
        #[test]
        fn a_tenant_is_asked_for_the_folders_a_snapshot_has_below_the_named_one() {
            let base = scratch("children-snapshot-tree");
            let snap = whole(&deep("x"), &base.join("snap"));
            let moved = Tenant {
                folders: vec![
                    ("All", ""),
                    ("Leaf", "All"),
                    ("Mid", "All"),
                    ("Other", "All"),
                ],
                ..deep("x")
            };
            let (client, t) = moved.client(&["Leaf", "Mid"]);

            let (result, out) = run_with(&snap, "tenant:lab", &["Mid"], vec![("lab", client)]);

            assert!(result.unwrap(), "{out}");
            assert_eq!(folders_asked(&t), ["Leaf", "Mid"]);
        }

        /// Two tenants: a folder that is below the named one in the first
        /// and elsewhere in the second was not read there, so it is not
        /// reported as missing from the second.
        #[test]
        fn a_folder_a_tenant_has_elsewhere_and_did_not_read_is_not_compared() {
            let one = deep("x");
            let other = Tenant {
                folders: vec![
                    ("All", ""),
                    ("Leaf", "All"),
                    ("Mid", "All"),
                    ("Other", "All"),
                ],
                ..deep("x")
            };
            let (first, _) = one.client(&["Mid", "Leaf"]);
            let (second, t) = other.client(&["Mid"]);

            let clients = vec![("one", first), ("two", second)];
            let (result, out) = run_with("tenant:one", "tenant:two", &["Mid"], clients);

            assert!(result.unwrap(), "{out}");
            assert_eq!(folders_asked(&t), ["Mid"]);
            assert!(!out.contains("Leaf"), "{out}");
        }

        /// A folder below that the API refuses on the tenant side is
        /// skipped there, as in a diff of every folder, and is no error.
        #[test]
        fn a_refused_folder_below_the_named_one_is_no_error() {
            let base = scratch("children-refused");
            let mut refusing = deep("x");
            refusing.refused = client::default_collections()
                .map(|c| ("Leaf", c.name))
                .collect();
            let snap = limited(&deep("x"), &base.join("snap"), &["Mid", "Leaf"]);
            let (client, _) = refusing.client(&["Mid", "Leaf"]);

            let (result, out) = run_with(&snap, "tenant:lab", &["Mid"], vec![("lab", client)]);

            assert!(!result.unwrap(), "{out}");
            let body = &lines(&out)[2..];
            assert_eq!(body.len(), 2, "{out}");
            assert!(body[0].starts_with("? Leaf: "), "{out}");

            // Refused on both sides: nothing to compare, and no line.
            let (one, _) = refusing.client(&["Mid", "Leaf"]);
            let (two, _) = refusing.client(&["Mid", "Leaf"]);
            let clients = vec![("one", one), ("two", two)];
            let (result, out) = run_with("tenant:one", "tenant:two", &["Mid"], clients);
            assert!(result.unwrap(), "{out}");
        }

        /// The folders a limited snapshot holds are read as they are
        /// named: a folder below one of them is not in that snapshot.
        #[test]
        fn the_scope_of_a_limited_snapshot_brings_no_children() {
            let base = scratch("children-scope");
            let snap = limited(&deep("x"), &base.join("snap"), &["Mid"]);
            let (client, t) = deep("x").client(&["Mid"]);

            let (result, out) = run_with(&snap, "tenant:lab", &[], vec![("lab", client)]);

            assert!(result.unwrap(), "{out}");
            assert_eq!(folders_asked(&t), ["Mid"]);
        }

        #[test]
        fn a_name_on_neither_side_is_still_an_error() {
            let base = scratch("children-unknown");
            let a = whole(&deep("x"), &base.join("a"));
            let (result, out) = run_with(&a, &a, &["Nowhere"], Vec::new());
            let e = result.unwrap_err().to_string();
            assert!(e.contains("--folder `Nowhere` is on neither side"), "{e}");
            assert_eq!(out, "");
        }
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
            e.contains("Shared/tags.yaml: manifest.yaml lists this file, and the snapshot"),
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
            refused: client::default_collections()
                .map(|c| ("Shared", c.name))
                .collect(),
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

    fn marker(name: &str, folder: &str) -> Value {
        json!({"name": name, "folder": folder, "policy_type": "Security"})
    }

    fn snippet_rule(name: &str, snippet: &str, action: &str) -> Value {
        json!({"name": name, "snippet": snippet, "action": action})
    }

    /// A side held in memory, as an export since item 9.5 writes it: the
    /// pre rulebase of each folder, and the rules of each snippet (`None`
    /// for one the API refused). `s-all` is attached to `All` and
    /// `s-shared` to `Shared`.
    fn snippet_side(
        shown: &str,
        folders: Vec<(&str, Vec<Value>)>,
        snippets: Vec<(&str, Option<Vec<Value>>)>,
    ) -> Snapshot {
        let mut side = memory_of(shown, "security-rules", Vec::new());
        let mut files = Vec::new();
        side.manifest.folders.clear();
        for (name, rules) in folders {
            side.manifest.folders.push(FolderEntry {
                name: name.to_string(),
                dir: name.to_string(),
                listed_as: None,
                unavailable: Vec::new(),
            });
            files.push(((name.to_string(), "security-rules".to_string()), rules));
        }
        let mut data = snapshot::Snippets {
            attached: BTreeMap::from([
                ("All".to_string(), vec!["s-all".to_string()]),
                ("Shared".to_string(), vec!["s-shared".to_string()]),
            ]),
            ..Default::default()
        };
        for (name, rules) in snippets {
            let Some(rules) = rules else {
                data.skipped.push(name.to_string());
                continue;
            };
            data.exported.push(SnippetEntry {
                name: name.to_string(),
                dir: name.to_string(),
            });
            files.push((
                (snapshot::snippet_dir(name), "security-rules".to_string()),
                rules,
            ));
        }
        side.manifest.snippets = Some(data);
        side.source = Source::Memory(files.into_iter().collect());
        side
    }

    fn shared_rules() -> Vec<(&'static str, Vec<Value>)> {
        vec![(
            "Shared",
            vec![marker("s-all", "All"), marker("s-shared", "Shared")],
        )]
    }

    fn rendered(a: &Snapshot, b: &Snapshot, only: &[&str]) -> String {
        let only: Vec<String> = only.iter().map(|s| s.to_string()).collect();
        let report = compare(a, b, &only).unwrap();
        let text = render(&report);
        text.lines().skip(2).map(|l| format!("{l}\n")).collect()
    }

    #[test]
    fn snippet_rules_are_compared_by_name_and_order() {
        let before = vec![
            snippet_rule("first", "s-all", "allow"),
            snippet_rule("second", "s-all", "allow"),
            snippet_rule("gone", "s-all", "deny"),
            snippet_rule("third", "s-all", "allow"),
        ];
        let after = vec![
            snippet_rule("new", "s-all", "allow"),
            snippet_rule("second", "s-all", "allow"),
            snippet_rule("first", "s-all", "deny"),
            snippet_rule("third", "s-all", "allow"),
        ];
        let side = |shown: &str, rules: Vec<Value>| {
            snippet_side(
                shown,
                shared_rules(),
                vec![("s-all", Some(rules)), ("s-shared", Some(Vec::new()))],
            )
        };
        let a = side("left", before.clone());
        let b = side("right", after);
        assert_eq!(
            rendered(&a, &b, &[]),
            "M snippet s-all/security-rules/first\n\
             \x20 @@ -1,3 +1,3 @@\n\
             \x20 -action: allow\n\
             \x20 +action: deny\n\
             \x20  name: first\n\
             \x20  snippet: s-all\n\
             A snippet s-all/security-rules/new [position 1 of 4, at the top]\n\
             D snippet s-all/security-rules/gone [was position 3 of 4, after second]\n\
             O snippet s-all/security-rules: order changed\n\
             \x20 @@ -1,4 +1,4 @@\n\
             \x20 -first\n\
             \x20 +new\n\
             \x20  second\n\
             \x20 -gone\n\
             \x20 +first\n\
             \x20  third\n"
        );
        assert_eq!(rendered(&a, &side("same", before), &[]), "no differences\n");
    }

    #[test]
    fn a_side_from_before_snippet_rules_gets_one_note_and_no_adds_or_deletes() {
        let new = snippet_side(
            "new",
            shared_rules(),
            vec![("s-all", Some(vec![snippet_rule("r", "s-all", "allow")]))],
        );
        let mut old = snippet_side("old", shared_rules(), Vec::new());
        old.manifest.snippets = None;
        let note = "? snippet rules: not exported to old (written before snippet rules were \
                    exported), not compared\n\
                    no differences in what was compared; 1 marked `?` not compared\n";
        assert_eq!(rendered(&old, &new, &[]), note);
        assert_eq!(rendered(&new, &old, &[]), note);
        assert_eq!(rendered(&old, &old, &[]), "no differences\n");
        // A new side that holds no snippet rules lacks nothing the old one could have.
        let empty = snippet_side("empty", shared_rules(), Vec::new());
        assert_eq!(rendered(&old, &empty, &[]), "no differences\n");
        assert!(!compare(&old, &new, &[]).unwrap().clean());
    }

    #[test]
    fn a_snippet_only_one_side_holds_is_not_compared() {
        let rules = || Some(vec![snippet_rule("r", "s-all", "allow")]);
        let held = snippet_side("held", shared_rules(), vec![("s-all", rules())]);
        let skipped = snippet_side("skipped", shared_rules(), vec![("s-all", None)]);
        let absent = snippet_side("absent", shared_rules(), Vec::new());
        assert_eq!(
            rendered(&held, &skipped, &[]),
            "? snippet s-all: not available in skipped (the API did not list it), not \
             compared\n\
             no differences in what was compared; 1 marked `?` not compared\n"
        );
        assert_eq!(
            rendered(&absent, &held, &[]),
            "? snippet s-all: not exported to absent (the snippet is attached to no folder \
             that export covers, and that export did not read the snippets that are attached \
             to none), not compared\n\
             no differences in what was compared; 1 marked `?` not compared\n"
        );
        assert_eq!(rendered(&skipped, &skipped, &[]), "no differences\n");
        assert_eq!(rendered(&skipped, &absent, &[]), "no differences\n");
    }

    #[test]
    fn a_folder_selection_compares_only_the_snippets_marked_in_those_folders() {
        let folders = || {
            vec![
                ("All", vec![marker("s-all", "All")]),
                (
                    "Shared",
                    vec![marker("s-all", "All"), marker("s-shared", "Shared")],
                ),
            ]
        };
        let a = snippet_side(
            "left",
            folders(),
            vec![
                ("s-all", Some(Vec::new())),
                (
                    "s-shared",
                    Some(vec![snippet_rule("r", "s-shared", "allow")]),
                ),
            ],
        );
        // As a tenant side read with `--folder All`: no `s-shared`.
        let b = snippet_side(
            "right",
            vec![("All", vec![marker("s-all", "All")])],
            vec![("s-all", Some(Vec::new()))],
        );
        assert_eq!(rendered(&a, &b, &["All"]), "no differences\n");
        let c = snippet_side(
            "changed",
            folders(),
            vec![
                ("s-all", Some(Vec::new())),
                (
                    "s-shared",
                    Some(vec![snippet_rule("r", "s-shared", "deny")]),
                ),
            ],
        );
        assert_eq!(rendered(&a, &c, &["All"]), "no differences\n");
        let text = rendered(&a, &c, &["Shared"]);
        assert!(
            text.starts_with("M snippet s-shared/security-rules/r\n"),
            "{text}"
        );
    }

    #[test]
    fn a_marker_is_diffed_like_any_rule_of_its_folder() {
        let a = snippet_side("left", shared_rules(), Vec::new());
        let b = snippet_side(
            "right",
            vec![(
                "Shared",
                vec![marker("s-shared", "Shared"), marker("s-all", "All")],
            )],
            Vec::new(),
        );
        let text = rendered(&a, &b, &[]);
        assert!(
            text.starts_with("O Shared/security-rules: order changed\n"),
            "{text}"
        );
    }

    #[test]
    fn two_snippet_rules_with_one_name_fail_the_diff() {
        let twice = vec![
            snippet_rule("r", "s-all", "allow"),
            snippet_rule("r", "s-all", "deny"),
        ];
        let a = snippet_side("left\u{1b}", shared_rules(), vec![("s-all", Some(twice))]);
        let err = compare(&a, &a, &[]).unwrap_err().to_string();
        assert_eq!(
            err,
            "left\\u{1b}: duplicate object snippet s-all/security-rules/r in one collection; \
             diff cannot tell the copies apart"
        );
    }

    #[test]
    fn a_rename_keeps_the_snippet_rules_and_renames_the_attached_folder() {
        let side = snippet_side(
            "snap",
            vec![("Shared", vec![marker("s-shared", "Shared")])],
            vec![(
                "s-shared",
                Some(vec![snippet_rule("r", "s-shared", "allow")]),
            )],
        );
        let renamed = side
            .renamed(&[("Shared".to_string(), "Lab".to_string())])
            .unwrap();
        let rules = renamed.listing("Lab", "security-rules").unwrap().unwrap();
        assert_eq!(rules, [marker("s-shared", "Lab")]);
        assert!(renamed.manifest().is_marker(&rules[0], "Lab"));
        let held = renamed.snippet_rules("s-shared").unwrap().unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].0.name, "security-rules");
        assert_eq!(held[0].1, [snippet_rule("r", "s-shared", "allow")]);
        assert!(renamed.snippet_rules("other").unwrap().is_none());
    }

    /// A tenant with one folder that has the snippet `s` attached and marked.
    fn tenant_with_a_snippet(rules: Vec<Value>) -> ScmClient {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let page = |items: Vec<Value>| {
            let total = items.len();
            json!({"data": items, "total": total}).to_string()
        };
        t.respond(
            200,
            &page(vec![
                json!({"name": "Shared", "parent": "", "type": "container", "snippets": ["s"]}),
            ]),
        );
        for c in EXPORT_PATHS {
            let items = match c.name {
                "security-rules" => vec![json!({"id": "m", "name": "s", "folder": "Shared"})],
                _ => Vec::new(),
            };
            t.respond(200, &page(items));
        }
        // The snippet's security rules, then its other rulebases.
        let all: Vec<&Collection> = EXPORT_PATHS.iter().collect();
        t.respond(200, &page(rules));
        for _ in 1..client::snippet_collections(&all).len() {
            t.respond(200, &page(Vec::new()));
        }
        ScmClient::new(Box::new(t), authenticator(&FakeClock::new()))
    }

    #[test]
    fn snippet_rules_round_trip_through_an_export_and_a_tenant_side() {
        let rules = || {
            vec![
                json!({"id": "1", "name": "b", "snippet": "s", "action": "allow"}),
                json!({"id": "2", "name": "a", "snippet": "s", "action": "deny"}),
            ]
        };
        let base = scratch("snippet-round-trip");
        let snap = base.join("snap");
        export::export(&mut tenant_with_a_snippet(rules()), "tsg-lab", &snap, &[]).unwrap();
        let side = snap.to_str().unwrap();

        let same = tenant_with_a_snippet(rules());
        let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", same)]);
        assert!(result.unwrap(), "{out}");

        let mut moved = rules();
        moved.reverse();
        let (result, out) = run_with(
            side,
            "tenant:lab",
            &["Shared"],
            vec![("lab", tenant_with_a_snippet(moved))],
        );
        assert!(!result.unwrap());
        assert_eq!(
            lines(&out)[2..],
            [
                "O snippet s/security-rules: order changed",
                "  @@ -1,2 +1,2 @@",
                "  -b",
                "   a",
                "  +b"
            ]
        );

        std::fs::remove_file(snap.join("snippets/s/security-rules.yaml")).unwrap();
        let (result, _) = run_with(side, side, &[], Vec::new());
        let err = format!("{:#}", result.unwrap_err());
        assert!(
            err.contains("snippets/s/security-rules.yaml: manifest.yaml lists this file"),
            "{err}"
        );
    }

    #[test]
    fn the_side_that_lacks_a_snippet_is_the_one_named() {
        let rules = || Some(vec![snippet_rule("r", "s-all", "allow")]);
        let held = snippet_side("held", shared_rules(), vec![("s-all", rules())]);
        let skipped = snippet_side("skipped", shared_rules(), vec![("s-all", None)]);
        let absent = snippet_side("absent", shared_rules(), Vec::new());
        let why = |a: &Snapshot, b: &Snapshot| {
            let report = compare(a, b, &[]).unwrap();
            assert_eq!(report.items.len(), 1);
            match &report.items[0] {
                Item::SnippetNotCompared { snippet, why, .. } => {
                    assert_eq!(snippet.as_deref(), Some("s-all"));
                    why.clone()
                }
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(why(&held, &skipped), Why::SnippetSkipped(Which::B));
        assert_eq!(why(&skipped, &held), Why::SnippetSkipped(Which::A));
        assert_eq!(why(&held, &absent), Why::SnippetNotHeld(Which::B));
        assert_eq!(why(&absent, &held), Why::SnippetNotHeld(Which::A));
        assert!(rendered(&skipped, &held, &[]).contains("not available in skipped "));
        assert!(rendered(&held, &absent, &[]).contains("not exported to absent "));
    }

    fn with_post(mut side: Snapshot, folder: &str, rules: Vec<Value>) -> Snapshot {
        let Source::Memory(files) = &mut side.source else {
            panic!("a side held in memory");
        };
        files.insert(
            (folder.to_string(), "security-rules-post".to_string()),
            rules,
        );
        side.manifest
            .collections
            .push("security-rules-post".to_string());
        side
    }

    #[test]
    fn a_folder_selection_takes_a_snippet_marked_in_the_post_rulebase_or_attached_to_the_folder() {
        let side = |shown: &str, action: &str, post: Vec<Value>| {
            let rules = vec![("All", Vec::new()), ("Shared", Vec::new())];
            let all = Some(vec![snippet_rule("r", "s-all", action)]);
            let shared = Some(vec![snippet_rule("r", "s-shared", action)]);
            let side = snippet_side(shown, rules, vec![("s-all", all), ("s-shared", shared)]);
            let side = with_post(side, "All", Vec::new());
            with_post(side, "Shared", post)
        };
        // `s-shared` is attached to Shared and has no marker; `s-all` is
        // attached to All, and only a marker brings it into Shared's scope.
        let a = side("left", "allow", Vec::new());
        let b = side("right", "deny", Vec::new());
        let text = rendered(&a, &b, &["Shared"]);
        assert!(
            text.starts_with("M snippet s-shared/security-rules/r\n"),
            "{text}"
        );
        assert!(!text.contains("s-all"), "{text}");

        let marked = side("marked", "deny", vec![marker("s-all", "All")]);
        let text = rendered(&a, &marked, &["Shared"]);
        assert!(
            text.contains("M snippet s-all/security-rules/r\n"),
            "{text}"
        );
    }

    #[test]
    fn a_rule_named_like_a_marker_of_its_folder_does_not_collide_with_it() {
        let rule = |action: &str| json!({"name": "s-shared", "folder": "Shared", "action": action});
        let side = |shown: &str, action: &str, marker_first: bool| {
            let mut rules = vec![marker("s-shared", "Shared"), rule(action)];
            if !marker_first {
                rules.reverse();
            }
            snippet_side(shown, vec![("Shared", rules)], Vec::new())
        };
        let a = side("left", "allow", true);
        assert_eq!(
            rendered(&a, &side("same", "allow", true), &[]),
            "no differences\n"
        );
        assert_eq!(
            rendered(&a, &side("right", "deny", false), &[]),
            "M Shared/security-rules/s-shared\n\
             \x20 @@ -1,3 +1,3 @@\n\
             \x20 -action: allow\n\
             \x20 +action: deny\n\
             \x20  folder: Shared\n\
             \x20  name: s-shared\n\
             O Shared/security-rules: order changed\n\
             \x20 @@ -1,2 +1,2 @@\n\
             \x20 -s-shared {\"marker\":true,\"name\":\"s-shared\"}\n\
             \x20  s-shared {\"name\":\"s-shared\"}\n\
             \x20 +s-shared {\"marker\":true,\"name\":\"s-shared\"}\n"
        );
        // A side without snippet data cannot tell the two apart.
        let mut old = side("old", "allow", true);
        old.manifest.snippets = None;
        let err = compare(&a, &old, &[]).unwrap_err().to_string();
        assert!(
            err.contains("duplicate object Shared/security-rules/s-shared"),
            "{err}"
        );
    }

    #[test]
    fn a_marker_pairs_with_the_same_item_of_a_side_without_snippet_data() {
        let a = snippet_side("new", shared_rules(), Vec::new());
        let mut old = snippet_side("old", shared_rules(), Vec::new());
        old.manifest.snippets = None;
        assert_eq!(rendered(&old, &a, &[]), "no differences\n");
    }

    #[test]
    fn nameless_and_foreign_snippet_rules_are_diffed_like_those_of_a_rulebase() {
        let nameless = || json!({"snippet": "s-all", "action": "deny"});
        let foreign = json!({"name": "f", "snippet": "other", "action": "allow"});
        let named = snippet_rule("n", "s-all", "allow");
        let side = |shown: &str, rules: Vec<Value>| {
            snippet_side(shown, shared_rules(), vec![("s-all", Some(rules))])
        };
        let a = side(
            "left",
            vec![nameless(), named.clone(), nameless(), foreign.clone()],
        );
        let b = side("right", vec![named, nameless()]);
        let report = compare(&a, &b, &[]).unwrap();
        assert_eq!(
            report.warnings,
            [
                "left: snippet s-all/security-rules holds 2 object(s) without a name; they are \
                 matched by their whole content, so a changed one is reported as deleted and added",
                "right: snippet s-all/security-rules holds 1 object(s) without a name; they are \
                 matched by their whole content, so a changed one is reported as deleted and added"
            ]
        );
        assert_eq!(
            rendered(&a, &b, &[]),
            "D snippet s-all/security-rules/(no name) [was position 1 of 4, at the top]\n\
             \x20 -action: deny\n\
             \x20 -snippet: s-all\n\
             D snippet s-all/security-rules/f (snippet other) [was position 4 of 4, after (no name)]\n"
        );
    }

    #[test]
    fn a_snapshot_whose_snippet_directory_is_gone_does_not_open() {
        let base = scratch("snippet-dir-gone");
        let snap = base.join("snap");
        let rules = vec![json!({"id": "1", "name": "b", "snippet": "s", "action": "allow"})];
        export::export(&mut tenant_with_a_snippet(rules), "tsg-lab", &snap, &[]).unwrap();
        assert!(Snapshot::open(&snap).is_ok());
        std::fs::remove_dir_all(snap.join("snippets/s")).unwrap();
        let err = Snapshot::open(&snap).err().unwrap().to_string();
        assert!(
            err.ends_with(
                "manifest.yaml lists the snippet s, but the snapshot has no directory \
                 snippets/s for it; the snapshot is incomplete, so export it again"
            ),
            "{err}"
        );
    }

    mod tenant_scope {
        use super::*;
        use crate::snapshot::TenantEntry;

        const TOPICS: &str = include_str!("../tests/fixtures/api/airs-topics.json");
        const PROFILES: &str = include_str!("../tests/fixtures/api/airs-profiles.json");

        fn entry(unavailable: &[&str]) -> Vec<TenantEntry> {
            vec![TenantEntry {
                api: "airs".to_string(),
                collections: vec!["topics".to_string(), "profiles".to_string()],
                unavailable: unavailable.iter().map(|s| s.to_string()).collect(),
            }]
        }

        /// A side with the folder `Shared`, no folder objects, and the given
        /// tenant-level data.
        fn side(
            shown: &str,
            tenant: Option<Vec<TenantEntry>>,
            topics: Option<Vec<Value>>,
            profiles: Option<Vec<Value>>,
        ) -> Snapshot {
            let mut snap = memory(shown, Vec::new());
            snap.manifest.tenant = tenant;
            let Source::Memory(files) = &mut snap.source else {
                panic!("memory builds a snapshot in memory")
            };
            for (name, items) in [("topics", topics), ("profiles", profiles)] {
                if let Some(items) = items {
                    files.insert(("tenant/airs".to_string(), name.to_string()), items);
                }
            }
            snap
        }

        fn full(shown: &str, topics: Vec<Value>, profiles: Vec<Value>) -> Snapshot {
            side(shown, Some(entry(&[])), Some(topics), Some(profiles))
        }

        fn topic(name: &str, description: &str) -> Value {
            json!({"topic_name": name, "description": description, "examples": ["e"]})
        }

        fn profile(name: &str, latency: u64) -> Value {
            json!({"profile_name": name, "active": true,
                   "policy": {"latency": latency}})
        }

        fn body(report: &Report) -> Vec<String> {
            render(report).lines().skip(2).map(str::to_string).collect()
        }

        #[test]
        fn tenant_objects_are_compared_by_name_and_shown_under_tenant_and_api() {
            let a = full(
                "left",
                vec![topic("kept", "d"), topic("old", "d")],
                vec![profile("p", 5)],
            );
            let b = full(
                "right",
                vec![topic("kept", "d"), topic("new", "d")],
                vec![profile("p", 6)],
            );
            let report = compare(&a, &b, &[]).unwrap();
            assert_eq!((report.differences(), report.not_compared()), (3, 0));
            assert_eq!(
                body(&report),
                [
                    "A tenant airs/topics/new",
                    "D tenant airs/topics/old",
                    "M tenant airs/profiles/p",
                    "  @@ -1,4 +1,4 @@",
                    "   active: true",
                    "   policy:",
                    "  -  latency: 5",
                    "  +  latency: 6",
                    "   profile_name: p",
                ]
            );
            let Item::Added { place, key, .. } = &report.items[0] else {
                panic!("{:?}", report.items[0])
            };
            assert_eq!(place.scope, Scope::Tenant);
            assert_eq!(
                (place.folder.as_str(), place.collection),
                ("airs", "topics")
            );
            assert_eq!(key.object.name.as_deref(), Some("new"));
            assert_eq!(key.object.folder, "");
        }

        #[test]
        fn equal_tenant_config_in_another_file_order_has_no_differences() {
            let a = full("left", vec![topic("a", "d"), topic("b", "d")], vec![]);
            let b = full("right", vec![topic("b", "d"), topic("a", "d")], vec![]);
            let report = compare(&a, &b, &[]).unwrap();
            assert!(report.clean(), "{}", render(&report));
        }

        #[test]
        fn a_side_without_tenant_data_gets_one_line_and_no_adds_or_deletes() {
            let old = side("old-snapshot", None, None, None);
            let new = full("tenant:lab", vec![topic("t", "d")], vec![profile("p", 5)]);
            for (a, b) in [(&old, &new), (&new, &old)] {
                let report = compare(a, b, &[]).unwrap();
                assert_eq!((report.differences(), report.not_compared()), (0, 1));
                assert!(!report.clean());
                assert_eq!(
                    body(&report),
                    [
                        "? tenant airs: not exported to old-snapshot (written before tenant-level \
                         config was exported, or limited with --folder), not compared",
                        "no differences in what was compared; 1 marked `?` not compared",
                    ]
                );
            }
        }

        #[test]
        fn nothing_is_printed_for_tenant_data_both_sides_lack() {
            let none = || side("a", None, None, None);
            let refused = || side("b", Some(entry(&["topics", "profiles"])), None, None);
            let unknown_api = || side("c", Some(Vec::new()), None, None);
            let pairs = [
                (none(), none()),
                (none(), refused()),
                (refused(), none()),
                (refused(), refused()),
                (unknown_api(), none()),
                (unknown_api(), refused()),
            ];
            for (a, b) in pairs {
                let report = compare(&a, &b, &[]).unwrap();
                assert!(report.clean(), "{}", render(&report));
            }
        }

        #[test]
        fn a_side_whose_export_did_not_know_the_api_gets_one_line() {
            let a = side("older", Some(Vec::new()), None, None);
            let b = full("newer", vec![topic("t", "d")], vec![]);
            let report = compare(&a, &b, &[]).unwrap();
            assert_eq!(
                body(&report)[0],
                "? tenant airs: not exported to older (its manifest does not list this API), not \
                 compared"
            );
            assert_eq!(report.differences(), 0);
        }

        #[test]
        fn a_collection_one_side_was_refused_is_not_compared_and_the_other_one_is() {
            let a = side(
                "tenant:lab",
                Some(entry(&["profiles"])),
                Some(vec![topic("t", "now")]),
                None,
            );
            let b = full("snap", vec![topic("t", "then")], vec![profile("p", 5)]);
            let report = compare(&a, &b, &[]).unwrap();
            let text = render(&report);
            assert!(text.contains("M tenant airs/topics/t\n"), "{text}");
            assert!(
                text.contains(
                    "? tenant airs/profiles: not available in tenant:lab (the API did not list \
                     it), not compared\n"
                ),
                "{text}"
            );
            assert!(!text.contains("tenant airs/profiles/p"), "{text}");
            assert_eq!((report.differences(), report.not_compared()), (1, 1));
        }

        #[test]
        fn a_collection_a_manifest_does_not_list_is_not_compared() {
            let mut partial = entry(&[]);
            partial[0].collections = vec!["topics".to_string()];
            let a = side("older", Some(partial), Some(vec![]), None);
            let b = full("newer", vec![], vec![profile("p", 5)]);
            let report = compare(&a, &b, &[]).unwrap();
            assert_eq!(
                body(&report)[0],
                "? tenant airs/profiles: not exported to older (its manifest does not list this \
                 collection), not compared"
            );
            assert_eq!(report.differences(), 0);
        }

        /// The side that holds the data comes first here, so neither arm
        /// of the comparison may take the missing side for an empty one.
        #[test]
        fn a_collection_only_the_first_side_holds_is_not_compared_either() {
            let a = full("snap", vec![topic("t", "then")], vec![profile("p", 5)]);
            let refused = side(
                "tenant:lab",
                Some(entry(&["profiles"])),
                Some(vec![topic("t", "then")]),
                None,
            );
            let report = compare(&a, &refused, &[]).unwrap();
            assert_eq!(
                body(&report),
                [
                    "? tenant airs/profiles: not available in tenant:lab (the API did not list \
                     it), not compared",
                    "no differences in what was compared; 1 marked `?` not compared",
                ]
            );

            let mut partial = entry(&[]);
            partial[0].collections = vec!["topics".to_string()];
            let older = side("older", Some(partial), Some(vec![topic("t", "then")]), None);
            let report = compare(&a, &older, &[]).unwrap();
            assert_eq!(
                body(&report),
                [
                    "? tenant airs/profiles: not exported to older (its manifest does not list \
                     this collection), not compared",
                    "no differences in what was compared; 1 marked `?` not compared",
                ]
            );
        }

        #[test]
        fn files_of_an_api_this_version_does_not_know_get_one_line_naming_the_side() {
            let mut future = entry(&[]);
            future.push(TenantEntry {
                api: "future-api".to_string(),
                collections: vec!["things".to_string()],
                unavailable: Vec::new(),
            });
            let newer = || side("newer", Some(future.clone()), Some(vec![]), Some(vec![]));
            let mine = || full("mine", vec![], vec![]);
            for (a, b) in [(newer(), mine()), (mine(), newer()), (newer(), newer())] {
                let report = compare(&a, &b, &[]).unwrap();
                assert_eq!(
                    body(&report),
                    [
                        "? tenant future-api: newer holds it, and this version of scmuggler does \
                         not know that API, not compared",
                        "no differences in what was compared; 1 marked `?` not compared",
                    ]
                );
            }
            // An unknown API the export was refused holds no data.
            future[1].unavailable = vec!["things".to_string()];
            let refused = side("newer", Some(future.clone()), Some(vec![]), Some(vec![]));
            assert!(compare(&refused, &mine(), &[]).unwrap().clean());
        }

        #[test]
        fn a_folder_filter_leaves_tenant_config_out() {
            let a = full("left", vec![topic("old", "d")], vec![]);
            let b = full("right", vec![topic("new", "d")], vec![]);
            let report = compare(&a, &b, &["Shared".to_string()]).unwrap();
            assert!(report.clean(), "{}", render(&report));
        }

        #[test]
        fn names_from_tenant_config_are_escaped() {
            let a = full("left", vec![], vec![]);
            let b = full("right", vec![topic("x\u{1b}[2K\u{202e}", "d\u{7}")], vec![]);
            let text = render(&compare(&a, &b, &[]).unwrap());
            assert!(
                text.contains("A tenant airs/topics/x\\u{1b}[2K\\u{202e}\n"),
                "{text:?}"
            );
            assert!(!text.contains('\u{1b}') && !text.contains('\u{202e}'));
        }

        #[test]
        fn two_objects_with_one_name_in_a_tenant_file_fail_the_diff() {
            let a = full("left", vec![topic("t", "1"), topic("t", "2")], vec![]);
            let b = full("right", vec![], vec![]);
            let err = compare(&a, &b, &[]).unwrap_err().to_string();
            assert_eq!(
                err,
                "left: duplicate object tenant airs/topics/t in one collection; diff cannot tell \
                 the copies apart"
            );
        }

        #[test]
        fn an_object_without_a_name_is_keyed_by_its_content() {
            let a = full("left", vec![json!({"description": "x"})], vec![]);
            let b = full("right", vec![json!({"description": "y"})], vec![]);
            let report = compare(&a, &b, &[]).unwrap();
            assert_eq!(report.differences(), 2);
            assert_eq!(report.warnings.len(), 2, "{:?}", report.warnings);
            assert!(
                report.warnings[0].contains("tenant airs/topics holds 1 object(s) without a name")
            );
        }

        #[test]
        fn a_rename_of_a_folder_keeps_the_tenant_config() {
            let a = full("left", vec![topic("t", "d")], vec![profile("p", 5)])
                .renamed(&[("Shared".to_string(), "Other".to_string())])
                .unwrap();
            let api = &scope::AIRS;
            let topics = a
                .tenant_listing(api, api.collection("topics").unwrap())
                .unwrap();
            assert_eq!(topics.unwrap().len(), 1);
            let profiles = a
                .tenant_listing(api, api.collection("profiles").unwrap())
                .unwrap();
            assert_eq!(profiles.unwrap().len(), 1);
        }

        fn written(name: &str, tenant: Option<Vec<TenantEntry>>) -> Scratch {
            let dir = scratch(name);
            let mut m = memory("x", Vec::new()).manifest;
            m.tenant = tenant;
            snapshot::write_manifest(&dir, &m).unwrap();
            snapshot::write_collection(&dir.join("Shared"), "tags", &[]).unwrap();
            dir
        }

        #[test]
        fn a_snapshot_directory_with_tenant_files_is_read() {
            let dir = written("tenant-dir", Some(entry(&[])));
            let at = dir.join("tenant/airs");
            snapshot::write_collection(&at, "topics", &[topic("t", "d")]).unwrap();
            snapshot::write_collection(&at, "profiles", &[]).unwrap();
            let a = Snapshot::open(&dir).unwrap();
            let b = full("right", vec![topic("t", "changed")], vec![]);
            let text = render(&compare(&a, &b, &[]).unwrap());
            assert!(text.contains("M tenant airs/topics/t\n"), "{text}");
        }

        #[test]
        fn a_snapshot_whose_manifest_lists_tenant_config_must_have_the_files() {
            let dir = written("tenant-no-dir", Some(entry(&[])));
            let err = Snapshot::open(&dir).err().unwrap().to_string();
            assert!(
                err.ends_with(
                    "manifest.yaml lists tenant-level config of airs, but the snapshot has no \
                     directory tenant/airs for it; the snapshot is incomplete, so export it again"
                ),
                "{err}"
            );

            let at = dir.join("tenant/airs");
            snapshot::write_collection(&at, "topics", &[]).unwrap();
            let a = Snapshot::open(&dir).unwrap();
            let b = full("right", vec![], vec![]);
            let err = compare(&a, &b, &[]).unwrap_err().to_string();
            assert!(
                err.ends_with(
                    "manifest.yaml lists the tenant-level collection airs/profiles, but the \
                     snapshot has no file for it; the snapshot is incomplete, so export it again"
                ),
                "{err}"
            );
        }

        #[test]
        fn a_snapshot_whose_tenant_api_was_refused_needs_no_directory() {
            let dir = written("tenant-refused", Some(entry(&["topics", "profiles"])));
            let a = Snapshot::open(&dir).unwrap();
            let b = side("right", None, None, None);
            assert!(compare(&a, &b, &[]).unwrap().clean());
        }

        #[test]
        fn a_corrupt_tenant_file_fails_the_diff() {
            let dir = written("tenant-corrupt", Some(entry(&[])));
            let at = dir.join("tenant/airs");
            snapshot::write_collection(&at, "topics", &[]).unwrap();
            std::fs::write(at.join("profiles.yaml"), "- [\n").unwrap();
            let a = Snapshot::open(&dir).unwrap();
            let b = full("right", vec![], vec![profile("p", 5)]);
            let err = format!("{:#}", compare(&a, &b, &[]).unwrap_err());
            assert!(err.contains("profiles.yaml"), "{err}");
        }

        /// A fake tenant with the folder `Shared` and tenant-level answers.
        fn lab(t: &FakeTransport) {
            t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
        }

        #[test]
        fn a_snapshot_against_the_tenant_it_was_exported_from_has_no_differences() {
            let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
            let base = scratch("tenant-round-trip");
            let snap = base.join("snap");
            let (mut exporter, t) = tenant.client(&["Shared"]);
            lab(&t);
            export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();
            let before = tree(&base);

            let (client, t) = tenant.client(&["Shared"]);
            lab(&t);
            let side = snap.to_str().unwrap();
            let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
            assert!(result.unwrap(), "{out}");
            assert_eq!(lines(&out)[2], "no differences");
            assert_eq!(tree(&base), before, "a tenant side writes no file");
            assert_eq!(t.tenant_requests().len(), 2);
            assert!(t.all_requests()[1..]
                .iter()
                .all(|r| r.method == Method::Get));
        }

        #[test]
        fn a_changed_profile_in_the_tenant_is_reported_against_the_snapshot() {
            let tenant = Tenant::shared("tags", vec![]);
            let base = scratch("tenant-changed");
            let snap = base.join("snap");
            let (mut exporter, t) = tenant.client(&["Shared"]);
            lab(&t);
            export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();

            // The tenant now holds revision 3 with another latency, and no topic.
            let changed = PROFILES
                .replacen(
                    "\"revision\": 2,\n      \"tsg_id\"",
                    "\"revision\": 3,\n      \"tsg_id\"",
                    1,
                )
                .replacen("\"max-inline-latency\": 5", "\"max-inline-latency\": 9", 1);
            assert_ne!(changed, PROFILES);
            let (client, t) = tenant.client(&["Shared"]);
            t.respond_tenant(
                200,
                r#"{"custom_topics": [], "next_offset": 0, "pagination": {"total_items": 0}}"#,
            )
            .respond_tenant(200, &changed);
            let side = snap.to_str().unwrap();
            let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
            assert!(!result.unwrap(), "{out}");
            assert!(
                out.contains("D tenant airs/topics/example-internal-projects\n"),
                "{out}"
            );
            assert!(
                out.contains("M tenant airs/profiles/example-profile\n"),
                "{out}"
            );
            let changed_line = |sign: &str, value: u8| {
                let end = format!("max-inline-latency: {value}");
                out.lines()
                    .any(|l| l.starts_with(sign) && l.ends_with(&end))
            };
            assert!(changed_line("  -", 5) && changed_line("  +", 9), "{out}");
            assert!(!out.contains("revision"), "{out}");
        }

        #[test]
        fn an_older_snapshot_against_a_tenant_with_tenant_config_gets_one_question_mark_line_per_api(
        ) {
            let tenant = Tenant::shared("tags", vec![]);
            let base = scratch("tenant-older");
            let snap = base.join("snap");
            let (mut exporter, _) = tenant.client(&["Shared"]);
            export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();
            snapshot::write_every_file(&snap);
            // An older export wrote no `tenant` key at all.
            let manifest = snap.join("manifest.yaml");
            let text = std::fs::read_to_string(&manifest).unwrap();
            let at = text.find("tenant:\n").unwrap();
            let end = text.find("tool_version:").unwrap();
            std::fs::write(&manifest, format!("{}{}", &text[..at], &text[end..])).unwrap();

            let (client, t) = tenant.client(&["Shared"]);
            lab(&t);
            let side = snap.to_str().unwrap();
            let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
            assert!(!result.unwrap(), "{out}");
            assert_eq!(
                lines(&out)[2..],
                [
                    format!(
                        "? tenant airs: not exported to {side} (written before tenant-level \
                         config was exported, or limited with --folder), not compared"
                    )
                    .as_str(),
                    format!(
                        "? tenant setup: not exported to {side} (written before tenant-level \
                         config was exported, or limited with --folder), not compared"
                    )
                    .as_str(),
                    "no differences in what was compared; 2 marked `?` not compared",
                ]
            );
        }
    }

    mod collections {
        use super::*;
        use crate::snapshot::{SnippetEntry, Snippets, FIRST_COLLECTIONS};

        const TOPICS: &str = include_str!("../tests/fixtures/api/airs-topics.json");
        const PROFILES: &str = include_str!("../tests/fixtures/api/airs-profiles.json");

        /// A tenant with the folder `Shared` that answers the collections
        /// `names` in registry order with one object each, named `item`.
        fn tenant(names: &[&str], item: &str) -> (ScmClient, FakeTransport) {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            let folders = json!({"data": [{"name": "Shared", "parent": "", "type": "container"}],
                                 "limit": 200, "offset": 0, "total": 1});
            t.respond(200, &folders.to_string());
            for c in client::all_collections().filter(|c| names.contains(&c.name)) {
                let object = match c.name {
                    "security-rules-post" => json!({"name": item, "position": "post"}),
                    _ => json!({"name": item}),
                };
                t.respond(200, &json!({"data": [object], "total": 1}).to_string());
            }
            let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
            (client, t)
        }

        fn every() -> Vec<&'static str> {
            EXPORT_PATHS.iter().map(|c| c.name).collect()
        }

        /// Runs `diff` with `--collection` values and one tenant, `lab`.
        fn run_named(
            a: &str,
            b: &str,
            collections: &[&str],
            lab: Option<ScmClient>,
        ) -> (Result<bool>, String) {
            let mut lab = lab;
            let mut connect = |name: &str| -> Result<(ScmClient, String)> {
                assert_eq!(name, "lab");
                Ok((lab.take().expect("one connection"), "0".to_string()))
            };
            let collections: Vec<String> = collections.iter().map(|c| c.to_string()).collect();
            let mut out = Vec::new();
            let result = run_in(a, b, &[], &collections, &[], &mut connect, &mut out);
            (result, String::from_utf8(out).unwrap())
        }

        /// A snapshot as item 16 wrote it: the first seven collections and
        /// the tenant-level AIRS files.
        fn item_16_snapshot(dir: &Path) {
            let (mut exporter, t) = tenant(&every(), "x");
            t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
            export::export(&mut exporter, "0", dir, &[]).unwrap();
            let mut manifest = snapshot::read_manifest(dir).unwrap();
            assert!(manifest.tenant.is_some());
            manifest.collections = FIRST_COLLECTIONS.iter().map(|c| c.to_string()).collect();
            snapshot::write_manifest(dir, &manifest).unwrap();
        }

        /// A snapshot that holds fewer collections than the tenant can
        /// still hold tenant-level config, which is then compared. The
        /// tenant side reads the seven collections and the tenant level.
        #[test]
        fn a_tenant_side_is_compared_at_the_tenant_level_against_an_older_snapshot() {
            let base = scratch("collections-item16");
            let snap = base.join("snap");
            item_16_snapshot(&snap);
            let side = snap.to_str().unwrap();
            for (a, b) in [(side, "tenant:lab"), ("tenant:lab", side)] {
                let (client, t) = tenant(FIRST_COLLECTIONS, "x");
                t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
                let (result, out) = run_named(a, b, &[], Some(client));
                assert!(result.unwrap(), "{out}");
                assert!(out.ends_with("no differences\n"), "{out}");
                assert!(!out.contains('?'), "{out}");
                assert_eq!(t.requests().len(), 2 + FIRST_COLLECTIONS.len());
                assert_eq!(t.tenant_requests().len(), 2);
            }
        }

        /// A changed topic in the tenant shows against the older snapshot.
        #[test]
        fn a_tenant_level_change_is_reported_against_an_older_snapshot() {
            let base = scratch("collections-item16-change");
            let snap = base.join("snap");
            item_16_snapshot(&snap);
            let (client, t) = tenant(FIRST_COLLECTIONS, "x");
            let no_topics = json!({"custom_topics": [], "pagination": {"limit": 100, "skip": 0, "total_items": 0}});
            t.respond_tenant(200, &no_topics.to_string())
                .respond_tenant(200, PROFILES);
            let (result, out) = run_named(snap.to_str().unwrap(), "tenant:lab", &[], Some(client));
            assert!(!result.unwrap(), "{out}");
            assert!(out.contains("D tenant airs/topics/"), "{out}");
        }

        /// With `--collection`, a tenant side reads those collections and
        /// nothing at the tenant level.
        #[test]
        fn a_tenant_side_reads_only_the_named_collections() {
            let base = scratch("collections-named");
            let snap = base.join("snap");
            item_16_snapshot(&snap);
            let (client, t) = tenant(&["tags"], "x");
            let (result, out) = run_named(
                snap.to_str().unwrap(),
                "tenant:lab",
                &["tags"],
                Some(client),
            );
            assert!(result.unwrap(), "{out}");
            assert_eq!(t.requests().len(), 2 + 1, "token, folders, and tags");
            assert!(t.requests()[2].url.contains("/tags?folder=Shared"));
            assert!(t.tenant_requests().is_empty());
            assert!(out.ends_with("no differences\n"), "{out}");
        }

        /// A selection that covers the default set is no narrower than no
        /// selection: the tenant level is read and compared.
        #[test]
        fn a_selection_of_the_default_set_reads_and_compares_the_tenant_level() {
            let base = scratch("collections-default");
            let snap = base.join("snap");
            let (mut exporter, t) = tenant(&every(), "x");
            t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
            export::export(&mut exporter, "0", &snap, &[]).unwrap();
            let (client, t) = tenant(&every(), "x");
            let no_topics = json!({"custom_topics": [], "pagination": {"limit": 100, "skip": 0, "total_items": 0}});
            t.respond_tenant(200, &no_topics.to_string())
                .respond_tenant(200, PROFILES);
            let (result, out) = run_named(
                snap.to_str().unwrap(),
                "tenant:lab",
                &["default"],
                Some(client),
            );
            assert!(!result.unwrap(), "{out}");
            assert!(out.contains("D tenant airs/topics/"), "{out}");
            assert_eq!(t.tenant_requests().len(), 2);
        }

        /// A narrow selection leaves the tenant level out of the comparison
        /// of two snapshots that differ there.
        #[test]
        fn a_narrow_selection_does_not_compare_the_tenant_level() {
            let base = scratch("collections-narrow");
            let (a, b) = (base.join("a"), base.join("b"));
            for dir in [&a, &b] {
                let (mut exporter, t) = tenant(&every(), "x");
                t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
                export::export(&mut exporter, "0", dir, &[]).unwrap();
            }
            std::fs::write(b.join("tenant/airs/topics.yaml"), "[]\n").unwrap();
            let (a, b) = (a.to_str().unwrap(), b.to_str().unwrap());
            let (all, out) = run_named(a, b, &[], None);
            assert!(!all.unwrap(), "{out}");
            assert!(out.contains("tenant airs/topics/"), "{out}");
            let (narrow, out) = run_named(a, b, &["tags"], None);
            assert!(narrow.unwrap(), "{out}");
            assert!(!out.contains("tenant"), "{out}");
            let (whole, out) = run_named(a, b, &["default", "applications"], None);
            assert!(!whole.unwrap(), "{out}");
            assert!(out.contains("tenant airs/topics/"), "{out}");
        }

        /// Comparing nothing must not read as a clean result.
        #[test]
        fn a_named_collection_neither_side_holds_gets_a_question_mark_line() {
            let base = scratch("collections-not-held");
            let snap = base.join("snap");
            item_16_snapshot(&snap);
            let side = snap.to_str().unwrap();
            let (result, out) = run_named(side, side, &["zones", "tags"], None);
            assert!(!result.unwrap(), "a `?` line is not a clean result: {out}");
            assert_eq!(
                lines(&out)[2..],
                [
                    "? zones: neither side holds this collection, not compared",
                    "no differences in what was compared; 1 marked `?` not compared"
                ],
                "{out}"
            );
            // Without a selection the same pair is simply equal.
            let (result, out) = run_named(side, side, &[], None);
            assert!(result.unwrap(), "{out}");
        }

        fn with_snippet_rule(shown: &str, action: &str) -> Snapshot {
            let names = |ordered: bool| -> Vec<String> {
                EXPORT_PATHS
                    .iter()
                    .filter(|c| c.ordered || !ordered)
                    .map(|c| c.name.to_string())
                    .collect()
            };
            let manifest = Manifest {
                tsg_id: "0".into(),
                exported_at: "2026-12-06T00:00:00Z".into(),
                tool_version: "0.1.0".into(),
                folders: vec![FolderEntry::plain("Shared")],
                skipped_folders: Vec::new(),
                filter: Vec::new(),
                ordered_collections: names(true),
                collections: names(false),
                before_discovery: false,
                snippets: Some(Snippets {
                    attached: [("Shared".to_string(), vec!["s".to_string()])].into(),
                    exported: vec![SnippetEntry {
                        name: "s".into(),
                        dir: "s".into(),
                    }],
                    skipped: Vec::new(),
                    collections: Vec::new(),
                }),
                tenant: None,
                converted_from: None,
                snippet_filter: Vec::new(),
                without_predefined: None,
                secrets_kept: false,
                tenant_secrets: false,
                files: None,
            };
            let mut files: Vec<(String, &'static str, Vec<Value>)> = EXPORT_PATHS
                .iter()
                .map(|c| ("Shared".to_string(), c.name, Vec::new()))
                .collect();
            files.push((
                snapshot::snippet_dir("s"),
                client::SNIPPET_SECURITY_RULES,
                vec![json!({"name": "r", "snippet": "s", "action": action})],
            ));
            Snapshot::pulled(
                shown,
                Pulled {
                    device_scoped: Vec::new(),
                    manifest,
                    files,
                    ids: Default::default(),
                    tree: Default::default(),
                    warnings: Vec::new(),
                    tenant_warnings: Vec::new(),
                    refused_parents: Vec::new(),
                    unserved: Default::default(),
                    left_out: Default::default(),
                },
            )
        }

        /// Snippets hold security rules, so they are compared when a
        /// rulebase is in the selection and left out otherwise.
        #[test]
        fn snippet_rules_are_compared_only_with_a_rulebase_in_the_selection() {
            let (a, b) = (
                with_snippet_rule("a", "allow"),
                with_snippet_rule("b", "deny"),
            );
            let pick = |names: &[&str]| -> Vec<&'static Collection> {
                let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
                client::select_collections(&names).unwrap()
            };
            let all = compare(&a, &b, &[]).unwrap();
            assert_eq!(all.items.len(), 1, "{:?}", all.items);
            for with_rules in [vec!["security-rules"], vec!["tags", "security-rules-post"]] {
                let report = compare_in(&a, &b, &[], Some(&pick(&with_rules))).unwrap();
                assert_eq!(report.items.len(), 1, "{with_rules:?}");
            }
            let report = compare_in(&a, &b, &[], Some(&pick(&["tags", "addresses"]))).unwrap();
            assert!(report.clean(), "{:?}", report.items);
        }
    }
    /// Item 18: every rulebase is an ordered collection, and a snippet has
    /// one rules file per rulebase.
    mod other_rulebases {
        use super::*;

        fn rule(name: &str, action: &str) -> Value {
            json!({"name": name, "snippet": "s-all", "action": action})
        }

        /// A side whose snippet `s-all` holds `decryption` next to its
        /// security rules, or only the security rules when it is `None`,
        /// as a snapshot from before item 18 does.
        fn side(shown: &str, decryption: Option<Vec<Value>>) -> Snapshot {
            let mut side = snippet_side(shown, shared_rules(), vec![("s-all", Some(Vec::new()))]);
            let Some(rules) = decryption else {
                return side;
            };
            let data = side.manifest.snippets.as_mut().unwrap();
            data.collections = vec!["security-rules".into(), "decryption-rules".into()];
            let Source::Memory(files) = &mut side.source else {
                panic!("a side in memory");
            };
            let key = (
                snapshot::snippet_dir("s-all"),
                "decryption-rules".to_string(),
            );
            files.insert(key, rules);
            side
        }

        #[test]
        fn the_rules_of_a_snippet_are_compared_per_rulebase() {
            let a = side(
                "a",
                Some(vec![rule("first", "decrypt"), rule("second", "decrypt")]),
            );
            let b = side(
                "b",
                Some(vec![
                    rule("second", "decrypt"),
                    rule("first", "no-decrypt"),
                    rule("new", "decrypt"),
                ]),
            );
            let text = rendered(&a, &b, &[]);
            let lines: Vec<&str> = text.lines().filter(|l| !l.starts_with(' ')).collect();
            assert_eq!(
                lines,
                [
                    "M snippet s-all/decryption-rules/first",
                    "A snippet s-all/decryption-rules/new [position 3 of 3, after first]",
                    "O snippet s-all/decryption-rules: order changed",
                ],
                "{text}"
            );
            assert_eq!(rendered(&a, &a, &[]), "no differences\n");
        }

        /// A snapshot from before item 18 holds only the security rules of
        /// its snippets. The other rulebases get one `?` line each, for all
        /// snippets, and never an add or a delete.
        #[test]
        fn snippet_rules_of_a_rulebase_one_side_lacks_are_not_compared() {
            let old = side("old", None);
            let new = side("new", Some(vec![rule("r", "decrypt")]));
            let note = |shown: &str| {
                format!(
                    "? snippet rules/decryption-rules: not exported to {shown} (its snippets hold no file of this collection), not compared\n\
                     no differences in what was compared; 1 marked `?` not compared\n"
                )
            };
            assert_eq!(rendered(&old, &new, &[]), note("old"));
            assert_eq!(rendered(&new, &old, &[]), note("old"));
            assert_eq!(rendered(&old, &old, &[]), "no differences\n");

            // The line follows the selection of collections.
            let pick = |names: &[&str]| {
                let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
                client::select_collections(&names).unwrap()
            };
            let limited = compare_in(&old, &new, &[], Some(&pick(&["security-rules"]))).unwrap();
            assert!(limited.clean(), "{:?}", limited.items);
            let asked =
                compare_in(&old, &new, &[], Some(&pick(&["decryption-rules-post"]))).unwrap();
            // Neither side holds the folder collection, which is one more
            // item.
            assert_eq!(asked.items.len(), 2, "{:?}", asked.items);
            assert!(matches!(asked.items[0], Item::NotHeld { .. }));
            assert!(matches!(
                &asked.items[1],
                Item::SnippetNotCompared {
                    snippet: None,
                    collection: Some("decryption-rules"),
                    why: Why::SnippetCollectionNotExported(Which::A),
                }
            ));
        }

        /// A folder rulebase the older snapshot does not list is `?`, and
        /// its rules in the newer one are no adds.
        #[test]
        fn a_rulebase_an_older_snapshot_does_not_list_is_not_compared() {
            let nat = json!({"name": "n", "folder": "Shared", "service": "any"});
            let old = memory_of("old", "security-rules", Vec::new());
            let new = memory_of("new", "nat-rules", vec![nat]);
            let report = compare(&old, &new, &[]).unwrap();
            let text = render(&report);
            assert!(!text.contains("\nA ") && !text.contains("\nD "), "{text}");
            assert!(
                text.contains("? Shared/nat-rules: not exported to old"),
                "{text}"
            );
            assert!(
                text.contains("? Shared/security-rules: not exported to new"),
                "{text}"
            );
        }

        /// Order is reported for every rulebase whose order both manifests
        /// record, with the place of an added rule.
        #[test]
        fn a_moved_rule_is_an_order_change_in_every_rulebase() {
            for c in EXPORT_PATHS.iter().filter(|c| c.ordered) {
                let rule = |name: &str| json!({"name": name, "folder": "Shared", "x": "y"});
                let a = memory_of("a", c.name, vec![rule("one"), rule("two")]);
                let b = memory_of("b", c.name, vec![rule("two"), rule("one"), rule("three")]);
                let text = rendered(&a, &b, &[]);
                let lines: Vec<&str> = text.lines().filter(|l| !l.starts_with(' ')).collect();
                assert_eq!(
                    lines,
                    [
                        format!("A Shared/{}/three [position 3 of 3, after one]", c.name),
                        format!("O Shared/{}: order changed", c.name),
                    ],
                    "{}",
                    c.name
                );
            }
        }
    }

    /// Roadmap item 19: settings objects, objects identified by another
    /// field, ordered collections that are no rulebase, and collections
    /// bound to one folder.
    mod other_shapes {
        use super::*;

        /// A side in memory that holds `collections` for `folders`, with
        /// the given items and empty lists elsewhere.
        fn side(
            shown: &str,
            folders: &[&str],
            collections: Vec<&'static Collection>,
            items: Vec<(&str, &'static str, Vec<Value>)>,
        ) -> Snapshot {
            let mut files = Vec::new();
            for folder in folders {
                for c in collections.iter().filter(|c| c.serves(folder)) {
                    let held = items
                        .iter()
                        .find(|(f, n, _)| f == folder && *n == c.name)
                        .map(|(_, _, held)| held.clone())
                        .unwrap_or_default();
                    files.push((folder.to_string(), c.name, snapshot::canonicalize(held, c)));
                }
            }
            let names = |ordered_only: bool| {
                collections
                    .iter()
                    .filter(|c| c.ordered || !ordered_only)
                    .map(|c| c.name.to_string())
                    .collect()
            };
            let manifest = Manifest {
                tsg_id: "1".to_string(),
                exported_at: "2026-12-07T00:00:00Z".to_string(),
                tool_version: "0".to_string(),
                folders: folders
                    .iter()
                    .map(|f| FolderEntry {
                        name: f.to_string(),
                        dir: f.to_string(),
                        listed_as: None,
                        unavailable: Vec::new(),
                    })
                    .collect(),
                skipped_folders: Vec::new(),
                filter: Vec::new(),
                ordered_collections: names(true),
                collections: names(false),
                before_discovery: false,
                snippets: None,
                tenant: None,
                converted_from: None,
                snippet_filter: Vec::new(),
                without_predefined: None,
                secrets_kept: false,
                tenant_secrets: false,
                files: None,
            };
            Snapshot::pulled(
                shown,
                Pulled {
                    device_scoped: Vec::new(),
                    manifest,
                    files,
                    ids: snapshot::IdMap::default(),
                    tree: crate::folders::Tree::default(),
                    warnings: Vec::new(),
                    tenant_warnings: Vec::new(),
                    refused_parents: Vec::new(),
                    unserved: Default::default(),
                    left_out: Default::default(),
                },
            )
        }

        fn default_set() -> Vec<&'static Collection> {
            client::default_collections().collect()
        }

        /// The lines of a rendered report that name a difference or
        /// something that was not compared.
        fn heads(report: &Report) -> Vec<String> {
            render(report)
                .lines()
                .filter(|l| {
                    ["A ", "M ", "D ", "O ", "? "]
                        .iter()
                        .any(|p| l.starts_with(p))
                })
                .map(str::to_string)
                .collect()
        }

        const FOLDERS: &[&str] = &["All", "Service Connections", "Mobile Users"];

        fn profiles(names: &[&str]) -> Vec<Value> {
            names
                .iter()
                .map(|n| json!({"name": (*n), "folder": "Mobile Users", "os": ["any"]}))
                .collect()
        }

        /// A settings object and a signature have no name. Each is paired
        /// by what the registry says identifies it, so a change is one `M`
        /// line and never a delete and an add.
        #[test]
        fn a_changed_settings_object_or_signature_is_modified() {
            let items = |domain: &str, accept: bool, severity: &str, order: &[&str]| {
                vec![
                    (
                        "All",
                        "general-settings",
                        vec![json!({"id": "1", "folder": "All", "general": {"domain": domain}})],
                    ),
                    (
                        "All",
                        "anti-spyware-signatures",
                        vec![json!({"id": "2", "folder": "All", "threat_id": "15001",
                                    "threatname": "example", "severity": severity})],
                    ),
                    (
                        "Service Connections",
                        "bgp-routing",
                        vec![
                            json!({"folder": "Service Connections", "accept_route_over_SC": accept}),
                        ],
                    ),
                    ("Mobile Users", "agent-profiles", profiles(order)),
                ]
            };
            let a = side(
                "a",
                FOLDERS,
                default_set(),
                items("a.example.com", false, "high", &["x", "y"]),
            );
            let b = side(
                "b",
                FOLDERS,
                default_set(),
                items("b.example.com", true, "low", &["y", "x"]),
            );

            let report = compare(&a, &b, &[]).unwrap();

            assert_eq!(
                heads(&report),
                [
                    "M All/anti-spyware-signatures/15001",
                    "M All/general-settings/settings",
                    "M Service Connections/bgp-routing/settings",
                    "O Mobile Users/agent-profiles: order changed",
                ]
            );
            let text = render(&report);
            assert!(
                text.contains("  -  domain: a.example.com\n  +  domain: b.example.com\n"),
                "{text}"
            );
            assert!(
                text.contains("  -accept_route_over_SC: false\n  +accept_route_over_SC: true\n"),
                "{text}"
            );
            assert!(report.warnings.is_empty(), "{:?}", report.warnings);
            let same = compare(&a, &a, &[]).unwrap();
            assert!(same.items.is_empty());
        }

        /// A settings object each folder defines is told apart by its
        /// folder, also in the listing of a folder that inherits one.
        #[test]
        fn an_inherited_and_a_local_settings_object_are_two_objects() {
            let inherited =
                json!({"folder": "All", "snippet": "default", "update_schedule": {"x": 1}});
            let local = json!({"id": "1", "folder": "Mobile Users", "update_schedule": {"x": 2}});
            let a = side(
                "a",
                FOLDERS,
                default_set(),
                vec![("Mobile Users", "update-schedule", vec![inherited.clone()])],
            );
            let b = side(
                "b",
                FOLDERS,
                default_set(),
                vec![("Mobile Users", "update-schedule", vec![inherited, local])],
            );
            let report = compare(&a, &b, &[]).unwrap();
            assert_eq!(heads(&report), ["A Mobile Users/update-schedule/settings"]);
        }

        /// A snapshot from before item 19 does not hold the shaped
        /// collections. Nothing of them is an add or a delete: each gets
        /// one `?` line where the other side has it.
        #[test]
        fn a_snapshot_without_the_shaped_collections_gets_question_marks_only() {
            let standard: Vec<&'static Collection> = EXPORT_PATHS.iter().collect();
            let old = side("old", &["Remote Networks"], standard, Vec::new());
            let network = json!({"id": "1", "name": "branch", "folder": "Remote Networks"});
            let new = side(
                "new",
                &["Remote Networks"],
                default_set(),
                vec![("Remote Networks", "remote-networks", vec![network])],
            );
            for (a, b) in [(&old, &new), (&new, &old)] {
                let report = compare(a, b, &[]).unwrap();
                let lines = heads(&report);
                let shaped = client::SHAPED_PATHS
                    .iter()
                    // Both sides are of an older version, which says nothing
                    // about these two here.
                    .filter(|c| c.serves("Remote Networks") && c.everywhere_since.is_none())
                    .count();
                // And one for the applications, which are read by default
                // since item 68.
                assert_eq!(lines.len(), shaped + 1);
                assert!(lines.iter().all(|l| l.starts_with("? ")), "{lines:?}");
                assert!(
                    lines.contains(
                        &"? Remote Networks/remote-networks: not exported to old (its manifest does \
                          not list this collection), not compared"
                            .to_string()
                    ),
                    "{lines:?}"
                );
                let text = render(&report);
                assert!(
                    text.ends_with(&format!(
                        "no differences in what was compared; {} marked `?` not compared\n",
                        shaped + 1
                    )),
                    "{text}"
                );
            }
        }

        /// A collection that is bound to other folders has no file in this
        /// one on either side, which is no difference and no gap. A lost
        /// file of any other collection still fails the diff.
        #[test]
        fn a_bound_collection_is_not_looked_for_in_another_folder() {
            let a = side("a", &["Branch"], default_set(), Vec::new());
            let b = side("b", &["Branch"], default_set(), Vec::new());
            assert!(compare(&a, &b, &[]).unwrap().items.is_empty());
            assert!(a.listing("Branch", "remote-networks").unwrap().is_none());
            assert!(a.listing("Branch", "general-settings").unwrap().is_some());

            let mut broken = side("broken", &["Branch"], default_set(), Vec::new());
            let Source::Memory(files) = &mut broken.source else {
                panic!("a side in memory");
            };
            files.remove(&("Branch".to_string(), "general-settings".to_string()));
            let err = compare(&a, &broken, &[]).unwrap_err().to_string();
            assert!(
                err.contains(
                    "lists the collection general-settings, but folder Branch has no file"
                ),
                "{err}"
            );
        }

        fn pair(from: &str, to: &str) -> (String, String) {
            (from.to_string(), to.to_string())
        }

        /// A folder that was renamed is not the folder a bound collection
        /// was read for, in either direction, so the collection is not
        /// compared there. When a side holds data of it, that is said with
        /// a `?` line, so the data cannot drop out of a comparison unseen.
        #[test]
        fn a_bound_collection_in_a_renamed_folder_is_marked_when_a_side_holds_data() {
            let tenant = side(
                "tenant",
                &["Mobile Users"],
                default_set(),
                vec![("Mobile Users", "agent-profiles", profiles(&["x"]))],
            );
            let renamed = side("snap", &["Lab"], default_set(), Vec::new())
                .renamed(&[pair("Lab", "Mobile Users")])
                .unwrap();
            let report = compare(&tenant, &renamed, &[]).unwrap();
            assert_eq!(
                heads(&report),
                [
                    "? Mobile Users/agent-profiles: snap holds this folder under another name \
                  (--map-folder), and this collection exists only in the folder `Mobile Users`, \
                  not compared"
                ]
            );
            assert!(!report.clean());
            // The other order of the sides names the same side.
            let report = compare(&renamed, &tenant, &[]).unwrap();
            assert_eq!(report.items.len(), 1);
            assert!(matches!(
                report.items[0],
                Item::NotCompared {
                    why: Why::FolderRenamed(Which::A, _),
                    ..
                }
            ));
            // Neither side holds anything of a bound collection: no line.
            let empty = side("tenant", &["Mobile Users"], default_set(), Vec::new());
            assert!(compare(&empty, &renamed, &[]).unwrap().items.is_empty());

            let away = side(
                "snap",
                &["Mobile Users"],
                default_set(),
                vec![("Mobile Users", "agent-profiles", profiles(&["x"]))],
            )
            .renamed(&[pair("Mobile Users", "Lab")])
            .unwrap();
            let lab = side("tenant", &["Lab"], default_set(), Vec::new());
            let report = compare(&lab, &away, &[]).unwrap();
            assert_eq!(
                heads(&report),
                [
                    "? Lab/agent-profiles: snap holds this folder under another name \
                  (--map-folder), and this collection exists only in the folder `Mobile Users`, \
                  not compared"
                ]
            );
            // The file is still there, and the listing does not give it.
            assert!(away.listing("Lab", "agent-profiles").unwrap().is_none());
            assert!(away.listing("Lab", "tags").unwrap().is_some());
        }

        /// A folder that a second rename gives its own name again was not
        /// renamed, so its bound collections are compared (`--map-folder
        /// Shared="Prisma Access"` ends this way).
        #[test]
        fn a_folder_renamed_back_to_its_own_name_keeps_its_bound_collections() {
            let server = json!({"id": "1", "name": "dns", "domain_name": ["example.com"]});
            let snap = side(
                "snap",
                &["Shared"],
                default_set(),
                vec![("Shared", "internal-dns-servers", vec![server])],
            )
            .renamed(&[pair("Shared", "Prisma Access")])
            .unwrap();
            assert!(snap
                .listing("Prisma Access", "internal-dns-servers")
                .unwrap()
                .is_none());
            let back = snap.renamed(&[pair("Prisma Access", "Shared")]).unwrap();
            assert_eq!(
                back.listing("Shared", "internal-dns-servers")
                    .unwrap()
                    .map(|l| l.len()),
                Some(1)
            );
            let tenant = side("tenant", &["Shared"], default_set(), Vec::new());
            let report = compare(&tenant, &back, &[]).unwrap();
            assert_eq!(heads(&report), ["A Shared/internal-dns-servers/dns"]);

            // Two folders that swap names are both renamed.
            let swapped = side(
                "snap",
                &["Mobile Users", "Remote Networks"],
                default_set(),
                vec![("Mobile Users", "agent-profiles", profiles(&["x"]))],
            )
            .renamed(&[
                pair("Mobile Users", "Remote Networks"),
                pair("Remote Networks", "Mobile Users"),
            ])
            .unwrap();
            let tenant = side(
                "tenant",
                &["Mobile Users", "Remote Networks"],
                default_set(),
                Vec::new(),
            );
            let lines = heads(&compare(&tenant, &swapped, &[]).unwrap());
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(
                lines[0].starts_with("? Remote Networks/agent-profiles: snap holds this folder"),
                "{lines:?}"
            );

            // A rename through a third name is still a rename.
            let moved = side("snap", &["Shared"], default_set(), Vec::new())
                .renamed(&[pair("Shared", "X")])
                .unwrap()
                .renamed(&[pair("X", "Y")])
                .unwrap();
            assert!(moved
                .listing("Y", "internal-dns-servers")
                .unwrap()
                .is_none());
        }

        /// A file in a place its collection is not served for is never
        /// read, whoever put it there.
        #[test]
        fn a_stray_file_of_a_bound_collection_is_not_listed() {
            let mut stray = side("stray", &["Branch"], default_set(), Vec::new());
            let Source::Memory(files) = &mut stray.source else {
                panic!("a side in memory");
            };
            files.insert(
                ("Branch".to_string(), "remote-networks".to_string()),
                vec![json!({"name": "stray", "folder": "Branch"})],
            );
            assert!(stray
                .listing("Branch", "remote-networks")
                .unwrap()
                .is_none());
            let clean = side("clean", &["Branch"], default_set(), Vec::new());
            assert!(compare(&clean, &stray, &[]).unwrap().items.is_empty());
        }

        /// A comparison limited to a collection that none of the compared
        /// folders has compares nothing, and says so.
        #[test]
        fn a_selected_collection_that_no_compared_folder_has_gets_a_question_mark() {
            let folders = &["Branch", "Service Connections"];
            let a = side("a", folders, default_set(), Vec::new());
            let b = side("b", folders, default_set(), Vec::new());
            let (_, routing) = client::collection_named("bgp-routing").unwrap();
            let (_, tags) = client::collection_named("tags").unwrap();
            let branch = ["Branch".to_string()];

            let report = compare_in(&a, &b, &branch, Some(&[routing])).unwrap();
            assert_eq!(
                report.items,
                [Item::NotServed {
                    collection: "bgp-routing"
                }]
            );
            assert!(!report.clean());
            assert_eq!(report.not_compared(), 1);
            assert_eq!(
                heads(&report),
                [
                    "? bgp-routing: none of the compared folders has this collection (it exists \
                  only in the folder `Service Connections`), not compared"
                ]
            );
            assert!(render(&report)
                .ends_with("no differences in what was compared; 1 marked `?` not compared\n"));

            // The folder that has it is compared, so there is no line.
            assert!(compare_in(&a, &b, &[], Some(&[routing])).unwrap().clean());
            // A collection every folder has is never marked this way, and a
            // comparison of everything gets no line per bound collection.
            assert!(compare_in(&a, &b, &branch, Some(&[tags])).unwrap().clean());
            assert!(compare_in(&a, &b, &branch, None).unwrap().clean());
            // A collection neither side holds has its own line and no second.
            let none = side("none", folders, vec![tags], Vec::new());
            let report = compare_in(&none, &none, &branch, Some(&[routing])).unwrap();
            assert_eq!(
                report.items,
                [Item::NotHeld {
                    collection: "bgp-routing"
                }]
            );
        }

        /// Only a rulebase has snippet rules. A comparison of an ordered
        /// collection that is none does not look at snippets.
        #[test]
        fn an_ordered_collection_that_is_no_rulebase_compares_no_snippet() {
            let folders = &["Mobile Users"];
            let a = side("a", folders, default_set(), Vec::new());
            let mut b = side("b", folders, default_set(), Vec::new());
            b.manifest.snippets = Some(snapshot::Snippets {
                skipped: vec!["s".to_string()],
                ..snapshot::Snippets::default()
            });
            let (_, profiles) = client::collection_named("agent-profiles").unwrap();
            let (_, rules) = client::collection_named("security-rules").unwrap();
            let report = compare_in(&a, &b, &[], Some(&[profiles])).unwrap();
            assert!(report.items.is_empty(), "{:?}", report.items);
            let report = compare_in(&a, &b, &[], Some(&[rules])).unwrap();
            assert_eq!(
                heads(&report),
                [
                    "? snippet rules: not exported to a (written before snippet rules were \
                  exported), not compared"
                ]
            );
        }

        /// The items of an object collection and of a bare one come from a
        /// tenant side as from a snapshot.
        #[test]
        fn a_tenant_side_reads_bare_and_object_answers() {
            let tenant = |accept: bool| Tenant {
                folders: vec![("Service Connections", "")],
                items: vec![
                    (
                        "Service Connections",
                        "bgp-routing",
                        vec![
                            json!({"folder": "Service Connections", "accept_route_over_SC": accept}),
                        ],
                    ),
                    (
                        "Service Connections",
                        "tcp-settings",
                        vec![
                            json!({"id": "1", "folder": "Service Connections", "tcp": {"urgent_data": "clear"}}),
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
                    ("lab", tenant(false).client(&["Service Connections"]).0),
                    ("prod", tenant(true).client(&["Service Connections"]).0),
                ],
            );
            assert!(!result.unwrap());
            assert_eq!(lines(&out)[2], "M Service Connections/bgp-routing/settings");
            assert!(!out.contains("tcp-settings"), "{out}");
        }
    }

    mod snippet_selection {
        use super::*;
        use crate::snapshot::{SnippetEntry, Snippets, TenantEntry};

        fn tag(name: &str, snippet: &str, color: &str) -> Value {
            json!({"name": name, "snippet": snippet, "color": color})
        }

        fn definition(name: &str) -> Value {
            json!({"name": name, "description": "", "enable_prefix": false})
        }

        /// A side with the folder `Shared` and one tag in it, the snippets
        /// `held` with their tags, a label, and the definitions `defined`.
        fn full(shown: &str, held: Vec<(&str, Vec<Value>)>, defined: &[&str]) -> Snapshot {
            let folder_tag = json!({"name": shown, "folder": "Shared"});
            let mut snap = memory(shown, vec![folder_tag]);
            let Source::Memory(files) = &mut snap.source else {
                panic!("memory builds a snapshot in memory")
            };
            let mut data = Snippets {
                collections: vec!["tags".to_string()],
                ..Snippets::default()
            };
            for (name, tags) in held {
                data.exported.push(SnippetEntry {
                    name: name.to_string(),
                    dir: name.to_string(),
                });
                files.insert((snapshot::snippet_dir(name), "tags".to_string()), tags);
            }
            snap.manifest.snippets = Some(data);
            let api = &scope::SETUP;
            let dir = snapshot::tenant_dir(api.name);
            let label = json!({"name": shown});
            files.insert((dir.clone(), "labels".to_string()), vec![label]);
            let definitions = defined.iter().map(|n| definition(n)).collect();
            files.insert((dir.clone(), "snippets".to_string()), definitions);
            files.insert((dir, "folders".to_string()), Vec::new());
            snap.manifest.tenant = Some(vec![TenantEntry {
                api: api.name.to_string(),
                collections: api.collections.iter().map(|c| c.name.to_string()).collect(),
                unavailable: Vec::new(),
            }]);
            snap
        }

        /// What `export --snippet` writes for `names`: no folder, the
        /// snippets `held`, and the definitions `defined` among the names.
        fn limited(
            shown: &str,
            names: &[&str],
            held: Vec<(&str, Vec<Value>)>,
            defined: &[&str],
        ) -> Snapshot {
            let mut snap = full(shown, held, defined);
            snap.manifest.folders.clear();
            snap.manifest.snippet_filter = names.iter().map(|n| n.to_string()).collect();
            let Source::Memory(files) = &mut snap.source else {
                panic!("memory builds a snapshot in memory")
            };
            files.retain(|(dir, name), _| {
                dir.starts_with("snippets/") || (dir == "tenant/setup" && name == "snippets")
            });
            snap.manifest.tenant = Some(vec![TenantEntry {
                api: scope::SETUP.name.to_string(),
                collections: vec!["snippets".to_string()],
                unavailable: Vec::new(),
            }]);
            snap
        }

        fn body(a: &Snapshot, b: &Snapshot, only: &[&str], snippets: &[&str]) -> Vec<String> {
            let strings = |v: &[&str]| -> Vec<String> { v.iter().map(|s| s.to_string()).collect() };
            let report = compare_with(a, b, &strings(only), &strings(snippets), None).unwrap();
            let text = render(&report);
            text.lines().skip(2).map(str::to_string).collect()
        }

        /// A snapshot of one snippet says nothing about the folders, the
        /// other snippets, the labels, or the other definitions of the
        /// tenant it came from, so none of them is a difference.
        #[test]
        fn a_snapshot_of_one_snippet_is_compared_in_that_snippet_alone() {
            let part = limited(
                "part",
                &["mine"],
                vec![("mine", vec![tag("x", "mine", "Red")])],
                &["mine"],
            );
            let whole = full(
                "whole",
                vec![
                    ("mine", vec![tag("x", "mine", "Blue")]),
                    ("other", vec![tag("y", "other", "Red")]),
                ],
                &["mine", "other"],
            );
            let lines = body(&part, &whole, &[], &[]);
            assert_eq!(lines[0], "M snippet mine/tags/x", "{lines:#?}");
            let marked: Vec<&String> = lines
                .iter()
                .filter(|l| {
                    ["A ", "D ", "M ", "O ", "? ", "folder "]
                        .iter()
                        .any(|p| l.starts_with(p))
                })
                .collect();
            assert_eq!(marked.len(), 1, "{lines:#?}");
            let lines = body(&whole, &part, &[], &[]);
            assert_eq!(lines[0], "M snippet mine/tags/x", "{lines:#?}");
            // Equal in the snippet: nothing to report.
            let same = full(
                "same",
                vec![
                    ("mine", vec![tag("x", "mine", "Red")]),
                    ("other", vec![tag("y", "other", "Red")]),
                ],
                &["mine", "other"],
            );
            assert_eq!(body(&part, &same, &[], &[]), ["no differences"]);
        }

        /// A side that looked for the snippet and holds its definitions
        /// without it has no such snippet, which is a real difference.
        #[test]
        fn a_snippet_the_other_tenant_lacks_is_compared_with_nothing() {
            let part = limited(
                "part",
                &["mine"],
                vec![("mine", vec![tag("x", "mine", "Red")])],
                &["mine"],
            );
            let without = limited("tenant:b", &["mine"], Vec::new(), &[]);
            let lines = body(&without, &part, &[], &[]);
            assert_eq!(
                &lines[..2],
                ["A snippet mine/tags/x", "A tenant setup/snippets/mine"],
                "{lines:#?}"
            );
        }

        /// An export of a folder and a named snippet defines only that
        /// snippet. The other definitions of a whole export are not
        /// compared with it, and no other snippet is read as deleted.
        #[test]
        fn a_side_limited_to_other_snippets_says_nothing_about_this_one() {
            let mut part = limited(
                "part",
                &["mine"],
                vec![("mine", vec![tag("x", "mine", "Red")])],
                &["mine"],
            );
            part.manifest.folders.push(FolderEntry::plain("Shared"));
            part.manifest.filter = vec!["Shared".to_string()];
            let Source::Memory(files) = &mut part.source else {
                panic!("memory builds a snapshot in memory")
            };
            let folder_tag = json!({"name": "whole", "folder": "Shared"});
            files.insert(("Shared".to_string(), "tags".to_string()), vec![folder_tag]);
            assert!(!part.snippets_alone());
            let whole = full(
                "whole",
                vec![
                    ("mine", vec![tag("x", "mine", "Red")]),
                    ("other", vec![tag("y", "other", "Red")]),
                ],
                &["mine", "other"],
            );
            let lines = body(&part, &whole, &[], &[]);
            assert!(
                lines
                    .iter()
                    .all(|l| !l.starts_with("A ") && !l.starts_with("D ")),
                "{lines:#?}"
            );
            let other = "? snippet other: not exported to part (that export was limited with \
                         --snippet to other snippets), not compared";
            assert!(lines.iter().any(|l| l == other), "{lines:#?}");
        }

        #[test]
        fn a_named_snippet_limits_a_comparison_of_two_whole_sides() {
            let side = |shown: &str, color: &str| {
                full(
                    shown,
                    vec![
                        ("mine", vec![tag("x", "mine", color)]),
                        ("other", vec![tag("y", "other", color)]),
                    ],
                    &["mine", "other"],
                )
            };
            let (a, b) = (side("a", "Red"), side("b", "Blue"));
            let lines = body(&a, &b, &[], &["mine"]);
            assert_eq!(lines[0], "M snippet mine/tags/x", "{lines:#?}");
            assert!(
                !lines
                    .iter()
                    .any(|l| l.contains("other") || l.contains("Shared") || l.contains("labels")),
                "{lines:#?}"
            );
            // With a folder, that folder is compared too.
            let lines = body(&a, &b, &["Shared"], &["mine"]);
            assert!(lines.contains(&"D Shared/tags/a".to_string()), "{lines:#?}");
            assert!(
                lines.contains(&"M snippet mine/tags/x".to_string()),
                "{lines:#?}"
            );
            assert!(!lines.iter().any(|l| l.contains("other")), "{lines:#?}");
        }

        /// Nothing compared is never `no differences`.
        #[test]
        fn a_named_snippet_neither_side_holds_gets_a_line() {
            let side = |shown: &str| full(shown, vec![("mine", Vec::new())], &["mine"]);
            let (a, b) = (side("a"), side("b"));
            let strings = vec!["nope\u{1b}".to_string()];
            let report = compare_with(&a, &b, &[], &strings, None).unwrap();
            assert!(!report.clean());
            let text = render(&report);
            assert!(
                text.contains(
                    "? snippet nope\\u{1b}: neither side holds this snippet, not compared\n"
                ),
                "{text}"
            );
            assert!(
                text.contains("no differences in what was compared"),
                "{text}"
            );
            // Also when neither side has any snippet data.
            let (a, b) = (memory("a", Vec::new()), memory("b", Vec::new()));
            let report = compare_with(&a, &b, &[], &["nope".to_string()], None).unwrap();
            assert_eq!(report.not_compared(), 1, "{:?}", report.items);
        }

        fn marked(lines: &[String]) -> Vec<&str> {
            let starts = ["A ", "D ", "M ", "O ", "? ", "folder "];
            lines
                .iter()
                .filter(|l| starts.iter().any(|p| l.starts_with(p)))
                .map(String::as_str)
                .collect()
        }

        fn not_selected(snippet: &str, side: &str) -> String {
            format!(
                "? snippet {snippet}: not exported to {side} (that export was limited with \
                 --snippet to other snippets), not compared"
            )
        }

        /// Two exports of different snippets say nothing about each other's
        /// snippet: no object and no definition is an add or a delete, and
        /// each snippet gets a line that names the side that lacks it.
        #[test]
        fn mut30_two_exports_of_different_snippets_share_nothing_to_compare() {
            let a = limited(
                "a",
                &["mine"],
                vec![("mine", vec![tag("x", "mine", "Red")])],
                &["mine"],
            );
            let b = limited(
                "b",
                &["other"],
                vec![("other", vec![tag("y", "other", "Red")])],
                &["other"],
            );
            let lines = body(&a, &b, &[], &[]);
            assert_eq!(
                marked(&lines),
                [not_selected("mine", "b"), not_selected("other", "a")],
                "{lines:#?}"
            );
            let lines = body(&b, &a, &[], &[]);
            assert_eq!(
                marked(&lines),
                [not_selected("mine", "b"), not_selected("other", "a")],
                "{lines:#?}"
            );
        }

        /// A folder that is named next to a snapshot of snippets alone is
        /// not in that snapshot. Its objects on the other side are no adds
        /// or deletes, and the line says why.
        #[test]
        fn mut30_a_named_folder_that_a_snapshot_of_snippets_lacks_is_not_compared() {
            let part = limited(
                "part",
                &["mine"],
                vec![("mine", vec![tag("x", "mine", "Red")])],
                &["mine"],
            );
            let whole = full(
                "whole",
                vec![("mine", vec![tag("x", "mine", "Red")])],
                &["mine"],
            );
            let why = "? Shared: not exported to part (that export was limited with --snippet and \
                       holds no folder), not compared";
            for lines in [
                body(&part, &whole, &["Shared"], &[]),
                body(&whole, &part, &["Shared"], &[]),
            ] {
                assert_eq!(marked(&lines), [why], "{lines:#?}");
            }
        }

        /// A selection of snippets compares the definitions of those
        /// snippets and of no other, and only in a comparison that is not
        /// limited to some collections.
        #[test]
        fn mut30_only_the_definitions_of_the_selected_snippets_are_compared() {
            let held = || {
                vec![
                    ("mine", vec![tag("x", "mine", "Red")]),
                    ("other", vec![tag("y", "other", "Red")]),
                ]
            };
            let a = full("a", held(), &["mine", "other"]);
            // The second side defines neither snippet as the first does.
            let mut b = full("b", held(), &["mine"]);
            let Source::Memory(files) = &mut b.source else {
                panic!("memory builds a snapshot in memory")
            };
            let changed = json!({"name": "mine", "description": "changed", "enable_prefix": false});
            files.insert(
                ("tenant/setup".to_string(), "snippets".to_string()),
                vec![changed],
            );
            let lines = body(&a, &b, &[], &["mine"]);
            assert_eq!(
                marked(&lines),
                ["M tenant setup/snippets/mine"],
                "{lines:#?}"
            );
            // With `--collection tags` the definitions are left out, as
            // every other tenant-level object is.
            let tags = client::select_collections(&["tags".to_string()]).unwrap();
            let report = compare_with(&a, &b, &[], &["mine".to_string()], Some(&tags)).unwrap();
            assert!(report.items.is_empty(), "{}", render(&report));
        }

        /// A side from before tenant-level config was exported has no
        /// definitions. That is said once when the other side defines a
        /// selected snippet, and not at all when it defines none of them.
        #[test]
        fn mut30_a_side_without_definitions_is_named_when_the_other_defines_the_snippet() {
            let held = || vec![("mine", vec![tag("x", "mine", "Red")])];
            let new = full("new", held(), &["mine"]);
            let mut old = full("old", held(), &["mine"]);
            old.manifest.tenant = None;
            let line = "? tenant setup: not exported to old (written before tenant-level config \
                        was exported, or limited with --folder), not compared";
            for lines in [
                body(&new, &old, &[], &["mine"]),
                body(&old, &new, &[], &["mine"]),
            ] {
                assert_eq!(marked(&lines), [line], "{lines:#?}");
            }
            // The side with definitions does not define `nope`.
            let lines = body(&new, &old, &[], &["nope"]);
            assert_eq!(
                marked(&lines),
                ["? snippet nope: neither side holds this snippet, not compared"],
                "{lines:#?}"
            );
        }

        /// A tenant side that was read for a folder and a snippet, and was
        /// refused the folder, holds no folder either. It is no snapshot of
        /// snippets alone: the folder of the other side still gets its line.
        #[test]
        fn mut30_a_side_whose_folder_was_refused_is_no_snapshot_of_snippets_alone() {
            let held = || vec![("mine", vec![tag("x", "mine", "Red")])];
            let mut refused = limited("tenant:x", &["mine"], held(), &["mine"]);
            refused.manifest.skipped_folders = vec!["Shared".to_string()];
            assert!(!refused.snippets_alone());
            let mut part = limited("part", &["mine"], held(), &["mine"]);
            part.manifest.folders.push(FolderEntry::plain("Shared"));
            part.manifest.filter = vec!["Shared".to_string()];
            let Source::Memory(files) = &mut part.source else {
                panic!("memory builds a snapshot in memory")
            };
            let folder_tag = json!({"name": "t", "folder": "Shared"});
            files.insert(("Shared".to_string(), "tags".to_string()), vec![folder_tag]);
            let lines = body(&refused, &part, &[], &[]);
            let found = marked(&lines);
            assert_eq!(found.len(), 1, "{lines:#?}");
            assert!(found[0].starts_with("? Shared: "), "{lines:#?}");
        }

        /// The names given with `--snippet` are the whole selection, also
        /// next to a snapshot of other snippets: the snippet that snapshot
        /// holds is not compared along with them.
        #[test]
        fn mut30_named_snippets_replace_the_ones_a_snapshot_is_limited_to() {
            let part = limited(
                "part",
                &["mine"],
                vec![("mine", vec![tag("x", "mine", "Red")])],
                &["mine"],
            );
            let whole = full(
                "whole",
                vec![
                    ("mine", vec![tag("x", "mine", "Blue")]),
                    ("other", vec![tag("y", "other", "Red")]),
                ],
                &["mine", "other"],
            );
            let lines = body(&part, &whole, &[], &["other"]);
            assert_eq!(
                marked(&lines),
                [not_selected("other", "part")],
                "{lines:#?}"
            );
        }

        /// A collection that exists only in some folders gets its line
        /// about the compared folders only when nothing of the selection
        /// can be compared in a snippet.
        #[test]
        fn mut30_a_bound_collection_next_to_a_snippet_selection() {
            let side = |shown: &str| {
                let mut s = full(
                    shown,
                    vec![("mine", vec![tag("x", "mine", "Red")])],
                    &["mine"],
                );
                s.manifest.collections.push("remote-networks".to_string());
                s
            };
            let (a, b) = (side("a"), side("b"));
            let pick = |names: &[&str]| {
                let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
                client::select_collections(&names).unwrap()
            };
            let run = |collections: &[&str]| {
                let report =
                    compare_with(&a, &b, &[], &["mine".to_string()], Some(&pick(collections)))
                        .unwrap();
                let text = render(&report);
                text.lines().skip(2).map(str::to_string).collect::<Vec<_>>()
            };
            let lines = run(&["tags", "remote-networks"]);
            assert_eq!(marked(&lines), Vec::<&str>::new(), "{lines:#?}");
            let lines = run(&["remote-networks"]);
            let line = format!("? remote-networks: {}", not_served("remote-networks"));
            assert_eq!(marked(&lines), [line], "{lines:#?}");
        }

        #[test]
        fn a_selection_of_collections_no_snippet_holds_is_a_usage_error() {
            let mut connect = |_: &str| -> Result<(ScmClient, String)> {
                panic!("no connection is made");
            };
            let mut out = Vec::new();
            let err = run_in(
                "tenant:a",
                "tenant:b",
                &[],
                &["remote-networks".to_string()],
                &["mine".to_string()],
                &mut connect,
                &mut out,
            )
            .unwrap_err();
            assert!(err.to_string().contains(NO_SNIPPET_COLLECTION), "{err}");
        }

        /// What `export --folder Shared --snippet mine` writes.
        fn folder_and_snippet(shown: &str) -> Snapshot {
            let mut part = limited(
                shown,
                &["mine"],
                vec![("mine", vec![tag("x", "mine", "Red")])],
                &["mine"],
            );
            part.manifest.folders.push(FolderEntry::plain("Shared"));
            part.manifest.filter = vec!["Shared".to_string()];
            let Source::Memory(files) = &mut part.source else {
                panic!("memory builds a snapshot in memory")
            };
            let folder_tag = json!({"name": "wanted", "folder": "Shared"});
            files.insert(("Shared".to_string(), "tags".to_string()), vec![folder_tag]);
            part
        }

        /// What `export::pull` gives for the tenant side of that snapshot
        /// when the tenant lists no folder `Shared` (pinned by
        /// `rev30_ok_a_tenant_side_without_the_named_folder_holds_snippets_and_no_folder`
        /// in `export.rs`): the snippet, its definition, no folder, and no
        /// `filter`.
        fn tenant_without_the_folder() -> Snapshot {
            limited(
                "tenant:b",
                &["mine"],
                vec![("mine", vec![tag("x", "mine", "Red")])],
                &["mine"],
            )
        }

        /// Review of item 30. A snapshot of a folder and a snippet against
        /// a tenant that has the snippet and lacks the folder. A snapshot
        /// limited with `--folder` alone gets `folder Shared is only in
        /// ...` and its objects as differences. Here the tenant side counts
        /// as an export of snippets alone, the folders drop out of the
        /// comparison, and `diff` says `no differences` with exit status 0.
        #[test]
        fn rev30_a_folder_the_tenant_lacks_is_not_dropped_from_a_folder_and_snippet_snapshot() {
            let part = folder_and_snippet("part");
            let tenant = tenant_without_the_folder();
            assert!(tenant.snippets_alone() && !part.snippets_alone());
            let lines = body(&tenant, &part, &[], &[]);
            assert!(
                lines.iter().any(|l| l.contains("Shared")),
                "the folder `Shared`, which the snapshot holds and the tenant lacks, got no \
                 line: {lines:#?}"
            );
        }

        /// Review of item 30. The same two sides through the import
        /// planner: the plan must say something about the folder the
        /// snapshot holds, as it does for a snapshot limited with
        /// `--folder` alone (a `?` note for a folder only the snapshot
        /// has). It ends with no operation and no note, which `render`
        /// prints as `nothing to do: the tenant matches the snapshot`.
        #[test]
        fn rev30_an_import_of_a_folder_and_snippet_snapshot_notes_the_folder_the_tenant_lacks() {
            let part = folder_and_snippet("part");
            let tenant = tenant_without_the_folder();
            let ids = crate::snapshot::IdMap::default();
            let tree = crate::folders::Tree::from_pairs(&[("All", "")]);
            let plan = crate::import::plan_for(&tenant, &part, &ids, &tree, None, &[]).unwrap();
            let text = crate::import::render(&plan);
            assert!(
                text.contains("Shared"),
                "nothing in the plan mentions the folder `Shared`:\n{text}"
            );
        }

        /// Review of item 30. The same sides with `--folder Shared --snippet
        /// mine` given: the folder is compared, and the line about it must
        /// say that the tenant has no such folder. It says that the folder
        /// was `not exported` to the tenant side because `that export was
        /// limited with --snippet and holds no folder`, which is wrong: the
        /// tenant was asked for the folder and does not list it.
        #[test]
        fn rev30_a_named_folder_the_tenant_lacks_is_a_difference_and_no_question_mark() {
            let part = folder_and_snippet("part");
            // Changed from the reviewer's test: a tenant side that was read
            // for `--folder Shared` says so since the fix, which is the one
            // thing that tells it from an export of snippets alone.
            let tenant = tenant_without_the_folder().asked_for_folders(true);
            let lines = body(&tenant, &part, &["Shared"], &["mine"]);
            assert!(
                !lines
                    .iter()
                    .any(|l| l.starts_with("? Shared") && l.contains("limited with --snippet")),
                "{lines:#?}"
            );
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("Shared") && !l.starts_with('?')),
                "{lines:#?}"
            );
        }

        /// A tenant side that was read for the folders of the snapshot
        /// and lists none of them is no side of snippets alone: without
        /// a flag the folder is only in the snapshot, and its objects are
        /// differences.
        #[test]
        fn a_tenant_side_that_was_asked_for_folders_is_never_snippets_alone() {
            let part = folder_and_snippet("part");
            let tenant = tenant_without_the_folder().asked_for_folders(true);
            assert!(!tenant.snippets_alone());
            let lines = body(&tenant, &part, &[], &[]);
            assert!(
                lines.iter().any(|l| l == "folder Shared is only in part"),
                "{lines:#?}"
            );
            assert!(
                lines.iter().any(|l| l.starts_with("A Shared/tags/wanted")),
                "{lines:#?}"
            );
            assert!(
                !lines.iter().any(|l| l.starts_with("? Shared")),
                "{lines:#?}"
            );
        }

        /// Two directories: a snapshot of a folder and a snippet against an
        /// export of the snippet alone. The folder is not compared, and a
        /// `?` line says that the export of snippets holds no folder.
        #[test]
        fn a_folder_of_a_limited_snapshot_gets_a_line_against_an_export_of_snippets() {
            let part = folder_and_snippet("part");
            let alone = tenant_without_the_folder();
            let lines = body(&alone, &part, &[], &[]);
            let about: Vec<&String> = lines.iter().filter(|l| l.contains("Shared")).collect();
            assert_eq!(about.len(), 1, "{lines:#?}");
            assert!(
                about[0].starts_with("? Shared") && about[0].contains("--snippet"),
                "{lines:#?}"
            );
        }

        /// The control for the two tests above: without the snippet
        /// selection on either side, the folder is reported.
        #[test]
        fn rev30_ok_a_folder_the_tenant_lacks_is_reported_without_a_snippet_selection() {
            let mut part = folder_and_snippet("part");
            part.manifest.snippet_filter.clear();
            let mut tenant = tenant_without_the_folder();
            tenant.manifest.snippet_filter.clear();
            let lines = body(&tenant, &part, &[], &[]);
            assert!(lines.iter().any(|l| l.contains("Shared")), "{lines:#?}");
        }
    }

    mod item_20 {
        use super::*;
        use crate::snapshot::{SnippetEntry, Snippets, TenantEntry};

        /// The files of one snippet, by collection.
        type Held = Vec<(&'static str, Vec<Value>)>;

        /// A side with one folder, `Shared`, the snippets `held` with the
        /// given files, and, when `defined` is given, the setup data with
        /// those snippet definitions and the given folder definitions.
        fn side(
            shown: &str,
            held: Vec<(&str, Held)>,
            collections: &[&'static str],
            defined: Option<Vec<Value>>,
            folders: Vec<Value>,
        ) -> Snapshot {
            let mut snap = memory(shown, Vec::new());
            snap.manifest.collections = EXPORT_PATHS.iter().map(|c| c.name.to_string()).collect();
            let Source::Memory(files) = &mut snap.source else {
                panic!("memory builds a snapshot in memory")
            };
            for c in EXPORT_PATHS.iter().filter(|c| c.name != "tags") {
                files.insert(("Shared".to_string(), c.name.to_string()), Vec::new());
            }
            let mut data = Snippets {
                collections: collections.iter().map(|c| c.to_string()).collect(),
                ..Snippets::default()
            };
            for (name, given) in held {
                data.exported.push(SnippetEntry {
                    name: name.to_string(),
                    dir: name.to_string(),
                });
                for c in collections {
                    let found = given.iter().find(|(n, _)| n == c);
                    let items = found.map(|(_, items)| items.clone()).unwrap_or_default();
                    files.insert((snapshot::snippet_dir(name), c.to_string()), items);
                }
            }
            snap.manifest.snippets = Some(data);
            if let Some(defined) = defined {
                let api = &scope::SETUP;
                let dir = snapshot::tenant_dir(api.name);
                files.insert((dir.clone(), "labels".to_string()), Vec::new());
                files.insert((dir.clone(), "snippets".to_string()), defined);
                files.insert((dir, "folders".to_string()), folders);
                snap.manifest.tenant = Some(vec![TenantEntry {
                    api: api.name.to_string(),
                    collections: api.collections.iter().map(|c| c.name.to_string()).collect(),
                    unavailable: Vec::new(),
                }]);
            }
            snap
        }

        fn tag(name: &str, color: &str) -> Value {
            json!({"name": name, "snippet": "mine", "color": color})
        }

        const HELD: &[&str] = &["tags", "security-rules"];

        #[test]
        fn the_objects_of_a_snippet_are_compared_by_name_and_without_order() {
            let a = side(
                "a",
                vec![(
                    "mine",
                    vec![("tags", vec![tag("x", "Red"), tag("gone", "Red")])],
                )],
                HELD,
                None,
                Vec::new(),
            );
            let b = side(
                "b",
                vec![(
                    "mine",
                    vec![("tags", vec![tag("new", "Red"), tag("x", "Blue")])],
                )],
                HELD,
                None,
                Vec::new(),
            );
            let text = rendered(&a, &b, &[]);
            assert!(
                text.starts_with("A snippet mine/tags/new\nM snippet mine/tags/x\n"),
                "{text}"
            );
            assert!(text.ends_with("D snippet mine/tags/gone\n"), "{text}");
            assert!(
                !text.contains("order changed") && !text.contains("position"),
                "{text}"
            );
            assert!(text.contains("  -color: Red\n  +color: Blue\n"), "{text}");
        }

        /// A snippet the other tenant does not have is a difference, and one
        /// the other side did not read is not compared.
        #[test]
        fn a_snippet_the_other_tenant_lacks_is_added_and_one_it_did_not_read_is_not_compared() {
            let mine = || vec![("mine", vec![("tags", vec![tag("x", "Red")])])];
            let definition = json!({"name": "mine"});
            let with = side(
                "with",
                mine(),
                HELD,
                Some(vec![definition.clone()]),
                Vec::new(),
            );
            let without = side("without", Vec::new(), HELD, Some(Vec::new()), Vec::new());
            assert_eq!(
                rendered(&without, &with, &[]),
                "A snippet mine/tags/x\nA tenant setup/snippets/mine\n"
            );
            assert_eq!(
                rendered(&with, &without, &[]),
                "D snippet mine/tags/x\nD tenant setup/snippets/mine\n"
            );

            // The tenant has the snippet, and the export did not read it.
            let unread = side(
                "unread",
                Vec::new(),
                HELD,
                Some(vec![definition]),
                Vec::new(),
            );
            let text = rendered(&unread, &with, &[]);
            assert!(
                text.starts_with("? snippet mine: not exported to unread (the snippet is"),
                "{text}"
            );
            assert!(
                text.ends_with("no differences in what was compared; 1 marked `?` not compared\n")
            );

            // A side without the definitions says nothing about its tenant.
            let older = side("older", Vec::new(), HELD, None, Vec::new());
            let text = rendered(&older, &with, &[]);
            assert!(
                text.starts_with("? snippet mine: not exported to older"),
                "{text}"
            );
            assert!(!text.contains("\nA "), "{text}");
        }

        /// A snapshot from before item 20 holds the ten rule files of each
        /// snippet. The many collections it lacks get one line together.
        #[test]
        fn the_collections_an_older_snapshots_snippets_lack_get_one_line() {
            let all: Vec<&'static str> =
                client::snippet_collections(&client::default_collections().collect::<Vec<_>>())
                    .iter()
                    .map(|c| c.name)
                    .collect();
            let rules: Vec<&'static str> = all
                .iter()
                .copied()
                .filter(|c| client::collection_named(c).unwrap().1.ordered)
                .collect();
            let new = side(
                "new",
                vec![("mine", vec![("tags", vec![tag("x", "Red")])])],
                &all,
                None,
                Vec::new(),
            );
            let old = side("old", vec![("mine", Vec::new())], &rules, None, Vec::new());
            let lacking = all.len() - rules.len();
            assert_eq!(
                rendered(&old, &new, &[]),
                format!(
                    "? snippets: {lacking} of the {} collections of a snippet are not exported \
                     to old (it holds only the rules of its snippets, or was limited with \
                     --collection), not compared\n\
                     no differences in what was compared; 1 marked `?` not compared\n",
                    all.len()
                )
            );

            // Four lacking collections are still more than get a line each.
            let five = side(
                "five",
                vec![("mine", Vec::new())],
                &["addresses", "services", "tags", "regions", "security-rules"],
                None,
                Vec::new(),
            );
            let one = side(
                "one",
                vec![("mine", Vec::new())],
                &["security-rules"],
                None,
                Vec::new(),
            );
            assert_eq!(
                rendered(&one, &five, &[]),
                "? snippets: 4 of the 5 collections of a snippet are not exported to one (it \
                 holds only the rules of its snippets, or was limited with --collection), not \
                 compared\n\
                 no differences in what was compared; 1 marked `?` not compared\n"
            );

            // One lacking collection gets a line of its own.
            let two = side(
                "two",
                vec![("mine", Vec::new())],
                &["tags", "security-rules"],
                None,
                Vec::new(),
            );
            let one = side(
                "one",
                vec![("mine", Vec::new())],
                &["security-rules"],
                None,
                Vec::new(),
            );
            assert_eq!(
                rendered(&one, &two, &[]),
                "? snippets/tags: not exported to one (its snippets hold no file of this \
                 collection), not compared\n\
                 no differences in what was compared; 1 marked `?` not compared\n"
            );
        }

        #[test]
        fn the_definitions_of_folders_snippets_and_labels_are_compared() {
            let folder = |name: &str, description: &str, snippets: &[&str]| {
                let snippets: Vec<Value> = snippets.iter().map(|s| Value::from(*s)).collect();
                json!({"name": name, "parent": "", "type": "container",
                       "description": description, "snippets": snippets})
            };
            let a = side(
                "a",
                Vec::new(),
                HELD,
                Some(vec![json!({"name": "mine", "description": "one"})]),
                vec![folder("Shared", "", &[]), folder("Gone", "", &[])],
            );
            let b = side(
                "b",
                Vec::new(),
                HELD,
                Some(vec![json!({"name": "mine", "description": "two"})]),
                vec![folder("Shared", "branch offices", &["mine"])],
            );
            let text = rendered(&a, &b, &[]);
            for line in [
                "M tenant setup/snippets/mine\n",
                "M tenant setup/folders/Shared\n",
                "D tenant setup/folders/Gone\n",
                "  +description: branch offices\n",
                "  +  - mine\n",
            ] {
                assert!(text.contains(line), "{line}: {text}");
            }
            // A folder selection leaves the definitions out.
            assert_eq!(rendered(&a, &b, &["Shared"]), "no differences\n");
        }

        #[test]
        fn a_renamed_folder_is_renamed_in_the_definitions_with_its_children() {
            let folder = |name: &str, parent: &str| json!({"name": name, "parent": parent, "type": "container"});
            let snap = side(
                "snap",
                Vec::new(),
                HELD,
                Some(Vec::new()),
                vec![folder("Shared", "All"), folder("Child", "Shared")],
            );
            let renamed = snap
                .renamed(&[("Shared".to_string(), "Lab".to_string())])
                .unwrap();
            assert!(renamed.was_renamed("Lab") && !renamed.was_renamed("Shared"));
            let folders = scope::SETUP.collection(scope::SETUP_FOLDERS).unwrap();
            let defined = renamed
                .tenant_listing(&scope::SETUP, folders)
                .unwrap()
                .unwrap();
            assert_eq!(defined, [folder("Lab", "All"), folder("Child", "Lab")]);

            // A target the tenant lists under another name gets that name.
            let listed = renamed
                .with_listed_definitions(&[("Lab".to_string(), "Lab as listed".to_string())])
                .unwrap();
            let defined = listed
                .tenant_listing(&scope::SETUP, folders)
                .unwrap()
                .unwrap();
            assert_eq!(
                defined,
                [
                    folder("Lab as listed", "All"),
                    folder("Child", "Lab as listed")
                ]
            );
        }

        #[test]
        fn three_lacking_collections_get_a_line_each_and_none_without_a_snippet() {
            let few = side(
                "few",
                vec![("mine", Vec::new())],
                &["security-rules"],
                None,
                Vec::new(),
            );
            let more = side(
                "more",
                vec![("mine", Vec::new())],
                &["addresses", "services", "tags", "security-rules"],
                None,
                Vec::new(),
            );
            let text = rendered(&few, &more, &[]);
            assert_eq!(
                text.lines()
                    .filter(|l| l.starts_with("? snippets/"))
                    .count(),
                3,
                "{text}"
            );
            assert!(!text.contains("? snippets:"), "{text}");

            // No snippet is in scope, so there is nothing to say.
            let all: Vec<&'static str> =
                client::snippet_collections(&client::default_collections().collect::<Vec<_>>())
                    .iter()
                    .map(|c| c.name)
                    .collect();
            let few = side("few", Vec::new(), &["security-rules"], None, Vec::new());
            let more = side("more", Vec::new(), &all, None, Vec::new());
            assert_eq!(rendered(&few, &more, &[]), "no differences\n");
        }

        #[test]
        fn a_rename_leaves_a_snippet_that_has_the_folders_name_alone() {
            let snippet = json!({"name": "Shared", "description": "a snippet"});
            let snap = side(
                "snap",
                Vec::new(),
                HELD,
                Some(vec![snippet.clone()]),
                vec![json!({"name": "Shared", "parent": "All", "type": "container"})],
            );
            let renamed = snap
                .renamed(&[("Shared".to_string(), "Lab".to_string())])
                .unwrap();
            let snippets = scope::SETUP.collection(scope::SETUP_SNIPPETS).unwrap();
            let defined = renamed
                .tenant_listing(&scope::SETUP, snippets)
                .unwrap()
                .unwrap();
            assert_eq!(defined, [snippet]);
        }

        /// Against a snapshot whose snippets hold only security rules, the
        /// tenant's snippets are asked for security rules and nothing else.
        #[test]
        fn a_tenant_side_reads_its_snippets_for_what_an_older_snapshot_holds() {
            let rules = || vec![json!({"id": "1", "name": "b", "snippet": "s", "action": "allow"})];
            let base = scratch("snippet-older");
            let snap = base.join("snap");
            export::export(&mut tenant_with_a_snippet(rules()), "tsg-lab", &snap, &[]).unwrap();
            let mut manifest = snapshot::read_manifest(&snap).unwrap();
            manifest.snippets.as_mut().unwrap().collections = Vec::new();
            snapshot::write_manifest(&snap, &manifest).unwrap();

            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            let page = |items: Vec<Value>| {
                let total = items.len();
                json!({"data": items, "total": total}).to_string()
            };
            t.respond(
                200,
                &page(vec![
                    json!({"name": "Shared", "parent": "", "type": "container", "snippets": ["s"]}),
                ]),
            );
            for c in EXPORT_PATHS {
                let items = match c.name {
                    "security-rules" => vec![json!({"id": "m", "name": "s", "folder": "Shared"})],
                    _ => Vec::new(),
                };
                t.respond(200, &page(items));
            }
            t.respond(200, &page(rules()));
            let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
            let (result, out) = run_with(
                snap.to_str().unwrap(),
                "tenant:lab",
                &[],
                vec![("lab", client)],
            );
            assert!(result.unwrap(), "{out}");
            assert!(t.snippet_requests().is_empty());
            let asked = t
                .requests()
                .iter()
                .filter(|r| r.url.contains("snippet=s"))
                .count();
            assert_eq!(asked, 1);
        }

        /// A snapshot made with `--collection tags` before item 20 holds no
        /// snippet data at all, and it was not written before snippet rules
        /// were exported. The line says what is true for it.
        #[test]
        fn a_narrow_older_snapshot_without_snippet_data_is_not_called_older_than_snippet_rules() {
            let new = side(
                "new",
                vec![("mine", vec![("tags", vec![tag("x", "Red")])])],
                &["tags"],
                None,
                Vec::new(),
            );
            let mut old = side("old", Vec::new(), &["tags"], None, Vec::new());
            old.manifest.snippets = None;
            for s in [&new, &old] {
                assert!(s.manifest.may_hold("tags"));
            }
            let narrow = |mut s: Snapshot| {
                s.manifest.collections = vec!["tags".to_string()];
                s
            };
            let (new, old) = (narrow(new), narrow(old));
            let tags = client::collection_named("tags").unwrap().1;
            let report = compare_in(&old, &new, &[], Some(&[tags])).unwrap();
            assert_eq!(
                render(&report).lines().skip(2).collect::<Vec<_>>(),
                [
                    "? snippets: not exported to old (it was limited with --collection to no \
                     rulebase, and when it was written an export read only the rules of a \
                     snippet), not compared",
                    "no differences in what was compared; 1 marked `?` not compared",
                ]
            );
        }
    }

    /// The product APIs of item 26 in a comparison.
    mod item_26 {
        use super::*;
        use crate::scope::fixtures;

        #[test]
        fn a_snapshot_of_the_product_apis_diffs_clean_and_a_tenant_change_shows() {
            let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
            let base = scratch("item26-diff");
            let snap = base.join("snap");
            let (mut exporter, t) = tenant.client(&["Shared"]);
            fixtures::queue_all(&t);
            export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();

            let (client, t) = tenant.client(&["Shared"]);
            fixtures::queue_all(&t);
            let side = snap.to_str().unwrap();
            let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
            assert!(result.unwrap(), "{out}");
            assert_eq!(lines(&out)[2], "no differences");

            let (client, t) = tenant.client(&["Shared"]);
            for (api, c, body) in fixtures::listings() {
                match (*api, *c) {
                    ("iot", "sites") => t.respond_api(
                        api,
                        200,
                        &body.replace("\"An example site\"", "\"Another site\""),
                    ),
                    ("iam", "custom-roles") => {
                        t.respond_api(api, 200, r#"{"count": 0, "items": []}"#)
                    }
                    _ => t.respond_api(api, 200, body),
                };
            }
            let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
            assert!(!result.unwrap(), "{out}");
            let shown = lines(&out);
            assert!(shown.contains(&"M tenant iot/sites/example-site"), "{out}");
            assert!(
                shown.contains(&"D tenant iam/custom-roles/example_viewer"),
                "{out}"
            );
            assert!(out.contains("-description: An example site\n"), "{out}");
        }

        /// An export that keeps secrets holds what the API lists at the
        /// secret paths of tenant-level objects. A change there is a line
        /// that shows neither value, and against a snapshot without them
        /// it is no difference.
        #[test]
        fn a_tenant_level_secret_is_kept_compared_and_never_printed() {
            let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
            let base = scratch("secrets53-tenant");
            let export_to = |dir: &Path, keep: bool| {
                let (exporter, t) = tenant.client(&["Shared"]);
                let mut exporter = exporter.with_stored_secrets(keep);
                fixtures::queue_all(&t);
                export::export(&mut exporter, "tsg-lab", dir, &[]).unwrap();
            };
            let (kept, plain) = (base.join("kept"), base.join("plain"));
            export_to(&kept, true);
            export_to(&plain, false);
            let file = |dir: &Path| {
                std::fs::read_to_string(dir.join("tenant/log-forwarding/syslog-profiles.yaml"))
                    .unwrap()
            };
            assert!(file(&kept).contains("profileToken: example-secret-value"));
            assert!(file(&plain).contains(snapshot::SECRET_PLACEHOLDER));
            assert!(!file(&plain).contains("example-secret-value"));
            let manifest = |dir: &Path| std::fs::read_to_string(dir.join("manifest.yaml")).unwrap();
            assert!(manifest(&kept).contains("secrets: all\n"));
            assert!(!manifest(&plain).contains("secrets:"));

            let against = |dir: &Path, token: &str| {
                let (client, t) = tenant.client(&["Shared"]);
                for (api, c, body) in fixtures::listings() {
                    match (*api, *c) {
                        ("log-forwarding", "syslog-profiles") => {
                            t.respond_api(api, 200, &body.replace("example-secret-value", token))
                        }
                        _ => t.respond_api(api, 200, body),
                    };
                }
                run_with(
                    dir.to_str().unwrap(),
                    "tenant:lab",
                    &[],
                    vec![("lab", client)],
                )
            };
            let (result, out) = against(&kept, "example-secret-value");
            assert!(result.unwrap(), "{out}");
            let (result, out) = against(&kept, "another-token-value");
            assert!(!result.unwrap(), "{out}");
            assert!(
                out.contains("M tenant log-forwarding/syslog-profiles/example-syslog\n"),
                "{out}"
            );
            assert!(
                !out.contains("example-secret-value") && !out.contains("another-token-value"),
                "{out}"
            );
            assert!(
                out.contains(&format!("-  profileToken: {}", snapshot::SECRET_SHOWN)),
                "{out}"
            );
            assert!(
                out.contains(&format!(
                    "+  profileToken: {}",
                    snapshot::SECRET_SHOWN_CHANGED
                )),
                "{out}"
            );
            // A snapshot without the secrets cannot see the change.
            let (result, out) = against(&plain, "another-token-value");
            assert!(result.unwrap(), "{out}");
        }

        fn rev53_export(dir: &Path, keep: bool) {
            let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
            let (exporter, t) = tenant.client(&["Shared"]);
            let mut exporter = exporter.with_stored_secrets(keep);
            fixtures::queue_all(&t);
            export::export(&mut exporter, "tsg-lab", dir, &[]).unwrap();
        }

        fn rev53_tokens(side: &Snapshot) -> String {
            let api = scope::api("log-forwarding").unwrap();
            let c = api.collection("syslog-profiles").unwrap();
            let items = side.tenant_listing(api, c).unwrap().unwrap();
            Value::Array(items).to_string()
        }

        /// Two snapshot directories compare their tenant-level secrets
        /// only when both hold them: against a snapshot without them, in
        /// either order, there is no difference, and a snapshot whose
        /// manifest says `kept` never has such a value read.
        #[test]
        fn rev53_mut_tenant_secrets_are_compared_only_when_both_snapshots_hold_them() {
            let base = scratch("rev53-mut-dirs");
            let (kept, plain, claims) =
                (base.join("kept"), base.join("plain"), base.join("claims"));
            rev53_export(&kept, true);
            rev53_export(&plain, false);
            // The files of a snapshot with every secret under a manifest
            // that says only `kept`.
            rev53_export(&claims, true);
            let manifest = std::fs::read_to_string(claims.join("manifest.yaml")).unwrap();
            assert!(manifest.contains("secrets: all\n"));
            std::fs::write(
                claims.join("manifest.yaml"),
                manifest.replace("secrets: all\n", "secrets: kept\n"),
            )
            .unwrap();
            let text = |p: &Path| p.to_str().unwrap().to_string();
            for (a, b) in [
                (&kept, &plain),
                (&plain, &kept),
                (&kept, &claims),
                (&claims, &kept),
            ] {
                let (result, out) = run_with(&text(a), &text(b), &[], Vec::new());
                assert!(result.unwrap(), "{out}");
                assert!(!out.contains("syslog-profiles"), "{out}");
            }
            // The control: two snapshots that hold them are compared.
            let syslog = kept.join("tenant/log-forwarding/syslog-profiles.yaml");
            let file = std::fs::read_to_string(&syslog).unwrap();
            let other = base.join("other");
            rev53_export(&other, true);
            std::fs::write(
                other.join("tenant/log-forwarding/syslog-profiles.yaml"),
                file.replace("example-secret-value", "another-token-value"),
            )
            .unwrap();
            let (result, out) = run_with(&text(&kept), &text(&other), &[], Vec::new());
            assert!(!result.unwrap(), "{out}");
            assert!(
                out.contains("M tenant log-forwarding/syslog-profiles/example-syslog\n"),
                "{out}"
            );
            assert!(
                !out.contains("-token-value") && !out.contains("example-secret"),
                "{out}"
            );
        }

        /// What a side hands out of its tenant-level secrets follows its
        /// manifest when it is opened or pulled, the side it is compared
        /// with after that, and stays so through a rename.
        #[test]
        fn rev53_mut_a_side_hands_out_tenant_secrets_by_its_manifest_and_its_partner() {
            let base = scratch("rev53-mut-sides");
            let (kept, claims) = (base.join("kept"), base.join("claims"));
            rev53_export(&kept, true);
            rev53_export(&claims, true);
            let manifest = std::fs::read_to_string(claims.join("manifest.yaml")).unwrap();
            std::fs::write(
                claims.join("manifest.yaml"),
                manifest.replace("secrets: all\n", "secrets: kept\n"),
            )
            .unwrap();
            let holds = |side: &Snapshot| rev53_tokens(side).contains("example-secret-value");
            let hides = |side: &Snapshot| {
                let text = rev53_tokens(side);
                text.contains(snapshot::SECRET_PLACEHOLDER) && !text.contains("example-secret")
            };
            let open = |dir: &Path| Snapshot::open(dir).unwrap();
            assert!(open(&kept).holds_tenant_secrets() && holds(&open(&kept)));
            assert!(!open(&claims).holds_tenant_secrets() && hides(&open(&claims)));
            assert!(holds(&open(&kept).tenant_secrets_as(true)));
            assert!(hides(&open(&kept).tenant_secrets_as(false)));
            assert!(hides(&open(&claims).tenant_secrets_as(true)));
            let renames = [("Shared".to_string(), "Elsewhere".to_string())];
            assert!(holds(&open(&kept).renamed(&renames).unwrap()));
            assert!(hides(
                &open(&kept)
                    .tenant_secrets_as(false)
                    .renamed(&renames)
                    .unwrap()
            ));

            let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
            let pull = |keep: bool| {
                let (client, t) = tenant.client(&["Shared"]);
                let mut client = client.with_stored_secrets(keep);
                fixtures::queue_all(&t);
                let reading = export::Wanted::for_export(client::default_collections().collect());
                let pulled =
                    export::pull(&mut client, "tsg-lab", &[], &reading, Purpose::Diff).unwrap();
                Snapshot::pulled("tenant:lab", pulled)
            };
            assert!(pull(true).holds_tenant_secrets() && holds(&pull(true)));
            assert!(!pull(false).holds_tenant_secrets() && hides(&pull(false)));
        }

        /// A `private_key` that is not exactly one PEM block (the output of
        /// `openssl pkcs12`, which starts with `Bag Attributes`, or a key
        /// followed by its chain) is masked nowhere, because the carried
        /// keys of a certificate are hidden by their form and not by their
        /// place. `diff` prints it, and the passphrase next to it, in the
        /// body of a changed certificate.
        #[test]
        fn rev54_sec_a_private_key_in_another_form_is_not_printed_by_diff() {
            const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
            let key = "Bag Attributes\n    localKeyID: 01\nKey Attributes: <No Attributes>\n\
                       -----BEGIN PRIVATE KEY-----\nBBBBKEYBBBB\n-----END PRIVATE KEY-----\n";
            let place = Place {
                folder: "Shared".to_string(),
                collection: "certificates",
                scope: Scope::Folder,
            };
            let cert = |pem: &str| {
                json!({"name": "c", "folder": "Shared", "public_key": pem,
                       "private_key": key, "passphrase": "Typed-Pass-Phrase-9"})
            };
            let key_of = Key {
                object: ObjectKey {
                    name: Some("c".to_string()),
                    folder: "Shared".to_string(),
                    snippet: None,
                },
                content: None,
                marker: false,
            };
            let report = Report {
                a: ("a".to_string(), "tsg-a".to_string()),
                b: ("b".to_string(), "tsg-b".to_string()),
                items: vec![Item::Modified {
                    place,
                    key: key_of,
                    before: cert(PEM),
                    after: cert(&PEM.replace('A', "C")),
                }],
                warnings: Vec::new(),
            };
            let out = render_listing(&report, true);
            assert!(out.contains("M Shared/certificates/c"), "{out}");
            assert!(!out.contains("BBBBKEYBBBB"), "{out}");
            assert!(!out.contains("Typed-Pass-Phrase-9"), "{out}");
        }

        /// A tenant-level object without a name is printed under its line,
        /// and what is at its secret paths is not.
        #[test]
        fn rev53_mut_the_body_of_a_nameless_tenant_object_shows_no_secret() {
            let place = Place {
                folder: "log-forwarding".to_string(),
                collection: "syslog-profiles",
                scope: Scope::Tenant,
            };
            assert!(place.tenant_collection().is_some());
            let value = json!({"destination": {"port": 6514, "profileToken": "plain-token-value"}});
            let key = Key {
                object: ObjectKey {
                    name: None,
                    folder: String::new(),
                    snippet: None,
                },
                content: Some((value.to_string(), 0)),
                marker: false,
            };
            let item = |added: bool| match added {
                true => Item::Added {
                    place: place.clone(),
                    key: key.clone(),
                    value: value.clone(),
                    position: None,
                },
                false => Item::Deleted {
                    place: place.clone(),
                    key: key.clone(),
                    value: value.clone(),
                    position: None,
                },
            };
            let report = Report {
                a: ("a".to_string(), "tsg-a".to_string()),
                b: ("b".to_string(), "tsg-b".to_string()),
                items: vec![item(true), item(false)],
                warnings: Vec::new(),
            };
            let out = render_listing(&report, true);
            assert!(out.contains("port: 6514"), "{out}");
            assert!(!out.contains("plain-token-value"), "{out}");
            assert!(
                out.contains(&format!("+  profileToken: {}", snapshot::SECRET_SHOWN))
                    && out.contains(&format!("-  profileToken: {}", snapshot::SECRET_SHOWN)),
                "{out}"
            );
        }

        /// A snapshot from before item 26 holds none of the product APIs, so
        /// a tenant that has them gets one `?` line each and no add.
        #[test]
        fn an_older_snapshot_gets_one_line_per_product_api() {
            let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
            let base = scratch("item26-older");
            let snap = base.join("snap");
            let (mut exporter, _) = tenant.client(&["Shared"]);
            export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();
            let mut manifest = crate::snapshot::read_manifest(&snap).unwrap();
            if let Some(entries) = manifest.tenant.as_mut() {
                entries.retain(|e| e.api == "airs" || e.api == "setup");
            }
            crate::snapshot::write_manifest(&snap, &manifest).unwrap();

            let (client, t) = tenant.client(&["Shared"]);
            fixtures::queue_all(&t);
            let side = snap.to_str().unwrap();
            let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
            assert!(!result.unwrap(), "{out}");
            for api in ["dlp", "iot", "log-forwarding", "posture", "iam"] {
                assert!(
                    out.contains(&format!("? tenant {api}: not exported to")),
                    "{out}"
                );
            }
            assert!(!out.contains("\nA "), "{out}");
        }

        /// Locked copies of one posture check with other content are
        /// compared by their content: the same copies on both sides are no
        /// difference, and a changed copy is a delete and an add.
        #[test]
        fn locked_copies_of_one_key_are_compared_as_a_set() {
            let dup = include_str!("../tests/fixtures/api/posture-checks-duplicates.json");
            let queue = |t: &FakeTransport, posture: &str| {
                for (api, c, body) in fixtures::listings() {
                    match (*api, *c) {
                        ("posture", "checks") => t.respond_api(api, 200, posture),
                        _ => t.respond_api(api, 200, body),
                    };
                }
            };
            let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
            let base = scratch("item26-posture-set");
            let snap = base.join("snap");
            let (mut exporter, t) = tenant.client(&["Shared"]);
            queue(&t, dup);
            export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();
            let side = snap.to_str().unwrap();

            let (client, t) = tenant.client(&["Shared"]);
            queue(&t, dup);
            let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
            assert!(result.unwrap(), "{out}");

            let (client, t) = tenant.client(&["Shared"]);
            queue(&t, &dup.replace("second copy", "third copy"));
            let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
            assert!(!result.unwrap(), "{out}");
            let shown = lines(&out);
            assert!(
                shown.contains(&"D tenant posture/checks/example-differ (cloud, address)"),
                "{out}"
            );
            assert!(
                shown.contains(&"A tenant posture/checks/example-differ (cloud, address)"),
                "{out}"
            );
            assert!(!out.contains("example-twice"), "{out}");
        }
    }

    /// The product APIs of item 27, which no tenant was seen to answer.
    mod item_27 {
        use super::*;
        use crate::scope::fixtures;

        /// Item 77: between two tenants the id of an uploaded file says
        /// nothing, so a rule that has a file in the same place on both
        /// sides is no difference. A place only one side fills is one, and
        /// so is any other difference.
        #[test]
        fn item77_a_file_in_the_same_place_is_no_difference_between_two_tenants() {
            let c = crate::scope::api("browser")
                .unwrap()
                .collections
                .iter()
                .find(|c| c.name == "customization-policy")
                .unwrap();
            let rule = |logo: Option<&str>, description: &str| {
                let mut controls = crate::json::Map::new();
                if let Some(logo) = logo {
                    controls.insert("companyLogoId".to_string(), Value::from(logo));
                }
                json!({
                    "name": "branding", "type": "Rule", "description": description,
                    "controls": {"branding": (Value::Object(controls))},
                })
            };
            let first = vec![rule(Some("id-of-a"), "x")];
            let same = same_but_files(c, &first, vec![rule(Some("id-of-b"), "x")]);
            assert_eq!(same, first);
            for other in [rule(None, "x"), rule(Some("id-of-b"), "y")] {
                let kept = same_but_files(c, &first, vec![other.clone()]);
                assert_eq!(kept, [other]);
            }
            // The planner's own form in the place of an id is never a twin.
            let path = json!({
                "name": "branding", "type": "Rule", "description": "x",
                "controls": {"branding": {"companyLogoId": {"path": "/p", "sha256": "00"}}},
            });
            assert_eq!(same_but_files(c, &first, vec![path.clone()]), [path]);
            // A collection without such files is left as it is.
            let tags = crate::scope::api("browser")
                .unwrap()
                .collections
                .iter()
                .find(|c| c.name == "tags")
                .unwrap();
            let b = vec![json!({"name": "branding", "x": 1})];
            assert_eq!(same_but_files(tags, &first, b.clone()), b);
        }

        #[test]
        fn a_snapshot_of_the_apis_of_item_27_diffs_clean_and_a_change_shows_by_name() {
            let region = || Some("americas".to_string());
            let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
            let base = scratch("item27-diff");
            let snap = base.join("snap");
            let (exporter, t) = tenant.client(&["Shared"]);
            fixtures::queue_all(&t);
            let mut exporter = exporter.with_region(region());
            export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();

            let (client, t) = tenant.client(&["Shared"]);
            fixtures::queue_all(&t);
            let side = snap.to_str().unwrap();
            let client = client.with_region(region());
            let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
            assert!(result.unwrap(), "{out}");
            assert_eq!(lines(&out)[2], "no differences");

            // The tenant's source now names the other profile, by its id.
            let (client, t) = tenant.client(&["Shared"]);
            for (api, c, body) in fixtures::listings() {
                match (*api, *c) {
                    ("adns", "connection-sources") => t.respond_api(
                        api,
                        200,
                        &body.replace(
                            "00000000-0000-4000-8000-00000000000e",
                            "00000000-0000-4000-8000-00000000000f",
                        ),
                    ),
                    ("compliance", "definitions") => t.respond_api(api, 200, r#"{"data": []}"#),
                    _ => t.respond_api(api, 200, body),
                };
            }
            let client = client.with_region(region());
            let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
            assert!(!result.unwrap(), "{out}");
            let shown = lines(&out);
            assert!(
                shown.contains(&"M tenant adns/connection-sources/example-source"),
                "{out}"
            );
            assert!(out.contains("-profile_id: example-profile\n"), "{out}");
            assert!(
                out.contains("+profile_id: example-default-profile\n"),
                "{out}"
            );
            assert!(
                shown.contains(&"D tenant compliance/definitions/example-framework"),
                "{out}"
            );
            assert!(!out.contains("00000000-0000-4000-8000"), "{out}");
        }

        /// A side that could not ask an API (no region) says nothing about
        /// it, so the other side's objects are no adds.
        #[test]
        fn an_api_one_side_could_not_ask_is_not_compared() {
            let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
            let base = scratch("item27-diff-region");
            let snap = base.join("snap");
            let (exporter, t) = tenant.client(&["Shared"]);
            fixtures::queue_all(&t);
            let mut exporter = exporter.with_region(Some("americas".to_string()));
            export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();

            let (client, t) = tenant.client(&["Shared"]);
            fixtures::queue_all(&t);
            let side = snap.to_str().unwrap();
            let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
            assert!(!result.unwrap(), "{out}");
            let about: Vec<&str> = lines(&out)
                .into_iter()
                .filter(|line| line.contains("compliance"))
                .collect();
            assert_eq!(about.len(), 1, "{out}");
            assert!(
                about[0].starts_with("? tenant compliance/definitions"),
                "{out}"
            );
            assert!(!out.contains("\nA ") && !out.contains("\nD "), "{out}");
        }
    }

    /// Item 28: the rules of the Prisma SD-WAN policy sets.
    /// Roadmap item 32: what SCM ships with is not compared when a side
    /// left it out, here at the tenant level and through the command.
    mod predefined {
        use super::*;
        use crate::scope::fixtures;

        /// A tenant whose NAT zone is a default one, which locks it, with
        /// the description `zone`.
        fn tenant(zone: &'static str) -> ScmClient {
            let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
            let (client, t) = tenant.client(&["Shared"]);
            for (api, c, body) in fixtures::listings() {
                let body = match (*api, *c) {
                    ("sdwan", "natzones") => {
                        let locked = body.replace(
                            "\"default_for_public_interfaces\": false",
                            "\"default_for_public_interfaces\": true",
                        );
                        assert_ne!(&locked, body);
                        let described = locked.replace("example-description", zone);
                        assert_ne!(described, locked);
                        described
                    }
                    _ => body.to_string(),
                };
                t.respond_api(api, 200, &body);
            }
            client.with_region(Some("americas".to_string()))
        }

        fn diff_as(
            a: &str,
            b: &str,
            with_predefined: bool,
            clients: Vec<(&'static str, ScmClient)>,
        ) -> (bool, Vec<String>) {
            let mut clients = clients;
            let mut connect = |name: &str| -> Result<(ScmClient, String)> {
                let at = clients
                    .iter()
                    .position(|(n, _)| *n == name)
                    .unwrap_or_else(|| panic!("no client for {name}"));
                Ok((clients.remove(at).1, "tsg-lab".to_string()))
            };
            let limits = Limits {
                leave_out_predefined: !with_predefined,
                ..Limits::default()
            };
            let mut out = Vec::new();
            let clean = run_limited(a, b, limits, &mut connect, &mut out).unwrap();
            let text = String::from_utf8(out).unwrap();
            (clean, text.lines().skip(2).map(str::to_string).collect())
        }

        /// Two tenants that differ only in a locked object: by default it
        /// is left out of both, and with the flag it is compared.
        #[test]
        fn two_tenants_are_compared_without_their_locked_objects_unless_the_flag_is_given() {
            let sides = || vec![("one", tenant("first")), ("two", tenant("second"))];
            let (clean, lines) = diff_as("tenant:one", "tenant:two", false, sides());
            assert!(clean, "{lines:#?}");
            assert_eq!(lines, ["no differences"]);
            let (clean, lines) = diff_as("tenant:one", "tenant:two", true, sides());
            assert!(!clean);
            assert_eq!(
                lines[0], "M tenant sdwan/natzones/example-natzones",
                "{lines:#?}"
            );
        }

        /// A snapshot without predefined content against its tenant: the
        /// tenant is read the same way by default. With the flag it is read
        /// in full, and the locked objects it holds are one `?` line.
        #[test]
        fn a_tenant_side_follows_the_snapshot_and_the_flag_reads_it_in_full() {
            let base = scratch("predefined-tenant-side");
            let snap = base.join("snap");
            let mut exporter = tenant("first");
            export::export_default(&mut exporter, "tsg-lab", &snap, &[], &[], &[]).unwrap();
            let side = snap.to_str().unwrap();
            let (clean, lines) =
                diff_as(side, "tenant:lab", false, vec![("lab", tenant("second"))]);
            assert!(clean, "{lines:#?}");
            let (clean, lines) = diff_as(side, "tenant:lab", true, vec![("lab", tenant("second"))]);
            assert!(!clean);
            assert_eq!(lines.len(), 2, "{lines:#?}");
            assert!(
                lines[0].starts_with("? predefined content: ")
                    && lines[0].contains("locked tenant-level object(s) that tenant:lab holds")
                    && !lines[0].contains("in folders")
                    && !lines[0].contains("predefined snippet(s)"),
                "{lines:#?}"
            );
            assert_eq!(
                lines[1],
                "no differences in what was compared; 1 marked `?` not compared"
            );

            // A snapshot with the content is compared with the tenant in
            // full, whatever the flag says.
            let kept = base.join("kept");
            let mut exporter = tenant("first");
            export::export(&mut exporter, "tsg-lab", &kept, &[]).unwrap();
            let side = kept.to_str().unwrap();
            for flag in [false, true] {
                let (_, lines) = diff_as(side, "tenant:lab", flag, vec![("lab", tenant("second"))]);
                assert_eq!(
                    lines[0], "M tenant sdwan/natzones/example-natzones",
                    "{lines:#?}"
                );
            }
        }
    }

    mod item_28 {
        use super::*;
        use crate::scope::fixtures;

        /// Queues every product fixture, with the body `change` gives for
        /// a collection in place of the fixture's.
        fn queue(t: &FakeTransport, change: &dyn Fn(&str, &str, &str) -> Option<String>) {
            for (api, c, body) in fixtures::listings() {
                match change(api, c, body) {
                    Some(other) => t.respond_api(api, 200, &other),
                    None => t.respond_api(api, 200, body),
                };
            }
        }

        fn exported(base: &Path, tenant: &Tenant) -> PathBuf {
            let snap = base.join("snap");
            let (exporter, t) = tenant.client(&["Shared"]);
            fixtures::queue_all(&t);
            let mut exporter = exporter.with_region(Some("americas".to_string()));
            export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();
            snap
        }

        /// A changed rule shows under the name of its set and its own, a
        /// reference shows by name, and a changed rule order shows as a
        /// change of the set's order.
        #[test]
        fn a_changed_rule_and_a_changed_order_show_by_set_and_name() {
            let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
            let base = scratch("item28-diff");
            let snap = exported(&base, &tenant);
            let side = snap.to_str().unwrap();

            let (client, t) = tenant.client(&["Shared"]);
            queue(&t, &|_, _, _| None);
            let client = client.with_region(Some("americas".to_string()));
            let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
            assert!(result.unwrap(), "{out}");
            assert_eq!(lines(&out)[2], "no differences");

            // The tenant's NAT rule now uses the local prefix filter as its
            // source, the security rule has another action, and the order
            // of the security set is empty.
            let (client, t) = tenant.client(&["Shared"]);
            queue(&t, &|api, c, body| match (api, c) {
                ("sdwan", "natpolicyrules") => Some(body.replace(
                    "\"source_prefixes_id\": \"00000000-0000-4000-8000-000000001102\"",
                    "\"source_prefixes_id\": \"00000000-0000-4000-8000-000000001142\"",
                )),
                ("sdwan", "ngfwsecuritypolicyrules") => {
                    Some(body.replace("\"action\": \"allow\"", "\"action\": \"deny\""))
                }
                ("sdwan", "ngfwsecuritypolicyset-order") => {
                    Some(body.replace("\"00000000-0000-4000-8000-000000002102\"", ""))
                }
                _ => None,
            });
            let client = client.with_region(Some("americas".to_string()));
            let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
            assert!(!result.unwrap(), "{out}");
            let shown = lines(&out);
            for line in [
                "M tenant sdwan/natpolicyrules/example-natpolicyrules (example-natpolicysets)",
                "M tenant sdwan/ngfwsecuritypolicyrules/example-ngfwsecuritypolicyrules \
                 (example-ngfwsecuritypolicysets)",
                "M tenant sdwan/ngfwsecuritypolicyset-order/example-ngfwsecuritypolicysets",
            ] {
                assert!(shown.contains(&line), "{line}\n{out}");
            }
            assert!(
                out.contains(
                    "  -source_prefixes_id: example-natglobalprefixes\n  \
                     +source_prefixes_id: example-natlocalprefixes\n"
                ),
                "{out}"
            );
            assert!(out.contains("  -action: allow\n  +action: deny\n"), "{out}");
            assert!(
                out.contains(
                    "  -policyrule_order:\n  -  - example-ngfwsecuritypolicyrules \
                     (example-ngfwsecuritypolicysets)\n  +policyrule_order: []\n"
                ),
                "{out}"
            );
            assert_eq!(
                shown.iter().filter(|l| l.starts_with("M ")).count(),
                3,
                "{out}"
            );
            assert!(!shown
                .iter()
                .any(|l| l.starts_with("A ") || l.starts_with("D ")));
            assert!(!out.contains("sdwan/appdefs"), "{out}");
        }

        /// A snapshot from before the rules were exported lists none of the
        /// rule collections: each gets a `?` line, and no rule is an add or
        /// a delete.
        #[test]
        fn a_snapshot_without_rule_files_gets_one_line_per_rule_collection() {
            let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
            let base = scratch("item28-diff-old");
            let snap = exported(&base, &tenant);
            let manifest = snap.join("manifest.yaml");
            let mut text = std::fs::read_to_string(&manifest).unwrap();
            let newer: Vec<&str> = crate::sdwan::SDWAN
                .collections
                .iter()
                .filter(|c| c.within.is_some() || c.view_of.is_some())
                .map(|c| c.name)
                .collect();
            assert_eq!(newer.len(), 35);
            for name in &newer {
                let line = format!("      - {name}\n");
                assert!(text.contains(&line), "{line}");
                text = text.replace(&line, "");
                std::fs::remove_file(snap.join(format!("tenant/sdwan/{name}.yaml"))).unwrap();
            }
            std::fs::write(&manifest, text).unwrap();
            let side = snap.to_str().unwrap();
            for old_first in [true, false] {
                let (client, t) = tenant.client(&["Shared"]);
                queue(&t, &|_, _, _| None);
                let client = client.with_region(Some("americas".to_string()));
                let sides = match old_first {
                    true => (side, "tenant:lab"),
                    false => ("tenant:lab", side),
                };
                let (result, out) = run_with(sides.0, sides.1, &[], vec![("lab", client)]);
                assert!(!result.unwrap(), "{out}");
                let shown = lines(&out);
                for name in &newer {
                    let start = format!("? tenant sdwan/{name}: not exported to ");
                    assert!(shown.iter().any(|l| l.starts_with(&start)), "{name}\n{out}");
                }
                let changes = |l: &&&str| ["A ", "D ", "M "].iter().any(|p| l.starts_with(p));
                assert_eq!(shown.iter().filter(changes).count(), 0, "{out}");
                assert_eq!(
                    *shown.last().unwrap(),
                    "no differences in what was compared; 35 marked `?` not compared"
                );
            }
        }
    }

    mod audit {
        use super::*;

        fn tag(name: &str, folder: &str) -> Value {
            json!({"name": name, "folder": folder})
        }

        #[test]
        fn folder_definitions_that_form_a_loop_are_an_error_naming_no_folder() {
            let mut side = memory("looped", Vec::new());
            side.tree = None;
            side.manifest.tenant = Some(vec![snapshot::TenantEntry {
                api: scope::SETUP.name.to_string(),
                collections: vec!["folders".to_string()],
                unavailable: Vec::new(),
            }]);
            let looped = vec![
                json!({"name": "secret-a", "parent": "secret-b", "type": "container"}),
                json!({"name": "secret-b", "parent": "secret-a", "type": "container"}),
            ];
            let Source::Memory(files) = &mut side.source else {
                unreachable!("a memory side");
            };
            files.insert(
                (snapshot::tenant_dir("setup"), "folders".to_string()),
                looped,
            );
            let e = format!("{:#}", side.folder_tree().unwrap_err());
            assert!(
                e.contains("form a loop of parents") && !e.contains("secret"),
                "{e}"
            );
        }

        /// Two tenants hold `Leaf` with the same tag. In the first it is
        /// below `Mid`; in the second it is a root of its own (its parent is
        /// no folder the listing keeps), so `diff --folder Mid` does not read
        /// it there. A folder the second side did not read must not be
        /// reported as missing from that tenant.
        #[test]
        fn audit_a_root_folder_a_tenant_did_not_read_is_not_reported_as_missing() {
            let one = Tenant {
                folders: vec![("All", ""), ("Mid", "All"), ("Leaf", "Mid")],
                items: vec![("Leaf", "tags", vec![tag("x", "Leaf")])],
                refused: Vec::new(),
            };
            let two = Tenant {
                folders: vec![("All", ""), ("Mid", "All"), ("Leaf", "")],
                ..one.clone()
            };
            let (first, _) = one.client(&["Mid", "Leaf"]);
            let (second, _) = two.client(&["Mid"]);

            let clients = vec![("one", first), ("two", second)];
            let (result, out) = run_with("tenant:one", "tenant:two", &["Mid"], clients);

            assert!(
                !out.contains("Leaf is only in") && !out.contains("D Leaf/tags/x"),
                "{out}"
            );
            assert!(result.unwrap(), "{out}");
        }

        /// `export --folder Mid` takes the folders below `Mid` along and
        /// lists them all in the manifest's `filter`. A folder created below
        /// `Mid` in the tenant afterwards is inside what that export covers,
        /// and a diff of the snapshot against the tenant must not end in
        /// `no differences` with exit status 0 because it was never read.
        #[test]
        fn audit_a_folder_added_below_an_exported_subtree_is_not_hidden() {
            let base = scratch("audit-new-child");
            let then = Tenant {
                folders: vec![("All", ""), ("Mid", "All"), ("Leaf", "Mid")],
                items: vec![("Leaf", "tags", vec![tag("x", "Leaf")])],
                refused: Vec::new(),
            };
            let (mut exporter, _) = then.client(&["Mid", "Leaf"]);
            let snap = base.join("snap");
            export::export(&mut exporter, "tsg-lab", &snap, &["Mid".to_string()]).unwrap();
            let now = Tenant {
                folders: vec![("All", ""), ("Mid", "All"), ("Leaf", "Mid"), ("New", "Mid")],
                items: vec![
                    ("Leaf", "tags", vec![tag("x", "Leaf")]),
                    ("New", "tags", vec![tag("fresh", "New")]),
                ],
                refused: Vec::new(),
            };
            let (client, _) = now.client(&["Mid", "Leaf", "New"]);

            let snap = snap.to_str().unwrap();
            let (result, out) = run_with(snap, "tenant:lab", &[], vec![("lab", client)]);

            assert!(!result.unwrap(), "{out}");
        }

        /// The folder added below the subtree is a difference with its
        /// objects; an export with `--no-children` records no such scope and
        /// is compared in the folders it names, as before.
        #[test]
        fn a_new_folder_below_a_subtree_is_a_difference_and_an_exact_export_is_not_widened() {
            let base = scratch("new-child-difference");
            let then = Tenant {
                folders: vec![("All", ""), ("Mid", "All"), ("Leaf", "Mid")],
                items: vec![("Leaf", "tags", vec![tag("x", "Leaf")])],
                refused: Vec::new(),
            };
            let now = Tenant {
                folders: vec![("All", ""), ("Mid", "All"), ("Leaf", "Mid"), ("New", "Mid")],
                items: vec![
                    ("Leaf", "tags", vec![tag("x", "Leaf")]),
                    ("New", "tags", vec![tag("fresh", "New")]),
                ],
                refused: Vec::new(),
            };
            let wide = base.join("wide");
            let (mut exporter, _) = then.client(&["Mid", "Leaf"]);
            export::export(&mut exporter, "tsg-lab", &wide, &["Mid".to_string()]).unwrap();
            let (client, _) = now.client(&["Mid", "Leaf", "New"]);
            let (_, out) = run_with(
                wide.to_str().unwrap(),
                "tenant:lab",
                &[],
                vec![("lab", client)],
            );
            assert!(out.contains("folder New is only in tenant:lab"), "{out}");
            assert!(out.contains("A New/tags/fresh"), "{out}");

            let exact = base.join("exact");
            let (mut exporter, _) = then.client(&["Mid", "Leaf"]);
            let named = ["Mid".to_string(), "Leaf".to_string()];
            export::export_exact(&mut exporter, "tsg-lab", &exact, &named).unwrap();
            let (client, _) = now.client(&["Mid", "Leaf"]);
            let (result, out) = run_with(
                exact.to_str().unwrap(),
                "tenant:lab",
                &[],
                vec![("lab", client)],
            );
            assert!(result.unwrap(), "{out}");
        }
    }

    /// Bug review of the licensed products and `--tenant-api` (2026-12-18).
    mod rev38_bugs {
        use super::*;
        use crate::scope::fixtures;

        fn full_snapshot(base: &Scratch) -> std::path::PathBuf {
            let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
            let snap = base.join("snap");
            let (exporter, t) = tenant.client(&["Shared"]);
            fixtures::queue_all(&t);
            let mut exporter = exporter.with_region(Some("americas".to_string()));
            export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();
            snap
        }

        /// A product the tenant side did not ask because the subscription
        /// lacks it is no add and no delete.
        #[test]
        fn rev38_an_unlicensed_product_the_snapshot_holds_is_a_question_mark() {
            let base = scratch("rev38-unlicensed");
            let snap = full_snapshot(&base);
            let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
            let (client, t) = tenant.client(&["Shared"]);
            fixtures::queue_all(&t);
            t.respond_subscription(200, r#"[{"app_id": "dlp"}]"#);
            let client = client.with_region(Some("americas".to_string()));
            let side = snap.to_str().unwrap();
            let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
            assert!(!result.unwrap(), "{out}");
            assert!(out.contains("? tenant adns"), "{out}");
            assert!(!out.contains("\nA ") && !out.contains("\nD "), "{out}");
        }

        /// `diff --tenant-api dlp` against a snapshot that holds more than
        /// DLP: only DLP (and setup) should be compared, as `--collection`
        /// limits both sides, so an unchanged tenant ends clean. The tenant
        /// side omits the other APIs while the directory side keeps them,
        /// so every other API is a `?` line and the diff can never exit 0.
        #[test]
        fn rev38_a_diff_limited_with_tenant_api_ends_clean_for_an_unchanged_tenant() {
            let base = scratch("rev38-named");
            let snap = full_snapshot(&base);
            let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
            let (client, t) = tenant.client(&["Shared"]);
            fixtures::queue_all(&t);
            let client = client
                .with_region(Some("americas".to_string()))
                .with_tenant_apis(&["dlp".to_string()]);
            let side = snap.to_str().unwrap();
            let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
            assert!(result.unwrap(), "{out}");
        }
    }

    /// Security review of item 52 (stored secrets). Each test fails as
    /// long as the finding it names stands.
    mod rev52_sec {
        use super::*;

        const STORED: &str =
            "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

        /// `snapshot::masked` promises that nothing which prints an object
        /// shows a text in the stored form, wherever it sits. The order
        /// listing of an ordered collection bypasses it: when two keys
        /// share a label (an object without a name next to one named
        /// `(no name)`, or two objects without a name), each line carries
        /// the key as compact JSON (`Key::as_json`), and the key of an
        /// object without a name holds its whole content. The ordered
        /// collection with secret paths is `agent-profiles`; a rulebase
        /// shows the same with the text in any field.
        #[test]
        fn rev52_sec_the_order_listing_shows_no_stored_secret_of_a_nameless_object() {
            let nameless = json!({"action": "allow", "description": STORED});
            let named = json!({"name": "(no name)", "action": "deny"});
            let r = json!({"name": "r", "action": "allow"});
            let a = memory_of(
                "left",
                "security-rules",
                vec![nameless.clone(), named.clone(), r.clone()],
            );
            let b = memory_of("right", "security-rules", vec![r, nameless, named]);
            let report = compare(&a, &b, &[]).unwrap();
            let text = render(&report);
            assert!(text.contains("order changed"), "{text}");
            assert!(
                !text.contains("-AQ=="),
                "the order listing prints a stored secret: {text}"
            );
        }
    }
}

#[cfg(test)]
mod rev35 {
    use super::*;
    use crate::scratch::Scratch;
    use crate::snapshot::{FolderEntry, Manifest, TenantEntry};

    /// Review of the empty-file change. The `left_out.yaml` of a tenant
    /// API is read from `tenant/<api>`, and before the change
    /// `Snapshot::open` refused that directory when it was a symbolic
    /// link (`real_dir`). With a file list that names no collection file
    /// of the API (every collection is empty, the usual case for DLP,
    /// whose objects are all predefined), the directory is no longer
    /// checked, so `left_out.yaml` is read through a link from outside the
    /// snapshot.
    #[cfg(unix)]
    #[test]
    fn rev35_a_linked_tenant_directory_with_only_left_out_is_refused() {
        let base = Scratch::new("rev35-linked-left-out");
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("left_out.yaml"), "profiles: []\ntopics: []\n").unwrap();
        let snap = base.join("snap");
        std::fs::create_dir_all(snap.join("tenant")).unwrap();
        std::os::unix::fs::symlink(&outside, snap.join("tenant/airs")).unwrap();
        let m = Manifest {
            tsg_id: "1".into(),
            exported_at: "2026-12-04T10:20:30Z".into(),
            tool_version: "0.1.0".into(),
            folders: Vec::<FolderEntry>::new(),
            skipped_folders: Vec::new(),
            filter: Vec::new(),
            ordered_collections: Vec::new(),
            collections: vec!["tags".into()],
            before_discovery: false,
            snippets: None,
            tenant: Some(vec![TenantEntry {
                api: "airs".into(),
                collections: vec!["topics".into(), "profiles".into()],
                unavailable: Vec::new(),
            }]),
            converted_from: None,
            snippet_filter: Vec::new(),
            without_predefined: Some(Vec::new()),
            secrets_kept: false,
            tenant_secrets: false,
            files: Some(Vec::new()),
        };
        // The control: the same snapshot in the older form, without a file
        // list, is refused for the link.
        let older = Manifest {
            files: None,
            ..m.clone()
        };
        snapshot::write_manifest(&snap, &older).unwrap();
        assert!(Snapshot::open(&snap).is_err(), "the older form is refused");
        snapshot::write_manifest(&snap, &m).unwrap();
        let result = Snapshot::open(&snap);
        assert!(
            result.is_err(),
            "tenant/airs is a link out of the snapshot and its left_out.yaml was read"
        );
    }
}

/// Mutation review of item 52 (stored secrets): the print sites of a
/// provided object.
#[cfg(test)]
mod rev52_mut {
    use super::*;
    use crate::json::json;

    const STORED: &str =
        "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
    const OTHER: &str =
        "-AQ==CCCCCCCCCCCCCCCCCCCCCCCCCCC=DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=";

    fn radius(secret: &str) -> Value {
        json!({"name": "r", "folder": "Mid", "protocol": {"PAP": {}},
               "server": [{"name": "s1", "ip_address": "192.0.2.11", "port": 1812, "secret": secret}]})
    }

    /// The form a write sends keeps a stored secret, so two objects that
    /// differ only in it are not the same, and holds the placeholder for
    /// anything else at a secret path.
    #[test]
    fn rev52_mut_the_written_form_keeps_a_stored_secret_and_nothing_else_at_its_place() {
        let (_, c) = client::collection_named("radius-server-profiles").unwrap();
        let one = written_form(c, &radius(STORED)).unwrap();
        let two = written_form(c, &radius(OTHER)).unwrap();
        assert_eq!(one["server"][0]["secret"], Value::from(STORED));
        assert_ne!(one, two);
        let typed = written_form(c, &radius("typed")).unwrap();
        assert_eq!(
            typed["server"][0]["secret"],
            Value::from(snapshot::SECRET_PLACEHOLDER)
        );
    }

    /// The diff an import note prints of a converted object against the
    /// tenant's shows that a secret differs and neither value.
    #[test]
    fn rev52_mut_the_diff_of_a_provided_object_shows_no_stored_secret() {
        let text = provided_diff("radius-server-profiles", &radius(STORED), &radius(OTHER));
        assert!(!text.contains("-AQ=="), "{text}");
        assert!(
            text.contains(&format!("-    secret: {}\n", snapshot::SECRET_SHOWN)),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "+    secret: {}\n",
                snapshot::SECRET_SHOWN_CHANGED
            )),
            "{text}"
        );
    }
}

/// Mutation review of item 59 (texts the API lists at a secret field): the
/// pairwise comparison of the secret places in `differ`.
#[cfg(test)]
mod rev59_mut {
    use super::*;
    use crate::json::json;

    const STORED: &str =
        "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

    fn place() -> Place {
        Place {
            folder: "Mid".to_string(),
            collection: "http-server-profiles",
            scope: Scope::Folder,
        }
    }

    fn profile(address: &str, first: &str, second: &str) -> Value {
        json!({"name": "hook", "server": [{"name": "s1", "address": address}],
               "format": {"system": {"headers": [
                   {"name": "A", "value": first},
                   {"name": "B", "value": second}]}}})
    }

    fn kept(text: &str) -> String {
        snapshot::plain(text)
    }

    /// Two objects with the same kept texts that differ outside the secret
    /// places differ.
    #[test]
    fn rev59_mut_a_change_outside_the_secret_places_is_still_a_difference() {
        let (one, two) = (kept("one"), kept("two"));
        let a = profile("192.0.2.5", &one, &two);
        let b = profile("192.0.2.9", &one, &two);
        assert!(differ(&place(), &a, &b));
    }

    /// One changed text among equal ones is a difference.
    #[test]
    fn rev59_mut_one_changed_text_among_equal_ones_is_a_difference() {
        let (one, two, three) = (kept("one"), kept("two"), kept("three"));
        let a = profile("192.0.2.5", &one, &two);
        let b = profile("192.0.2.5", &one, &three);
        assert!(differ(&place(), &a, &b));
        assert!(differ(&place(), &b, &a));
    }

    /// The placeholder against a kept text is no difference on either
    /// side, also next to a place that holds the same text on both sides.
    #[test]
    fn rev59_mut_the_placeholder_against_a_kept_text_is_no_difference_either_way() {
        let (one, two) = (kept("one"), kept("two"));
        let older = profile("192.0.2.5", &one, snapshot::SECRET_PLACEHOLDER);
        let newer = profile("192.0.2.5", &one, &two);
        assert!(!differ(&place(), &older, &newer));
        assert!(!differ(&place(), &newer, &older));
    }

    /// The placeholder against a value that is no kept text is a
    /// difference in an object that holds a kept text elsewhere.
    #[test]
    fn rev59_mut_the_placeholder_against_another_form_is_a_difference() {
        let one = kept("one");
        let a = profile("192.0.2.5", &one, snapshot::SECRET_PLACEHOLDER);
        let b = profile("192.0.2.5", &one, STORED);
        assert!(differ(&place(), &a, &b));
        assert!(differ(&place(), &b, &a));
    }
}
