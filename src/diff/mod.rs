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
mod tests;

#[cfg(test)]
mod rev35;

/// Mutation review of item 52 (stored secrets): the print sites of a
/// provided object.
#[cfg(test)]
mod rev52_mut;

/// Mutation review of item 59 (texts the API lists at a secret field): the
/// pairwise comparison of the secret places in `differ`.
#[cfg(test)]
mod rev59_mut;
