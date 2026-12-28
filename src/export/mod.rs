//! Export: pull the collections of the registry for each folder and for
//! each snippet the export covers, and the tenant-level collections in
//! scope::TENANT_APIS (AI Security, and the labels, snippet definitions, and
//! folder tree of the setup API), and write a snapshot.

use crate::client::{self, ClientError, Collection, Container, ScmClient};
use crate::config::Config;
use crate::error::{bail, Context, Error, Result};
use crate::folders;
use crate::json::Value;
use crate::scope;
use crate::snapshot::{self, FolderEntry, IdMap, Manifest, SnippetEntry, Snippets};
use crate::text;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

mod keys;
mod rulebases;
mod staging;
mod tenant;
mod time;

pub(crate) use keys::*;
use rulebases::*;
use staging::*;
use tenant::*;
pub use time::*;

/// Exports the folders named in `only` and every folder below them (with
/// `exact`, the named folders alone), or every config folder of the tenant
/// when `only` is empty.
pub fn run(
    cfg: &Config,
    tenant_name: &str,
    out: &str,
    (only, exact): (&[String], bool),
    collections: &[String],
    (snippets, with_predefined): (&[String], bool),
    (jobs, tenant_apis): (usize, &[String]),
) -> Result<()> {
    let tenant = cfg.tenant(tenant_name)?;
    let wanted = Wanted::for_export(client::select_collections(collections).map_err(Error::msg)?)
        .with_snippets(snippets)
        .without_children(exact)
        .with_predefined(with_predefined);
    // An export keeps the secrets the API lists in their stored form.
    run_with(Path::new(out), &tenant.tsg_id, only, &wanted, || {
        Ok(ScmClient::connect(tenant)?
            .with_jobs(jobs)
            .with_tenant_apis(tenant_apis)
            .with_stored_secrets(true))
    })?;
    eprintln!("snapshot written to {out}");
    Ok(())
}

/// Checks `out` and creates the staging directory before `connect` runs,
/// so a directory that cannot be replaced or written next to is reported
/// without a token request.
fn run_with(
    out: &Path,
    tsg_id: &str,
    only: &[String],
    wanted: &Wanted,
    connect: impl FnOnce() -> Result<ScmClient>,
) -> Result<()> {
    let in_snippets = client::snippet_collections(&wanted.collections);
    if !wanted.only_snippets.is_empty() && in_snippets.is_empty() {
        bail!(
            "--snippet was given, and none of the collections named with --collection exists in \
             a snippet, so there is nothing to export"
        );
    }
    let out = &resolve_out(out)?;
    let previous = ensure_replaceable(out, tsg_id)?;
    ensure_predefined_kept(previous.as_ref(), wanted)?;
    let staging = Staging::create(out)?;
    let mut client = connect()?;
    export_into(&mut client, tsg_id, out, only, wanted, previous, staging).map(|_ids| ())
}

/// Discovers the tenant's folders, writes every collection in `EXPORT_PATHS`
/// for each of them (or for the ones named in `only`), then the manifest,
/// into a staging directory next to `out`, which is created before the
/// first request. `out` is replaced only after everything was written, so a
/// failed export leaves the previous snapshot untouched (and removes the
/// staging directory and any parent of `out` it had to create), and a
/// successful one leaves no stale snapshot files behind. Entries in `out` that the previous snapshot did not own (a `.git`
/// directory, notes) are moved into the new snapshot.
///
/// Returns the ids of the exported objects. The snapshot files hold none,
/// so this is the only place an importer can get the id of an object in the
/// tenant it just read.
///
/// The command goes through `run_with`, which does the same with the
/// connection made after the staging directory exists; tests call this
/// with a client they built.
#[cfg(test)]
pub fn export(client: &mut ScmClient, tsg_id: &str, out: &Path, only: &[String]) -> Result<IdMap> {
    export_of(client, tsg_id, out, only, &[])
}

/// As `export`, for exactly the folders `only` names (`--no-children`).
#[cfg(test)]
pub fn export_exact(
    client: &mut ScmClient,
    tsg_id: &str,
    out: &Path,
    only: &[String],
) -> Result<IdMap> {
    export_exact_of(client, tsg_id, out, only, &[])
}

/// As `export_exact`, limited to the collections `--collection` would name.
#[cfg(test)]
pub fn export_exact_of(
    client: &mut ScmClient,
    tsg_id: &str,
    out: &Path,
    only: &[String],
    collections: &[&str],
) -> Result<IdMap> {
    let names: Vec<String> = collections.iter().map(|c| c.to_string()).collect();
    let wanted = Wanted::for_export(client::select_collections(&names).map_err(Error::msg)?)
        .without_children(true);
    let out = &resolve_out(out)?;
    let previous = ensure_replaceable(out, tsg_id)?;
    let staging = Staging::create(out)?;
    export_into(client, tsg_id, out, only, &wanted, previous, staging)
}

/// As `export`, limited to the collections `--collection` would name.
#[cfg(test)]
pub fn export_of(
    client: &mut ScmClient,
    tsg_id: &str,
    out: &Path,
    only: &[String],
    collections: &[&str],
) -> Result<IdMap> {
    export_with(client, tsg_id, out, only, collections, &[])
}

/// As `export_of`, limited to the snippets `--snippet` would name.
#[cfg(test)]
pub fn export_with(
    client: &mut ScmClient,
    tsg_id: &str,
    out: &Path,
    only: &[String],
    collections: &[&str],
    snippets: &[&str],
) -> Result<IdMap> {
    export_as(client, tsg_id, out, only, collections, snippets, true)
}

/// As `export_with`, without what SCM ships with, which is what the command
/// does unless `--with-predefined` is given.
#[cfg(test)]
pub fn export_default(
    client: &mut ScmClient,
    tsg_id: &str,
    out: &Path,
    only: &[String],
    collections: &[&str],
    snippets: &[&str],
) -> Result<IdMap> {
    export_as(client, tsg_id, out, only, collections, snippets, false)
}

#[cfg(test)]
fn export_as(
    client: &mut ScmClient,
    tsg_id: &str,
    out: &Path,
    only: &[String],
    collections: &[&str],
    snippets: &[&str],
    predefined: bool,
) -> Result<IdMap> {
    let names: Vec<String> = collections.iter().map(|c| c.to_string()).collect();
    let snippets: Vec<String> = snippets.iter().map(|c| c.to_string()).collect();
    let wanted = Wanted::for_export(client::select_collections(&names).map_err(Error::msg)?)
        .with_snippets(&snippets)
        .with_predefined(predefined);
    let out = &resolve_out(out)?;
    let previous = ensure_replaceable(out, tsg_id)?;
    let staging = Staging::create(out)?;
    export_into(client, tsg_id, out, only, &wanted, previous, staging)
}

fn export_into(
    client: &mut ScmClient,
    tsg_id: &str,
    out: &Path,
    only: &[String],
    wanted: &Wanted,
    previous: Option<Manifest>,
    mut staging: Staging,
) -> Result<IdMap> {
    let ids = write_snapshot(
        client,
        tsg_id,
        &staging.path,
        out,
        only,
        wanted,
        previous.as_ref(),
    )?;
    // The directory is read again here, right before the swap, also when
    // the first check found no snapshot in it: an entry that appeared while
    // the tenant was read is kept like any other the snapshot does not own.
    let keep = match out.exists() {
        true => entries_to_keep(out, previous.as_ref(), &staging.path)?,
        false => Vec::new(),
    };
    // A stop that came after the last request: the snapshot is whole, but
    // the user asked to stop, so `--out` stays as it was.
    if client.interrupted() {
        bail!(
            "interrupted (Ctrl-C) before the snapshot was put in place; {} is unchanged",
            crate::text::printable(&out.display().to_string())
        );
    }
    replace_dir(&staging.path, out, &keep)?;
    staging.keep = true;
    Ok(ids)
}

/// Writes a snapshot that was built without a tenant (`convert`) to `out`
/// with the checks and the swap of an export: a non-empty `out` must hold a
/// snapshot with the same `tsg_id`, the files are written to a staging
/// directory first, and entries the previous snapshot did not own are kept.
pub fn write_built(
    out: &Path,
    manifest: &Manifest,
    files: &[(String, &'static str, Vec<Value>)],
) -> Result<()> {
    let out = &resolve_out(out)?;
    let previous = ensure_replaceable(out, &manifest.tsg_id)?;
    if let Some(p) = &previous {
        if manifest.converted_from.is_some() && p.converted_from.is_none() {
            bail!(
                "{} holds a snapshot that is not a converted snapshot; refusing to replace it, \
                 so write the conversion to another directory",
                out.display()
            );
        }
    }
    let mut staging = Staging::create(out)?;
    let mut manifest = manifest.clone();
    manifest.files = Some(write_nonempty(&staging.path, files)?);
    snapshot::write_manifest(&staging.path, &manifest)?;
    let keep = match out.exists() {
        true => entries_to_keep(out, previous.as_ref(), &staging.path)?,
        false => Vec::new(),
    };
    // A stop that was asked for while the files were written.
    if crate::interrupt::Interrupt::of_the_process().requested() {
        bail!(
            "interrupted before the snapshot was put in place; {} is unchanged",
            crate::text::printable(&out.display().to_string())
        );
    }
    replace_dir(&staging.path, out, &keep)?;
    staging.keep = true;
    Ok(())
}

/// Writes the collection files that hold an item below `root` and returns
/// their paths for the manifest's file list, sorted. A collection with no
/// item gets no file; the manifest still lists it, so it reads as empty.
fn write_nonempty<S: AsRef<str>>(
    root: &Path,
    files: &[(String, S, Vec<Value>)],
) -> Result<Vec<String>> {
    let mut written = Vec::new();
    for (dir, collection, items) in files.iter().filter(|f| !f.2.is_empty()) {
        snapshot::write_collection(&root.join(dir), collection.as_ref(), items)?;
        written.push(format!("{dir}/{}.yaml", collection.as_ref()));
    }
    written.sort();
    if written.windows(2).any(|w| w[0] == w[1]) {
        bail!("the snapshot would write one collection file twice");
    }
    Ok(written)
}

/// The snippet directories under `snippets/` that a snapshot wrote.
fn owned_snippet_dirs(m: &Manifest) -> impl Iterator<Item = &str> {
    let exported = m.snippets.iter().flat_map(|s| &s.exported);
    exported.map(|e| e.dir.as_str())
}

/// The API directories under `tenant/` that a snapshot wrote.
fn owned_tenant_dirs(m: &Manifest) -> impl Iterator<Item = &str> {
    let entries = m.tenant.iter().flatten();
    entries.filter(|t| t.has_dir()).map(|t| t.api.as_str())
}

/// An export without predefined content never takes that content out of a
/// snapshot that holds it: `previous` was written with `--with-predefined`
/// or by a version from before the default. The other direction widens the
/// snapshot and is allowed.
fn ensure_predefined_kept(previous: Option<&Manifest>, wanted: &Wanted) -> Result<()> {
    if let (false, Some(p)) = (wanted.predefined, previous) {
        if p.without_predefined.is_none() {
            bail!(
                "the snapshot in --out holds the predefined content that SCM ships with (it was \
                 written with --with-predefined or by an earlier version of scmuggler), and this \
                 export leaves that content out, so it would be removed from --out; pass \
                 --with-predefined to keep it, or export to another directory"
            );
        }
    }
    Ok(())
}

/// Folder names come from the API. Each one is printed through
/// `text::printable` and gets its directory name from `folders::dir_names`,
/// so no name can leave the snapshot directory or share a directory with
/// another folder.
///
/// A collection the API refuses for a folder (`ClientError::FolderUnavailable`)
/// is left out and recorded in the manifest. A folder with no collection at
/// all is recorded under `skipped_folders` and gets no directory, unless it
/// was asked for with `--folder`, which makes it an error. A folder that
/// none of the selected collections is served for (`Collection::bound_to`)
/// was asked nothing: the manifest lists it like any other folder, and it
/// has no file and no directory. Every other failure ends the export.
///
/// `previous` is the manifest of the snapshot this export will replace. A
/// re-export removes the folder directories that manifest lists, so an
/// export limited with `--folder` is refused before any collection request
/// when it would leave out one of them, and an export of every folder warns
/// about each directory it drops.
fn write_snapshot(
    client: &mut ScmClient,
    tsg_id: &str,
    out: &Path,
    held_in: &Path,
    only: &[String],
    wanted: &Wanted,
    previous: Option<&Manifest>,
) -> Result<IdMap> {
    let mut pulled = pull(client, tsg_id, only, wanted, Purpose::Export { previous })?;
    if previous.is_some() {
        ensure_no_parent_dropped(held_in, &pulled.refused_parents)?;
        reuse_keys(held_in, &mut pulled.files);
    }
    pulled.manifest.files = Some(write_nonempty(out, &pulled.files)?);
    if let Some(previous) = previous {
        let written: Vec<String> = pulled
            .manifest
            .folders
            .iter()
            .map(|e| e.name.clone())
            .collect();
        let dropped = folders_left_out(previous, &written);
        if !dropped.is_empty() {
            eprintln!(
                "warning: the previous snapshot also held {}; this export does not, so {} \
                 removed from --out",
                quoted(&dropped),
                if dropped.len() == 1 {
                    "its directory is"
                } else {
                    "their directories are"
                }
            );
        }
    }
    for (api, keys) in &pulled.left_out {
        snapshot::write_left_out(&out.join(snapshot::tenant_dir(api)), keys)?;
    }
    // The folders below the named ones came along, so the snapshot covers
    // those subtrees, also a folder that is added there later.
    snapshot::write_manifest_marked(out, &pulled.manifest, !wanted.exact_folders)?;
    if let Some(w) = id_warning(pulled.ids.ambiguous()) {
        eprintln!("{w}");
    }
    Ok(pulled.ids)
}

/// What a pull reads for each folder, and whether it also reads the
/// tenant-level config, which is in no collection `--collection` can name.
pub struct Wanted {
    pub collections: Vec<&'static Collection>,
    /// Read the tenant-level APIs (only a pull of every folder does).
    pub tenant_level: bool,
    /// The collections to read for each snippet, when they differ from
    /// what `collections` gives (`client::snippet_collections`): a tenant
    /// side of `diff` reads what the snapshot on the other side holds of
    /// its snippets, so an older snapshot costs no request it has no file
    /// to compare with.
    pub snippets: Option<Vec<&'static Collection>>,
    /// Read the tenant level also when the pull is limited to some folders.
    /// Set for the tenant side of a snapshot that is limited to its folders
    /// and still holds tenant-level files (a converted one, see
    /// `panorama.rs`), so its folder definitions are compared.
    pub tenant_with_folders: bool,
    /// The snippets `--snippet` names. When it holds a name, the pull reads
    /// these snippets and their definitions and no other tenant-level
    /// config, and, when no folder is named either, no folder (an import
    /// reads the folders these snippets are attached to and the folders
    /// below them, for its reference check).
    pub only_snippets: Vec<String>,
    /// The parent the snapshot of an import gives each folder it defines.
    /// A named folder the tenant lacks is one the plan may create, and it
    /// starts with what the folder above it lists (a port that is taken
    /// there). An import pull therefore also reads the first folder above
    /// such a name, by these parents, that the tenant has: that folder
    /// alone, without the folders below it.
    pub parents: BTreeMap<String, String>,
    /// Read exactly the folders that are named (`--no-children`). Without
    /// it an export and a diff side also read every folder below a named
    /// one, and so does an import pull, for its reference check. An import
    /// of a converted snapshot sets it, because it deletes nothing.
    pub exact_folders: bool,
    /// Keep what SCM ships with (`--with-predefined`). Without it the pull
    /// reads no locked snippet, a `--snippet` name that is one is an error,
    /// the manifest says that predefined content was left out, and an
    /// export writes its files without it (`snapshot::Shipped`,
    /// `scope::TenantCollection::ships`). A pull for `diff` or `import`
    /// keeps the full listings in memory for the reference checks; the
    /// comparison leaves the predefined content out.
    pub predefined: bool,
}

impl Wanted {
    /// Leaves out what SCM ships with, unless `keep` is set.
    pub fn with_predefined(mut self, keep: bool) -> Self {
        self.predefined = keep;
        self
    }

    /// Limited to the snippets `names` holds, each once.
    pub fn with_snippets(mut self, names: &[String]) -> Self {
        let unique: BTreeSet<&String> = names.iter().collect();
        self.only_snippets = unique.into_iter().cloned().collect();
        self
    }

    /// With `exact`, only the named folders are read and not the folders
    /// below them.
    pub fn without_children(mut self, exact: bool) -> Self {
        self.exact_folders = exact;
        self
    }

    /// For an export: tenant-level config belongs to a selection that is no
    /// narrower than the default one.
    pub fn for_export(collections: Vec<&'static Collection>) -> Self {
        let tenant_level = client::covers_default(&collections);
        Wanted {
            collections,
            tenant_level,
            snippets: None,
            tenant_with_folders: false,
            only_snippets: Vec::new(),
            parents: BTreeMap::new(),
            exact_folders: false,
            predefined: true,
        }
    }
}

/// A tenant's config as an export writes it, held in memory.
pub struct Pulled {
    pub manifest: Manifest,
    /// One entry per collection file: the folder's directory name (or
    /// `snapshot::snippet_dir` of a snippet's), the collection name, and the
    /// canonical items.
    pub files: Vec<(String, &'static str, Vec<Value>)>,
    pub ids: IdMap,
    /// Which of the tenant's folders is below which, from the folders
    /// listing; it covers every config folder, also the ones not read.
    pub tree: folders::Tree,
    /// The warnings about rules without content and about rules placed by
    /// inference, as they were printed to stderr. Only tests read it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub warnings: Vec<String>,
    /// The warnings about tenant-level collections the API did not list, as
    /// they were printed to stderr. Only tests read it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub tenant_warnings: Vec<String>,
    /// The objects that did not answer the listing of a collection below
    /// them, while others did (see `RefusedParents`).
    pub refused_parents: Vec<RefusedParents>,
    /// The collections the tenant does not serve at all
    /// (`ScmClient::serves`). They hold no object anywhere.
    pub unserved: BTreeSet<&'static str>,
    /// For an export without predefined content, the keys of the
    /// tenant-level objects it left out, by API and collection, with an
    /// entry for every collection the API was read for. `export` writes
    /// them to `tenant/<api>/left_out.yaml` (`snapshot::LEFT_OUT_FILE`).
    /// Empty for every other pull.
    pub left_out: BTreeMap<String, snapshot::LeftOutKeys>,
    /// For an import pull, the items of each folder listing that are scoped
    /// to a device (`drop_device_items`), by folder name and collection.
    /// They are in no file, and the planner checks a delete against them.
    pub device_scoped: Vec<DeviceScoped>,
}

/// The items scoped to a device of one folder listing: the folder name,
/// the collection, and the raw items.
pub type DeviceScoped = (String, &'static str, Vec<Value>);

/// The parents that answered the listing of a tenant-level collection
/// below them with a refusal (`ScmClient::list_within`), so the snapshot
/// holds nothing of them for that collection: the directory of the API,
/// the collection, the key an item names its parent under, and the names.
#[derive(Debug, Clone, PartialEq)]
pub struct RefusedParents {
    pub dir: String,
    pub collection: &'static str,
    pub key: &'static str,
    pub parents: Vec<String>,
}

/// Fails when the snapshot in `held_in` holds, for a collection of
/// `refused`, an object of a parent that did not answer this time. The
/// refusal may be a passing failure, and replacing the snapshot would drop
/// that config without a difference to show for it, as for a collection
/// that turns unavailable.
fn ensure_no_parent_dropped(held_in: &Path, refused: &[RefusedParents]) -> Result<()> {
    for r in refused {
        let Some(items) = snapshot::read_collection_in(held_in, &r.dir, r.collection)? else {
            continue;
        };
        let lost: BTreeSet<&str> = items
            .iter()
            .filter_map(|item| item.get(r.key).and_then(Value::as_str))
            .filter(|parent| r.parents.iter().any(|p| p == parent))
            .collect();
        if !lost.is_empty() {
            let names: Vec<String> = lost
                .iter()
                .map(|n| format!("`{}`", crate::text::printable(n)))
                .collect();
            bail!(
                "the API now refuses to list {}/{} for {}, and the snapshot in --out holds \
                 objects of it there; the previous snapshot is unchanged. If that config is \
                 gone from the tenant, export to another directory",
                crate::text::printable(&r.dir),
                r.collection,
                names.join(", ")
            );
        }
    }
    Ok(())
}

/// Raw listings of tenant-level collections, by API and collection, that
/// were read before `pull_tenant` runs.
type Listings = BTreeMap<(&'static str, &'static str), Vec<Value>>;

fn warn(all: &mut Vec<String>, warning: String) {
    eprintln!("{warning}");
    all.push(warning);
}

fn drop_device_items(items: &mut Vec<Value>) -> Vec<Value> {
    let (dropped, kept) = std::mem::take(items)
        .into_iter()
        .partition(|i| names_a_device(i.get("device")));
    *items = kept;
    dropped
}

pub(crate) fn names_a_device(device: Option<&Value>) -> bool {
    !matches!(device, None | Some(Value::Null) | Some(Value::Bool(false)))
        && device.and_then(Value::as_str) != Some("")
}

/// The warning for the items `drop_device_items` took out; it never names
/// one, because the name or the device can be a serial number.
fn device_warning(place: &str, collection: &str, count: usize) -> Option<String> {
    (count > 0).then(|| {
        format!(
            "warning: {place}/{collection}: {count} object(s) scoped to a device are left out; \
             a snapshot holds no config of a single device"
        )
    })
}

/// What a pull is for. The requests and the canonical form are the same;
/// the two differ in how `--folder` names are treated.
pub enum Purpose<'a> {
    /// `only` must name folders the tenant lists and the API serves, and
    /// must not narrow the snapshot in `previous`. The manifest records
    /// `only` as its `filter`.
    Export { previous: Option<&'a Manifest> },
    /// For `diff tenant:<name>`. A name in `only` that the tenant does not
    /// list is left out without an error, because the other side may hold
    /// that folder and the diff should say so. A tenant that lists no
    /// config folder at all is still an error, and so is one that refuses
    /// every folder when `only` is empty. The manifest has no `filter`:
    /// the folders `diff` asks about were all looked for, so one that is
    /// missing is missing from the tenant.
    Diff,
    /// For the import planner: as `Diff`, and every folder below one that
    /// `only` names is read too, because an object there can refer to an
    /// object of the named folder.
    Import,
}

/// Lists the tenant's folders and every wanted collection for each selected
/// one, canonicalized, then the same collections for every snippet the pull
/// covers, as far as a snippet has them (`client::snippet_collections`):
/// the snippets attached to a read folder or to a folder above it, the ones
/// with a marker in a rule listing, and, when `only` is empty and the
/// tenant level is read, every snippet that is not predefined or read-only.
/// A snippet's file holds the objects the snippet defines. With `only`
/// empty it also reads the tenant-level collections of `scope::TENANT_APIS`.
/// Writes nothing to disk; progress and warnings go to stderr.
pub fn pull(
    client: &mut ScmClient,
    tsg_id: &str,
    only: &[String],
    wanted: &Wanted,
    purpose: Purpose,
) -> Result<Pulled> {
    let collections = wanted.collections.as_slice();
    let keep_secrets = client.stored_secrets();
    let mut secrets_read = SecretsById::new();
    // Private keys are read for an export only: a comparison leaves them
    // out, and each read is a request per object.
    // An import reads them too, to see which of the tenant's objects lack
    // a key the snapshot holds.
    let mut keys_read = match (&purpose, keep_secrets) {
        (Purpose::Export { .. }, true) => Some(KeysRead::new(false)?),
        (Purpose::Import, true) => Some(KeysRead::new(true)?),
        _ => None,
    };
    let named_apis = client.tenant_apis().to_vec();
    let whole = wanted.tenant_level;
    // A snippet is read for the selected collections that exist in one.
    let snippet_collections = match &wanted.snippets {
        Some(named) => named.clone(),
        None => client::snippet_collections(collections),
    };
    let with_snippets = !snippet_collections.is_empty();
    let (previous, lenient, verb, purpose_noun) = match purpose {
        Purpose::Export { previous } => (previous, false, "exporting", "this snapshot"),
        Purpose::Diff | Purpose::Import => (None, true, "reading", "this tenant side"),
    };
    let descend = matches!(purpose, Purpose::Import);
    let mut device_scoped: Vec<DeviceScoped> = Vec::new();
    let leave_out = !wanted.predefined;
    ensure_predefined_kept(previous, wanted)?;
    let listing = client.list_folders().context("list the tenant's folders")?;
    let found = folders::discover(&listing)?;
    for kind in &found.unknown_types {
        eprintln!(
            "note: folder entries of type `{}` are not exported",
            text::printable(kind)
        );
    }
    let selected = if lenient && !only.is_empty() {
        let listed: Vec<String> = only
            .iter()
            .filter(|o| {
                found
                    .folders
                    .iter()
                    .any(|f| f.name == **o || f.listed_as.as_deref() == Some(o.as_str()))
            })
            .cloned()
            .collect();
        match listed.is_empty() {
            true => Vec::new(),
            false => folders::select(&found.folders, &listed)?,
        }
    } else {
        folders::select(&found.folders, only)?
    };
    // The folders that were named, which may not be refused as a whole.
    // The folders below them come along unless only the named ones are
    // wanted, and those are handled as in a pull of every folder.
    let named: BTreeSet<String> = match only {
        [] => BTreeSet::new(),
        _ => selected.iter().map(|f| f.name.clone()).collect(),
    };
    let children = !wanted.exact_folders;
    // With `--snippet` and no folder named, no folder is read. An import
    // still reads the folders that list the objects of the named snippets,
    // because an object there can refer to one of them.
    let by_snippet = !wanted.only_snippets.is_empty();
    let snippets_alone = by_snippet && only.is_empty();
    let selected = match (snippets_alone, descend) {
        (true, false) => Vec::new(),
        (true, true) => {
            let attached_to: Vec<folders::Folder> = found
                .folders
                .iter()
                .filter(|f| f.snippets.iter().any(|s| wanted.only_snippets.contains(s)))
                .cloned()
                .collect();
            folders::with_descendants(&found.folders, &attached_to)
        }
        // Named folders next to named snippets: the plan writes into the
        // snippets too, so the folders that list their objects are read as
        // for an import of the snippets alone.
        (false, true) if by_snippet => {
            let wanted: Vec<folders::Folder> = found
                .folders
                .iter()
                .filter(|f| {
                    selected.iter().any(|s| s.name == f.name)
                        || f.snippets.iter().any(|s| wanted.only_snippets.contains(s))
                })
                .cloned()
                .collect();
            folders::with_descendants(&found.folders, &wanted)
        }
        // An import that only creates in its folders reads those alone.
        (false, true) if wanted.exact_folders => selected,
        (false, true) => folders::with_descendants(&found.folders, &selected),
        (false, false) if children && !only.is_empty() => {
            folders::with_descendants(&found.folders, &selected)
        }
        (false, false) => selected,
    };
    // A named folder the tenant lacks: the first folder above it that the
    // tenant has, by the parents the snapshot gives.
    let mut above: BTreeSet<&str> = BTreeSet::new();
    let known = |name: &str| {
        found
            .folders
            .iter()
            .find(|f| f.name == name || f.listed_as.as_deref() == Some(name))
    };
    for name in only
        .iter()
        .filter(|_| descend || !wanted.parents.is_empty())
    {
        let mut at = name.as_str();
        let mut steps = 0;
        while known(at).is_none() && steps <= wanted.parents.len() {
            let Some(parent) = wanted.parents.get(at) else {
                break;
            };
            (at, steps) = (parent.as_str(), steps + 1);
        }
        if let (Some(folder), true) = (known(at), steps > 0) {
            above.insert(folder.name.as_str());
        }
    }
    let selected: Vec<folders::Folder> = match above.is_empty() {
        true => selected,
        false => found
            .folders
            .iter()
            .filter(|f| {
                above.contains(f.name.as_str()) || selected.iter().any(|s| s.name == f.name)
            })
            .cloned()
            .collect(),
    };
    // An empty listing says nothing about the folders a diff asks for, so
    // it is refused whatever the purpose.
    if found.folders.is_empty() || (selected.is_empty() && !lenient && !snippets_alone) {
        bail!("the tenant's folder listing has no container or cloud folder to export");
    }
    // The snippets the tenant has, for the names `--snippet` gave. An
    // export fails on a name that is no snippet; a diff or an import leaves
    // it out, and its side then says that the tenant has no such snippet.
    let mut definitions: Option<Vec<Value>> = None;
    let mut named_snippets: Vec<String> = Vec::new();
    if let (true, Some(c)) = (by_snippet, scope::SETUP.collection(scope::SETUP_SNIPPETS)) {
        let mut raw = client
            .list_tenant(&scope::SETUP, c)
            .with_context(|| format!("list the tenant's {}", c.name))?;
        raw.retain(|item| c.holds(item));
        let known: BTreeSet<&str> = raw.iter().filter_map(|item| c.name_of(item)).collect();
        for name in &wanted.only_snippets {
            match known.contains(name.as_str()) {
                true => named_snippets.push(name.clone()),
                false if lenient => {}
                false => {
                    let all: Vec<String> = known.iter().map(|n| text::printable(n)).collect();
                    bail!(
                        "--snippet `{}` is not a snippet of this tenant; names are \
                         case-sensitive. Snippets: {}",
                        text::printable(name),
                        all.join(", ")
                    );
                }
            }
        }
        // Naming a snippet SCM ships with asks for predefined content.
        let shipped = snapshot::Shipped::with(snapshot::Shipped::locked_snippets(&raw));
        if let (true, Some(name)) = (
            leave_out,
            wanted.only_snippets.iter().find(|n| shipped.snippet(n)),
        ) {
            bail!(
                "--snippet `{}` names a predefined or read-only snippet, and predefined content \
                 is left out; add --with-predefined to read it",
                text::printable(name)
            );
        }
        definitions = Some(raw);
    }
    let filter: Vec<String> = match only {
        [] => Vec::new(),
        _ if lenient => Vec::new(),
        _ => selected.iter().map(|f| f.name.clone()).collect(),
    };
    if let Some(previous) = previous {
        let narrowed = collections_left_out(previous, collections);
        if !narrowed.is_empty() {
            bail!(
                "the snapshot in --out also holds the collection(s) {}, which this export \
                 does not read and would remove; export to another directory, or name them \
                 with --collection too (`{}` stands for the usual set)",
                narrowed.join(", "),
                client::DEFAULT_SET
            );
        }
        let mut dropped = folders_left_out(previous, &filter);
        // A selection with the folders below follows the tenant's tree as
        // an export of every folder does: a folder the tenant no longer
        // lists cannot be named any more, so it goes with the warning
        // `write_snapshot` prints. One that is still listed stops the
        // export below.
        if children && !filter.is_empty() {
            dropped.retain(|d| found.folders.iter().any(|f| f.name == *d));
        }
        if by_snippet && !dropped.is_empty() {
            bail!(
                "the snapshot in --out also holds {}, and an export limited with --snippet \
                 would remove {}; export to another directory{}",
                quoted(&dropped),
                if dropped.len() == 1 { "it" } else { "them" },
                match filter.is_empty() {
                    true => ", or name the folders to keep with --folder",
                    false => ", or name every folder to keep with --folder",
                }
            );
        }
        if !filter.is_empty() && !dropped.is_empty() {
            let known: Vec<String> = found.folders.iter().map(|f| f.name.clone()).collect();
            bail!(
                "the snapshot in --out also holds {}, and an export limited with --folder \
                 would remove {}; {}",
                quoted(&dropped),
                if dropped.len() == 1 { "it" } else { "them" },
                narrowing_advice(&dropped, &known)
            );
        }
        let held: Vec<&str> = owned_tenant_dirs(previous).collect();
        if by_snippet && previous.snippet_filter.is_empty() && !held.is_empty() {
            bail!(
                "the snapshot in --out also holds tenant-level config ({}), which an export \
                 limited with --snippet does not read and would remove; export to another \
                 directory, or export without --snippet",
                held.join(", ")
            );
        }
        // The previous snapshot holds the definition of each snippet it
        // was limited to, and this one writes the definitions it names.
        if by_snippet {
            let unnamed: Vec<String> = previous
                .snippet_filter
                .iter()
                .filter(|n| !wanted.only_snippets.contains(n))
                .cloned()
                .collect();
            if !unnamed.is_empty() {
                bail!(
                    "the snapshot in --out was limited with --snippet to {}, which this export \
                     does not name, so {} would be removed; export to another directory, or \
                     name every snippet to keep with --snippet",
                    quoted(&unnamed),
                    if unnamed.len() == 1 {
                        "its definition"
                    } else {
                        "their definitions"
                    }
                );
            }
        }
        if !by_snippet && !whole && !held.is_empty() {
            bail!(
                "the snapshot in --out also holds tenant-level config ({}), which an export \
                 limited with --collection does not read and would remove; export to another \
                 directory, or add `--collection {}`",
                held.join(", "),
                client::DEFAULT_SET
            );
        }
        if !by_snippet && !filter.is_empty() && !held.is_empty() {
            bail!(
                "the snapshot in --out also holds tenant-level config ({}), which an export \
                 limited with --folder does not read and would remove; export to another \
                 directory, or export without --folder",
                held.join(", ")
            );
        }
    }
    let dirs = folders::dir_names(selected.iter().map(|f| f.name.as_str()))?;
    // The setup API says which snippets the tenant has. Its listings are
    // read here and written with the other tenant-level config below.
    let mut listed_ahead: Listings = BTreeMap::new();
    let read_tenant = whole && !by_snippet && (only.is_empty() || wanted.tenant_with_folders);
    if read_tenant {
        for c in scope::SETUP.collections {
            let raw = match c.list_path == client::FOLDERS_PATH {
                true => listing.clone(),
                false => client
                    .list_tenant(&scope::SETUP, c)
                    .with_context(|| format!("list the tenant's {}", c.name))?,
            };
            listed_ahead.insert((scope::SETUP.name, c.name), raw);
        }
    }
    // What SCM ships with, when this pull leaves it out: the snippet
    // definitions say which snippets are locked. A pull that reads them for
    // no other reason lists them here.
    let locked_snippets: Option<Vec<String>> = match (leave_out, &definitions) {
        (false, _) => None,
        (true, Some(raw)) => Some(snapshot::Shipped::locked_snippets(raw)),
        (true, None) => match scope::SETUP.collection(scope::SETUP_SNIPPETS) {
            None => Some(Vec::new()),
            Some(c) => {
                let ahead = listed_ahead.get(&(scope::SETUP.name, c.name));
                Some(match ahead {
                    Some(raw) => snapshot::Shipped::locked_snippets(raw),
                    None => {
                        let raw = client
                            .list_tenant(&scope::SETUP, c)
                            .with_context(|| format!("list the tenant's {}", c.name))?;
                        snapshot::Shipped::locked_snippets(&raw)
                    }
                })
            }
        },
    };
    let shipped = locked_snippets
        .as_ref()
        .map(|names| snapshot::Shipped::with(names.iter().cloned()));
    // An export writes its files without that content. A pull for a diff or
    // an import keeps it in memory, where the reference checks read it.
    let unwritten = shipped.as_ref().filter(|_| !lenient);
    // Config name of each folder by the name the folders listing gives it.
    let config_names: BTreeMap<&str, &str> = found
        .folders
        .iter()
        .filter_map(|f| Some((f.listed_as.as_deref()?, f.name.as_str())))
        .collect();
    let attached: BTreeMap<String, Vec<String>> = found
        .folders
        .iter()
        .filter(|f| !f.snippets.is_empty())
        .map(|f| {
            // Only membership is used, so the listed order is not kept.
            let names: BTreeSet<&String> = f.snippets.iter().collect();
            (f.name.clone(), names.into_iter().cloned().collect())
        })
        .collect();
    let mut marked: BTreeSet<String> = BTreeSet::new();
    let mut warnings: Vec<String> = Vec::new();

    let mut entries = Vec::new();
    let mut files = Vec::new();
    let mut skipped_folders = Vec::new();
    let mut ids = IdMap::default();
    // Folders that were asked for at least one collection, and how many of
    // them answered for one.
    let (mut asked, mut answered) = (0usize, 0usize);
    let mut unserved: BTreeSet<&'static str> = BTreeSet::new();
    for (folder, dir) in selected.iter().zip(dirs) {
        let name = &folder.name;
        let shown = text::printable(name);
        let mut unavailable = Vec::new();
        // The refusals that get a warning for this folder: one for a
        // collection the tenant does not serve at all is said once.
        let mut loud: Vec<String> = Vec::new();
        let mut rule_listings: BTreeMap<&str, Vec<(&'static str, Listed)>> = BTreeMap::new();
        let was_held = |c: &Collection| {
            previous.is_some_and(|p| {
                p.may_hold(c.name)
                    && p.folder(name)
                        .is_some_and(|f| !f.unavailable.iter().any(|u| u == c.name))
            })
        };
        // A collection that is bound to other folders is not asked here.
        let served: Vec<&Collection> = collections
            .iter()
            .copied()
            .filter(|c| c.serves(name))
            .collect();
        // A folder none of the selected collections is served for was not
        // asked anything. It is no skipped folder: the manifest lists it,
        // and it has no file and so no directory.
        if served.is_empty() {
            entries.push(FolderEntry {
                name: name.clone(),
                dir,
                listed_as: folder.listed_as.clone(),
                unavailable,
            });
            continue;
        }
        asked += 1;
        let ahead: Vec<(&Collection, &str)> = served
            .iter()
            .map(|c| (*c, c.folder_query(name, folder.listed_as.as_deref())))
            .collect();
        client
            .prefetch(&ahead)
            .with_context(|| format!("export folder `{shown}`"))?;
        for &c in &served {
            eprint!("{verb} {shown}/{} ... ", c.name);
            let asked = c.folder_query(name, folder.listed_as.as_deref());
            let listed = if rulebase(c).is_some() {
                let listings = rule_listings
                    .entry(c.path)
                    .or_insert_with(|| list_rulebases(client, c.path, asked));
                match listings.iter().position(|(n, _)| *n == c.name) {
                    Some(at) => listings.swap_remove(at).1,
                    None => client
                        .list_collection(c, asked)
                        .map(|items| split_position(c, items)),
                }
            } else {
                client.list_collection(c, asked).map(|items| Ok((items, 0)))
            };
            let is_marker = |item: &Value| snapshot::is_marker(&attached, item, name);
            let devices;
            let (items, position_note) = match listed {
                Ok(Ok((mut items, inferred))) => {
                    let dropped = drop_device_items(&mut items);
                    devices = dropped.len();
                    if descend && !dropped.is_empty() {
                        device_scoped.push((name.to_string(), c.name, dropped));
                    }
                    if c.listed_folder_name {
                        use_config_names(&mut items, &config_names);
                    }
                    // A marker has an id of its own, and nothing addresses it.
                    match c.ordered {
                        true => {
                            let (markers, rules): (Vec<Value>, Vec<Value>) =
                                items.iter().cloned().partition(|i| is_marker(i));
                            ids.record(c.name, name, &rules);
                            ids.record_markers(c.name, name, &markers);
                        }
                        false => ids.record(c.name, name, &items),
                    }
                    let inferred = inferred_rules(&items, inferred, &is_marker);
                    // The settings a folder holds as its own are listed
                    // with the snippet their inherited form comes from
                    // (seen live): without that key they are the folder's
                    // own object and no copy of the snippet's.
                    if c.address == client::Address::Folder {
                        let here = attached.get(name).map(Vec::as_slice).unwrap_or_default();
                        items
                            .iter_mut()
                            .for_each(|item| snapshot::own_settings(item, name, here));
                    }
                    // An import hands a hash out as the placeholder, which
                    // is what the listing's mask becomes too, so it does
                    // not ask for one.
                    if keep_secrets && !descend {
                        read_secrets_by_id(client, c, &mut items, &mut secrets_read)
                            .with_context(|| format!("export folder `{shown}`"))?;
                    }
                    if keep_secrets {
                        for item in &mut items {
                            snapshot::encode_listed_secrets(item, c.secrets);
                        }
                    }
                    if let Some(keys) = keys_read.as_mut() {
                        // What the export leaves out anyway is not asked.
                        let shipped = |item: &Value| unwritten.is_some_and(|s| s.folder_item(item));
                        keys.read(client, c, &mut items, &shipped)
                            .with_context(|| format!("export folder `{shown}`"))?;
                    }
                    let mut items = snapshot::canonicalize_keeping(items, c, keep_secrets);
                    if let Some(shipped) = unwritten {
                        items.retain(|item| !shipped.folder_item(item));
                    }
                    (items, position_warning(c.name, &shown, inferred))
                }
                Ok(Err(e)) => {
                    eprintln!("failed");
                    return Err(e).with_context(|| format!("export folder `{shown}`"));
                }
                Err(e @ ClientError::FolderUnavailable { .. }) => {
                    eprintln!("not available");
                    if was_held(c) {
                        return Err(e).with_context(|| {
                            format!(
                                "the snapshot in --out holds {}/{}, and the API does not list \
                                 it for this folder now; the export stops and the previous \
                                 snapshot is unchanged (export to another directory if the \
                                 tenant no longer serves it)",
                                shown, c.name
                            )
                        });
                    }
                    let nowhere = c.unserved
                        && matches!(e, ClientError::FolderUnavailable { status: 404, .. });
                    if nowhere {
                        if unserved.insert(c.name) {
                            eprintln!(
                                "warning: the tenant does not serve {} (HTTP 404 for its \
                                 path), so no folder has it",
                                c.name
                            );
                        }
                    } else {
                        if loud.is_empty() {
                            eprintln!("warning: {e}");
                        }
                        loud.push(c.name.to_string());
                    }
                    unavailable.push(c.name.to_string());
                    continue;
                }
                Err(e) => {
                    eprintln!("failed");
                    return Err(e).with_context(|| format!("export folder `{shown}`"));
                }
            };
            eprintln!("{}", items.len());
            if let Some(w) = device_warning(&shown, c.name, devices) {
                warn(&mut warnings, w);
            }
            if let Some(note) = position_note {
                warn(&mut warnings, note);
            }
            if c.warns_without_content() {
                if let Some(w) = content_warning(c, "", &items, purpose_noun, &is_marker) {
                    warn(&mut warnings, w);
                }
            }
            if c.ordered {
                let names = items.iter().filter(|i| is_marker(i));
                marked.extend(names.filter_map(|i| Some(i.get("name")?.as_str()?.to_string())));
            }
            files.push((dir.clone(), c.name, items));
        }
        // A folder that was refused everything is skipped. A collection
        // the tenant does not serve at all is no refusal of the folder.
        if !loud.is_empty() && unavailable.len() == served.len() {
            if named.contains(name) && !lenient {
                bail!(
                    "folder `{shown}` was named with --folder, but the API lists no \
                     collection for it"
                );
            }
            eprintln!("warning: folder `{shown}` is skipped: the API lists no collection for it");
            skipped_folders.push(name.clone());
            continue;
        }
        if !loud.is_empty() {
            eprintln!(
                "warning: folder `{shown}` has no {}: the API does not list them for this \
                 folder",
                short_list(&loud)
            );
        }
        answered += 1;
        entries.push(FolderEntry {
            name: name.clone(),
            dir,
            listed_as: folder.listed_as.clone(),
            unavailable,
        });
    }
    if asked == 0 && !lenient && !snippets_alone {
        let bound: Vec<String> = collections.iter().map(|c| bound_note(c)).collect();
        bail!(
            "none of the folders of this export has any of the selected collections, so \
             nothing was asked for: {}",
            bound.join(", ")
        );
    }
    if asked > 0 && answered == 0 && (!lenient || only.is_empty()) && !by_snippet {
        bail!("the API lists no collection for any of the tenant's folders");
    }
    // An export of snippets alone holds no folder, so it does not record
    // which folder has which snippet attached either.
    let recorded = match snippets_alone && !lenient {
        true => BTreeMap::new(),
        false => attached,
    };
    let mut snippets = Snippets {
        attached: recorded,
        collections: match snippet_collections.as_slice() {
            [only] if only.name == client::SNIPPET_SECURITY_RULES => Vec::new(),
            held => held.iter().map(|c| c.name.to_string()).collect(),
        },
        ..Snippets::default()
    };
    // Every snippet attached to an exported folder or to a folder above it
    // is read, also one without a marker, and so is any other marked one.
    // A pull of the whole tenant also reads every snippet that is not
    // predefined or read-only, attached or not.
    let tree = folders::Tree::of(&found.folders);
    let only_snippets = &wanted.only_snippets;
    let mut wanted = match snippets_alone {
        true => BTreeSet::new(),
        false => marked,
    };
    for entry in entries.iter().filter(|_| with_snippets && !snippets_alone) {
        for folder in tree.lineage(&entry.name) {
            wanted.extend(snippets.attached.get(folder).into_iter().flatten().cloned());
        }
    }
    if with_snippets {
        wanted.extend(named_snippets.iter().cloned());
    }
    // Only a pull of every folder reads the snippets attached to none: one
    // limited to some folders (the tenant side of a converted snapshot reads
    // the tenant level too) reads the snippets of those folders alone.
    if with_snippets && only.is_empty() && !by_snippet {
        if let Some(c) = scope::SETUP.collection(scope::SETUP_SNIPPETS) {
            let listed = listed_ahead.get(&(scope::SETUP.name, c.name));
            let custom = listed
                .into_iter()
                .flatten()
                .filter(|item| c.holds(item) && !c.is_locked(item));
            wanted.extend(custom.filter_map(|item| c.name_of(item).map(str::to_string)));
        }
    }
    wanted.remove("");
    // A snippet SCM ships with is not read at all.
    if let Some(shipped) = &shipped {
        wanted.retain(|name| !shipped.snippet(name));
    }
    // A snippet the snapshot in --out holds as a custom one that the
    // tenant now locks (its type changed, or it is shared from another
    // tenant) would lose its directory. An export never drops exported
    // config without a word, so it stops.
    let held_before = previous
        .filter(|_| !lenient)
        .and_then(|p| p.snippets.as_ref());
    if let (Some(held), Some(shipped)) = (held_before, &shipped) {
        let turned: Vec<String> = held
            .exported
            .iter()
            .filter(|e| shipped.snippet(&e.name))
            .map(|e| text::printable(&e.name))
            .collect();
        if !turned.is_empty() {
            bail!(
                "the snapshot in --out holds snippet(s) `{}`, which the tenant now lists as \
                 predefined or read-only, so this export would leave them out and their files \
                 would go; the previous snapshot is unchanged. Pass --with-predefined to keep \
                 them, or export to another directory",
                turned.join("`, `")
            );
        }
    }
    // A snippet that an earlier export read because `--snippet` named it
    // (a predefined or read-only one that is attached to no folder is read
    // for no other reason) and that this export does not read would lose
    // its directory. An export never drops exported config without a word:
    // it stops while the tenant still has the snippet, and warns when the
    // tenant's listing no longer holds it.
    let named_before = previous.filter(|p| !lenient && !by_snippet && !p.snippet_filter.is_empty());
    if let Some(p) = named_before {
        let held = |n: &&String| p.snippets.as_ref().is_some_and(|s| s.entry(n).is_some());
        let dropped: Vec<&String> = p
            .snippet_filter
            .iter()
            .filter(held)
            .filter(|n| !wanted.contains(*n))
            .collect();
        let listed = scope::SETUP
            .collection(scope::SETUP_SNIPPETS)
            .and_then(|c| Some((c, listed_ahead.get(&(scope::SETUP.name, c.name))?)));
        let gone = |name: &str| {
            listed.is_some_and(|(c, items)| !items.iter().any(|i| c.name_of(i) == Some(name)))
        };
        let (gone, still): (Vec<&String>, Vec<&String>) =
            dropped.into_iter().partition(|n| gone(n));
        if !still.is_empty() {
            let names: Vec<String> = still.iter().map(|n| text::printable(n)).collect();
            bail!(
                "the snapshot in --out holds snippet(s) `{}`, which an earlier export read \
                 because --snippet named them, and this export would not read them (they are \
                 attached to none of its folders and are predefined or read-only), so their \
                 files would go; the previous snapshot is unchanged. Name them with --snippet, \
                 or export to another directory",
                names.join("`, `")
            );
        }
        for name in gone {
            warn(
                &mut warnings,
                format!(
                    "snippet `{}` of the snapshot in --out is no longer in the tenant's \
                     snippets, so its files are dropped",
                    text::printable(name)
                ),
            );
        }
    }
    // Any other snippet the snapshot in --out holds and this export does
    // not read: one the tenant's listing no longer has is dropped with a
    // warning, as a folder is, and one the tenant still has (or that this
    // pull did not list) stops the export, because a snippet that was only
    // detached from the exported folders is still config of the tenant.
    let previous_snippets = previous
        .filter(|_| !lenient && !by_snippet)
        .and_then(|p| Some((p, p.snippets.as_ref()?)));
    if let Some((p, held)) = previous_snippets {
        let covered = |n: &str| named_before.is_some() && p.snippet_filter.iter().any(|f| f == n);
        let dropped = held
            .exported
            .iter()
            .map(|e| &e.name)
            .filter(|n| !wanted.contains(*n) && !covered(n));
        let listing = scope::SETUP
            .collection(scope::SETUP_SNIPPETS)
            .and_then(|c| Some((c, listed_ahead.get(&(scope::SETUP.name, c.name))?)));
        let gone = |name: &str| {
            listing.is_some_and(|(c, items)| !items.iter().any(|i| c.name_of(i) == Some(name)))
        };
        let (gone, still): (Vec<&String>, Vec<&String>) = dropped.partition(|n| gone(n));
        if !still.is_empty() {
            let names: Vec<String> = still.iter().map(|n| text::printable(n)).collect();
            bail!(
                "the snapshot in --out holds snippet(s) `{}`, which this export would not read \
                 (they are attached to none of the folders it reads, and the tenant still has \
                 them or this export did not list the tenant's snippets), so their files would \
                 go; the previous snapshot is unchanged. Export without --folder, add them with \
                 --snippet, or export to another directory",
                names.join("`, `")
            );
        }
        for name in gone {
            warn(
                &mut warnings,
                format!(
                    "warning: snippet `{}` of the snapshot in --out is no longer in the tenant, \
                     so its directory is dropped",
                    text::printable(name)
                ),
            );
        }
    }
    let mut snippet_dirs: BTreeMap<String, &str> = BTreeMap::new();
    for (index, name) in wanted.iter().enumerate() {
        let shown = text::printable(name);
        // Only an export writes directories. For a diff or an import the
        // name is a key in memory, where `#` keeps it apart from the rest.
        let dir = match lenient {
            true => folders::dir_name(name).unwrap_or_else(|_| format!("#{index}")),
            false => folders::dir_name(name)
                .with_context(|| format!("directory name of snippet `{shown}`"))?,
        };
        let twin = snippet_dirs.insert(dir.to_ascii_lowercase(), name);
        if let (Some(other), false) = (twin, lenient) {
            bail!(
                "snippets `{}` and `{shown}` would share one snapshot directory on a file \
                 system that ignores letter case, so they cannot be in one export; export \
                 folders that do not have both attached with --folder",
                text::printable(other)
            );
        }
        let ahead: Vec<(&Collection, Container)> = snippet_collections
            .iter()
            .map(|c| (*c, Container::Snippet(name)))
            .collect();
        client
            .prefetch_in(&ahead)
            .with_context(|| format!("export snippet `{shown}`"))?;
        let mut read: Vec<(&'static str, Vec<Value>)> = Vec::new();
        let mut refused = false;
        for c in &snippet_collections {
            eprint!("{verb} snippet {shown}/{} ... ", c.name);
            match client.list_in(c, Container::Snippet(name)) {
                Ok(mut items) => {
                    // The listing also holds the predefined objects every
                    // snippet sees; the file holds what the snippet defines.
                    items.retain(|i| i.get("snippet").and_then(Value::as_str) == Some(name));
                    let devices = drop_device_items(&mut items).len();
                    ids.record(c.name, "", &items);
                    // An import hands a hash out as the placeholder, which
                    // is what the listing's mask becomes too, so it does
                    // not ask for one.
                    if keep_secrets && !descend {
                        read_secrets_by_id(client, c, &mut items, &mut secrets_read)
                            .with_context(|| format!("export snippet `{shown}`"))?;
                    }
                    if keep_secrets {
                        for item in &mut items {
                            snapshot::encode_listed_secrets(item, c.secrets);
                        }
                    }
                    if let Some(keys) = keys_read.as_mut() {
                        keys.read(client, c, &mut items, &|_| false)
                            .with_context(|| format!("export snippet `{shown}`"))?;
                    }
                    let items = snapshot::canonicalize_keeping(items, c, keep_secrets);
                    eprintln!("{}", items.len());
                    let place = format!("snippet {shown}");
                    if let Some(w) = device_warning(&place, c.name, devices) {
                        warn(&mut warnings, w);
                    }
                    if c.warns_without_content() {
                        let of_snippet = format!(" of snippet `{shown}`");
                        let other_schema =
                            |i: &Value| i.get("policy_type") == Some(&"Internet".into());
                        let warning =
                            content_warning(c, &of_snippet, &items, purpose_noun, &other_schema);
                        if let Some(w) = warning {
                            warn(&mut warnings, w);
                        }
                    }
                    read.push((c.name, items));
                }
                Err(e @ ClientError::SnippetUnavailable { .. }) => {
                    eprintln!("not available");
                    // A refused snippet is skipped as a whole, so every
                    // file the previous snapshot holds of it would go,
                    // whichever collection the API refuses.
                    let was_held = previous
                        .and_then(|p| p.snippets.as_ref())
                        .is_some_and(|s| s.entry(name).is_some());
                    if was_held {
                        return Err(e).with_context(|| {
                            format!(
                                "the snapshot in --out holds snippet `{shown}`, and the API \
                                 does not list its {} now; the export stops and the previous \
                                 snapshot is unchanged (export to another directory if the \
                                 tenant no longer serves them)",
                                c.name
                            )
                        });
                    }
                    eprintln!("warning: {e}");
                    refused = true;
                    break;
                }
                Err(e) => {
                    eprintln!("failed");
                    return Err(e).with_context(|| format!("export snippet `{shown}`"));
                }
            }
        }
        // A snippet the API refuses for one collection is not held at all,
        // so a snippet directory always has every file the manifest names.
        if refused {
            snippets.skipped.push(name.clone());
            continue;
        }
        for (collection, items) in read {
            files.push((snapshot::snippet_dir(&dir), collection, items));
        }
        snippets.exported.push(SnippetEntry {
            name: name.clone(),
            dir,
        });
    }
    // Tenant-level config belongs to no folder, so a pull that is limited
    // to some folders leaves it out.
    let mut tenant_warnings: Vec<String> = Vec::new();
    let mut refused_parents: Vec<RefusedParents> = Vec::new();
    let mut left_out: BTreeMap<String, snapshot::LeftOutKeys> = BTreeMap::new();
    // Which products the tenant has, from its subscription. A failure says
    // nothing about any product, so every API is asked then.
    if !read_tenant && !named_apis.is_empty() {
        eprintln!(
            "note: --tenant-api has no effect here: this pull reads no tenant-level config (it is \
             limited with --folder, --snippet, or --collection)"
        );
    }
    // Named APIs are read whatever the subscription says, so it is read only
    // when no API is named.
    let licensed = match read_tenant && named_apis.is_empty() {
        false => None,
        true => match client.licensed_apps() {
            Ok(apps) => Some(apps),
            Err(e) => {
                eprintln!(
                    "note: the subscription's list of products could not be read ({e}); every \
                     tenant-level API is asked"
                );
                None
            }
        },
    };
    let tenant = match (read_tenant, definitions) {
        (true, _) => Some(pull_tenant(
            client,
            tsg_id,
            verb,
            previous,
            (&named_apis, licensed.as_ref()),
            &mut listed_ahead,
            &mut files,
            &mut ids,
            &mut tenant_warnings,
            &mut refused_parents,
            unwritten.is_some().then_some(&mut left_out),
        )?),
        // The definitions of the named snippets, and nothing else of the
        // tenant level.
        (false, Some(raw)) => Some(vec![named_definitions(
            raw,
            only_snippets,
            tsg_id,
            &mut files,
            &mut ids,
        )?]),
        (false, None) => None,
    };
    let names = |ordered_only: bool| -> Vec<String> {
        collections
            .iter()
            .filter(|c| c.ordered || !ordered_only)
            .map(|c| c.name.to_string())
            .collect()
    };
    // Every collection an export without predefined content read gets an
    // entry, also an empty one: a snapshot that records nothing for a
    // collection is read as one that does not say what it left out.
    if unwritten.is_some() {
        for entry in tenant.iter().flatten().filter(|t| t.has_dir()) {
            let keys = left_out.entry(entry.api.clone()).or_default();
            for c in entry.collections.iter().filter(|c| entry.holds(c)) {
                keys.entry(c.clone()).or_default();
            }
        }
    }
    if let Some(keys) = &keys_read {
        for w in keys.warnings() {
            warn(&mut warnings, w);
        }
    }
    // A snippet reads as holding none of a collection the tenant does not
    // serve, so what the snapshot in `--out` holds of it there would go
    // without a word.
    let exporting = matches!(purpose, Purpose::Export { .. });
    for name in client.unserved().into_iter().filter(|_| exporting) {
        // A snapshot says of a snippet what it says of a folder: that the
        // collection was not available, and never that there is none.
        snippets.collections.retain(|held| held != name);
        let file = format!("/{name}.yaml");
        let held = previous
            .and_then(|p| p.files.as_ref())
            .into_iter()
            .flatten()
            .find(|f| f.starts_with("snippets/") && f.ends_with(&file));
        if let Some(held) = held {
            bail!(
                "the snapshot in --out holds {}, and the tenant does not serve {name} now \
                 (its path answers HTTP 404); the export stops and the previous snapshot is \
                 unchanged (export to another directory if the tenant no longer serves it)",
                text::printable(held)
            );
        }
    }
    Ok(Pulled {
        manifest: Manifest {
            tsg_id: tsg_id.to_string(),
            exported_at: rfc3339_utc(unix_now()),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            folders: entries,
            skipped_folders,
            filter,
            ordered_collections: names(true),
            collections: names(false),
            before_discovery: false,
            snippets: with_snippets.then_some(snippets),
            tenant,
            converted_from: None,
            snippet_filter: only_snippets.clone(),
            without_predefined: locked_snippets,
            secrets_kept: keep_secrets,
            tenant_secrets: keep_secrets,
            files: None,
        },
        files,
        ids,
        tree,
        warnings,
        tenant_warnings,
        refused_parents,
        unserved: client.unserved(),
        left_out,
        device_scoped,
    })
}

/// The rule files of one snippet, by rule collection.
pub type RuleFiles = Vec<(&'static str, Vec<Value>)>;

/// The rule files of the snippet `name` for the rule collections of
/// `collections`, canonicalized as a pull writes them and holding only the
/// rules the snippet itself defines, or `None` when the API refuses the
/// snippet. An import that left out predefined content reads the rules of
/// the locked snippets this way when its plan deletes something, because
/// those rules can name an object to delete.
pub fn read_snippet_rules(
    client: &mut ScmClient,
    name: &str,
    collections: &[&'static Collection],
) -> Result<Option<RuleFiles>> {
    let shown = text::printable(name);
    let mut read = Vec::new();
    for c in collections.iter().filter(|c| c.rulebase().is_some()) {
        eprint!("reading snippet {shown}/{} ... ", c.name);
        match client.list_in(c, Container::Snippet(name)) {
            Ok(mut items) => {
                items.retain(|i| i.get("snippet").and_then(Value::as_str) == Some(name));
                let devices = drop_device_items(&mut items).len();
                let items = snapshot::canonicalize(items, c);
                eprintln!("{}", items.len());
                if let Some(w) = device_warning(&format!("snippet {shown}"), c.name, devices) {
                    eprintln!("{w}");
                }
                read.push((c.name, items));
            }
            Err(e @ ClientError::SnippetUnavailable { .. }) => {
                eprintln!("not available");
                eprintln!("warning: {e}");
                return Ok(None);
            }
            Err(e) => {
                eprintln!("failed");
                return Err(e).with_context(|| format!("read snippet `{shown}`"));
            }
        }
    }
    Ok(Some(read))
}

/// Where a collection that is bound to folders exists, for an error.
fn bound_note(c: &Collection) -> String {
    let folders: Vec<String> = c.bound_to.iter().map(|f| format!("`{f}`")).collect();
    format!(
        "{} exists only in the folder{} {}",
        c.name,
        if folders.len() == 1 { "" } else { "s" },
        folders.join(", ")
    )
}

/// Two ids under one name, folder, and snippet in one collection mean the
/// snapshot holds objects `diff` cannot tell apart and an importer cannot
/// address.
fn id_warning(ambiguous: usize) -> Option<String> {
    (ambiguous > 0).then(|| {
        format!(
            "warning: {ambiguous} object(s) were listed with more than one id for the same \
             name, folder, and snippet; their ids are not usable"
        )
    })
}

/// Names of the collections the snapshot `previous` describes holds and
/// `selected` leaves out. A re-export removes their files.
fn collections_left_out(previous: &Manifest, selected: &[&Collection]) -> Vec<String> {
    let held: Vec<&str> = match previous.collections.is_empty() {
        true => snapshot::FIRST_COLLECTIONS.to_vec(),
        false => previous.collections.iter().map(String::as_str).collect(),
    };
    held.into_iter()
        .filter(|h| !selected.iter().any(|c| c.name == *h))
        .map(|h| text::printable(h).to_string())
        .collect()
}

/// A collection that knows a folder by its listed name (`Prisma Access`)
/// also returns that name in the `folder` field of the objects defined
/// there (seen live), where every other collection says `Shared`. The
/// snapshot uses the config name everywhere, so one folder has one name in
/// the files, in the keys `diff` compares by, and in the ids an import
/// looks up. A write puts the listed name back (see `import.rs`).
fn use_config_names(items: &mut [Value], config_names: &BTreeMap<&str, &str>) {
    for item in items {
        let listed = item.get("folder").and_then(Value::as_str);
        let Some(name) = listed.and_then(|l| config_names.get(l)) else {
            continue;
        };
        if let Some(fields) = item.as_object_mut() {
            fields.insert("folder".to_string(), Value::from(*name));
        }
    }
}

/// A list of names for a warning: all of them up to five, otherwise the
/// first three and a count.
fn short_list(names: &[String]) -> String {
    match names.len() {
        0..=5 => names.join(", "),
        n => format!("{}, and {} more collections", names[..3].join(", "), n - 3),
    }
}

/// Names of the folders `previous` lists that are not in `kept`.
fn folders_left_out(previous: &Manifest, kept: &[String]) -> Vec<String> {
    previous
        .folders
        .iter()
        .filter(|f| !kept.contains(&f.name))
        .map(|f| f.name.clone())
        .collect()
}

/// What to do when a filtered export would remove `dropped` from `--out`.
/// Naming the folders with `--folder` works only for those the tenant
/// (`known`) still lists.
fn narrowing_advice(dropped: &[String], known: &[String]) -> String {
    let gone: Vec<String> = dropped
        .iter()
        .filter(|d| !known.contains(d))
        .cloned()
        .collect();
    if gone.is_empty() {
        return "export to another directory, or name every folder the snapshot should keep"
            .to_string();
    }
    format!(
        "the tenant no longer lists {}, so --folder cannot name {}; export to another \
         directory, or export without --folder to drop {} from the snapshot",
        quoted(&gone),
        if gone.len() == 1 { "it" } else { "them" },
        if gone.len() == 1 { "it" } else { "them" }
    )
}

fn quoted(names: &[String]) -> String {
    let names: Vec<String> = names
        .iter()
        .map(|n| format!("`{}`", text::printable(n)))
        .collect();
    names.join(", ")
}

#[cfg(test)]
mod tests;

/// Security review of the fix pass of 2026-12-17 (fix34-sec). Each test
/// fails as long as the finding it names stands.
#[cfg(test)]
mod fix34sec;

#[cfg(test)]
mod rev53_mut;

/// Bug review of item 54 (certificates with private keys).
#[cfg(test)]
mod rev54_bugs;

/// Review of item 69 (every import pull reads the key state).
#[cfg(test)]
mod rev69;

// Goes at the end of src/export.rs, as a new top-level module after `mod rev53_mut`.
#[cfg(test)]
mod rev54_mut;
