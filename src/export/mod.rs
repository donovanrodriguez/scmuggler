//! Export: pull the collections of the registry for each folder and for
//! each snippet the export covers, and the tenant-level collections in
//! scope::TENANT_APIS (AI Security, and the labels, snippet definitions, and
//! folder tree of the setup API), and write a snapshot.

use crate::client::{self, ClientError, Collection, Container, ScmClient};
use crate::config::Config;
use crate::error::{bail, Context, Error, Result};
use crate::folders;
use crate::json::Value;
use crate::snapshot::{self, IdMap, Manifest};
use crate::text;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

mod keys;
mod pull;
mod rulebases;
mod staging;
mod tenant;
mod time;

pub(crate) use keys::*;
pub use pull::pull;
use staging::*;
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
    let owned = match out.exists() {
        true => owned_entries(out, previous.as_ref(), &staging.path)?,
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
    replace_dir(&staging.path, out, &owned)?;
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
    let owned = match out.exists() {
        true => owned_entries(out, previous.as_ref(), &staging.path)?,
        false => Vec::new(),
    };
    // A stop that was asked for while the files were written.
    if crate::interrupt::Interrupt::of_the_process().requested() {
        bail!(
            "interrupted before the snapshot was put in place; {} is unchanged",
            crate::text::printable(&out.display().to_string())
        );
    }
    replace_dir(&staging.path, out, &owned)?;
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
        ensure_no_unset_dropped(held_in, &pulled.unread.unset)?;
        let kept = reuse_keys(held_in, &mut pulled.files, &pulled.unread.keys);
        if kept > 0 {
            eprintln!(
                "warning: the API refused to export {kept} private key(s) that the snapshot \
                 in --out holds for the same object(s); those keys and their passphrases \
                 are kept from the previous snapshot"
            );
        }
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
    snapshot::write_manifest_with(
        out,
        &pulled.manifest,
        !wanted.exact_folders,
        &unread_parents(&pulled.refused_parents),
    )?;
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
    /// What this pull could not read and a previous snapshot may hold.
    pub unread: Unread,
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

/// What a pull could not read although the tenant may have it. An export
/// checks it against the snapshot it replaces.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Unread {
    /// The objects of keyed collections whose key export the API refused,
    /// as `keys::reuse_keys` tells them.
    pub keys: BTreeSet<String>,
    /// The collections of a folder that answered with a status which is
    /// read as "the folder has none" (`Listing::unset_statuses`), where the
    /// previous manifest holds the collection: the directory of the folder
    /// in that snapshot, the collection, and the folder as it is printed.
    pub unset: Vec<(String, &'static str, String)>,
}

/// Fails when the snapshot in `held_in` holds objects of a collection that
/// answered this time with a status which is read as "the folder has none".
/// A tenant without the settings answers that way, and so does a server
/// error that passes, which must not remove exported config.
fn ensure_no_unset_dropped(held_in: &Path, unset: &[(String, &'static str, String)]) -> Result<()> {
    for (dir, collection, shown) in unset {
        let held = snapshot::read_collection_in(held_in, dir, collection)?;
        if held.is_some_and(|items| !items.is_empty()) {
            bail!(
                "the snapshot in --out holds {shown}/{collection}, and the API answered the \
                 listing with an error that a tenant without these settings gives too; the \
                 export stops and the previous snapshot is unchanged (export to another \
                 directory if the settings are really gone from the tenant)"
            );
        }
    }
    Ok(())
}

/// `refused` by API and collection, as a snapshot records it and a
/// comparison reads it.
pub fn unread_parents(refused: &[RefusedParents]) -> snapshot::UnreadParents {
    let mut unread = snapshot::UnreadParents::new();
    let prefix = snapshot::tenant_dir("");
    for r in refused {
        let api = r.dir.strip_prefix(&prefix).unwrap_or(&r.dir).to_string();
        let parents = unread.entry((api, r.collection.to_string())).or_default();
        parents.extend(r.parents.iter().cloned());
        parents.sort();
        parents.dedup();
    }
    unread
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

/// Takes every item scoped to a device out of a folder or snippet listing
/// and returns them. Such an object belongs to one firewall and its
/// `device` value is the serial number, which no snapshot holds. A
/// `device` key that is `null`, empty, or `false` names no device.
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
    let folders: Vec<String> = c.list.bound_to.iter().map(|f| format!("`{f}`")).collect();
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

/// A list of collection names for a warning (`first_names`).
fn short_list(names: &[String]) -> String {
    first_names(names, " collections")
}

/// A list of names for a message: all of them up to five, otherwise the
/// first three and a count, which `of_what` follows.
fn first_names(names: &[String], of_what: &str) -> String {
    match names.len() {
        0..=5 => names.join(", "),
        n => format!("{}, and {} more{of_what}", names[..3].join(", "), n - 3),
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

#[cfg(test)]
mod inplace;

/// Review of the in-place fill of `--out` (rel5a).
#[cfg(test)]
mod rev5a;
#[cfg(test)]
mod rev6a;
/// Review of the fixes after release review 6.
#[cfg(test)]
mod rev7;
/// Review of the fixes after release review 7.
#[cfg(test)]
mod rev8;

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

/// Review of the decomposition of `pull` (purpose flags and early returns).
#[cfg(test)]
mod revpull;

/// Second review of the restructuring of `pull` (the purpose kind, the
/// working state, and the split phases).
#[cfg(test)]
mod revpull2;

/// Second review of the fix passes of items 54, 67, and 76 (2c).
#[cfg(test)]
mod rev2c;

/// Review of the fix pass (release review 2).
#[cfg(test)]
mod revrel;
