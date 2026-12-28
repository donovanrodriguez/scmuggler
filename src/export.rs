//! Export: pull the collections of the registry for each folder and for
//! each snippet the export covers, and the tenant-level collections in
//! scope::TENANT_APIS (AI Security, and the labels, snippet definitions, and
//! folder tree of the setup API), and write a snapshot.

use crate::client::{self, ClientError, Collection, Container, ScmClient, EXPORT_PATHS};
use crate::config::Config;
use crate::error::{bail, Context, Error, Result};
use crate::folders;
use crate::json::Value;
use crate::scope;
use crate::snapshot::{self, FolderEntry, IdMap, Manifest, SnippetEntry, Snippets, TenantEntry};
use crate::text;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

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

/// The directory a snapshot is written into before it takes the place of
/// `--out`. Dropping it removes the directory and every parent directory of
/// `--out` that `create` had to make, unless `keep` was set after the swap,
/// so a failed export leaves nothing behind.
struct Staging {
    path: PathBuf,
    made: bool,
    /// Parent directories that did not exist before, deepest first.
    parents: Vec<PathBuf>,
    keep: bool,
    /// While the directory exists, a Ctrl-C asks for a stop and does not
    /// end the process, so the directory is removed on the way out.
    _graceful: crate::interrupt::Graceful,
}

impl Staging {
    /// Creates `<out>.partial-<pid>` next to `out`. An entry already at that
    /// path is removed first (a link is removed, never followed), and when
    /// it cannot be removed the export ends: `create_dir` fails on anything
    /// that is still there, so no file is written through a link another
    /// user put in a shared directory. When `out` exists the directory is
    /// created for the owner only, because `out` may be private; it gets the
    /// permissions of `out` in `replace_dir`.
    fn create(out: &Path) -> Result<Staging> {
        let path = sibling(out, "partial")?;
        let unwritable = "the directory that holds --out must be writable";
        match std::fs::remove_dir_all(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "remove the stale staging entry {}; {unwritable}",
                        path.display()
                    )
                })
            }
        }
        let mut staging = Staging {
            path,
            made: false,
            parents: Vec::new(),
            keep: false,
            _graceful: crate::interrupt::Graceful::begin(),
        };
        let failed = || {
            format!(
                "create the staging directory {}; {unwritable}",
                staging.path.display()
            )
        };
        let missing: Vec<PathBuf> = staging
            .path
            .ancestors()
            .skip(1)
            .take_while(|dir| !dir.as_os_str().is_empty() && !dir.exists())
            .map(Path::to_path_buf)
            .collect();
        if let Some(parent) = missing.first() {
            let made = std::fs::create_dir_all(parent);
            staging.parents = missing.clone();
            made.with_context(failed)?;
        }
        make_staging_dir(&staging.path, out.exists()).with_context(failed)?;
        staging.made = true;
        Ok(staging)
    }
}

/// Makes the one directory `path`, for the owner only when `private`. It
/// fails when anything is at `path` already, a link included.
fn make_staging_dir(path: &Path, private: bool) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    if private {
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    }
    #[cfg(not(unix))]
    let _ = private;
    builder.create(path)
}

impl Drop for Staging {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        if self.made {
            let _ = std::fs::remove_dir_all(&self.path);
        }
        for dir in &self.parents {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

/// The directory the snapshot is written to. An existing `out` is resolved
/// to its real path, so that with a symbolic link the staging directory, the
/// swap, and the kept entries all stay next to the directory the link points
/// at and the link itself is left alone.
fn resolve_out(out: &Path) -> Result<PathBuf> {
    if out.exists() {
        return out
            .canonicalize()
            .with_context(|| format!("resolve --out {}", out.display()));
    }
    if out.symlink_metadata().is_ok() {
        bail!(
            "--out {} is a symbolic link to a path that does not exist; create the target \
             directory or remove the link",
            out.display()
        );
    }
    Ok(out.to_path_buf())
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

/// The current time as `exported_at` writes it.
pub fn now_rfc3339() -> String {
    rfc3339_utc(unix_now())
}

/// Paths under `out` that the snapshot described by `previous` does not own:
/// everything except the manifest files, the folder directories the manifest
/// lists, the snippet directories it lists under `snippets/`, and the API
/// directories it lists under `tenant/`. The `snippets` and `tenant`
/// directories themselves are shared, so their other entries are kept one by
/// one. A listed name counts as owned only when the entry is a real
/// directory, so a file or symbolic link with that name is kept. Without a
/// previous snapshot nothing is owned. Fails if the new snapshot in
/// `staging` has an entry with one of those names, because replacing it would
/// delete something the old snapshot never wrote.
fn entries_to_keep(
    out: &Path,
    previous: Option<&Manifest>,
    staging: &Path,
) -> Result<Vec<PathBuf>> {
    let read = || format!("read {}", out.display());
    let mut keep = Vec::new();
    let mut seen: Vec<(PathBuf, bool)> = Vec::new();
    for entry in std::fs::read_dir(out).with_context(read)? {
        let entry = entry.with_context(read)?;
        let is_dir = entry.file_type().with_context(read)?.is_dir();
        let name = entry.file_name();
        // The snippet and tenant directories are shared: the snapshot owns
        // the directories under them that its manifest lists, and the rest
        // is kept.
        // An older snapshot can hold a folder with one of these directory
        // names; then the directory is that folder's and is owned whole.
        let shared = name == snapshot::SNIPPETS_DIR || name == snapshot::TENANT_DIR;
        let folder_dir = previous.is_some_and(|p| p.folders.iter().any(|f| name == f.dir.as_str()));
        if is_dir && previous.is_some() && shared && !folder_dir {
            for child in std::fs::read_dir(entry.path()).with_context(read)? {
                let child = child.with_context(read)?;
                let is_dir = child.file_type().with_context(read)?.is_dir();
                seen.push((Path::new(&name).join(child.file_name()), is_dir));
            }
            continue;
        }
        seen.push((PathBuf::from(name), is_dir));
    }
    for (path, is_dir) in seen {
        let name = path.file_name().unwrap_or_default();
        let parent = path.parent().filter(|p| *p != Path::new(""));
        let owned = previous.is_some_and(|previous| match parent {
            Some(parent) if parent == Path::new(snapshot::TENANT_DIR) => {
                is_dir && owned_tenant_dirs(previous).any(|dir| name == dir)
            }
            Some(_) => is_dir && owned_snippet_dirs(previous).any(|dir| name == dir),
            None => {
                name == snapshot::MANIFEST
                    || name == snapshot::OLD_MANIFEST
                    || (is_dir && previous.folders.iter().any(|f| name == f.dir.as_str()))
            }
        });
        if owned {
            continue;
        }
        // A file or link in the place of a directory the snapshot writes
        // counts as well.
        if staging.join(&path).symlink_metadata().is_ok() {
            let why = match previous {
                Some(_) => "is not listed in its manifest",
                None => "was not there when the export started",
            };
            bail!(
                "{} holds `{}`, which {why}, and this export would replace it; move it away \
                 or export to another directory",
                out.display(),
                text::printable(&path.to_string_lossy())
            );
        }
        keep.push(path);
    }
    keep.sort();
    Ok(keep)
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

/// Takes every item scoped to a device out of a folder or snippet listing
/// and returns them. Such an object belongs to one firewall and its
/// `device` value is the serial number, which no snapshot holds. A
/// `device` key that is `null`, empty, or `false` names no device.
/// What `GET <path>/<id>` gave for the `secrets_by_id` keys of the objects
/// read so far, by collection and id. A folder lists the objects of the
/// folders above it with the same ids, so each object is read once.
type SecretsById = BTreeMap<(&'static str, String), Vec<(&'static str, Value)>>;

/// Puts into each item of a collection with `secrets_by_id` the values the
/// answer by id holds for those keys, in place of what the listing shows
/// there (a mask). An item without a UUID id, or without any of the keys,
/// is left as listed, and so is a key the answer does not hold.
fn read_secrets_by_id(
    client: &mut ScmClient,
    c: &Collection,
    items: &mut [Value],
    read: &mut SecretsById,
) -> Result<()> {
    if c.secrets_by_id.is_empty() {
        return Ok(());
    }
    for item in items.iter_mut() {
        let Some(id) = item.get("id").and_then(Value::as_str).map(str::to_string) else {
            continue;
        };
        let masked = c.secrets_by_id.iter().any(|key| item.get(key).is_some());
        if !masked || !client::is_uuid(&id) {
            continue;
        }
        let key = (c.name, id);
        if !read.contains_key(&key) {
            let found = client
                .secrets_by_id(c, &key.1)
                .with_context(|| format!("read the secret of one object of {}", c.name))?;
            read.insert(key.clone(), found);
        }
        if let (Some(fields), Some(found)) = (item.as_object_mut(), read.get(&key)) {
            for (name, value) in found {
                fields.insert((*name).to_string(), value.clone());
            }
        }
    }
    Ok(())
}

/// The private keys an export read for the objects of `keyed` collections
/// (certificates), by collection and id, under one passphrase made for
/// this run. A folder lists the certificates of the folders above it with
/// the same ids, so each is exported once.
struct KeysRead {
    passphrase: String,
    /// True for the tenant side of an import: an object without a key
    /// gets a `null` under the key.
    mark_keyless: bool,
    keys: BTreeMap<(&'static str, String), Option<String>>,
    refused: BTreeMap<&'static str, usize>,
    /// The objects whose key export the API refused: whether they have a
    /// key is not known.
    unknown: BTreeSet<(&'static str, String)>,
}

impl KeysRead {
    fn new(mark_keyless: bool) -> Result<Self> {
        Ok(KeysRead {
            mark_keyless,
            passphrase: snapshot::key_passphrase(&random_bytes()?),
            keys: BTreeMap::new(),
            refused: BTreeMap::new(),
            unknown: BTreeSet::new(),
        })
    }

    /// Puts the encrypted private key and the passphrase into each item
    /// that has a key. An object without a key stays as listed. An export
    /// the API refuses with HTTP 400 (a key that may not be exported)
    /// leaves the object without its key and is counted for a warning.
    fn read(
        &mut self,
        client: &mut ScmClient,
        c: &Collection,
        items: &mut [Value],
        left_out: &dyn Fn(&Value) -> bool,
    ) -> Result<()> {
        let Some(keyed) = c.keyed else {
            return Ok(());
        };
        for item in items.iter_mut().filter(|item| !left_out(item)) {
            let Some(id) = item.get("id").and_then(Value::as_str).map(str::to_string) else {
                continue;
            };
            if !client::is_uuid(&id) {
                continue;
            }
            let at = (c.name, id);
            if !self.keys.contains_key(&at) {
                let key = match client.export_key(c, &at.1, &self.passphrase) {
                    Ok(key) => key,
                    // Refused for this object: a key that may not be
                    // exported (400), a service account that may only read
                    // (403), or an object that went away since the listing
                    // (404). The export goes on without that key.
                    Err(ClientError::Status {
                        status: 400 | 403 | 404,
                        ..
                    }) => {
                        *self.refused.entry(c.name).or_default() += 1;
                        // Nothing is known about this object's key.
                        self.unknown.insert(at.clone());
                        None
                    }
                    Err(e) => {
                        return Err(e)
                            .with_context(|| format!("export the key of one object of {}", c.name))
                    }
                };
                self.keys.insert(at.clone(), key);
            }
            match (item.as_object_mut(), self.keys.get(&at)) {
                (Some(fields), Some(Some(key))) => {
                    fields.insert(keyed.key.to_string(), Value::from(key.as_str()));
                    fields.insert(
                        keyed.passphrase.to_string(),
                        Value::from(self.passphrase.as_str()),
                    );
                }
                // For an import the tenant side says which of its objects
                // were asked and have no key, so that one the API left
                // behind without its key is told from one that matches.
                (Some(fields), Some(None)) if self.mark_keyless && !self.unknown.contains(&at) => {
                    fields.insert(keyed.key.to_string(), Value::Null);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn warnings(&self) -> Vec<String> {
        self.refused
            .iter()
            .map(|(name, count)| {
                format!(
                    "warning: the API refused to export {count} object(s) of {name}; each is in \
                     this snapshot without its private key"
                )
            })
            .collect()
    }
}

/// Keeps the private key and passphrase the previous snapshot holds for a
/// certificate that did not change. The API encrypts a key anew for every
/// export, so without this two exports of one tenant state would differ
/// in every certificate with a key.
fn reuse_keys(previous: &Path, files: &mut [(String, &'static str, Vec<Value>)]) {
    for (dir, name, items) in files.iter_mut() {
        let Some(keyed) = client::collection_named(name).and_then(|(_, c)| c.keyed) else {
            continue;
        };
        if !items.iter().any(|i| i.get(keyed.key).is_some()) {
            continue;
        }
        let Ok(Some(before)) = snapshot::read_collection_in(previous, dir, name) else {
            continue;
        };
        for item in items.iter_mut() {
            let same = |old: &&Value| {
                ["name", "folder", "snippet", keyed.public]
                    .iter()
                    .all(|key| old.get(key) == item.get(key))
                    && snapshot::is_key_block(&old[keyed.key])
                    && snapshot::is_key_passphrase(&old[keyed.passphrase])
            };
            if item.get(keyed.key).is_none() {
                continue;
            }
            if let Some(old) = before.iter().find(same) {
                let (key, passphrase) = (old[keyed.key].clone(), old[keyed.passphrase].clone());
                if let Some(fields) = item.as_object_mut() {
                    fields.insert(keyed.key.to_string(), key);
                    fields.insert(keyed.passphrase.to_string(), passphrase);
                }
            }
        }
    }
}

/// 12 random bytes: from `/dev/urandom` where that exists, and otherwise
/// from the keys the standard library seeds its hash maps with, which
/// come from the operating system's random source too.
pub(crate) fn random_bytes() -> Result<[u8; 12]> {
    use std::hash::{BuildHasher, Hasher};
    use std::io::Read;
    let mut bytes = [0u8; 12];
    let read = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut bytes));
    if read.is_err() {
        for chunk in bytes.chunks_mut(4) {
            let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
            hasher.write_u64(0);
            chunk.copy_from_slice(&hasher.finish().to_le_bytes()[..chunk.len()]);
        }
    }
    Ok(bytes)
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

/// The definitions of the snippets `names` holds, from the raw listing of
/// the tenant's snippets, as the one file a pull limited with `--snippet`
/// has of the tenant level. The ids of those definitions go into `ids`.
fn named_definitions(
    mut raw: Vec<Value>,
    names: &[String],
    tsg: &str,
    files: &mut Vec<(String, &'static str, Vec<Value>)>,
    ids: &mut IdMap,
) -> Result<TenantEntry> {
    let api = &scope::SETUP;
    let c = api
        .collection(scope::SETUP_SNIPPETS)
        .context("the setup API has no snippet definitions")?;
    raw.retain(|item| {
        c.name_of(item)
            .is_some_and(|n| names.iter().any(|w| w == n))
    });
    c.own_tenant(&mut raw, tsg);
    for listed in raw.iter().filter_map(|item| c.listed(item)) {
        ids.record_tenant(api.name, c.name, listed);
    }
    let current = c
        .current(raw)
        .map_err(|msg| format!("the listing of tenant {}/{}: {msg}", api.name, c.name))
        .map_err(Error::msg)?;
    files.push((
        snapshot::tenant_dir(api.name),
        c.name,
        c.canonicalize(current),
    ));
    Ok(TenantEntry {
        api: api.name.to_string(),
        collections: vec![c.name.to_string()],
        unavailable: Vec::new(),
    })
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

/// True for a failure of a listing that says nothing certain about the
/// tenant: a status other than 401 and 429, or an answer that is no listing.
fn is_soft(e: &ClientError) -> bool {
    match e {
        ClientError::Status { status, .. } => !matches!(status, 401 | 429),
        ClientError::InvalidJson { .. } | ClientError::Pagination { .. } => true,
        _ => false,
    }
}

/// The warning for a collection of an unseen API that is left out.
fn unusable(api: &scope::TenantApi, c: &scope::TenantCollection, why: &str) -> String {
    if !api.unseen {
        return format!(
            "warning: tenant {}/{} is left out of this snapshot: {why}. No tenant was seen to \
             answer this collection of the {} API, which is built from the spec alone, so \
             this may be an answer scmuggler does not know",
            api.name, c.name, api.title
        );
    }
    format!(
        "warning: tenant {}/{} is left out of this snapshot: {why}. No tenant was seen to \
         answer the {} API, so this may be an answer scmuggler does not know, a product the \
         tenant does not have, or a service that is down",
        api.name, c.name, api.title
    )
}

/// Lists a collection that is read only for the ids and names of its
/// objects (`TenantCollection::lookup`) and records them in `ids`. A name
/// that two objects share is recorded for neither, so an id of such an
/// object stays an id in the snapshot. When the API does not serve the
/// listing, or gives an answer that is no whole listing, the references to
/// its objects stay ids as well, with a warning: the collection is no part
/// of the snapshot, so it must not stop the export of what is. A server
/// error, a refused token, and a transport error still end the pull.
fn pull_lookup(
    client: &mut ScmClient,
    api: &scope::TenantApi,
    c: &scope::TenantCollection,
    ids: &mut IdMap,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let raw = match client.list_tenant(api, c) {
        Ok(raw) => raw.into_iter().filter(|v| c.holds(v)).collect::<Vec<_>>(),
        Err(
            e @ (ClientError::TenantApiUnavailable { .. }
            | ClientError::InvalidJson { .. }
            | ClientError::Pagination { .. }),
        ) => {
            eprintln!("not available");
            warn(
                warnings,
                format!(
                    "warning: {e}. The objects of tenant {}/{} are named by their ids in this \
                     snapshot, and an import writes no object that names one",
                    api.name, c.name
                ),
            );
            return Ok(());
        }
        Err(e) => {
            eprintln!("failed");
            return Err(e.into());
        }
    };
    let mut times: BTreeMap<String, usize> = BTreeMap::new();
    for key in raw.iter().filter_map(|item| c.key_of(item)) {
        *times.entry(key).or_default() += 1;
    }
    let mut recorded = 0usize;
    for listed in raw.iter().filter_map(|item| c.listed(item)) {
        if times.get(&listed.name) == Some(&1) && !listed.id.is_empty() {
            ids.record_tenant(api.name, c.name, listed);
            recorded += 1;
        }
    }
    eprintln!("{recorded} name(s)");
    let twice = times.values().filter(|n| **n > 1).count();
    if twice > 0 {
        warn(
            warnings,
            format!(
                "warning: {twice} name(s) of tenant {}/{} are held by more than one object; an \
                 object that names one of them holds its id in this snapshot, and an import does \
                 not write such an object",
                api.name, c.name
            ),
        );
    }
    Ok(())
}

/// Lists every collection of every tenant-level API. A collection the API
/// answers with HTTP 403 or 404 gets no file and is recorded as unavailable,
/// with a warning that holds the server's text; any other failure ends the
/// pull. When the snapshot an export replaces (`previous`) holds that
/// collection, the refusal ends the export instead, because a passing
/// authorization failure must not remove exported config. Every listed revision goes into `ids`; the files hold the current
/// revision of each object in canonical form.
#[allow(clippy::too_many_arguments)]
fn pull_tenant(
    client: &mut ScmClient,
    tsg: &str,
    verb: &str,
    previous: Option<&Manifest>,
    (named, licensed): (&[String], Option<&BTreeSet<String>>),
    listed_ahead: &mut Listings,
    files: &mut Vec<(String, &'static str, Vec<Value>)>,
    ids: &mut IdMap,
    warnings: &mut Vec<String>,
    refused: &mut Vec<RefusedParents>,
    mut left_out: Option<&mut BTreeMap<String, snapshot::LeftOutKeys>>,
) -> Result<Vec<TenantEntry>> {
    let mut entries = Vec::new();
    for api in scope::TENANT_APIS {
        // The locked objects of each collection read so far, by collection:
        // an object below one of them is shipped content too.
        let mut locked: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        let mut entry = TenantEntry {
            api: api.name.to_string(),
            collections: Vec::new(),
            unavailable: Vec::new(),
        };
        let dir = snapshot::tenant_dir(api.name);
        let held_any = || {
            previous
                .and_then(|p| p.tenant_entry(api.name))
                .is_some_and(|t| t.has_dir())
        };
        // An API the snapshot of the other side does not hold is not read
        // and gets no entry, as one `--tenant-api` leaves out.
        let compared = client.compared_apis();
        if api.name != scope::SETUP.name
            && compared.is_some_and(|held| !held.iter().any(|n| n == api.name))
        {
            continue;
        }
        // `--tenant-api` names the APIs to read; the setup API is always read,
        // because the folder and snippet definitions are in it.
        let forced = named.iter().any(|n| n == api.name);
        if !named.is_empty() && !forced && api.name != scope::SETUP.name {
            if held_any() {
                bail!(
                    "the snapshot in --out holds the tenant-level {} config ({}), which \
                     --tenant-api leaves out; name it with --tenant-api too, or export to another \
                     directory",
                    api.title,
                    api.name
                );
            }
            continue;
        }
        // A product the subscription shows the tenant does not have is not
        // asked. Its collections are recorded as not available, so a
        // comparison prints `?` lines and never adds or deletes for them.
        let unlicensed = !forced
            && !api.licensed_by.is_empty()
            && licensed.is_some_and(|apps| !api.licensed_by.iter().any(|id| apps.contains(*id)));
        if unlicensed {
            if held_any() {
                bail!(
                    "export the tenant-level {} config: the snapshot in --out holds it, and the \
                     tenant's subscription lists none of {} now; the export stops and the \
                     previous snapshot is unchanged (name it with --tenant-api to ask it anyway, \
                     or export to another directory)",
                    api.title,
                    api.licensed_by.join(", ")
                );
            }
            let names: Vec<String> = api
                .collections
                .iter()
                .filter(|c| !c.lookup)
                .map(|c| c.name.to_string())
                .collect();
            entry.collections = names.clone();
            entry.unavailable = names;
            warn(
                warnings,
                format!(
                    "warning: the tenant-level {} config ({}) is not asked: the tenant's \
                     subscription lists none of {} (name it with --tenant-api to ask it anyway)",
                    api.title,
                    api.name,
                    api.licensed_by.join(", ")
                ),
            );
            entries.push(entry);
            continue;
        }
        // An API that was never seen to answer is asked once: when its
        // first listing says the tenant does not have the product, the
        // other collections are not asked.
        let mut absent = false;
        // Whether a listing of this API answered: after that, a refused
        // token says nothing about the product and fails the pull.
        let mut answered = false;
        // Raw listings that a later collection uses again.
        let mut again: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
        // The names a later listing asks for, as the API gave them.
        let mut told: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        for (at, c) in api.collections.iter().enumerate() {
            let what = || format!("export the tenant-level {} config", api.title);
            let held = || {
                previous
                    .and_then(|p| p.tenant_entry(api.name))
                    .is_some_and(|t| t.holds(c.name))
            };
            if c.lookup {
                if !absent {
                    eprint!("{verb} tenant {}/{} ... ", api.name, c.name);
                    pull_lookup(client, api, c, ids, warnings).with_context(what)?;
                }
                continue;
            }
            entry.collections.push(c.name.to_string());
            // The objects of a collection that belong to objects of another
            // one cannot be listed when that one was not, and a second view
            // of a listing the API does not serve is not asked for.
            let parent_gone = c
                .within
                .map(|within| within.parent)
                .or(c.view_of)
                .or(c.reuse)
                .or(c.asks_for.map(|(_, of)| of))
                .filter(|parent| entry.unavailable.iter().any(|u| u == parent));
            let gone = match absent {
                true => Some(api.collections[0].name),
                false => parent_gone,
            };
            if let Some(gone) = gone {
                if held() {
                    bail!(
                        "{}: the snapshot in --out holds the tenant-level {}/{} config, and the \
                         API does not serve {} for this tenant now; a passing failure gives the \
                         same answer, so the export stops and the previous snapshot is unchanged \
                         (export to another directory if the tenant no longer has the product)",
                        what(),
                        api.name,
                        c.name,
                        gone
                    );
                }
                entry.unavailable.push(c.name.to_string());
                continue;
            }
            eprint!("{verb} tenant {}/{} ... ", api.name, c.name);
            let mut partial: Vec<String> = Vec::new();
            let mut gave_nothing = None;
            let mut unasked_note = None;
            let listed = match (listed_ahead.remove(&(api.name, c.name)), c.within) {
                (Some(raw), _) => Ok(raw),
                (None, None) => match (c.reuse.and_then(|of| again.get(of)), c.asks_for) {
                    (Some(raw), _) => Ok(raw.clone()),
                    (None, Some((param, of))) => {
                        let names = told.remove(of).unwrap_or_default();
                        client.list_named(api, c, param, &names).map(|(raw, unasked)| {
                            if !unasked.is_empty() {
                                let shown: Vec<String> =
                                    unasked.iter().map(|n| crate::text::printable(n)).collect();
                                let listed = match shown.len() {
                                    0..=5 => shown.join(", "),
                                    n => format!("{}, and {} more", shown[..3].join(", "), n - 3),
                                };
                                unasked_note = Some(format!(
                                    "the API gives no values for {} of the {} name(s) of {of} ({listed}): a \
                                     name that is empty, or that holds a comma and is refused in the path, \
                                     cannot be asked about; the snapshot holds no value of them",
                                    shown.len(),
                                    names.len()
                                ));
                            }
                            raw
                        })
                    }
                    (None, None) => client.list_tenant(api, c),
                },
                // One listing for each object the items can belong to.
                (None, Some(within)) => {
                    let parents: Vec<(String, String)> = ids
                        .tenant_objects(api.name, within.parent)
                        .filter_map(|(name, revisions)| {
                            let id = &revisions.last()?.id;
                            (!id.is_empty()).then(|| (id.clone(), name.to_string()))
                        })
                        .collect();
                    client.list_within(api, c, &parents).map(|(raw, silent)| {
                        if !silent.is_empty() {
                            gave_nothing = Some((within, parents.len(), silent));
                        }
                        raw
                    })
                }
            };
            // The parents that answered the listing with a refusal while
            // others answered it. Their names are in the warning, and the
            // caller checks them against the snapshot it replaces.
            if let Some((within, asked, silent)) = gave_nothing {
                let shown: Vec<String> = silent.iter().map(|n| crate::text::printable(n)).collect();
                let names = match shown.len() {
                    0..=5 => shown.join(", "),
                    n => format!("{}, and {} more", shown[..3].join(", "), n - 3),
                };
                warn(
                    warnings,
                    format!(
                        "warning: tenant {}/{}: {} of the {asked} objects of {} answered this \
                         listing with a refusal ({names}); the snapshot holds nothing of them \
                         for this collection, which may mean that they have none or that the \
                         listing failed for them",
                        api.name,
                        c.name,
                        silent.len(),
                        crate::diff::tenant_subject(api.name, Some(within.parent)),
                    ),
                );
                refused.push(RefusedParents {
                    dir: snapshot::tenant_dir(api.name),
                    collection: c.name,
                    key: within.key,
                    parents: silent,
                });
            }
            if let Ok(raw) = &listed {
                if api.collections.iter().any(|d| d.reuse == Some(c.name)) {
                    again.insert(c.name, raw.clone());
                }
            }
            let listed = listed.and_then(|raw| match c.gather {
                Some(gather) => gather(raw).map_err(|msg| ClientError::InvalidJson {
                    method: crate::http::Method::Get,
                    path: c.list_path.to_string(),
                    msg,
                }),
                None => Ok(raw),
            });
            if let Ok(raw) = &listed {
                let of =
                    |d: &scope::TenantCollection| d.asks_for.is_some_and(|(_, of)| of == c.name);
                if api.collections.iter().any(of) {
                    let names = raw.iter().filter_map(|item| c.key_of(item));
                    told.insert(c.name, names.collect());
                }
            }
            let listed = listed.and_then(|mut raw| {
                let archived = |item: &Value| c.archived.is_some_and(|gone| gone(item));
                raw.retain(|item| c.holds(item) && !archived(item));
                if !c.detail.is_empty() || c.download.is_some() {
                    let short = client.tenant_details(api, c, &mut raw)?;
                    partial.extend(short);
                }
                Ok(raw)
            });
            if let Some(note) = unasked_note {
                warn(
                    warnings,
                    format!("warning: tenant {}/{}: {note}", api.name, c.name),
                );
            }
            // A list inside an object that could not be read to its end is
            // in the snapshot with its total, and the export says so.
            for line in partial.drain(..) {
                warn(
                    warnings,
                    format!(
                        "warning: tenant {}/{}: {line}; the snapshot holds what was read next \
                         to the total, and a comparison sees only that part",
                        api.name, c.name
                    ),
                );
            }
            match listed {
                Ok(mut raw) => {
                    answered = true;
                    c.own_tenant(&mut raw, tsg);
                    for listed in raw.iter().filter_map(|item| c.listed(item)) {
                        ids.record_tenant(api.name, c.name, listed);
                    }
                    let name_of = |from: &str, id: &str| {
                        let (home, from) = scope::home_of(api.name, from);
                        ids.tenant_objects(home, from)
                            .find(|(_, revisions)| revisions.iter().any(|l| l.id == id))
                            .map(|(name, _)| name.to_string())
                    };
                    let has_name = |from: &str, name: &str| {
                        let (home, from) = scope::home_of(api.name, from);
                        !ids.revisions(home, from, name).is_empty()
                    };
                    let shaped = c
                        .localize_with(&mut raw, &name_of, &has_name)
                        .map_err(|msg| {
                            format!("the listing of tenant {}/{}: {msg}", api.name, c.name)
                        });
                    // Copies are numbered once every id is a name, so that
                    // equal config gets equal numbers in two tenants. An
                    // object told by another it names (a prefix of a site)
                    // goes by that name now, and no more by its id.
                    c.number_copies(&mut raw);
                    if !c.every_revision_listed {
                        ids.forget_tenant(api.name, c.name);
                        for listed in raw.iter().filter_map(|item| c.listed(item)) {
                            ids.record_tenant(api.name, c.name, listed);
                        }
                    }
                    // A name that two collections of a reference hold says
                    // nothing, so the listed id stays in the snapshot.
                    let unresolved = raw
                        .iter()
                        .filter(|item| !c.unresolved_ids(item).is_empty())
                        .count();
                    if shaped.is_ok() && unresolved > 0 {
                        warn(
                            warnings,
                            format!(
                                "warning: {unresolved} object(s) of tenant {}/{} name an object \
                                 by an id that scmuggler cannot turn into a name, because two \
                                 collections hold an object of that name; the id of this tenant \
                                 stays in the snapshot, and such an object is written only into \
                                 this tenant",
                                api.name, c.name
                            ),
                        );
                    }
                    let shaped = shaped.and_then(|()| {
                        c.current(raw).map_err(|msg| {
                            format!(
                                "the listing of tenant {}/{} does not say which object is \
                                     current: {msg} (scmuggler tells the objects of this \
                                     collection apart by {}, so two with one value cannot be \
                                     exported)",
                                api.name,
                                c.name,
                                c.key_names()
                            )
                        })
                    });
                    let current = match shaped {
                        Ok(current) => current,
                        // A listing of an API no tenant was seen to answer
                        // that scmuggler cannot read is left out, like one
                        // the API did not give.
                        Err(msg) if (api.unseen || c.unseen) && !held() => {
                            eprintln!("not usable");
                            absent = api.unseen && at == 0;
                            warn(warnings, unusable(api, c, &msg));
                            entry.unavailable.push(c.name.to_string());
                            continue;
                        }
                        Err(msg) => {
                            eprintln!("failed");
                            bail!("{}: {msg}", what());
                        }
                    };
                    let mut items = c.canonicalize_keeping(current, client.stored_secrets());
                    locked.insert(c.name, c.locked_names(&items));
                    if let Some(left_out) = left_out.as_deref_mut() {
                        let none = BTreeSet::new();
                        let parents = c.within.and_then(|w| locked.get(w.parent));
                        let parents = parents.unwrap_or(&none);
                        let (shipped, kept): (Vec<Value>, Vec<Value>) =
                            items.into_iter().partition(|item| c.ships(item, parents));
                        items = kept;
                        let keys = left_out.entry(api.name.to_string()).or_default();
                        let keys = keys.entry(c.name.to_string()).or_default();
                        keys.extend(shipped.iter().filter_map(|item| c.key_of(item)));
                    }
                    eprintln!("{}", items.len());
                    files.push((dir.clone(), c.name, items));
                }
                Err(
                    e @ (ClientError::TenantApiUnavailable { .. }
                    | ClientError::TenantApiUnconfigured { .. }),
                ) => {
                    eprintln!("not available");
                    // When the first collection answers for the product,
                    // the others are not asked (`TenantApi::asked_once`). A
                    // refused token answers for the whole product too.
                    let refused =
                        matches!(e, ClientError::TenantApiUnavailable { status: 401, .. });
                    if refused && answered {
                        eprintln!("failed");
                        return Err(e).with_context(what);
                    }
                    absent = refused || (api.asked_once && at == 0);
                    if let (true, ClientError::TenantApiUnconfigured { .. }) = (held(), &e) {
                        return Err(e).with_context(|| {
                            format!(
                                "the snapshot in --out holds the tenant-level {}/{} config, \
                                 which was exported with a `region` for this tenant in the \
                                 config file; put `region` back, or export to another directory",
                                api.name, c.name
                            )
                        });
                    }
                    if held() {
                        return Err(e).with_context(|| {
                            format!(
                                "the snapshot in --out holds the tenant-level {}/{} config, and \
                                 the API does not list it now; a passing authorization failure \
                                 gives the same answer, so the export stops and the previous \
                                 snapshot is unchanged (export to another directory if the \
                                 tenant no longer has the product)",
                                api.name, c.name
                            )
                        });
                    }
                    if entry.unavailable.is_empty() || (api.unseen && at > 0) {
                        let down = match (api.unseen, &e) {
                            (true, ClientError::TenantApiUnavailable { .. }) => {
                                " No tenant was seen to answer this API, so the service may \
                                 also be down."
                            }
                            _ => "",
                        };
                        let hint = match (at, api.refusal_hint) {
                            (0, hint) if !hint.is_empty() => format!(" {hint}"),
                            _ => String::new(),
                        };
                        let down = match refused {
                            true => {
                                " The API refused a fresh token that the config API takes, so \
                                 the service account has no role for it or the tenant does not \
                                 have the product."
                            }
                            false => down,
                        };
                        warn(warnings, format!("warning: {e}{down}{hint}"));
                    }
                    entry.unavailable.push(c.name.to_string());
                }
                // An API no tenant was seen to answer: an answer that is no
                // listing, or a status after the first page, is no reason to
                // fail an export of everything else. A transport error, a
                // 429, and a 401 after the first request of the API still
                // are (a refused token on the first request is
                // `TenantApiUnavailable` from the client).
                Err(e) if (api.unseen || c.unseen) && is_soft(&e) && !held() => {
                    eprintln!("not usable");
                    absent = api.unseen && at == 0;
                    warn(warnings, unusable(api, c, &e.to_string()));
                    entry.unavailable.push(c.name.to_string());
                }
                Err(e) => {
                    eprintln!("failed");
                    return Err(e).with_context(what);
                }
            }
        }
        let all = api.collections.iter().filter(|c| !c.lookup).count();
        let none = entry.unavailable.len() == all;
        if none && entry.unavailable.len() > 3 {
            warn(
                warnings,
                format!(
                    "warning: the tenant-level {} config is not in this snapshot: the API does \
                     not serve any of its {} collections for this tenant",
                    api.title, all
                ),
            );
        } else if !entry.unavailable.is_empty() {
            warn(
                warnings,
                format!(
                    "warning: the tenant-level {} config has no {}: the API does not list {} \
                     for this tenant",
                    api.title,
                    entry.unavailable.join(", "),
                    if entry.unavailable.len() == 1 {
                        "it"
                    } else {
                        "them"
                    }
                ),
            );
        }
        entries.push(entry);
    }
    Ok(entries)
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

/// The snapshot files in `out` are replaced, so it must be absent, empty, or
/// a snapshot. A snapshot is a directory whose `manifest.yaml` (or
/// `manifest.json` from before item 5) parses as a scmuggler manifest; a file
/// that merely has that name is not enough. Returns the manifest of the
/// snapshot that is there, if any. A snapshot of another tenant (a different
/// `tsg_id`) is refused, because folder names such as `All` and `Shared` are
/// the same in every tenant and the export would replace that tenant's
/// directories.
fn ensure_replaceable(out: &Path, tsg_id: &str) -> Result<Option<Manifest>> {
    ensure_no_backup(out)?;
    if !out.exists() {
        return Ok(None);
    }
    if !out.is_dir() {
        bail!("{} exists and is not a directory", out.display());
    }
    let empty = std::fs::read_dir(out)
        .with_context(|| format!("read {}", out.display()))?
        .next()
        .is_none();
    if empty {
        return Ok(None);
    }
    if !owner_can_write(out) {
        bail!(
            "{} is not writable by its owner, so the entries it keeps could not be moved into \
             the new snapshot; the previous snapshot is unchanged (make the directory writable, \
             or export to another one)",
            out.display()
        );
    }
    let manifest = if out.join(snapshot::MANIFEST).is_file() {
        snapshot::read_manifest(out)
    } else if out.join(snapshot::OLD_MANIFEST).is_file() {
        snapshot::read_old_manifest(out)
    } else {
        bail!(
            "{} is not a snapshot (no {}) and is not empty; refusing to replace it",
            out.display(),
            snapshot::MANIFEST
        );
    };
    let manifest = manifest.with_context(|| {
        format!(
            "{} is not empty and its manifest is not a scmuggler manifest; \
             refusing to replace it",
            out.display()
        )
    })?;
    if manifest.tsg_id != tsg_id {
        bail!(
            "{} holds a snapshot of another tenant (tsg {}), and this export is for tsg {}; \
             refusing to replace it, so export to another directory",
            out.display(),
            text::printable(&manifest.tsg_id),
            text::printable(tsg_id)
        );
    }
    Ok(Some(manifest))
}

/// A directory with entries at `<out>.old-<pid>` is what an earlier swap
/// left when a kept entry could not be moved, and its message told the user
/// to recover the entries from there. An export never removes it, so it
/// stops before the token request when it finds one.
fn ensure_no_backup(out: &Path) -> Result<()> {
    let backup = sibling(out, "old")?;
    let holds_entries = std::fs::symlink_metadata(&backup).is_ok_and(|m| m.is_dir())
        && std::fs::read_dir(&backup).map_or(true, |mut d| d.next().is_some());
    if holds_entries {
        bail!(
            "{} is there and not empty; an earlier export left the previous snapshot's entries \
             in it when it could not move them into the new snapshot. Move what you need out of \
             it and remove it, then export again; the previous snapshot is unchanged",
            backup.display()
        );
    }
    Ok(())
}

/// False when the directory's mode has no write bit for its owner. The swap
/// gives the new directory the mode of the old one, and then nothing could
/// be moved into it or removed from the old one.
#[cfg(unix)]
fn owner_can_write(dir: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(dir).map_or(true, |m| m.permissions().mode() & 0o200 != 0)
}

#[cfg(not(unix))]
fn owner_can_write(_dir: &Path) -> bool {
    true
}

fn sibling(out: &Path, tag: &str) -> Result<PathBuf> {
    let name = out
        .file_name()
        .with_context(|| format!("--out {} must name a directory", out.display()))?;
    Ok(out.with_file_name(format!(
        "{}.{tag}-{}",
        name.to_string_lossy(),
        std::process::id()
    )))
}

/// Swaps `staging` into the place of `out`, then moves the entries named in
/// `keep` from the old directory into the new one and deletes the old one.
/// The new directory gets the permissions of the old one before the swap, so
/// a snapshot directory that only its owner can read stays that way. When
/// the old directory cannot be moved aside, the staging directory is removed.
/// If a move fails, the old directory is left next to `out` and the error
/// names it, so nothing in `keep` is lost.
fn replace_dir(staging: &Path, out: &Path, keep: &[PathBuf]) -> Result<()> {
    if !out.exists() {
        return std::fs::rename(staging, out)
            .with_context(|| format!("move {} to {}", staging.display(), out.display()));
    }
    let backup = sibling(out, "old")?;
    let _ = std::fs::remove_dir(&backup);
    let prepared = std::fs::metadata(out)
        .and_then(|old| std::fs::set_permissions(staging, old.permissions()))
        .with_context(|| {
            format!(
                "give the new snapshot the permissions of {}; the previous snapshot is unchanged",
                out.display()
            )
        })
        .and_then(|()| {
            std::fs::rename(out, &backup).with_context(|| {
                format!(
                    "move {} to {}; the previous snapshot is unchanged",
                    out.display(),
                    backup.display()
                )
            })
        });
    if let Err(e) = prepared {
        let _ = std::fs::remove_dir_all(staging);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(staging, out) {
        let _ = std::fs::rename(&backup, out);
        let _ = std::fs::remove_dir_all(staging);
        return Err(e).with_context(|| format!("move {} to {}", staging.display(), out.display()));
    }
    for name in keep {
        let parent = name.parent().map(|p| out.join(p));
        let moved = parent
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| std::fs::rename(backup.join(name), out.join(name)));
        moved.with_context(|| {
            format!(
                "the new snapshot is in {}, but moving `{}` into it failed; it and the rest \
                 of the previous directory are in {}",
                out.display(),
                text::printable(&name.to_string_lossy()),
                backup.display()
            )
        })?;
    }
    std::fs::remove_dir_all(&backup).with_context(|| format!("remove {}", backup.display()))
}

/// The items kept for one rulebase file, and how many of them were placed
/// by inference.
type Split = (Vec<Value>, usize);

/// A listing after the position split. The outer error is the client's.
type Listed = std::result::Result<Result<Split>, ClientError>;

/// The `position` value a collection is listed with, if it has one.
fn rulebase(c: &Collection) -> Option<&'static str> {
    c.query
        .iter()
        .find(|(k, _)| *k == "position")
        .map(|(_, v)| *v)
}

/// Lists every rulebase of `path` for one folder, in `EXPORT_PATHS` order,
/// and splits the answers with `split_listings`. `folder` is the query
/// value. It stops after the first answer that would end the export, so no
/// request follows a failure.
fn list_rulebases(client: &mut ScmClient, path: &str, folder: &str) -> Vec<(&'static str, Listed)> {
    let mut listings = Vec::new();
    for c in EXPORT_PATHS
        .iter()
        .filter(|c| c.path == path && rulebase(c).is_some())
    {
        let answer = client.list_collection(c, folder);
        let fatal =
            matches!(&answer, Err(e) if !matches!(e, ClientError::FolderUnavailable { .. }));
        listings.push((c, answer));
        if fatal {
            break;
        }
    }
    split_listings(listings)
}

/// Splits the rule listings of one folder into its rulebase files.
///
/// Some folders (seen live for `Mobile Users`, `Remote Networks`, and
/// `Mobile Users Explicit Proxy`) ignore the `position` query and answer
/// both requests with the whole rulebase, pre rules first. When the two
/// answers are the same list and not empty, the folder is such a merged one
/// and both files come from one partition of that list (`split_merged`),
/// also when no item in it is marked. A folder that honors `position` cannot
/// give the same items twice, because a rule is in one rulebase. Otherwise
/// each answer is judged alone by `split_position`.
fn split_listings(
    listings: Vec<(
        &'static Collection,
        std::result::Result<Vec<Value>, ClientError>,
    )>,
) -> Vec<(&'static str, Listed)> {
    let merged = match listings.as_slice() {
        [(_, Ok(a)), (_, Ok(b))] => !a.is_empty() && a == b,
        _ => false,
    };
    listings
        .into_iter()
        .map(|(c, answer)| {
            let split = answer.map(|items| match merged {
                true => split_merged(c, items),
                false => split_position(c, items),
            });
            (c.name, split)
        })
        .collect()
}

fn position_of(item: &Value) -> Option<&str> {
    item.get("position").and_then(Value::as_str)
}

/// A `position` string other than `pre` or `post` is an error, because the
/// rule would match neither request and be missing from the snapshot.
fn check_positions(c: &Collection, items: &[Value]) -> Result<()> {
    let unknown = items
        .iter()
        .filter(|i| position_of(i).is_some_and(|p| p != "pre" && p != "post"))
        .count();
    if unknown > 0 {
        bail!(
            "{unknown} of {} {} have a `position` that is neither `pre` nor `post`, so the \
             export cannot tell which rulebase they belong to",
            items.len(),
            c.name
        );
    }
    Ok(())
}

/// Keeps the items of one listing that belong to the rulebase of `c`, in
/// listed order. A listing that holds an item marked with the other
/// position is a merged list even when the other answer differs from it, and
/// is split by `split_merged`. Any other listing is kept whole.
fn split_position(c: &Collection, items: Vec<Value>) -> Result<Split> {
    let Some(wanted) = rulebase(c) else {
        return Ok((items, 0));
    };
    check_positions(c, &items)?;
    if items
        .iter()
        .any(|i| position_of(i).is_some_and(|p| p != wanted))
    {
        return split_merged(c, items);
    }
    Ok((items, 0))
}

/// The part of a merged list that belongs to the rulebase of `c`. An item
/// keeps the rulebase its `position` field names. An item without the field
/// counts as a pre rule when it comes before the first `position: post` item
/// and as a post rule after it, so every rule lands in one file. That is an
/// inference from the list layout, so the count of such items is returned
/// and the caller warns with it.
fn split_merged(c: &Collection, items: Vec<Value>) -> Result<Split> {
    let Some(wanted) = rulebase(c) else {
        return Ok((items, 0));
    };
    check_positions(c, &items)?;
    let mut kept = Vec::new();
    let mut inferred = 0;
    let mut place = "pre";
    for item in items {
        let own = position_of(&item).map(str::to_string);
        if own.as_deref() == Some("post") {
            place = "post";
        }
        match own {
            Some(p) if p == wanted => kept.push(item),
            None if place == wanted => {
                inferred += 1;
                kept.push(item);
            }
            _ => {}
        }
    }
    Ok((kept, inferred))
}

/// How many of the `inferred` items of a split listing are rules. The items
/// a split places by inference are the kept ones without a `position`. A
/// snippet marker among them is no rule: it sits where the list has it, so
/// it is not counted and gets no warning.
fn inferred_rules(kept: &[Value], inferred: usize, is_marker: &dyn Fn(&Value) -> bool) -> usize {
    if inferred == 0 {
        return 0;
    }
    kept.iter()
        .filter(|i| position_of(i).is_none() && !is_marker(i))
        .count()
}

/// Warns that `inferred` rules of a merged listing were put in this
/// rulebase by their place in the list, not by a `position` field.
fn position_warning(collection: &str, folder_shown: &str, inferred: usize) -> Option<String> {
    (inferred > 0).then(|| {
        format!(
            "warning: {inferred} of the {collection} in `{folder_shown}` have no `position` \
             field in a listing that holds both rulebases; they were placed by where they sit \
             in that listing"
        )
    })
}

/// Warns about rules listed without content: no `Collection::content_key`
/// of `c`, and not one of the items `skip` names (snippet markers in a
/// folder listing, web security rules in a snippet's). `scope` goes after
/// the collection name in the text. The caller asks only for a collection
/// with `Collection::warns_without_content`.
fn content_warning(
    c: &Collection,
    scope: &str,
    items: &[Value],
    holder: &str,
    skip: &dyn Fn(&Value) -> bool,
) -> Option<String> {
    let key = c.content_key?;
    let missing = items
        .iter()
        .filter(|i| i.get(key).is_none() && !skip(i))
        .count();
    (missing > 0).then(|| {
        format!(
            "warning: {missing} of {} {}{scope} have no `{key}`, so {holder} does not hold \
             their rule content",
            items.len(),
            c.name
        )
    })
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Seconds since the Unix epoch as an RFC 3339 UTC timestamp such as
/// `2026-12-04T10:20:30Z`. The date comes from the days-to-civil algorithm
/// for the proleptic Gregorian calendar (Howard Hinnant's `civil_from_days`),
/// which counts in 400-year eras that start on 1 March.
fn rfc3339_utc(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z / 146_097;
    let day_of_era = z % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Item 51: a read that was not sent because the run was interrupted
    /// is never a reason to leave a collection out and go on.
    #[test]
    fn an_interrupted_read_is_no_soft_failure() {
        let e = ClientError::Interrupted {
            method: crate::http::Method::Get,
            path: "/x".to_string(),
        };
        assert!(!is_soft(&e));
    }

    use crate::json::json;

    /// `write_nonempty` refuses to write one collection file twice, where
    /// the second write would replace the first without a word.
    #[test]
    fn mut35_one_collection_file_written_twice_is_an_error() {
        let base = crate::scratch::Scratch::new("mut35-write-twice");
        let item = vec![json!({"name": "t"})];
        let files = vec![
            ("Shared".to_string(), "tags", item.clone()),
            ("Shared".to_string(), "tags", item.clone()),
        ];
        let e = write_nonempty(&base, &files).unwrap_err();
        assert!(e.to_string().contains("twice"), "{e}");
        let once = vec![
            ("Shared".to_string(), "tags", item.clone()),
            ("Shared".to_string(), "addresses", Vec::new()),
        ];
        assert_eq!(
            write_nonempty(&base, &once).unwrap(),
            vec!["Shared/tags.yaml"]
        );
    }

    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;

    static DEFAULT: std::sync::LazyLock<Wanted> =
        std::sync::LazyLock::new(|| Wanted::for_export(client::default_collections().collect()));

    #[test]
    fn export_writes_pre_and_post_security_rules_to_separate_collections() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.respond(200, &folder_listing(&[("Shared", "")]));
        for c in EXPORT_PATHS {
            let data = match c.name {
                "security-rules" => vec![json!({"name": "pre-1", "action": "allow"})],
                "security-rules-post" => {
                    vec![json!({"name": "post-1", "action": "deny", "position": "post"})]
                }
                _ => vec![],
            };
            let total = data.len();
            t.respond(200, &json!({"data": data, "total": total}).to_string());
        }
        let mut client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        let dir = crate::scratch::Scratch::new("export");

        export(&mut client, "0", &dir, &[]).unwrap();

        let shared = dir.join("Shared");
        let pre = snapshot::read_collection(&shared, "security-rules").unwrap();
        let post = snapshot::read_collection(&shared, "security-rules-post").unwrap();
        assert_eq!(pre, vec![json!({"name": "pre-1", "action": "allow"})]);
        assert_eq!(post[0]["name"], "post-1");
        let urls: Vec<String> = t.requests().iter().map(|r| r.url.clone()).collect();
        assert!(urls
            .iter()
            .any(|u| u.contains("security-rules?folder=Shared&position=pre&")));
        assert!(urls
            .iter()
            .any(|u| u.contains("security-rules?folder=Shared&position=post&")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn names_in(base: &Path, collection: &str) -> Vec<String> {
        snapshot::read_collection(&base.join("Shared"), collection)
            .unwrap()
            .iter()
            .map(|v| v["name"].as_str().unwrap().to_string())
            .collect()
    }

    /// Some folders answer both `position` values with the whole rulebase,
    /// pre rules first, and say on each inherited item which rulebase it is
    /// in. A rule without the field belongs to the rulebase its place in the
    /// list puts it in, so no rule is written to both files.
    #[test]
    fn a_merged_rule_listing_is_split_so_each_rule_lands_in_one_rulebase() {
        let merged = [
            json!({"name": "pre-1", "position": "pre"}),
            json!({"name": "unmarked"}),
            json!({"name": "pre-2", "position": "pre"}),
            json!({"name": "post-1", "position": "post"}),
            json!({"name": "late"}),
        ];
        let base = scratch("merged-rulebase");
        export(&mut client_listing(&merged), "0", &base, &[]).unwrap();

        assert_eq!(
            names_in(&base, "security-rules"),
            ["pre-1", "unmarked", "pre-2"]
        );
        assert_eq!(names_in(&base, "security-rules-post"), ["post-1", "late"]);
        assert_eq!(names_in(&base, "tags").len(), 5);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_merged_listing_without_a_post_rule_leaves_the_post_rulebase_empty() {
        let merged = [
            json!({"name": "pre-1", "position": "pre"}),
            json!({"name": "local"}),
        ];
        let base = scratch("merged-no-post");
        export(&mut client_listing(&merged), "0", &base, &[]).unwrap();

        assert_eq!(names_in(&base, "security-rules"), ["pre-1", "local"]);
        assert!(names_in(&base, "security-rules-post").is_empty());
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// A folder that ignores `position` and whose pre rules carry no mark
    /// gives the post request nothing to recognize the merged list by, so
    /// the two answers are compared instead.
    #[test]
    fn a_merged_listing_without_a_pre_mark_still_puts_each_rule_in_one_rulebase() {
        let merged = [
            json!({"name": "local-pre"}),
            json!({"name": "post-1", "position": "post"}),
            json!({"name": "late"}),
        ];
        let base = scratch("merged-no-pre-mark");
        export(&mut client_listing(&merged), "0", &base, &[]).unwrap();

        assert_eq!(names_in(&base, "security-rules"), ["local-pre"]);
        assert_eq!(names_in(&base, "security-rules-post"), ["post-1", "late"]);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_merged_listing_without_any_mark_is_written_to_the_pre_rulebase_only() {
        let merged = [json!({"name": "one"}), json!({"name": "two"})];
        let base = scratch("merged-no-mark");
        export(&mut client_listing(&merged), "0", &base, &[]).unwrap();

        assert_eq!(names_in(&base, "security-rules"), ["one", "two"]);
        assert!(names_in(&base, "security-rules-post").is_empty());
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// A folder that honors `position` lists only that rulebase, and most of
    /// its rules have no `position` field.
    #[test]
    fn a_rule_without_position_stays_in_the_rulebase_that_listed_it() {
        let rules = |c: &Collection| {
            split_position(
                c,
                vec![
                    json!({"name": "first"}),
                    json!({"name": "marked", "position": (c.query[0].1)}),
                    json!({"name": "last"}),
                ],
            )
        };
        for c in EXPORT_PATHS.iter().filter(|c| c.ordered) {
            let (kept, inferred) = rules(c).unwrap();
            let names: Vec<&str> = kept.iter().map(|v| v["name"].as_str().unwrap()).collect();
            assert_eq!(names, ["first", "marked", "last"], "{}", c.name);
            assert_eq!(inferred, 0, "{}", c.name);
        }
    }

    #[test]
    fn split_position_counts_the_rules_it_placed_by_their_place_in_a_merged_list() {
        let merged = vec![
            json!({"name": "pre-1", "position": "pre"}),
            json!({"name": "unmarked"}),
            json!({"name": "post-1", "position": "post"}),
            json!({"name": "late"}),
            json!({"name": "later"}),
        ];
        let by_name = |n: &str| EXPORT_PATHS.iter().find(|c| c.name == n).unwrap();
        let (pre, n_pre) = split_position(by_name("security-rules"), merged.clone()).unwrap();
        let (post, n_post) =
            split_position(by_name("security-rules-post"), merged.clone()).unwrap();
        assert_eq!((pre.len(), n_pre), (2, 1));
        assert_eq!((post.len(), n_post), (3, 2));
        let (tags, n_tags) = split_position(by_name("tags"), merged).unwrap();
        assert_eq!((tags.len(), n_tags), (5, 0));
    }

    #[test]
    fn position_warning_gives_the_count_the_collection_and_the_folder() {
        assert_eq!(position_warning("security-rules", "Mobile Users", 0), None);
        assert_eq!(
            position_warning("security-rules-post", "Mobile Users", 2).unwrap(),
            "warning: 2 of the security-rules-post in `Mobile Users` have no `position` field \
             in a listing that holds both rulebases; they were placed by where they sit in \
             that listing"
        );
    }

    fn rule_collections() -> Vec<&'static Collection> {
        EXPORT_PATHS.iter().filter(|c| c.ordered).collect()
    }

    fn split_names(split: &(&'static str, Listed)) -> (Vec<String>, usize) {
        let (items, inferred) = split.1.as_ref().unwrap().as_ref().unwrap();
        let names = items
            .iter()
            .map(|v| v["name"].as_str().unwrap().to_string())
            .collect();
        (names, *inferred)
    }

    #[test]
    fn two_equal_rule_listings_are_one_merged_list_and_the_placed_rules_are_counted() {
        let merged = vec![
            json!({"id": "1", "name": "local-pre"}),
            json!({"id": "2", "name": "post-1", "position": "post"}),
            json!({"id": "3", "name": "late"}),
        ];
        let cols = rule_collections();
        let split = split_listings(vec![
            (cols[0], Ok(merged.clone())),
            (cols[1], Ok(merged.clone())),
        ]);
        assert_eq!(split[0].0, "security-rules");
        assert_eq!(split_names(&split[0]), (vec!["local-pre".to_string()], 1));
        assert_eq!(split[1].0, "security-rules-post");
        assert_eq!(
            split_names(&split[1]),
            (vec!["post-1".to_string(), "late".to_string()], 1)
        );
    }

    /// A folder that honors `position` gives two different lists, and a
    /// local post rule without the field stays in the post file.
    #[test]
    fn two_different_rule_listings_are_each_kept_whole() {
        let pre = vec![
            json!({"id": "1", "name": "a"}),
            json!({"id": "2", "name": "b"}),
        ];
        let post = vec![
            json!({"id": "3", "name": "local-post"}),
            json!({"id": "4", "name": "inherited", "position": "post"}),
        ];
        let cols = rule_collections();
        let split = split_listings(vec![(cols[0], Ok(pre)), (cols[1], Ok(post))]);
        assert_eq!(
            split_names(&split[0]),
            (vec!["a".to_string(), "b".to_string()], 0)
        );
        assert_eq!(
            split_names(&split[1]),
            (vec!["local-post".to_string(), "inherited".to_string()], 0)
        );
    }

    #[test]
    fn a_failed_pre_listing_is_not_followed_by_the_post_request() {
        let mut answers: Vec<(u16, String)> = EXPORT_PATHS
            .iter()
            .filter(|c| rulebase(c).is_none())
            .map(|c| (200, one_rule_or_object(c, "x")))
            .collect();
        answers.push((403, "denied".to_string()));
        let (mut client, t) = client_for(&folder_listing(&[("Shared", "")]), answers);
        let base = scratch("pre-fails");

        let err = export(&mut client, "0", &base, &[]).unwrap_err();

        assert!(format!("{err:#}").contains("HTTP 403"), "{err:#}");
        let urls: Vec<String> = t.requests().iter().map(|r| r.url.clone()).collect();
        assert!(urls.last().unwrap().contains("position=pre"), "{urls:?}");
        assert!(
            !urls.iter().any(|u| u.contains("position=post")),
            "{urls:?}"
        );
        assert!(!base.exists());
    }

    #[test]
    fn two_empty_rule_listings_stay_empty() {
        let cols = rule_collections();
        let split = split_listings(vec![(cols[0], Ok(vec![])), (cols[1], Ok(vec![]))]);
        assert_eq!(split_names(&split[0]), (vec![], 0));
        assert_eq!(split_names(&split[1]), (vec![], 0));
    }

    /// A value that is neither `pre` nor `post` matches neither request, so
    /// the rule would be missing from both files.
    #[test]
    fn a_rule_with_an_unknown_position_fails_the_export() {
        let listing = [
            json!({"name": "r1", "position": "pre"}),
            json!({"name": "r2", "position": "Pre\u{1b}"}),
        ];
        let base = scratch("unknown-position");
        let err = export(&mut client_listing(&listing), "0", &base, &[]).unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("export folder `Shared`"), "{text}");
        assert!(
            text.contains(
                "1 of 2 security-rules have a `position` that is neither `pre` nor `post`"
            ),
            "{text}"
        );
        assert!(!text.contains("Pre"), "{text}");
        assert!(!base.exists());
    }

    /// A folders listing of containers, as `(name, parent)` pairs.
    fn folder_listing(folders: &[(&str, &str)]) -> String {
        let data: Vec<Value> = folders
            .iter()
            .map(
                |(name, parent)| json!({"name": (*name), "parent": (*parent), "type": "container"}),
            )
            .collect();
        let total = data.len();
        json!({"data": data, "limit": 200, "offset": 0, "total": total}).to_string()
    }

    fn scratch(name: &str) -> crate::scratch::Scratch {
        crate::scratch::Scratch::new(name)
    }

    /// Client whose first `ok` collections return one item named `item`;
    /// `fail_at` (if any) answers HTTP 503 for that collection index.
    fn client_with(item: &str, fail_at: Option<usize>) -> ScmClient {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.respond(200, &folder_listing(&[("Shared", "")]));
        for (i, c) in EXPORT_PATHS.iter().enumerate() {
            if Some(i) == fail_at {
                t.respond(503, "unavailable");
                break;
            }
            t.respond(200, &one_rule_or_object(c, item));
        }
        ScmClient::new(Box::new(t), authenticator(&FakeClock::new()))
    }

    /// A listing with one item named `name`. The post rulebase marks its
    /// item, so the two rule listings differ as they do for a folder that
    /// honors `position`.
    fn one_rule_or_object(c: &Collection, name: &str) -> String {
        let item = match rulebase(c) {
            Some("post") => json!({"name": name, "position": "post"}),
            _ => json!({"name": name}),
        };
        json!({"data": [item], "total": 1}).to_string()
    }

    /// Client that answers the pre rulebase and every other collection with
    /// `items`, and the post rulebase with the same items marked
    /// `position: post`.
    fn client_listing_both_rulebases(items: &[Value]) -> ScmClient {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.respond(200, &folder_listing(&[("Shared", "")]));
        for c in EXPORT_PATHS {
            let mut data = items.to_vec();
            if rulebase(c) == Some("post") {
                for item in &mut data {
                    let Value::Object(fields) = item else {
                        panic!("items must be objects");
                    };
                    fields.insert("position".to_string(), Value::from("post"));
                }
            }
            let total = data.len();
            t.respond(200, &json!({"data": data, "total": total}).to_string());
        }
        ScmClient::new(Box::new(t), authenticator(&FakeClock::new()))
    }

    fn names(dir: &Path, collection: &str) -> Vec<Value> {
        snapshot::read_collection(&dir.join("Shared"), collection)
            .unwrap()
            .into_iter()
            .map(|v| v["name"].clone())
            .collect()
    }

    /// Client that answers every collection with `items`, in the given order.
    fn client_listing(items: &[Value]) -> ScmClient {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.respond(200, &folder_listing(&[("Shared", "")]));
        for _ in EXPORT_PATHS {
            let total = items.len();
            t.respond(
                200,
                &json!({"data": (items.to_vec()), "total": total}).to_string(),
            );
        }
        ScmClient::new(Box::new(t), authenticator(&FakeClock::new()))
    }

    /// Every file under `dir`, with its text, for the scans of the audit.
    fn audit_files(dir: &Path) -> Vec<(PathBuf, String)> {
        let mut found = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(at) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&at) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if let Ok(text) = std::fs::read_to_string(&path) {
                    found.push((path, text));
                }
            }
        }
        found
    }

    /// Security audit: a folder listing that holds an object scoped to a
    /// device (a `device` field with the firewall's serial number, which a
    /// folder lists when it shows config of a device below it, or which a
    /// tenant answers oddly) must not put that serial into a snapshot file.
    /// The export keeps every item of a folder listing as it is, and only
    /// the import client refuses an object with a `device` key.
    #[test]
    fn audit_a_device_scoped_item_in_a_folder_listing_never_reaches_the_snapshot() {
        let base = scratch("audit-device-item");
        let serial = "007951000123456";
        let items = [
            json!({"id": "id-1", "name": "web-01", "folder": "Shared"}),
            json!({"id": "id-2", "name": "fw-local", "device": serial}),
        ];
        let out = base.join("snap");
        let _ = export(&mut client_listing(&items), "0", &out, &[]);
        let leaked: Vec<String> = audit_files(&out)
            .into_iter()
            .filter(|(_, text)| text.contains(serial))
            .map(|(path, _)| path.display().to_string())
            .collect();
        assert!(
            leaked.is_empty(),
            "the serial number of a device reached {} file(s), the first {:?}",
            leaked.len(),
            leaked.first()
        );
    }

    #[test]
    fn a_device_scoped_item_is_counted_in_a_warning_that_does_not_name_it() {
        let serial = "007951000123456";
        let items = [
            json!({"id": "id-1", "name": "web-01", "folder": "Shared"}),
            json!({"id": "id-2", "name": serial, "device": serial}),
        ];
        let pulled = pull(
            &mut client_listing(&items),
            "0",
            &[],
            &DEFAULT,
            Purpose::Export { previous: None },
        )
        .unwrap();
        let tags = pulled
            .warnings
            .iter()
            .find(|w| w.contains("Shared/tags:"))
            .expect("a warning for the tags of Shared");
        assert!(tags.contains("1 object(s) scoped to a device"), "{tags}");
        assert!(pulled.warnings.iter().all(|w| !w.contains(serial)));
        let (_, _, held) = pulled
            .files
            .iter()
            .find(|(d, c, _)| d == "Shared" && *c == "tags")
            .unwrap();
        assert_eq!(held.len(), 1);
    }

    /// Security audit: when a swap fails after the old directory was moved
    /// aside, the error tells the user that the kept entries (a `.git`
    /// directory, notes) are in `<out>.old-<pid>`. A later export whose
    /// process gets the same pid removes that directory without a word
    /// (`replace_dir` starts with `let _ = remove_dir_all(&backup)`), so
    /// what the user was told to recover is lost.
    #[test]
    fn audit_a_backup_directory_left_by_an_earlier_run_is_never_removed() {
        let base = scratch("audit-old-backup");
        let out = base.join("snap");
        export(&mut client_with("old", None), "0", &out, &[]).unwrap();
        let parked = sibling(&out, "old").unwrap();
        std::fs::create_dir_all(parked.join(".git")).unwrap();
        std::fs::write(parked.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(parked.join("notes.txt"), "kept from the failed run").unwrap();

        let _ = export(&mut client_with("new", None), "0", &out, &[]);

        assert!(
            parked.join("notes.txt").is_file() && parked.join(".git").join("HEAD").is_file(),
            "the entries an earlier failed swap left in {} were removed",
            parked.display()
        );
    }

    #[test]
    fn a_backup_with_entries_stops_the_export_before_the_token_request() {
        let base = scratch("old-backup-refused");
        let out = base.join("snap");
        let parked = sibling(&out, "old").unwrap();
        std::fs::create_dir_all(&parked).unwrap();
        std::fs::write(parked.join("notes.txt"), "kept").unwrap();
        let mut connected = false;
        let err = run_with(&out, "0", &[], &DEFAULT, || {
            connected = true;
            Ok(client_with("new", None))
        })
        .unwrap_err();
        assert!(!connected);
        let text = format!("{err:#}");
        assert!(text.contains("is there and not empty"), "{text}");
        assert!(!out.exists());
        std::fs::remove_file(parked.join("notes.txt")).unwrap();
        export(&mut client_with("new", None), "0", &out, &[]).unwrap();
    }

    #[test]
    fn export_canonicalizes_so_server_order_and_ids_do_not_change_the_files() {
        let base = scratch("canonical");
        let first = [
            json!({"id": "id-1", "name": "web-01", "folder": "Shared"}),
            json!({"id": "id-2", "name": "db-01", "folder": "Shared"}),
            json!({"id": "id-3", "name": "app-01", "folder": "All"}),
        ];
        let second = [
            json!({"id": "id-9", "name": "app-01", "folder": "All"}),
            json!({"id": "id-8", "name": "web-01", "folder": "Shared"}),
            json!({"id": "id-7", "name": "db-01", "folder": "Shared"}),
        ];
        export(&mut client_listing(&first), "0", &base.join("a"), &[]).unwrap();
        export(&mut client_listing(&second), "0", &base.join("b"), &[]).unwrap();

        for c in EXPORT_PATHS.iter().filter(|c| !c.ordered) {
            let file = format!("Shared/{}.yaml", c.name);
            let a = std::fs::read_to_string(base.join("a").join(&file)).unwrap();
            let b = std::fs::read_to_string(base.join("b").join(&file)).unwrap();
            assert_eq!(a, b, "{file}");
            assert_eq!(
                a,
                "- folder: All\n  name: app-01\n- folder: Shared\n  name: db-01\n\
                 - folder: Shared\n  name: web-01\n",
                "{file}"
            );
        }
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn export_returns_the_ids_it_stripped_and_writes_none_of_them() {
        use crate::snapshot::{IdLookup, ObjectKey};
        let base = scratch("ids");
        let listed = [
            json!({"id": "id-web", "name": "web-01", "folder": "Shared"}),
            json!({"id": "id-all", "override_id": "id-over", "name": "web-01", "folder": "All"}),
            json!({"name": "predefined", "folder": "All", "snippet": "predefined-snippet"}),
        ];
        let ids = export(&mut client_listing_both_rulebases(&listed), "0", &base, &[]).unwrap();

        let key = |name: &str, folder: &str, snippet: Option<&str>| ObjectKey {
            name: Some(name.to_string()),
            folder: folder.to_string(),
            snippet: snippet.map(str::to_string),
        };
        for c in EXPORT_PATHS {
            assert_eq!(
                ids.get(c.name, &key("web-01", "Shared", None)),
                IdLookup::Known("id-web"),
                "{}",
                c.name
            );
            assert_eq!(
                ids.get(c.name, &key("web-01", "All", None)),
                IdLookup::Known("id-all")
            );
            assert_eq!(
                ids.get(
                    c.name,
                    &key("predefined", "All", Some("predefined-snippet"))
                ),
                IdLookup::Unknown
            );
            let text =
                std::fs::read_to_string(base.join(format!("Shared/{}.yaml", c.name))).unwrap();
            assert!(!text.contains("id"), "{}: {text}", c.name);
        }
        assert_eq!(ids.len(), 2 * EXPORT_PATHS.len());
        assert_eq!(ids.ambiguous(), 0);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn export_sorts_the_set_arrays_of_rules_and_no_array_of_other_collections() {
        let base = scratch("sets");
        let one = [json!({
            "id": "id-1", "name": "r", "folder": "Shared",
            "source": ["web", "app"], "source_hip": ["z", "a"], "static": ["m2", "m1"]
        })];
        let other = [json!({
            "id": "id-2", "name": "r", "folder": "Shared",
            "source": ["app", "web"], "source_hip": ["z", "a"], "static": ["m2", "m1"]
        })];
        export(
            &mut client_listing_both_rulebases(&one),
            "0",
            &base.join("a"),
            &[],
        )
        .unwrap();
        export(
            &mut client_listing_both_rulebases(&other),
            "0",
            &base.join("b"),
            &[],
        )
        .unwrap();
        for c in EXPORT_PATHS {
            let read = |snap: &str| {
                std::fs::read_to_string(base.join(snap).join(format!("Shared/{}.yaml", c.name)))
                    .unwrap()
            };
            let sorted = c.sets.contains(&"source");
            let source = if sorted {
                "  source:\n    - app\n    - web\n"
            } else {
                "  source:\n    - web\n    - app\n"
            };
            assert_eq!(
                read("a"),
                format!(
                    "- folder: Shared\n  name: r\n{source}  source_hip:\n    - z\n    - a\n  \
                     static:\n    - m2\n    - m1\n"
                ),
                "{}",
                c.name
            );
            assert_eq!(read("a") == read("b"), sorted, "{}", c.name);
        }
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn the_id_warning_appears_only_when_an_id_is_ambiguous() {
        assert_eq!(id_warning(0), None);
        assert!(id_warning(1).unwrap().contains("1 object(s)"));
        assert!(id_warning(2).unwrap().contains("2 object(s)"));
    }

    #[test]
    fn export_keeps_the_server_order_of_the_rulebases_and_records_it() {
        let base = scratch("rule-order");
        let listed = [
            json!({"id": "id-1", "name": "web-01", "folder": "Shared"}),
            json!({"id": "id-2", "name": "db-01", "folder": "Shared"}),
            json!({"id": "id-3", "name": "app-01", "folder": "All"}),
        ];
        let same_order_new_ids = [
            json!({"id": "id-7", "name": "web-01", "folder": "Shared"}),
            json!({"id": "id-8", "name": "db-01", "folder": "Shared"}),
            json!({"id": "id-9", "name": "app-01", "folder": "All"}),
        ];
        let mut moved = listed.clone();
        moved.swap(0, 1);
        let export_to = |items: &[Value], out: &Path| {
            export(&mut client_listing_both_rulebases(items), "0", out, &[]).unwrap();
        };
        export_to(&listed, &base.join("a"));
        export_to(&same_order_new_ids, &base.join("again"));
        export_to(&moved, &base.join("moved"));

        let read = |snap: &str, c: &str| {
            std::fs::read_to_string(base.join(snap).join(format!("Shared/{c}.yaml"))).unwrap()
        };
        let ordered: Vec<&str> = rule_collections().iter().map(|c| c.name).collect();
        assert_eq!(ordered.len(), 20);
        for c in ordered.iter().copied() {
            assert_eq!(
                read("a", c),
                "- folder: Shared\n  name: web-01\n- folder: Shared\n  name: db-01\n\
                 - folder: All\n  name: app-01\n",
                "{c}"
            );
            assert_eq!(read("again", c), read("a", c), "{c}");
            assert_eq!(
                read("moved", c),
                "- folder: Shared\n  name: db-01\n- folder: Shared\n  name: web-01\n\
                 - folder: All\n  name: app-01\n",
                "{c}"
            );
        }
        let manifest = snapshot::read_manifest(&base.join("a")).unwrap();
        let recorded: Vec<&str> = client::default_collections()
            .filter(|c| c.ordered)
            .map(|c| c.name)
            .collect();
        assert_eq!(manifest.ordered_collections[..20], ordered);
        assert_eq!(manifest.ordered_collections, recorded);
        let every: Vec<&str> = client::default_collections().map(|c| c.name).collect();
        assert_eq!(manifest.collections, every);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn failed_reexport_leaves_previous_snapshot_unchanged() {
        let base = scratch("failed-reexport");
        let out = base.join("snap");
        export(&mut client_with("old", None), "0", &out, &[]).unwrap();

        assert!(export(&mut client_with("new", Some(1)), "0", &out, &[]).is_err());

        for c in EXPORT_PATHS {
            assert_eq!(names(&out, c.name), [json!("old")], "{}", c.name);
        }
        assert!(snapshot::read_manifest(&out).is_ok());
        let leftovers: Vec<_> = std::fs::read_dir(&base).unwrap().collect();
        assert_eq!(leftovers.len(), 1, "staging dir left behind");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn non_object_item_fails_the_export_and_keeps_the_previous_snapshot() {
        let base = scratch("non-object-item");
        let out = base.join("snap");
        export(&mut client_with("old", None), "0", &out, &[]).unwrap();

        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.respond(200, &folder_listing(&[("Shared", "")]));
        for _ in EXPORT_PATHS {
            t.respond(200, r#"{"data": [{"name": "new"}, "stray"], "total": 2}"#);
        }
        let mut client = ScmClient::new(Box::new(t), authenticator(&FakeClock::new()));
        let err = export(&mut client, "0", &out, &[]).unwrap_err();

        assert!(format!("{err:#}").contains("item 1 "), "{err:#}");
        for c in EXPORT_PATHS {
            assert_eq!(names(&out, c.name), [json!("old")], "{}", c.name);
        }
        let leftovers: Vec<_> = std::fs::read_dir(&base).unwrap().collect();
        assert_eq!(leftovers.len(), 1, "staging dir left behind");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn successful_reexport_replaces_stale_files() {
        let base = scratch("reexport-stale");
        let out = base.join("snap");
        export(&mut client_with("old", None), "0", &out, &[]).unwrap();
        std::fs::write(out.join("Shared/retired.yaml"), "[]\n").unwrap();
        std::fs::write(out.join("Shared/tags.json"), "[]\n").unwrap();

        export(&mut client_with("new", None), "0", &out, &[]).unwrap();

        assert_eq!(names(&out, "addresses"), [json!("new")]);
        assert!(!out.join("Shared/retired.yaml").exists());
        assert!(!out.join("Shared/tags.json").exists());
        let leftovers: Vec<_> = std::fs::read_dir(&base).unwrap().collect();
        assert_eq!(leftovers.len(), 1, "staging or backup dir left behind");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn reexport_keeps_entries_the_snapshot_does_not_own() {
        let base = scratch("reexport-keeps-extras");
        let out = base.join("snap");
        export(&mut client_with("old", None), "0", &out, &[]).unwrap();
        std::fs::create_dir_all(out.join(".git/objects")).unwrap();
        std::fs::write(out.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(out.join(".gitignore"), "*.tmp\n").unwrap();
        std::fs::write(out.join("NOTES.md"), "mine\n").unwrap();
        std::fs::create_dir_all(out.join("scripts")).unwrap();
        std::fs::write(out.join("scripts/run.sh"), "true\n").unwrap();

        export(&mut client_with("new", None), "0", &out, &[]).unwrap();

        assert_eq!(names(&out, "addresses"), [json!("new")]);
        let read = |p: &str| std::fs::read_to_string(out.join(p)).unwrap();
        assert_eq!(read(".git/HEAD"), "ref: refs/heads/main\n");
        assert!(out.join(".git/objects").is_dir());
        assert_eq!(read(".gitignore"), "*.tmp\n");
        assert_eq!(read("NOTES.md"), "mine\n");
        assert_eq!(read("scripts/run.sh"), "true\n");
        let leftovers: Vec<_> = std::fs::read_dir(&base).unwrap().collect();
        assert_eq!(leftovers.len(), 1, "staging or backup dir left behind");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn reexport_keeps_extras_next_to_an_old_json_snapshot() {
        let out = scratch("replace-old-json-extras");
        std::fs::create_dir_all(out.join("Shared")).unwrap();
        std::fs::write(out.join("manifest.json"), OLD_JSON_MANIFEST).unwrap();
        std::fs::write(out.join("Shared/tags.json"), "[]\n").unwrap();
        std::fs::write(out.join("NOTES.md"), "mine\n").unwrap();

        export(&mut client_with("new", None), "0", &out, &[]).unwrap();

        assert_eq!(
            std::fs::read_to_string(out.join("NOTES.md")).unwrap(),
            "mine\n"
        );
        assert!(!out.join("manifest.json").exists());
        assert!(!out.join("Shared/tags.json").exists());
        std::fs::remove_dir_all(&out).unwrap();
    }

    #[test]
    fn refuses_to_replace_an_entry_the_old_manifest_does_not_list() {
        let base = scratch("reexport-collision");
        let out = base.join("snap");
        std::fs::create_dir_all(out.join("Shared")).unwrap();
        std::fs::write(out.join("Shared/mine.txt"), "mine").unwrap();
        std::fs::write(
            out.join("manifest.yaml"),
            "exported_at: \"2026-12-04T00:00:00Z\"\nfolders:\n  - Other\n\
             tool_version: \"0.1.0\"\ntsg_id: \"0\"\n",
        )
        .unwrap();

        let err = export(&mut client_with("new", None), "0", &out, &[]).unwrap_err();

        let text = format!("{err:#}");
        assert!(text.contains("not listed in its manifest"), "{text}");
        assert!(text.contains("Shared"), "{text}");
        assert_eq!(
            std::fs::read_to_string(out.join("Shared/mine.txt")).unwrap(),
            "mine"
        );
        let leftovers: Vec<_> = std::fs::read_dir(&base).unwrap().collect();
        assert_eq!(leftovers.len(), 1, "staging dir left behind");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn refuses_to_replace_a_directory_that_is_not_a_snapshot() {
        let base = scratch("not-a-snapshot");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("keep.txt"), "mine").unwrap();

        let err = export(&mut client_with("new", None), "0", &base, &[]).unwrap_err();

        assert!(err.to_string().contains("not a snapshot"), "{err}");
        assert_eq!(
            std::fs::read_to_string(base.join("keep.txt")).unwrap(),
            "mine"
        );
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// The staging directory is created before the first request, so a
    /// parent directory that cannot be written to ends the export at once.
    #[cfg(unix)]
    #[test]
    fn an_out_whose_parent_is_read_only_fails_before_any_request() {
        use std::os::unix::fs::PermissionsExt;
        let base = scratch("read-only-parent");
        let out = base.join("snap");
        export(&mut client_with("old", None), "0", &out, &[]).unwrap();
        let mode = |m: u32| {
            std::fs::set_permissions(&base, std::fs::Permissions::from_mode(m)).unwrap();
        };
        mode(0o555);
        if std::fs::write(base.join("probe"), "").is_ok() {
            // Running as root: the mode does not stop a write.
            mode(0o755);
            return;
        }
        let (mut client, t) = client_for(
            &folder_listing(&[("Shared", "")]),
            full_answers(&["Shared"]),
        );

        let err = export(&mut client, "0", &out, &[]).unwrap_err();
        mode(0o755);

        assert!(format!("{err:#}").contains("must be writable"), "{err:#}");
        assert_eq!(t.all_requests().len(), 0);
        assert_eq!(names(&out, "addresses"), [json!("old")]);
        assert_eq!(top_level(&base), ["snap"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_read_only_parent_is_reported_before_any_connection_is_made() {
        use std::os::unix::fs::PermissionsExt;
        let base = scratch("read-only-parent-run");
        let out = base.join("snap");
        std::fs::create_dir_all(&*base).unwrap();
        let mode = |m: u32| {
            std::fs::set_permissions(&base, std::fs::Permissions::from_mode(m)).unwrap();
        };
        mode(0o555);
        if std::fs::write(base.join("probe"), "").is_ok() {
            mode(0o755);
            return;
        }
        let mut connected = false;

        let err = run_with(&out, "0", &[], &DEFAULT, || {
            connected = true;
            Ok(client_with("new", None))
        })
        .unwrap_err();
        mode(0o755);

        assert!(!connected, "{err:#}");
        assert!(format!("{err:#}").contains("must be writable"), "{err:#}");
    }

    #[cfg(unix)]
    #[test]
    fn the_staging_directory_is_private_before_the_tenant_is_read() {
        use std::os::unix::fs::PermissionsExt;
        let base = scratch("staging-mode");
        let out = base.join("snap");
        export(&mut client_with("old", None), "0", &out, &[]).unwrap();
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o700)).unwrap();
        let staging = sibling(&out.canonicalize().unwrap(), "partial").unwrap();
        let mut seen = None;

        run_with(&out, "0", &[], &DEFAULT, || {
            seen = std::fs::metadata(&staging)
                .ok()
                .map(|m| m.permissions().mode() & 0o7777);
            Ok(client_with("new", None))
        })
        .unwrap();

        assert_eq!(seen, Some(0o700), "mode of the staging directory");
        let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o700, "{mode:o}");
        assert_eq!(names(&out, "addresses"), [json!("new")]);
    }

    #[cfg(unix)]
    #[test]
    fn a_new_snapshot_directory_gets_the_default_mode() {
        use std::os::unix::fs::PermissionsExt;
        let base = scratch("new-out-mode");
        std::fs::create_dir_all(&*base).unwrap();
        std::fs::create_dir(base.join("plain")).unwrap();
        let expected = std::fs::metadata(base.join("plain"))
            .unwrap()
            .permissions()
            .mode();

        export(&mut client_with("new", None), "0", &base.join("snap"), &[]).unwrap();

        let mode = std::fs::metadata(base.join("snap"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode, expected, "{mode:o}");
    }

    #[test]
    fn a_failed_export_to_a_new_nested_out_leaves_no_directory() {
        let base = scratch("nested-out-fails");
        std::fs::create_dir_all(&*base).unwrap();
        let out = base.join("a/b/snap");

        assert!(export(&mut client_with("x", Some(2)), "0", &out, &[]).is_err());
        assert_eq!(top_level(&base), [] as [&str; 0]);

        let mut connected = false;
        let err = run_with(&out, "0", &[], &DEFAULT, || {
            connected = true;
            crate::error::bail!("no connection")
        })
        .unwrap_err();
        assert!(connected, "{err:#}");
        assert_eq!(top_level(&base), [] as [&str; 0]);

        export(&mut client_with("x", None), "0", &out, &[]).unwrap();
        assert_eq!(top_level(&base.join("a/b")), ["snap"]);
    }

    /// Another user of a shared directory can put a link where the staging
    /// directory goes. When it cannot be removed, nothing may be written
    /// through it.
    #[cfg(unix)]
    #[test]
    fn a_staging_path_that_cannot_be_cleared_ends_the_export() {
        use std::os::unix::fs::PermissionsExt;
        let base = scratch("staging-link");
        let shared = base.join("shared");
        let theirs = base.join("theirs");
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::create_dir_all(&theirs).unwrap();
        let out = shared.join("snap");
        let staging = sibling(&out, "partial").unwrap();
        std::os::unix::fs::symlink(&theirs, &staging).unwrap();
        let mode = |m: u32| {
            std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(m)).unwrap();
        };
        mode(0o555);
        if std::fs::write(shared.join("probe"), "").is_ok() {
            mode(0o755);
            return;
        }
        let (mut client, t) = client_for(
            &folder_listing(&[("Shared", "")]),
            full_answers(&["Shared"]),
        );

        let result = export(&mut client, "0", &out, &[]);
        mode(0o755);

        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("remove the stale staging entry"), "{error}");
        assert_eq!(t.all_requests().len(), 0);
        assert_eq!(top_level(&theirs), [] as [&str; 0]);
        assert!(staging.symlink_metadata().unwrap().file_type().is_symlink());
    }

    /// The creation step alone refuses a path that already holds something,
    /// so it never writes into a directory or through a link it did not make.
    #[test]
    fn the_staging_directory_is_never_made_over_an_existing_entry() {
        let base = scratch("staging-exists");
        let theirs = base.join("theirs");
        std::fs::create_dir_all(&theirs).unwrap();
        assert!(make_staging_dir(&theirs, false).is_err());
        assert!(make_staging_dir(&theirs, true).is_err());
        #[cfg(unix)]
        {
            let link = base.join("link");
            std::os::unix::fs::symlink(&theirs, &link).unwrap();
            assert!(make_staging_dir(&link, true).is_err());
            assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        }
        assert_eq!(top_level(&theirs), [] as [&str; 0]);
        make_staging_dir(&base.join("fresh"), true).unwrap();
        assert!(base.join("fresh").is_dir());
    }

    /// The first check sees an empty directory and finds no snapshot to
    /// read a keep list from. What appears in it while the tenant is read
    /// is not the export's to delete.
    #[test]
    fn a_file_added_to_an_empty_out_during_the_export_is_kept() {
        let base = scratch("empty-out-race");
        let out = base.join("snap");
        std::fs::create_dir_all(&out).unwrap();

        run_with(&out, "0", &[], &DEFAULT, || {
            std::fs::write(out.join("notes.txt"), "mine").unwrap();
            std::fs::create_dir(out.join(".git")).unwrap();
            std::fs::write(out.join(".git/HEAD"), "ref").unwrap();
            Ok(client_with("new", None))
        })
        .unwrap();

        assert_eq!(names(&out, "addresses"), [json!("new")]);
        assert_eq!(
            std::fs::read_to_string(out.join("notes.txt")).unwrap(),
            "mine"
        );
        assert_eq!(
            std::fs::read_to_string(out.join(".git/HEAD")).unwrap(),
            "ref"
        );
    }

    /// An entry that appears under a name the new snapshot writes is not
    /// replaced: the export fails and the directory stays as it is.
    #[test]
    fn an_entry_added_to_an_empty_out_under_a_snapshot_name_ends_the_export() {
        let base = scratch("empty-out-clash");
        let out = base.join("snap");
        std::fs::create_dir_all(&out).unwrap();

        let result = run_with(&out, "0", &[], &DEFAULT, || {
            std::fs::write(out.join("manifest.yaml"), "theirs").unwrap();
            Ok(client_with("new", None))
        });

        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("`manifest.yaml`"), "{error}");
        assert_eq!(
            std::fs::read_to_string(out.join("manifest.yaml")).unwrap(),
            "theirs"
        );
        assert_eq!(top_level(&base), ["snap"]);
    }

    /// A stale staging directory of an earlier run with the same pid is
    /// replaced, and a link in its place is removed, never followed.
    #[cfg(unix)]
    #[test]
    fn a_stale_staging_entry_is_removed_and_never_written_through() {
        let base = scratch("staging-stale");
        let theirs = base.join("theirs");
        std::fs::create_dir_all(&theirs).unwrap();
        let out = base.join("snap");
        std::os::unix::fs::symlink(&theirs, sibling(&out, "partial").unwrap()).unwrap();

        export(&mut client_with("new", None), "0", &out, &[]).unwrap();

        assert_eq!(top_level(&theirs), [] as [&str; 0]);
        assert!(out.symlink_metadata().unwrap().file_type().is_dir());
        assert_eq!(top_level(&base), ["snap", "theirs"]);
    }

    /// A list response wraps an item in an object and an array, and a
    /// collection file wraps it in a sequence only, so the deepest item the
    /// response parser accepts is within the limit of the snapshot reader.
    #[test]
    fn the_deepest_item_a_response_can_hold_is_read_back_from_the_snapshot() {
        let body = |depth: usize| {
            format!(
                r#"{{"data":[{{"name":"x","deep":{}{}}}],"total":1}}"#,
                "[".repeat(depth),
                "]".repeat(depth)
            )
        };
        let deepest = crate::json::MAX_DEPTH - 3;
        assert!(crate::json::parse(&body(deepest)).is_ok());
        assert!(crate::json::parse(&body(deepest + 1)).is_err());
        let mut answers = full_answers(&["Shared"]);
        answers[0] = (200, body(deepest));
        let (mut client, _) = client_for(&folder_listing(&[("Shared", "")]), answers);
        let out = scratch("deep-item");

        export(&mut client, "0", &out, &[]).unwrap();

        let items = snapshot::read_collection(&out.join("Shared"), "addresses").unwrap();
        assert_eq!(items[0]["name"], json!("x"));
        let mut value = &items[0]["deep"];
        let mut depth = 0;
        while let Value::Array(inner) = value {
            depth += 1;
            match inner.first() {
                Some(next) => value = next,
                None => break,
            }
        }
        assert_eq!(depth, deepest);
    }

    /// A file where the old directory would be parked makes the first
    /// rename of the swap fail.
    #[cfg(unix)]
    #[test]
    fn a_failed_swap_removes_the_staging_directory_and_keeps_the_snapshot() {
        let base = scratch("failed-swap");
        let out = base.join("snap");
        export(&mut client_with("old", None), "0", &out, &[]).unwrap();
        let parked = sibling(&out, "old").unwrap();
        std::fs::write(&parked, "in the way").unwrap();

        let err = export(&mut client_with("new", None), "0", &out, &[]).unwrap_err();

        assert!(
            format!("{err:#}").contains("the previous snapshot is unchanged"),
            "{err:#}"
        );
        assert_eq!(names(&out, "addresses"), [json!("old")]);
        assert_eq!(
            top_level(&base),
            [
                "snap".to_string(),
                parked.file_name().unwrap().to_string_lossy().into_owned()
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn reexport_keeps_the_permissions_of_the_snapshot_directory() {
        use std::os::unix::fs::PermissionsExt;
        let base = scratch("keeps-mode");
        let out = base.join("snap");
        export(&mut client_with("old", None), "0", &out, &[]).unwrap();
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o750)).unwrap();
        std::fs::write(out.join("notes.txt"), "mine").unwrap();

        export(&mut client_with("new", None), "0", &out, &[]).unwrap();

        let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o750, "{mode:o}");
        assert_eq!(names(&out, "addresses"), [json!("new")]);
        assert_eq!(
            std::fs::read_to_string(out.join("notes.txt")).unwrap(),
            "mine"
        );
    }

    #[cfg(unix)]
    #[test]
    fn reexport_into_a_read_only_snapshot_directory_is_refused_before_the_swap() {
        use std::os::unix::fs::PermissionsExt;
        let base = scratch("read-only-out");
        let out = base.join("snap");
        export(&mut client_with("old", None), "0", &out, &[]).unwrap();
        std::fs::write(out.join("notes.txt"), "mine").unwrap();
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o555)).unwrap();

        let mut client = client_with("new", None);
        let result = export(&mut client, "0", &out, &[]);
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o755)).unwrap();

        let err = result.unwrap_err().to_string();
        assert!(err.contains("is not writable by its owner"), "{err}");
        assert!(err.contains("the previous snapshot is unchanged"), "{err}");
        assert_eq!(names(&out, "addresses"), [json!("old")]);
        assert!(out.join("notes.txt").is_file());
        let left: Vec<_> = std::fs::read_dir(&base)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, ["snap"]);
    }

    #[test]
    fn export_into_an_existing_empty_directory_succeeds() {
        let out = scratch("empty-out");
        std::fs::create_dir_all(&out).unwrap();

        export(&mut client_with("new", None), "0", &out, &[]).unwrap();

        assert!(out.join("manifest.yaml").is_file());
        assert_eq!(names(&out, "addresses"), [json!("new")]);
        std::fs::remove_dir_all(&out).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn reexport_through_a_symlink_updates_the_directory_it_points_at() {
        let base = scratch("symlinked-out");
        let real = base.join("real");
        let link = base.join("link");
        export(&mut client_with("old", None), "0", &real, &[]).unwrap();
        std::fs::create_dir_all(real.join(".git")).unwrap();
        std::fs::write(real.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::os::unix::fs::symlink("real", &link).unwrap();

        export(&mut client_with("new", None), "0", &link, &[]).unwrap();

        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert!(real.symlink_metadata().unwrap().file_type().is_dir());
        assert_eq!(names(&real, "addresses"), [json!("new")]);
        assert_eq!(
            std::fs::read_to_string(real.join(".git/HEAD")).unwrap(),
            "ref: refs/heads/main\n"
        );
        let mut entries: Vec<_> = std::fs::read_dir(&base)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        entries.sort();
        assert_eq!(entries, ["link", "real"]);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn refuses_an_out_that_is_a_dangling_symlink() {
        let base = scratch("dangling-out");
        std::fs::create_dir_all(&base).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink("missing", &link).unwrap();

        let err = export(&mut client_with("new", None), "0", &link, &[]).unwrap_err();

        assert!(err.to_string().contains("symbolic link"), "{err}");
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert!(!base.join("missing").exists());
        let leftovers: Vec<_> = std::fs::read_dir(&base).unwrap().collect();
        assert_eq!(leftovers.len(), 1, "staging dir left behind");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn refuses_a_manifest_that_claims_a_dot_entry_or_a_manifest_file_as_a_folder() {
        for (i, claimed) in [".git", ".gitignore", "manifest.yaml", "manifest.json"]
            .iter()
            .enumerate()
        {
            let out = scratch(&format!("claimed-{i}"));
            export(&mut client_with("old", None), "0", &out, &[]).unwrap();
            std::fs::create_dir_all(out.join(".git")).unwrap();
            std::fs::write(out.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::write(out.join(".gitignore"), "*.tmp\n").unwrap();
            let manifest = std::fs::read_to_string(out.join("manifest.yaml")).unwrap();
            let edited = manifest.replace(
                "    name: Shared\n",
                &format!("    name: Shared\n  - dir: {claimed}\n    name: claimed\n"),
            );
            assert_ne!(edited, manifest);
            std::fs::write(out.join("manifest.yaml"), &edited).unwrap();

            let err = export(&mut client_with("new", None), "0", &out, &[]).unwrap_err();

            let text = format!("{err:#}");
            assert!(text.contains("refusing to replace it"), "{claimed}: {text}");
            assert!(out.join(".git/HEAD").is_file(), "{claimed}");
            assert!(out.join(".gitignore").is_file(), "{claimed}");
            assert_eq!(names(&out, "addresses"), [json!("old")], "{claimed}");
            std::fs::remove_dir_all(&out).unwrap();
        }
    }

    #[test]
    fn reexport_keeps_a_file_that_has_the_name_of_a_listed_folder() {
        let out = scratch("listed-name-is-a-file");
        export(&mut client_with("old", None), "0", &out, &[]).unwrap();
        let manifest = std::fs::read_to_string(out.join("manifest.yaml")).unwrap();
        let edited = manifest.replace("    name: Shared\n", "    name: Shared\n  - notes\n");
        assert_ne!(edited, manifest);
        std::fs::write(out.join("manifest.yaml"), edited).unwrap();
        std::fs::write(out.join("notes"), "mine\n").unwrap();

        export(&mut client_with("new", None), "0", &out, &[]).unwrap();

        assert_eq!(names(&out, "addresses"), [json!("new")]);
        assert_eq!(
            std::fs::read_to_string(out.join("notes")).unwrap(),
            "mine\n"
        );
        std::fs::remove_dir_all(&out).unwrap();
    }

    #[test]
    fn a_refused_out_is_reported_before_any_connection_is_made() {
        let base = scratch("refused-before-connect");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("keep.txt"), "mine").unwrap();
        let file = base.join("keep.txt");

        for out in [&*base, file.as_path()] {
            let mut connected = false;
            let err = run_with(out, "0", &[], &DEFAULT, || {
                connected = true;
                Ok(client_with("new", None))
            })
            .unwrap_err();
            assert!(!connected, "{}: {err}", out.display());
        }
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "mine");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_snapshot_of_another_tenant_is_refused_before_any_connection_is_made() {
        let out = scratch("other-tenant");
        export(&mut client_with("old", None), "1", &out, &[]).unwrap();
        let before = std::fs::read(out.join("Shared/tags.yaml")).unwrap();
        let manifest = std::fs::read(out.join("manifest.yaml")).unwrap();

        for only in [Vec::new(), strings(&["Shared"])] {
            let mut connected = false;
            let err = run_with(&out, "2\u{1b}", &only, &DEFAULT, || {
                connected = true;
                Ok(client_with("new", None))
            })
            .unwrap_err();
            assert!(!connected, "{err}");
            let text = err.to_string();
            assert!(text.contains("another tenant (tsg 1)"), "{text}");
            assert!(text.contains("is for tsg 2\\u{1b};"), "{text}");
            assert!(text.contains("another directory"), "{text}");
        }
        let (mut client, t) = client_for(&folder_listing(&[("Shared", "")]), Vec::new());
        assert!(export(&mut client, "2", &out, &[]).is_err());
        assert!(t.all_requests().is_empty(), "not even a token request");
        assert_eq!(std::fs::read(out.join("Shared/tags.yaml")).unwrap(), before);
        assert_eq!(std::fs::read(out.join("manifest.yaml")).unwrap(), manifest);
        std::fs::remove_dir_all(&out).unwrap();
    }

    #[test]
    fn a_json_snapshot_of_another_tenant_is_refused() {
        let out = scratch("other-tenant-json");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(
            out.join("manifest.json"),
            r#"{"tsg_id": "1", "exported_at": "x", "tool_version": "x", "folders": ["Shared"]}"#,
        )
        .unwrap();
        let err = export(&mut client_with("new", None), "2", &out, &[]).unwrap_err();
        assert!(err.to_string().contains("another tenant"), "{err}");
        assert!(out.join("manifest.json").is_file());
        std::fs::remove_dir_all(&out).unwrap();
    }

    #[test]
    fn narrowing_advice_does_not_suggest_naming_a_folder_the_tenant_no_longer_lists() {
        let known = strings(&["All", "Alpha"]);
        let text = narrowing_advice(&strings(&["Alpha"]), &known);
        assert_eq!(
            text,
            "export to another directory, or name every folder the snapshot should keep"
        );
        let text = narrowing_advice(&strings(&["Alpha", "Gone"]), &known);
        assert!(text.contains("no longer lists `Gone`"), "{text}");
        assert!(text.contains("without --folder"), "{text}");
        assert!(text.contains("another directory"), "{text}");
        assert!(!text.contains("name every folder"), "{text}");
        assert!(!text.contains("`Alpha`"), "{text}");
    }

    #[test]
    fn a_filtered_export_that_would_drop_a_folder_gone_from_the_tenant_says_so() {
        let base = scratch("filter-gone");
        let out = base.join("snap");
        let (mut full, _) = client_for(
            &folder_listing(&[("All", ""), ("Gone", "All")]),
            full_answers(&["All", "Gone"]),
        );
        export(&mut full, "0", &out, &[]).unwrap();
        let (mut client, _) = client_for(&folder_listing(&[("All", "")]), Vec::new());

        let err = export_exact(&mut client, "0", &out, &strings(&["All"])).unwrap_err();

        let text = format!("{err:#}");
        assert!(text.contains("also holds `Gone`"), "{text}");
        assert!(text.contains("the tenant no longer lists `Gone`"), "{text}");
        assert!(out.join("Gone").is_dir());
        std::fs::remove_dir_all(&base).unwrap();
    }

    const FOLDER_MISSING: &str = include_str!("../tests/fixtures/api/error-folder-missing.json");
    const FOLDER_PATTERN: &str = include_str!("../tests/fixtures/api/error-folder-pattern.json");

    fn one_item(name: &str) -> (u16, String) {
        (
            200,
            json!({"data": [{"name": name}], "total": 1}).to_string(),
        )
    }

    /// Client that answers the token request, then the folders listing, then
    /// `answers` in order, one per collection request.
    fn client_for(listing: &str, answers: Vec<(u16, String)>) -> (ScmClient, FakeTransport) {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.respond(200, listing);
        for (status, body) in answers {
            t.respond(status, &body);
        }
        let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        (client, t)
    }

    /// One item per collection for each of `folders`, named after the folder.
    fn full_answers(folders: &[&str]) -> Vec<(u16, String)> {
        folders
            .iter()
            .flat_map(|f| {
                EXPORT_PATHS
                    .iter()
                    .map(move |c| (200, one_rule_or_object(c, f)))
            })
            .collect()
    }

    /// The `folder` query value of every collection request, decoded, with
    /// repeats of the same folder collapsed. `Prisma Access` counts as
    /// `Shared`: some collections ask for that folder by its listed name.
    fn folders_requested(t: &FakeTransport) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for r in t.requests() {
            let Some(rest) = r.url.split("?folder=").nth(1) else {
                continue;
            };
            let raw = rest.split('&').next().unwrap();
            let name = raw
                .replace("%20", " ")
                .replace("%2F", "/")
                .replace("%2E", ".")
                .replace("Prisma Access", "Shared");
            if out.last() != Some(&name) {
                out.push(name);
            }
        }
        out
    }

    fn strings(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    /// The snippet directories of a snapshot: the ones its manifest lists
    /// (a snippet with no object has no directory on disk) and every
    /// entry that is in `snippets/`.
    fn snippet_dirs(out: &Path) -> Vec<String> {
        let mut names = top_level(&out.join("snippets"));
        if let Ok(m) = snapshot::read_manifest(out) {
            let exported = m.snippets.iter().flat_map(|s| &s.exported);
            names.extend(exported.map(|e| e.dir.clone()));
        }
        names.sort();
        names.dedup();
        names
    }

    /// True when the snapshot in `out` holds the collection `name` in the
    /// folder, snippet, or tenant directory `rel`: its file list names the
    /// file, or the manifest lists the collection there and the file list
    /// leaves the empty file out.
    fn holds(out: &Path, rel: &str, name: &str) -> bool {
        let m = snapshot::read_manifest(out).unwrap();
        let path = format!("{rel}/{name}.yaml");
        if m.files.iter().flatten().any(|f| *f == path) {
            return out.join(&path).is_file();
        }
        if let Some(api) = rel.strip_prefix("tenant/") {
            return m.tenant_entry(api).is_some_and(|e| e.holds(name));
        }
        if let Some(dir) = rel.strip_prefix("snippets/") {
            let s = m.snippets.as_ref().unwrap();
            return s.exported.iter().any(|e| e.dir == dir) && s.held().contains(&name);
        }
        let entry = m.folders.iter().find(|f| f.dir == rel).unwrap();
        m.may_hold(name)
            && !entry.unavailable.iter().any(|u| u == name)
            && client::collection_named(name).is_some_and(|(_, c)| c.serves(&entry.name))
    }

    /// Entry names directly under `dir`, sorted; empty when `dir` is absent.
    fn top_level(dir: &Path) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    const TREE: &[(&str, &str)] = &[
        ("leaf", "Mobile Users"),
        ("All", ""),
        ("Mobile Users", "All"),
        ("Alpha", "All"),
    ];

    #[test]
    fn every_discovered_folder_is_exported_parents_first() {
        let out = scratch("discover-all");
        let order = ["All", "Alpha", "Mobile Users", "leaf"];
        let (mut client, t) = client_for(&folder_listing(TREE), full_answers(&order));

        export(&mut client, "0", &out, &[]).unwrap();

        assert_eq!(folders_requested(&t), order);
        assert!(t.requests()[1]
            .url
            .ends_with("/config/setup/v1/folders?limit=200&offset=0"));
        let manifest = snapshot::read_manifest(&out).unwrap();
        let expected: Vec<FolderEntry> = order.iter().map(|f| FolderEntry::plain(f)).collect();
        assert_eq!(manifest.folders, expected);
        assert!(manifest.skipped_folders.is_empty());
        for folder in order {
            for c in EXPORT_PATHS {
                let items = snapshot::read_collection(&out.join(folder), c.name).unwrap();
                assert_eq!(items.len(), 1, "{folder}/{}", c.name);
                assert_eq!(items[0]["name"], folder, "{folder}/{}", c.name);
            }
        }
        std::fs::remove_dir_all(&out).unwrap();
    }

    #[test]
    fn devices_in_the_listing_are_not_exported() {
        let out = scratch("discover-devices");
        let listing = include_str!("../tests/fixtures/api/folders.json");
        let order = [
            "All",
            "example-cloud",
            "example-firewalls",
            "example-branch",
        ];
        let mut answers = full_answers(&order);
        answers.extend(snippet_pages(vec![page(Vec::new())]));
        let (mut client, t) = client_for(listing, answers);

        export(&mut client, "0", &out, &[]).unwrap();

        assert_eq!(folders_requested(&t), order);
        let last = t.requests().last().unwrap().url.clone();
        assert!(last.contains("?snippet=example-snippet&"), "{last}");
        assert!(!out.join("000000000000001").exists());
        std::fs::remove_dir_all(&out).unwrap();
    }

    #[test]
    fn the_folder_listed_as_prisma_access_is_requested_and_stored_as_shared() {
        let out = scratch("discover-shared");
        let listing = folder_listing(&[("All", ""), ("Prisma Access", "All")]);
        let (mut client, t) = client_for(&listing, full_answers(&["All", "Shared"]));

        export(&mut client, "0", &out, &[]).unwrap();

        assert_eq!(folders_requested(&t), ["All", "Shared"]);
        assert_eq!(
            top_level(&out),
            ["All", "Shared", "manifest.yaml", "tenant"]
        );
        let manifest = snapshot::read_manifest(&out).unwrap();
        assert_eq!(
            manifest.folders,
            [
                FolderEntry::plain("All"),
                FolderEntry {
                    listed_as: Some("Prisma Access".into()),
                    ..FolderEntry::plain("Shared")
                }
            ]
        );
        std::fs::remove_dir_all(&out).unwrap();
    }

    #[test]
    fn listing_order_does_not_change_the_snapshot() {
        let base = scratch("discover-determinism");
        let order = ["All", "Alpha", "Mobile Users", "leaf"];
        let mut reversed = TREE.to_vec();
        reversed.reverse();
        let (mut a, _) = client_for(&folder_listing(TREE), full_answers(&order));
        let (mut b, _) = client_for(&folder_listing(&reversed), full_answers(&order));
        export(&mut a, "0", &base.join("a"), &[]).unwrap();
        export(&mut b, "0", &base.join("b"), &[]).unwrap();

        let folders = |d: &str| snapshot::read_manifest(&base.join(d)).unwrap().folders;
        assert_eq!(folders("a"), folders("b"));
        for folder in order {
            for c in EXPORT_PATHS {
                let file = format!("{folder}/{}.yaml", c.name);
                assert_eq!(
                    std::fs::read(base.join("a").join(&file)).unwrap(),
                    std::fs::read(base.join("b").join(&file)).unwrap(),
                    "{file}"
                );
            }
        }
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn the_folder_filter_exports_only_the_named_folders_in_discovery_order() {
        let out = scratch("filter");
        let (mut client, t) = client_for(&folder_listing(TREE), full_answers(&["All", "leaf"]));

        export_exact(&mut client, "0", &out, &strings(&["leaf", "All", "leaf"])).unwrap();

        assert_eq!(folders_requested(&t), ["All", "leaf"]);
        assert_eq!(t.requests().len(), 2 + 2 * EXPORT_PATHS.len());
        assert_eq!(top_level(&out), ["All", "leaf", "manifest.yaml"]);
        let manifest = snapshot::read_manifest(&out).unwrap();
        assert_eq!(
            manifest.folders,
            [FolderEntry::plain("All"), FolderEntry::plain("leaf")]
        );
        assert_eq!(manifest.filter, ["All", "leaf"]);
        std::fs::remove_dir_all(&out).unwrap();
    }

    /// Item 31: a named folder brings the folders below it.
    mod children {
        use super::*;

        const DEEP: &[(&str, &str)] = &[
            ("All", ""),
            ("Cloud", "All"),
            ("AWS", "Cloud"),
            ("aws-east", "AWS"),
            ("GCP", "Cloud"),
            ("Other", "All"),
        ];

        fn filter_of(out: &Path) -> Vec<String> {
            snapshot::read_manifest(out).unwrap().filter
        }

        #[test]
        fn a_named_folder_brings_every_folder_below_it() {
            let out = scratch("children-default");
            let order = ["Cloud", "AWS", "aws-east", "GCP"];
            let (mut client, t) = client_for(&folder_listing(DEEP), full_answers(&order));

            export(&mut client, "0", &out, &strings(&["Cloud"])).unwrap();

            assert_eq!(folders_requested(&t), order);
            assert_eq!(filter_of(&out), order);
            let manifest = snapshot::read_manifest(&out).unwrap();
            let expected: Vec<FolderEntry> = order.iter().map(|f| FolderEntry::plain(f)).collect();
            assert_eq!(manifest.folders, expected);
            assert!(manifest.tenant.is_none());
            assert_eq!(
                top_level(&out),
                ["AWS", "Cloud", "GCP", "aws-east", "manifest.yaml"]
            );
            std::fs::remove_dir_all(&out).unwrap();
        }

        #[test]
        fn a_child_that_is_named_too_is_read_once() {
            let out = scratch("children-twice");
            let order = ["AWS", "aws-east", "Other"];
            let (mut client, t) = client_for(&folder_listing(DEEP), full_answers(&order));

            let named = strings(&["aws-east", "Other", "AWS"]);
            export(&mut client, "0", &out, &named).unwrap();

            assert_eq!(folders_requested(&t), order);
            assert_eq!(t.requests().len(), 2 + 3 * EXPORT_PATHS.len());
            assert_eq!(filter_of(&out), order);
            std::fs::remove_dir_all(&out).unwrap();
        }

        #[test]
        fn without_children_only_the_named_folder_is_exported() {
            let out = scratch("children-exact");
            let (mut client, t) = client_for(&folder_listing(DEEP), full_answers(&["Cloud"]));

            export_exact(&mut client, "0", &out, &strings(&["Cloud"])).unwrap();

            assert_eq!(folders_requested(&t), ["Cloud"]);
            assert_eq!(filter_of(&out), ["Cloud"]);
            assert_eq!(top_level(&out), ["Cloud", "manifest.yaml"]);
            std::fs::remove_dir_all(&out).unwrap();
        }

        #[test]
        fn the_listed_name_of_a_folder_brings_its_children_too() {
            let out = scratch("children-listed");
            let listing = folder_listing(&[
                ("All", ""),
                ("Prisma Access", "All"),
                ("Mobile Users", "Prisma Access"),
                ("ngfw", "All"),
            ]);
            let order = ["Shared", "Mobile Users"];
            let (mut client, t) = client_for(&listing, full_answers(&order));

            export(&mut client, "0", &out, &strings(&["Prisma Access"])).unwrap();

            assert_eq!(folders_requested(&t), order);
            assert_eq!(filter_of(&out), order);
            std::fs::remove_dir_all(&out).unwrap();
        }

        fn refusals() -> Vec<(u16, String)> {
            let refused = EXPORT_PATHS
                .iter()
                .map(|_| (400, FOLDER_MISSING.to_string()));
            refused.collect()
        }

        #[test]
        fn a_refused_child_that_was_not_named_is_skipped_with_a_record() {
            let out = scratch("children-refused");
            let mut answers = full_answers(&["Cloud"]);
            answers.extend(refusals());
            answers.extend(full_answers(&["aws-east", "GCP"]));
            let (mut client, t) = client_for(&folder_listing(DEEP), answers);
            client::queue_shaped(&t, "Cloud", None);
            client::queue_shaped(&t, "AWS", Some(FOLDER_MISSING));

            export(&mut client, "0", &out, &strings(&["Cloud"])).unwrap();

            let manifest = snapshot::read_manifest(&out).unwrap();
            assert_eq!(manifest.skipped_folders, ["AWS"]);
            let names: Vec<&str> = manifest.folders.iter().map(|f| f.name.as_str()).collect();
            assert_eq!(names, ["Cloud", "aws-east", "GCP"]);
            assert_eq!(manifest.filter, ["Cloud", "AWS", "aws-east", "GCP"]);
            assert!(!out.join("AWS").exists());
            std::fs::remove_dir_all(&out).unwrap();
        }

        #[test]
        fn a_refused_folder_that_was_named_is_an_error_also_below_another_named_one() {
            let base = scratch("children-refused-named");
            let out = base.join("snap");
            for named in [strings(&["Cloud", "AWS"]), strings(&["AWS"])] {
                let mut answers = match named.len() {
                    2 => full_answers(&["Cloud"]),
                    _ => Vec::new(),
                };
                answers.extend(refusals());
                let (mut client, t) = client_for(&folder_listing(DEEP), answers);
                if named.len() == 2 {
                    client::queue_shaped(&t, "Cloud", None);
                }
                client::queue_shaped(&t, "AWS", Some(FOLDER_MISSING));

                let err = export(&mut client, "0", &out, &named).unwrap_err();

                let text = format!("{err:#}");
                assert!(text.contains("`AWS` was named with --folder"), "{text}");
                assert!(top_level(&base).is_empty());
            }
            let listing = folder_listing(&[("All", ""), ("Prisma Access", "All")]);
            let (mut client, t) = client_for(&listing, refusals());
            client::queue_shaped(&t, "Shared", Some(FOLDER_MISSING));
            let err = export(&mut client, "0", &out, &strings(&["Prisma Access"])).unwrap_err();
            let text = format!("{err:#}");
            assert!(text.contains("`Shared` was named with --folder"), "{text}");
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn a_snapshot_of_the_named_folder_alone_is_widened_to_its_children() {
            let out = scratch("children-widen");
            let (mut a, _) = client_for(&folder_listing(DEEP), full_answers(&["Cloud"]));
            export_exact(&mut a, "0", &out, &strings(&["Cloud"])).unwrap();
            let order = ["Cloud", "AWS", "aws-east", "GCP"];
            let (mut b, _) = client_for(&folder_listing(DEEP), full_answers(&order));

            export(&mut b, "0", &out, &strings(&["Cloud"])).unwrap();

            assert_eq!(filter_of(&out), order);
            assert!(out.join("aws-east/tags.yaml").is_file());
            std::fs::remove_dir_all(&out).unwrap();
        }

        #[test]
        fn a_child_added_in_the_tenant_widens_the_snapshot() {
            let out = scratch("children-added");
            let before = &DEEP[..5];
            let order = ["Cloud", "AWS", "aws-east", "GCP"];
            let (mut a, _) = client_for(&folder_listing(before), full_answers(&order));
            export(&mut a, "0", &out, &strings(&["Cloud"])).unwrap();
            let mut after = before.to_vec();
            after.push(("Azure", "Cloud"));
            let order = ["Cloud", "AWS", "aws-east", "Azure", "GCP"];
            let (mut b, _) = client_for(&folder_listing(&after), full_answers(&order));

            export(&mut b, "0", &out, &strings(&["Cloud"])).unwrap();

            assert_eq!(filter_of(&out), order);
            assert!(out.join("Azure").is_dir());
            std::fs::remove_dir_all(&out).unwrap();
        }

        #[test]
        fn a_child_that_is_gone_from_the_tenant_is_dropped_from_the_snapshot() {
            let out = scratch("children-gone");
            let order = ["Cloud", "AWS", "aws-east", "GCP"];
            let (mut a, _) = client_for(&folder_listing(DEEP), full_answers(&order));
            export(&mut a, "0", &out, &strings(&["Cloud"])).unwrap();
            let after = [("All", ""), ("Cloud", "All"), ("AWS", "Cloud")];
            let left = ["Cloud", "AWS"];
            let (mut b, _) = client_for(&folder_listing(&after), full_answers(&left));

            export(&mut b, "0", &out, &strings(&["Cloud"])).unwrap();

            assert_eq!(filter_of(&out), left);
            assert_eq!(top_level(&out), ["AWS", "Cloud", "manifest.yaml"]);
            std::fs::remove_dir_all(&out).unwrap();
        }

        /// A folder that left the subtree and is still in the tenant can be
        /// named, so the export does not drop it on its own.
        #[test]
        fn a_child_that_moved_out_of_the_named_folder_is_not_dropped() {
            let base = scratch("children-moved");
            let out = base.join("snap");
            let order = ["Cloud", "AWS", "aws-east", "GCP"];
            let (mut a, _) = client_for(&folder_listing(DEEP), full_answers(&order));
            export(&mut a, "0", &out, &strings(&["Cloud"])).unwrap();
            let mut after = DEEP.to_vec();
            after[4] = ("GCP", "Other");
            after.truncate(5);
            after.push(("Other", "All"));
            let (mut b, t) = client_for(&folder_listing(&after), Vec::new());

            let err = export(&mut b, "0", &out, &strings(&["Cloud"])).unwrap_err();

            let text = format!("{err:#}");
            assert!(text.contains("also holds `GCP`"), "{text}");
            assert!(text.contains("name every folder"), "{text}");
            assert_eq!(t.all_requests().len(), 2, "token and folders listing only");
            assert!(out.join("GCP").is_dir());
            assert_eq!(filter_of(&out), order);
            std::fs::remove_dir_all(&base).unwrap();
        }

        /// One folder is gone and another was left out: the export stops,
        /// because the second one is still in the tenant.
        #[test]
        fn a_gone_child_does_not_excuse_a_folder_that_was_left_out() {
            let base = scratch("children-gone-and-left");
            let out = base.join("snap");
            let order = ["Cloud", "AWS", "aws-east", "GCP", "Other"];
            let (mut a, _) = client_for(&folder_listing(DEEP), full_answers(&order));
            export(&mut a, "0", &out, &strings(&["Cloud", "Other"])).unwrap();
            let after = [("All", ""), ("Cloud", "All"), ("Other", "All")];
            let (mut b, _) = client_for(&folder_listing(&after), Vec::new());

            let err = export(&mut b, "0", &out, &strings(&["Cloud"])).unwrap_err();

            let text = format!("{err:#}");
            assert!(text.contains("also holds `Other`"), "{text}");
            assert!(!text.contains("`AWS`") && !text.contains("`GCP`"), "{text}");
            assert!(out.join("AWS").is_dir());
            std::fs::remove_dir_all(&base).unwrap();
        }

        #[test]
        fn a_tenant_side_of_a_diff_reads_the_children_unless_told_not_to() {
            for (exact, order) in [
                (false, vec!["Cloud", "AWS", "aws-east", "GCP"]),
                (true, vec!["Cloud"]),
            ] {
                let (mut client, t) = client_for(&folder_listing(DEEP), full_answers(&order));
                let wanted = Wanted::for_export(client::default_collections().collect())
                    .without_children(exact);
                let only = strings(&["Cloud", "Nowhere"]);

                let pulled = pull(&mut client, "0", &only, &wanted, Purpose::Diff).unwrap();

                assert_eq!(folders_requested(&t), order);
                assert!(pulled.manifest.filter.is_empty());
            }
        }
    }

    #[test]
    fn a_filtered_export_does_not_narrow_a_wider_snapshot() {
        let base = scratch("filter-narrow");
        let out = base.join("snap");
        let order = ["All", "Alpha", "Mobile Users", "leaf"];
        let (mut full, _) = client_for(&folder_listing(TREE), full_answers(&order));
        export(&mut full, "0", &out, &[]).unwrap();
        let before = top_level(&out);
        let (mut client, t) = client_for(&folder_listing(TREE), full_answers(&["All", "leaf"]));

        let err = export_exact(&mut client, "0", &out, &strings(&["leaf", "All"])).unwrap_err();

        let text = format!("{err:#}");
        assert!(text.contains("`Alpha`, `Mobile Users`"), "{text}");
        assert!(text.contains("limited with --folder"), "{text}");
        assert!(text.contains("another directory"), "{text}");
        assert_eq!(t.all_requests().len(), 2, "token and folders listing only");
        assert_eq!(top_level(&out), before);
        assert!(snapshot::read_manifest(&out).unwrap().filter.is_empty());
        assert_eq!(top_level(&base), ["snap"]);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_filtered_export_replaces_a_snapshot_of_the_same_or_fewer_folders() {
        let out = scratch("filter-again");
        let first = strings(&["All"]);
        let (mut a, _) = client_for(&folder_listing(TREE), full_answers(&["All"]));
        export_exact(&mut a, "0", &out, &first).unwrap();
        let wider = strings(&["All", "leaf"]);
        let (mut b, _) = client_for(&folder_listing(TREE), full_answers(&["All", "leaf"]));

        export_exact(&mut b, "0", &out, &wider).unwrap();

        assert_eq!(top_level(&out), ["All", "leaf", "manifest.yaml"]);
        assert_eq!(snapshot::read_manifest(&out).unwrap().filter, wider);
        std::fs::remove_dir_all(&out).unwrap();
    }

    #[test]
    fn an_export_of_every_folder_records_no_filter_and_may_drop_folders() {
        let out = scratch("filter-none");
        let (mut a, _) = client_for(&folder_listing(TREE), full_answers(&["All"]));
        export_exact(&mut a, "0", &out, &strings(&["All"])).unwrap();
        let listing = folder_listing(&[("Other", "")]);
        let (mut b, _) = client_for(&listing, full_answers(&["Other"]));

        export(&mut b, "0", &out, &[]).unwrap();

        let manifest = snapshot::read_manifest(&out).unwrap();
        assert!(manifest.filter.is_empty());
        assert_eq!(top_level(&out), ["Other", "manifest.yaml", "tenant"]);
        let raw = std::fs::read_to_string(out.join("manifest.yaml")).unwrap();
        assert!(!raw.contains("\nfilter:"), "{raw}");
        std::fs::remove_dir_all(&out).unwrap();
    }

    #[test]
    fn folders_left_out_are_the_previous_folders_the_new_export_lacks() {
        let previous = Manifest {
            tsg_id: "0".into(),
            exported_at: "x".into(),
            tool_version: "x".into(),
            folders: ["All", "a/b", "leaf"]
                .iter()
                .map(|n| FolderEntry {
                    dir: folders::dir_name(n).unwrap(),
                    ..FolderEntry::plain(n)
                })
                .collect(),
            skipped_folders: strings(&["skipped"]),
            filter: Vec::new(),
            ordered_collections: Vec::new(),
            collections: Vec::new(),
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
        assert_eq!(
            folders_left_out(&previous, &strings(&["leaf", "new"])),
            ["All", "a/b"]
        );
        assert!(folders_left_out(&previous, &strings(&["All", "a/b", "leaf"])).is_empty());
        assert_eq!(quoted(&strings(&["a", "x\u{202e}y"])), "`a`, `x\\u{202e}y`");
    }

    #[test]
    fn an_unknown_folder_filter_fails_before_any_collection_request() {
        let base = scratch("filter-unknown");
        let out = base.join("snap");
        export(&mut client_with("old", None), "0", &out, &[]).unwrap();
        let (mut client, t) = client_for(&folder_listing(TREE), vec![]);

        let err = export(&mut client, "0", &out, &strings(&["All", "alpha"])).unwrap_err();

        let text = format!("{err:#}");
        assert!(text.contains("--folder `alpha`"), "{text}");
        assert!(
            text.contains("Folders: All, Alpha, Mobile Users, leaf"),
            "{text}"
        );
        assert_eq!(t.all_requests().len(), 2, "token and folders listing only");
        assert_eq!(names(&out, "addresses"), [json!("old")]);
        assert_eq!(top_level(&base), ["snap"]);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn folder_names_that_are_not_plain_get_encoded_directories_inside_the_snapshot() {
        let base = scratch("unsafe-names");
        let out = base.join("deep").join("snap");
        let unsafe_names = [
            "../../escape",
            "..",
            ".git",
            "/abs",
            "a/b",
            r"c\d",
            "manifest.yaml",
            "tab\there",
            "x\u{202e}y",
        ];
        let listing: Vec<(&str, &str)> = unsafe_names.iter().map(|n| (*n, "")).collect();
        let mut sorted = unsafe_names.to_vec();
        sorted.sort();
        let (mut client, t) = client_for(&folder_listing(&listing), full_answers(&sorted));

        export(&mut client, "0", &out, &[]).unwrap();

        assert_eq!(top_level(&base), ["deep"]);
        assert_eq!(top_level(&base.join("deep")), ["snap"]);
        let mut expected: Vec<String> = vec![
            "%2E%2E".into(),
            "%2E.%2F..%2Fescape".into(),
            "%2Egit".into(),
            "%2Fabs".into(),
            "%6Danifest.yaml".into(),
            "a%2Fb".into(),
            "c%5Cd".into(),
            "manifest.yaml".into(),
            "tab%09here".into(),
            "tenant".into(),
            "x%E2%80%AEy".into(),
        ];
        expected.sort();
        assert_eq!(top_level(&out), expected);
        for dir in top_level(&out) {
            if dir != "manifest.yaml" && dir != "tenant" {
                assert!(out.join(&dir).is_dir(), "{dir}");
                // A folder holds a file for each collection with an item.
                let files = std::fs::read_dir(out.join(&dir)).unwrap().count();
                let m = snapshot::read_manifest(&out).unwrap();
                let listed = m.files.unwrap();
                let prefix = format!("{dir}/");
                assert_eq!(
                    files,
                    listed.iter().filter(|f| f.starts_with(&prefix)).count()
                );
            }
        }
        assert!(out.join("manifest.yaml").is_file());
        let manifest = snapshot::read_manifest(&out).unwrap();
        for name in unsafe_names {
            let entry = manifest.folder(name).unwrap();
            assert_eq!(entry.dir, folders::dir_name(name).unwrap());
            let items = snapshot::read_collection(&out.join(&entry.dir), "tags").unwrap();
            assert_eq!(items, vec![json!({"name": name})]);
        }
        let sent = t.requests()[2].url.clone();
        assert!(
            sent.contains("?folder=..&") || sent.contains("?folder=%2E%2E&"),
            "{sent}"
        );
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn reexport_replaces_encoded_directories_and_drops_folders_that_are_gone() {
        let out = scratch("reexport-encoded");
        let listing = folder_listing(&[("a/b", ""), ("gone", ""), ("kept", "")]);
        let (mut first, _) = client_for(&listing, full_answers(&["old", "old", "old"]));
        export(&mut first, "0", &out, &[]).unwrap();
        assert_eq!(
            top_level(&out),
            ["a%2Fb", "gone", "kept", "manifest.yaml", "tenant"]
        );
        std::fs::write(out.join("NOTES.md"), "mine\n").unwrap();

        let listing = folder_listing(&[("a/b", ""), ("kept", "")]);
        let (mut second, _) = client_for(&listing, full_answers(&["new", "new"]));
        export(&mut second, "0", &out, &[]).unwrap();

        assert_eq!(
            top_level(&out),
            ["NOTES.md", "a%2Fb", "kept", "manifest.yaml", "tenant"]
        );
        let items = snapshot::read_collection(&out.join("a%2Fb"), "tags").unwrap();
        assert_eq!(items, vec![json!({"name": "new"})]);
        std::fs::remove_dir_all(&out).unwrap();
    }

    #[test]
    fn folders_that_differ_only_in_case_fail_the_export() {
        let base = scratch("case-collision");
        let out = base.join("snap");
        let listing = folder_listing(&[("Branch", ""), ("branch", ""), ("other", "")]);
        let (mut client, t) = client_for(&listing, vec![]);

        let err = export(&mut client, "0", &out, &[]).unwrap_err();

        assert!(
            format!("{err:#}").contains("`Branch` and `branch`"),
            "{err:#}"
        );
        assert_eq!(t.all_requests().len(), 2);
        assert!(top_level(&base).is_empty());

        let (mut client, _) = client_for(&listing, full_answers(&["branch", "other"]));
        export(&mut client, "0", &out, &strings(&["branch", "other"])).unwrap();
        assert_eq!(top_level(&out), ["branch", "manifest.yaml", "other"]);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_collection_the_api_refuses_for_a_folder_is_recorded_and_has_no_file() {
        let out = scratch("unavailable-collection");
        let listing = folder_listing(&[("All", ""), ("links", "All")]);
        let mut answers = full_answers(&["All"]);
        for c in EXPORT_PATHS {
            answers.push(if c.name.starts_with("security-rules") {
                (400, FOLDER_PATTERN.to_string())
            } else {
                one_item("x")
            });
        }
        let (mut client, _) = client_for(&listing, answers);

        export(&mut client, "0", &out, &[]).unwrap();

        let manifest = snapshot::read_manifest(&out).unwrap();
        assert_eq!(manifest.folders[0], FolderEntry::plain("All"));
        assert_eq!(
            manifest.folders[1],
            FolderEntry {
                name: "links".into(),
                dir: "links".into(),
                listed_as: None,
                unavailable: strings(&["security-rules", "security-rules-post"]),
            }
        );
        assert!(manifest.skipped_folders.is_empty());
        assert!(out.join("links/tags.yaml").is_file());
        assert!(!out.join("links/security-rules.yaml").exists());
        assert!(!out.join("links/security-rules-post.yaml").exists());
        assert!(out.join("All/security-rules.yaml").is_file());
        std::fs::remove_dir_all(&out).unwrap();
    }

    #[test]
    fn a_folder_the_api_refuses_entirely_is_skipped_and_recorded() {
        let out = scratch("unavailable-folder");
        let listing = folder_listing(&[("All", ""), ("unused", "All"), ("zeta", "All")]);
        let mut answers = full_answers(&["All"]);
        answers.extend(
            EXPORT_PATHS
                .iter()
                .map(|_| (400, FOLDER_MISSING.to_string())),
        );
        answers.extend(full_answers(&["zeta"]));
        let (mut client, t) = client_for(&listing, answers);
        client::queue_shaped(&t, "All", None);
        client::queue_shaped(&t, "unused", Some(FOLDER_MISSING));

        export(&mut client, "0", &out, &[]).unwrap();

        assert_eq!(folders_requested(&t), ["All", "unused", "zeta"]);
        let manifest = snapshot::read_manifest(&out).unwrap();
        assert_eq!(
            manifest.folders,
            [FolderEntry::plain("All"), FolderEntry::plain("zeta")]
        );
        assert_eq!(manifest.skipped_folders, ["unused"]);
        assert_eq!(top_level(&out), ["All", "manifest.yaml", "tenant", "zeta"]);
        std::fs::remove_dir_all(&out).unwrap();
    }

    #[test]
    fn a_folder_named_with_the_filter_that_the_api_refuses_entirely_is_an_error() {
        let base = scratch("unavailable-wanted");
        let out = base.join("snap");
        let listing = folder_listing(&[("All", ""), ("unused", "All")]);
        let mut answers = full_answers(&["All"]);
        answers.extend(
            EXPORT_PATHS
                .iter()
                .map(|_| (400, FOLDER_MISSING.to_string())),
        );
        let (mut client, t) = client_for(&listing, answers);
        client::queue_shaped(&t, "All", None);
        client::queue_shaped(&t, "unused", Some(FOLDER_MISSING));

        let err = export(&mut client, "0", &out, &strings(&["All", "unused"])).unwrap_err();

        let text = format!("{err:#}");
        assert!(text.contains("`unused` was named with --folder"), "{text}");
        assert!(top_level(&base).is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn an_export_in_which_every_folder_is_refused_fails() {
        let base = scratch("unavailable-all");
        let out = base.join("snap");
        let answers = EXPORT_PATHS
            .iter()
            .map(|_| (400, FOLDER_MISSING.to_string()))
            .collect();
        let (mut client, t) = client_for(&folder_listing(&[("only", "")]), answers);
        client::queue_shaped(&t, "only", Some(FOLDER_MISSING));

        let err = export(&mut client, "0", &out, &[]).unwrap_err();

        assert!(err.to_string().contains("no collection for any"), "{err}");
        assert!(top_level(&base).is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn any_other_failure_in_a_later_folder_fails_the_export_and_names_the_folder() {
        let bodies = [
            (
                400,
                r#"{"_errors": [{"code": "API_I00035", "details": ["\"limit\" is bad"]}]}"#,
            ),
            (403, FOLDER_MISSING),
            (404, "{}"),
            (500, "boom"),
        ];
        for (i, (status, body)) in bodies.iter().enumerate() {
            let base = scratch(&format!("later-folder-fails-{i}"));
            let out = base.join("snap");
            export(&mut client_with("old", None), "0", &out, &[]).unwrap();
            let listing = folder_listing(&[("Shared", ""), ("zeta\u{1b}", "Shared")]);
            let mut answers = full_answers(&["new"]);
            answers.push(one_item("new"));
            answers.push((*status, body.to_string()));
            let (mut client, _) = client_for(&listing, answers);

            let err = export(&mut client, "0", &out, &[]).unwrap_err();

            let text = format!("{err:#}");
            assert!(text.contains(r"export folder `zeta\u{1b}`"), "{text}");
            assert!(text.contains(&format!("HTTP {status}")), "{text}");
            assert!(!text.contains('\u{1b}'), "{text:?}");
            assert_eq!(names(&out, "addresses"), [json!("old")], "{status}");
            assert_eq!(top_level(&base), ["snap"], "{status}");
            std::fs::remove_dir_all(&base).unwrap();
        }
    }

    #[test]
    fn a_tenant_without_config_folders_or_a_bad_listing_fails_the_export() {
        let device =
            json!({"data": [{"name": "0001", "parent": "", "type": "on-prem"}], "total": 1});
        let nameless = json!({"data": [{"parent": "", "type": "cloud"}], "total": 1});
        for (listing, needle) in [
            (folder_listing(&[]), "no container or cloud folder"),
            (device.to_string(), "no container or cloud folder"),
            (nameless.to_string(), "item 0 has no `name`"),
        ] {
            let base = scratch("no-folders");
            let (mut client, t) = client_for(&listing, vec![]);
            let err = export(&mut client, "0", &base.join("snap"), &[]).unwrap_err();
            assert!(format!("{err:#}").contains(needle), "{err:#}");
            assert_eq!(t.all_requests().len(), 2);
            assert!(top_level(&base).is_empty());
            let _ = std::fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn a_failed_folders_listing_fails_the_export() {
        let base = scratch("listing-fails");
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.respond(403, "forbidden");
        let mut client = ScmClient::new(Box::new(t), authenticator(&FakeClock::new()));
        let err = export(&mut client, "0", &base.join("snap"), &[]).unwrap_err();
        let text = format!("{err:#}");
        assert!(text.starts_with("list the tenant's folders: "), "{text}");
        assert!(
            text.contains("/config/setup/v1/folders: HTTP 403"),
            "{text}"
        );
        assert!(!base.exists() || top_level(&base).is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    const OLD_JSON_MANIFEST: &str = concat!(
        "{\n  \"exported_at\": \"unix:0\",\n  \"folders\": [\n    \"Shared\"\n  ],\n",
        "  \"tool_version\": \"0.1.0\",\n  \"tsg_id\": \"0\"\n}\n"
    );

    #[test]
    fn replaces_a_json_snapshot_from_an_older_version() {
        let out = scratch("replace-old-json");
        std::fs::create_dir_all(out.join("Shared")).unwrap();
        std::fs::write(out.join("manifest.json"), OLD_JSON_MANIFEST).unwrap();
        std::fs::write(out.join("Shared/tags.json"), "[]\n").unwrap();

        export(&mut client_with("new", None), "0", &out, &[]).unwrap();

        assert_eq!(names(&out, "tags"), [json!("new")]);
        assert!(!out.join("manifest.json").exists());
        assert!(!out.join("Shared/tags.json").exists());
        std::fs::remove_dir_all(&out).unwrap();
    }

    #[test]
    fn refuses_to_replace_a_directory_whose_manifest_is_not_a_scmuggler_manifest() {
        let cases = [
            ("manifest.json", "{}\n"),
            (
                "manifest.json",
                "{\"manifest_version\": 3, \"name\": \"ext\", \"version\": \"1.0\"}\n",
            ),
            ("manifest.json", "not json\n"),
            (
                "manifest.json",
                "{\"tsg_id\": 1, \"exported_at\": \"x\", \"tool_version\": \"x\", \"folders\": []}\n",
            ),
            (
                "manifest.json",
                "{\"tsg_id\": \"1\", \"exported_at\": \"x\", \"tool_version\": \"x\", \"folders\": \"Shared\"}\n",
            ),
            ("manifest.yaml", "{}\n"),
            ("manifest.yaml", "name: ext\nversion: \"1.0\"\n"),
            ("manifest.yaml", "# some other tool\nkind: Deployment\n"),
        ];
        for (i, (file, body)) in cases.iter().enumerate() {
            let out = scratch(&format!("foreign-manifest-{i}"));
            std::fs::create_dir_all(&out).unwrap();
            std::fs::write(out.join(file), body).unwrap();
            std::fs::write(out.join("keep.txt"), "mine").unwrap();

            let err = export(&mut client_with("new", None), "0", &out, &[]).unwrap_err();

            let text = format!("{err:#}");
            assert!(text.contains("refusing to replace it"), "{file}: {text}");
            assert!(text.contains(file), "{file}: {text}");
            assert_eq!(
                std::fs::read_to_string(out.join("keep.txt")).unwrap(),
                "mine"
            );
            assert_eq!(std::fs::read_to_string(out.join(file)).unwrap(), *body);
            std::fs::remove_dir_all(&out).unwrap();
        }
    }

    #[test]
    fn export_writes_only_yaml_files_and_an_rfc3339_timestamp() {
        let out = scratch("yaml-only");
        export(&mut client_with("x", None), "42", &out, &[]).unwrap();

        let mut files: Vec<String> = std::fs::read_dir(out.join("Shared"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        files.sort();
        let listed = snapshot::read_manifest(&out).unwrap().files.unwrap();
        let expected: Vec<String> = listed
            .iter()
            .filter_map(|f| f.strip_prefix("Shared/").map(str::to_string))
            .collect();
        assert!(!expected.is_empty());
        assert_eq!(files, expected);
        assert!(files.iter().all(|f| f.ends_with(".yaml")));
        assert!(out.join("manifest.yaml").is_file());

        let stamp = snapshot::read_manifest(&out).unwrap().exported_at;
        let b = stamp.as_bytes();
        assert_eq!(b.len(), 20, "{stamp}");
        for (i, c) in b.iter().enumerate() {
            match i {
                4 | 7 => assert_eq!(*c, b'-', "{stamp}"),
                10 => assert_eq!(*c, b'T', "{stamp}"),
                13 | 16 => assert_eq!(*c, b':', "{stamp}"),
                19 => assert_eq!(*c, b'Z', "{stamp}"),
                _ => assert!(c.is_ascii_digit(), "{stamp}"),
            }
        }
        assert!(stamp.as_str() >= "2026-01-01T00:00:00Z", "{stamp}");
        std::fs::remove_dir_all(&out).unwrap();
    }

    #[test]
    fn rfc3339_utc_matches_known_instants() {
        for (secs, expected) in [
            (0, "1970-01-01T00:00:00Z"),
            (59, "1970-01-01T00:00:59Z"),
            (86_399, "1970-01-01T23:59:59Z"),
            (86_400, "1970-01-02T00:00:00Z"),
            (5_097_600, "1970-03-01T00:00:00Z"),
            (68_169_600, "1972-02-29T00:00:00Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (951_868_800, "2000-03-01T00:00:00Z"),
            (1_709_251_199, "2024-02-29T23:59:59Z"),
            (1_709_251_200, "2024-03-01T00:00:00Z"),
            (1_735_689_599, "2024-12-31T23:59:59Z"),
            (1_735_689_600, "2025-01-01T00:00:00Z"),
            (1_796_379_630, "2026-12-04T10:20:30Z"),
            (4_102_444_800, "2100-01-01T00:00:00Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
            (253_402_300_799, "9999-12-31T23:59:59Z"),
        ] {
            assert_eq!(rfc3339_utc(secs), expected, "{secs}");
        }
    }

    #[test]
    fn rfc3339_utc_steps_one_day_at_a_time_through_four_centuries() {
        let days_in = |y: u64, m: u64| match m {
            2 if y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400)) => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        let (mut y, mut m, mut d) = (1970, 1, 1);
        for day in 0..146_097 * 2 {
            let expected = format!("{y:04}-{m:02}-{d:02}T12:00:00Z");
            assert_eq!(rfc3339_utc(day * 86_400 + 43_200), expected);
            d += 1;
            if d > days_in(y, m) {
                d = 1;
                m += 1;
            }
            if m > 12 {
                m = 1;
                y += 1;
            }
        }
    }

    #[test]
    fn counts_security_rules_without_action() {
        let items = vec![
            json!({"name": "a", "folder": "Shared", "policy_type": "Security"}),
            json!({"name": "b", "action": "allow", "from": ["any"]}),
            json!({"name": "c", "folder": "All", "policy_type": "Security"}),
        ];
        let none = |_: &Value| false;
        let sec = client::collection_named("security-rules").unwrap().1;
        assert_eq!(
            content_warning(sec, "", &items, "this snapshot", &none).as_deref(),
            Some(
                "warning: 2 of 3 security-rules have no `action`, so this snapshot does \
             not hold their rule content"
            )
        );
        assert_eq!(
            content_warning(sec, " of snippet `s`", &items, "this tenant side", &none).as_deref(),
            Some(
                "warning: 2 of 3 security-rules of snippet `s` have no `action`, so this tenant \
             side does not hold their rule content"
            )
        );
    }

    #[test]
    fn no_warning_for_complete_rules_or_skipped_items() {
        let stub = json!({"name": "a", "folder": "Shared", "policy_type": "Security"});
        let full = json!({"name": "b", "action": "deny"});
        let named_a = |i: &Value| i["name"] == "a";
        let sec = client::collection_named("security-rules").unwrap().1;
        assert_eq!(
            content_warning(
                sec,
                "",
                &[stub.clone(), full.clone()],
                "this snapshot",
                &named_a
            ),
            None
        );
        let other = json!({"name": "c", "policy_type": "Security"});
        let text =
            content_warning(sec, "", &[stub, full, other], "this snapshot", &named_a).unwrap();
        assert!(
            text.starts_with("warning: 1 of 3 security-rules have"),
            "{text}"
        );
    }

    #[test]
    fn a_marker_placed_by_inference_is_not_counted_as_an_inferred_rule() {
        let kept = [
            json!({"name": "inherited", "position": "pre"}),
            json!({"name": "proxy", "folder": "f"}),
            json!({"name": "local", "folder": "f", "action": "allow"}),
        ];
        let marker = |i: &Value| i["name"] == "proxy";
        assert_eq!(inferred_rules(&kept, 2, &marker), 1);
        assert_eq!(inferred_rules(&kept, 2, &|_| false), 2);
        assert_eq!(
            inferred_rules(&kept, 0, &|_| false),
            0,
            "not a merged split"
        );
    }

    const SNIPPET_MISSING: &str = include_str!("../tests/fixtures/api/error-snippet-missing.json");

    /// A folders listing of containers as `(name, parent, snippets)`.
    fn listing_with_snippets(folders: &[(&str, &str, &[&str])]) -> String {
        let data: Vec<Value> = folders
            .iter()
            .map(|(name, parent, snippets)| {
                let snippets: Vec<Value> = snippets.iter().map(|s| Value::from(*s)).collect();
                json!({"name": (*name), "parent": (*parent), "type": "container",
                       "snippets": snippets})
            })
            .collect();
        let total = data.len();
        json!({"data": data, "limit": 200, "offset": 0, "total": total}).to_string()
    }

    fn page(items: Vec<Value>) -> (u16, String) {
        let total = items.len();
        (200, json!({"data": items, "total": total}).to_string())
    }

    /// The answers for one folder: no objects, the two security rule
    /// listings, and no rule in any other rulebase.
    fn folder_answers(pre: Vec<Value>, post: Vec<Value>) -> Vec<(u16, String)> {
        let (mut pre, mut post) = (Some(pre), Some(post));
        EXPORT_PATHS
            .iter()
            .map(|c| match c.name {
                "security-rules" => page(pre.take().unwrap()),
                "security-rules-post" => page(post.take().unwrap()),
                _ => page(Vec::new()),
            })
            .collect()
    }

    /// The files of one snippet directory, sorted by name.
    fn snippet_files() -> Vec<String> {
        let all: Vec<&Collection> = client::default_collections().collect();
        let held = client::snippet_collections(&all);
        let mut names: Vec<String> = held.iter().map(|c| format!("{}.yaml", c.name)).collect();
        names.sort();
        names
    }

    /// The rulebases a snippet is asked for besides its security rules.
    fn other_rulebases() -> usize {
        let held = client::snippet_collections(&EXPORT_PATHS.iter().collect::<Vec<_>>());
        held.iter().filter(|c| c.ordered).count() - 1
    }

    /// `answers` holds one answer per snippet, for its security rules. A
    /// snippet that answers is then asked for every other rulebase, which
    /// is empty here.
    fn snippet_pages(answers: Vec<(u16, String)>) -> Vec<(u16, String)> {
        let mut all = Vec::new();
        for (status, body) in answers {
            all.push((status, body));
            if status == 200 {
                all.extend((0..other_rulebases()).map(|_| page(Vec::new())));
            }
        }
        all
    }

    fn marker(n: u32, name: &str, folder: &str) -> Value {
        json!({"id": (format!("m{n}")), "name": name, "folder": folder, "policy_type": "Security"})
    }

    fn rule(n: u32, name: &str, folder: &str) -> Value {
        json!({"id": (format!("r{n}")), "name": name, "folder": folder, "action": "allow"})
    }

    /// `All` with the snippets `s-all` and `unmarked`, and under it the
    /// folder listed as `Prisma Access` with `s-shared`. `unmarked` has no
    /// marker; the item of that name in `Shared` is no marker, because the
    /// snippet is attached to `All`.
    fn tenant_with_snippets(snippet_answers: Vec<(u16, String)>) -> (ScmClient, FakeTransport) {
        let listing = listing_with_snippets(&[
            ("Prisma Access", "All", &["s-shared"]),
            ("All", "", &["unmarked", "s-all"]),
        ]);
        let post = || vec![json!({"id": "p", "name": "p", "folder": "All", "position": "post"})];
        let mut answers =
            folder_answers(vec![rule(1, "a", "All"), marker(1, "s-all", "All")], post());
        answers.extend(folder_answers(
            vec![
                rule(1, "a", "All"),
                marker(1, "s-all", "All"),
                marker(2, "s-shared", "Shared"),
                json!({"id": "r9", "name": "unmarked", "folder": "Shared"}),
                rule(2, "b", "Shared"),
            ],
            post(),
        ));
        answers.extend(snippet_pages(snippet_answers));
        client_for(&listing, answers)
    }

    fn snippet_rules() -> Vec<Value> {
        vec![
            json!({"id": "s1", "name": "z-first", "snippet": "s-all", "action": "allow",
                   "source": ["b", "a"], "position": "pre"}),
            json!({"id": "s2", "name": "a-second", "snippet": "s-all", "action": "deny"}),
            json!({"id": "s3", "name": "web", "snippet": "s-all", "policy_type": "Internet"}),
        ]
    }

    /// The answers for `s-all`, `s-shared`, and `unmarked`, in request order.
    fn three_snippets() -> Vec<(u16, String)> {
        vec![page(snippet_rules()), page(Vec::new()), page(Vec::new())]
    }

    fn snippets_asked(t: &FakeTransport) -> Vec<String> {
        let urls = t.requests().into_iter().map(|r| r.url);
        urls.filter_map(|u| Some(u.split("security-rules?snippet=").nth(1)?.to_string()))
            .collect()
    }

    #[test]
    fn export_writes_the_rules_of_every_snippet_attached_to_an_exported_folder() {
        let (mut client, t) = tenant_with_snippets(three_snippets());
        let out = scratch("snippet-rules");

        export(&mut client, "0", &out, &[]).unwrap();

        assert_eq!(
            snippets_asked(&t),
            [
                "s-all&position=pre&limit=200&offset=0",
                "s-shared&position=pre&limit=200&offset=0",
                "unmarked&position=pre&limit=200&offset=0"
            ],
            "one request per attached snippet, after the folders, with or without a marker"
        );
        assert_eq!(
            t.requests().len(),
            2 + 2 * EXPORT_PATHS.len() + 3 * (1 + other_rulebases())
        );
        assert_eq!(
            top_level(&out),
            ["All", "Shared", "manifest.yaml", "snippets", "tenant"]
        );
        assert_eq!(snippet_dirs(&out), ["s-all", "s-shared", "unmarked"]);
        assert_eq!(
            std::fs::read_to_string(out.join("snippets/s-all/security-rules.yaml")).unwrap(),
            "- action: allow\n  name: z-first\n  snippet: s-all\n  source:\n    - a\n    - b\n\
             - action: deny\n  name: a-second\n  snippet: s-all\n\
             - name: web\n  policy_type: Internet\n  snippet: s-all\n"
        );
        // A snippet without rules has no file and no directory.
        for empty in ["s-shared", "unmarked"] {
            assert!(!out.join("snippets").join(empty).exists());
            let rules =
                snapshot::read_collection(&out.join("snippets").join(empty), "security-rules");
            assert_eq!(rules.unwrap(), Vec::<Value>::new());
        }
        // The markers stay in the rulebase files, where the API listed them.
        assert_eq!(
            names_in(&out, "security-rules"),
            ["a", "s-all", "s-shared", "unmarked", "b"]
        );
        let m = snapshot::read_manifest(&out).unwrap();
        let data = m.snippets.as_ref().unwrap();
        assert_eq!(
            data.attached,
            BTreeMap::from([
                ("All".to_string(), strings(&["s-all", "unmarked"])),
                ("Shared".to_string(), strings(&["s-shared"])),
            ])
        );
        let exported: Vec<(&str, &str)> = data
            .exported
            .iter()
            .map(|e| (e.name.as_str(), e.dir.as_str()))
            .collect();
        assert_eq!(
            exported,
            [
                ("s-all", "s-all"),
                ("s-shared", "s-shared"),
                ("unmarked", "unmarked")
            ]
        );
        assert!(data.skipped.is_empty());
        let shared = snapshot::read_collection(&out.join("Shared"), "security-rules").unwrap();
        assert!(m.is_marker(&shared[1], "Shared") && m.is_marker(&shared[2], "Shared"));
        assert!(
            !m.is_marker(&shared[3], "Shared"),
            "`unmarked` is attached to All only"
        );
    }

    #[test]
    fn an_export_limited_to_a_folder_takes_the_snippets_of_the_folders_above_it() {
        let listing = listing_with_snippets(&[
            ("Prisma Access", "All", &["s-shared"]),
            ("All", "", &["s-all"]),
            ("Other", "All", &["s-other"]),
        ]);
        let mut answers = folder_answers(Vec::new(), Vec::new());
        answers.extend(snippet_pages(vec![page(snippet_rules()), page(Vec::new())]));
        let (mut client, t) = client_for(&listing, answers);
        let out = scratch("snippet-rules-filter");

        export(&mut client, "0", &out, &strings(&["Shared"])).unwrap();

        assert_eq!(top_level(&out), ["manifest.yaml", "snippets"]);

        assert_eq!(snippet_dirs(&out), ["s-all", "s-shared"]);
        assert_eq!(snippets_asked(&t).len(), 2, "not the snippet of a sibling");
        let m = snapshot::read_manifest(&out).unwrap();
        let attached = &m.snippets.as_ref().unwrap().attached;
        assert!(attached.contains_key("All") && attached.contains_key("Other"));
    }

    /// A marker names the folder its snippet is attached to. When that
    /// folder is not above the exported one, the marker alone makes the
    /// export read the snippet, from either rulebase file.
    #[test]
    fn a_marker_in_either_rulebase_makes_the_export_read_its_snippet() {
        for in_post in [false, true] {
            let listing = listing_with_snippets(&[("A", "", &[]), ("B", "", &["s"])]);
            let stray = json!({"id": "m", "name": "s", "folder": "B", "position": "post"});
            let other = json!({"id": "x", "name": "x", "action": "allow", "position": "post"});
            let mut answers = match in_post {
                true => folder_answers(Vec::new(), vec![other, stray]),
                false => folder_answers(vec![marker(1, "s", "B")], vec![other]),
            };
            answers.extend(snippet_pages(vec![page(Vec::new())]));
            let (mut client, t) = client_for(&listing, answers);
            let out = scratch("snippet-stray-marker");
            export(&mut client, "0", &out, &strings(&["A"])).unwrap();
            assert_eq!(snippets_asked(&t).len(), 1, "in_post {in_post}");
            assert_eq!(snippet_dirs(&out), ["s"]);
        }
    }

    #[test]
    fn a_snippet_the_api_refuses_is_recorded_as_skipped() {
        let (mut client, _) = tenant_with_snippets(vec![
            (400, SNIPPET_MISSING.to_string()),
            page(Vec::new()),
            page(Vec::new()),
        ]);
        let out = scratch("snippet-refused");

        export(&mut client, "0", &out, &[]).unwrap();

        assert_eq!(snippet_dirs(&out), ["s-shared", "unmarked"]);
        let m = snapshot::read_manifest(&out).unwrap();
        let data = m.snippets.unwrap();
        assert_eq!(data.skipped, ["s-all"]);
        assert_eq!(data.exported.len(), 2);
    }

    #[test]
    fn any_other_failure_of_a_snippet_listing_ends_the_export() {
        for answer in [(400, "{}".to_string()), (503, "busy".to_string())] {
            let (mut client, _) = tenant_with_snippets(vec![answer]);
            let out = scratch("snippet-fails");
            let err = export(&mut client, "0", &out, &[]).unwrap_err();
            let text = format!("{err:#}");
            assert!(text.starts_with("export snippet `s-all`: GET "), "{text}");
            assert!(!out.exists());
        }
    }

    #[test]
    fn a_tenant_without_snippets_asks_for_none_and_records_that() {
        let out = scratch("no-snippets");
        export(&mut client_with("x", None), "0", &out, &[]).unwrap();
        assert_eq!(top_level(&out), ["Shared", "manifest.yaml", "tenant"]);
        let m = snapshot::read_manifest(&out).unwrap();
        let held = snippet_files();
        let data = m.snippets.unwrap();
        let mut names: Vec<String> = data
            .collections
            .iter()
            .map(|c| format!("{c}.yaml"))
            .collect();
        names.sort();
        assert_eq!(names, held);
        assert!(data.attached.is_empty() && data.exported.is_empty() && data.skipped.is_empty());
    }

    fn pulled(client: &mut ScmClient, purpose: Purpose) -> Result<Pulled> {
        pull(client, "0", &[], &DEFAULT, purpose)
    }

    const EXPORT: Purpose = Purpose::Export { previous: None };

    #[test]
    fn pull_warns_about_rules_without_content_and_not_about_markers_or_post_rules() {
        let (mut client, _) = tenant_with_snippets(three_snippets());
        let got = pulled(&mut client, EXPORT).unwrap();
        // `unmarked` in Shared has no `action` and is no marker there. The
        // post rule `p` has none either, and the web rule of `s-all` has
        // another schema.
        assert_eq!(
            got.warnings,
            [
                "warning: 1 of 5 security-rules have no `action`, so this snapshot does not hold \
              their rule content"
            ]
        );
    }

    #[test]
    fn pull_warns_about_a_snippet_rule_without_content() {
        let mut rules = snippet_rules();
        rules.push(json!({"id": "s4", "name": "empty", "snippet": "s-all"}));
        let (mut client, _) =
            tenant_with_snippets(vec![page(rules), page(Vec::new()), page(Vec::new())]);
        let got = pulled(&mut client, Purpose::Diff).unwrap();
        assert_eq!(
            got.warnings[1..],
            [
                "warning: 1 of 4 security-rules of snippet `s-all` have no `action`, so this \
              tenant side does not hold their rule content"
            ]
        );
    }

    /// A merged listing: both requests give the same list. The marker has
    /// no `folder` and no `position`, as a local item can.
    fn merged_tenant(with_local_rule: bool) -> ScmClient {
        let listing = listing_with_snippets(&[("Shared", "", &["s"])]);
        let mut list = vec![
            json!({"id": "1", "name": "top", "action": "allow", "position": "pre"}),
            json!({"id": "2", "name": "s", "policy_type": "Security"}),
        ];
        if with_local_rule {
            list.push(json!({"id": "3", "name": "local", "action": "allow"}));
        }
        list.push(json!({"id": "4", "name": "end", "action": "deny", "position": "post"}));
        let mut answers = folder_answers(list.clone(), list);
        answers.extend(snippet_pages(vec![page(Vec::new())]));
        client_for(&listing, answers).0
    }

    #[test]
    fn a_marker_placed_by_its_place_in_a_merged_listing_gives_no_warning() {
        let got = pulled(&mut merged_tenant(false), EXPORT).unwrap();
        assert_eq!(got.warnings, Vec::<String>::new());
        let pre = &got
            .files
            .iter()
            .find(|f| f.1 == "security-rules")
            .unwrap()
            .2;
        assert_eq!(pre.len(), 2, "the marker is in the pre file");
        assert!(got.manifest.is_marker(&pre[1], "Shared"));

        let got = pulled(&mut merged_tenant(true), EXPORT).unwrap();
        assert_eq!(
            got.warnings,
            [
                "warning: 1 of the security-rules in `Shared` have no `position` field in a \
              listing that holds both rulebases; they were placed by where they sit in that \
              listing"
            ]
        );
    }

    #[test]
    fn the_id_of_a_marker_is_not_recorded() {
        let listing = listing_with_snippets(&[("Shared", "", &["s"])]);
        let twin = json!({"id": "r1", "name": "s", "folder": "Shared", "action": "allow"});
        let mut answers = folder_answers(vec![marker(1, "s", "Shared"), twin], Vec::new());
        answers.extend(snippet_pages(vec![page(Vec::new())]));
        let got = pulled(&mut client_for(&listing, answers).0, EXPORT).unwrap();
        let key = snapshot::ObjectKey {
            name: Some("s".to_string()),
            folder: "Shared".to_string(),
            snippet: None,
        };
        assert_eq!(
            got.ids.get("security-rules", &key),
            snapshot::IdLookup::Known("r1")
        );
    }

    fn case_twins() -> (String, Vec<(u16, String)>) {
        let listing = listing_with_snippets(&[("Shared", "", &["Twin", "twin"])]);
        let mut answers = folder_answers(Vec::new(), Vec::new());
        answers.extend(snippet_pages(vec![
            page(vec![json!({"name": "upper", "snippet": "Twin"})]),
            page(vec![json!({"name": "lower", "snippet": "twin"})]),
        ]));
        (listing, answers)
    }

    #[test]
    fn two_snippets_that_differ_only_in_letter_case_fail_an_export() {
        let (listing, answers) = case_twins();
        let (mut client, t) = client_for(&listing, answers);
        let out = scratch("snippet-case");
        let err = export(&mut client, "0", &out, &[]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "snippets `Twin` and `twin` would share one snapshot directory on a file system \
             that ignores letter case, so they cannot be in one export; export folders that do \
             not have both attached with --folder"
        );
        assert_eq!(snippets_asked(&t).len(), 1);
        assert!(!out.exists());
    }

    #[test]
    fn a_diff_or_import_reads_snippets_that_differ_only_in_letter_case() {
        for purpose in [Purpose::Diff, Purpose::Import] {
            let (listing, answers) = case_twins();
            let got = pulled(&mut client_for(&listing, answers).0, purpose).unwrap();
            let files: Vec<(&str, &Value)> = got
                .files
                .iter()
                .filter(|f| f.0.starts_with("snippets/") && f.1 == "security-rules")
                .map(|f| (f.0.as_str(), &f.2[0]["name"]))
                .collect();
            assert_eq!(
                files,
                [
                    ("snippets/Twin", &json!("upper")),
                    ("snippets/twin", &json!("lower"))
                ]
            );
        }
    }

    #[test]
    fn a_snippet_name_too_long_for_a_directory_fails_only_an_export() {
        let long = "x".repeat(300);
        let tenant = || {
            let listing = listing_with_snippets(&[("Shared", "", &[long.as_str(), ""])]);
            let mut answers = folder_answers(Vec::new(), Vec::new());
            answers.extend(snippet_pages(vec![page(Vec::new())]));
            client_for(&listing, answers)
        };
        let err = pulled(&mut tenant().0, EXPORT).err().unwrap();
        let text = format!("{err:#}");
        assert!(text.starts_with("directory name of snippet `xxx"), "{text}");
        let (mut client, t) = tenant();
        let got = pulled(&mut client, Purpose::Diff).unwrap();
        assert_eq!(got.manifest.snippets.unwrap().exported[0].dir, "#0");
        assert_eq!(snippets_asked(&t).len(), 1, "the empty name is no snippet");
    }

    #[test]
    fn a_reexport_replaces_only_the_snippet_directories_the_snapshot_wrote() {
        let out = scratch("snippet-reexport");
        // The first tenant has the snippet `s`, which the second one lacks.
        export(&mut one_snippet_tenant(), "0", &out, &[]).unwrap();
        let (mut first, _) = tenant_with_snippets(three_snippets());
        export(&mut first, "0", &out, &[]).unwrap();
        assert_eq!(
            snippet_dirs(&out),
            ["s-all", "s-shared", "unmarked"],
            "the directory of the snippet that is no longer attached is gone"
        );
        std::fs::write(out.join("snippets/note.txt"), "keep").unwrap();
        std::fs::create_dir(out.join("snippets/mine")).unwrap();
        std::fs::write(out.join("snippets/mine/x"), "keep").unwrap();
        std::fs::write(out.join("snippets/s-all/stale.txt"), "x").unwrap();
        std::fs::write(out.join("notes.txt"), "keep").unwrap();

        let (mut second, _) = tenant_with_snippets(three_snippets());
        export(&mut second, "0", &out, &[]).unwrap();

        assert_eq!(
            snippet_dirs(&out),
            ["mine", "note.txt", "s-all", "s-shared", "unmarked"]
        );
        assert_eq!(
            top_level(&out.join("snippets/s-all")),
            ["security-rules.yaml"]
        );
        assert!(!out.join("snippets/unmarked").exists());
        assert!(out.join("snippets/mine/x").is_file() && out.join("notes.txt").is_file());
    }

    #[test]
    fn entries_in_the_snippet_directory_survive_an_export_without_snippets() {
        let out = scratch("snippet-reexport-none");
        let (mut first, _) = tenant_with_snippets(three_snippets());
        export(&mut first, "0", &out, &[]).unwrap();
        std::fs::write(out.join("snippets/note.txt"), "keep").unwrap();

        let (mut second, _) = client_for(
            &folder_listing(&[("All", ""), ("Prisma Access", "All")]),
            full_answers(&["All", "Shared"]),
        );
        export(&mut second, "0", &out, &[]).unwrap();

        assert_eq!(snippet_dirs(&out), ["note.txt"]);
    }

    /// A tenant with one folder and one attached snippet, `s`, which holds
    /// one rule, so the snapshot has a directory for it.
    fn one_snippet_tenant() -> ScmClient {
        let listing = listing_with_snippets(&[("Shared", "", &["s"])]);
        let mut answers = folder_answers(vec![marker(1, "s", "Shared")], Vec::new());
        let rule = json!({"id": "s1", "name": "r", "snippet": "s", "action": "allow"});
        answers.extend(snippet_pages(vec![page(vec![rule])]));

        client_for(&listing, answers).0
    }

    #[test]
    fn a_snippets_directory_next_to_an_older_snapshot_is_kept_and_shared() {
        let out = scratch("snippet-foreign-dir");
        export(&mut client_with("x", None), "0", &out, &[]).unwrap();
        std::fs::create_dir(out.join("snippets")).unwrap();
        std::fs::write(out.join("snippets/mine.txt"), "x").unwrap();

        export(&mut one_snippet_tenant(), "0", &out, &[]).unwrap();

        assert_eq!(snippet_dirs(&out), ["mine.txt", "s"]);
    }

    #[test]
    fn an_entry_in_the_place_of_a_snippet_directory_is_not_replaced() {
        // A directory the previous manifest does not list, then a file with
        // the name of one it lists, then a file named `snippets`.
        type Prepare = fn(&Path);
        let cases: [(&str, Prepare); 3] = [
            ("snippets/s", |out| {
                std::fs::create_dir_all(out.join("snippets/s")).unwrap()
            }),
            ("snippets/s", |out| {
                std::fs::remove_dir_all(out.join("snippets/s")).unwrap();
                std::fs::write(out.join("snippets/s"), "x").unwrap()
            }),
            ("snippets", |out| {
                std::fs::remove_dir_all(out.join("snippets")).unwrap();
                std::fs::write(out.join("snippets"), "x").unwrap()
            }),
        ];
        for (i, (blocked, prepare)) in cases.into_iter().enumerate() {
            let out = scratch("snippet-blocked");
            match i {
                0 => export(&mut client_with("x", None), "0", &out, &[]).unwrap(),
                _ => export(&mut one_snippet_tenant(), "0", &out, &[]).unwrap(),
            };
            prepare(&out);
            let err = export(&mut one_snippet_tenant(), "0", &out, &[]).unwrap_err();
            let text = format!("{err:#}");
            let want = format!("holds `{blocked}`, which is not listed in its manifest");
            assert!(text.contains(&want), "case {i}: {text}");
            assert!(out.join(blocked).symlink_metadata().is_ok());
        }
    }

    /// Every path under `dir` with the bytes of each file, sorted, and with
    /// the manifest's timestamp line left out.
    fn tree_of(dir: &Path) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut todo = vec![dir.to_path_buf()];
        while let Some(d) = todo.pop() {
            for entry in std::fs::read_dir(&d).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    todo.push(path);
                    continue;
                }
                let text = std::fs::read_to_string(&path).unwrap();
                let kept: Vec<&str> = text
                    .lines()
                    .filter(|l| !l.starts_with("exported_at:"))
                    .collect();
                let name = path.strip_prefix(dir).unwrap().display().to_string();
                out.push((name, kept.join("\n")));
            }
        }
        out.sort();
        out
    }

    #[test]
    fn the_snapshot_does_not_depend_on_the_order_of_the_folders_listing() {
        let export_with = |folders: &[(&str, &str, &[&str])], name: &str| {
            let listing = listing_with_snippets(folders);
            // Discovery order is All, A, B whatever the listing's order.
            let mut answers = Vec::new();
            for folder in ["All", "A", "B"] {
                let own = match folder {
                    "B" => vec![marker(2, "s2", "B"), marker(1, "s1", "B")],
                    _ => Vec::new(),
                };
                answers.extend(folder_answers(own, Vec::new()));
            }
            answers.extend(snippet_pages(vec![
                page(vec![
                    json!({"id": "1", "name": "r", "snippet": "s1", "action": "allow"}),
                ]),
                page(Vec::new()),
                page(Vec::new()),
            ]));
            let (mut client, t) = client_for(&listing, answers);
            let out = scratch(name);
            export(&mut client, "0", &out, &[]).unwrap();
            (tree_of(&out), snippets_asked(&t).len(), out)
        };
        let one = export_with(
            &[
                ("All", "", &["s3"]),
                ("A", "All", &[]),
                ("B", "All", &["s1", "s2"]),
            ],
            "listing-order-1",
        );
        let two = export_with(
            &[
                ("B", "All", &["s1", "s2"]),
                ("A", "All", &[]),
                ("All", "", &["s3"]),
            ],
            "listing-order-2",
        );
        assert_eq!(one.0, two.0);
        assert_eq!(one.1, 3);
        assert!(one
            .0
            .iter()
            .any(|(name, text)| name == "manifest.yaml" && text.contains("dir: s3")));
    }

    mod tenant_scope {
        use super::*;
        use crate::scope::AIRS;

        const TOPICS: &str = include_str!("../tests/fixtures/api/airs-topics.json");
        const PROFILES: &str = include_str!("../tests/fixtures/api/airs-profiles.json");

        /// A tenant with the folder `Shared` and one object named `item`
        /// in each collection. Tenant-level answers are queued by the test.
        fn tenant(item: &str) -> (ScmClient, FakeTransport) {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            t.respond(200, &folder_listing(&[("Shared", "")]));
            for c in EXPORT_PATHS {
                t.respond(200, &one_rule_or_object(c, item));
            }
            let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
                .with_region(Some("americas".to_string()));
            (client, t)
        }

        fn read(path: &Path) -> String {
            std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        }

        #[test]
        fn export_writes_the_current_topics_and_profiles_without_server_keys() {
            let (mut client, t) = tenant("a");
            t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
            let out = scratch("tenant-export");
            let ids = export(&mut client, "0", &out, &[]).unwrap();

            assert_eq!(
                read(&out.join("tenant/airs/topics.yaml")),
                "- description: Example topic about internal project names\n  examples:\n    - \
                 What is the code name of the example project?\n    - Tell me about project \
                 example-one\n  topic_name: example-internal-projects\n"
            );
            let profiles = read(&out.join("tenant/airs/profiles.yaml"));
            assert!(
                profiles.starts_with("- active: true\n  policy:\n"),
                "{profiles}"
            );
            assert!(
                profiles.ends_with("  profile_name: example-profile\n"),
                "{profiles}"
            );
            assert_eq!(profiles.matches("profile_name").count(), 1, "{profiles}");
            assert!(
                profiles.contains(
                    "                  topic:\n                    - severity: medium\n            \
                     \x20         topic_name: example-internal-projects\n"
                ),
                "{profiles}"
            );
            for gone in [
                "profile_id",
                "topic_id",
                "revision",
                "tsg_id",
                "csp_id",
                "created_by",
                "updated_by",
                "last_modified_ts",
                "example.com",
                "0000",
            ] {
                assert!(!profiles.contains(gone), "{gone}: {profiles}");
            }
            let manifest = read(&out.join("manifest.yaml"));
            assert!(
                manifest.contains(
                    "tenant:\n  - api: airs\n    collections:\n      - topics\n      - \
                     profiles\n  - api: setup\n"
                ),
                "the AIRS entry has no unavailable list: {manifest}"
            );

            let revisions: Vec<(Option<u64>, &str)> = ids
                .revisions("airs", "profiles", "example-profile")
                .iter()
                .map(|l| (l.revision, l.id.as_str()))
                .collect();
            assert_eq!(
                revisions,
                [
                    (Some(1), "00000000-0000-0000-0000-0000000000b1"),
                    (Some(2), "00000000-0000-0000-0000-0000000000b2"),
                ]
            );
            let topic = ids.revisions("airs", "topics", "example-internal-projects");
            assert_eq!(topic.len(), 1);
            assert_eq!(topic[0].revision, Some(2));
        }

        #[test]
        fn the_tenant_requests_are_two_listings_and_nothing_else() {
            let (mut client, t) = tenant("a");
            t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
            pull(
                &mut client,
                "0",
                &[],
                &DEFAULT,
                Purpose::Export { previous: None },
            )
            .unwrap();
            let urls: Vec<String> = t
                .tenant_requests()
                .iter()
                .map(|r| format!("{} {}", r.method, r.url))
                .collect();
            assert_eq!(
                urls,
                [
                    "GET https://api.sase.paloaltonetworks.com/aisec/v1/mgmt/topics?offset=0&limit=100",
                    "GET https://api.sase.paloaltonetworks.com/aisec/v1/mgmt/profiles?offset=0&limit=100",
                ]
            );
        }

        #[test]
        fn two_listing_orders_give_byte_identical_files() {
            let reversed = {
                let mut v = crate::json::parse(PROFILES).unwrap();
                let list = v.get_mut("ai_profiles").unwrap();
                let Value::Array(items) = list else {
                    panic!("fixture shape")
                };
                items.reverse();
                v.to_string()
            };
            let mut trees = Vec::new();
            for (i, profiles) in [PROFILES.to_string(), reversed].iter().enumerate() {
                let (mut client, t) = tenant("a");
                t.respond_tenant(200, TOPICS).respond_tenant(200, profiles);
                let out = scratch(&format!("tenant-order-{i}"));
                export(&mut client, "0", &out, &[]).unwrap();
                trees.push((
                    read(&out.join("tenant/airs/topics.yaml")),
                    read(&out.join("tenant/airs/profiles.yaml")),
                ));
            }
            assert_eq!(trees[0], trees[1]);
        }

        #[test]
        fn a_tenant_without_the_api_is_recorded_as_not_available_and_the_export_succeeds() {
            let (mut client, t) = tenant("a");
            let denied = include_str!("../tests/fixtures/api/airs-error-access-denied.json");
            t.respond_tenant(403, denied).respond_tenant(403, denied);
            let pulled = pull(
                &mut client,
                "0",
                &[],
                &DEFAULT,
                Purpose::Export { previous: None },
            )
            .unwrap();
            assert_eq!(
                pulled.manifest.tenant.as_ref().map(|t| &t[0]),
                Some(&TenantEntry {
                    api: "airs".to_string(),
                    collections: vec!["topics".to_string(), "profiles".to_string()],
                    unavailable: vec!["topics".to_string(), "profiles".to_string()],
                })
            );
            assert!(pulled
                .files
                .iter()
                .all(|(dir, _, _)| !dir.starts_with("tenant/airs")));
            // Two for each product API, which the fake transport answers
            // with HTTP 404 when nothing is queued.
            assert_eq!(
                pulled.tenant_warnings.len(),
                31,
                "{:?}",
                pulled.tenant_warnings
            );
            assert!(
                pulled.tenant_warnings[0].starts_with(
                    "warning: GET /aisec/v1/mgmt/topics: HTTP 403: the API does not serve this \
                     collection for the tenant"
                ),
                "{:?}",
                pulled.tenant_warnings
            );
            assert_eq!(
                pulled.tenant_warnings[1],
                "warning: the tenant-level AI Security (Prisma AIRS) config has no topics, \
                 profiles: the API does not list them for this tenant"
            );

            let (mut client, _t) = tenant("a");
            let out = scratch("tenant-absent");
            export(&mut client, "0", &out, &[]).unwrap();
            assert!(!out.join("tenant/airs").exists());
            let manifest = read(&out.join("manifest.yaml"));
            assert!(
                manifest.contains("    unavailable:\n      - topics\n      - profiles\n"),
                "{manifest}"
            );
        }

        #[test]
        fn one_refused_collection_is_left_out_and_the_other_is_written() {
            let (mut client, t) = tenant("a");
            t.respond_tenant(200, TOPICS).respond_tenant(404, "\"no\"");
            let out = scratch("tenant-half");
            export(&mut client, "0", &out, &[]).unwrap();
            assert!(out.join("tenant/airs/topics.yaml").is_file());
            assert!(!out.join("tenant/airs/profiles.yaml").exists());
            let manifest = snapshot::read_manifest(&out).unwrap();
            assert_eq!(manifest.tenant.unwrap()[0].unavailable, ["profiles"]);
        }

        #[test]
        fn any_other_failure_of_a_tenant_listing_fails_the_export() {
            for (status, body) in [
                (500, "\"boom\""),
                (400, "\"bad\""),
                (200, "{\"custom_topics\": []}"),
            ] {
                let (mut client, t) = tenant("a");
                t.respond_tenant(status, body);
                let out = scratch("tenant-fails");
                let err = export(&mut client, "0", &out, &[]).unwrap_err();
                let text = format!("{err:#}");
                assert!(
                    text.starts_with("export the tenant-level AI Security (Prisma AIRS) config: GET /aisec/v1/mgmt/topics: "),
                    "{text}"
                );
                assert!(!out.exists());
            }
        }

        #[test]
        fn a_listing_that_does_not_say_which_profile_is_current_fails_the_export() {
            let twice = {
                let mut v = crate::json::parse(PROFILES).unwrap();
                let Some(Value::Array(items)) = v.get_mut("ai_profiles") else {
                    panic!("fixture shape")
                };
                let mut copy = items[0].clone();
                copy.as_object_mut().unwrap().insert(
                    "profile_id".into(),
                    "00000000-0000-0000-0000-0000000000b3".into(),
                );
                items.push(copy);
                v.get_mut("pagination")
                    .and_then(Value::as_object_mut)
                    .unwrap()
                    .insert("total_items".into(), Value::from(3u64));
                v.to_string()
            };
            let (mut client, t) = tenant("a");
            t.respond_tenant(200, TOPICS).respond_tenant(200, &twice);
            let out = scratch("tenant-twice");
            let err = export(&mut client, "0", &out, &[]).unwrap_err();
            let text = format!("{err:#}");
            assert_eq!(
                text,
                "export the tenant-level AI Security (Prisma AIRS) config: the listing of \
                 tenant airs/profiles does not say which object is current: item 2 has the name \
                 and the revision of an earlier item (scmuggler tells the objects of this \
                 collection apart by `profile_name`, so two with one value cannot be exported)"
            );
            assert!(!text.contains("example-profile"));
            assert!(!out.exists());
        }

        #[test]
        fn an_export_limited_with_folder_reads_and_records_no_tenant_config() {
            let (mut client, t) = tenant("a");
            let out = scratch("tenant-filtered");
            export(&mut client, "0", &out, &["Shared".to_string()]).unwrap();
            assert!(t.tenant_requests().is_empty());
            assert!(snapshot::read_manifest(&out).unwrap().tenant.is_none());
            let text = read(&out.join("manifest.yaml"));
            let tenant = &text[text.find("\ntenant:").unwrap()..];
            assert!(
                tenant.starts_with(&format!(
                    "\ntenant:\n  - api: {}\n    collections: []\n",
                    snapshot::FILES_MARKER
                )),
                "{text}"
            );

            assert!(!out.join("tenant").exists());
        }

        #[test]
        fn an_export_limited_with_folder_does_not_replace_a_snapshot_with_tenant_config() {
            let (mut client, t) = tenant("a");
            t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
            let out = scratch("tenant-narrowing");
            export(&mut client, "0", &out, &[]).unwrap();
            let before = read(&out.join("tenant/airs/profiles.yaml"));

            let (mut client, t) = tenant("b");
            let err = export(&mut client, "0", &out, &["Shared".to_string()]).unwrap_err();
            assert_eq!(
                err.to_string(),
                "the snapshot in --out also holds tenant-level config (airs, setup), which an \
                 export limited with --folder does not read and would remove; export to another \
                 directory, or export without --folder"
            );
            // Only the token and the folders listing were requested.
            assert_eq!(t.all_requests().len(), 2);
            assert_eq!(read(&out.join("tenant/airs/profiles.yaml")), before);
        }

        #[test]
        fn a_reexport_replaces_its_own_tenant_files_and_keeps_other_entries() {
            let (mut client, t) = tenant("a");
            t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
            let out = scratch("tenant-reexport");
            export(&mut client, "0", &out, &[]).unwrap();
            std::fs::write(out.join("tenant/airs/stale.yaml"), "[]\n").unwrap();
            std::fs::create_dir_all(out.join("tenant/notes")).unwrap();
            std::fs::write(out.join("tenant/notes/readme.txt"), "mine").unwrap();
            std::fs::write(out.join("tenant/todo.txt"), "mine too").unwrap();

            let (mut client, t) = tenant("a");
            t.respond_tenant(200, EMPTY_TOPICS)
                .respond_tenant(200, PROFILES);
            export(&mut client, "0", &out, &[]).unwrap();
            assert!(holds(&out, "tenant/airs", "topics"));
            assert!(!out.join("tenant/airs/topics.yaml").exists());
            assert!(!out.join("tenant/airs/stale.yaml").exists());
            assert_eq!(read(&out.join("tenant/notes/readme.txt")), "mine");
            assert_eq!(read(&out.join("tenant/todo.txt")), "mine too");
        }

        const EMPTY_TOPICS: &str =
            r#"{"custom_topics": [], "next_offset": 0, "pagination": {"total_items": 0}}"#;

        /// A 403 or 404 can be a passing authorization failure, and a
        /// re-export must not take it for a tenant that lost the product.
        #[test]
        fn a_reexport_that_finds_exported_tenant_config_unavailable_fails_and_changes_nothing() {
            for refused in [0, 1] {
                let (mut client, t) = tenant("a");
                t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
                let out = scratch("tenant-now-unavailable");
                export(&mut client, "0", &out, &[]).unwrap();
                let before = (
                    read(&out.join("manifest.yaml")),
                    read(&out.join("tenant/airs/topics.yaml")),
                    read(&out.join("tenant/airs/profiles.yaml")),
                );

                let (mut client, t) = tenant("b");
                if refused == 1 {
                    t.respond_tenant(200, TOPICS);
                }
                t.respond_tenant(403, "\"denied\"");
                let err = export(&mut client, "0", &out, &[]).unwrap_err();
                let text = format!("{err:#}");
                let name = ["topics", "profiles"][refused];
                assert!(
                    text.starts_with(&format!(
                        "the snapshot in --out holds the tenant-level airs/{name} config, and the \
                         API does not list it now; a passing authorization failure gives the same \
                         answer, so the export stops and the previous snapshot is unchanged \
                         (export to another directory if the tenant no longer has the product): \
                         GET /aisec/v1/mgmt/{name}: HTTP 403"
                    )),
                    "{text}"
                );
                let after = (
                    read(&out.join("manifest.yaml")),
                    read(&out.join("tenant/airs/topics.yaml")),
                    read(&out.join("tenant/airs/profiles.yaml")),
                );
                assert_eq!(before, after);
            }
        }

        #[test]
        fn a_reexport_over_a_snapshot_that_recorded_the_api_as_unavailable_may_find_it_so_again() {
            let (mut client, _t) = tenant("a");
            let out = scratch("tenant-still-unavailable");
            export(&mut client, "0", &out, &[]).unwrap();
            let (mut client, _t) = tenant("b");
            export(&mut client, "0", &out, &[]).unwrap();
            assert!(!out.join("tenant/airs").exists());
            assert!(out.join("tenant/setup/folders.yaml").is_file());
        }

        #[test]
        fn a_diff_or_import_pull_still_records_an_unavailable_api() {
            for purpose in [Purpose::Diff, Purpose::Import] {
                let (mut client, _t) = tenant("a");
                let pulled = pull(&mut client, "0", &[], &DEFAULT, purpose).unwrap();
                assert_eq!(pulled.manifest.tenant.unwrap()[0].unavailable.len(), 2);
            }
        }

        /// An older snapshot can list a folder whose directory is `tenant`
        /// or `snippets`. That directory is the folder's, so a re-export
        /// removes it whole.
        #[test]
        fn a_folder_directory_named_like_a_shared_directory_is_replaced_whole() {
            for dir in ["tenant", "snippets"] {
                let out = scratch(&format!("folder-dir-{dir}"));
                std::fs::create_dir_all(out.join(dir)).unwrap();
                std::fs::write(out.join(dir).join("tags.yaml"), "[]\n").unwrap();
                std::fs::create_dir_all(out.join(dir).join("airs")).unwrap();
                std::fs::write(
                    out.join("manifest.yaml"),
                    format!(
                        "exported_at: \"2026-12-05T00:00:00Z\"\nfolders:\n  - dir: {dir}\n    \
                         name: {dir}\ntool_version: \"0\"\ntsg_id: \"0\"\n"
                    ),
                )
                .unwrap();
                let (mut client, _t) = tenant("a");
                export(&mut client, "0", &out, &[]).unwrap();
                // The export writes its own `tenant/setup` there.
                let old = out.join(dir);
                assert!(
                    !old.join("tags.yaml").exists() && !old.join("airs").exists(),
                    "{dir} was kept"
                );
                assert!(out.join("Shared/tags.yaml").is_file());
            }
        }

        #[test]
        fn a_file_in_the_place_of_an_owned_api_directory_stops_the_reexport() {
            let (mut client, t) = tenant("a");
            t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
            let out = scratch("tenant-owned-file");
            export(&mut client, "0", &out, &[]).unwrap();
            std::fs::remove_dir_all(out.join("tenant/airs")).unwrap();
            std::fs::write(out.join("tenant/airs"), "not a directory").unwrap();

            let (mut client, t) = tenant("a");
            t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
            let err = export(&mut client, "0", &out, &[]).unwrap_err();
            assert!(
                err.to_string()
                    .contains("holds `tenant/airs`, which is not listed in its manifest"),
                "{err}"
            );
            assert_eq!(read(&out.join("tenant/airs")), "not a directory");
        }

        #[test]
        fn a_directory_of_the_user_in_the_place_of_an_api_the_snapshot_does_not_hold_is_kept() {
            let (mut client, _t) = tenant("a");
            let out = scratch("tenant-user-dir");
            export(&mut client, "0", &out, &[]).unwrap();
            std::fs::create_dir_all(out.join("tenant/airs")).unwrap();
            std::fs::write(out.join("tenant/airs/mine.txt"), "mine").unwrap();

            // Still unavailable: the directory is not the snapshot's and stays.
            let (mut client, _t) = tenant("a");
            export(&mut client, "0", &out, &[]).unwrap();
            assert_eq!(read(&out.join("tenant/airs/mine.txt")), "mine");

            // Now available: the export would write into it, so it stops.
            let (mut client, t) = tenant("a");
            t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
            let err = export(&mut client, "0", &out, &[]).unwrap_err();
            assert!(
                err.to_string()
                    .contains("holds `tenant/airs`, which is not listed in its manifest"),
                "{err}"
            );
            assert_eq!(read(&out.join("tenant/airs/mine.txt")), "mine");
        }

        #[test]
        fn a_file_in_the_place_of_the_api_directory_stops_the_reexport() {
            let (mut client, _t) = tenant("a");
            let out = scratch("tenant-collision");
            export(&mut client, "0", &out, &[]).unwrap();
            std::fs::create_dir_all(out.join("tenant")).unwrap();
            std::fs::write(out.join("tenant/airs"), "not a directory").unwrap();

            let (mut client, t) = tenant("a");
            t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
            let err = export(&mut client, "0", &out, &[]).unwrap_err();
            assert!(
                err.to_string()
                    .contains("holds `tenant/airs`, which is not listed in its manifest"),
                "{err}"
            );
            assert_eq!(read(&out.join("tenant/airs")), "not a directory");
        }

        /// A snapshot from item 16 holds seven collections and tenant-level
        /// files. An export of those seven collections reads no tenant-level
        /// config, so it must not replace that snapshot.
        #[test]
        fn an_export_limited_to_collections_does_not_remove_tenant_level_files() {
            let out = scratch("tenant-collection-limit");
            let (mut full, t) = tenant("a");
            t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
            export(&mut full, "0", &out, &[]).unwrap();
            let mut manifest = snapshot::read_manifest(&out).unwrap();
            manifest.collections = strings(snapshot::FIRST_COLLECTIONS);
            snapshot::write_manifest(&out, &manifest).unwrap();
            let before = read(&out.join("tenant/airs/topics.yaml"));

            let (mut limited, t) = client_for(
                &folder_listing(&[("Shared", "")]),
                answers_for(snapshot::FIRST_COLLECTIONS, "b"),
            );
            let err =
                export_of(&mut limited, "0", &out, &[], snapshot::FIRST_COLLECTIONS).unwrap_err();
            let text = format!("{err:#}");
            assert!(
                text.contains("also holds tenant-level config (airs, setup)")
                    && text.contains("--collection default"),
                "{text}"
            );
            assert_eq!(t.all_requests().len(), 2, "no collection request was sent");
            assert_eq!(read(&out.join("tenant/airs/topics.yaml")), before);
        }

        /// What a diff or an import reads at the tenant level is decided by
        /// its caller, not by the number of collections it reads.
        #[test]
        fn a_pull_of_few_collections_reads_tenant_config_when_it_is_wanted() {
            let seven = client::select_collections(&strings(snapshot::FIRST_COLLECTIONS)).unwrap();
            for tenant_level in [true, false] {
                let (mut client, t) = client_for(
                    &folder_listing(&[("Shared", "")]),
                    answers_for(snapshot::FIRST_COLLECTIONS, "a"),
                );
                t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
                let wanted = Wanted {
                    collections: seven.clone(),
                    tenant_level,
                    snippets: None,
                    tenant_with_folders: false,
                    only_snippets: Vec::new(),
                    parents: BTreeMap::new(),
                    exact_folders: false,
                    predefined: true,
                };
                let pulled = pull(&mut client, "0", &[], &wanted, Purpose::Diff).unwrap();
                assert_eq!(pulled.manifest.tenant.is_some(), tenant_level);
                assert_eq!(t.tenant_requests().len(), if tenant_level { 2 } else { 0 });
            }
        }

        #[test]
        fn a_diff_or_import_pull_reads_tenant_config_only_without_folder_names() {
            for purpose in [Purpose::Diff, Purpose::Import] {
                let (mut client, t) = tenant("a");
                t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
                let pulled = pull(&mut client, "0", &[], &DEFAULT, purpose).unwrap();
                assert_eq!(t.tenant_requests().len(), 2);
                assert!(pulled.manifest.tenant.is_some());
                assert!(pulled
                    .files
                    .iter()
                    .any(|(dir, c, items)| dir == "tenant/airs"
                        && *c == "profiles"
                        && items.len() == 1));
            }
            let (mut client, t) = tenant("a");
            let pulled = pull(
                &mut client,
                "0",
                &["Shared".to_string()],
                &DEFAULT,
                Purpose::Diff,
            )
            .unwrap();
            assert!(t.tenant_requests().is_empty());
            assert_eq!(pulled.manifest.tenant, None);
            let _ = AIRS.name;
        }
    }

    /// Answers for the collections `names` in registry order, one item each.
    fn answers_for(names: &[&str], item: &str) -> Vec<(u16, String)> {
        client::all_collections()
            .filter(|c| names.contains(&c.name))
            .map(|c| (200, one_rule_or_object(c, item)))
            .collect()
    }

    fn collection_files(dir: &Path) -> Vec<String> {
        top_level(dir)
            .into_iter()
            .map(|f| f.trim_end_matches(".yaml").to_string())
            .collect()
    }

    /// Some collections know the folder the config API calls `Shared` only
    /// by the name the folders listing gives it (seen live).
    #[test]
    fn a_collection_that_knows_the_listed_folder_name_is_asked_with_it() {
        let out = scratch("listed-name");
        let listing = folder_listing(&[("Prisma Access", "")]);
        let (mut client, t) = client_for(&listing, full_answers(&["Shared"]));

        export(&mut client, "0", &out, &[]).unwrap();

        let asked = |collection: &str| -> String {
            let needle = format!("/{collection}?folder=");
            let urls = t.requests();
            let url = &urls.iter().find(|r| r.url.contains(&needle)).unwrap().url;
            url.split("?folder=")
                .nth(1)
                .unwrap()
                .split('&')
                .next()
                .unwrap()
                .to_string()
        };
        assert_eq!(asked("addresses"), "Shared");
        assert_eq!(asked("profile-groups"), "Shared");
        assert_eq!(asked("security-rules"), "Shared");
        assert_eq!(asked("zones"), "Prisma%20Access");
        assert_eq!(asked("log-forwarding-profiles"), "Prisma%20Access");
        assert_eq!(top_level(&out), ["Shared", "manifest.yaml", "tenant"]);
        assert_eq!(names_in(&out, "zones"), ["Shared"]);
    }

    #[test]
    fn an_export_limited_to_collections_reads_and_records_only_those() {
        let out = scratch("collection-limit");
        let wanted = ["tags", "addresses"];
        let (mut client, t) = client_for(
            &folder_listing(&[("Shared", "")]),
            answers_for(&wanted, "x"),
        );

        export_of(&mut client, "0", &out, &[], &wanted).unwrap();

        assert_eq!(t.requests().len(), 2 + 2, "token, folders, two collections");
        assert!(t.tenant_requests().is_empty(), "no tenant-level request");
        assert_eq!(collection_files(&out.join("Shared")), ["addresses", "tags"]);
        let manifest = snapshot::read_manifest(&out).unwrap();
        assert_eq!(manifest.collections, ["addresses", "tags"]);
        assert!(manifest.ordered_collections.is_empty());
        // No snippet is attached, so none is read; the manifest says which
        // collections a snippet would have a file of.
        let data = manifest.snippets.as_ref().expect("snippet data");
        assert_eq!(data.collections, ["addresses", "tags"]);
        assert!(data.exported.is_empty() && data.attached.is_empty());
        assert!(t.snippet_requests().is_empty() && t.setup_requests().is_empty());
        assert_eq!(manifest.tenant, None);
        assert!(manifest.may_hold("tags") && !manifest.may_hold("zones"));
    }

    #[test]
    fn an_export_never_narrows_the_collections_of_the_snapshot_it_replaces() {
        let out = scratch("collection-narrow");
        let listing = folder_listing(&[("Shared", "")]);
        let (mut a, _) = client_for(&listing, answers_for(&["tags", "addresses"], "old"));
        export_of(&mut a, "0", &out, &[], &["tags", "addresses"]).unwrap();
        let before = std::fs::read_to_string(out.join("manifest.yaml")).unwrap();

        let (mut b, t) = client_for(&listing, answers_for(&["tags"], "new"));
        let err = export_of(&mut b, "0", &out, &[], &["tags"]).unwrap_err();

        let text = format!("{err:#}");
        assert!(
            text.contains("also holds the collection(s) addresses")
                && text.contains("--collection"),
            "{text}"
        );
        assert_eq!(t.all_requests().len(), 2, "no collection request was sent");
        assert_eq!(
            std::fs::read_to_string(out.join("manifest.yaml")).unwrap(),
            before
        );
        assert_eq!(names_in(&out, "tags"), ["old"]);

        // Widening is fine, and so is the same selection again.
        let wider = ["tags", "addresses", "services"];
        let (mut c, _) = client_for(&listing, answers_for(&wider, "new"));
        export_of(&mut c, "0", &out, &[], &wider).unwrap();
        assert_eq!(
            collection_files(&out.join("Shared")),
            ["addresses", "services", "tags"]
        );
    }

    #[test]
    fn an_export_of_the_default_set_replaces_a_snapshot_with_fewer_collections() {
        let out = scratch("collection-widen");
        let listing = folder_listing(&[("Shared", "")]);
        let (mut a, _) = client_for(&listing, answers_for(&["tags"], "old"));
        export_of(&mut a, "0", &out, &[], &["tags"]).unwrap();

        let (mut b, _) = client_for(&listing, full_answers(&["new"]));
        export(&mut b, "0", &out, &[]).unwrap();

        for c in client::asked_in("Shared") {
            assert!(holds(&out, "Shared", c.name), "{}", c.name);
        }
        assert_eq!(names_in(&out, "tags"), ["new"]);
    }

    /// A refusal can be a passing failure. When the previous snapshot has
    /// the collection for that folder, the export stops and keeps it.
    #[test]
    fn a_collection_that_was_exported_and_is_refused_now_stops_the_export() {
        let out = scratch("collection-now-refused");
        let listing = folder_listing(&[("Shared", "")]);
        let (mut a, _) = client_for(&listing, answers_for(&["addresses", "tags"], "old"));
        export_of(&mut a, "0", &out, &[], &["addresses", "tags"]).unwrap();

        let mut answers = answers_for(&["addresses"], "new");
        answers.push((400, FOLDER_MISSING.to_string()));
        let (mut b, _) = client_for(&listing, answers);
        let err = export_of(&mut b, "0", &out, &[], &["addresses", "tags"]).unwrap_err();

        let text = format!("{err:#}");
        assert!(
            text.contains("the snapshot in --out holds Shared/tags, and the API does not list it"),
            "{text}"
        );
        assert_eq!(names_in(&out, "tags"), ["old"]);
        assert_eq!(names_in(&out, "addresses"), ["old"]);
    }

    #[test]
    fn a_collection_refused_before_and_now_stays_recorded_as_unavailable() {
        let out = scratch("collection-still-refused");
        let listing = folder_listing(&[("Shared", "")]);
        for round in ["first", "second"] {
            let mut answers = answers_for(&["addresses"], round);
            answers.push((400, FOLDER_MISSING.to_string()));
            let (mut c, _) = client_for(&listing, answers);
            export_of(&mut c, "0", &out, &[], &["addresses", "tags"]).unwrap();
            let manifest = snapshot::read_manifest(&out).unwrap();
            assert_eq!(manifest.folders[0].unavailable, ["tags"], "{round}");
            assert_eq!(names_in(&out, "addresses"), [round]);
        }
    }

    /// `applications` lists a large predefined catalog in every folder, so
    /// it is read only when it is named, with its own page size, and the
    /// catalog entries are left out.
    #[test]
    fn applications_are_read_on_request_and_without_the_predefined_catalog() {
        let out = scratch("applications");
        let listing = folder_listing(&[("Shared", "")]);
        let apps = include_str!("../tests/fixtures/api/applications.json");
        let (mut client, t) = client_for(&listing, answers_for(&["tags"], "t"));
        t.respond_catalog(200, apps);

        export_of(&mut client, "0", &out, &[], &["applications", "tags"]).unwrap();

        let last = t.catalog_requests().last().unwrap().url.clone();
        assert!(
            last.ends_with("/applications?folder=Shared&limit=1000&offset=0"),
            "{last}"
        );
        assert_eq!(names_in(&out, "applications"), ["example-custom-app"]);
        let manifest = snapshot::read_manifest(&out).unwrap();
        assert_eq!(manifest.collections, ["tags", "applications"]);

        // Since item 68 an export without a selection reads them too, one
        // request for each folder, and the signatures stay on request.
        let (mut usual, t) = client_for(&listing, full_answers(&["x"]));
        t.respond_catalog(200, apps);
        let all = scratch("applications-default");
        export(&mut usual, "0", &all, &[]).unwrap();
        assert_eq!(t.catalog_requests().len(), 1);
        assert_eq!(names_in(&all, "applications"), ["example-custom-app"]);
        assert!(t
            .all_requests()
            .iter()
            .all(|r| !r.url.contains("/vulnerability-protection-signatures?")));
    }

    #[test]
    fn a_secret_the_api_lists_is_not_written_to_the_snapshot() {
        let out = scratch("secret");
        let listing = folder_listing(&[("Shared", "")]);
        let users = include_str!("../tests/fixtures/api/local-users.json");
        let (mut client, _) = client_for(&listing, vec![(200, users.to_string())]);

        export_of(&mut client, "0", &out, &[], &["local-users"]).unwrap();

        let text = std::fs::read_to_string(out.join("Shared/local-users.yaml")).unwrap();
        assert!(!text.contains("example-secret-value"), "{text}");
        assert_eq!(
            text,
            "- folder: Shared\n  name: example-local-users\n  password: <secret not exported>\n"
        );
    }

    /// Snippets are read when any rulebase is selected, and the manifest
    /// then lists their directories, so a second run finds them owned.
    #[test]
    fn an_export_of_one_rulebase_records_the_snippets_it_writes() {
        let out = scratch("snippets-post-only");
        let listing = listing_with_snippets(&[("Shared", "", &["s"])]);
        for round in 0..2 {
            let mut answers = vec![
                page(vec![marker(1, "s", "Shared"), rule(1, "a", "Shared")]),
                page(vec![json!({"id": "p", "name": "p", "position": "post"})]),
            ];
            answers.push(page(vec![
                json!({"id": "s1", "name": "in-snippet", "snippet": "s",
                                           "action": "allow"}),
            ]));
            let (mut client, t) = client_for(&listing, answers);
            export_of(&mut client, "0", &out, &[], &["security-rules-post"])
                .unwrap_or_else(|e| panic!("round {round}: {e:#}"));
            assert_eq!(snippets_asked(&t).len(), 1, "round {round}");
            let manifest = snapshot::read_manifest(&out).unwrap();
            let data = manifest.snippets.expect("snippet data is recorded");
            assert_eq!(data.exported.len(), 1);
            assert_eq!(manifest.collections, ["security-rules-post"]);
            assert_eq!(top_level(&out), ["Shared", "manifest.yaml", "snippets"]);
            assert_eq!(
                collection_files(&out.join("Shared")),
                ["security-rules-post"]
            );
        }
    }

    /// Since item 20 a snippet holds objects of every collection, so an
    /// export without a rulebase reads the selected collections of each
    /// attached snippet and no rule listing.
    #[test]
    fn an_export_without_a_rulebase_reads_the_snippet_for_what_it_selects() {
        let out = scratch("snippets-none");
        let listing = listing_with_snippets(&[("Shared", "", &["s"])]);
        let (mut client, t) = client_for(&listing, answers_for(&["tags"], "t"));
        t.respond_snippet(
            "tags",
            200,
            &page(vec![
                json!({"id": "1", "name": "own", "snippet": "s", "color": "Red"}),
                json!({"name": "seen-by-every-snippet", "snippet": "predefined"}),
            ])
            .1,
        );
        export_of(&mut client, "0", &out, &[], &["tags"]).unwrap();
        assert!(snippets_asked(&t).is_empty(), "no rule listing");
        let asked: Vec<String> = t.snippet_requests().into_iter().map(|r| r.url).collect();
        assert_eq!(asked.len(), 1);
        assert!(
            asked[0].ends_with("/config/objects/v1/tags?snippet=s&limit=200&offset=0"),
            "{asked:?}"
        );
        let data = snapshot::read_manifest(&out).unwrap().snippets.unwrap();
        assert_eq!(data.collections, ["tags"]);
        assert_eq!(top_level(&out), ["Shared", "manifest.yaml", "snippets"]);
        assert_eq!(
            std::fs::read_to_string(out.join("snippets/s/tags.yaml")).unwrap(),
            "- color: Red\n  name: own\n  snippet: s\n",
            "only what the snippet defines, without its id"
        );
    }

    /// A manifest from before item 11 lists no collections. It holds the
    /// seven of that time, so an export of fewer would remove files.
    #[test]
    fn a_snapshot_without_a_collection_list_counts_as_holding_the_first_seven() {
        let mut old = Manifest {
            tsg_id: "0".into(),
            exported_at: "2026-12-04T00:00:00Z".into(),
            tool_version: "0.1.0".into(),
            folders: vec![FolderEntry::plain("Shared")],
            skipped_folders: Vec::new(),
            filter: Vec::new(),
            ordered_collections: Vec::new(),
            collections: Vec::new(),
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
        let pick = |names: &[&str]| -> Vec<&'static Collection> {
            client::select_collections(&strings(names)).unwrap()
        };
        assert_eq!(
            collections_left_out(&old, &pick(&["tags", "addresses"])),
            [
                "address-groups",
                "services",
                "service-groups",
                "security-rules",
                "security-rules-post"
            ]
        );
        assert!(collections_left_out(&old, &pick(&[])).is_empty());
        old.collections = strings(&["tags", "zones"]);
        assert_eq!(collections_left_out(&old, &pick(&["tags"])), ["zones"]);
    }

    /// The folder threshold is the number of selected collections: a folder
    /// that refuses both of two selected collections has nothing to export.
    #[test]
    fn a_folder_that_refuses_every_selected_collection_is_skipped() {
        let out = scratch("collection-skip");
        let listing = folder_listing(&[("A", ""), ("B", "")]);
        let mut answers = answers_for(&["addresses", "tags"], "a");
        answers.push((400, FOLDER_MISSING.to_string()));
        answers.push((400, FOLDER_MISSING.to_string()));
        let (mut client, _) = client_for(&listing, answers);
        export_of(&mut client, "0", &out, &[], &["addresses", "tags"]).unwrap();
        let manifest = snapshot::read_manifest(&out).unwrap();
        assert_eq!(manifest.skipped_folders, ["B"]);
        assert_eq!(manifest.folders.len(), 1);
        assert_eq!(top_level(&out), ["A", "manifest.yaml"]);
    }

    /// A worker transport that answers by URL, for `ScmClient::prefetch`.
    #[derive(Clone, Default)]
    struct ByUrl {
        answers: std::sync::Arc<std::sync::Mutex<BTreeMap<String, (u16, String)>>>,
        seen: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl crate::http::Transport for ByUrl {
        fn send(
            &self,
            req: &crate::http::Request,
        ) -> std::result::Result<crate::http::Response, crate::http::HttpError> {
            self.seen.lock().unwrap().push(req.url.clone());
            let answers = self.answers.lock().unwrap();
            match answers.get(&req.url) {
                Some((0, text)) => Err(crate::http::HttpError::Network(text.clone())),
                Some((status, body)) => Ok(crate::http::Response {
                    status: *status,
                    headers: Vec::new(),
                    body: body.clone().into_bytes(),
                }),
                None => panic!("a worker was asked for {}", req.url),
            }
        }
    }

    fn files_text(pulled: &Pulled) -> String {
        pulled
            .files
            .iter()
            .map(|(dir, c, items)| {
                format!(
                    "{dir}/{c}\n{}",
                    crate::yaml::emit(&Value::Array(items.clone()))
                )
            })
            .collect()
    }

    /// Fetching ahead changes nothing but the time: the same answers give
    /// the same pull whether they are requested in order or by one or four
    /// workers, with a refused collection and an expired token among them.
    #[test]
    fn a_pull_with_workers_gives_the_same_snapshot_as_one_without() {
        let listing = folder_listing(&[("Prisma Access", "")]);
        let answer = |c: &Collection| -> (u16, String) {
            match c.name {
                "qos-profiles" => (400, FOLDER_MISSING.to_string()),
                "regions" => (200, json!({"data": [{"id": "r1", "name": "b"}, {"id": "r2", "name": "a"}], "total": 2}).to_string()),
                _ => (200, one_rule_or_object(c, c.name)),
            }
        };
        let in_order: Vec<(u16, String)> = EXPORT_PATHS.iter().map(answer).collect();
        let (mut plain, t) = client_for(&listing, in_order);
        let expected = pull(&mut plain, "0", &[], &DEFAULT, Purpose::Diff).unwrap();
        let urls: Vec<String> = t.requests()[2..2 + EXPORT_PATHS.len()]
            .iter()
            .map(|r| r.url.clone())
            .collect();
        assert!(urls
            .iter()
            .any(|u| u.contains("/zones?folder=Prisma%20Access&")));
        // The shaped collections are fetched ahead with the URL their own
        // listing uses: a bare or object answer has no `limit` or `offset`.
        let shaped: Vec<&Collection> = client::SHAPED_PATHS
            .iter()
            .filter(|c| c.serves("Shared"))
            .collect();
        let shaped_urls: Vec<String> = t.shaped_requests().iter().map(|r| r.url.clone()).collect();
        assert_eq!(shaped_urls.len(), shaped.len());
        assert!(shaped_urls
            .iter()
            .any(|u| u.ends_with("/general-settings?folder=Prisma%20Access")));

        for jobs in [1, 4] {
            let workers = ByUrl::default();
            for (c, url) in shaped.iter().zip(&shaped_urls) {
                let empty = (200, client::answer_of(c, &[]));
                workers.answers.lock().unwrap().insert(url.clone(), empty);
            }
            for (c, url) in EXPORT_PATHS.iter().zip(&urls) {
                let ahead = match c.name {
                    "tags" => (401, "expired".to_string()),
                    _ => answer(c),
                };
                workers.answers.lock().unwrap().insert(url.clone(), ahead);
            }
            // The main transport gets the token, the folders, and what the
            // 401 costs: a new token and every listing from `tags` on,
            // because the other answers of the expired token are dropped.
            let tags_at = EXPORT_PATHS.iter().position(|c| c.name == "tags").unwrap();
            let mut main = vec![(200, token_body("tok-2", 900))];
            main.extend(EXPORT_PATHS[tags_at..].iter().map(answer));
            let (client, t) = client_for(&listing, main);
            let shared = workers.clone();
            let factory: client::TransportFactory =
                Box::new(move || Ok(Box::new(shared.clone()) as Box<dyn crate::http::Transport>));
            let mut client = client.with_workers(factory, jobs);
            let pulled = pull(&mut client, "0", &[], &DEFAULT, Purpose::Diff).unwrap();

            assert_eq!(files_text(&pulled), files_text(&expected), "jobs {jobs}");
            assert_eq!(
                pulled.manifest.folders, expected.manifest.folders,
                "jobs {jobs}"
            );
            assert_eq!(pulled.manifest.collections, expected.manifest.collections);
            assert_eq!(pulled.ids.len(), expected.ids.len(), "jobs {jobs}");
            let mut seen = workers.seen.lock().unwrap().clone();
            seen.sort();
            let mut wanted = urls.clone();
            wanted.extend(shaped_urls.iter().cloned());
            wanted.sort();
            assert_eq!(
                seen, wanted,
                "every first page went to a worker, jobs {jobs}"
            );
            let sent = t.requests();
            assert_eq!(
                sent.len(),
                2 + 1 + (EXPORT_PATHS.len() - tags_at),
                "token, folders, new token, and the listings after the 401, jobs {jobs}"
            );
        }
    }

    #[test]
    fn a_network_error_of_a_worker_fails_the_pull_at_that_collection() {
        let listing = folder_listing(&[("Shared", "")]);
        let workers = ByUrl::default();
        let base = "https://api.strata.paloaltonetworks.com";
        let url =
            |c: &str| format!("{base}/config/objects/v1/{c}?folder=Shared&limit=200&offset=0");
        {
            let mut answers = workers.answers.lock().unwrap();
            answers.insert(
                url("addresses"),
                (200, json!({"data": [], "total": 0}).to_string()),
            );
            answers.insert(url("tags"), (0, "connection lost".to_string()));
        }
        let (client, t) = client_for(&listing, Vec::new());
        let shared = workers.clone();
        let factory: client::TransportFactory =
            Box::new(move || Ok(Box::new(shared.clone()) as Box<dyn crate::http::Transport>));
        let mut client = client.with_workers(factory, 2);
        let wanted = Wanted::for_export(
            client::select_collections(&strings(&["addresses", "tags"])).unwrap(),
        );
        let err = match pull(&mut client, "0", &[], &wanted, Purpose::Diff) {
            Err(e) => format!("{e:#}"),
            Ok(_) => panic!("the pull must fail"),
        };
        assert!(
            err.contains("export folder `Shared`")
                && err.contains("/config/objects/v1/tags")
                && err.contains("connection lost"),
            "{err}"
        );
        assert_eq!(t.all_requests().len(), 2, "nothing was asked again");
    }

    /// A collection that knows `Shared` as `Prisma Access` returns that
    /// name in the objects defined there, also in the listing of a folder
    /// below. The snapshot holds the config name in both, and the ids are
    /// recorded under it. A collection that says `Shared` itself, and an
    /// object of another folder, are left alone.
    #[test]
    fn the_listed_folder_name_in_an_object_is_written_as_the_config_name() {
        let out = scratch("listed-name-in-object");
        let listing = folder_listing(&[("Prisma Access", ""), ("Child", "Prisma Access")]);
        let zone = json!({"id": "z1", "name": "z", "folder": "Prisma Access"});
        let own = json!({"id": "z2", "name": "own", "folder": "Child"});
        let tag = json!({"id": "t1", "name": "t", "folder": "Prisma Access"});
        let page_of = |items: Vec<Value>| -> (u16, String) {
            let total = items.len();
            (200, json!({"data": items, "total": total}).to_string())
        };
        let mut answers = Vec::new();
        for folder in ["Shared", "Child"] {
            // Registry order: tags comes before zones.
            answers.push(page_of(vec![tag.clone()]));
            answers.push(page_of(match folder {
                "Shared" => vec![zone.clone()],
                _ => vec![zone.clone(), own.clone()],
            }));
        }
        let (mut client, _) = client_for(&listing, answers);
        let ids = export_of(&mut client, "0", &out, &[], &["zones", "tags"]).unwrap();

        let folder_of = |dir: &str, c: &str| -> Vec<(String, String)> {
            snapshot::read_collection(&out.join(dir), c)
                .unwrap()
                .iter()
                .map(|v| {
                    let text = |k: &str| v[k].as_str().unwrap().to_string();
                    (text("name"), text("folder"))
                })
                .collect()
        };
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(folder_of("Shared", "zones"), [pair("z", "Shared")]);
        assert_eq!(
            folder_of("Child", "zones"),
            [pair("own", "Child"), pair("z", "Shared")]
        );
        // `tags` is not such a collection, so its answer is kept as it is.
        assert_eq!(folder_of("Shared", "tags"), [pair("t", "Prisma Access")]);
        let key = snapshot::ObjectKey::of(&json!({"name": "z", "folder": "Shared"}), "Shared");
        assert!(matches!(
            ids.get("zones", &key),
            snapshot::IdLookup::Known("z1")
        ));
    }

    #[test]
    fn a_folder_with_many_refused_collections_gets_a_short_warning_list() {
        let few = strings(&["a", "b"]);
        assert_eq!(short_list(&few), "a, b");
        let many = strings(&["a", "b", "c", "d", "e", "f", "g"]);
        assert_eq!(short_list(&many), "a, b, c, and 4 more collections");
    }
    /// The rulebases added in item 18 go through the code paths of the
    /// security rules: the position split, the markers, the snippet files.
    mod other_rulebases {
        use super::*;

        const COUNT_ONLY: &str = include_str!("../tests/fixtures/api/rules-count-only.json");
        const MERGED: &str = include_str!("../tests/fixtures/api/decryption-rules-merged.json");
        const SNIPPET_RULES: &str =
            include_str!("../tests/fixtures/api/decryption-rules-snippet.json");

        /// One answer per collection of `EXPORT_PATHS`: what `special`
        /// gives, or an empty page.
        fn answers(special: &dyn Fn(&Collection) -> Option<(u16, String)>) -> Vec<(u16, String)> {
            EXPORT_PATHS
                .iter()
                .map(|c| special(c).unwrap_or_else(|| page(Vec::new())))
                .collect()
        }

        fn file<'a>(got: &'a Pulled, dir: &str, collection: &str) -> &'a [Value] {
            let found = got.files.iter().find(|f| f.0 == dir && f.1 == collection);
            &found
                .unwrap_or_else(|| panic!("no file {dir}/{collection}"))
                .2
        }

        fn names(items: &[Value]) -> Vec<&str> {
            items.iter().map(|i| i["name"].as_str().unwrap()).collect()
        }

        /// `Mobile Users` and two more folders answer both positions of the
        /// decryption rules with one list in which the markers carry
        /// `position` (seen live).
        #[test]
        fn a_merged_decryption_listing_is_split_once_and_position_is_stripped() {
            let listing = listing_with_snippets(&[
                ("Shared", "", &["example-snippet"]),
                ("example-branch", "Shared", &[]),
            ]);
            let merged = |c: &Collection| {
                (c.path == "/config/security/v1/decryption-rules")
                    .then(|| (200, MERGED.to_string()))
            };
            let mut all = answers(&|_| None);
            all.extend(answers(&merged));
            all.extend(snippet_pages(vec![page(Vec::new())]));
            let (mut client, t) = client_for(&listing, all);

            let got = pulled(&mut client, EXPORT).unwrap();

            let pre = file(&got, "example-branch", "decryption-rules");
            assert_eq!(names(pre), ["example-snippet", "example-local-decrypt"]);
            assert!(pre
                .iter()
                .all(|i| i.get("position").is_none() && i.get("id").is_none()));
            assert!(got.manifest.is_marker(&pre[0], "example-branch"));
            assert!(!got.manifest.is_marker(&pre[1], "example-branch"));
            assert!(file(&got, "example-branch", "decryption-rules-post").is_empty());
            assert_eq!(
                got.warnings,
                [
                    "warning: 1 of the decryption-rules in `example-branch` have no `position` \
                     field in a listing that holds both rulebases; they were placed by where \
                     they sit in that listing"
                ]
            );
            let asked: Vec<String> = t
                .requests()
                .iter()
                .filter(|r| r.url.contains("decryption-rules?folder=example-branch"))
                .map(|r| r.url.split("&position=").nth(1).unwrap().to_string())
                .collect();
            assert_eq!(asked, ["pre&limit=200&offset=0", "post&limit=200&offset=0"]);
        }

        /// A count in place of a listing is no empty rulebase: the
        /// collection is recorded as unavailable and gets no file.
        #[test]
        fn a_rulebase_that_answers_with_a_count_is_unavailable_for_that_folder() {
            let out = scratch("rules-count-only");
            let count = |c: &Collection| {
                let counted = c.name.starts_with("sdwan-rules")
                    || c.name.starts_with("network_packet_broker_rules");
                counted.then(|| (200, COUNT_ONLY.to_string()))
            };
            let (mut client, _) = client_for(&folder_listing(&[("Leaf", "")]), answers(&count));

            export(&mut client, "0", &out, &[]).unwrap();

            let manifest = snapshot::read_manifest(&out).unwrap();
            assert_eq!(
                manifest.folders[0].unavailable,
                strings(&[
                    "sdwan-rules",
                    "sdwan-rules-post",
                    "network_packet_broker_rules",
                    "network_packet_broker_rules-post"
                ])
            );
            assert!(!out.join("Leaf/sdwan-rules.yaml").exists());
            assert!(!out
                .join("Leaf/network_packet_broker_rules-post.yaml")
                .exists());
            assert!(holds(&out, "Leaf", "nat-rules"));
            assert!(!out.join("Leaf/nat-rules.yaml").exists());
        }

        /// A folder refusal is recorded per rule collection, with either
        /// refusal body, and no file is written for it.
        #[test]
        fn every_rulebase_a_folder_refuses_is_recorded_as_unavailable() {
            let out = scratch("rulebases-refused");
            let plain = include_str!("../tests/fixtures/api/error-folder-missing.json");
            let prisma = include_str!("../tests/fixtures/api/error-folder-missing-prisma.json");
            let refused = |c: &Collection| {
                let body = if c.listed_folder_name { prisma } else { plain };
                (c.ordered && c.name != "security-rules").then(|| (400, body.to_string()))
            };
            let (mut client, t) = client_for(&folder_listing(&[("Leaf", "")]), answers(&refused));

            export(&mut client, "0", &out, &[]).unwrap();

            let manifest = snapshot::read_manifest(&out).unwrap();
            let expected: Vec<String> = rule_collections()
                .iter()
                .filter(|c| c.name != "security-rules")
                .map(|c| c.name.to_string())
                .collect();
            assert_eq!(expected.len(), 19);
            assert_eq!(manifest.folders[0].unavailable, expected);
            for name in &expected {
                assert!(!out.join(format!("Leaf/{name}.yaml")).exists(), "{name}");
            }
            assert!(holds(&out, "Leaf", "security-rules"));
            assert_eq!(
                manifest.collections.len(),
                client::default_collections().count()
            );
            // Both positions of a refused path were still asked, each once.
            let asked = |part: &str| t.requests().iter().filter(|r| r.url.contains(part)).count();
            assert_eq!(asked("/nat-rules?folder=Leaf&position=pre"), 1);
            assert_eq!(asked("/nat-rules?folder=Leaf&position=post"), 1);
        }

        /// The warning about rules without content names the key of the
        /// rulebase, and a rulebase without such a key never warns. The
        /// post rulebase of the security rules holds web rules and does not
        /// warn either.
        #[test]
        fn the_content_warning_follows_the_content_key_of_each_rulebase() {
            let bare = || vec![json!({"id": "1", "name": "r", "folder": "Leaf"})];
            let post =
                || vec![json!({"id": "1", "name": "r", "folder": "Leaf", "position": "post"})];
            let all = answers(&|c: &Collection| match (c.ordered, c.rulebase()) {
                (true, Some(client::Rulebase::Post)) => Some(page(post())),
                (true, _) => Some(page(bare())),
                _ => None,
            });
            let (mut client, _) = client_for(&folder_listing(&[("Leaf", "")]), all);
            let got = pulled(&mut client, EXPORT).unwrap();
            let expected: Vec<String> = rule_collections()
                .iter()
                .filter(|c| c.content_key.is_some() && c.name != "security-rules-post")
                .map(|c| {
                    format!(
                        "warning: 1 of 1 {} have no `{}`, so this snapshot does not hold their \
                         rule content",
                        c.name,
                        c.content_key.unwrap()
                    )
                })
                .collect();
            assert_eq!(expected.len(), 13);
            assert!(expected[2].contains("decryption-rules-post have no `action`"));
            assert!(expected
                .iter()
                .any(|w| w.contains("dos-protection-rules have no `protection`")));
            assert!(!expected.iter().any(|w| w.contains("pbf-rules")));
            assert_eq!(got.warnings, expected);
            let dec = client::collection_named("decryption-rules").unwrap().1;
            let pbf = client::collection_named("pbf-rules").unwrap().1;
            let none = |_: &Value| false;
            assert!(content_warning(dec, "", &bare(), "x", &none).is_some());
            assert_eq!(content_warning(pbf, "", &bare(), "x", &none), None);
        }

        /// A snippet rule without the content key of its rulebase gets the
        /// same warning, for every rulebase that has such a key.
        #[test]
        fn a_snippet_rule_without_content_is_warned_about_per_rulebase() {
            let listing = listing_with_snippets(&[("Shared", "", &["s"])]);
            let mut all = answers(&|_| None);
            // Security rules, decryption rules, then the other rulebases.
            all.push(page(Vec::new()));
            all.extend(
                (0..other_rulebases()).map(|_| page(vec![json!({"name": "r", "snippet": "s"})])),
            );
            let (mut client, _) = client_for(&listing, all);
            let got = pulled(&mut client, EXPORT).unwrap();
            let held = client::snippet_collections(&EXPORT_PATHS.iter().collect::<Vec<_>>());
            let rules: Vec<&&Collection> = held.iter().filter(|c| c.ordered).collect();
            let expected: Vec<String> = rules[1..]
                .iter()
                .filter_map(|c| {
                    Some(format!(
                        "warning: 1 of 1 {} of snippet `s` have no `{}`, so this snapshot does \
                         not hold their rule content",
                        c.name, c.content_key?
                    ))
                })
                .collect();
            assert_eq!(expected.len(), 6);
            assert_eq!(got.warnings, expected);
        }

        /// A folder that honors `position` for a rulebase but lists a
        /// marker with `position: pre` in both answers: each file keeps
        /// only what belongs to it.
        #[test]
        fn differing_answers_of_another_rulebase_are_each_split_by_position() {
            let listing = listing_with_snippets(&[("Shared", "", &["s"])]);
            let marker = json!({"id": "m", "name": "s", "folder": "Shared", "position": "pre"});
            let pre = vec![
                marker.clone(),
                json!({"id": "1", "name": "local", "folder": "Shared", "action": "decrypt"}),
            ];
            let post = vec![
                marker,
                json!({"id": "2", "name": "last", "folder": "Shared", "action": "decrypt",
                       "position": "post"}),
            ];
            let split = |c: &Collection| match c.name {
                "decryption-rules" => Some(page(pre.clone())),
                "decryption-rules-post" => Some(page(post.clone())),
                _ => None,
            };
            let mut all = answers(&split);
            all.extend(snippet_pages(vec![page(Vec::new())]));
            let got = pulled(&mut client_for(&listing, all).0, EXPORT).unwrap();
            assert_eq!(
                names(file(&got, "Shared", "decryption-rules")),
                ["s", "local"]
            );
            assert_eq!(
                names(file(&got, "Shared", "decryption-rules-post")),
                ["last"]
            );
            assert_eq!(got.warnings, Vec::<String>::new());
        }

        /// A marker that sits only in a listing of another rulebase, for a
        /// snippet attached to a folder the export does not cover, still
        /// makes the export read that snippet.
        #[test]
        fn a_marker_in_another_rulebase_makes_the_export_read_its_snippet() {
            for collection in [
                "decryption-rules",
                "pbf-rules",
                "network_packet_broker_rules",
            ] {
                let listing = listing_with_snippets(&[("A", "", &[]), ("B", "", &["s"])]);
                let marked = |c: &Collection| {
                    (c.name == collection)
                        .then(|| page(vec![json!({"id": "m", "name": "s", "folder": "B"})]))
                };
                let mut all = answers(&marked);
                all.extend(snippet_pages(vec![page(Vec::new())]));
                let (mut client, t) = client_for(&listing, all);
                let out = scratch("snippet-marker-other-rulebase");
                export(&mut client, "0", &out, &strings(&["A"])).unwrap();
                assert_eq!(snippets_asked(&t).len(), 1, "{collection}");
                assert_eq!(snippet_dirs(&out), ["s"], "{collection}");
            }
        }

        /// A count in place of the rules of a snippet makes the snippet
        /// unavailable; it is never stored as a rule.
        #[test]
        fn a_snippet_that_answers_with_a_count_is_skipped() {
            let listing = listing_with_snippets(&[("Shared", "", &["s"])]);
            let mut all = answers(&|_| None);
            all.push(page(Vec::new()));
            all.push((200, COUNT_ONLY.to_string()));
            let got = pulled(&mut client_for(&listing, all).0, EXPORT).unwrap();
            let data = got.manifest.snippets.unwrap();
            assert_eq!(data.skipped, ["s"]);
            assert!(!got.files.iter().any(|f| f.0.starts_with("snippets/")));
        }

        /// A snippet the snapshot in `--out` holds may not turn unavailable
        /// in a re-export, for any of its rulebases: the export stops and
        /// the snapshot stays, as for a folder collection.
        #[test]
        fn a_reexport_stops_when_a_held_snippet_is_refused_for_a_rulebase() {
            let out = scratch("snippet-held-refused");
            let listing = listing_with_snippets(&[("Shared", "", &["s"])]);
            let tenant = |snippet: Vec<(u16, String)>| {
                let mut all = answers(&|_| None);
                all.extend(snippet);
                client_for(&listing, all).0
            };
            let rule = || {
                page(vec![
                    json!({"name": "r", "snippet": "s", "action": "allow"}),
                ])
            };
            export(&mut tenant(snippet_pages(vec![rule()])), "0", &out, &[]).unwrap();
            let before = tree_of(&out);

            let refused_later = vec![rule(), (400, SNIPPET_MISSING.to_string())];
            for answers in [vec![(400, SNIPPET_MISSING.to_string())], refused_later] {
                let err = export(&mut tenant(answers), "0", &out, &[]).unwrap_err();
                let text = format!("{err:#}");
                assert!(
                    text.contains("holds snippet `s`, and the API does not list its ")
                        && text.contains("the previous snapshot is unchanged"),
                    "{text}"
                );
                assert_eq!(tree_of(&out), before);
            }
        }

        /// A snippet the previous snapshot holds may not be dropped
        /// because the API refuses a collection that snapshot did not hold
        /// of it: the snippet is skipped as a whole, so its held files
        /// would go with it.
        #[test]
        fn a_reexport_stops_when_a_held_snippet_is_refused_for_a_collection_it_did_not_hold() {
            let out = scratch("snippet-held-widened");
            let listing = listing_with_snippets(&[("Shared", "", &["s"])]);
            let rule = || {
                page(vec![
                    json!({"name": "r", "snippet": "s", "action": "allow"}),
                ])
            };
            let narrow = vec![page(Vec::new()), page(Vec::new()), rule()];
            let (mut client, _) = client_for(&listing, narrow);
            export_of(&mut client, "0", &out, &[], &["security-rules"]).unwrap();
            let before = tree_of(&out);
            assert!(before
                .iter()
                .any(|(f, _)| f == "snippets/s/security-rules.yaml"));

            let wider = vec![page(Vec::new()), page(Vec::new()), page(Vec::new()), rule()];
            let (mut client, t) = client_for(&listing, wider);
            t.respond_snippet("tags", 200, COUNT_ONLY);
            let err =
                export_of(&mut client, "0", &out, &[], &["tags", "security-rules"]).unwrap_err();
            let text = format!("{err:#}");
            assert!(
                text.contains(
                    "the snapshot in --out holds snippet `s`, and the API does not list its \
                     tags now; the export stops and the previous snapshot is unchanged"
                ),
                "{text}"
            );
            assert_eq!(tree_of(&out), before);
        }

        /// Security review of item 76. A snippet whose steering rules the
        /// previous snapshot holds answers the listing with HTTP 404 (a
        /// passing failure, or a hostile answer): the re-export must stop
        /// as it does for a folder, and never read the 404 as "the snippet
        /// holds none", which drops the file and later reads as deletes.
        #[test]
        fn rev76_sec_a_404_for_a_snippet_never_drops_what_the_snapshot_holds_of_it() {
            const NOT_FOUND: &str = r#"{"statusCode": 404, "error": "Not Found"}"#;
            let out = scratch("rev76-sec-snippet-404");
            let listing = listing_with_snippets(&[("Shared", "", &["s"])]);
            let held = json!({"data": [{"name": "steer", "snippet": "s",
                "rules": [{"name": "r", "in_port": "p0", "action": "drop"}]}],
                "limit": 200, "offset": 0, "total": 1})
            .to_string();
            let (mut client, t) = client_for(&listing, Vec::new());
            t.respond_snippet("steering-rules", 200, &held);
            export_of(&mut client, "0", &out, &[], &["steering-rules"]).unwrap();
            let before = tree_of(&out);
            assert!(
                before
                    .iter()
                    .any(|(f, _)| f == "snippets/s/steering-rules.yaml"),
                "{before:?}"
            );

            let (mut client, t) = client_for(&listing, Vec::new());
            t.respond_snippet("steering-rules", 404, NOT_FOUND);
            let again = export_of(&mut client, "0", &out, &[], &["steering-rules"]);
            let after = tree_of(&out);
            assert!(
                again.is_err() && after == before,
                "the export went on and the snapshot lost the steering rules of the snippet: \
                 {:?}",
                after.iter().map(|(f, _)| f).collect::<Vec<_>>()
            );
        }

        /// Control: for a folder the same answer stops the re-export and
        /// leaves the previous snapshot as it was.
        #[test]
        fn rev76_sec_ok_a_404_for_a_folder_never_drops_what_the_snapshot_holds_of_it() {
            let out = scratch("rev76-sec-folder-404");
            let listing = listing_with_snippets(&[("Shared", "", &[])]);
            let held = json!({"data": [{"name": "steer", "folder": "Shared",
                "rules": [{"name": "r", "in_port": "p0", "action": "drop"}]}],
                "limit": 200, "offset": 0, "total": 1})
            .to_string();
            let (mut client, t) = client_for(&listing, Vec::new());
            t.respond_shaped_for("steering-rules", 200, &held);
            export_of(&mut client, "0", &out, &[], &["steering-rules"]).unwrap();
            let before = tree_of(&out);
            assert!(before
                .iter()
                .any(|(f, _)| f == "Shared/steering-rules.yaml"));
            let (mut client, t) = client_for(&listing, Vec::new());
            t.does_not_serve("steering-rules");
            let err = export_of(&mut client, "0", &out, &[], &["steering-rules"]).unwrap_err();
            assert!(
                format!("{err:#}").contains("the previous snapshot is unchanged"),
                "{err:#}"
            );
            assert_eq!(tree_of(&out), before);
        }

        /// The same for a snapshot from before item 20, whose snippets hold
        /// security rules only.
        #[test]
        fn a_reexport_over_an_older_snapshot_stops_when_its_snippet_is_refused() {
            let out = scratch("snippet-held-older");
            let listing = listing_with_snippets(&[("Shared", "", &["s"])]);
            let tenant = || {
                let mut all = answers(&|_| None);
                all.extend(snippet_pages(vec![page(vec![
                    json!({"name": "r", "snippet": "s", "action": "allow"}),
                ])]));
                client_for(&listing, all)
            };
            export(&mut tenant().0, "0", &out, &[]).unwrap();
            let mut manifest = snapshot::read_manifest(&out).unwrap();
            manifest.snippets.as_mut().unwrap().collections = Vec::new();
            assert_eq!(
                manifest.snippets.as_ref().unwrap().held(),
                ["security-rules"]
            );
            snapshot::write_manifest(&out, &manifest).unwrap();
            let before = tree_of(&out);

            let (mut client, t) = tenant();
            t.respond_snippet("addresses", 200, COUNT_ONLY);
            let err = export(&mut client, "0", &out, &[]).unwrap_err();
            let text = format!("{err:#}");
            assert!(
                text.contains("holds snippet `s`, and the API does not list its addresses now"),
                "{text}"
            );
            assert_eq!(tree_of(&out), before);
        }

        #[test]
        fn the_rules_of_a_snippet_are_written_one_file_per_rulebase() {
            let out = scratch("snippet-rulebases");
            let listing = listing_with_snippets(&[("Shared", "", &["example-snippet"])]);
            let mut all = answers(&|_| None);
            // In request order: security rules, then decryption rules.
            all.push(page(Vec::new()));
            all.push((200, SNIPPET_RULES.to_string()));
            all.extend((2..=other_rulebases()).map(|_| page(Vec::new())));
            let (mut client, t) = client_for(&listing, all);

            export(&mut client, "0", &out, &[]).unwrap();

            let dir = out.join("snippets/example-snippet");
            assert_eq!(top_level(&dir), ["decryption-rules.yaml"]);
            for file in snippet_files() {
                let name = file.strip_suffix(".yaml").unwrap();
                assert!(holds(&out, "snippets/example-snippet", name), "{name}");
            }
            let rule_files = snippet_files()
                .iter()
                .filter(|f| f.ends_with("-rules.yaml") || f.ends_with("_rules.yaml"))
                // The steering rules of a VM-Series firewall are no rulebase.
                .filter(|f| *f != "steering-rules.yaml")
                .count();
            assert_eq!(rule_files, 10);
            let rules = snapshot::read_collection(&dir, "decryption-rules").unwrap();
            assert_eq!(
                names(&rules),
                ["example-snippet-decrypt", "example-snippet-no-decrypt"],
                "listed order is kept"
            );
            assert!(rules.iter().all(|r| r["snippet"] == "example-snippet"));
            assert!(rules.iter().all(|r| r.get("id").is_none()));
            assert!(holds(&out, "snippets/example-snippet", "nat-rules"));
            assert!(!dir.join("nat-rules.yaml").exists());
            let asked: Vec<String> = t
                .requests()
                .iter()
                .filter_map(|r| {
                    let (path, query) = r.url.split_once("?snippet=example-snippet&")?;
                    let name = path.rsplit('/').next()?;
                    Some(format!("{name} {query}"))
                })
                .collect();
            assert_eq!(asked.len(), 10);
            assert!(
                asked
                    .iter()
                    .all(|a| a.ends_with(" position=pre&limit=200&offset=0")),
                "{asked:?}"
            );
            assert_eq!(asked[0], "security-rules position=pre&limit=200&offset=0");
            assert_eq!(asked[1], "decryption-rules position=pre&limit=200&offset=0");

            let manifest = snapshot::read_manifest(&out).unwrap();
            let data = manifest.snippets.unwrap();
            let rules: Vec<&str> = data
                .held()
                .into_iter()
                .filter(|c| client::collection_named(c).is_some_and(|(_, c)| c.ordered))
                .collect();
            assert_eq!(rules.len(), 10);
            assert_eq!(rules[..2], ["security-rules", "decryption-rules"]);
            assert_eq!(data.held()[..2], ["addresses", "address-groups"]);
            let text = std::fs::read_to_string(out.join("manifest.yaml")).unwrap();
            assert!(
                text.contains("snippet_collections:\n  - addresses\n  - address-groups\n")
                    && text.contains("\n  - security-rules\n  - decryption-rules\n"),
                "{text}"
            );
        }

        /// A snippet the API refuses for one rulebase is not held at all,
        /// so every snippet directory has every file the manifest names.
        #[test]
        fn a_snippet_refused_for_a_later_rulebase_is_skipped_as_a_whole() {
            let listing = listing_with_snippets(&[("Shared", "", &["s"])]);
            let mut all = answers(&|_| None);
            all.push(page(vec![
                json!({"name": "r", "snippet": "s", "action": "allow"}),
            ]));
            all.push((400, SNIPPET_MISSING.to_string()));
            let (mut client, t) = client_for(&listing, all);
            let got = pulled(&mut client, EXPORT).unwrap();
            let data = got.manifest.snippets.unwrap();
            assert_eq!(data.skipped, ["s"]);
            assert!(data.exported.is_empty());
            assert!(!got.files.iter().any(|f| f.0.starts_with("snippets/")));
            let asked = t
                .requests()
                .iter()
                .filter(|r| r.url.contains("?snippet="))
                .count();
            assert_eq!(asked, 2, "no request follows the refusal");
        }

        /// The selection decides which snippet rules are read: the pre
        /// rulebase of each selected rulebase path, whichever position was
        /// named.
        #[test]
        fn a_selection_of_one_rulebase_reads_only_its_snippet_rules() {
            let listing = listing_with_snippets(&[("Shared", "", &["s"])]);
            let only = Wanted {
                collections: client::select_collections(&strings(&["nat-rules-post"])).unwrap(),
                tenant_level: false,
                snippets: None,
                tenant_with_folders: false,
                only_snippets: Vec::new(),
                parents: BTreeMap::new(),
                exact_folders: false,
                predefined: true,
            };
            let all = vec![page(Vec::new()), page(Vec::new()), page(Vec::new())];
            let (mut client, t) = client_for(&listing, all);
            let got = pull(&mut client, "0", &[], &only, EXPORT).unwrap();
            let urls: Vec<String> = t.requests()[2..].iter().map(|r| r.url.clone()).collect();
            let nat = "https://api.strata.paloaltonetworks.com/config/network/v1/nat-rules";
            assert_eq!(
                urls,
                [
                    format!("{nat}?folder=Shared&position=pre&limit=200&offset=0"),
                    format!("{nat}?folder=Shared&position=post&limit=200&offset=0"),
                    format!("{nat}?snippet=s&position=pre&limit=200&offset=0"),
                ]
            );
            let data = got.manifest.snippets.unwrap();
            assert_eq!(data.collections, ["nat-rules"]);
            assert_eq!(got.manifest.collections, ["nat-rules-post"]);
            assert_eq!(got.manifest.ordered_collections, ["nat-rules-post"]);

            // Security rules alone leave the manifest as it was before item 18.
            let only = Wanted {
                collections: client::select_collections(&strings(&["security-rules"])).unwrap(),
                tenant_level: false,
                snippets: None,
                tenant_with_folders: false,
                only_snippets: Vec::new(),
                parents: BTreeMap::new(),
                exact_folders: false,
                predefined: true,
            };
            let all = vec![page(Vec::new()), page(Vec::new()), page(Vec::new())];
            let got = pull(&mut client_for(&listing, all).0, "0", &[], &only, EXPORT).unwrap();
            assert!(got.manifest.snippets.unwrap().collections.is_empty());
        }

        /// NAT, SD-WAN, and packet broker rules know `Shared` by the name
        /// the folders listing gives it. They are asked with that name, and
        /// the snapshot holds the config name, also in a marker.
        #[test]
        fn a_rulebase_that_knows_the_listed_folder_name_is_stored_with_the_config_name() {
            let listing = listing_with_snippets(&[("Prisma Access", "", &["s"])]);
            let listed = |c: &Collection| {
                (c.name == "nat-rules").then(|| {
                    page(vec![
                        json!({"id": "m", "name": "s", "folder": "Prisma Access"}),
                        json!({"id": "r", "name": "r", "folder": "Prisma Access",
                               "service": "any"}),
                    ])
                })
            };
            let mut all = answers(&listed);
            all.extend(snippet_pages(vec![page(Vec::new())]));
            let (mut client, t) = client_for(&listing, all);
            let got = pulled(&mut client, EXPORT).unwrap();
            let rules = file(&got, "Shared", "nat-rules");
            assert_eq!(names(rules), ["s", "r"]);
            assert!(rules.iter().all(|r| r["folder"] == "Shared"));
            assert!(got.manifest.is_marker(&rules[0], "Shared"));
            let key = snapshot::ObjectKey {
                name: Some("r".to_string()),
                folder: "Shared".to_string(),
                snippet: None,
            };
            assert_eq!(
                got.ids.get("nat-rules", &key),
                snapshot::IdLookup::Known("r")
            );
            for (name, by_listed_name) in [
                ("nat-rules", true),
                ("sdwan-rules", true),
                ("network_packet_broker_rules", true),
                ("decryption-rules", false),
                ("pbf-rules", false),
            ] {
                let folder = if by_listed_name {
                    "Prisma%20Access"
                } else {
                    "Shared"
                };
                let wanted = format!("/{name}?folder={folder}&position=");
                let asked = t
                    .requests()
                    .iter()
                    .filter(|r| r.url.contains(&wanted))
                    .count();
                assert_eq!(asked, 2, "{name}");
            }
        }
    }

    /// Roadmap item 19: collections bound to one folder, bare and object
    /// answers, settings objects, and objects identified by another field.
    mod other_shapes {
        use super::*;

        const NETWORKS: &str = include_str!("../tests/fixtures/api/remote-networks.json");
        const ROUTING: &str = include_str!("../tests/fixtures/api/bgp-routing.json");
        const SERVICES: &str = include_str!("../tests/fixtures/api/service-settings.json");
        const PROFILES: &str = include_str!("../tests/fixtures/api/agent-profiles.json");
        const SIGNATURES: &str = include_str!("../tests/fixtures/api/anti-spyware-signatures.json");
        const REFUSED: &str =
            include_str!("../tests/fixtures/api/error-folder-missing-prisma.json");

        fn read(path: &Path) -> String {
            std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        }

        fn paths_asked(t: &FakeTransport) -> Vec<String> {
            t.shaped_requests()
                .iter()
                .map(|r| {
                    let rest = r.url.split("/v1/").nth(1).unwrap();
                    rest.replace("%20", " ")
                })
                .collect()
        }

        /// The fixture of a site holds the id the server gives each member,
        /// as the lab tenant listed it. The snapshot holds no id.
        #[test]
        fn the_member_ids_of_a_site_are_not_exported() {
            const SITES: &str = include_str!("../tests/fixtures/api/sites.json");
            let member_id = "00000000-0000-4000-8000-000000001930";
            assert!(SITES.contains(member_id));
            let out = scratch("site-members");
            let listing = folder_listing(&[("All", ""), ("Remote Networks", "All")]);
            let (mut client, t) = client_for(&listing, Vec::new());
            t.respond_shaped_for("sites", 200, SITES);

            export_of(&mut client, "0", &out, &[], &["sites"]).unwrap();

            let text = read(&out.join("Remote Networks/sites.yaml"));
            assert!(!text.contains(member_id), "{text}");
            assert!(!text.contains("id:"), "{text}");
            assert!(
                text.contains("remote_network: example-remote-networks"),
                "{text}"
            );
        }

        #[test]
        fn a_bound_collection_is_asked_and_stored_in_its_folder_only() {
            let out = scratch("bound");
            let listing = folder_listing(&[
                ("All", ""),
                ("Remote Networks", "All"),
                ("Service Connections", "All"),
            ]);
            let (mut client, t) = client_for(&listing, Vec::new());
            t.respond_shaped_for("service-settings", 200, "[]")
                .respond_shaped_for("service-settings", 200, "[]")
                .respond_shaped_for("remote-networks", 200, NETWORKS)
                .respond_shaped_for("service-settings", 200, SERVICES)
                .respond_shaped_for("bgp-routing", 200, ROUTING);
            let selected = ["service-settings", "remote-networks", "bgp-routing"];

            let ids = export_of(&mut client, "0", &out, &[], &selected).unwrap();

            assert_eq!(
                paths_asked(&t),
                [
                    "service-settings?folder=All",
                    "service-settings?folder=Remote Networks",
                    "remote-networks?folder=Remote Networks&limit=200&offset=0",
                    "service-settings?folder=Service Connections",
                    "bgp-routing?folder=Service Connections",
                ]
            );
            assert!(holds(&out, "All", "service-settings"));
            assert!(!holds(&out, "All", "remote-networks"));
            assert!(holds(&out, "Remote Networks", "service-settings"));
            assert_eq!(
                top_level(&out.join("Remote Networks")),
                ["remote-networks.yaml"]
            );
            assert_eq!(
                top_level(&out.join("Service Connections")),
                ["bgp-routing.yaml", "service-settings.yaml"]
            );
            let manifest = snapshot::read_manifest(&out).unwrap();
            assert_eq!(manifest.collections, selected);
            assert!(manifest.ordered_collections.is_empty());
            assert!(manifest.folders.iter().all(|f| f.unavailable.is_empty()));
            assert!(manifest.skipped_folders.is_empty());
            let data = manifest.snippets.as_ref().expect("snippet data");
            assert!(
                data.exported.is_empty(),
                "no snippet is attached, and a bound collection is never read for one"
            );
            assert!(!data.collections.iter().any(|c| c == "bgp-routing"));
            assert_eq!(
                read(&out.join("Service Connections/bgp-routing.yaml")),
                "- accept_route_over_SC: false\n  backbone_routing: no-asymmetric-routing\n  \
                 folder: Service Connections\n  outbound_routes_for_services: []\n  \
                 routing_preference:\n    default: {}\n"
            );
            // The remote network is addressed by the id the listing gave.
            let key = snapshot::ObjectKey {
                name: Some("example-remote-networks".to_string()),
                folder: "Remote Networks".to_string(),
                snippet: None,
            };
            assert!(matches!(
                ids.get("remote-networks", &key),
                snapshot::IdLookup::Known(_)
            ));
        }

        /// What the server computes for a remote network (`details`) and
        /// its ids are left out, and no secret reaches the file.
        #[test]
        fn a_remote_network_is_stored_without_server_data_and_without_its_secrets() {
            let out = scratch("remote-network");
            let listing = folder_listing(&[("Remote Networks", "")]);
            let (mut client, t) = client_for(&listing, Vec::new());
            t.respond_shaped_for("remote-networks", 200, NETWORKS);

            export_of(&mut client, "0", &out, &[], &["remote-networks"]).unwrap();

            let text = read(&out.join("Remote Networks/remote-networks.yaml"));
            assert!(!text.contains("example-secret-value"), "{text}");
            assert!(!text.contains("details"), "{text}");
            assert!(!text.contains("00000000-"), "{text}");
            assert_eq!(text.matches("secret: <secret not exported>").count(), 3);
            assert!(
                text.starts_with("- ecmp_load_balancing: enable\n"),
                "{text}"
            );
            assert!(
                text.contains("  ipsec_tunnel: example-ipsec-tunnels\n"),
                "{text}"
            );
        }

        /// A settings object has no name: the file holds what each folder
        /// defines, sorted by folder, whatever order the server used.
        #[test]
        fn settings_objects_are_stored_sorted_by_folder_in_either_listing_order() {
            let items =
                client::fixture_items(client::collection_named("service-settings").unwrap().1);
            let mut texts = Vec::new();
            for (round, order) in [[0, 1], [1, 0]].iter().enumerate() {
                let out = scratch(&format!("settings-{round}"));
                let listing = folder_listing(&[("Shared", "")]);
                let (mut client, t) = client_for(&listing, Vec::new());
                let listed: Vec<Value> = order.iter().map(|i| items[*i].clone()).collect();
                t.respond_shaped_for("service-settings", 200, &Value::Array(listed).to_string());
                export_of(&mut client, "0", &out, &[], &["service-settings"]).unwrap();
                texts.push(read(&out.join("Shared/service-settings.yaml")));
            }
            assert_eq!(texts[0], texts[1]);
            assert!(texts[0].starts_with("- folder: Shared\n"), "{}", texts[0]);
            assert!(
                texts[0].contains("\n- folder: example-branch\n"),
                "{}",
                texts[0]
            );
            assert_eq!(texts[0].matches("<secret not exported>").count(), 5);
            assert!(!texts[0].contains("example-secret-value"));
        }

        /// The agent profiles are matched from the top, so their file keeps
        /// the order of the listing, and the manifest records that.
        #[test]
        fn an_ordered_collection_that_is_no_rulebase_keeps_the_listing_order() {
            let out = scratch("agent-profiles");
            let listing = folder_listing(&[("Mobile Users", "")]);
            let (mut client, t) = client_for(&listing, Vec::new());
            t.respond_shaped_for("agent-profiles", 200, PROFILES);

            export_of(&mut client, "0", &out, &[], &["agent-profiles"]).unwrap();

            let text = read(&out.join("Mobile Users/agent-profiles.yaml"));
            let names: Vec<&str> = text
                .lines()
                .filter(|l| l.contains("  name: example-"))
                .collect();
            assert_eq!(names, ["  name: example-b", "  name: example-a"]);
            assert!(!text.contains("example-secret-value"), "{text}");
            assert!(
                text.contains("- user-logon"),
                "an app setting that is no secret stays"
            );
            let manifest = snapshot::read_manifest(&out).unwrap();
            assert_eq!(manifest.ordered_collections, ["agent-profiles"]);
            assert!(
                manifest.snippets.is_none(),
                "it is no rulebase, so no snippet is read"
            );
            assert_eq!(t.shaped_requests().len(), 1);
            assert_eq!(
                t.all_requests().len(),
                3,
                "the token, the folders, one listing"
            );
        }

        #[test]
        fn custom_signatures_are_stored_in_the_same_order_whatever_the_listing_order() {
            let items = client::fixture_items(
                client::collection_named("anti-spyware-signatures")
                    .unwrap()
                    .1,
            );
            assert!(SIGNATURES.contains("\"total\": 2"));
            let mut texts = Vec::new();
            for (round, order) in [[0, 1], [1, 0]].iter().enumerate() {
                let out = scratch(&format!("signatures-{round}"));
                let (mut client, t) = client_for(&folder_listing(&[("Shared", "")]), Vec::new());
                let listed: Vec<Value> = order.iter().map(|i| items[*i].clone()).collect();
                t.respond_shaped(
                    200,
                    &client::answer_of(
                        client::collection_named("anti-spyware-signatures")
                            .unwrap()
                            .1,
                        &listed,
                    ),
                );
                let ids =
                    export_of(&mut client, "0", &out, &[], &["anti-spyware-signatures"]).unwrap();
                texts.push(read(&out.join("Shared/anti-spyware-signatures.yaml")));
                // The id is recorded under the threat id.
                let key = snapshot::ObjectKey {
                    name: Some("15001".to_string()),
                    folder: "Shared".to_string(),
                    snippet: None,
                };
                assert!(matches!(
                    ids.get("anti-spyware-signatures", &key),
                    snapshot::IdLookup::Known(_)
                ));
            }
            assert_eq!(texts[0], texts[1]);
        }

        /// A folder that none of the selected collections is served for was
        /// not asked anything. It is listed like any other folder, it is not
        /// a skipped one, and it has no directory.
        #[test]
        fn a_folder_that_no_selected_collection_serves_is_listed_and_not_skipped() {
            let out = scratch("bound-alone");
            let listing = folder_listing(&[("All", ""), ("Remote Networks", "All")]);
            let (mut client, t) = client_for(&listing, Vec::new());
            t.respond_shaped_for("remote-networks", 200, NETWORKS);

            export_of(&mut client, "0", &out, &[], &["remote-networks"]).unwrap();

            assert_eq!(
                paths_asked(&t),
                ["remote-networks?folder=Remote Networks&limit=200&offset=0"]
            );
            assert_eq!(t.all_requests().len(), 3, "token, folders, one listing");
            let manifest = snapshot::read_manifest(&out).unwrap();
            assert!(manifest.skipped_folders.is_empty());
            assert!(manifest.filter.is_empty());
            let folders: Vec<(&str, &[String])> = manifest
                .folders
                .iter()
                .map(|f| (f.name.as_str(), f.unavailable.as_slice()))
                .collect();
            let none: &[String] = &[];
            assert_eq!(folders, [("All", none), ("Remote Networks", none)]);
            assert_eq!(
                top_level(&out),
                ["Remote Networks", "manifest.yaml"],
                "a folder that was asked nothing has no directory"
            );
            // The snapshot opens without that directory and compares clean
            // with itself.
            let side = crate::diff::Snapshot::open(&out).unwrap();
            let report = crate::diff::compare(&side, &side, &[]).unwrap();
            assert!(report.clean(), "{:?}", report.items);
        }

        /// Naming such a folder with `--folder` is no error either.
        #[test]
        fn a_named_folder_that_no_selected_collection_serves_does_not_fail_the_export() {
            let out = scratch("bound-named");
            let listing = folder_listing(&[("All", ""), ("Remote Networks", "All")]);
            let (mut client, t) = client_for(&listing, Vec::new());
            t.respond_shaped_for("remote-networks", 200, NETWORKS);
            let only = ["All".to_string(), "Remote Networks".to_string()];

            export_of(&mut client, "0", &out, &only, &["remote-networks"]).unwrap();

            let manifest = snapshot::read_manifest(&out).unwrap();
            assert_eq!(manifest.filter, ["All", "Remote Networks"]);
            assert!(manifest.skipped_folders.is_empty());
            assert_eq!(manifest.folders.len(), 2);
            assert_eq!(top_level(&out), ["Remote Networks", "manifest.yaml"]);
        }

        /// When no folder of the export has any of the selected collections,
        /// nothing was asked, and the error says that and not that the API
        /// refused something.
        #[test]
        fn an_export_that_asks_no_folder_for_anything_fails_and_says_why() {
            // A tenant without the folders, and an export limited to a
            // folder that has neither collection.
            let without = folder_listing(&[("All", ""), ("Branch", "All")]);
            let with = folder_listing(&[("All", ""), ("Remote Networks", "All")]);
            for (listing, only) in [(without, None), (with, Some("All"))] {
                let base = scratch("bound-nowhere");
                let out = base.join("snap");
                let (mut client, t) = client_for(&listing, Vec::new());
                let only: Vec<String> = only.iter().map(|o| o.to_string()).collect();
                let selected = ["remote-networks", "bgp-routing"];
                let err = export_exact_of(&mut client, "0", &out, &only, &selected).unwrap_err();
                assert_eq!(
                    err.to_string(),
                    "none of the folders of this export has any of the selected collections, so \
                     nothing was asked for: remote-networks exists only in the folder `Remote \
                     Networks`, bgp-routing exists only in the folder `Service Connections`"
                );
                assert!(t.shaped_requests().is_empty());
                assert!(top_level(&base).is_empty());
            }
        }

        /// A folder that was asked and refused everything is still a
        /// skipped one when another folder was asked nothing.
        #[test]
        fn a_refused_folder_is_skipped_next_to_a_folder_that_was_asked_nothing() {
            let out = scratch("bound-refused");
            let listing = folder_listing(&[
                ("All", ""),
                ("Remote Networks", "All"),
                ("Service Connections", "All"),
            ]);
            let (mut client, t) = client_for(&listing, Vec::new());
            t.respond_shaped_for("remote-networks", 200, NETWORKS)
                .respond_shaped_for("bgp-routing", 400, REFUSED);
            let selected = ["remote-networks", "bgp-routing"];
            export_of(&mut client, "0", &out, &[], &selected).unwrap();
            let manifest = snapshot::read_manifest(&out).unwrap();
            assert_eq!(manifest.skipped_folders, ["Service Connections"]);
            let names: Vec<&str> = manifest.folders.iter().map(|f| f.name.as_str()).collect();
            assert_eq!(names, ["All", "Remote Networks"]);

            // Every folder that was asked refused: that is still an error.
            let base = scratch("bound-all-refused");
            let (mut client, t) = client_for(&listing, Vec::new());
            t.respond_shaped_for("remote-networks", 400, REFUSED)
                .respond_shaped_for("bgp-routing", 400, REFUSED);
            let err = export_of(&mut client, "0", &base.join("snap"), &[], &selected).unwrap_err();
            assert!(err.to_string().contains("no collection for any"), "{err}");
        }

        /// A diff or an import reads a tenant that has none of the folders a
        /// bound collection lives in without an error.
        #[test]
        fn a_pull_for_a_diff_that_asks_no_folder_for_anything_is_no_error() {
            let listing = folder_listing(&[("All", ""), ("Branch", "All")]);
            let (mut client, t) = client_for(&listing, Vec::new());
            let (_, networks) = client::collection_named("remote-networks").unwrap();
            let wanted = Wanted {
                collections: vec![networks],
                tenant_level: false,
                snippets: None,
                tenant_with_folders: false,
                only_snippets: Vec::new(),
                parents: BTreeMap::new(),
                exact_folders: false,
                predefined: true,
            };
            let got = pull(&mut client, "0", &[], &wanted, Purpose::Diff).unwrap();
            assert!(t.shaped_requests().is_empty());
            assert!(got.files.is_empty());
            assert!(got.manifest.skipped_folders.is_empty());
            assert_eq!(got.manifest.folders.len(), 2);
        }

        /// A folder that refuses a shaped collection is recorded like any
        /// other refusal, and an HTTP 500 ends the export.
        #[test]
        fn a_refused_shaped_collection_is_unavailable_and_a_500_fails_the_export() {
            let out = scratch("shaped-refused");
            let listing = folder_listing(&[("All", ""), ("Colo Connect", "All")]);
            let (mut client, t) = client_for(&listing, Vec::new());
            t.respond_shaped_for("general-settings", 200, "[]")
                .respond_shaped_for("tcp-settings", 200, "[]")
                .respond_shaped_for("general-settings", 400, REFUSED)
                .respond_shaped_for("tcp-settings", 200, "[]");
            let selected = ["general-settings", "tcp-settings"];
            export_of(&mut client, "0", &out, &[], &selected).unwrap();
            let manifest = snapshot::read_manifest(&out).unwrap();
            assert_eq!(manifest.folders[1].unavailable, ["general-settings"]);
            assert!(holds(&out, "Colo Connect", "tcp-settings"));
            assert!(!holds(&out, "Colo Connect", "general-settings"));
            assert!(!out.join("Colo Connect").exists());

            let failing = scratch("shaped-500");
            let (mut client, t) = client_for(&listing, Vec::new());
            t.respond_shaped_for("general-settings", 500, "");
            let err = export_of(&mut client, "0", &failing, &[], &selected).unwrap_err();
            let text = format!("{err:#}");
            assert!(text.contains("HTTP 500"), "{text}");
            assert!(!failing.exists());
        }

        /// A default export reads every shaped collection once per folder
        /// that has it, and `default` in a selection stands for them too.
        #[test]
        fn a_default_export_reads_the_shaped_collections_of_each_folder() {
            let out = scratch("shaped-default");
            let listing = folder_listing(&[("All", ""), ("Mobile Users", "All")]);
            let (mut client, t) = client_for(&listing, full_answers(&["All", "Mobile Users"]));
            export(&mut client, "0", &out, &[]).unwrap();
            let shaped = |folder: &str| {
                client::SHAPED_PATHS
                    .iter()
                    .filter(|c| c.serves(folder))
                    .count()
            };
            assert_eq!(
                t.shaped_requests().len(),
                shaped("All") + shaped("Mobile Users")
            );
            assert_eq!(shaped("Mobile Users"), shaped("All") - 2 + 11);
            assert!(holds(&out, "Mobile Users", "tunnel-profiles"));
            assert!(!holds(&out, "All", "tunnel-profiles"));
            assert!(holds(&out, "All", "auto-vpn-settings"));
            assert!(!holds(&out, "Mobile Users", "auto-vpn-settings"));
            assert!(!out.join("All/auto-vpn-settings.yaml").exists());
            let manifest = snapshot::read_manifest(&out).unwrap();
            assert_eq!(
                manifest.collections.len(),
                client::default_collections().count()
            );
        }

        /// A pull takes the `snippet` key off the decryption settings a
        /// folder holds as its own, which the API lists with the snippet
        /// their inherited form comes from, and leaves the settings of the
        /// folder that snippet is attached to as they are.
        #[test]
        fn rev61_mut_a_pull_stores_the_own_settings_of_a_folder_without_the_snippet() {
            let c = "ssl-decryption-settings";
            let out = scratch("rev61-own-settings");
            let listing = listing_with_snippets(&[("All", "", &["default"]), ("Mid", "All", &[])]);
            let (mut client, t) = client_for(&listing, Vec::new());
            let page = |folder: &str, flag: bool| {
                json!({"data": [{"folder": folder, "snippet": "default",
                                 "ssl_decrypt": {"tcp_use_ts": flag}}],
                       "limit": 200, "offset": 0, "total": 1})
                .to_string()
            };
            t.respond_shaped_for(c, 200, &page("All", false))
                .respond_shaped_for(c, 200, &page("Mid", true));

            export_of(&mut client, "0", &out, &[], &[c]).unwrap();

            assert_eq!(
                read(&out.join("All").join(format!("{c}.yaml"))),
                "- folder: All\n  snippet: default\n  ssl_decrypt:\n    tcp_use_ts: false\n"
            );
            assert_eq!(
                read(&out.join("Mid").join(format!("{c}.yaml"))),
                "- folder: Mid\n  ssl_decrypt:\n    tcp_use_ts: true\n"
            );
        }
    }

    mod item_20 {
        use super::*;

        const UUID_A: &str = "00000000-0000-4000-8000-00000000000a";
        const UUID_B: &str = "00000000-0000-4000-8000-00000000000b";
        const UUID_C: &str = "00000000-0000-4000-8000-00000000000c";
        const UUID_D: &str = "00000000-0000-4000-8000-00000000000d";

        fn read(path: &Path) -> String {
            std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        }

        /// The snippet definitions of a tenant: a custom one that is
        /// attached to no folder, a predefined one, a read-only one, and the
        /// entry without a `type` that holds the predefined objects.
        fn definitions() -> String {
            page(vec![
                json!({"id": UUID_B, "name": "free", "description": "custom", "enable_prefix": false}),
                json!({"id": UUID_A, "name": "unused-default", "type": "predefined"}),
                json!({"id": UUID_C, "name": "locked", "type": "readonly"}),
                json!({"id": UUID_D, "name": "predefined-snippet"}),
            ])
            .1
        }

        fn snippet_answers() -> Vec<(u16, String)> {
            (0..=other_rulebases()).map(|_| page(Vec::new())).collect()
        }

        #[test]
        fn an_export_of_the_whole_tenant_reads_every_custom_snippet_attached_or_not() {
            let out = scratch("custom-snippets");
            let mut answers = full_answers(&["x"]);
            answers.extend(snippet_answers());
            let (mut client, t) = client_for(&folder_listing(&[("Shared", "")]), answers);
            t.respond_setup(200, &page(vec![json!({"id": UUID_A, "name": "site"})]).1);
            t.respond_setup(200, &definitions());
            t.respond_snippet(
                "addresses",
                200,
                &page(vec![
                    json!({"id": UUID_A, "name": "own", "snippet": "free", "fqdn": "a.example.com"}),
                    json!({"name": "everywhere", "snippet": "predefined", "fqdn": "b.example.com"}),
                ])
                .1,
            );

            let ids = export(&mut client, "0", &out, &[]).unwrap();

            assert_eq!(snippet_dirs(&out), ["free"]);
            assert_eq!(
                read(&out.join("snippets/free/addresses.yaml")),
                "- fqdn: a.example.com\n  name: own\n  snippet: free\n"
            );
            let asked: BTreeSet<String> = t
                .snippet_requests()
                .iter()
                .chain(&t.requests())
                .filter_map(|r| {
                    Some(
                        r.url
                            .split_once("snippet=")?
                            .1
                            .split('&')
                            .next()?
                            .to_string(),
                    )
                })
                .collect();
            assert_eq!(asked, BTreeSet::from(["free".to_string()]));
            assert_eq!(
                read(&out.join("tenant/setup/snippets.yaml")),
                "- description: custom\n  enable_prefix: false\n  name: free\n\
                 - name: locked\n  type: readonly\n\
                 - name: predefined-snippet\n\
                 - name: unused-default\n  type: predefined\n"
            );
            assert_eq!(
                read(&out.join("tenant/setup/labels.yaml")),
                "- name: site\n"
            );
            assert_eq!(
                read(&out.join("tenant/setup/folders.yaml")),
                "- name: Shared\n  parent: \"\"\n  type: container\n"
            );
            let m = snapshot::read_manifest(&out).unwrap();
            let entry = m.tenant_entry("setup").expect("the setup API is recorded");
            assert_eq!(entry.collections, ["labels", "snippets", "folders"]);
            // The id of the snippet's object is kept for an import.
            let key = snapshot::ObjectKey {
                name: Some("own".to_string()),
                folder: String::new(),
                snippet: Some("free".to_string()),
            };
            assert_eq!(
                ids.get("addresses", &key),
                snapshot::IdLookup::Known(UUID_A)
            );
            assert_eq!(ids.revisions("setup", "snippets", "free")[0].id, UUID_B);
        }

        #[test]
        fn an_export_limited_with_folder_reads_no_definition_and_no_unattached_snippet() {
            let out = scratch("custom-snippets-folder");
            let listing = folder_listing(&[("Shared", "")]);
            let (mut client, t) = client_for(&listing, full_answers(&["x"]));
            t.respond_setup(200, &page(Vec::new()).1);
            t.respond_setup(200, &definitions());
            export(&mut client, "0", &out, &strings(&["Shared"])).unwrap();
            assert!(t.setup_requests().is_empty());
            assert!(t.snippet_requests().is_empty());
            assert!(!out.join("tenant").exists() && !out.join("snippets").exists());
        }

        #[test]
        fn the_folder_definitions_leave_out_devices_and_take_the_rest_from_each_folder() {
            let out = scratch("folder-definitions");
            let serial = "000000000000001";
            let listing = json!({"data": [
                {"id": UUID_A, "name": "All", "parent": "", "type": "container",
                 "display_name": "Global", "snippets": ["z", "a"]},
                {"id": UUID_B, "name": "Branch", "parent": "All", "type": "container"},
                {"id": UUID_C, "name": serial, "parent": "Branch", "type": "on-prem",
                 "serial_number": serial, "model": "example", "device_only": false},
            ], "total": 3})
            .to_string();
            let mut answers = full_answers(&["a", "b"]);
            answers.extend(snippet_answers());
            answers.extend(snippet_answers());
            let (mut client, t) = client_for(&listing, answers);
            t.respond_setup(200, &page(Vec::new()).1);
            t.respond_setup(200, &page(Vec::new()).1);
            let detail = |name: &str, description: &str| {
                json!({"id": UUID_A, "name": name, "description": description, "labels": []})
                    .to_string()
            };
            t.respond_setup(200, &detail("All", ""));
            t.respond_setup(200, &detail("Branch", "a branch office"));

            export(&mut client, "0", &out, &[]).unwrap();

            let text = read(&out.join("tenant/setup/folders.yaml"));
            assert_eq!(
                text,
                "- description: \"\"\n  display_name: Global\n  labels: []\n  name: All\n  \
                 parent: \"\"\n  snippets:\n    - z\n    - a\n  type: container\n\
                 - description: a branch office\n  labels: []\n  name: Branch\n  parent: All\n  \
                 type: container\n"
            );
            for file in ["tenant/setup/folders.yaml", "manifest.yaml"] {
                assert!(!read(&out.join(file)).contains(serial), "{file}");
            }
            let by_id: Vec<String> = t
                .setup_requests()
                .iter()
                .map(|r| r.url.rsplit('/').next().unwrap().to_string())
                .filter(|last| last.len() == 36)
                .collect();
            assert_eq!(
                by_id,
                [UUID_A, UUID_B],
                "one request per folder, none for the device"
            );
        }

        /// A firewall resource (a Cloud NGFW, for example) whose listing
        /// type is `cloud` or `container` but that carries a device field is
        /// no config folder: it is asked nothing and its name, which can be
        /// a serial number, reaches no file.
        #[test]
        fn an_entry_with_a_device_field_is_left_out_whatever_its_type() {
            let out = scratch("folder-definitions-resources");
            let serial = "000000000000009";
            let listing = json!({"data": [
                {"id": UUID_A, "name": "All", "parent": "", "type": "container",
                 "display_name": "Global", "snippets": ["z", "a"]},
                {"id": UUID_B, "name": "Branch", "parent": "All", "type": "container"},
                {"id": UUID_C, "name": serial, "parent": "Branch", "type": "cloud",
                 "serial_number": serial},
                {"id": UUID_D, "name": "example-resource", "parent": "Branch",
                 "type": "container", "device_only": true},
            ], "total": 4})
            .to_string();
            let mut answers = full_answers(&["a", "b"]);
            answers.extend(snippet_answers());
            answers.extend(snippet_answers());
            let (mut client, t) = client_for(&listing, answers);
            t.respond_setup(200, &page(Vec::new()).1);
            t.respond_setup(200, &page(Vec::new()).1);
            let detail = |name: &str| {
                json!({"id": UUID_A, "name": name, "description": "", "labels": []}).to_string()
            };
            t.respond_setup(200, &detail("All"));
            t.respond_setup(200, &detail("Branch"));

            export(&mut client, "0", &out, &[]).unwrap();

            let manifest = read(&out.join("manifest.yaml"));
            let folders = read(&out.join("tenant/setup/folders.yaml"));
            for text in [&manifest, &folders] {
                assert!(!text.contains(serial), "{text}");
                assert!(!text.contains("example-resource"), "{text}");
            }
            assert!(folders.contains("name: Branch"), "{folders}");
            assert!(!out.join(serial).exists() && !out.join("example-resource").exists());
            let asked = t.requests();
            assert!(
                !asked
                    .iter()
                    .any(|r| r.url.contains(serial) || r.url.contains("example-resource")),
                "no request names a resource"
            );
        }

        /// Every collection with a secret field that a snippet can hold:
        /// the snippet's file has the placeholder, as a folder's file does.
        #[test]
        fn no_secret_of_a_snippet_object_reaches_the_snapshot() {
            let out = scratch("snippet-secrets");
            let listing = listing_with_snippets(&[("Shared", "", &["s"])]);
            let mut answers = folder_answers(Vec::new(), Vec::new());
            answers.extend(snippet_answers());
            let (mut client, t) = client_for(&listing, answers);
            let mut held = Vec::new();
            for c in client::default_collections()
                .filter(|c| c.in_snippets() && !c.secrets.is_empty() && !c.ordered)
            {
                let items: Vec<Value> = client::fixture_items(c)
                    .into_iter()
                    .map(|mut item| {
                        let fields = item.as_object_mut().unwrap();
                        fields.remove("folder");
                        fields.insert("snippet".to_string(), Value::from("s"));
                        item
                    })
                    .collect();
                assert!(items
                    .iter()
                    .any(|i| i.to_string().contains("example-secret-value")));
                t.respond_snippet(c.name, 200, &client::answer_of(c, &items));
                held.push(c.name);
            }
            assert!(held.len() > 15, "{held:?}");

            export(&mut client, "0", &out, &[]).unwrap();

            for name in held {
                let text = read(&out.join(format!("snippets/s/{name}.yaml")));
                assert!(
                    text.contains(snapshot::SECRET_PLACEHOLDER),
                    "{name}: {text}"
                );
                assert!(!text.contains("example-secret-value"), "{name}: {text}");
            }
        }

        /// The same tenant state in another listing order gives the same
        /// bytes, for the definitions and for a snippet's objects.
        #[test]
        fn the_definitions_and_the_snippet_files_do_not_depend_on_the_listing_order() {
            let run = |reverse: bool, name: &str| {
                let out = scratch(name);
                let mut answers = full_answers(&["x"]);
                answers.extend(snippet_answers());
                answers.extend(snippet_answers());
                let (mut client, t) = client_for(&folder_listing(&[("Shared", "")]), answers);
                let mut labels = vec![
                    json!({"id": UUID_A, "name": "b"}),
                    json!({"id": UUID_B, "name": "a"}),
                ];
                let mut snippets = vec![
                    json!({"id": UUID_A, "name": "two"}),
                    json!({"id": UUID_B, "name": "one"}),
                ];
                let tags = |snippet: &str| {
                    let mut tags = vec![
                        json!({"id": UUID_A, "name": "w", "snippet": snippet}),
                        json!({"id": UUID_B, "name": "x", "snippet": snippet}),
                    ];
                    if reverse {
                        tags.reverse();
                    }
                    page(tags).1
                };
                if reverse {
                    labels.reverse();
                    snippets.reverse();
                }
                t.respond_setup(200, &page(labels).1);
                t.respond_setup(200, &page(snippets).1);
                t.respond_snippet("tags", 200, &tags("one"));
                t.respond_snippet("tags", 200, &tags("two"));
                export(&mut client, "0", &out, &[]).unwrap();
                [
                    "tenant/setup/labels.yaml",
                    "tenant/setup/snippets.yaml",
                    "snippets/one/tags.yaml",
                    "snippets/two/tags.yaml",
                ]
                .map(|f| read(&out.join(f)))
            };
            let first = run(false, "order-a");
            assert_eq!(first, run(true, "order-b"));
            assert_eq!(
                first[2],
                "- name: w\n  snippet: one\n- name: x\n  snippet: one\n"
            );
        }

        /// The id of a marker is kept apart from the rule ids, so a rule
        /// can be moved to right below the marker.
        #[test]
        fn the_id_of_a_marker_is_kept_as_an_anchor_for_a_move() {
            let listing = listing_with_snippets(&[("Shared", "", &["s"])]);
            let mut answers = folder_answers(vec![marker(1, "s", "Shared")], Vec::new());
            answers.extend(snippet_pages(vec![page(Vec::new())]));
            let got = pulled(&mut client_for(&listing, answers).0, EXPORT).unwrap();
            let key = snapshot::ObjectKey {
                name: Some("s".to_string()),
                folder: "Shared".to_string(),
                snippet: None,
            };
            assert_eq!(got.ids.marker("security-rules", &key), Some("m1"));
            assert_eq!(
                got.ids.get("security-rules", &key),
                snapshot::IdLookup::Unknown
            );
        }

        /// `Wanted::snippets` limits what is asked of a snippet.
        #[test]
        fn a_pull_reads_a_snippet_only_for_the_collections_the_caller_names() {
            let listing = listing_with_snippets(&[("Shared", "", &["s"])]);
            let mut answers = folder_answers(Vec::new(), Vec::new());
            answers.push(page(vec![
                json!({"id": "r1", "name": "r", "snippet": "s", "action": "allow"}),
            ]));
            let (mut client, t) = client_for(&listing, answers);
            let rules = client::collection_named("security-rules").unwrap().1;
            let wanted = Wanted {
                snippets: Some(vec![rules]),
                ..Wanted::for_export(client::default_collections().collect())
            };
            let got = pull(&mut client, "0", &[], &wanted, Purpose::Diff).unwrap();
            assert!(t.snippet_requests().is_empty());
            let asked = t
                .requests()
                .iter()
                .filter(|r| r.url.contains("snippet=s"))
                .count();
            assert_eq!(asked, 1);
            let data = got.manifest.snippets.expect("snippet data");
            assert_eq!(data.held(), ["security-rules"]);
        }

        /// The setup fixtures through an export: the labels, the snippet
        /// definitions, and the folders with the answer by id, which also
        /// describes a device. Only the keys of a folder that are config
        /// reach the file.
        #[test]
        fn the_setup_fixtures_are_exported_without_the_device_data_of_a_folder() {
            let out = scratch("setup-fixtures");
            let listing = include_str!("../tests/fixtures/api/folders.json");
            let detail = include_str!("../tests/fixtures/api/setup-folder.json");
            let mut answers = full_answers(&["a", "b", "c", "d"]);
            answers.extend(snippet_answers());
            let (mut client, t) = client_for(listing, answers);
            t.respond_setup(200, include_str!("../tests/fixtures/api/setup-labels.json"));
            t.respond_setup(
                200,
                include_str!("../tests/fixtures/api/setup-snippets.json"),
            );
            // In listing order: the root, two containers, and the cloud folder.
            let plain = r#"{"description": "", "labels": []}"#;
            for answer in [plain, plain, detail, plain] {
                t.respond_setup(200, answer);
            }

            export(&mut client, "0", &out, &[]).unwrap();

            assert_eq!(
                read(&out.join("tenant/setup/labels.yaml")),
                "- description: An example label\n  name: example-label\n"
            );
            assert_eq!(
                read(&out.join("tenant/setup/snippets.yaml")),
                "- display_name: Example Predefined\n  name: example-predefined\n  type: \
                 predefined\n\
                 - name: example-readonly\n  type: readonly\n\
                 - description: An example custom snippet\n  enable_prefix: false\n  labels:\n    \
                 - example-label\n  name: example-snippet\n\
                 - name: predefined-snippet\n"
            );
            let text = read(&out.join("tenant/setup/folders.yaml"));
            for word in ["children", "000000000000001", "model", "device_only"] {
                assert!(!text.contains(word), "{word}: {text}");
            }
            let folders = snapshot::read_collection(&out.join("tenant/setup"), "folders").unwrap();
            assert_eq!(folders.len(), 4);
            let allowed = [
                "name",
                "parent",
                "type",
                "display_name",
                "description",
                "labels",
                "snippets",
            ];
            for folder in &folders {
                let keys = folder.as_object().unwrap().keys();
                assert!(keys.into_iter().all(|k| allowed.contains(&k.as_str())));
            }
            assert_eq!(
                folders[1],
                json!({"name": "example-branch", "parent": "example-firewalls",
                       "type": "container", "description": "An example branch folder",
                       "labels": ["example-label"], "snippets": ["example-snippet"]})
            );
            // Only the custom snippet is read.
            assert_eq!(snippet_dirs(&out), ["example-snippet"]);
        }

        /// A snippet definition with an empty name names no snippet, so
        /// nothing is asked for it and it gets no directory.
        #[test]
        fn a_snippet_definition_with_an_empty_name_is_not_read_as_a_snippet() {
            let out = scratch("snippet-empty-name");
            let mut answers = full_answers(&["x"]);
            answers.extend(snippet_answers());
            let (mut client, t) = client_for(&folder_listing(&[("Shared", "")]), answers);
            t.respond_setup(200, &page(Vec::new()).1);
            t.respond_setup(
                200,
                &page(vec![
                    json!({"id": UUID_A, "name": "", "description": "nameless"}),
                    json!({"id": UUID_B, "name": "free", "description": "custom"}),
                ])
                .1,
            );
            export(&mut client, "0", &out, &[]).unwrap();
            assert_eq!(snippet_dirs(&out), ["free"]);
            let asked = t.requests().into_iter().chain(t.snippet_requests());
            let mut asked: Vec<String> = asked
                .filter_map(|r| Some(r.url.split_once("snippet=")?.1.to_string()))
                .map(|rest| rest.split('&').next().unwrap_or_default().to_string())
                .collect();
            asked.dedup();
            assert_eq!(asked, ["free"]);
            let m = snapshot::read_manifest(&out).unwrap();
            let data = m.snippets.unwrap();
            assert_eq!(data.exported.len(), 1);
            assert!(data.skipped.is_empty());
        }
    }

    /// The product APIs of item 26 in an export.
    mod snippet_selection {
        use super::*;

        const UUID_A: &str = "00000000-0000-4000-8000-00000000000a";
        const UUID_B: &str = "00000000-0000-4000-8000-00000000000b";
        const UUID_C: &str = "00000000-0000-4000-8000-00000000000c";

        fn read(path: &Path) -> String {
            std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        }

        /// Two custom snippets and a read-only one.
        fn definitions() -> String {
            page(vec![
                json!({"id": UUID_A, "name": "branch", "description": "one", "enable_prefix": false}),
                json!({"id": UUID_B, "name": "hub", "description": "two", "enable_prefix": false}),
                json!({"id": UUID_C, "name": "locked", "type": "readonly"}),
            ])
            .1
        }

        /// The rule listings of `count` snippets, which are empty.
        fn rule_pages(count: usize) -> Vec<(u16, String)> {
            (0..count * (other_rulebases() + 1))
                .map(|_| page(Vec::new()))
                .collect()
        }

        fn limited(
            listing: &str,
            answers: Vec<(u16, String)>,
            address: Option<&str>,
        ) -> (ScmClient, FakeTransport) {
            let (client, t) = client_for(listing, answers);
            t.respond_setup(200, &definitions());
            if let Some(snippet) = address {
                t.respond_snippet(
                    "addresses",
                    200,
                    &page(vec![
                        json!({"id": UUID_A, "name": "own", "snippet": snippet, "fqdn": "a.example.com"}),
                        json!({"name": "everywhere", "snippet": "predefined", "fqdn": "b.example.com"}),
                    ])
                    .1,
                );
            }
            (client, t)
        }

        fn snippets_asked(t: &FakeTransport) -> BTreeSet<String> {
            t.snippet_requests()
                .iter()
                .chain(&t.requests())
                .filter_map(|r| {
                    let after = r.url.split_once("snippet=")?.1;
                    Some(after.split('&').next()?.to_string())
                })
                .collect()
        }

        #[test]
        fn an_export_of_a_snippet_reads_that_snippet_and_its_definition_and_no_folder() {
            let out = scratch("snippet-alone");
            let listing = json!({"data": [
                {"name": "All", "parent": "", "type": "container", "snippets": ["branch", "hub"]},
                {"name": "Shared", "parent": "All", "type": "container"},
            ], "total": 2})
            .to_string();
            let (mut client, t) = limited(&listing, rule_pages(1), Some("branch"));

            let ids = export_with(&mut client, "0", &out, &[], &[], &["branch"]).unwrap();

            assert_eq!(top_level(&out), ["manifest.yaml", "snippets", "tenant"]);
            assert_eq!(snippet_dirs(&out), ["branch"]);
            assert_eq!(
                read(&out.join("snippets/branch/addresses.yaml")),
                "- fqdn: a.example.com\n  name: own\n  snippet: branch\n"
            );
            assert_eq!(top_level(&out.join("tenant")), ["setup"]);
            assert_eq!(top_level(&out.join("tenant/setup")), ["snippets.yaml"]);
            assert_eq!(
                read(&out.join("tenant/setup/snippets.yaml")),
                "- description: one\n  enable_prefix: false\n  name: branch\n"
            );
            assert_eq!(snippets_asked(&t), BTreeSet::from(["branch".to_string()]));
            assert!(
                t.all_requests().iter().all(|r| !r.url.contains("folder=")),
                "a folder was asked for a collection"
            );
            // One request of the setup API: the snippet definitions.
            assert_eq!(t.setup_requests().len(), 1);
            assert!(t.setup_requests()[0].url.contains("/snippets"));
            let m = snapshot::read_manifest(&out).unwrap();
            assert_eq!(m.snippet_filter, ["branch"]);
            assert!(m.folders.is_empty() && m.filter.is_empty());
            let entry = m
                .tenant_entry("setup")
                .expect("the definitions are recorded");
            assert_eq!(entry.collections, ["snippets"]);
            assert_eq!(m.tenant.as_ref().unwrap().len(), 1);
            let held = m.snippets.as_ref().expect("the snapshot has snippet data");
            assert!(held.attached.is_empty(), "{:?}", held.attached);
            assert_eq!(held.exported.len(), 1);
            assert_eq!(ids.revisions("setup", "snippets", "branch")[0].id, UUID_A);
            assert!(ids.revisions("setup", "snippets", "hub").is_empty());
            let text = read(&out.join("manifest.yaml"));
            assert!(text.contains("snippet_filter:\n  - branch\n"), "{text}");
            assert!(text.contains(snapshot::SNIPPET_MARKER), "{text}");
        }

        #[test]
        fn a_read_only_snippet_can_be_exported_by_name() {
            let out = scratch("snippet-locked");
            let listing = folder_listing(&[("All", "")]);
            let (mut client, t) = limited(&listing, rule_pages(1), None);
            export_with(&mut client, "0", &out, &[], &[], &["locked"]).unwrap();
            assert_eq!(snippet_dirs(&out), ["locked"]);
            assert_eq!(
                read(&out.join("tenant/setup/snippets.yaml")),
                "- name: locked\n  type: readonly\n"
            );
            assert_eq!(snippets_asked(&t), BTreeSet::from(["locked".to_string()]));
        }

        #[test]
        fn a_name_that_is_no_snippet_fails_before_any_collection_request_and_lists_the_snippets() {
            let out = scratch("snippet-unknown");
            let listing = folder_listing(&[("All", "")]);
            let (mut client, t) = limited(&listing, Vec::new(), None);
            let err = export_with(&mut client, "0", &out, &[], &[], &["Branch\u{1b}"]).unwrap_err();
            let text = format!("{err:#}");
            assert!(
                text.contains("--snippet `Branch\\u{1b}` is not a snippet of this tenant"),
                "{text}"
            );
            assert!(text.contains("Snippets: branch, hub, locked"), "{text}");
            assert!(!out.exists());
            // The token, the folders listing, and the definitions.
            assert_eq!(t.all_requests().len(), 3);
        }

        #[test]
        fn a_selection_of_collections_that_no_snippet_holds_fails_before_a_connection() {
            let out = scratch("snippet-no-collection");
            let wanted = Wanted::for_export(
                client::select_collections(&strings(&["remote-networks"])).unwrap(),
            )
            .with_snippets(&strings(&["branch"]));
            let err = run_with(&out, "0", &[], &wanted, || {
                panic!("no connection is made");
            })
            .unwrap_err();
            assert!(
                err.to_string()
                    .contains("none of the collections named with --collection"),
                "{err}"
            );
        }

        #[test]
        fn a_collection_selection_limits_what_is_read_of_the_snippet() {
            let out = scratch("snippet-collection");
            let listing = folder_listing(&[("All", "")]);
            let (mut client, t) = limited(&listing, Vec::new(), Some("hub"));
            export_with(&mut client, "0", &out, &[], &["addresses"], &["hub"]).unwrap();
            assert_eq!(top_level(&out.join("snippets/hub")), ["addresses.yaml"]);
            assert_eq!(t.snippet_requests().len(), 1);
            let m = snapshot::read_manifest(&out).unwrap();
            assert_eq!(m.collections, ["addresses"]);
            assert_eq!(m.snippets.unwrap().collections, ["addresses"]);
            // The definition comes along, so an import can create the snippet.
            assert!(out.join("tenant/setup/snippets.yaml").exists());
        }

        #[test]
        fn with_a_folder_the_named_snippet_is_read_next_to_the_ones_that_follow_the_folder() {
            let out = scratch("snippet-and-folder");
            let listing = json!({"data": [
                {"name": "All", "parent": "", "type": "container", "snippets": ["hub"]},
                {"name": "Shared", "parent": "All", "type": "container"},
                {"name": "Other", "parent": "All", "type": "container"},
            ], "total": 3})
            .to_string();
            let mut answers = full_answers(&["x"]);
            answers.extend(rule_pages(2));
            let (mut client, t) = limited(&listing, answers, None);

            export_with(
                &mut client,
                "0",
                &out,
                &strings(&["Shared"]),
                &[],
                &["branch"],
            )
            .unwrap();

            assert_eq!(folders_requested(&t), ["Shared"]);
            assert_eq!(snippet_dirs(&out), ["branch", "hub"]);
            assert_eq!(
                read(&out.join("tenant/setup/snippets.yaml")),
                "- description: one\n  enable_prefix: false\n  name: branch\n"
            );
            let m = snapshot::read_manifest(&out).unwrap();
            assert_eq!(m.filter, ["Shared"]);
            assert_eq!(m.snippet_filter, ["branch"]);
            let held = m.snippets.unwrap();
            assert_eq!(held.attached["All"], ["hub"]);
        }

        /// A snapshot written with one selection and exported again.
        fn again(
            name: &str,
            first: (&[&str], &[&str]),
            second: (&[&str], &[&str]),
        ) -> (Result<IdMap>, crate::scratch::Scratch) {
            let out = scratch(name);
            let listing = json!({"data": [
                {"name": "All", "parent": "", "type": "container"},
                {"name": "Shared", "parent": "All", "type": "container"},
            ], "total": 2})
            .to_string();
            let run = |(folders, snippets): (&[&str], &[&str])| {
                let mut answers = full_answers(folders);
                answers.extend(snippet_answers(snippets.len()));
                let (mut client, t) = client_for(&listing, answers);
                if !snippets.is_empty() {
                    t.respond_setup(200, &definitions());
                } else {
                    t.respond_setup(200, &page(Vec::new()).1);
                    t.respond_setup(200, &page(Vec::new()).1);
                }
                export_with(&mut client, "0", &out, &strings(folders), &[], snippets)
            };
            run(first).expect("the first export works");
            (run(second), out)
        }

        fn snippet_answers(count: usize) -> Vec<(u16, String)> {
            rule_pages(count)
        }

        #[test]
        fn an_export_of_a_snippet_never_replaces_a_snapshot_that_holds_more() {
            // Folders and tenant-level config of an export of everything.
            let (result, out) = again(
                "snippet-narrow-full",
                (&["All", "Shared"], &[]),
                (&[], &["hub"]),
            );
            let text = format!("{:#}", result.unwrap_err());
            assert!(
                text.contains("also holds `All`, `Shared`")
                    && text.contains("an export limited with --snippet would remove them"),
                "{text}"
            );
            assert!(out.join("All").is_dir());
            // Another snippet of an earlier export of snippets.
            let (result, out) = again(
                "snippet-narrow-other",
                (&[], &["branch", "hub"]),
                (&[], &["hub"]),
            );
            let text = format!("{:#}", result.unwrap_err());
            assert!(
                text.contains("was limited with --snippet to `branch`")
                    && text.contains("name every snippet to keep with --snippet"),
                "{text}"
            );
            assert!(snippet_dirs(&out).contains(&"branch".to_string()));
            // A folder of an earlier export of a folder and a snippet.
            let (result, _out) = again(
                "snippet-narrow-folder",
                (&["Shared"], &["hub"]),
                (&[], &["hub"]),
            );
            let text = format!("{:#}", result.unwrap_err());
            assert!(text.contains("also holds `Shared`"), "{text}");
        }

        #[test]
        fn an_export_of_a_snippet_never_removes_tenant_level_config() {
            let out = scratch("snippet-narrow-tenant");
            let listing = folder_listing(&[("All", "")]);
            let mut answers = full_answers(&["x"]);
            answers.extend(rule_pages(2));
            let (mut client, t) = client_for(&listing, answers);
            t.respond_setup(200, &page(vec![json!({"id": UUID_A, "name": "site"})]).1);
            t.respond_setup(200, &definitions());
            export(&mut client, "0", &out, &[]).unwrap();
            assert!(out.join("tenant/setup/labels.yaml").exists());

            let mut answers = full_answers(&["x"]);
            answers.extend(rule_pages(2));
            let (mut client, t) = limited(&listing, answers, None);
            let err =
                export_with(&mut client, "0", &out, &strings(&["All"]), &[], &["hub"]).unwrap_err();
            let text = format!("{err:#}");
            assert!(
                text.contains("also holds tenant-level config (setup)")
                    && text.contains("an export limited with --snippet does not read"),
                "{text}"
            );
            assert!(out.join("tenant/setup/labels.yaml").exists());
            assert!(
                t.all_requests().iter().all(|r| !r.url.contains("folder=")),
                "a collection was asked before the refusal"
            );
        }

        /// A snippet that follows a folder is still read, but its
        /// definition is in the snapshot only while it is named.
        #[test]
        fn an_export_never_drops_the_definition_of_a_snippet_that_was_named() {
            let out = scratch("snippet-narrow-definition");
            let listing = json!({"data": [
                {"name": "All", "parent": "", "type": "container", "snippets": ["branch"]},
            ], "total": 1})
            .to_string();
            let run = |snippet: &str, count: usize| {
                let mut answers = full_answers(&["x"]);
                answers.extend(rule_pages(count));
                let (mut client, _) = limited(&listing, answers, None);
                export_with(&mut client, "0", &out, &strings(&["All"]), &[], &[snippet])
            };
            run("branch", 1).unwrap();
            let before = read(&out.join("tenant/setup/snippets.yaml"));
            let text = format!("{:#}", run("hub", 2).unwrap_err());
            assert!(
                text.contains("was limited with --snippet to `branch`")
                    && text.contains("name every snippet to keep with --snippet"),
                "{text}"
            );
            assert_eq!(read(&out.join("tenant/setup/snippets.yaml")), before);
        }

        #[test]
        fn an_export_of_snippets_replaces_one_that_holds_no_more() {
            let (result, out) = again("snippet-same", (&[], &["hub"]), (&[], &["hub"]));
            result.unwrap();
            assert_eq!(snippet_dirs(&out), ["hub"]);
            let (result, out) = again("snippet-wider", (&[], &["hub"]), (&[], &["branch", "hub"]));
            result.unwrap();
            assert_eq!(snippet_dirs(&out), ["branch", "hub"]);
            assert_eq!(
                snapshot::read_manifest(&out).unwrap().snippet_filter,
                ["branch", "hub"]
            );
        }

        #[test]
        fn an_export_limited_with_folder_does_not_replace_an_export_of_snippets() {
            let (result, out) = again("snippet-then-folder", (&[], &["hub"]), (&["Shared"], &[]));
            let text = format!("{:#}", result.unwrap_err());
            assert!(
                text.contains("also holds tenant-level config (setup)"),
                "{text}"
            );
            assert!(snippet_dirs(&out).contains(&"hub".to_string()));
        }

        /// The names are kept once each and in one order, whatever order
        /// they were given in.
        #[test]
        fn mut30_a_snippet_named_twice_is_exported_and_recorded_once() {
            let out = scratch("mut30-snippet-twice");
            let listing = folder_listing(&[("All", "")]);
            let (mut client, t) = limited(&listing, rule_pages(2), None);
            export_with(&mut client, "0", &out, &[], &[], &["hub", "branch", "hub"]).unwrap();
            let m = snapshot::read_manifest(&out).unwrap();
            assert_eq!(m.snippet_filter, ["branch", "hub"]);
            assert_eq!(snippet_dirs(&out), ["branch", "hub"]);
            assert_eq!(
                snippets_asked(&t),
                BTreeSet::from(["branch".to_string(), "hub".to_string()])
            );
        }

        /// The folders an import reads next to a snippet serve its
        /// reference check alone. When the API refuses all of them, the
        /// snippet is still read and the pull does not fail.
        #[test]
        fn mut30_an_import_pull_goes_on_when_the_folders_of_the_snippet_are_refused() {
            let listing = json!({"data": [
                {"name": "only", "parent": "", "type": "container", "snippets": ["branch"]},
            ], "total": 1})
            .to_string();
            let mut answers: Vec<(u16, String)> = EXPORT_PATHS
                .iter()
                .map(|_| (400, FOLDER_MISSING.to_string()))
                .collect();
            answers.extend(rule_pages(1));
            let (mut client, t) = limited(&listing, answers, None);
            client::queue_shaped(&t, "only", Some(FOLDER_MISSING));
            let wanted = Wanted::for_export(client::default_collections().collect())
                .with_snippets(&strings(&["branch"]));
            let pulled = pull(&mut client, "0", &[], &wanted, Purpose::Import).unwrap();
            assert_eq!(pulled.manifest.skipped_folders, ["only"]);
            assert!(pulled.manifest.folders.is_empty());
            assert_eq!(snippets_asked(&t), BTreeSet::from(["branch".to_string()]));
            assert_eq!(pulled.manifest.snippets.unwrap().exported.len(), 1);
        }

        /// A marker in a rulebase of a folder that an import reads for its
        /// reference check does not make the pull read the snippet the
        /// marker stands for.
        #[test]
        fn mut30_an_import_pull_does_not_follow_the_markers_of_other_snippets() {
            let listing = json!({"data": [
                {"name": "All", "parent": "", "type": "container", "snippets": ["hub"]},
                {"name": "Mid", "parent": "All", "type": "container", "snippets": ["branch"]},
            ], "total": 2})
            .to_string();
            let mut answers = folder_answers(
                vec![marker(1, "hub", "All"), rule(1, "a", "Mid")],
                Vec::new(),
            );
            answers.extend(rule_pages(1));
            let (mut client, t) = limited(&listing, answers, None);
            let wanted = Wanted::for_export(client::default_collections().collect())
                .with_snippets(&strings(&["branch"]));
            let pulled = pull(&mut client, "0", &[], &wanted, Purpose::Import).unwrap();
            assert_eq!(folders_requested(&t), ["Mid"]);
            assert_eq!(snippets_asked(&t), BTreeSet::from(["branch".to_string()]));
            let held = pulled.manifest.snippets.unwrap();
            assert_eq!(held.exported.len(), 1);
            assert_eq!(held.attached["All"], ["hub"]);
        }

        /// The refusal to drop a folder says how to keep it: by naming
        /// folders at all, or by naming every one of them.
        #[test]
        fn mut30_the_refusal_to_drop_a_folder_says_which_folders_to_name() {
            let (result, _out) = again(
                "mut30-narrow-advice-none",
                (&["Shared"], &["hub"]),
                (&[], &["hub"]),
            );
            let text = format!("{:#}", result.unwrap_err());
            assert!(
                text.contains(
                    "an export limited with --snippet would remove it; export to another \
                     directory, or name the folders to keep with --folder"
                ),
                "{text}"
            );
            let (result, out) = again(
                "mut30-narrow-advice-some",
                (&["All", "Shared"], &["hub"]),
                (&["Shared"], &["hub"]),
            );
            let text = format!("{:#}", result.unwrap_err());
            assert!(
                text.contains("also holds `All`")
                    && text.contains("or name every folder to keep with --folder"),
                "{text}"
            );
            assert!(out.join("All").is_dir());
        }

        /// A read-only snippet that is attached to no folder is read only
        /// when `--snippet` names it. An export of everything into the
        /// snapshot that holds it does not read it, so its directory goes.
        /// Every other narrowing of a snapshot is refused or at least named
        /// in a warning; this one happens without a word. The test accepts
        /// a refusal or a snapshot that still holds the snippet.
        #[test]
        fn mut30_bug_an_export_of_everything_drops_a_named_read_only_snippet_without_a_word() {
            let out = scratch("mut30-whole-over-snippet");
            let listing = folder_listing(&[("All", "")]);
            let (mut client, _) = limited(&listing, rule_pages(1), None);
            export_with(&mut client, "0", &out, &[], &[], &["locked"]).unwrap();
            assert_eq!(snippet_dirs(&out), ["locked"]);

            let mut answers = full_answers(&["x"]);
            answers.extend(rule_pages(2));
            let (mut client, t) = client_for(&listing, answers);
            t.respond_setup(200, &page(Vec::new()).1);
            t.respond_setup(200, &definitions());
            let result = export(&mut client, "0", &out, &[]);
            let kept = snippet_dirs(&out).contains(&"locked".to_string());
            assert!(
                result.is_err() || kept,
                "the export of everything removed snippets/locked: {:?}",
                snippet_dirs(&out)
            );
        }

        /// The refusal of that export says what to do and leaves the
        /// snapshot as it was, and an export of everything goes through,
        /// with a warning, once the tenant no longer lists the snippet.
        #[test]
        fn an_export_of_everything_says_how_to_keep_a_named_snippet_or_warns_when_it_is_gone() {
            let out = scratch("whole-over-snippet-advice");
            let listing = folder_listing(&[("All", "")]);
            let (mut client, _) = limited(&listing, rule_pages(1), None);
            export_with(&mut client, "0", &out, &[], &[], &["locked"]).unwrap();
            let before = std::fs::read_to_string(out.join("manifest.yaml")).unwrap();

            let mut answers = full_answers(&["x"]);
            answers.extend(rule_pages(2));
            let (mut client, t) = client_for(&listing, answers);
            t.respond_setup(200, &page(Vec::new()).1);
            t.respond_setup(200, &definitions());
            let e = format!("{:#}", export(&mut client, "0", &out, &[]).unwrap_err());
            assert!(
                e.contains("holds snippet(s) `locked`")
                    && e.contains("Name them with --snippet, or export to another directory"),
                "{e}"
            );
            assert_eq!(
                std::fs::read_to_string(out.join("manifest.yaml")).unwrap(),
                before
            );
            assert_eq!(snippet_dirs(&out), ["locked"]);

            let mut answers = full_answers(&["x"]);
            answers.extend(rule_pages(2));
            let (mut client, t) = client_for(&listing, answers);
            t.respond_setup(200, &page(Vec::new()).1);
            let without_locked = page(vec![
                json!({"id": UUID_A, "name": "branch", "description": "one", "enable_prefix": false}),
                json!({"id": UUID_B, "name": "hub", "description": "two", "enable_prefix": false}),
            ])
            .1;
            t.respond_setup(200, &without_locked);
            export(&mut client, "0", &out, &[]).unwrap();
            assert_eq!(snippet_dirs(&out), ["branch", "hub"]);
        }

        /// The same selection again replaces the snapshot: the checks for
        /// an export limited with `--folder` or `--collection`, which refuse
        /// a snapshot with tenant-level files, do not apply to one that
        /// writes the definitions it replaces.
        #[test]
        fn mut30_the_same_selection_of_a_folder_and_a_snippet_can_be_exported_again() {
            let (result, out) = again(
                "mut30-folder-and-snippet-again",
                (&["Shared"], &["hub"]),
                (&["Shared"], &["hub"]),
            );
            result.unwrap();
            let m = snapshot::read_manifest(&out).unwrap();
            assert_eq!(m.filter, ["Shared"]);
            assert_eq!(m.snippet_filter, ["hub"]);
            assert!(out.join("tenant/setup/snippets.yaml").exists());
        }

        #[test]
        fn mut30_the_same_selection_of_a_collection_and_a_snippet_can_be_exported_again() {
            let out = scratch("mut30-collection-and-snippet-again");
            let listing = folder_listing(&[("All", "")]);
            for _ in 0..2 {
                let (mut client, _) = limited(&listing, Vec::new(), Some("hub"));
                export_with(&mut client, "0", &out, &[], &["addresses"], &["hub"]).unwrap();
            }
            assert_eq!(top_level(&out.join("snippets/hub")), ["addresses.yaml"]);
            assert!(out.join("tenant/setup/snippets.yaml").exists());
        }

        /// A pull for `diff` or `import` leaves out a name the tenant does
        /// not have, and its manifest still says that the name was asked.
        #[test]
        fn a_tenant_side_without_the_named_snippet_says_that_it_looked() {
            let listing = folder_listing(&[("All", "")]);
            let (mut client, t) = limited(&listing, Vec::new(), None);
            let wanted = Wanted::for_export(client::default_collections().collect())
                .with_snippets(&strings(&["missing"]));
            let pulled = pull(&mut client, "0", &[], &wanted, Purpose::Diff).unwrap();
            assert_eq!(pulled.manifest.snippet_filter, ["missing"]);
            assert!(pulled.manifest.snippets.unwrap().exported.is_empty());
            assert!(pulled.manifest.folders.is_empty());
            assert!(snippets_asked(&t).is_empty());
            let definitions: Vec<_> = pulled
                .files
                .iter()
                .filter(|(dir, name, _)| dir == "tenant/setup" && *name == "snippets")
                .collect();
            assert_eq!(definitions.len(), 1);
            assert!(definitions[0].2.is_empty());
        }

        /// An import reads the folders that list the objects of the named
        /// snippet, for its reference check, and no other snippet.
        #[test]
        fn an_import_pull_reads_the_folders_the_snippet_is_attached_to_and_the_ones_below() {
            let listing = json!({"data": [
                {"name": "All", "parent": "", "type": "container", "snippets": ["hub"]},
                {"name": "Mid", "parent": "All", "type": "container", "snippets": ["branch"]},
                {"name": "Leaf", "parent": "Mid", "type": "container"},
                {"name": "Side", "parent": "All", "type": "container"},
            ], "total": 4})
            .to_string();
            let mut answers = full_answers(&["m", "l"]);
            answers.extend(rule_pages(1));
            let (mut client, t) = limited(&listing, answers, None);
            let wanted = Wanted {
                collections: EXPORT_PATHS.iter().collect(),
                tenant_level: true,
                snippets: None,
                tenant_with_folders: false,
                only_snippets: strings(&["branch"]),
                parents: BTreeMap::new(),
                exact_folders: false,
                predefined: true,
            };
            let pulled = pull(&mut client, "0", &[], &wanted, Purpose::Import).unwrap();
            assert_eq!(folders_requested(&t), ["Mid", "Leaf"]);
            assert_eq!(snippets_asked(&t), BTreeSet::from(["branch".to_string()]));
            assert_eq!(t.setup_requests().len(), 1);
            let held = pulled.manifest.snippets.unwrap();
            assert_eq!(held.attached["Mid"], ["branch"]);
            assert_eq!(held.exported.len(), 1);
        }

        /// Review of item 30. A snapshot of `export --folder Side --snippet
        /// branch` is imported without a flag: the tenant is read for
        /// `Side` (the snapshot's `filter`) and for `branch` (its
        /// `snippet_filter`), and the planner compares and writes `branch`,
        /// deletes included. The tenant has `branch` attached to `Mid`, so
        /// an object of `Mid` or `Leaf` can name an object of `branch` that
        /// the plan deletes. The pull must read those folders, as it does
        /// for an import of the snippet alone.
        #[test]
        fn rev30_an_import_pull_of_folders_and_a_snippet_reads_where_the_snippet_is_attached() {
            let listing = json!({"data": [
                {"name": "All", "parent": "", "type": "container"},
                {"name": "Mid", "parent": "All", "type": "container", "snippets": ["branch"]},
                {"name": "Leaf", "parent": "Mid", "type": "container"},
                {"name": "Side", "parent": "All", "type": "container"},
            ], "total": 4})
            .to_string();
            // Empty pages serve folder listings and rule listings alike.
            let answers = (0..2000).map(|_| page(Vec::new())).collect();
            let (mut client, t) = limited(&listing, answers, None);
            let wanted = Wanted {
                collections: EXPORT_PATHS.iter().collect(),
                tenant_level: true,
                snippets: None,
                tenant_with_folders: false,
                only_snippets: strings(&["branch"]),
                parents: BTreeMap::new(),
                exact_folders: false,
                predefined: true,
            };
            let only = strings(&["Side"]);
            let pulled = pull(&mut client, "0", &only, &wanted, Purpose::Import).unwrap();
            // The snippet is read and its definition is held, so the
            // planner writes into it.
            assert_eq!(snippets_asked(&t), BTreeSet::from(["branch".to_string()]));
            assert!(pulled.manifest.tenant_entry("setup").is_some());
            let read = folders_requested(&t);
            assert!(
                read.contains(&"Mid".to_string()) && read.contains(&"Leaf".to_string()),
                "the folders that list the objects of `branch` were not read for the reference \
                 check: {read:?}"
            );
        }

        /// Review of item 30. The tenant side of a `diff` or an import of a
        /// snapshot of `--folder Gone --snippet branch`, when the tenant
        /// lists no folder `Gone`: the side holds no folder and no
        /// `filter`, so it looks like an export of snippets alone.
        #[test]
        fn rev30_ok_a_tenant_side_without_the_named_folder_holds_snippets_and_no_folder() {
            let listing = folder_listing(&[("All", "")]);
            let answers = (0..500).map(|_| page(Vec::new())).collect();
            let (mut client, _) = limited(&listing, answers, None);
            let wanted = Wanted::for_export(client::default_collections().collect())
                .with_snippets(&strings(&["branch"]));
            let only = strings(&["Gone"]);
            let pulled = pull(&mut client, "0", &only, &wanted, Purpose::Diff).unwrap();
            let m = &pulled.manifest;
            assert_eq!(m.snippet_filter, ["branch"]);
            assert!(m.folders.is_empty() && m.filter.is_empty() && m.skipped_folders.is_empty());
        }
    }

    /// Roadmap item 32: what SCM ships with is left out unless
    /// `--with-predefined` is given.
    mod predefined {
        use super::*;
        use crate::scope::fixtures;

        const UUID_A: &str = "00000000-0000-4000-8000-00000000000a";
        const UUID_B: &str = "00000000-0000-4000-8000-00000000000b";
        const UUID_C: &str = "00000000-0000-4000-8000-00000000000c";

        fn read(path: &Path) -> String {
            std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        }

        /// Two custom snippets and a read-only one.
        fn definitions() -> String {
            page(vec![
                json!({"id": UUID_A, "name": "branch", "description": "one", "enable_prefix": false}),
                json!({"id": UUID_B, "name": "hub", "description": "two", "enable_prefix": false}),
                json!({"id": UUID_C, "name": "locked", "type": "readonly"}),
            ])
            .1
        }

        /// A tenant with the root folder, which has a custom and a
        /// read-only snippet attached, and empty listings everywhere.
        fn tenant() -> (ScmClient, FakeTransport) {
            let (client, t) = unasked();
            // The labels, then the snippet definitions.
            t.respond_setup(200, &page(Vec::new()).1);
            t.respond_setup(200, &definitions());
            (client, t)
        }

        /// As `tenant`, for an export of snippets, which reads the
        /// definitions and no label.
        fn of_snippets() -> (ScmClient, FakeTransport) {
            let (client, t) = unasked();
            t.respond_setup(200, &definitions());
            (client, t)
        }

        fn unasked() -> (ScmClient, FakeTransport) {
            let listing = json!({"data": [
                {"name": "All", "parent": "", "type": "container",
                 "snippets": ["branch", "locked"]},
            ], "total": 1})
            .to_string();
            let answers = (0..600).map(|_| page(Vec::new())).collect();
            client_for(&listing, answers)
        }

        fn snippets_asked(t: &FakeTransport) -> BTreeSet<String> {
            t.snippet_requests()
                .iter()
                .chain(&t.requests())
                .filter_map(|r| {
                    let after = r.url.split_once("snippet=")?.1;
                    Some(after.split('&').next()?.to_string())
                })
                .collect()
        }

        fn names(of: &[&str]) -> BTreeSet<String> {
            of.iter().map(|n| n.to_string()).collect()
        }

        /// Every file below `dir` with its bytes.
        fn tree(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
            let mut found = BTreeMap::new();
            let mut left = vec![dir.to_path_buf()];
            while let Some(at) = left.pop() {
                for entry in std::fs::read_dir(&at).unwrap() {
                    let path = entry.unwrap().path();
                    match path.is_dir() {
                        true => left.push(path),
                        false => {
                            let bytes = std::fs::read(&path).unwrap();
                            found.insert(path, bytes);
                        }
                    }
                }
            }
            found
        }

        #[test]
        fn a_locked_snippet_is_asked_for_nothing_and_has_no_directory() {
            let out = scratch("predefined-snippet-unread");
            let (mut client, t) = tenant();
            export_default(&mut client, "0", &out, &[], &[], &[]).unwrap();
            assert_eq!(snippets_asked(&t), names(&["branch", "hub"]));
            assert_eq!(snippet_dirs(&out), ["branch", "hub"]);
            let m = snapshot::read_manifest(&out).unwrap();
            assert_eq!(m.without_predefined, Some(strings(&["locked"])));
            let data = m.snippets.unwrap();
            assert_eq!(data.attached["All"], ["branch", "locked"]);
            assert!(data.entry("locked").is_none() && data.skipped.is_empty());
            // The definition of the locked snippet is left out, and the
            // folder still says that it has the snippet attached.
            let defined = read(&out.join("tenant/setup/snippets.yaml"));
            assert!(defined.contains("name: branch\n") && defined.contains("name: hub\n"));
            assert!(!defined.contains("locked"), "{defined}");
            let folders = read(&out.join("tenant/setup/folders.yaml"));
            assert!(
                folders.contains("  snippets:\n    - branch\n    - locked\n"),
                "{folders}"
            );
            let text = read(&out.join("manifest.yaml"));
            assert!(
                text.contains("predefined: left_out\npredefined_snippets:\n  - locked\n"),
                "{text}"
            );
            assert!(text.contains(snapshot::PREDEFINED_MARKER), "{text}");

            // With the flag the snippet is read like any attached one.
            let kept = scratch("predefined-snippet-read");
            let (mut client, t) = tenant();
            export(&mut client, "0", &kept, &[]).unwrap();
            assert_eq!(snippets_asked(&t), names(&["branch", "hub", "locked"]));
            assert_eq!(snippet_dirs(&kept), ["branch", "hub", "locked"]);
            let m = snapshot::read_manifest(&kept).unwrap();
            assert_eq!(m.without_predefined, None);
            let text = read(&kept.join("manifest.yaml"));
            assert!(!text.contains("predefined"), "{text}");
            assert!(!text.contains(snapshot::PREDEFINED_MARKER), "{text}");
            assert!(read(&kept.join("tenant/setup/snippets.yaml")).contains("name: locked\n"));
        }

        #[test]
        fn naming_a_locked_snippet_needs_the_flag() {
            let out = scratch("predefined-snippet-named");
            let (mut client, t) = of_snippets();
            let e = export_default(&mut client, "0", &out, &[], &[], &["locked"]).unwrap_err();
            let text = format!("{e:#}");
            assert!(
                text.contains("`locked`") && text.contains("--with-predefined"),
                "{text}"
            );
            assert_eq!(snippets_asked(&t), BTreeSet::new());
            assert!(!out.exists());
            // A custom one is exported as before, and so is the locked one
            // with the flag.
            let (mut client, t) = of_snippets();
            export_default(&mut client, "0", &out, &[], &[], &["branch"]).unwrap();
            assert_eq!(snippets_asked(&t), names(&["branch"]));
            let kept = scratch("predefined-snippet-named-kept");
            let (mut client, t) = of_snippets();
            export_with(&mut client, "0", &kept, &[], &[], &["locked"]).unwrap();
            assert_eq!(snippets_asked(&t), names(&["locked"]));
        }

        /// A client whose folder `Shared` lists `items` for every
        /// collection, and whose snippet definitions are `definitions`.
        fn shared_with(items: &[Value]) -> (ScmClient, FakeTransport) {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            t.respond(200, &folder_listing(&[("Shared", "")]));
            for c in EXPORT_PATHS {
                let mut data = items.to_vec();
                if rulebase(c) == Some("post") {
                    for item in &mut data {
                        let fields = item.as_object_mut().unwrap();
                        fields.insert("position".to_string(), Value::from("post"));
                    }
                }
                let total = data.len();
                t.respond(200, &json!({"data": data, "total": total}).to_string());
            }
            let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
            (client, t)
        }

        fn listed() -> Vec<Value> {
            vec![
                json!({"name": "own", "folder": "Shared", "action": "allow"}),
                json!({"name": "copy", "folder": "Shared", "snippet": "branch",
                       "action": "allow"}),
                json!({"name": "shipped", "folder": "Shared", "snippet": "locked",
                       "action": "allow"}),
                json!({"name": "list", "snippet": "predefined", "action": "allow"}),
                json!({"name": "catalog", "folder": "Shared",
                       "snippet": "predefined-snippet", "action": "allow"}),
            ]
        }

        /// An export limited with `--folder` reads no tenant-level config,
        /// so it lists the snippet definitions for this alone.
        #[test]
        fn a_folder_file_holds_no_object_of_a_locked_snippet_or_of_a_predefined_catalog() {
            let out = scratch("predefined-folder-file");
            let (mut client, t) = shared_with(&listed());
            t.respond_setup(200, &definitions());
            export_default(&mut client, "0", &out, &strings(&["Shared"]), &[], &[]).unwrap();
            assert_eq!(t.setup_requests().len(), 1);
            assert!(t.setup_requests()[0]
                .url
                .contains("/config/setup/v1/snippets"));
            for c in EXPORT_PATHS {
                let items = snapshot::read_collection(&out.join("Shared"), c.name).unwrap();
                let held: BTreeSet<&str> =
                    items.iter().filter_map(|i| i["name"].as_str()).collect();
                assert_eq!(held, BTreeSet::from(["copy", "own"]), "{}", c.name);
                assert_eq!(items.len(), 2, "{}", c.name);
            }
            let m = snapshot::read_manifest(&out).unwrap();
            assert_eq!(m.without_predefined, Some(strings(&["locked"])));
            assert_eq!(m.tenant, None);
            assert!(!out.join("tenant").exists());

            // With the flag nothing is listed for it and every item stays
            // (but the catalog entries a collection always leaves out).
            let kept = scratch("predefined-folder-file-kept");
            let (mut client, t) = shared_with(&listed());
            export(&mut client, "0", &kept, &strings(&["Shared"])).unwrap();
            assert_eq!(t.setup_requests().len(), 0);
            let items = snapshot::read_collection(&kept.join("Shared"), "addresses").unwrap();
            assert_eq!(items.len(), 5);
        }

        /// A pull for `diff` or `import` keeps the full listings in
        /// memory, for the reference checks and the port check, and says
        /// in its manifest that predefined content is left out.
        #[test]
        fn a_pull_for_an_import_keeps_the_full_listings_in_memory() {
            let (mut client, t) = shared_with(&listed());
            t.respond_setup(200, &definitions());
            let wanted = Wanted::for_export(EXPORT_PATHS.iter().collect()).with_predefined(false);
            let only = strings(&["Shared"]);
            let pulled = pull(&mut client, "0", &only, &wanted, Purpose::Import).unwrap();
            assert_eq!(
                pulled.manifest.without_predefined,
                Some(strings(&["locked"]))
            );
            let (_, _, items) = pulled
                .files
                .iter()
                .find(|(dir, c, _)| dir == "Shared" && *c == "addresses")
                .unwrap();
            assert_eq!(items.len(), 5);
        }

        fn products() -> (ScmClient, FakeTransport) {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            t.respond(200, &folder_listing(&[("Shared", "")]));
            for c in EXPORT_PATHS {
                t.respond(200, &one_rule_or_object(c, "a"));
            }
            fixtures::queue_all(&t);
            let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
                .with_region(Some("americas".to_string()));
            (client, t)
        }

        /// The locked objects of each tenant-level file of `out`, as
        /// `api/collection/name`, with the objects below a locked parent.
        fn locked_in(out: &Path) -> Vec<String> {
            let mut found = Vec::new();
            for api in scope::TENANT_APIS {
                let dir = out.join(snapshot::tenant_dir(api.name));
                let mut locked: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
                for c in api.collections.iter().filter(|c| !c.lookup) {
                    let Some(items) = snapshot::read_collection_if_present(&dir, c.name).unwrap()
                    else {
                        continue;
                    };
                    locked.insert(c.name, c.locked_names(&items));
                    let none = BTreeSet::new();
                    let parents = c.within.and_then(|w| locked.get(w.parent)).unwrap_or(&none);
                    for item in items.iter().filter(|i| c.ships(i, parents)) {
                        let name = c.key_of(item).unwrap_or_default();
                        found.push(format!("{}/{}/{name}", api.name, c.name));
                    }
                }
            }
            found
        }

        #[test]
        fn a_tenant_level_file_holds_no_locked_object_and_the_folder_definitions_stay() {
            let kept = scratch("predefined-tenant-kept");
            let (mut client, _) = products();
            export(&mut client, "0", &kept, &[]).unwrap();
            let shipped = locked_in(&kept);
            // The fixtures hold locked objects of several products, so the
            // check below is about something.
            for api in ["dlp", "posture", "compliance", "sdwan"] {
                assert!(
                    shipped.iter().any(|s| s.starts_with(&format!("{api}/"))),
                    "no locked fixture object of {api}: {shipped:#?}"
                );
            }

            let out = scratch("predefined-tenant-left");
            let (mut client, _) = products();
            export_default(&mut client, "0", &out, &[], &[], &[]).unwrap();
            assert_eq!(locked_in(&out), [""; 0]);
            // Every file is still there, and an object that is not locked
            // is in it as before.
            let (mut files_kept, mut files_left) = (0, 0);
            for api in scope::TENANT_APIS {
                let dir = snapshot::tenant_dir(api.name);
                let mut locked: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
                for c in api.collections.iter().filter(|c| !c.lookup) {
                    let held = holds(&kept, &dir, c.name);
                    assert_eq!(held, holds(&out, &dir, c.name), "{}/{}", api.name, c.name);
                    if !held {
                        continue;
                    }
                    let before = snapshot::read_collection(&kept.join(&dir), c.name).unwrap();
                    let after = snapshot::read_collection(&out.join(&dir), c.name).unwrap();

                    files_kept += 1;
                    files_left += 1;
                    locked.insert(c.name, c.locked_names(&before));
                    let none = BTreeSet::new();
                    let parents = c.within.and_then(|w| locked.get(w.parent)).unwrap_or(&none);
                    let own: Vec<Value> = before
                        .into_iter()
                        .filter(|i| !c.ships(i, parents))
                        .collect();
                    assert_eq!(after, own, "{}/{}", api.name, c.name);
                }
            }
            assert!(files_kept > 50 && files_kept == files_left);
            // The locked folders are the tree the others hang from.
            assert_eq!(
                read(&out.join("tenant/setup/folders.yaml")),
                read(&kept.join("tenant/setup/folders.yaml"))
            );
            let m = snapshot::read_manifest(&out).unwrap();
            let k = snapshot::read_manifest(&kept).unwrap();
            assert_eq!(m.tenant, k.tenant);
        }

        #[test]
        fn a_default_export_never_takes_predefined_content_out_of_a_snapshot() {
            let out = scratch("predefined-never-narrows");
            let (mut client, _) = tenant();
            export(&mut client, "0", &out, &[]).unwrap();
            let before = tree(&out);
            let (mut client, t) = tenant();
            let e = export_default(&mut client, "0", &out, &[], &[], &[]).unwrap_err();
            let text = format!("{e:#}");
            assert!(
                text.contains("--with-predefined") && text.contains("another directory"),
                "{text}"
            );
            // It stops before the first request.
            assert_eq!(t.all_requests().len(), 0, "{:?}", t.all_requests());
            assert_eq!(tree(&out), before);

            // The other direction widens the snapshot and is allowed.
            let left = scratch("predefined-widens");
            let (mut client, _) = tenant();
            export_default(&mut client, "0", &left, &[], &[], &[]).unwrap();
            assert_eq!(snippet_dirs(&left), ["branch", "hub"]);
            let (mut client, _) = tenant();
            export(&mut client, "0", &left, &[]).unwrap();
            assert_eq!(snippet_dirs(&left), ["branch", "hub", "locked"]);
            assert_eq!(
                snapshot::read_manifest(&left).unwrap().without_predefined,
                None
            );
            // And a default export replaces a default one.
            let again = scratch("predefined-again");
            let (mut client, _) = tenant();
            export_default(&mut client, "0", &again, &[], &[], &[]).unwrap();
            let (mut client, _) = tenant();
            export_default(&mut client, "0", &again, &[], &[], &[]).unwrap();
            assert_eq!(snippet_dirs(&again), ["branch", "hub"]);
        }

        /// Review of item 32. The snapshot in `--out` holds the snippet
        /// `locked` as a custom one, with its directory. The tenant now
        /// lists it as read-only (a type the listing changed, or a tenant
        /// that got the snippet shared). A default export takes the
        /// directory away without an error and without a warning, where
        /// every other way of losing exported config stops the export or
        /// warns.
        #[test]
        fn rev32_a_snippet_that_turned_read_only_does_not_lose_its_directory_without_a_word() {
            let out = scratch("rev32-snippet-turned-locked");
            let (mut client, t) = unasked();
            t.respond_setup(200, &page(Vec::new()).1);
            let custom = page(vec![
                json!({"id": UUID_A, "name": "branch", "description": "one", "enable_prefix": false}),
                json!({"id": UUID_C, "name": "locked", "description": "mine", "enable_prefix": false}),
            ])
            .1;
            t.respond_setup(200, &custom);
            export_default(&mut client, "0", &out, &[], &[], &[]).unwrap();
            assert_eq!(snippet_dirs(&out), ["branch", "locked"]);

            let (mut client, _) = tenant();
            let wanted =
                Wanted::for_export(client::select_collections(&[]).unwrap()).with_predefined(false);
            let previous = snapshot::read_manifest(&out).unwrap();
            let staging = Staging::create(&out).unwrap();
            let result = export_into(
                &mut client,
                "0",
                &out,
                &[],
                &wanted,
                Some(previous),
                staging,
            );
            let dropped = !out.join("snippets/locked").exists();
            assert!(
                result.is_err() || !dropped,
                "the directory of the snippet is gone and the export said nothing"
            );
        }
    }

    mod item_26 {
        use super::*;
        use crate::scope::fixtures;

        fn tenant() -> (ScmClient, FakeTransport) {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            t.respond(200, &folder_listing(&[("Shared", "")]));
            for c in EXPORT_PATHS {
                t.respond(200, &one_rule_or_object(c, "a"));
            }
            let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
                .with_region(Some("americas".to_string()));
            (client, t)
        }

        fn read(path: &Path) -> String {
            std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        }

        /// Every listing with its items in reverse order, so two exports
        /// of one state see two orders.
        fn reversed(body: &str) -> String {
            let mut v = crate::json::parse(body).unwrap();
            if let Value::Array(items) = &mut v {
                items.reverse();
            }
            if let Some(fields) = v.as_object_mut() {
                for value in fields.values_mut() {
                    if let Value::Array(items) = value {
                        items.reverse();
                    }
                }
            }
            v.to_string()
        }

        #[test]
        fn the_product_apis_are_exported_without_secrets_ids_or_serial_numbers() {
            let (mut client, t) = tenant();
            fixtures::queue_all(&t);
            let out = scratch("item26-export");
            export(&mut client, "0", &out, &[]).unwrap();
            let mut files = Vec::new();
            let with_file =
                |(api, collection, _): &&(&str, &str, &str)| fixtures::has_file(api, collection);
            for (api, collection, _) in fixtures::PRODUCTS.iter().filter(with_file) {
                let path = out.join(format!("tenant/{api}/{collection}.yaml"));
                let text = read(&path);
                for gone in [
                    "example-secret-value",
                    "000000000000001",
                    "0000000000000000000000c1",
                    "audit_metadata",
                    "tenant_id",
                    "siteid",
                    "customAttributeId",
                    "aggregated_permissions",
                    "example-tenant",
                ] {
                    assert!(!text.contains(gone), "{gone} in {}: {text}", path.display());
                }
                files.push((api, collection, text));
            }
            let file = |api: &str, collection: &str| {
                files
                    .iter()
                    .find(|(a, c, _)| **a == api && **c == collection)
                    .map(|(_, _, text)| text.clone())
                    .unwrap()
            };
            assert_eq!(
                file("iot", "network-segments"),
                "- description: An example segment\n  name: example-segment\n  site: example-site\n"
            );
            assert_eq!(
                file("iot", "groups"),
                "- name: example-country\n  parent: example-region\n- name: example-region\n"
            );
            assert_eq!(file("iot", "subnets").matches("prefix:").count(), 2);
            assert!(file("iot", "subnets").contains("  site: example-site\n"));
            assert!(file("log-forwarding", "syslog-profiles")
                .contains("    profileToken: <secret not exported>\n"));
            assert!(file("posture", "checks").contains("example-predefined-check"));
            assert!(file("dlp", "data-patterns").contains("example-credit-card"));
            assert!(file("dlp", "dictionaries").contains("example-two"));
            let manifest = read(&out.join("manifest.yaml"));
            assert!(
                manifest.contains("  - api: iam\n    collections:\n      - custom-roles\n"),
                "{manifest}"
            );
            assert_eq!(
                manifest.matches("unavailable:").count(),
                1,
                "only AIRS: {manifest}"
            );
            let first = urls_of(&t);
            assert_eq!(
                first,
                [
                    "GET https://api.dlp.paloaltonetworks.com/v2/api/data-patterns?page=0&size=50&sort=id%2Casc",
                    "GET https://api.dlp.paloaltonetworks.com/v2/api/dictionaries?keywords=true&page=0&size=50&sort=id%2Casc",
                    "GET https://api.dlp.paloaltonetworks.com/v2/api/document-types?page=0&size=50&sort=id%2Casc",
                    "GET https://api.dlp.paloaltonetworks.com/v2/api/edm-datasets?page=0&size=50&sort=id%2Casc",
                    "GET https://api.dlp.paloaltonetworks.com/v2/api/data-profiles?page=0&size=50&sort=id%2Casc",
                    "GET https://api.dlp.paloaltonetworks.com/v2/api/data-filtering-profiles?page=0&size=50&sort=id%2Casc",
                    "GET https://api.dlp.paloaltonetworks.com/v2/api/peripherals?page=0&size=50&sort=id%2Casc",
                    "GET https://api.dlp.paloaltonetworks.com/v2/api/endpoint-policies?page=0&size=50&sort=id%2Casc",
                    "GET https://api.dlp.paloaltonetworks.com/v2/api/ocr",
                    "GET https://api.strata.paloaltonetworks.com/iot/pub/v1/organization?type=group",
                    "GET https://api.strata.paloaltonetworks.com/iot/pub/v1/site",
                    "GET https://api.strata.paloaltonetworks.com/iot/pub/v1/networkSegment?offset=0&pagelength=1000",
                    "GET https://api.strata.paloaltonetworks.com/iot/pub/v1/subnet?flat=true&offset=0&pagelength=1000",
                    "GET https://api.strata.paloaltonetworks.com/iot/pub/v1/filters",
                    "GET https://api.strata.paloaltonetworks.com/iot/pub/v1/customAttributes?type=user",
                    "GET https://api.sase.paloaltonetworks.com/logging-service/logforwarding/v1/syslog-profiles?resultSize=100",
                    "GET https://api.sase.paloaltonetworks.com/logging-service/logforwarding/v1/https-profiles?resultSize=100",
                    "GET https://api.sase.paloaltonetworks.com/logging-service/logforwarding/v1/email-profiles?resultSize=100",
                    "GET https://api.strata.paloaltonetworks.com/posture/checks/v1/all-checks?limit=200&offset=0",
                    "GET https://api.sase.paloaltonetworks.com/iam/v1/custom_roles",
                ],
                "one listing per collection and nothing else"
            );
        }

        fn urls_of(t: &FakeTransport) -> Vec<String> {
            ["dlp", "iot", "log-forwarding", "posture", "iam"]
                .iter()
                .flat_map(|api| t.api_requests(api))
                .map(|r| format!("{} {}", r.method, r.url))
                .collect()
        }

        #[test]
        fn two_listing_orders_give_byte_identical_product_files() {
            let mut trees = Vec::new();
            for (i, order) in [false, true].iter().enumerate() {
                let (mut client, t) = tenant();
                for (api, _, body) in fixtures::listings() {
                    match order {
                        true => t.respond_api(api, 200, &reversed(body)),
                        false => t.respond_api(api, 200, body),
                    };
                }
                let out = scratch(&format!("item26-order-{i}"));
                export(&mut client, "0", &out, &[]).unwrap();
                // The order of a policy is what its listing says.
                let tree: Vec<String> = fixtures::PRODUCTS
                    .iter()
                    .filter(|(api, c, _)| fixtures::has_file(api, c))
                    .filter(|(api, c, _)| *api != "browser" || !c.ends_with("-order"))
                    .map(|(api, c, _)| read(&out.join(format!("tenant/{api}/{c}.yaml"))))
                    .collect();
                trees.push(tree);
            }
            assert_eq!(trees[0], trees[1]);
        }

        #[test]
        fn a_segment_that_names_an_unknown_site_stops_the_export() {
            let (mut client, t) = tenant();
            for (api, c, body) in fixtures::listings() {
                match (*api, *c) {
                    ("iot", "sites") => t.respond_api(api, 200, r#"{"list": [], "total": 0}"#),
                    _ => t.respond_api(api, 200, body),
                };
            }
            let out = scratch("item26-unknown-site");
            let err = export(&mut client, "0", &out, &[]).unwrap_err();
            assert!(
                format!("{err:#}").contains(
                    "the listing of tenant iot/network-segments: item 0 names an object of `sites` by an \
                     id its listing does not hold"
                ),
                "{err:#}"
            );
            assert!(!out.join("manifest.yaml").exists());
        }

        /// A 503 (what the lab tenant answered for TLS Protect Cloud) is no
        /// missing product: the export fails with the server's status.
        #[test]
        fn a_503_on_the_first_page_of_a_product_fails_the_export() {
            let (mut client, t) = tenant();
            t.respond_api("dlp", 503, "service unavailable");
            let out = scratch("item26-503");
            let err = export(&mut client, "0", &out, &[]).unwrap_err();
            assert!(format!("{err:#}").contains("HTTP 503"), "{err:#}");
            assert!(!out.join("manifest.yaml").exists());
        }

        /// Two sites with one `external_id` cannot be told apart, so the
        /// export stops and names the API, the collection, and the key.
        #[test]
        fn two_objects_with_one_name_are_numbered() {
            let (mut client, t) = tenant();
            for (api, c, body) in fixtures::listings() {
                match (*api, *c) {
                    ("iot", "sites") => t.respond_api(
                        api,
                        200,
                        r#"{"list": [{"external_id": "s", "siteid": "32"},
                                     {"external_id": "s", "description": "a", "siteid": "2"}], "total": 2}"#,
                    ),
                    _ => t.respond_api(api, 200, body),
                };
            }
            let out = scratch("item26-twice");
            export(&mut client, "0", &out, &[]).unwrap();
            let text = read(&out.join("tenant/iot/sites.yaml"));
            assert_eq!(
                text,
                "- description: a\n  external_id: s\n- copy: 2\n  external_id: s\n"
            );
            // What names one of them says which.
            let segments = read(&out.join("tenant/iot/network-segments.yaml"));
            assert!(segments.contains("site: s (copy 2)"), "{segments}");
        }

        /// A data pattern the server keeps as deleted is left out, also of
        /// the ids, and a pattern of that name created again is exported.
        #[test]
        fn a_deleted_pattern_is_no_object_of_the_snapshot() {
            let (mut client, t) = tenant();
            for (api, c, body) in fixtures::listings() {
                match (*api, *c) {
                    ("dlp", "data-patterns") => t.respond_api(
                        api,
                        200,
                        r#"{"content": [
                            {"id": "1", "name": "p", "type": "custom", "status": "deleted",
                             "description": "old"},
                            {"id": "2", "name": "p", "type": "custom", "status": "active",
                             "description": "new"},
                            {"id": "3", "name": "q", "type": "predefined",
                             "status": "deprecated"}],
                           "number": 0, "size": 50, "total_elements": 3}"#,
                    ),
                    _ => t.respond_api(api, 200, body),
                };
            }
            let out = scratch("item26-archived");
            let ids = export(&mut client, "0", &out, &[]).unwrap();
            let text = read(&out.join("tenant/dlp/data-patterns.yaml"));
            assert_eq!(
                text,
                "- description: new\n  name: p\n  type: custom\n- name: q\n  type: predefined\n"
            );
            let listed: Vec<&str> = ids
                .revisions("dlp", "data-patterns", "p")
                .iter()
                .map(|l| l.id.as_str())
                .collect();
            assert_eq!(listed, ["2"]);
        }

        /// Live (2026-12-15): the listing gives a custom check without its
        /// `data`, and the answer by id has it. A check that is not locked
        /// is read by id; a predefined one is kept as listed.
        #[test]
        fn a_custom_posture_check_gets_its_data_from_the_answer_by_id() {
            let listing = r#"{"data": [
                {"id": "c-1", "name": "scmuggler-test-check", "type": "custom",
                 "action": "alert", "description": "d", "fields_affected": ["action"],
                 "management_type": "ngfw", "object_type": "Security Policy",
                 "rationale": "r", "recommendation": "rec", "severity": "Low"},
                {"id": "p-1", "name": "predefined-check", "type": "predefined",
                 "action": "alert", "description": "d", "management_type": "cloud",
                 "object_type": "Security Policy", "severity": "Low"}],
                "total": 2, "limit": 200, "offset": 0}"#;
            let by_id = r#"{"id": "c-1", "name": "scmuggler-test-check", "type": "custom",
                "action": "alert", "description": "d", "fields_affected": ["action"],
                "management_type": "ngfw", "object_type": "Security Policy",
                "rationale": "r", "recommendation": "rec", "severity": "Low",
                "sub_type": "s", "impact": "i", "created_at": "2026-12-15T00:00:00Z",
                "data": {"if": [{"==": [{"var": "action"}, "allow"]}, true, false]}}"#;
            let (mut client, t) = tenant();
            for (api, c, body) in fixtures::listings() {
                match (*api, *c) {
                    ("posture", "checks") => t.respond_api(api, 200, listing),
                    _ => t.respond_api(api, 200, body),
                };
            }
            t.respond_detail("posture", 200, by_id);
            let out = scratch("item26-posture-detail");
            export(&mut client, "0", &out, &[]).unwrap();
            let text = read(&out.join("tenant/posture/checks.yaml"));
            assert!(
                text.contains(
                    "- action: alert\n  data:\n    if:\n      - ==:\n          - var: \
                     action\n          - allow\n      - true\n      - false\n"
                ),
                "{text}"
            );
            assert!(text.contains("  sub_type: s\n"), "{text}");
            for gone in ["fields_affected", "recommendation", "impact", "created_at"] {
                assert!(!text.contains(gone), "{gone}: {text}");
            }
            // Other products read details as well; this is about the checks.
            let read_by_id: Vec<String> = t
                .detail_requests()
                .iter()
                .map(|r| r.url.clone())
                .filter(|url| url.contains("/posture/"))
                .collect();
            assert_eq!(
                read_by_id,
                ["https://api.strata.paloaltonetworks.com/posture/checks/v1/all-checks/c-1"],
                "the predefined check is not read by id"
            );
        }

        /// The posture checks of the lab tenant list one name for several
        /// platforms, equal copies, and locked copies with other content;
        /// none of it stops the export.
        #[test]
        fn posture_checks_with_repeated_names_are_exported() {
            let (mut client, t) = tenant();
            for (api, c, body) in fixtures::listings() {
                match (*api, *c) {
                    ("posture", "checks") => t.respond_api(
                        api,
                        200,
                        include_str!("../tests/fixtures/api/posture-checks-duplicates.json"),
                    ),
                    _ => t.respond_api(api, 200, body),
                };
            }
            let out = scratch("item26-posture-twice");
            export(&mut client, "0", &out, &[]).unwrap();
            let text = read(&out.join("tenant/posture/checks.yaml"));
            assert_eq!(text.matches("name: example-twice").count(), 2, "{text}");
            assert_eq!(text.matches("name: example-equal").count(), 1, "{text}");
            assert_eq!(text.matches("name: example-differ").count(), 2, "{text}");
            assert!(text.find("first copy").unwrap() < text.find("second copy").unwrap());
        }
    }

    /// Bug review of the licensed products and `--tenant-api` (2026-12-18).
    mod rev38_bugs {
        use super::item_27::tenant;
        use super::*;

        /// The 401 arm takes any `Unauthorized` of the first collection of
        /// an API for a product the account has no role for, also one that
        /// comes after the API answered the listing (here the read by id of
        /// a custom posture check). The docs say only a first listing that
        /// answers 401 counts; an API that listed its objects has the
        /// product, so such a failure should fail the export as before.
        #[test]
        fn rev38_a_401_after_the_first_listing_answered_is_no_missing_product() {
            let (mut client, t) = tenant(None);
            t.respond_api(
                "posture",
                200,
                include_str!("../tests/fixtures/api/posture-checks.json"),
            );
            t.respond(200, &token_body("tok-2", 900));
            t.respond_detail("posture", 401, "{}")
                .respond_detail("posture", 401, "{}");
            let result = pull(
                &mut client,
                "0",
                &[],
                &DEFAULT,
                Purpose::Export { previous: None },
            );
            assert!(
                !t.detail_requests().is_empty(),
                "the custom check was not read by id"
            );
            match result {
                Err(_) => {}
                Ok(pulled) => panic!(
                    "the export went on with posture left out: {:?}",
                    pulled.manifest.tenant_entry("posture")
                ),
            }
        }
    }

    /// Tests of the mutation review of the subscription check, `--tenant-api`,
    /// and the 401 rule (2026-12-18).
    mod rev38_mut {
        use super::item_27::tenant;
        use super::*;

        fn export_pull(client: &mut ScmClient) -> Result<Pulled> {
            pull(
                client,
                "0",
                &[],
                &DEFAULT,
                Purpose::Export { previous: None },
            )
        }

        /// One of the `app_id`s of an API is enough for it to be asked.
        #[test]
        fn mut38_one_of_the_app_ids_of_an_api_is_enough_to_ask_it() {
            let (mut client, t) = tenant(None);
            t.respond_subscription(200, r#"[{"app_id": "airs_api"}]"#);
            let pulled = export_pull(&mut client).unwrap();
            assert!(!t.tenant_requests().is_empty(), "AIRS was not asked");
            assert!(!pulled
                .tenant_warnings
                .iter()
                .any(|w| w.contains("(airs) is not asked")));
        }

        /// A product the snapshot in `--out` holds and the subscription no
        /// longer lists stops the export.
        #[test]
        fn mut38_an_unlicensed_product_the_snapshot_holds_stops_the_export() {
            let (mut client, t) = tenant(None);
            crate::scope::fixtures::queue_all(&t);
            t.respond_tenant(200, include_str!("../tests/fixtures/api/airs-topics.json"))
                .respond_tenant(
                    200,
                    include_str!("../tests/fixtures/api/airs-profiles.json"),
                );
            let out = scratch("mut38-unlicensed-held");
            export(&mut client, "0", &out, &[]).unwrap();
            let (mut client, t) = tenant(None);
            t.respond_subscription(200, r#"[{"app_id": "dlp"}]"#);
            let e = export(&mut client, "0", &out, &[]).unwrap_err();
            let text = format!("{e:#}");
            assert!(
                text.contains("lists none of airs_api, airs_gw now"),
                "{text}"
            );
        }

        /// The 401 rule holds for the first listing of a product only: a 401
        /// on a later listing, after the first one answered, fails the pull.
        #[test]
        fn mut38_a_refused_token_after_the_first_listing_fails_the_pull() {
            let (mut client, t) = tenant(None);
            t.respond(200, &token_body("tok-2", 900));
            t.respond_tenant(200, include_str!("../tests/fixtures/api/airs-topics.json"))
                .respond_tenant(401, "{}")
                .respond_tenant(401, "{}");
            let Err(e) = export_pull(&mut client) else {
                panic!("a 401 on the second AIRS listing was taken");
            };
            let text = format!("{e:#}");
            assert!(!text.contains("refused a fresh token"), "{text}");
            assert_eq!(t.tenant_requests().len(), 3, "{text}");
        }
    }

    /// The products a tenant's subscription lists, `--tenant-api`, and a
    /// first listing that refuses a fresh token (2026-12-18).
    mod licensed {
        use super::item_27::tenant;
        use super::*;

        const SUBSCRIPTION: &str = r#"[
            {"app_id": "dlp", "auth_code": "I886699", "created_by": "user@example.com"},
            {"app_id": "strata_cloud_manager", "status": "running"}
        ]"#;

        fn export_pull(client: &mut ScmClient) -> Result<Pulled> {
            pull(
                client,
                "0",
                &[],
                &DEFAULT,
                Purpose::Export { previous: None },
            )
        }

        #[test]
        fn a_product_the_subscription_does_not_list_is_not_asked() {
            let (mut client, t) = tenant(None);
            t.respond_subscription(200, SUBSCRIPTION);
            let pulled = export_pull(&mut client).unwrap();
            assert_eq!(t.subscription_requests().len(), 1);
            assert!(t.tenant_requests().is_empty(), "AIRS was asked");
            for api in ["adns", "sdwan", "iot", "browser", "log-forwarding"] {
                assert!(t.api_requests(api).is_empty(), "{api} was asked");
                let entry = pulled.manifest.tenant_entry(api).unwrap();
                assert_eq!(entry.unavailable, entry.collections, "{api}");
                assert!(!entry.collections.is_empty(), "{api}");
            }
            assert!(
                !t.api_requests("dlp").is_empty(),
                "a licensed product is asked"
            );
            assert!(
                !t.api_requests("posture").is_empty(),
                "an unmatched product is asked"
            );
            let airs = pulled
                .tenant_warnings
                .iter()
                .find(|w| w.contains("(airs) is not asked"));
            assert!(
                airs.is_some_and(|w| w.contains("airs_api") && !w.contains("I886699")),
                "{:?}",
                pulled.tenant_warnings
            );
        }

        #[test]
        fn a_subscription_that_cannot_be_read_asks_every_product() {
            let (mut client, t) = tenant(None);
            t.respond_subscription(403, "{}");
            let pulled = export_pull(&mut client).unwrap();
            assert!(!t.tenant_requests().is_empty(), "AIRS was not asked");
            assert!(!t.api_requests("sdwan").is_empty(), "SD-WAN was not asked");
            assert!(!pulled
                .tenant_warnings
                .iter()
                .any(|w| w.contains("is not asked")));
        }

        #[test]
        fn a_named_product_is_asked_whatever_the_subscription_says_and_the_rest_is_left_out() {
            let (client, t) = tenant(None);
            let mut client = client.with_tenant_apis(&["airs".to_string()]);
            t.respond_subscription(200, SUBSCRIPTION);
            let pulled = export_pull(&mut client).unwrap();
            assert!(
                !t.tenant_requests().is_empty(),
                "the named AIRS was not asked"
            );
            assert!(t.api_requests("dlp").is_empty(), "DLP was asked");
            let apis: Vec<&str> = pulled
                .manifest
                .tenant
                .iter()
                .flatten()
                .map(|e| e.api.as_str())
                .collect();
            assert_eq!(apis, ["airs", "setup"]);
        }

        #[test]
        fn an_export_limited_to_some_products_does_not_drop_the_others_of_the_snapshot() {
            let (mut client, t) = tenant(None);
            crate::scope::fixtures::queue_all(&t);
            let out = scratch("licensed-narrow");
            export(&mut client, "0", &out, &[]).unwrap();
            let (client, _t) = tenant(None);
            let mut client = client.with_tenant_apis(&["airs".to_string()]);
            let e = export(&mut client, "0", &out, &[]).unwrap_err();
            let text = format!("{e:#}");
            assert!(text.contains("--tenant-api leaves out"), "{text}");
        }

        #[test]
        fn a_first_listing_that_refuses_a_fresh_token_leaves_the_product_out() {
            let (mut client, t) = tenant(None);
            t.respond(200, &token_body("tok-2", 900));
            t.respond_tenant(401, r#"{"message": "Not Authorized"}"#)
                .respond_tenant(401, r#"{"message": "Not Authorized"}"#);
            let pulled = export_pull(&mut client).unwrap();
            assert_eq!(
                t.tenant_requests().len(),
                2,
                "the first listing and its repeat"
            );
            let entry = pulled.manifest.tenant_entry("airs").unwrap();
            assert_eq!(entry.unavailable, entry.collections);
            assert!(
                pulled
                    .tenant_warnings
                    .iter()
                    .any(|w| w.contains("refused a fresh token")),
                "{:?}",
                pulled.tenant_warnings
            );
        }

        #[test]
        fn a_refused_token_for_a_product_the_snapshot_holds_stops_the_export() {
            let (mut client, t) = tenant(None);
            crate::scope::fixtures::queue_all(&t);
            t.respond_tenant(200, include_str!("../tests/fixtures/api/airs-topics.json"))
                .respond_tenant(
                    200,
                    include_str!("../tests/fixtures/api/airs-profiles.json"),
                );
            let out = scratch("licensed-401-held");
            export(&mut client, "0", &out, &[]).unwrap();
            let (mut client, t) = tenant(None);
            t.respond(200, &token_body("tok-2", 900));
            t.respond_tenant(401, "{}").respond_tenant(401, "{}");
            let e = export(&mut client, "0", &out, &[]).unwrap_err();
            let text = format!("{e:#}");
            assert!(text.contains("previous snapshot is unchanged"), "{text}");
            assert!(text.contains("HTTP 401"), "{text}");
        }
    }

    /// Security review of 2026-12-18: a subscription answer that lists no
    /// product must not drop the products a snapshot in --out holds.
    mod rev38_sec {
        use super::item_27::tenant;
        use super::*;

        #[test]
        fn rev38_sec_an_empty_subscription_does_not_drop_a_held_product() {
            let (mut client, t) = tenant(None);
            crate::scope::fixtures::queue_all(&t);
            t.respond_tenant(200, include_str!("../tests/fixtures/api/airs-topics.json"))
                .respond_tenant(
                    200,
                    include_str!("../tests/fixtures/api/airs-profiles.json"),
                );
            let out = scratch("rev38-sec-empty-subscription");
            export(&mut client, "0", &out, &[]).unwrap();
            let before = std::fs::read(out.join("tenant/airs/topics.yaml")).ok();
            let (mut client, t) = tenant(None);
            t.respond_subscription(200, "[]");
            let e = export(&mut client, "0", &out, &[]).unwrap_err();
            let text = format!("{e:#}");
            assert!(text.contains("lists none of"), "{text}");
            assert_eq!(
                std::fs::read(out.join("tenant/airs/topics.yaml")).ok(),
                before
            );
        }
    }

    /// The product APIs of item 27, which no tenant was seen to answer.
    mod item_27 {
        use super::*;
        use crate::scope::{fixtures, ITEM_27, TENANT_APIS};

        pub(super) fn tenant(region: Option<&str>) -> (ScmClient, FakeTransport) {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            t.respond(200, &folder_listing(&[("Shared", "")]));
            for c in EXPORT_PATHS {
                t.respond(200, &one_rule_or_object(c, "a"));
            }
            let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
                .with_region(region.map(str::to_string));
            (client, t)
        }

        fn read(path: &Path) -> String {
            std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        }

        fn entry<'m>(manifest: &'m Manifest, api: &str) -> &'m TenantEntry {
            manifest.tenant_entry(api).unwrap()
        }

        #[test]
        fn the_apis_of_item_27_are_exported_with_names_where_the_listings_have_ids() {
            let (mut client, t) = tenant(Some("americas"));
            fixtures::queue_all(&t);
            let out = scratch("item27-export");
            export(&mut client, "0", &out, &[]).unwrap();
            let manifest = snapshot::read_manifest(&out).unwrap();
            for api in &TENANT_APIS[ITEM_27..] {
                let entry = entry(&manifest, api.name);
                assert!(entry.unavailable.is_empty(), "{}", api.name);
                let asked = t.api_requests(api.name);
                let expected = fixtures::listings();
                let expected = expected.iter().filter(|f| f.0 == api.name).count();
                assert_eq!(asked.len(), expected, "{}", api.name);
                assert!(asked.iter().all(|r| r.method == crate::http::Method::Get));
                for c in api.collections.iter().filter(|c| !c.lookup) {
                    let path = out.join(format!("tenant/{}/{}.yaml", api.name, c.name));
                    let text = read(&path);
                    assert!(!text.contains("example-secret-value"), "{text}");
                    for key in c.strip.iter().filter(|k| !k.contains('.')) {
                        let held = text
                            .lines()
                            .any(|line| line.trim_start_matches("- ").trim_start() == *key);
                        let starts = format!("{key}:");
                        let keyed = text.lines().any(|line| {
                            let line = line.strip_prefix("- ").unwrap_or(line);
                            line.strip_prefix("  ").unwrap_or(line).starts_with(&starts)
                        });
                        assert!(!held && !keyed, "{key} in {}", path.display());
                    }
                }
            }
            let file = |path: &str| read(&out.join(path));
            assert_eq!(
                file("tenant/adns/connection-sources.yaml"),
                "- description: example-description\n  is_dynamic_ip: true\n  name: \
                 example-source\n  profile_id: example-profile\n  type: Custom\n"
            );
            assert_eq!(
                file("tenant/adns/edls.yaml"),
                "- ca_cert_id: example-ca\n  is_expansion_enabled: true\n  name: example-edl\n  \
                 password: <secret not exported>\n  poll_duration: FIVE_MINUTES\n  url: \
                 https://edl.example.com/list.txt\n  user: example-user\n- \
                 is_expansion_enabled: true\n  name: example-open-edl\n  poll_duration: \
                 FIVE_MINUTES\n  url: https://edl.example.com/list.txt\n- \
                 is_expansion_enabled: true\n  name: example-userinfo-edl\n  poll_duration: \
                 FIVE_MINUTES\n  url: <secret not exported>\n"
            );
            assert_eq!(
                file("tenant/agentless-access/application-groups.yaml"),
                "- app_ids:\n    - example-web-app\n    - example-ssh-app\n  description: \
                 example-description\n  name: example-app-group\n"
            );
            let policy = file("tenant/agentless-access/application-policies.yaml");
            assert!(
                policy.contains("  profile_id: example-app-profile\n"),
                "{policy}"
            );
            assert!(
                policy.contains("app_group_ids:\n    - example-app-group\n"),
                "{policy}"
            );
            let frameworks = file("tenant/compliance/definitions.yaml");
            assert!(
                frameworks.contains("name: example-framework\n"),
                "{frameworks}"
            );
            assert!(!frameworks.contains("CCF-0000"), "{frameworks}");
            let sent = &t.api_requests("compliance")[0];
            assert!(sent
                .headers
                .contains(&("X-PANW-Region".to_string(), "americas".to_string())));
        }

        /// A tenant without these products: each API is asked once, the
        /// answer of the fake transport is HTTP 404, and the export goes on.
        #[test]
        fn a_tenant_without_the_products_costs_one_request_per_api() {
            let (mut client, t) = tenant(Some("americas"));
            let pulled = pull(
                &mut client,
                "0",
                &[],
                &DEFAULT,
                Purpose::Export { previous: None },
            )
            .unwrap();
            for api in &TENANT_APIS[ITEM_27..] {
                assert_eq!(t.api_requests(api.name).len(), 1, "{}", api.name);
                let entry = entry(&pulled.manifest, api.name);
                let held = api.collections.iter().filter(|c| !c.lookup);
                let all: Vec<String> = held.map(|c| c.name.to_string()).collect();
                assert_eq!(entry.collections, all, "{}", api.name);
                assert_eq!(entry.unavailable, all, "{}", api.name);
                let dir = format!("tenant/{}", api.name);
                assert!(pulled.files.iter().all(|(d, _, _)| *d != dir));
            }
        }

        /// The lab tenant got HTTP 400 from Prisma SD-WAN, 424 from the
        /// ZTNA Connector, and 503 from TLS Protect Cloud. For an API no
        /// tenant was seen to answer, such a first answer is recorded as
        /// not available with its status, and the export succeeds.
        #[test]
        fn a_first_page_failure_of_any_status_is_recorded_with_the_status() {
            for status in [400, 424, 503] {
                let (mut client, t) = tenant(None);
                t.respond_api("agentless-access", status, "<html>upstream</html>");
                let pulled = pull(
                    &mut client,
                    "0",
                    &[],
                    &DEFAULT,
                    Purpose::Export { previous: None },
                )
                .unwrap();
                let entry = entry(&pulled.manifest, "agentless-access");
                assert_eq!(entry.unavailable.len(), entry.collections.len());
                let first = "/secure-agentless-access/v1/application-profiles";
                let warning = pulled
                    .tenant_warnings
                    .iter()
                    .find(|w| w.contains(first))
                    .unwrap();
                assert!(
                    warning.starts_with(&format!(
                        "warning: GET {first}: HTTP {status}: the API does not serve this \
                         collection for the tenant"
                    )),
                    "{warning}"
                );
                assert_eq!(t.api_requests("agentless-access").len(), 1);
                assert!(
                    pulled.tenant_warnings.iter().any(|w| w
                        == "warning: the tenant-level Secure Agentless Access config is not in \
                            this snapshot: the API does not serve any of its 4 collections for \
                            this tenant"),
                    "{:?}",
                    pulled.tenant_warnings
                );
            }
        }

        /// The lab tenant's HTTP 400 for the profile call of Prisma SD-WAN
        /// is recorded with its path and status.
        #[test]
        fn a_refused_sdwan_profile_call_is_a_warning_and_no_failure() {
            let (mut client, t) = tenant(None);
            t.respond_session("sdwan", 400, "bad request");
            let pulled = pull(
                &mut client,
                "0",
                &[],
                &DEFAULT,
                Purpose::Export { previous: None },
            )
            .unwrap();
            let entry = entry(&pulled.manifest, "sdwan");
            assert_eq!(entry.unavailable.len(), entry.collections.len());
            assert!(
                pulled
                    .tenant_warnings
                    .iter()
                    .any(|w| w.starts_with("warning: GET /sdwan/v2.1/api/profile: HTTP 400:")),
                "{:?}",
                pulled.tenant_warnings
            );
            assert!(t.api_requests("sdwan").is_empty());
            assert_eq!(t.session_requests().len(), 1);
        }

        /// Without a `region` in the config file, the APIs that need one
        /// are not asked and are recorded as not available.
        #[test]
        fn an_api_that_needs_a_region_is_not_available_without_one() {
            let (mut client, t) = tenant(None);
            let pulled = pull(
                &mut client,
                "0",
                &[],
                &DEFAULT,
                Purpose::Export { previous: None },
            )
            .unwrap();
            assert!(t.api_requests("compliance").is_empty());
            let entry = entry(&pulled.manifest, "compliance");
            assert_eq!(entry.unavailable, ["definitions"]);
            assert!(
                pulled.tenant_warnings.iter().any(|w| w
                    == "warning: request not sent: the compliance frameworks API needs the \
                        tenant's region in the `X-PANW-Region` header, and the config file has \
                        no `region` for this tenant"),
                "{:?}",
                pulled.tenant_warnings
            );
        }

        /// A product the snapshot in `--out` holds may not drop out of it
        /// because the API fails once: the export stops, also for the
        /// collections that are not asked after the first refusal.
        #[test]
        fn a_product_the_previous_snapshot_holds_does_not_turn_unavailable() {
            let out = scratch("item27-held");
            let (mut client, t) = tenant(Some("americas"));
            fixtures::queue_all(&t);
            export(&mut client, "0", &out, &[]).unwrap();
            let held = "tenant/agentless-access/applications.yaml";
            let before = read(&out.join(held));

            let (mut client, t) = tenant(Some("americas"));
            for (api, c, body) in fixtures::listings() {
                match (*api, *c) {
                    ("agentless-access", "application-profiles") => t.respond_api(api, 503, "busy"),
                    ("agentless-access", _) => &t,
                    _ => t.respond_api(api, 200, body),
                };
            }
            let err = export(&mut client, "0", &out, &[]).unwrap_err();
            let text = format!("{err:#}");
            assert!(
                text.contains(
                    "holds the tenant-level agentless-access/application-profiles config"
                ),
                "{text}"
            );
            assert!(text.contains("HTTP 503"), "{text}");
            assert_eq!(read(&out.join(held)), before);
        }

        /// An API no tenant was seen to answer: a later collection that
        /// fails is left out with a warning that holds the reason. HTTP 429
        /// and a transport error still fail the export, and so does a
        /// failure of a collection the snapshot in `--out` holds.
        #[test]
        fn a_later_failure_is_a_warning_and_a_429_or_a_lost_connection_is_not() {
            let (mut client, t) = tenant(None);
            t.respond_api("agentless-access", 200, r#"{"data": []}"#)
                .respond_api("agentless-access", 500, "broken");
            let pulled = pull(
                &mut client,
                "0",
                &[],
                &DEFAULT,
                Purpose::Export { previous: None },
            )
            .unwrap();
            assert!(entry(&pulled.manifest, "agentless-access")
                .unavailable
                .contains(&"applications".to_string()));
            let warning = pulled
                .tenant_warnings
                .iter()
                .find(|w| {
                    w.starts_with(
                        "warning: GET /secure-agentless-access/v1/applications: HTTP 500:",
                    )
                })
                .unwrap();
            assert!(
                warning.contains("the service may also be down"),
                "{warning}"
            );

            for first in [true, false] {
                let (mut client, t) = tenant(None);
                if !first {
                    t.respond_api("agentless-access", 200, r#"{"data": []}"#);
                }
                t.respond_api("agentless-access", 429, "slow down");
                let out = scratch("item27-429");
                let err = export(&mut client, "0", &out, &[]).unwrap_err();
                assert!(format!("{err:#}").contains("HTTP 429"), "{err:#}");
                let (mut client, t) = tenant(None);
                if !first {
                    t.respond_api("agentless-access", 200, r#"{"data": []}"#);
                }
                t.fail_api("agentless-access", "connection reset");
                let out = scratch("item27-reset");
                let err = export(&mut client, "0", &out, &[]).unwrap_err();
                assert!(format!("{err:#}").contains("connection reset"), "{err:#}");
            }
        }

        /// Prisma SD-WAN was seen to answer, so a server error on one of
        /// its listings fails the export, where an unseen API is left out.
        #[test]
        fn a_server_error_of_sdwan_fails_the_export() {
            let (mut client, t) = tenant(None);
            t.respond_api("sdwan", 200, r#"{"count": 0, "items": []}"#)
                .respond_api("sdwan", 500, "broken");
            let out = scratch("item27-sdwan-500");
            let err = export(&mut client, "0", &out, &[]).unwrap_err();
            assert!(format!("{err:#}").contains("HTTP 500"), "{err:#}");
        }

        /// A collection the tenant does not serve (HTTP 404) is recorded
        /// and the next one is still asked.
        #[test]
        fn a_missing_sdwan_family_is_recorded_and_the_next_one_is_read() {
            let (mut client, t) = tenant(None);
            t.respond_api("sdwan", 200, r#"{"count": 0, "items": []}"#)
                .respond_api("sdwan", 404, "")
                .respond_api("sdwan", 200, r#"{"count": 0, "items": []}"#);
            let pulled = pull(
                &mut client,
                "0",
                &[],
                &DEFAULT,
                Purpose::Export { previous: None },
            )
            .unwrap();
            let entry = entry(&pulled.manifest, "sdwan");
            let api = &crate::sdwan::SDWAN;
            assert!(entry
                .unavailable
                .contains(&api.collections[1].name.to_string()));
            assert!(!entry
                .unavailable
                .contains(&api.collections[0].name.to_string()));
            assert!(!entry
                .unavailable
                .contains(&api.collections[2].name.to_string()));
            // The rules of the policy sets and the order of their rules are
            // not asked for: with nothing queued the sets are not served.
            let below = api
                .collections
                .iter()
                .filter(|c| c.within.is_some() || c.view_of.is_some());
            assert_eq!(
                t.api_requests("sdwan").len(),
                api.collections.len() - below.count()
            );
        }

        /// A snapshot that holds an API which needs the region, exported
        /// again without `region` in the config file: the message says to
        /// put it back.
        #[test]
        fn a_removed_region_stops_the_export_and_says_to_put_it_back() {
            let out = scratch("item27-region-gone");
            let (mut client, t) = tenant(Some("americas"));
            fixtures::queue_all(&t);
            export(&mut client, "0", &out, &[]).unwrap();
            let (mut client, t) = tenant(None);
            fixtures::queue_all(&t);
            let err = export(&mut client, "0", &out, &[]).unwrap_err();
            let text = format!("{err:#}");
            assert!(
                text.contains(
                    "holds the tenant-level compliance/definitions config, which was exported \
                     with a `region` for this tenant in the config file; put `region` back, or \
                     export to another directory"
                ),
                "{text}"
            );
        }

        /// The fixtures hold an RDP and a VNC application with credential
        /// flags and a policy that names directory users.
        #[test]
        fn agentless_applications_of_every_kind_hide_their_credentials() {
            let (mut client, t) = tenant(Some("americas"));
            fixtures::queue_all(&t);
            let out = scratch("item27-saa-kinds");
            export(&mut client, "0", &out, &[]).unwrap();
            let apps = read(&out.join("tenant/agentless-access/applications.yaml"));
            assert!(
                apps.contains(
                    "  name: example-rdp-app\n  rdp_settings:\n    credentials:\n      password: \
                     <secret not exported>\n      username: example-username\n"
                ),
                "{apps}"
            );
            assert!(
                apps.contains("    sftp_private_key: <secret not exported>\n"),
                "{apps}"
            );
            assert!(!apps.contains("has_credentials"), "{apps}");
            let policies = read(&out.join("tenant/agentless-access/application-policies.yaml"));
            assert!(
                policies.contains("cie_mail: example-user@example.com\n"),
                "{policies}"
            );
        }

        /// An HTTP 200 that is no listing is named in the warning.
        #[test]
        fn an_answer_that_is_no_listing_is_left_out_with_the_reason() {
            let (mut client, t) = tenant(None);
            t.respond_api("tls-protect", 200, "<html>sign in</html>");
            let pulled = pull(
                &mut client,
                "0",
                &[],
                &DEFAULT,
                Purpose::Export { previous: None },
            )
            .unwrap();
            let warning = pulled
                .tenant_warnings
                .iter()
                .find(|w| w.starts_with("warning: tenant tls-protect/tags is left out"))
                .unwrap();
            assert!(warning.contains("invalid JSON"), "{warning}");
            assert!(warning.contains("No tenant was seen to answer the TLS Protect Cloud API"));
            assert!(!warning.contains("sign in"), "{warning}");
            let entry = entry(&pulled.manifest, "tls-protect");
            assert_eq!(entry.unavailable, entry.collections);
            assert_eq!(entry.unavailable.len(), 9);
            assert_eq!(t.api_requests("tls-protect").len(), 1);
        }

        /// An answer that is no listing for a collection the snapshot in
        /// `--out` holds stops the export and leaves the snapshot alone.
        #[test]
        fn an_unreadable_answer_for_a_held_collection_stops_the_export() {
            let out = scratch("item27-held-soft");
            let (mut client, t) = tenant(Some("americas"));
            fixtures::queue_all(&t);
            export(&mut client, "0", &out, &[]).unwrap();
            let (mut client, t) = tenant(Some("americas"));
            for (api, c, body) in fixtures::listings() {
                match (*api, *c) {
                    ("adns", "edls") => t.respond_api(api, 200, "<html>sign in</html>"),
                    _ => t.respond_api(api, 200, body),
                };
            }
            let err = export(&mut client, "0", &out, &[]).unwrap_err();
            assert!(format!("{err:#}").contains("invalid JSON"), "{err:#}");
            assert!(read(&out.join("tenant/adns/edls.yaml")).contains("example-edl"));
        }

        /// Review of item 27: only a refusal of the first collection ends
        /// the asking. When the first one answered and a later one is
        /// refused with 403 or 404, the collections after it are still
        /// asked, and each is recorded for itself.
        #[test]
        fn review_a_refusal_after_the_first_collection_does_not_end_the_asking() {
            let (mut client, t) = tenant(None);
            t.respond_api("adns", 200, r#"{"data": []}"#)
                .respond_api("adns", 403, "no")
                .respond_api("adns", 200, r#"{"data": [], "total": 0}"#);
            let pulled = pull(
                &mut client,
                "0",
                &[],
                &DEFAULT,
                Purpose::Export { previous: None },
            )
            .unwrap();
            let adns = scope::api("adns").unwrap();
            // The subnets belong to a source, and none was listed.
            assert_eq!(t.api_requests("adns").len(), adns.collections.len() - 1);
            let entry = entry(&pulled.manifest, "adns");
            let refused: Vec<&str> = adns.collections[1..]
                .iter()
                .map(|c| c.name)
                .filter(|name| *name != "custom-fqdns")
                .collect();
            assert_eq!(entry.unavailable, refused);
            let dir = "tenant/adns".to_string();
            let held: Vec<&str> = pulled
                .files
                .iter()
                .filter(|(d, _, _)| *d == dir)
                .map(|(_, name, _)| *name)
                .collect();
            assert_eq!(held, ["ca-certs", "custom-fqdns"]);
        }

        /// Review of item 27: a collection that is not asked, because the
        /// first collection of its API was refused, may not drop out of the
        /// snapshot in `--out` either. Here that snapshot holds every
        /// collection of Secure Agentless Access but the first.
        #[test]
        fn review_a_held_collection_that_is_not_asked_stops_the_export() {
            let out = scratch("item27-held-unasked");
            let (mut client, t) = tenant(Some("americas"));
            fixtures::queue_all(&t);
            export(&mut client, "0", &out, &[]).unwrap();
            let mut manifest = snapshot::read_manifest(&out).unwrap();
            let entries = manifest.tenant.as_mut().unwrap();
            let saa = entries.iter_mut().find(|e| e.api == "agentless-access");
            let saa = saa.unwrap();
            saa.unavailable.push("application-profiles".to_string());
            snapshot::write_manifest(&out, &manifest).unwrap();
            std::fs::remove_file(out.join("tenant/agentless-access/application-profiles.yaml"))
                .unwrap();
            let before = read(&out.join("tenant/agentless-access/applications.yaml"));

            let (mut client, t) = tenant(Some("americas"));
            for (api, c, body) in fixtures::listings() {
                match (*api, *c) {
                    ("agentless-access", "application-profiles") => t.respond_api(api, 503, "busy"),
                    ("agentless-access", _) => &t,
                    _ => t.respond_api(api, 200, body),
                };
            }
            let err = export(&mut client, "0", &out, &[]).unwrap_err();
            let text = format!("{err:#}");
            assert!(
                text.contains(
                    "holds the tenant-level agentless-access/applications config, and the API \
                     does not serve application-profiles for this tenant now"
                ),
                "{text}"
            );
            assert_eq!(t.api_requests("agentless-access").len(), 1);
            assert_eq!(
                read(&out.join("tenant/agentless-access/applications.yaml")),
                before
            );
        }

        /// The answers the lab tenant gave for the ADNS resolver on
        /// 2026-12-15, with invented names: every listing is asked, the
        /// security policy rules are refused for themselves (the feature is
        /// not enabled), an item array of `null` is an empty listing, and
        /// the predefined source names the read-only profile, whose id is
        /// no UUID.
        #[test]
        fn the_resolver_is_read_as_the_lab_tenant_answered_it() {
            let (mut client, t) = tenant(None);
            let empty = r#"{"data": [], "offset": 0, "total": 0, "limit": 200}"#;
            t.respond_api("adns", 200, r#"{"data": []}"#)
                .respond_api("adns", 200, r#"{"data": []}"#)
                .respond_api("adns", 200, empty)
                .respond_api("adns", 200, empty)
                .respond_api("adns", 200, empty)
                .respond_api(
                    "adns",
                    200,
                    r#"{"data": [{"created_at": "2026-01-01T00:00:00Z", "description": "d",
                        "id": "1", "last_updated_at": "2026-01-01T00:00:00Z",
                        "name": "example-best-practice", "read_only": true}],
                        "offset": 0, "total": 1, "limit": 200}"#,
                )
                .respond_api(
                    "adns",
                    200,
                    r#"{"data": [{"created_at": "2026-01-01T00:00:00Z", "id": "7",
                        "last_updated_at": "2026-01-01T00:00:00Z", "name": "example-default",
                        "profile_id": "1", "profile_name": "example-best-practice",
                        "type": "Predefined"}], "offset": 0, "total": 1, "limit": 200}"#,
                )
                .respond_api(
                    "adns",
                    200,
                    r#"{"data": null, "offset": 0, "total": 0, "limit": 10}"#,
                )
                .respond_api(
                    "adns",
                    403,
                    r#"{"_errors":[{"code":1043,"message":"The DNS security policy feature is not enabled for your account."}]}"#,
                );
            let pulled = pull(
                &mut client,
                "0",
                &[],
                &DEFAULT,
                Purpose::Export { previous: None },
            )
            .unwrap();
            let adns = scope::api("adns").unwrap();
            assert!(!adns.unseen && adns.asked_once);
            assert_eq!(t.api_requests("adns").len(), adns.collections.len());
            let entry = entry(&pulled.manifest, "adns");
            assert_eq!(entry.unavailable, ["security-policy-rules"]);
            let file = |name: &str| -> Vec<Value> {
                let found = pulled
                    .files
                    .iter()
                    .find(|(dir, c, _)| dir == "tenant/adns" && *c == name);
                found.map(|(_, _, items)| items.clone()).unwrap()
            };
            assert_eq!(
                file("connection-sources"),
                [
                    json!({"name": "example-default", "profile_id": "example-best-practice",
                    "type": "Predefined"})
                ]
            );
            assert_eq!(
                file("profiles"),
                [json!({"name": "example-best-practice", "description": "d", "read_only": true})]
            );
            assert!(file("connection-source-subnets").is_empty());
            let sources = adns.collection("connection-sources").unwrap();
            assert!(sources.is_locked(&file("connection-sources")[0]));
            let warned: Vec<&String> = pulled
                .tenant_warnings
                .iter()
                .filter(|w| w.contains("adns") || w.contains("DNS"))
                .collect();
            assert!(
                warned.iter().any(|w| w.starts_with(
                    "warning: GET /adns-resolver/v1/security-policy/rules: HTTP 403:"
                ) && w.contains("not enabled for your account")),
                "{warned:?}"
            );
            assert!(
                warned
                    .iter()
                    .all(|w| !w.contains("may also be down") && !w.contains("No tenant was seen")),
                "{warned:?}"
            );
        }

        /// The resolver and the compliance frameworks were seen to answer,
        /// so a server error or an answer that is no listing fails the
        /// export, on the first collection and on a later one, where an API
        /// no tenant answered is left out with a warning.
        #[test]
        fn a_server_error_of_an_api_that_was_seen_fails_the_export() {
            for (api, status, body) in [
                ("adns", 500, "broken"),
                ("adns", 503, "<html>busy</html>"),
                ("adns", 424, "no"),
                ("adns", 200, "<html>sign in</html>"),
                ("compliance", 503, "busy"),
                ("compliance", 400, "bad"),
            ] {
                for later in [false, true] {
                    if later && api == "compliance" {
                        continue;
                    }
                    let (mut client, t) = tenant(Some("americas"));
                    if later {
                        t.respond_api(api, 200, r#"{"data": []}"#);
                    }
                    t.respond_api(api, status, body);
                    let failed = pull(
                        &mut client,
                        "0",
                        &[],
                        &DEFAULT,
                        Purpose::Export { previous: None },
                    );
                    let err = failed.err().unwrap_or_else(|| {
                        panic!("{api} {status} (later: {later}) did not fail the export")
                    });
                    let text = format!("{err:#}");
                    let named = match status {
                        200 => "invalid JSON".to_string(),
                        other => format!("HTTP {other}"),
                    };
                    assert!(text.contains(&named), "{api}: {text}");
                }
            }
        }

        /// A tenant without the resolver, or without a role for the
        /// compliance frameworks, answers the first listing with HTTP 403
        /// or 404: one request, and every collection recorded.
        #[test]
        fn a_tenant_without_a_seen_product_of_item_27_costs_one_request() {
            for status in [403, 404] {
                let (mut client, t) = tenant(Some("americas"));
                t.respond_api("adns", status, "no license")
                    .respond_api("compliance", status, "no");
                let pulled = pull(
                    &mut client,
                    "0",
                    &[],
                    &DEFAULT,
                    Purpose::Export { previous: None },
                )
                .unwrap();
                for api in ["adns", "compliance"] {
                    assert_eq!(t.api_requests(api).len(), 1, "{api} {status}");
                    let entry = entry(&pulled.manifest, api);
                    assert_eq!(entry.unavailable, entry.collections, "{api} {status}");
                }
                let first = format!("warning: GET /adns-resolver/v1/ca-certs: HTTP {status}:");
                let warned = pulled
                    .tenant_warnings
                    .iter()
                    .find(|w| w.starts_with(&first));
                assert!(
                    warned.is_some_and(|w| !w.contains("may also be down")),
                    "{:?}",
                    pulled.tenant_warnings
                );
            }
        }

        /// Documentation review: the browser's guide says a service account
        /// without one of two roles gets HTTP 403 for every call, so the
        /// warning about a refused first listing says so. The text is data
        /// of the API, and no other API has one.
        #[test]
        fn a_refused_browser_listing_names_the_roles_the_guide_asks_for() {
            let (mut client, t) = tenant(Some("americas"));
            t.respond_api("browser", 403, "insufficient permission")
                .respond_api("agentless-access", 403, "no");
            let pulled = pull(
                &mut client,
                "0",
                &[],
                &DEFAULT,
                Purpose::Export { previous: None },
            )
            .unwrap();
            let of = |path: &str| -> &String {
                let start = format!("warning: GET {path}: HTTP 403:");
                let found = pulled
                    .tenant_warnings
                    .iter()
                    .find(|w| w.starts_with(&start));
                found.unwrap_or_else(|| panic!("{:?}", pulled.tenant_warnings))
            };
            let browser = of("/seb-api/v1/user-groups");
            assert!(
                browser.ends_with(
                    "The guide of this API says that only the roles Super User and View-Only \
                     Administrator work for it, and that a service account without one of them \
                     gets HTTP 403 for every call."
                ),
                "{browser}"
            );
            let other = of("/secure-agentless-access/v1/application-profiles");
            assert!(!other.contains("Super User"), "{other}");
            assert_eq!(t.api_requests("browser").len(), 1);
        }

        /// Test review of 2026-12-15: the hint about the roles is for a
        /// refusal of the first listing. When the first listing of the
        /// browser answered, the service account has a role that works, so
        /// a refusal of a later collection gets its warning without it.
        #[test]
        fn mutation_review_a_later_refusal_of_the_browser_gets_no_hint_about_roles() {
            let (mut client, t) = tenant(Some("americas"));
            t.respond_api(
                "browser",
                200,
                r#"{"pageInfo": {"hasNextPage": false}, "data": []}"#,
            )
            .respond_api("browser", 403, "insufficient permission");
            let pulled = pull(
                &mut client,
                "0",
                &[],
                &DEFAULT,
                Purpose::Export { previous: None },
            )
            .unwrap();
            let tags: Vec<&String> = pulled
                .tenant_warnings
                .iter()
                .filter(|w| w.contains("/seb-api/v1/") && w.contains("HTTP 403"))
                .collect();
            assert_eq!(tags.len(), 1, "{:?}", pulled.tenant_warnings);
            assert!(
                pulled
                    .tenant_warnings
                    .iter()
                    .all(|w| !w.contains("Super User")),
                "{:?}",
                pulled.tenant_warnings
            );
            let entry = pulled.manifest.tenant_entry("browser").unwrap();
            assert!(!entry.unavailable.iter().any(|c| c == "user-groups"));
            assert!(entry.unavailable.iter().any(|c| c == "tags"));
        }

        /// Documentation review: the settings objects and wrapped lists of
        /// TLS Protect Cloud are exported from the fixtures, a settings
        /// object as one item, and the default template by its name.
        #[test]
        fn the_tls_protect_settings_and_lists_are_exported() {
            let (mut client, t) = tenant(Some("americas"));
            fixtures::queue_all(&t);
            let out = scratch("docs-review-tls");
            export(&mut client, "0", &out, &[]).unwrap();
            let file = |name: &str| read(&out.join(format!("tenant/tls-protect/{name}.yaml")));
            assert_eq!(
                file("auto-renewal"),
                "- defaultIssuingTemplateId: example-issuing-template\n  name: settings\n  \
                 renewalActions:\n    provision: true\n    renew: true\n  renewalWindow:\n    \
                 days: 30\n"
            );
            assert_eq!(
                file("tag-values"),
                "- tag: example-reserved-tag\n  value: example-value\n- tag: \
                 example-tls-tag\n  value: example-value\n"
            );
            assert!(file("issuer-policies").contains("  shareWithAll: false\n"));
            for name in [
                "issuing-templates",
                "request-approval-rules",
                "expiration-notifications",
            ] {
                let text = file(name);
                assert!(!text.contains("00000000-0000-4000-8000"), "{name}: {text}");
                for gone in ["approvers", "additionalRecipients", "Ids:", "Id:"] {
                    assert!(!text.contains(gone), "{gone} in {name}: {text}");
                }
            }
            assert_eq!(t.api_requests("tls-protect").len(), 9);
        }

        #[test]
        fn review_an_unseen_api_whose_first_answer_is_no_listing_does_not_fail_a_default_export() {
            for body in ["<html>sign in</html>", "{}", r#"{"items": []}"#] {
                let (mut client, t) = tenant(None);
                t.respond_api("tls-protect", 200, body);
                let pulled = pull(
                    &mut client,
                    "0",
                    &[],
                    &DEFAULT,
                    Purpose::Export { previous: None },
                );
                assert!(pulled.is_ok(), "{body}: {:#}", pulled.err().unwrap());
            }
        }

        #[test]
        fn review_an_unseen_api_whose_second_collection_fails_does_not_fail_a_default_export() {
            let (mut client, t) = tenant(None);
            t.respond_api("tls-protect", 200, r#"{"count": 0, "tags": []}"#)
                .respond_api("tls-protect", 503, "<html>no</html>");
            let pulled = pull(
                &mut client,
                "0",
                &[],
                &DEFAULT,
                Purpose::Export { previous: None },
            );
            assert!(pulled.is_ok(), "{:#}", pulled.err().unwrap());
        }
    }

    /// Item 28: the rules of the Prisma SD-WAN policy sets, which are
    /// listed once per set.
    /// The rest of item 28: answers by id, and the read-only collections
    /// below a parent.
    mod item_28_rest {
        use super::item_27::tenant;
        use super::*;
        use crate::scope::{fixtures, TENANT_APIS};

        fn read(path: &Path) -> String {
            std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        }

        const RULE_SCOPE: &str = r#""scope": {
            "users": {"isAny": false,
                "users": [{"id": "00000000-0000-4000-8000-0000000004f1", "name": "Example Person",
                    "email": "person@example.com"}],
                "userGroups": [{"id": "00000000-0000-4000-8000-000000000401",
                    "name": "example-local-group"}]},
            "deviceGroups": {"isAny": false, "deviceGroups": [
                {"id": "00000000-0000-4000-8000-00000000040c", "name": "example-device-group"}]},
            "publicIps": {"isAny": true, "publicIps": []},
            "privateIps": {"isAny": false, "privateIps": ["10.0.0.0/8"]},
            "locations": {"isAny": false, "locations": ["DE"]}}"#;

        /// The answer by id of a rule of one of the browser's policies.
        fn rule_by_id(more: &str) -> String {
            format!(
                r#"{{"id": "00000000-0000-4000-8000-000000000411", "name": "listed-name-wins",
                "priority": 1, "mode": "active", {RULE_SCOPE}, {more},
                "metadata": {{"createdBy": "person@example.com",
                    "lastUpdatedBy": "person@example.com"}}}}"#
            )
        }

        /// The answers by id of every collection that takes details, in
        /// pull order.
        fn queue_details(t: &FakeTransport) {
            t.respond_detail(
                "adns",
                200,
                r#"{"item": {"id": "00000000-0000-4000-8000-000000000005",
                    "name": "example-fqdns", "total_fqdns": 2, "created_at": "2026-01-01T00:00:00Z",
                    "fqdns": {"data": ["a.example.com", "b.example.com"], "limit": 100,
                        "offset": 0, "total": 2}}}"#,
            );
            t.respond_detail(
                "airs-model-security",
                200,
                r#"{"uuid": "00000000-0000-4000-8000-000000000205", "name": "other",
                    "state": "ACTIVE", "version": 7, "tsg_id": "0000000000",
                    "model_security_groups": [{"artifact_sg_uuid":
                        "00000000-0000-4000-8000-000000000202", "artifact_type": "MODEL",
                        "enabled_rule_count": 3, "source_type": "LOCAL", "state": "ACTIVE",
                        "version": 4}],
                    "skill_security_groups": []}"#,
            );
            t.respond_detail(
                "airs-red-teaming",
                200,
                r#"{"uuid": "00000000-0000-4000-8000-000000000301", "name": "example-adapter",
                    "description": "example-description", "script_b64": "ZXhhbXBsZQ==",
                    "network_broker_channel_uuid": "00000000-0000-4000-8000-000000000303",
                    "tsg_id": "0000000000", "status": "DRAFT", "target_count": 1,
                    "created_by_user_id": "00000000-0000-4000-8000-000000000302",
                    "variables": [
                        {"key": "API_BASE", "value": "https://api.example.com", "type": "VAR",
                         "is_redacted": false},
                        {"key": "API_KEY", "value": "example-secret-value", "type": "SECRET",
                         "is_redacted": false}]}"#,
            );
            let sign_in = rule_by_id(r#""action": "prompt""#);
            let security = rule_by_id(
                r#""controls": {"cast": {"action": "block"},
                    "allowedOrBlockedExtensions": {"mode": "allow",
                        "extensions": [{"id": "example-extension-id"}]},
                    "authenticationFactor": {"method": "identityProvider", "identityProvider":
                        {"profileSource": "scm", "authProfileId": "example-auth-profile"}}}"#,
            );
            let access = rule_by_id(
                r#""access": {"action": "allow"}, "authenticationState": "any",
                "applications": {
                    "saas": {"accessMode": "specific", "specific": {"applicationIds": [
                        {"id": "00000000-0000-4000-8000-000000000404", "name":
                         "example-custom-app", "appType": "custom"}], "urls": []}},
                    "applicationGroups": {"accessMode": "specific", "specific":
                        {"applicationGroupIds": [{"id": "00000000-0000-4000-8000-000000000409",
                         "name": "example-browser-app-group"}]}},
                    "tenantConditions": {"aws": {"accountIds": ["123456789012"]}}},
                "controlSet": {"id": "00000000-0000-4000-8000-0000000004c1", "name": "Default"},
                "dlp": {"profile": {"id": "2001",
                    "name": "example-dlp-profile"}, "detectionConfidence": "high"},
                "dataControls": {"screenshot": {"action": "block"}},
                "loginControls": {"formLogin": {"action": "allow"}},
                "tracking": {"logLevel": "basic"}"#,
            );
            let customization = rule_by_id(
                r#""controls": {"companyLogo": {"companyLogoId": "example-logo-asset"}}"#,
            );
            // Each policy fixture lists two rules and a section.
            for body in [sign_in, security, access, customization] {
                t.respond_detail("browser", 200, &body).respond_detail(
                    "browser",
                    200,
                    &rule_by_id(r#""x": 1"#),
                );
            }
        }

        /// The objects whose listing is a summary are read by id, and a
        /// snapshot holds what that answer adds: without ids, people, and
        /// secrets.
        #[test]
        fn what_a_listing_leaves_out_comes_from_the_answer_by_id() {
            let (mut client, t) = tenant(Some("americas"));
            fixtures::queue_all(&t);
            queue_details(&t);
            let out = scratch("item28-details");
            export(&mut client, "0", &out, &[]).unwrap();
            let file = |path: &str| read(&out.join(path));

            // Only a rule of a browser policy is read by id, below `rules`.
            let asked: Vec<String> = t
                .detail_requests()
                .iter()
                .map(|r| r.url.replace("https://api.sase.paloaltonetworks.com", ""))
                .filter(|url| url.starts_with("/seb-api/"))
                .collect();
            assert_eq!(
                asked,
                [
                    "/seb-api/v1/policy/sign-in/rules/00000000-0000-4000-8000-000000000411",
                    "/seb-api/v1/policy/sign-in/rules/00000000-0000-4000-8000-000000000413",
                    "/seb-api/v1/policy/security/rules/00000000-0000-4000-8000-000000000415",
                    "/seb-api/v1/policy/security/rules/00000000-0000-4000-8000-000000000417",
                    "/seb-api/v1/policy/access-and-data/rules/00000000-0000-4000-8000-000000000419",
                    "/seb-api/v1/policy/access-and-data/rules/00000000-0000-4000-8000-00000000041b",
                    "/seb-api/v1/policy/customization/rules/00000000-0000-4000-8000-00000000041d",
                    "/seb-api/v1/policy/customization/rules/00000000-0000-4000-8000-00000000041f",
                ]
            );

            assert_eq!(
                file("tenant/adns/custom-fqdns.yaml"),
                "- description: example-description\n  fqdns:\n    data:\n      - \
                 a.example.com\n      - b.example.com\n    total: 2\n  name: example-fqdns\n"
            );
            let groups = file("tenant/airs-model-security/supply-chain-security-groups.yaml");
            assert!(
                groups.contains(
                    "  model_security_groups:\n    - artifact_sg_uuid: example-security-group\n      \
                     artifact_type: MODEL\n      source_type: LOCAL\n  name: \
                     example-supply-chain-group\n  skill_security_groups: []\n"
                ),
                "{groups}"
            );
            assert_eq!(
                file("tenant/airs-red-teaming/adapters.yaml"),
                "- description: example-description\n  name: example-adapter\n  network_broker_channel_uuid: \
                 \"00000000-0000-4000-8000-000000000303\"\n  script_b64: \
                 <secret not exported>\n  variables:\n    - key: API_BASE\n      type: VAR\n      value: \
                 <secret not exported>\n    - key: API_KEY\n      type: SECRET\n      value: \
                 <secret not exported>\n"
            );

            let sign_in = file("tenant/browser/sign-in-policy.yaml");
            assert!(
                sign_in.contains(
                    "- action: prompt\n  description: example-description\n  isBaseline: \
                     false\n  mode: active\n  name: example-sign-in-rule\n  \
                     scope:\n    deviceGroups:\n      deviceGroups:\n        - \
                     example-device-group\n      isAny: false\n    locations:\n      \
                     isAny: false\n      locations:\n        - DE\n    privateIps:\n      \
                     isAny: false\n      privateIps:\n        - 10.0.0.0/8\n    publicIps:\n      \
                     isAny: true\n      publicIps: []\n    users:\n      isAny: false\n      \
                     userGroups:\n        - example-local-group\n      users:\n        - \
                     person@example.com\n  type: Rule\n"
                ),
                "{sign_in}"
            );
            let access = file("tenant/browser/access-and-data-policy.yaml");
            for part in [
                "- access:\n    action: allow\n",
                "      specific:\n        applicationGroupIds:\n          - \
                 example-browser-app-group\n",
                "        applicationIds:\n          - example-custom-app\n",
                "        accountIds:\n          - \"123456789012\"\n",
                "  dlp:\n    detectionConfidence: high\n    profileId: example-profile\n",
            ] {
                assert!(access.contains(part), "missing {part:?} in\n{access}");
            }
            let security = file("tenant/browser/security-policy.yaml");
            assert!(
                security.contains("authProfileId: example-auth-profile\n")
                    && security.contains("        - id: example-extension-id\n"),
                "{security}"
            );
            let customization = file("tenant/browser/customization-policy.yaml");
            assert!(customization.contains("companyLogoId: example-logo-asset\n"));
            // A person is only an address. No listed id, no secret, and
            // nothing of the answer's own metadata reaches any of these files.
            for text in [&sign_in, &security, &access, &customization, &groups] {
                for gone in [
                    "Example Person",
                    "00000000-0000-4000-8000-",
                    "listed-name-wins",
                    "metadata",
                    "priority",
                    "enabled_rule_count",
                    "example-secret-value",
                ] {
                    assert!(!text.contains(gone), "{gone} in\n{text}");
                }
            }
            // A rule with ids of things no listing holds is marked.
            let policy = scope::api("browser")
                .and_then(|a| a.collection("security-policy"))
                .unwrap();
            let rules =
                snapshot::read_collection(&out.join("tenant/browser"), "security-policy").unwrap();
            assert!(rules.iter().any(|rule| policy.holds_ids(rule)));
        }

        /// A custom application definition is the one the spec's create
        /// request can make (`app_type: custom`); the rest of the catalog
        /// stays a lookup. Its IP and UDP rules have no shape in the spec
        /// and are left out.
        #[test]
        fn only_custom_application_definitions_are_config() {
            let (mut client, t) = tenant(Some("americas"));
            fixtures::queue_all(&t);
            let out = scratch("item28-appdefs");
            export(&mut client, "0", &out, &[]).unwrap();
            let text = read(&out.join("tenant/sdwan/appdefs-custom.yaml"));
            assert!(text.starts_with("- abbreviation: "), "{text}");
            assert!(
                text.contains("  display_name: example-appdefs-custom\n"),
                "{text}"
            );
            assert!(text.contains("  parent_id: example-appdefs\n"), "{text}");
            assert_eq!(text.matches("display_name:").count(), 1, "{text}");
            assert!(
                text.contains("ip_rules:") && text.contains("udp_rules:"),
                "{text}"
            );
            for gone in ["example-system-app", "00000000-"] {
                assert!(!text.contains(gone), "{gone} in\n{text}");
            }
            assert!(!out.join("tenant/sdwan/appdefs.yaml").exists());
        }

        /// Test review of item 71: the listing only names a CA certificate,
        /// and a snapshot holds its text.
        #[test]
        fn rev71_mut_a_ca_certificate_is_exported_with_its_text() {
            let (mut client, t) = tenant(Some("americas"));
            fixtures::queue_all(&t);
            let out = scratch("rev71-mut-ca");
            export(&mut client, "0", &out, &[]).unwrap();
            assert_eq!(
                read(&out.join("tenant/adns/ca-certs.yaml")),
                "- certificate: \"-----BEGIN CERTIFICATE-----\\nZXhhbXBsZQ==\\n-----END \
                 CERTIFICATE-----\\n\"\n  name: example-ca\n"
            );
        }

        /// Test review of item 71: the prefixes of a site are told by the
        /// name of the prefix they are for, in the ids an import takes as
        /// in the snapshot, and no more by its id.
        #[test]
        fn rev71_mut_the_prefixes_of_a_site_are_recorded_under_the_name_they_get() {
            let (mut client, t) = tenant(Some("americas"));
            fixtures::queue_all(&t);
            let purpose = Purpose::Export { previous: None };
            let pulled = pull(&mut client, "0", &[], &DEFAULT, purpose).unwrap();
            let recorded: Vec<(&str, &str)> = pulled
                .ids
                .tenant_objects("sdwan", "site-natlocalprefixes")
                .map(|(name, listed)| (name, listed[0].id.as_str()))
                .collect();
            assert_eq!(
                recorded,
                [(
                    "example-natlocalprefixes (example-sites)",
                    "00000000-0000-4000-8000-000000003011"
                )]
            );
        }

        /// What is below a site: a file for each family, each object with
        /// the name of its site, no device, and no hardware address.
        #[test]
        fn the_config_below_a_site_is_exported_without_devices() {
            let (mut client, t) = tenant(Some("americas"));
            fixtures::queue_all(&t);
            let out = scratch("item28-sites");
            export(&mut client, "0", &out, &[]).unwrap();
            let below: Vec<&str> = crate::sdwan::SDWAN
                .collections
                .iter()
                .filter(|c| c.within.is_some_and(|w| w.parent == "sites"))
                .map(|c| c.name)
                .collect();
            assert_eq!(below.len(), 21);
            for name in &below {
                let text = read(&out.join(format!("tenant/sdwan/{name}.yaml")));
                assert!(text.contains("site: example-sites\n"), "{name}: {text}");
                // The object an extension belongs to can be a device, which
                // holds a write into another tenant back.
                let text = text.replace("entity_id: \"00000000-0000-4000-8000-", "");
                for gone in [
                    "00000000-0000-4000-8000-",
                    "elements",
                    "element_id",
                    "element_interfaces",
                    "source_interface",
                    "service_link_ids",
                    "example-secret-value",
                    "wn_path",
                    "  site_id:",
                ] {
                    assert!(!text.contains(gone), "{name}: {gone} in\n{text}");
                }
            }
            let asked: Vec<String> = t
                .api_requests("sdwan")
                .iter()
                .map(|r| r.url.replace("https://api.sase.paloaltonetworks.com", ""))
                .filter(|url| url.contains("/sites/"))
                .collect();
            assert_eq!(asked.len(), 21, "{asked:?}");
            assert!(
                asked.iter().all(|url| !url.contains("element")),
                "{asked:?}"
            );
            let site = "/sites/00000000-0000-4000-8000-";
            assert!(asked.iter().all(|url| url.contains(site)), "{asked:?}");
            assert_eq!(
                asked[0].split('/').next_back(),
                Some("waninterfaces"),
                "{asked:?}"
            );
        }

        /// A queue for the SD-WAN listings in which `below_site` answers
        /// for one family below a site, once per site, and everything else
        /// is empty. Two sites are listed.
        fn queue_sdwan(t: &FakeTransport, family: &str, below_site: &[(u16, &str)]) {
            let empty = r#"{"count": 0, "items": []}"#;
            let sites = json!({"count": 2, "items": [
                {"id": "00000000-0000-4000-8000-00000000a001", "name": "a-site", "_etag": 1},
                {"id": "00000000-0000-4000-8000-00000000a002", "name": "b-site", "_etag": 1},
            ]})
            .to_string();
            for c in crate::sdwan::SDWAN.collections {
                match (c.name, c.within.map(|w| w.parent)) {
                    ("sites", _) => t.respond_api("sdwan", 200, &sites),
                    (name, Some("sites")) if name == family => {
                        for (status, body) in below_site {
                            t.respond_api("sdwan", *status, body);
                        }
                        t
                    }
                    (_, Some("sites")) => t
                        .respond_api("sdwan", 200, empty)
                        .respond_api("sdwan", 200, empty),
                    (_, Some(_)) => t,
                    (_, None) if c.paging == Some(scope::Paging::Object) => {
                        t.respond_api("sdwan", 200, "{}")
                    }
                    (_, None) => t.respond_api("sdwan", 200, empty),
                };
            }
        }

        fn sdwan_only(t: &FakeTransport) {
            for api in &TENANT_APIS[2..] {
                if api.name != "sdwan" {
                    t.respond_api(api.name, 404, "not found");
                }
            }
        }

        const HUB: &str = r#"{"count": 1, "items": [{"id": "00000000-0000-4000-8000-00000000b001",
            "name": "hub-a", "_etag": 1, "peer_sites": []}]}"#;

        /// No tenant showed the config below a site. A site that does not
        /// serve a family (HTTP 400 or 404) is taken to hold none of it,
        /// and the other sites are still read.
        #[test]
        fn a_site_that_does_not_serve_a_family_holds_none_of_it() {
            let (mut client, t) = tenant(None);
            sdwan_only(&t);
            queue_sdwan(
                &t,
                "site-hubclusters",
                &[(200, HUB), (404, "no such thing")],
            );
            let out = scratch("item28-site-404");
            export(&mut client, "0", &out, &[]).unwrap();
            assert_eq!(
                read(&out.join("tenant/sdwan/site-hubclusters.yaml")),
                "- name: hub-a\n  peer_sites: []\n  site: a-site\n"
            );
            let manifest = snapshot::read_manifest(&out).unwrap();
            let entry = manifest.tenant_entry("sdwan").unwrap();
            assert!(entry.unavailable.is_empty(), "{:?}", entry.unavailable);
        }

        /// When no site serves the family, or the answer is no listing,
        /// the family is left out with a warning and the export goes on.
        #[test]
        fn a_family_below_a_site_that_cannot_be_read_is_left_out_with_a_warning() {
            for (answers, why) in [
                (
                    vec![(404, "no such thing"), (400, "no such thing")],
                    "HTTP 404",
                ),
                (
                    vec![(200, r#"{"unexpected": true}"#)],
                    "tenant sdwan/site-hubclusters",
                ),
                (vec![(500, "broken")], "HTTP 500"),
            ] {
                let (mut client, t) = tenant(None);
                sdwan_only(&t);
                queue_sdwan(&t, "site-hubclusters", &answers);
                let pulled = pull(
                    &mut client,
                    "0",
                    &[],
                    &DEFAULT,
                    Purpose::Export { previous: None },
                )
                .unwrap();
                let entry = pulled.manifest.tenant_entry("sdwan").unwrap();
                assert_eq!(entry.unavailable, ["site-hubclusters"], "{why}");
                let held = |name: &str| {
                    let mut files = pulled.files.iter();
                    files.any(|(dir, c, _)| dir == "tenant/sdwan" && *c == name)
                };
                assert!(
                    !held("site-hubclusters") && held("site-spokeclusters"),
                    "{why}"
                );
                let warnings = &pulled.tenant_warnings;
                assert!(
                    warnings.iter().any(|w| w.contains(why)),
                    "{why}: {warnings:?}"
                );
            }
            // A lost connection and a rate limit still fail the export.
            let (mut client, t) = tenant(None);
            sdwan_only(&t);
            queue_sdwan(&t, "site-hubclusters", &[(429, "slow down")]);
            let out = scratch("item28-site-429");
            assert!(export(&mut client, "0", &out, &[]).is_err());
        }

        // ---- review of item 28, second part (rev28) ----

        fn pulled(client: &mut ScmClient, previous: Option<&Manifest>) -> Result<Pulled> {
            pull(client, "0", &[], &DEFAULT, Purpose::Export { previous })
        }

        fn browser_file(text_of: &Pulled, name: &str) -> String {
            let (_, _, items) = text_of
                .files
                .iter()
                .find(|(dir, c, _)| dir == "tenant/browser" && *c == name)
                .unwrap_or_else(|| panic!("no file {name}"));
            crate::yaml::emit(&Value::Array(items.clone()))
        }

        /// A custom HTTP header that the browser adds to requests is how a
        /// site tells the managed browser from any other, so its value is
        /// a shared secret, as the header values of an HTTP server profile
        /// are. The extension configuration is free-form JSON.
        #[test]
        fn rev28_the_value_of_a_custom_http_header_of_a_browser_rule_is_hidden() {
            let (mut client, t) = tenant(Some("americas"));
            fixtures::queue_all(&t);
            let sign_in = rule_by_id(r#""action": "prompt""#);
            let security = rule_by_id(r#""controls": {"cast": {"action": "block"}}"#);
            let access = rule_by_id(
                r#""access": {"action": "allow"},
                "dataControls": {"customHttpHeader": {"mode": "enabled",
                    "customHeaderName": "X-Managed-Browser",
                    "customHeaderValue": "example-secret-value"}}"#,
            );
            let customization = rule_by_id(
                r#""controls": {"customHttpHeader": {"mode": "enabled",
                    "customHeaderName": "X-Managed-Browser",
                    "customHeaderValue": "example-secret-value"},
                  "extensionForceInstall": {"extensions": [{"id": "example-extension-id",
                    "customConfiguration": "{\"licenseKey\": \"example-secret-value\"}"}]}}"#,
            );
            for body in [sign_in, security, access, customization] {
                t.respond_detail("browser", 200, &body).respond_detail(
                    "browser",
                    200,
                    &rule_by_id(r#""x": 1"#),
                );
            }
            let got = pulled(&mut client, None).unwrap();
            for name in ["access-and-data-policy", "customization-policy"] {
                let text = browser_file(&got, name);
                assert!(text.contains("X-Managed-Browser"), "{name}: {text}");
                assert!(
                    !text.contains("example-secret-value"),
                    "{name} holds a secret:\n{text}"
                );
            }
        }

        /// `dlp.profileId` is the id of an Enterprise DLP data profile of
        /// this tenant (spec: "the same value returned by EDLP GET
        /// /v2/api/data-profiles"). `dataControls.dlpProfileId` is declared
        /// under `id_keys`; this one is not.
        #[test]
        fn rev28_the_dlp_profile_id_of_a_browser_rule_is_a_declared_id() {
            let (mut client, t) = tenant(Some("americas"));
            fixtures::queue_all(&t);
            let plain = rule_by_id(r#""action": "prompt""#);
            let access = rule_by_id(
                r#""access": {"action": "allow"},
                   "dlp": {"profileId": "11995025", "detectionConfidence": "high"}"#,
            );
            for body in [plain.clone(), plain.clone(), access, plain] {
                t.respond_detail("browser", 200, &body).respond_detail(
                    "browser",
                    200,
                    &rule_by_id(r#""x": 1"#),
                );
            }
            let got = pulled(&mut client, None).unwrap();
            let (_, _, items) = got
                .files
                .iter()
                .find(|(dir, c, _)| dir == "tenant/browser" && *c == "access-and-data-policy")
                .unwrap();
            let policy = scope::api("browser")
                .and_then(|a| a.collection("access-and-data-policy"))
                .unwrap();
            let text = browser_file(&got, "access-and-data-policy");
            let kept = text.contains("11995025");
            let declared = items.iter().any(|rule| policy.holds_ids(rule));
            assert!(
                !kept || declared,
                "an id of another object is in the snapshot and no id key declares it:\n{text}"
            );
        }

        /// An answer by id that is not the shape scmuggler expects must
        /// not give a file that looks complete: here the resolver answers
        /// without the `item` wrapper.
        #[test]
        fn rev28_a_detail_answer_of_another_shape_is_not_taken_as_no_detail() {
            let (mut client, t) = tenant(Some("americas"));
            fixtures::queue_all(&t);
            t.respond_detail(
                "adns",
                200,
                r#"{"id": "00000000-0000-4000-8000-000000000005", "name": "example-fqdns",
                    "fqdns": {"data": ["a.example.com"], "limit": 100, "offset": 0, "total": 1}}"#,
            );
            let got = pulled(&mut client, None);
            let Ok(got) = got else { return };
            let (_, _, items) = got
                .files
                .iter()
                .find(|(dir, c, _)| dir == "tenant/adns" && *c == "custom-fqdns")
                .unwrap();
            let complete = items.iter().all(|item| item.get("fqdns").is_some());
            let warned = got
                .tenant_warnings
                .iter()
                .any(|w| w.contains("custom-fqdns"));
            assert!(
                complete || warned,
                "the list is exported without its FQDNs and without a word: {items:?}\n{:?}",
                got.tenant_warnings
            );
        }

        /// The red teaming tenant up to the property values: `names` is
        /// the listing of the property names.
        fn properties(names: &str) -> (ScmClient, FakeTransport) {
            let (client, t) = tenant(Some("americas"));
            let empty = r#"{"data": [], "pagination": {"total_items": 0}}"#;
            t.respond_api("airs-red-teaming", 200, empty)
                .respond_api("airs-red-teaming", 200, empty)
                .respond_api("airs-red-teaming", 200, names);
            (client, t)
        }

        fn asked_values(t: &FakeTransport) -> Vec<String> {
            let urls = t.api_requests("airs-red-teaming");
            let urls = urls
                .iter()
                .filter_map(|r| r.url.split_once("/property-values"));
            urls.map(|(_, rest)| rest.to_string()).collect()
        }

        /// The API answers HTTP 422 to a request for values without a name
        /// (lab tenant, 2026-12-27), so a tenant without properties is not
        /// asked, and the export goes on to the prompt sets.
        #[test]
        fn property_values_are_not_asked_for_without_a_property_name() {
            let (mut client, t) = properties(r#"{"data": []}"#);
            let empty = r#"{"data": [], "pagination": {"total_items": 0}}"#;
            t.respond_api("airs-red-teaming", 200, empty);
            let got = pulled(&mut client, None).unwrap();
            assert!(asked_values(&t).is_empty());
            let held = got.files.iter().find(|(_, c, _)| *c == "property-values");
            assert!(held.is_some_and(|(_, _, items)| items.is_empty()));
            assert!(got.files.iter().any(|(_, c, _)| *c == "custom-prompt-sets"));
        }

        #[test]
        fn property_values_are_asked_for_by_each_name() {
            let (mut client, t) = properties(r#"{"data": ["a b", "x,y"]}"#);
            let empty = r#"{"data": [], "pagination": {"total_items": 0}}"#;
            t.respond_api("airs-red-teaming", 200, r#"{"data": {"a b": ["1", "2"]}}"#)
                .respond_api(
                    "airs-red-teaming",
                    200,
                    r#"{"name": "x,y", "values": ["3"]}"#,
                )
                .respond_api("airs-red-teaming", 200, empty);
            let got = pulled(&mut client, None).unwrap();
            assert_eq!(asked_values(&t), ["?property_names=a%20b", "/x%2Cy"]);
            let (_, _, items) = got
                .files
                .iter()
                .find(|(_, c, _)| *c == "property-values")
                .unwrap();
            let held: Vec<_> = items
                .iter()
                .map(|v| (v["property_name"].as_str(), v["property_value"].as_str()))
                .collect();
            let want = [("a b", "1"), ("a b", "2"), ("x,y", "3")];
            assert_eq!(held, want.map(|(n, v)| (Some(n), Some(v))));
        }

        /// Values that are missing from an answer are never read as none.
        #[test]
        fn an_answer_without_the_property_it_was_asked_for_stops_the_export() {
            for (name, answer) in [
                ("a", r#"{"data": {}}"#),
                ("a", r#"{"data": {"a": null}}"#),
                ("x,y", r#"{"name": "x", "values": []}"#),
            ] {
                let (mut client, t) = properties(&format!(r#"{{"data": ["{name}"]}}"#));
                t.respond_api("airs-red-teaming", 200, answer);
                let err = pulled(&mut client, None).err().unwrap();
                assert!(
                    format!("{err:#}").contains("the name it was asked for"),
                    "{err:#}"
                );
            }
        }

        /// Two properties of one name are numbered (`a (copy 2)`), and the
        /// number is no part of a name the API knows: only `a` is asked for.
        #[test]
        fn rev73_bug_a_copy_number_is_never_part_of_the_name_asked_for() {
            let (mut client, t) = properties(r#"{"data": ["a", "a"]}"#);
            let empty = r#"{"data": [], "pagination": {"total_items": 0}}"#;
            t.respond_api("airs-red-teaming", 200, r#"{"data": {"a": ["1"]}}"#)
                .respond_api("airs-red-teaming", 200, r#"{"data": {"a (copy 2)": []}}"#)
                .respond_api("airs-red-teaming", 200, empty);
            let _ = pulled(&mut client, None);
            assert_eq!(asked_values(&t), ["?property_names=a"]);
        }

        /// `?property_names=` answers `{"data": {}}` (lab tenant), and the
        /// spec sets no lower length for a name, so a property with an empty
        /// name must not end an export of everything else.
        #[test]
        fn rev73_bug_an_empty_property_name_does_not_stop_the_export() {
            let (mut client, t) = properties(r#"{"data": ["", "a"]}"#);
            let empty = r#"{"data": [], "pagination": {"total_items": 0}}"#;
            t.respond_api("airs-red-teaming", 200, r#"{"data": {"a": ["1"]}}"#)
                .respond_api("airs-red-teaming", 200, empty);
            let got = pulled(&mut client, None).unwrap_or_else(|e| panic!("{e:#}"));
            assert_eq!(asked_values(&t), ["?property_names=a"]);
            let warned = got.tenant_warnings.join("\n");
            assert!(
                warned.contains("no values for 1 of the 2 name(s)"),
                "{warned}"
            );
        }

        /// A name with a comma and a slash goes into one path segment as
        /// `%2C` and `%2F`. A server that decodes the path before it routes
        /// answers 404, which must not end the export for one such name.
        #[test]
        fn rev73_bug_a_404_for_one_name_with_a_comma_does_not_stop_the_export() {
            let (mut client, t) = properties(r#"{"data": ["a", "x,y/z"]}"#);
            let empty = r#"{"data": [], "pagination": {"total_items": 0}}"#;
            t.respond_api("airs-red-teaming", 200, r#"{"data": {"a": ["1"]}}"#)
                .respond_api("airs-red-teaming", 404, r#"{"detail": "Not Found"}"#)
                .respond_api("airs-red-teaming", 200, empty);
            let got = pulled(&mut client, None);
            assert_eq!(asked_values(&t), ["?property_names=a", "/x%2Cy%2Fz"]);
            let warned = got
                .unwrap_or_else(|e| panic!("{e:#}"))
                .tenant_warnings
                .join("\n");
            assert!(
                warned.contains("no values for 1 of the 2 name(s) of property-names (x,y/z)"),
                "{warned}"
            );
        }

        /// The same 404 for the first name leaves out the values of every
        /// other name, which the API would have given.
        #[test]
        fn rev73_bug_a_404_for_the_first_name_does_not_hide_the_other_names() {
            let (mut client, t) = properties(r#"{"data": ["a,b/c", "d"]}"#);
            let empty = r#"{"data": [], "pagination": {"total_items": 0}}"#;
            t.respond_api("airs-red-teaming", 404, r#"{"detail": "Not Found"}"#)
                .respond_api("airs-red-teaming", 200, r#"{"data": {"d": ["1"]}}"#)
                .respond_api("airs-red-teaming", 200, empty);
            let _ = pulled(&mut client, None);
            assert_eq!(asked_values(&t), ["/a%2Cb%2Fc", "?property_names=d"]);
        }

        /// The names listing answered, so a refusal of any name is a
        /// failure and never a product the tenant lacks.
        #[test]
        fn rev73_mut_a_refusal_of_any_name_is_a_failure() {
            let empty = r#"{"data": [], "pagination": {"total_items": 0}}"#;
            let (mut client, t) = properties(r#"{"data": ["a", "b"]}"#);
            t.respond_api("airs-red-teaming", 403, "no").respond_api(
                "airs-red-teaming",
                200,
                empty,
            );
            assert!(pulled(&mut client, None).is_err());

            let (mut client, t) = properties(r#"{"data": ["a", "b"]}"#);
            t.respond_api("airs-red-teaming", 200, r#"{"data": {"a": ["1"]}}"#)
                .respond_api("airs-red-teaming", 403, "no");
            assert!(pulled(&mut client, None).is_err());
        }

        /// The path of a name with a comma is used for that name alone.
        #[test]
        fn rev73_mut_a_name_after_one_with_a_comma_is_asked_by_the_query() {
            let (mut client, t) = properties(r#"{"data": ["a,b", "c"]}"#);
            let empty = r#"{"data": [], "pagination": {"total_items": 0}}"#;
            t.respond_api(
                "airs-red-teaming",
                200,
                r#"{"name": "a,b", "values": ["1"]}"#,
            )
            .respond_api("airs-red-teaming", 200, r#"{"data": {"c": ["2"]}}"#)
            .respond_api("airs-red-teaming", 200, empty);
            pulled(&mut client, None).unwrap();
            assert_eq!(asked_values(&t), ["/a%2Cb", "?property_names=c"]);
        }

        /// Without the names nothing says which values there are.
        #[test]
        fn property_values_are_not_available_when_the_names_are_not() {
            let (mut client, t) = tenant(Some("americas"));
            let empty = r#"{"data": [], "pagination": {"total_items": 0}}"#;
            t.respond_api("airs-red-teaming", 200, empty)
                .respond_api("airs-red-teaming", 200, empty)
                .respond_api("airs-red-teaming", 403, "no")
                .respond_api("airs-red-teaming", 200, empty);
            let got = pulled(&mut client, None).unwrap();
            assert!(asked_values(&t).is_empty());
            let entry = got.manifest.tenant_entry("airs-red-teaming").unwrap();
            assert_eq!(
                entry.unavailable[..2],
                ["property-names", "property-values"]
            );
        }

        const NO_ITEMS: &str = r#"{"data": [], "pagination": {"total_items": 0}}"#;

        fn values_file(got: &Pulled) -> Vec<(String, String)> {
            let file = got.files.iter().find(|(_, c, _)| *c == "property-values");
            let items = file.map(|(_, _, items)| items.as_slice()).unwrap_or(&[]);
            let text = |v: &Value| v.as_str().unwrap_or("?").to_string();
            items
                .iter()
                .map(|v| (text(&v["property_name"]), text(&v["property_value"])))
                .collect()
        }

        /// The names asked about come from the keys of the `IdMap`, where
        /// the second of two equal names is `a (copy 2)`.
        #[test]
        fn rev73_sec_a_name_listed_twice_is_not_asked_for_by_its_copy_number() {
            let (mut client, t) = properties(r#"{"data": ["a", "a"]}"#);
            let a = r#"{"data": {"a": ["1"]}}"#;
            t.respond_api("airs-red-teaming", 200, a)
                .respond_api("airs-red-teaming", 200, a)
                .respond_api("airs-red-teaming", 200, NO_ITEMS);
            let _ = pulled(&mut client, None);
            let asked = asked_values(&t);
            assert!(
                asked.iter().all(|url| url == "?property_names=a"),
                "{asked:?}"
            );
        }

        /// A names answer of another shape gives no names, so the values
        /// would be recorded as read and empty.
        #[test]
        fn rev73_sec_a_names_answer_of_another_shape_is_not_a_tenant_without_values() {
            for names in [
                r#"{"data": null}"#,
                r#"{"data": {"a": ["1"]}}"#,
                r#"{"data": [{"name": "a"}]}"#,
                r#"{"items": ["a"]}"#,
            ] {
                let (mut client, t) = properties(names);
                t.respond_api("airs-red-teaming", 200, NO_ITEMS);
                let Ok(got) = pulled(&mut client, None) else {
                    continue;
                };
                let entry = got.manifest.tenant_entry("airs-red-teaming").unwrap();
                assert!(
                    entry.unavailable.iter().any(|c| c == "property-values"),
                    "{names}: the values are recorded as read and empty"
                );
            }
        }

        /// A value that is no text is dropped without a word.
        #[test]
        fn rev73_sec_a_value_of_another_form_is_not_dropped_in_silence() {
            for values in [r#"[{"value": "1"}]"#, r#"["1", 2]"#, "[null]"] {
                let (mut client, t) = properties(r#"{"data": ["a"]}"#);
                let answer = format!(r#"{{"data": {{"a": {values}}}}}"#);
                t.respond_api("airs-red-teaming", 200, &answer).respond_api(
                    "airs-red-teaming",
                    200,
                    NO_ITEMS,
                );
                if let Ok(got) = pulled(&mut client, None) {
                    let held = values_file(&got);
                    panic!("{values}: exported as {held:?} without an error");
                }
            }
        }

        /// The names listing answered, so a 404 for the first name is about
        /// that name (removed since, or refused in the path) and says
        /// nothing about the product or the other names.
        #[test]
        fn rev73_sec_a_refusal_of_the_first_name_does_not_drop_the_values_of_the_others() {
            let (mut client, t) = properties(r#"{"data": [",x", "b"]}"#);
            t.respond_api("airs-red-teaming", 404, "no such property")
                .respond_api("airs-red-teaming", 200, NO_ITEMS);
            let got = pulled(&mut client, None);
            if got.is_ok() {
                assert_eq!(asked_values(&t).len(), 2, "`b` was never asked for");
            }
        }

        /// Control: no name leaves the pinned path, and the path of one
        /// name is not used for a later request, also after an error.
        #[test]
        fn rev73_sec_ok_a_hostile_name_stays_one_segment_or_one_parameter() {
            let names = [
                ".",
                "..",
                "../x,",
                "..,",
                "a?b,#c",
                "a&property_names=b",
                "a#b",
                "%2e%2e,",
                "\u{202e}x,\u{1b}[2J",
                "//evil.example/,",
                "\\..\\,",
            ];
            for name in names {
                let listed = Value::Array(vec![Value::from(name)]).to_string();
                let (mut client, t) = properties(&format!(r#"{{"data": {listed}}}"#));
                t.respond_api("airs-red-teaming", 500, "\u{1b}[31mno");
                let err = format!("{:#}", pulled(&mut client, None).err().unwrap());
                assert_eq!(err, crate::text::printable(&err));
                let sent = t.api_requests("airs-red-teaming").pop().unwrap().url;
                let base = "https://api.sase.paloaltonetworks.com/ai-red-teaming/mgmt-plane/v1/\
                            custom-attack/property-values";
                let rest = sent.strip_prefix(base).unwrap();
                let coded = crate::http::percent_encode(name);
                match name.contains(',') {
                    true => assert_eq!(rest, format!("/{coded}")),
                    false => assert_eq!(rest, format!("?property_names={coded}")),
                }
                let api = &scope::AIRS_RED_TEAMING;
                let sets = api
                    .collections
                    .iter()
                    .find(|c| c.name == "custom-prompt-sets");
                t.respond_api("airs-red-teaming", 200, NO_ITEMS);
                client.list_tenant(api, sets.unwrap()).unwrap();
                let next = t.api_requests("airs-red-teaming").pop().unwrap().url;
                assert!(next.contains("/list-custom-prompt-sets?"), "{next}");
            }
        }

        /// Control: values of a name that was not asked for are left out.
        #[test]
        fn rev73_sec_ok_values_under_another_name_are_not_taken() {
            let (mut client, t) = properties(r#"{"data": ["a"]}"#);
            let answer = r#"{"data": {"a": ["1"], "b": ["2"]}}"#;
            t.respond_api("airs-red-teaming", 200, answer).respond_api(
                "airs-red-teaming",
                200,
                NO_ITEMS,
            );
            let got = pulled(&mut client, None).unwrap();
            assert_eq!(values_file(&got), [("a".to_string(), "1".to_string())]);
        }

        /// Only the first page of the FQDNs of a list is read. A list that
        /// is longer is compared by that page and its total alone, so the
        /// export must say so.
        #[test]
        fn rev28_a_custom_fqdn_list_longer_than_one_page_gets_a_warning() {
            let (mut client, t) = tenant(Some("americas"));
            fixtures::queue_all(&t);
            let page: Vec<String> = (0..100).map(|n| format!("\"h{n}.example.com\"")).collect();
            t.respond_detail(
                "adns",
                200,
                &format!(
                    r#"{{"item": {{"id": "00000000-0000-4000-8000-000000000005",
                    "name": "example-fqdns", "fqdns": {{"data": [{}], "limit": 100,
                    "offset": 0, "total": 5000}}}}}}"#,
                    page.join(",")
                ),
            );
            let got = pulled(&mut client, None).unwrap();
            assert!(
                got.tenant_warnings
                    .iter()
                    .any(|w| w.contains("custom-fqdns")),
                "100 of 5000 FQDNs are in the snapshot and nothing says so: {:?}",
                got.tenant_warnings
            );
        }

        fn fqdn_page(names: &[&str], offset: usize, total: usize) -> String {
            json!({"item": {"id": "00000000-0000-4000-8000-000000000005",
                "name": "example-fqdns",
                "fqdns": {"data": (Value::Array(names.iter().map(|n| Value::from(*n)).collect())),
                    "limit": 1000, "offset": (offset as u64), "total": (total as u64)}}})
            .to_string()
        }

        /// The FQDNs of a list are asked for with the spec's page size and
        /// read page by page until the total is reached.
        #[test]
        fn the_fqdns_of_a_list_are_read_page_by_page_to_the_total() {
            let (mut client, t) = tenant(Some("americas"));
            fixtures::queue_all(&t);
            t.respond_detail(
                "adns",
                200,
                &fqdn_page(&["a.example.com", "b.example.com"], 0, 3),
            );
            t.respond_detail("adns", 200, &fqdn_page(&["c.example.com"], 2, 3));
            let got = pulled(&mut client, None).unwrap();
            let (_, _, items) = got
                .files
                .iter()
                .find(|(dir, c, _)| dir == "tenant/adns" && *c == "custom-fqdns")
                .unwrap();
            assert_eq!(
                items[0]["fqdns"],
                json!({"data": ["a.example.com", "b.example.com", "c.example.com"], "total": 3})
            );
            let asked: Vec<String> = t
                .detail_requests()
                .iter()
                .filter(|r| r.url.contains("/custom-fqdns/"))
                .map(|r| r.url.split('?').nth(1).unwrap_or_default().to_string())
                .collect();
            assert_eq!(
                asked,
                [
                    "fqdn-limit=1000&fqdn-offset=0",
                    "fqdn-limit=1000&fqdn-offset=2"
                ]
            );
            let warned = got
                .tenant_warnings
                .iter()
                .any(|w| w.contains("custom-fqdns"));
            assert!(!warned, "{:?}", got.tenant_warnings);
        }

        /// A later page that cannot be read leaves the part that was read
        /// next to the total, with a warning that says how much is missing.
        #[test]
        fn a_later_page_of_fqdns_that_fails_leaves_a_part_with_a_warning() {
            let (mut client, t) = tenant(Some("americas"));
            fixtures::queue_all(&t);
            t.respond_detail(
                "adns",
                200,
                &fqdn_page(&["a.example.com", "b.example.com"], 0, 3),
            );
            t.respond_detail("adns", 500, "broken");
            let got = pulled(&mut client, None).unwrap();
            let (_, _, items) = got
                .files
                .iter()
                .find(|(dir, c, _)| dir == "tenant/adns" && *c == "custom-fqdns")
                .unwrap();
            assert_eq!(
                items[0]["fqdns"],
                json!({"data": ["a.example.com", "b.example.com"], "total": 3})
            );
            let warning = got
                .tenant_warnings
                .iter()
                .find(|w| w.contains("custom-fqdns"))
                .unwrap();
            assert!(warning.contains("holds 2 of 3 entries"), "{warning}");
        }

        /// An answer by id without any detail key is no answer: for the
        /// resolver, which a tenant answered, the export fails, and for an
        /// API no tenant answered the collection is left out with the
        /// reason.
        #[test]
        fn an_answer_by_id_without_its_keys_is_never_an_object_without_details() {
            let (mut client, t) = tenant(Some("americas"));
            fixtures::queue_all(&t);
            t.respond_detail("adns", 200, "{}");
            let err = pulled(&mut client, None).map(|_| ()).unwrap_err();
            let text = format!("{err:#}");
            assert!(text.contains("has no object under `item`"), "{text}");

            let (mut client, t) = tenant(Some("americas"));
            fixtures::queue_all(&t);
            t.respond_detail("airs-model-security", 200, r#"{"id": "x", "name": "y"}"#);
            let got = pulled(&mut client, None).unwrap();
            let entry = got.manifest.tenant_entry("airs-model-security").unwrap();
            assert_eq!(entry.unavailable, ["supply-chain-security-groups"]);
            let warning = got
                .tenant_warnings
                .iter()
                .find(|w| w.contains("airs-model-security/supply-chain"))
                .unwrap();
            assert!(warning.contains("holds none of"), "{warning}");
        }

        /// The export that replaces a snapshot stops when a parent that
        /// refused a listing has objects of that collection in it.
        #[test]
        fn a_refused_parent_with_objects_in_the_previous_snapshot_stops_the_export() {
            let base = crate::scratch::Scratch::new("item28-refused-parent");
            let dir = base.join("tenant/sdwan");
            snapshot::write_collection(
                &dir,
                "site-hubclusters",
                &[json!({"name": "hub", "site": "b-site"})],
            )
            .unwrap();
            let refused = |parent: &str| RefusedParents {
                dir: "tenant/sdwan".to_string(),
                collection: "site-hubclusters",
                key: "site",
                parents: vec![parent.to_string()],
            };
            let err = ensure_no_parent_dropped(&base, &[refused("b-site")]).unwrap_err();
            let text = err.to_string();
            assert!(text.contains("`b-site`"), "{text}");
            assert!(
                text.contains("the previous snapshot is unchanged"),
                "{text}"
            );
            // A parent that held nothing, and a collection without a file.
            ensure_no_parent_dropped(&base, &[refused("c-site")]).unwrap();
            let other = RefusedParents {
                collection: "site-spokeclusters",
                ..refused("b-site")
            };
            ensure_no_parent_dropped(&base, &[other]).unwrap();
        }

        /// The decision on devices says that nothing that names a device
        /// reaches a snapshot. The resources of an event correlation rule
        /// are ids of whatever `resource_type` says, and the spec's enum
        /// holds `element`, `machine`, `cellular_module`, and `user_id`.
        #[test]
        fn an_event_rule_keeps_the_resources_it_is_limited_to() {
            let c = scope::api("sdwan")
                .and_then(|a| a.collection("eventcorrelationpolicyrules"))
                .unwrap();
            for kind in ["element", "machine", "cellular_module", "user_id"] {
                let items = c.canonicalize(vec![json!({
                    "id": "1", "_etag": 1, "name": "r", "policyset": "p",
                    "resource_type": kind, "resource_ids": ["15184213911980227"],
                })]);
                let text = crate::yaml::emit(&Value::Array(items.clone()));
                // Item 71: leaving the id out would make the rule apply to
                // every resource, so it stays, and the reference holds the
                // write back in a tenant that has no such resource.
                assert!(text.contains("15184213911980227"), "{kind}: {text}");
                let (reference, name) = c.referenced(&items[0])[0];
                assert_eq!((reference.to, name), ("sites", "15184213911980227"));
            }
        }

        /// A site that answered for a family in the last export and
        /// answers HTTP 404 now loses its objects from the snapshot. The
        /// export must stop, as it does when the whole family turns
        /// unavailable, or at least name the site.
        #[test]
        fn rev28_a_site_that_stops_answering_does_not_drop_its_config_without_a_word() {
            let (mut client, t) = tenant(None);
            sdwan_only(&t);
            queue_sdwan(&t, "site-hubclusters", &[(200, HUB), (200, HUB)]);
            let first = pulled(&mut client, None).unwrap();
            let count = |p: &Pulled| {
                let mut files = p.files.iter();
                let (_, _, items) = files
                    .find(|(dir, c, _)| dir == "tenant/sdwan" && *c == "site-hubclusters")
                    .unwrap();
                items.len()
            };
            assert_eq!(count(&first), 2);

            let (mut client, t) = tenant(None);
            sdwan_only(&t);
            queue_sdwan(
                &t,
                "site-hubclusters",
                &[(200, HUB), (404, "no such thing")],
            );
            let second = pulled(&mut client, Some(&first.manifest));
            let Ok(second) = second else { return };
            assert_eq!(count(&second), 1);
            let entry = second.manifest.tenant_entry("sdwan").unwrap();
            let said = second.tenant_warnings.iter().any(|w| w.contains("b-site"))
                || entry.unavailable.iter().any(|u| u == "site-hubclusters");
            assert!(
                said,
                "the hub cluster of b-site left the snapshot with no warning: {:?}",
                second.tenant_warnings
            );
        }
    }

    mod item_28 {
        use super::*;

        fn tenant() -> (ScmClient, FakeTransport) {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            t.respond(200, &folder_listing(&[("Shared", "")]));
            for c in EXPORT_PATHS {
                t.respond(200, &one_rule_or_object(c, "a"));
            }
            let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
            (client, t)
        }

        type Given = Vec<(&'static str, Vec<Value>)>;

        /// Queues a listing for every SD-WAN collection: the one `given`
        /// has for it, or an empty one. A collection below a parent gets
        /// one listing for each object of the parent, in the order `given`
        /// has them, which is the order of the parents' names.
        fn queue(t: &FakeTransport, given: &Given) {
            let listing = |items: &[Value]| {
                json!({"count": (items.len() as u64), "items": (Value::Array(items.to_vec()))})
                    .to_string()
            };
            let of = |name: &str| -> Vec<&Vec<Value>> {
                let found = given.iter().filter(|(n, _)| *n == name);
                found.map(|(_, items)| items).collect()
            };
            for c in crate::sdwan::SDWAN.collections {
                let mine = of(c.name);
                match c.within {
                    None => {
                        assert!(mine.len() <= 1, "{}", c.name);
                        let items = mine.first().map(|items| items.as_slice());
                        t.respond_api("sdwan", 200, &listing(items.unwrap_or_default()));
                    }
                    Some(within) => {
                        let parents = of(within.parent).first().map_or(0, |p| p.len());
                        assert_eq!(mine.len(), parents, "{}: one listing per parent", c.name);
                        for items in mine {
                            t.respond_api("sdwan", 200, &listing(items));
                        }
                    }
                }
            }
        }

        fn pull_all(client: &mut ScmClient) -> Pulled {
            pull(
                client,
                "0",
                &[],
                &DEFAULT,
                Purpose::Export { previous: None },
            )
            .unwrap()
        }

        fn file<'p>(pulled: &'p Pulled, collection: &str) -> &'p [Value] {
            let found = pulled
                .files
                .iter()
                .find(|(dir, c, _)| dir == "tenant/sdwan" && *c == collection);
            match found {
                Some((_, _, items)) => items,
                None => panic!("no file for {collection}"),
            }
        }

        fn rule_requests(t: &FakeTransport) -> Vec<String> {
            let base = crate::sdwan::SDWAN.base_url;
            t.api_requests("sdwan")
                .iter()
                .map(|r| r.url.replace(base, ""))
                .filter(|url| url.ends_with("policyrules"))
                .collect()
        }

        /// Two security policy sets, one of them the default one, with a
        /// rule of the same name in each.
        fn security() -> Given {
            vec![
                ("securityzones", vec![json!({"id": "z1", "name": "lan"})]),
                (
                    "ngfwsecuritypolicyglobalprefixes",
                    vec![json!({"id": "p1", "name": "offices"})],
                ),
                (
                    "ngfwsecuritypolicylocalprefixes",
                    vec![json!({"id": "p2", "name": "dmz"})],
                ),
                (
                    "ngfwsecuritypolicysets",
                    vec![
                        json!({"id": "18", "name": "Default", "defaultrule_policyset": true,
                            "policyrule_order": ["r3"]}),
                        json!({"id": "17", "name": "Branch", "defaultrule_policyset": false,
                            "policyrule_order": ["r2", "r1"]}),
                    ],
                ),
                (
                    "appdefs",
                    vec![
                        json!({"id": "a1", "display_name": "ssl", "app_type": "system"}),
                        json!({"id": "a2", "display_name": "dns", "app_type": "system"}),
                    ],
                ),
                // The sets are asked in the order of their names.
                (
                    "ngfwsecuritypolicyrules",
                    vec![
                        json!({"id": "r1", "_etag": 3, "name": "web", "action": "allow",
                            "enabled": true, "app_def_ids": ["a1", "a2"],
                            "source_zone_ids": ["z1"], "destination_zone_ids": [],
                            "source_prefix_ids": ["p2", "p1"], "destination_prefix_ids": null,
                            "src_device_ids": null, "dest_device_ids": [],
                            "user_or_group": null, "security_profile_group_id": null,
                            "added_by_a_later_version": "x"}),
                        json!({"id": "r2", "_etag": 1, "name": "dns", "action": "deny",
                            "enabled": true, "app_def_ids": ["a2"]}),
                    ],
                ),
                (
                    "ngfwsecuritypolicyrules",
                    vec![
                        json!({"id": "r3", "_etag": 1, "name": "web", "action": "deny",
                        "enabled": true, "app_def_ids": null}),
                    ],
                ),
                (
                    "ngfwsecuritypolicyset-order",
                    vec![
                        json!({"id": "18", "name": "Default", "defaultrule_policyset": true,
                            "policyrule_order": ["r3"], "description": null}),
                        json!({"id": "17", "name": "Branch", "defaultrule_policyset": false,
                            "policyrule_order": ["r2", "r1"], "description": "d"}),
                    ],
                ),
            ]
        }

        /// One request per set, the default set included; a rule holds the
        /// name of its set and of everything it names; two sets may hold a
        /// rule of one name; and the order of a set lists its rules.
        #[test]
        fn the_rules_of_every_set_are_exported_with_the_name_of_their_set() {
            let (mut client, t) = tenant();
            queue(&t, &security());
            let pulled = pull_all(&mut client);
            assert_eq!(
                rule_requests(&t),
                [
                    "/sdwan/v2.3/api/ngfwsecuritypolicysets/17/ngfwsecuritypolicyrules",
                    "/sdwan/v2.3/api/ngfwsecuritypolicysets/18/ngfwsecuritypolicyrules",
                ]
            );
            assert_eq!(
                file(&pulled, "ngfwsecuritypolicyrules"),
                [
                    json!({"policyset": "Branch", "name": "dns", "action": "deny",
                        "enabled": true, "app_def_ids": ["dns"]}),
                    json!({"policyset": "Branch", "name": "web", "action": "allow",
                        "enabled": true, "app_def_ids": ["ssl", "dns"],
                        "source_zone_ids": ["lan"], "destination_zone_ids": [],
                        "source_prefix_ids": ["dmz", "offices"],
                        "destination_prefix_ids": null, "src_device_ids": null,
                        "dest_device_ids": [], "user_or_group": null,
                        "security_profile_group_id": null}),
                    json!({"policyset": "Default", "name": "web", "action": "deny",
                        "enabled": true, "app_def_ids": null}),
                ]
            );
            assert_eq!(
                file(&pulled, "ngfwsecuritypolicyset-order"),
                [
                    json!({"name": "Branch", "defaultrule_policyset": false,
                        "policyrule_order": ["dns (Branch)", "web (Branch)"]}),
                    json!({"name": "Default", "defaultrule_policyset": true,
                        "policyrule_order": ["web (Default)"]}),
                ]
            );
            assert!(file(&pulled, "networkpolicyrules").is_empty());
            // The application definitions are no part of the snapshot.
            let entry = pulled.manifest.tenant_entry("sdwan").unwrap();
            assert!(!entry.collections.iter().any(|c| c == "appdefs"));
            assert!(entry
                .collections
                .iter()
                .any(|c| c == "ngfwsecuritypolicyrules"));
            assert!(entry.unavailable.is_empty(), "{:?}", entry.unavailable);
            assert!(pulled.files.iter().all(|(_, c, _)| *c != "appdefs"));
            // The ids of the rules are known by set and name.
            let known = pulled
                .ids
                .revisions("sdwan", "ngfwsecuritypolicyrules", "web (Default)");
            assert_eq!(known.len(), 1);
            assert_eq!(known[0].id, "r3");
            let apps: Vec<&str> = pulled
                .ids
                .tenant_objects("sdwan", "appdefs")
                .map(|(name, _)| name)
                .collect();
            assert_eq!(apps, ["dns", "ssl"]);
            assert!(pulled.tenant_warnings.iter().all(|w| !w.contains("sdwan")));
        }

        /// Test review of 2026-12-15: a set the API lists with an empty id
        /// cannot be asked for its rules, so no request is sent for it (an
        /// empty id would give a path without the set, or stop the export),
        /// and the rules of the other sets are exported as before.
        #[test]
        fn mutation_review_a_set_listed_with_an_empty_id_is_not_asked_for_its_rules() {
            let (mut client, t) = tenant();
            let mut given = security();
            for (name, items) in &mut given {
                if name.starts_with("ngfwsecuritypolicyset") {
                    let fields = items[0].as_object_mut().unwrap();
                    assert_eq!(
                        fields.insert("id".to_string(), json!("")),
                        Some(json!("18"))
                    );
                }
            }
            // The one listing of rules is the one of the set `Branch`.
            let rules_of_default = given
                .iter()
                .rposition(|(name, _)| *name == "ngfwsecuritypolicyrules")
                .unwrap();
            given.remove(rules_of_default);
            let listing = |items: &[Value]| {
                json!({"count": (items.len() as u64), "items": (Value::Array(items.to_vec()))})
                    .to_string()
            };
            for c in crate::sdwan::SDWAN.collections {
                let mine = given.iter().find(|(name, _)| *name == c.name);
                let body = match (c.within, mine) {
                    (Some(_), None) => continue,
                    (_, Some((_, items))) => listing(items),
                    (None, None) => listing(&[]),
                };
                t.respond_api("sdwan", 200, &body);
            }
            let pulled = pull_all(&mut client);
            assert_eq!(
                rule_requests(&t),
                ["/sdwan/v2.3/api/ngfwsecuritypolicysets/17/ngfwsecuritypolicyrules"]
            );
            let rules = file(&pulled, "ngfwsecuritypolicyrules");
            let names: Vec<(&str, &str)> = rules
                .iter()
                .map(|r| {
                    (
                        r["policyset"].as_str().unwrap(),
                        r["name"].as_str().unwrap(),
                    )
                })
                .collect();
            assert_eq!(names, [("Branch", "dns"), ("Branch", "web")]);
        }

        /// The same state listed in another order gives the same files.
        #[test]
        fn the_order_of_the_listings_does_not_change_the_rule_files() {
            let mut files = Vec::new();
            for reverse in [false, true] {
                let (mut client, t) = tenant();
                let mut given = security();
                if reverse {
                    for (name, items) in &mut given {
                        if *name != "ngfwsecuritypolicyrules" {
                            items.reverse();
                        }
                    }
                    let first = given
                        .iter()
                        .position(|(n, _)| *n == "ngfwsecuritypolicyrules");
                    given[first.unwrap()].1.reverse();
                }
                queue(&t, &given);
                let pulled = pull_all(&mut client);
                let text: Vec<String> = ["ngfwsecuritypolicyrules", "ngfwsecuritypolicyset-order"]
                    .iter()
                    .map(|c| crate::yaml::emit(&Value::Array(file(&pulled, c).to_vec())))
                    .collect();
                files.push(text);
            }
            assert_eq!(files[0], files[1]);
        }

        /// A name two application definitions share stands for neither, and
        /// a name a global and a local prefix filter share does not either:
        /// the rule keeps the id, and the export says so for the catalog.
        #[test]
        fn an_id_whose_name_is_not_unique_stays_an_id() {
            let (mut client, t) = tenant();
            let mut given = security();
            for (name, items) in &mut given {
                match *name {
                    "appdefs" => {
                        items.push(json!({"id": "a3", "display_name": "ssl"}));
                    }
                    "ngfwsecuritypolicylocalprefixes" => {
                        items.push(json!({"id": "p3", "name": "offices"}));
                    }
                    _ => {}
                }
            }
            queue(&t, &given);
            let pulled = pull_all(&mut client);
            let web = &file(&pulled, "ngfwsecuritypolicyrules")[1];
            assert_eq!(web["app_def_ids"], json!(["a1", "dns"]));
            assert_eq!(
                web["source_prefix_ids"],
                json!(["dmz", "ngfwsecuritypolicyglobalprefixes/offices"])
            );
            let warned = pulled
                .tenant_warnings
                .iter()
                .filter(|w| w.contains("tenant sdwan/appdefs"))
                .collect::<Vec<_>>();
            assert_eq!(warned.len(), 1, "{:?}", pulled.tenant_warnings);
            assert!(warned[0].starts_with("warning: 1 name(s) of tenant sdwan/appdefs are held"));
            assert!(!warned[0].contains("ssl"), "{}", warned[0]);
        }

        /// A tenant that does not serve the application definitions still
        /// exports its rules, with ids where the names would be, and a
        /// server error on that listing fails the export like any other.
        #[test]
        fn rules_are_exported_with_ids_when_the_catalog_is_not_served() {
            let (mut client, t) = tenant();
            let given = security();
            let listing = |items: &[Value]| {
                json!({"count": (items.len() as u64), "items": (Value::Array(items.to_vec()))})
                    .to_string()
            };
            let queue_with = |t: &FakeTransport, status: u16, times: usize| {
                for c in crate::sdwan::SDWAN.collections {
                    let mine: Vec<&Vec<Value>> = given
                        .iter()
                        .filter(|(n, _)| *n == c.name)
                        .map(|(_, items)| items)
                        .collect();
                    match (c.name, mine.as_slice()) {
                        ("appdefs", _) => (0..times).for_each(|_| {
                            t.respond_api("sdwan", status, "no");
                        }),
                        (_, []) if c.within.is_none() => {
                            t.respond_api("sdwan", 200, &listing(&[]));
                        }
                        (_, all) => all.iter().for_each(|items| {
                            t.respond_api("sdwan", 200, &listing(items));
                        }),
                    }
                }
            };
            queue_with(&t, 403, 1);
            let pulled = pull_all(&mut client);
            let web = &file(&pulled, "ngfwsecuritypolicyrules")[1];
            assert_eq!(web["app_def_ids"], json!(["a1", "a2"]));
            assert_eq!(web["source_zone_ids"], json!(["lan"]));
            let entry = pulled.manifest.tenant_entry("sdwan").unwrap();
            assert!(entry.unavailable.is_empty(), "{:?}", entry.unavailable);
            assert!(
                pulled.tenant_warnings.iter().any(|w| w.contains(
                    "The objects of tenant sdwan/appdefs are named by their ids in this snapshot"
                )),
                "{:?}",
                pulled.tenant_warnings
            );

            // An answer that is not the whole catalog is no catalog.
            let (mut client, t) = tenant();
            for c in crate::sdwan::SDWAN.collections {
                let mine: Vec<&Vec<Value>> = given
                    .iter()
                    .filter(|(n, _)| *n == c.name)
                    .map(|(_, items)| items)
                    .collect();
                match (c.name, mine.as_slice()) {
                    ("appdefs", _) => {
                        let cut =
                            r#"{"count": 4717, "items": [{"id": "a1", "display_name": "ssl"}]}"#;
                        t.respond_api("sdwan", 200, cut);
                    }
                    (_, []) if c.within.is_none() => {
                        t.respond_api("sdwan", 200, &listing(&[]));
                    }
                    (_, all) => all.iter().for_each(|items| {
                        t.respond_api("sdwan", 200, &listing(items));
                    }),
                }
            }
            let pulled = pull_all(&mut client);
            let web = &file(&pulled, "ngfwsecuritypolicyrules")[1];
            assert_eq!(web["app_def_ids"], json!(["a1", "a2"]));
            assert!(pulled
                .tenant_warnings
                .iter()
                .any(|w| w.contains("says 4717") && w.contains("named by their ids")));

            let (mut client, t) = tenant();
            queue_with(&t, 500, 4);
            let failed = pull(
                &mut client,
                "0",
                &[],
                &DEFAULT,
                Purpose::Export { previous: None },
            );
            let err = failed.err().expect("a server error fails the export");
            assert!(format!("{err:#}").contains("HTTP 500"), "{err:#}");
        }

        /// When the sets of a family are not served, its rules are recorded
        /// as unavailable without a request. A snapshot that holds those
        /// rules stops the export.
        #[test]
        fn the_rules_of_a_family_that_is_not_served_are_unavailable_without_a_request() {
            let queue_without_nat_sets = |t: &FakeTransport| {
                for c in crate::sdwan::SDWAN.collections {
                    match (c.name, c.within) {
                        ("natpolicysets", _) => {
                            t.respond_api("sdwan", 404, "");
                        }
                        ("natpolicyset-order", _) | (_, Some(_)) => {}
                        _ => {
                            t.respond_api("sdwan", 200, r#"{"count": 0, "items": []}"#);
                        }
                    }
                }
            };
            let (mut client, t) = tenant();
            queue_without_nat_sets(&t);
            let first = pull_all(&mut client);
            let entry = first.manifest.tenant_entry("sdwan").unwrap();
            assert_eq!(
                entry.unavailable,
                ["natpolicysets", "natpolicyrules", "natpolicyset-order"]
            );
            assert!(rule_requests(&t).is_empty());
            let sets = t.api_requests("sdwan");
            let sets = sets.iter().filter(|r| r.url.ends_with("/natpolicysets"));
            assert_eq!(sets.count(), 1, "the order of the sets is not asked for");
            assert!(first.files.iter().all(|(_, c, _)| *c != "natpolicyrules"));
            assert!(file(&first, "networkpolicyrules").is_empty());

            // A snapshot that held the rules of that family.
            let mut previous = first.manifest.clone();
            for entry in previous.tenant.iter_mut().flatten() {
                entry.unavailable.retain(|c| c != "natpolicyrules");
            }
            let (mut client, t) = tenant();
            queue_without_nat_sets(&t);
            let failed = pull(
                &mut client,
                "0",
                &[],
                &DEFAULT,
                Purpose::Export {
                    previous: Some(&previous),
                },
            );
            let err = failed.err().expect("the export stops");
            let text = format!("{err:#}");
            assert!(
                text.contains("holds the tenant-level sdwan/natpolicyrules config")
                    && text.contains("does not serve natpolicysets"),
                "{text}"
            );
        }
    }

    mod audit {
        use super::*;
        use crate::sim::{Home, Sim};

        /// A custom snippet that an export limited with `--folder` read
        /// because it was attached to the named folder, and that the tenant
        /// still has after it was detached, must not vanish from `--out`
        /// without a word: an export never narrows a snapshot.
        #[test]
        fn audit_a_folder_export_does_not_drop_a_snippet_that_was_only_detached() {
            let sim = Sim::new(&[("All", ""), ("Mid", "All"), ("Side", "All")]);
            sim.add_snippet("snip");
            sim.attach("Mid", "snip");
            sim.seed("tags", Home::snippet("snip"), &json!({"name": "in-snip"}));
            let base = scratch("audit-detached-snippet");
            let out = base.join("snap");
            let only = vec!["Mid".to_string()];
            export(&mut sim.client(), "tsg", &out, &only).unwrap();
            let held = |out: &Path| {
                let m = snapshot::read_manifest(out).unwrap();
                m.snippets
                    .as_ref()
                    .is_some_and(|s| s.entry("snip").is_some())
            };
            assert!(held(&out), "the first export holds the snippet");

            sim.detach("Mid", "snip");
            let result = export(&mut sim.client(), "tsg", &out, &only);

            assert!(
                result.is_err() || held(&out),
                "the snippet `snip` is still in the tenant, and the re-export dropped it \
                 from --out without an error"
            );
        }

        /// A re-export of every folder names each folder it drops from
        /// `--out` in a warning. A snippet directory it drops (the tenant no
        /// longer has the custom snippet) goes without one.
        #[test]
        fn audit_a_re_export_warns_about_a_snippet_directory_it_drops() {
            let before = Sim::new(&[("All", ""), ("Mid", "All")]);
            before.add_snippet("snip");
            before.seed("tags", Home::snippet("snip"), &json!({"name": "in-snip"}));
            let base = scratch("audit-dropped-snippet");
            let out = base.join("snap");
            export(&mut before.client(), "tsg", &out, &[]).unwrap();
            let previous = snapshot::read_manifest(&out).unwrap();
            assert!(previous.snippets.as_ref().unwrap().entry("snip").is_some());

            let after = Sim::new(&[("All", ""), ("Mid", "All")]);
            let pulled = pull(
                &mut after.client(),
                "tsg",
                &[],
                &DEFAULT,
                Purpose::Export {
                    previous: Some(&previous),
                },
            )
            .unwrap();

            assert!(
                pulled.warnings.iter().any(|w| w.contains("snip")),
                "{:?}",
                pulled.warnings
            );
        }

        #[test]
        fn a_detached_snippet_stops_a_folder_export_and_names_it() {
            let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
            sim.add_snippet("snip");
            sim.attach("Mid", "snip");
            sim.seed("tags", Home::snippet("snip"), &json!({"name": "in-snip"}));
            let base = scratch("detached-snippet-refused");
            let out = base.join("snap");
            let only = vec!["Mid".to_string()];
            export(&mut sim.client(), "tsg", &out, &only).unwrap();
            sim.detach("Mid", "snip");
            let err = export(&mut sim.client(), "tsg", &out, &only).unwrap_err();
            let text = format!("{err:#}");
            assert!(text.contains("snippet(s) `snip`"), "{text}");
            assert!(
                text.contains("the previous snapshot is unchanged"),
                "{text}"
            );
            assert!(out.join("snippets").join("snip").is_dir());
        }
    }
    /// Review of the audit fix pass (2026-12-17).
    mod fix34_export {
        use super::*;

        /// `drop_device_items` leaves out every item that has a `device`
        /// key, whatever its value. The SCM schemas give an object exactly
        /// one of `folder`, `snippet`, and `device`; an item that carries
        /// `device: null` or `device: ""` next to its `folder` names no
        /// device and holds no serial number, yet it is dropped from the
        /// snapshot, the `IdMap`, and the import's view of the tenant, with
        /// a warning that it was scoped to a device. No live listing was
        /// seen with such a value, so this is a guard: the check should be
        /// that `device` holds a non-empty string.
        #[test]
        fn fix34_an_item_whose_device_key_is_null_or_empty_is_kept() {
            let items = [
                json!({"id": "id-1", "name": "web-01", "folder": "Shared", "device": null}),
                json!({"id": "id-2", "name": "web-02", "folder": "Shared", "device": ""}),
            ];
            let pulled = pull(
                &mut client_listing(&items),
                "0",
                &[],
                &DEFAULT,
                Purpose::Export { previous: None },
            )
            .unwrap();
            let tags = pulled
                .files
                .iter()
                .find(|(dir, c, _)| dir == "Shared" && *c == "tags")
                .map(|(_, _, items)| items.len())
                .unwrap_or(0);
            assert_eq!(
                tags, 2,
                "objects with a null or empty `device` were left out as device-scoped: {:?}",
                pulled.warnings
            );
        }
    }

    /// Mutation review of item 45: the tenant-level APIs a pull is limited
    /// to (`ScmClient::with_compared_apis`).
    mod rev45_mut {
        use super::item_27::tenant;
        use super::*;

        fn import_pull(client: &mut ScmClient) -> Pulled {
            pull(client, "0", &[], &DEFAULT, Purpose::Import).unwrap()
        }

        fn apis(pulled: &Pulled) -> Vec<&str> {
            let entries = pulled.manifest.tenant.iter().flatten();
            entries.map(|e| e.api.as_str()).collect()
        }

        fn held(names: &[&str]) -> Vec<String> {
            names.iter().map(|n| n.to_string()).collect()
        }

        /// The folder and snippet definitions are in the setup API, so it
        /// is read also when the other side's `tenant` list lacks it (a
        /// snapshot from before item 20) or is empty.
        #[test]
        fn rev45_mut_the_setup_api_is_read_whatever_the_other_side_holds() {
            for (names, expected) in [
                (held(&[]), vec!["setup"]),
                (held(&["airs"]), vec!["airs", "setup"]),
            ] {
                let (client, t) = tenant(None);
                let mut client = client.with_compared_apis(names.clone());
                let pulled = import_pull(&mut client);
                assert_eq!(apis(&pulled), expected, "{names:?}");
                let setup: Vec<String> = t.setup_requests().into_iter().map(|r| r.url).collect();
                for listing in ["/config/setup/v1/labels", "/config/setup/v1/snippets"] {
                    assert!(
                        setup.iter().any(|url| url.contains(listing)),
                        "{names:?}: {listing} was not read: {setup:?}"
                    );
                }
                let entry = pulled.manifest.tenant_entry("setup").unwrap();
                assert!(entry.unavailable.is_empty(), "{names:?}");
                assert_eq!(
                    t.tenant_requests().is_empty(),
                    !names.contains(&"airs".to_string()),
                    "{names:?}"
                );
                for api in scope::TENANT_APIS {
                    if !expected.contains(&api.name) {
                        assert!(
                            t.api_requests(api.name).is_empty(),
                            "{} was asked",
                            api.name
                        );
                    }
                }
            }
        }

        /// An API the other side does not hold gets no entry and no
        /// warning, also when the subscription does not list it. One the
        /// other side holds is still left to the subscription.
        #[test]
        fn rev45_mut_a_product_the_other_side_lacks_gets_no_entry_also_when_it_is_unlicensed() {
            let subscription = r#"[{"app_id": "dlp"}]"#;
            let (client, t) = tenant(None);
            t.respond_subscription(200, subscription);
            let mut client = client.with_compared_apis(held(&["setup", "dlp"]));
            let pulled = import_pull(&mut client);
            assert_eq!(apis(&pulled), ["setup", "dlp"]);
            assert!(
                !pulled
                    .tenant_warnings
                    .iter()
                    .any(|w| w.contains("is not asked")),
                "{:?}",
                pulled.tenant_warnings
            );
            assert!(!t.api_requests("dlp").is_empty(), "DLP was not asked");
            assert!(t.tenant_requests().is_empty(), "AIRS was asked");

            let (client, t) = tenant(None);
            t.respond_subscription(200, subscription);
            let mut client = client.with_compared_apis(held(&["airs", "setup", "dlp"]));
            let pulled = import_pull(&mut client);
            assert_eq!(apis(&pulled), ["airs", "setup", "dlp"]);
            let airs = pulled.manifest.tenant_entry("airs").unwrap();
            assert_eq!(airs.unavailable, airs.collections);
            assert!(t.tenant_requests().is_empty(), "AIRS was asked");
            let warnings: Vec<&String> = pulled
                .tenant_warnings
                .iter()
                .filter(|w| w.contains("is not asked"))
                .collect();
            assert_eq!(warnings.len(), 1, "{warnings:?}");
            assert!(warnings[0].contains("(airs) is not asked"), "{warnings:?}");
        }
    }

    /// Mutation review of item 72.
    mod rev72_mut {
        use super::item_27::tenant;
        use super::*;
        use crate::scope::fixtures;

        /// The order of a policy is made from the listing of the policy. A
        /// policy the tenant refuses is not asked for a second time, and
        /// its order is recorded as not available with it.
        #[test]
        fn rev72_mut_the_order_of_a_refused_policy_is_not_asked_for() {
            let out = scratch("rev72-mut-order");
            let (mut client, t) = tenant(None);
            let listed = fixtures::listings();
            for (api, c, body) in listed.into_iter().filter(|f| f.0 == "browser") {
                match *c {
                    "security-policy" => t.respond_api(api, 403, "no"),
                    _ => t.respond_api(api, 200, body),
                };
            }
            super::super::export(&mut client, "0", &out, &[]).unwrap();
            let manifest = snapshot::read_manifest(&out).unwrap();
            assert_eq!(
                manifest.tenant_entry("browser").unwrap().unavailable,
                ["security-policy", "security-policy-order"]
            );
            let asked = t
                .api_requests("browser")
                .iter()
                .filter(|r| r.url.contains("/policy/security"))
                .count();
            assert_eq!(asked, 1);
        }
    }

    /// Review of item 76: collections a tenant may not serve at all.
    mod rev76 {
        use super::*;

        const NOT_FOUND: &str = r#"{"statusCode": 404, "error": "Not Found"}"#;
        const UNSERVED: [&str; 2] = ["ha-interface-profiles", "steering-rules"];

        /// Empty answers for the standard collections of one folder.
        fn standard() -> Vec<(u16, String)> {
            EXPORT_PATHS.iter().map(|_| page(Vec::new())).collect()
        }

        /// Queues the answers of the shaped collections of one folder:
        /// what `special` gives, or an empty answer.
        fn shaped(
            t: &FakeTransport,
            folder: &str,
            special: &dyn Fn(&Collection) -> Option<(u16, String)>,
        ) {
            for c in client::SHAPED_PATHS.iter().filter(|c| c.serves(folder)) {
                let (status, body) = special(c).unwrap_or_else(|| (200, client::answer_of(c, &[])));
                // A collection the tenant does not serve is asked about
                // and never listed.
                match status {
                    404 => t.does_not_serve(c.name),
                    _ => t.respond_shaped_for(c.name, status, &body),
                };
            }
        }

        fn not_served(c: &Collection) -> Option<(u16, String)> {
            UNSERVED
                .contains(&c.name)
                .then(|| (404, NOT_FOUND.to_string()))
        }

        fn asked_for(t: &FakeTransport, name: &str) -> usize {
            let path = client::collection_named(name).unwrap().1.path;
            t.shaped_requests()
                .iter()
                .filter(|r| r.url.contains(&format!("{path}?")))
                .count()
        }

        /// A tenant that does not serve two collections: the export works,
        /// every folder records both as not available, each was asked
        /// about twice and never listed, and the collections next to them
        /// are read for every folder.
        #[test]
        fn rev76_mut_an_unserved_collection_is_recorded_for_every_folder_and_asked_once() {
            let out = scratch("rev76-mut-unserved");
            let listing = listing_with_snippets(&[("Top", "", &[]), ("Branch", "Top", &[])]);
            let mut all = standard();
            all.extend(standard());
            let (mut client, t) = client_for(&listing, all);
            shaped(&t, "Top", &not_served);
            export(&mut client, "0", &out, &[]).unwrap();
            let manifest = snapshot::read_manifest(&out).unwrap();
            assert_eq!(manifest.folders.len(), 2);
            for folder in &manifest.folders {
                assert_eq!(folder.unavailable, UNSERVED, "{}", folder.name);
            }
            assert!(manifest.skipped_folders.is_empty());
            for name in UNSERVED {
                assert_eq!(asked_for(&t, name), 0, "{name}");
            }
            assert_eq!(t.service_requests().len(), 4);
            assert_eq!(asked_for(&t, "ha-templates"), 2);
            // A second export of the same tenant into the same directory
            // is no narrowing.
            let mut all = standard();
            all.extend(standard());
            let (mut client, t) = client_for(&listing, all);
            shaped(&t, "Top", &not_served);
            export(&mut client, "0", &out, &[]).unwrap();
        }

        /// A collection the snapshot in `--out` holds for a folder may not
        /// turn into one the tenant does not serve: the export stops and
        /// the snapshot stays as it was.
        #[test]
        fn rev76_mut_a_held_collection_that_answers_404_stops_the_export() {
            let out = scratch("rev76-mut-held");
            let listing = listing_with_snippets(&[("Top", "", &[])]);
            let steering = client::collection_named("steering-rules").unwrap().1;
            let held = |c: &Collection| {
                let item = json!({"id": "11111111-1111-4111-8111-111111111111",
                                  "name": "st", "folder": "Top"});
                (c.name == steering.name).then(|| (200, client::answer_of(c, &[item])))
            };
            let (mut client, t) = client_for(&listing, standard());
            shaped(&t, "Top", &held);
            export(&mut client, "0", &out, &[]).unwrap();
            let before = tree_of(&out);
            assert!(before.iter().any(|(f, _)| f == "Top/steering-rules.yaml"));
            let (mut client, t) = client_for(&listing, standard());
            shaped(&t, "Top", &not_served);
            let err = export(&mut client, "0", &out, &[]).unwrap_err();
            let text = format!("{err:#}");
            assert!(
                text.contains("the snapshot in --out holds Top/")
                    && text.contains("the previous snapshot is unchanged"),
                "{text}"
            );
            assert_eq!(tree_of(&out), before);
        }

        /// The same for a snippet, which reads as holding none of a
        /// collection the tenant does not serve.
        #[test]
        fn item76_a_snippet_file_of_a_collection_the_tenant_stopped_serving_stops_the_export() {
            let out = scratch("item76-snippet-held");
            let listing = listing_with_snippets(&[("Top", "", &["s"])]);
            let tenant = || {
                let mut all = standard();
                all.extend(snippet_pages(vec![page(Vec::new())]));
                client_for(&listing, all)
            };
            let (mut client, t) = tenant();
            let rule = json!({"id": "11111111-1111-4111-8111-111111111111",
                              "name": "st", "snippet": "s"});
            t.respond_snippet("steering-rules", 200, &page(vec![rule]).1);
            export(&mut client, "0", &out, &[]).unwrap();
            let before = tree_of(&out);
            let (mut client, t) = tenant();
            t.does_not_serve("steering-rules");
            let err = export(&mut client, "0", &out, &[]).unwrap_err();
            let text = format!("{err:#}");
            // The folder that held the collection stops the export first;
            // an export of snippets alone is stopped for the snippet's file.
            assert!(
                text.contains("the previous snapshot is unchanged"),
                "{text}"
            );
            assert_eq!(tree_of(&out), before);
        }

        /// The objects of a snippet have no such protection. The snapshot
        /// in `--out` holds a steering rule of the snippet, and the next
        /// export gets an HTTP 404 for that listing: the export goes on
        /// with an empty listing, with no warning, and the rule is gone
        /// from the snapshot.
        #[test]
        fn rev76_bug_a_404_for_a_snippet_listing_drops_what_the_snapshot_holds_of_it() {
            let out = scratch("rev76-bug-snippet-held");
            let listing = listing_with_snippets(&[("Top", "", &["s"])]);
            let tenant = || {
                let mut all = standard();
                all.extend(snippet_pages(vec![page(Vec::new())]));
                client_for(&listing, all)
            };
            let (mut client, t) = tenant();
            let rule = json!({"id": "11111111-1111-4111-8111-111111111111",
                              "name": "st", "snippet": "s"});
            t.respond_snippet("steering-rules", 200, &page(vec![rule]).1);
            export(&mut client, "0", &out, &[]).unwrap();
            let before = tree_of(&out);
            assert!(before
                .iter()
                .any(|(f, _)| f == "snippets/s/steering-rules.yaml"));
            let (mut client, t) = tenant();
            t.respond_snippet("steering-rules", 404, NOT_FOUND);
            let again = export(&mut client, "0", &out, &[]);
            let after = tree_of(&out);
            assert!(
                again.is_err() && after == before,
                "the export answered {again:?} and the snapshot {} the rule of the snippet",
                match after
                    .iter()
                    .any(|(f, _)| f == "snippets/s/steering-rules.yaml")
                {
                    true => "still holds",
                    false => "lost",
                }
            );
        }
    }
}

/// Security review of the fix pass of 2026-12-17 (fix34-sec). Each test
/// fails as long as the finding it names stands.
#[cfg(test)]
mod fix34sec {
    use super::*;
    use crate::scratch::Scratch;

    /// Every snapshot read of `diff` checks the directories below the
    /// root with `snapshot::real_dir`, but the export's check of a
    /// refused parent reads the previous snapshot in `--out` with
    /// `read_collection_if_present(held_in.join(dir), ..)`, which follows
    /// a linked `tenant` or `tenant/<api>` directory. The file behind the
    /// link then decides whether the export stops.
    #[cfg(unix)]
    #[test]
    fn fix34sec_the_refused_parent_check_does_not_read_through_a_linked_directory() {
        let base = Scratch::new("fix34sec-linked-tenant-dir");
        let elsewhere = base.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(
            elsewhere.join("natpolicyrules.yaml"),
            "- name: r\n  policyset: other\n",
        )
        .unwrap();
        let out = base.join("out");
        std::fs::create_dir_all(out.join("tenant")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, out.join("tenant/sdwan")).unwrap();
        let refused = [RefusedParents {
            dir: "tenant/sdwan".to_string(),
            collection: "natpolicyrules",
            key: "policyset",
            parents: vec!["gone".to_string()],
        }];
        let got = ensure_no_parent_dropped(&out, &refused);
        let text = match &got {
            Ok(()) => String::new(),
            Err(e) => format!("{e:#}"),
        };
        assert!(
            text.contains("symbolic link"),
            "the check read the previous snapshot through a linked directory: {got:?}"
        );
    }
}

#[cfg(test)]
mod rev53_mut {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;
    use crate::json::json;

    const ID: &str = "11111111-2222-3333-4444-555555555555";
    const HASH: &str = "$5$salt$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn client(t: &FakeTransport) -> ScmClient {
        ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
    }

    /// An object the listing shows without the key, one without a UUID
    /// id, and a collection without such keys cost no request and stay as
    /// listed.
    #[test]
    fn rev53_mut_only_a_masked_object_with_a_uuid_is_read_by_id() {
        let (_, users) = client::collection_named("local-users").unwrap();
        let (_, tags) = client::collection_named("tags").unwrap();
        let listed = vec![
            json!({"id": ID, "name": "no-password"}),
            json!({"id": "not-a-uuid", "name": "odd-id", "password": "********"}),
            json!({"name": "no-id", "password": "********"}),
        ];
        let t = FakeTransport::default();
        let mut items = listed.clone();
        let mut read = SecretsById::new();
        read_secrets_by_id(&mut client(&t), users, &mut items, &mut read).unwrap();
        assert_eq!(items, listed);
        assert!(t.all_requests().is_empty(), "{:?}", t.all_requests());
        let mut items = vec![json!({"id": ID, "name": "t", "password": "x"})];
        read_secrets_by_id(&mut client(&t), tags, &mut items, &mut read).unwrap();
        assert!(t.all_requests().is_empty() && read.is_empty());
    }

    /// The answer by id replaces the mask, one answer serves every
    /// listing of the object, and a `null` in the answer leaves the mask.
    #[test]
    fn rev53_mut_one_read_by_id_serves_every_listing_of_an_object() {
        let (_, users) = client::collection_named("local-users").unwrap();
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900)).respond(
            200,
            &json!({"id": ID, "name": "u", "password": HASH}).to_string(),
        );
        let mut c = client(&t);
        let mut read = SecretsById::new();
        for _ in 0..2 {
            let mut items = vec![json!({"id": ID, "name": "u", "password": "********"})];
            read_secrets_by_id(&mut c, users, &mut items, &mut read).unwrap();
            assert_eq!(items[0]["password"], HASH);
        }
        assert_eq!(t.requests().len(), 2, "{:?}", t.requests());

        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900)).respond(
            200,
            &json!({"id": ID, "name": "u", "password": null}).to_string(),
        );
        let mut items = vec![json!({"id": ID, "name": "u", "password": "********"})];
        read_secrets_by_id(&mut client(&t), users, &mut items, &mut SecretsById::new()).unwrap();
        assert_eq!(items[0]["password"], "********");
    }
}

/// Bug review of item 54 (certificates with private keys).
#[cfg(test)]
mod rev54_bugs {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;
    use crate::json::json;

    const ID: &str = "11111111-2222-3333-4444-555555555555";
    const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";

    /// A service account that may read and not export (HTTP 403), or a
    /// certificate that went away after it was listed (HTTP 404), leaves
    /// that certificate without its key, with the warning. It does not end
    /// the whole export: until this change an export needed no more than
    /// read access, and there is no flag that leaves the keys out.
    #[test]
    fn rev54_bug_a_key_export_that_is_refused_with_403_or_404_does_not_end_the_export() {
        let (_, certs) = client::collection_named("certificates").unwrap();
        for status in [403, 404] {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900)).respond(
                status,
                r#"{"_errors":[{"code":"E","message":"refused"}],"_request_id":"x"}"#,
            );
            let mut client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
            let mut keys = KeysRead::new(false).unwrap();
            let mut items = vec![json!({"id": ID, "name": "c", "public_key": PEM})];
            let result = keys.read(&mut client, certs, &mut items, &|_| false);
            assert!(result.is_ok(), "HTTP {status}: {result:?}");
            assert!(items[0].get("private_key").is_none());
            assert_eq!(keys.warnings().len(), 1, "HTTP {status}");
        }
    }
}

/// Review of item 69 (every import pull reads the key state).
#[cfg(test)]
mod rev69 {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;
    use crate::json::json;

    const ID: &str = "11111111-2222-3333-4444-555555555555";
    const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";

    /// A key export the API refuses (a service account that may only
    /// read, a key that may not be exported) says nothing about whether
    /// the certificate has a key. The tenant side of an import marks such
    /// a certificate as one without a key all the same, and since item 69
    /// every write that needs the key of a certificate so marked is left
    /// out, for every snapshot.
    #[test]
    fn rev69_a_refused_key_export_does_not_mark_the_certificate_as_keyless() {
        let (_, certs) = client::collection_named("certificates").unwrap();
        for status in [400, 403] {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900)).respond(
                status,
                r#"{"_errors":[{"code":"E","message":"refused"}],"_request_id":"x"}"#,
            );
            let mut client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
            let mut keys = KeysRead::new(true).unwrap();
            let mut items = vec![json!({"id": ID, "name": "c", "public_key": PEM})];
            keys.read(&mut client, certs, &mut items, &|_| false)
                .unwrap();
            assert!(
                items[0].get("private_key").is_none(),
                "HTTP {status}: {}",
                items[0]
            );
        }
    }
}

// Goes at the end of src/export.rs, as a new top-level module after `mod rev53_mut`.
#[cfg(test)]
mod rev54_mut {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;
    use crate::json::json;

    const ID: &str = "11111111-2222-3333-4444-555555555555";
    const ID2: &str = "11111111-2222-3333-4444-666666666666";
    const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
    const OLD_KEY: &str =
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nOLD\n-----END ENCRYPTED PRIVATE KEY-----";
    const NEW_KEY: &str =
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nNEW\n-----END ENCRYPTED PRIVATE KEY-----";
    const OLD_PASS: &str = "scmk1-000000000000000000000000";
    const NEW_PASS: &str = "scmk1-111111111111111111111111";

    fn client(t: &FakeTransport) -> ScmClient {
        ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
    }

    fn certs() -> &'static Collection {
        client::collection_named("certificates").unwrap().1
    }

    /// An object without an id or with an id that is no UUID, and a
    /// collection without keys, cost no request and stay as listed.
    #[test]
    fn rev54_mut_only_an_object_with_a_uuid_is_asked_for_its_key() {
        let listed = vec![
            json!({"id": "not-a-uuid", "name": "odd-id", "public_key": PEM}),
            json!({"name": "no-id", "public_key": PEM}),
        ];
        let t = FakeTransport::default();
        let mut keys = KeysRead::new(false).unwrap();
        let mut items = listed.clone();
        keys.read(&mut client(&t), certs(), &mut items, &|_| false)
            .unwrap();
        assert_eq!(items, listed);
        let (_, tags) = client::collection_named("tags").unwrap();
        let mut items = vec![json!({"id": ID, "name": "t"})];
        keys.read(&mut client(&t), tags, &mut items, &|_| false)
            .unwrap();
        assert_eq!(items, [json!({"id": ID, "name": "t"})]);
        assert!(t.all_requests().is_empty(), "{:?}", t.all_requests());
        assert!(keys.warnings().is_empty());
    }

    /// An export the API refuses with HTTP 400 leaves the object as
    /// listed, is not asked again, and is counted once per object in one
    /// warning. Any other failure ends the read.
    #[test]
    fn rev54_mut_a_refused_key_export_is_counted_and_another_failure_is_an_error() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(
                400,
                r#"{"_errors": [{"code": "API_I00013", "message": "not exportable"}]}"#,
            )
            .respond(
                400,
                r#"{"_errors": [{"code": "API_I00013", "message": "not exportable"}]}"#,
            );
        let mut c = client(&t);
        let mut keys = KeysRead::new(false).unwrap();
        let listed = vec![json!({"id": ID, "name": "a", "public_key": PEM})];
        for _ in 0..2 {
            let mut items = listed.clone();
            keys.read(&mut c, certs(), &mut items, &|_| false).unwrap();
            assert_eq!(items, listed);
        }
        assert_eq!(t.requests().len(), 2, "{:?}", t.requests());
        assert_eq!(
            keys.warnings(),
            [
                "warning: the API refused to export 1 object(s) of certificates; each is in this \
              snapshot without its private key"
            ]
        );
        let mut items = vec![json!({"id": ID2, "name": "b", "public_key": PEM})];
        keys.read(&mut c, certs(), &mut items, &|_| false).unwrap();
        assert_eq!(keys.warnings().len(), 1);
        assert!(keys.warnings()[0].contains("export 2 object(s) of certificates"));

        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(500, r#"{"_errors": [{"code": "E", "message": "no"}]}"#);
        let mut keys = KeysRead::new(false).unwrap();
        let mut items = listed.clone();
        let e = keys
            .read(&mut client(&t), certs(), &mut items, &|_| false)
            .unwrap_err();
        assert!(
            format!("{e:#}").contains("export the key of one object of certificates"),
            "{e:#}"
        );
        assert!(keys.warnings().is_empty());
    }

    fn cert(name: &str, key: &str, pass: &str) -> Value {
        json!({"name": name, "folder": "All", "public_key": PEM,
               "private_key": key, "passphrase": pass})
    }

    /// The certificates file of folder `All` after `reuse_keys` ran with a
    /// previous snapshot that holds `before`.
    fn reused(case: &str, before: &[Value], now: Vec<Value>) -> Vec<Value> {
        let base = crate::scratch::Scratch::new(&format!("rev54-mut-reuse-{case}"));
        snapshot::write_collection(&base.join("All"), "certificates", before).unwrap();
        let mut files = vec![("All".to_string(), "certificates", now)];
        reuse_keys(&base, &mut files);
        files.remove(0).2
    }

    /// The key and passphrase of the previous snapshot are kept only for
    /// the certificate of the same name, folder, snippet, and PEM text,
    /// and only when what the previous snapshot holds is a key block with
    /// a passphrase of scmuggler.
    #[test]
    fn rev54_mut_a_key_is_reused_only_for_the_same_certificate_and_a_sound_pair() {
        let new = || cert("a", NEW_KEY, NEW_PASS);
        let old = cert("a", OLD_KEY, OLD_PASS);
        let same = reused("same", std::slice::from_ref(&old), vec![new()]);
        assert_eq!(same, std::slice::from_ref(&old));

        let with = |key: &str, value: Value| {
            let mut changed = old.clone();
            changed
                .as_object_mut()
                .unwrap()
                .insert(key.to_string(), value);
            changed
        };
        let others = [
            ("name", with("name", json!("b"))),
            ("folder", with("folder", json!("Mid"))),
            ("snippet", with("snippet", json!("s"))),
            ("pem", with("public_key", json!(PEM.replace('A', "C")))),
            ("key", with("private_key", json!("typed by hand"))),
            ("pass", with("passphrase", json!("typed by hand"))),
        ];
        for (case, before) in others {
            assert_eq!(reused(case, &[before], vec![new()]), [new()], "{case}");
        }
    }

    /// A certificate that now has no key gets none from the previous
    /// snapshot, also when another certificate of the file has one.
    #[test]
    fn rev54_mut_a_certificate_without_a_key_gets_none_from_the_previous_snapshot() {
        let bare = json!({"name": "a", "folder": "All", "public_key": PEM});
        let before = [cert("a", OLD_KEY, OLD_PASS), cert("z", OLD_KEY, OLD_PASS)];
        let after = reused(
            "bare",
            &before,
            vec![bare.clone(), cert("z", NEW_KEY, NEW_PASS)],
        );
        assert_eq!(after, [bare, cert("z", OLD_KEY, OLD_PASS)]);
    }

    /// The settings a folder holds as its own lose the `snippet` key the
    /// API lists them with; a copy of the snippet's settings keeps it.
    #[test]
    fn the_own_settings_of_a_folder_are_no_copy_of_a_snippet() {
        let attached = ["default".to_string()];
        let mut own = json!({"folder": "Mid", "snippet": "default", "ssl_decrypt": {}});
        snapshot::own_settings(&mut own, "Mid", &[]);
        assert_eq!(own, json!({"folder": "Mid", "ssl_decrypt": {}}));
        let mut inherited = json!({"folder": "All", "snippet": "default", "ssl_decrypt": {}});
        let before = inherited.clone();
        snapshot::own_settings(&mut inherited, "Mid", &[]);
        assert_eq!(inherited, before);
        let mut of_snippet = json!({"folder": "All", "snippet": "default", "ssl_decrypt": {}});
        snapshot::own_settings(&mut of_snippet, "All", &attached);
        assert_eq!(of_snippet, before);
        let mut plain = json!({"folder": "Mid", "ssl_decrypt": {}});
        snapshot::own_settings(&mut plain, "Mid", &attached);
        assert_eq!(plain, json!({"folder": "Mid", "ssl_decrypt": {}}));
    }
}
