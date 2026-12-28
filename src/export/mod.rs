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
