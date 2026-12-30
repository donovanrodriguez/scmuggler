use super::{owned_snippet_dirs, owned_tenant_dirs};
use crate::error::{bail, Context, Result};
use crate::snapshot::{self, Manifest};
use crate::text;
use std::path::{Path, PathBuf};

/// The directory a snapshot is written into before it takes the place of
/// `--out`. Dropping it removes the directory and every parent directory of
/// `--out` that `create` had to make, unless `keep` was set after the swap,
/// so a failed export leaves nothing behind.
pub(super) struct Staging {
    pub(super) path: PathBuf,
    made: bool,
    /// Parent directories that did not exist before, deepest first.
    parents: Vec<PathBuf>,
    pub(super) keep: bool,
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
    /// created for the owner only, because `out` may be private; its entries
    /// are moved into `out` in `replace_dir`.
    pub(super) fn create(out: &Path) -> Result<Staging> {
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
pub(super) fn make_staging_dir(path: &Path, private: bool) -> std::io::Result<()> {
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
pub(super) fn resolve_out(out: &Path) -> Result<PathBuf> {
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

/// Paths under `out` that the snapshot described by `previous` owns and the
/// new snapshot replaces: the manifest files, the folder directories the
/// manifest lists, the snippet directories it lists under `snippets/`, and
/// the API directories it lists under `tenant/`. Every other entry is kept
/// where it is. The `snippets` and `tenant` directories themselves are
/// shared, so their entries are judged one by one. A listed name counts as
/// owned only when the entry is a real directory, so a file or symbolic link
/// with that name is kept. Without a previous snapshot nothing is owned.
/// Fails if the new snapshot in `staging` has an entry with the name of a
/// kept one, because replacing it would delete something the old snapshot
/// never wrote.
pub(super) fn owned_entries(
    out: &Path,
    previous: Option<&Manifest>,
    staging: &Path,
) -> Result<Vec<PathBuf>> {
    let read = || format!("read {}", out.display());
    let mut owned_paths = Vec::new();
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
        let owned = previous.is_some_and(|previous| owns(previous, &path, is_dir));
        if owned {
            owned_paths.push(path);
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
    }
    owned_paths.sort();
    Ok(owned_paths)
}

/// The snapshot files in `out` are replaced, so it must be absent, empty, or
/// a snapshot. A snapshot is a directory whose `manifest.yaml` (or
/// `manifest.json` from before item 5) parses as a scmuggler manifest; a file
/// that merely has that name is not enough. Returns the manifest of the
/// snapshot that is there, if any. A snapshot of another tenant (a different
/// `tsg_id`) is refused, because folder names such as `All` and `Shared` are
/// the same in every tenant and the export would replace that tenant's
/// directories.
pub(super) fn ensure_replaceable(out: &Path, tsg_id: &str) -> Result<Option<Manifest>> {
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
            "{} is not writable by its owner, so the new snapshot could not be moved into \
             it; the previous snapshot is unchanged (make the directory writable, \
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

/// True when the snapshot `previous` describes owns the entry `path` of its
/// directory (see `owned_entries`).
fn owns(previous: &Manifest, path: &Path, is_dir: bool) -> bool {
    let name = path.file_name().unwrap_or_default();
    match path.parent().filter(|p| *p != Path::new("")) {
        Some(parent) if parent == Path::new(snapshot::TENANT_DIR) => {
            is_dir && owned_tenant_dirs(previous).any(|dir| name == dir)
        }
        Some(_) => is_dir && owned_snippet_dirs(previous).any(|dir| name == dir),
        None => {
            name == snapshot::MANIFEST
                || name == snapshot::OLD_MANIFEST
                || (is_dir && previous.folders.iter().any(|f| name == f.dir.as_str()))
        }
    }
}

/// A directory with entries at `<out>.old-<digits>` is what an earlier run
/// left when it stopped while it moved entries: the entries of the previous
/// snapshot that were moved out of `out`. The digits are the process id of
/// that run, so every such sibling is looked for, not only the one this
/// process would make. An export never removes one, so it stops before the
/// token request when it finds one.
fn ensure_no_backup(out: &Path) -> Result<()> {
    let backups = leftovers(out, "old");
    let Some(first) = backups.first() else {
        return Ok(());
    };
    let whole =
        out.join(snapshot::MANIFEST).is_file() || out.join(snapshot::OLD_MANIFEST).is_file();
    let (both, only_there) = compare_entries(first, out);
    let advice = match whole {
        false => {
            let clear = match both.is_empty() {
                true => String::new(),
                false => format!(
                    "first remove the entries of the new snapshot from {} ({}), because the \
                     old ones are in the backup alone, then ",
                    shown(out),
                    named(&both)
                ),
            };
            let unlisted = match entries_not_listed(first, out, &both) {
                (rest, _) if rest.is_empty() => String::new(),
                (rest, listed) => format!(
                    " {} also holds {}. {}",
                    shown(out),
                    named(&rest),
                    match listed {
                        true =>
                            "The previous snapshot does not list these, so remove the ones \
                             that are not yours.",
                        false =>
                            "The manifest in the backup cannot be read, so look at each \
                             before you keep or remove it.",
                    }
                ),
            };
            format!(
                "{} holds no {}, so the previous snapshot is in there: {clear}move them back to \
                 restore it, entries whose name starts with a dot included{}.{unlisted} Then \
                 remove {} and run again",
                shown(out),
                snapshot::MANIFEST,
                shared_one_by_one(out),
                shown(first)
            )
        }
        true => {
            let lacking = match only_there.is_empty() {
                true => String::new(),
                false => format!(
                    " It holds entries that {} lacks: {}. Move the ones you need out of it.",
                    shown(out),
                    named(&only_there)
                ),
            };
            format!(
                "{} holds a whole snapshot, and what is in there belongs to the one before it \
                 and may be incomplete, so do not move it over {}.{lacking} Then remove {} \
                 and run again",
                shown(out),
                shown(out),
                shown(first)
            )
        }
    };
    let more = match backups.len() {
        1 => String::new(),
        n => format!(" ({} more such directories are next to it)", n - 1),
    };
    let staged = leftovers(out, "partial");
    let staged = match staged.first() {
        Some(dir) => format!(
            ". {} is the staging directory of such a run; delete it when no export into {} \
             is running",
            shown(dir),
            shown(out)
        ),
        None => String::new(),
    };
    bail!(
        "{} is there and not empty{more}; an earlier run that stopped half way left entries \
         of the previous snapshot in it. {advice}{staged}",
        shown(first)
    );
}

/// What an advice to move entries back says of the two directories whose
/// entries a run moves one by one, when `out` still holds one of them:
/// `mv` refuses to put a directory over one that is not empty.
fn shared_one_by_one(out: &Path) -> String {
    let dirs = [snapshot::SNIPPETS_DIR, snapshot::TENANT_DIR];
    let held: Vec<PathBuf> = dirs
        .iter()
        .filter(|dir| is_dir_itself(&out.join(dir)))
        .map(PathBuf::from)
        .collect();
    match held.is_empty() {
        true => String::new(),
        false => format!(
            " (what is below {} one by one, because {} still holds such a directory)",
            named(&held),
            shown(out)
        ),
    }
}

fn is_dir_itself(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|m| m.is_dir())
}

fn names_in(dir: &Path) -> Vec<std::ffi::OsString> {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    entries.map(|entry| entry.file_name()).collect()
}

/// The entries of `dir`, relative to it and sorted. The two directories a
/// snapshot shares with the user are looked into where `into` says so,
/// because a run moves their entries one by one.
fn entries_of(dir: &Path, into: impl Fn(&Path) -> bool) -> Vec<PathBuf> {
    let mut entries: Vec<PathBuf> = Vec::new();
    for name in names_in(dir) {
        let shared = name == snapshot::SNIPPETS_DIR || name == snapshot::TENANT_DIR;
        if shared && is_dir_itself(&dir.join(&name)) && into(Path::new(&name)) {
            let below = names_in(&dir.join(&name));
            entries.extend(below.iter().map(|child| Path::new(&name).join(child)));
        } else {
            entries.push(PathBuf::from(name));
        }
    }
    entries.sort();
    entries
}

/// The entries of a backup, relative to it: the ones `out` holds too, and
/// the ones it lacks.
pub(super) fn compare_entries(backup: &Path, out: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    entries_of(backup, |shared| is_dir_itself(&out.join(shared)))
        .into_iter()
        .partition(|path| out.join(path).symlink_metadata().is_ok())
}

/// The entries of `out` that the snapshot in `backup` does not list and
/// that are not among `both`: what a stopped run already put there, and
/// the user's own. False with them means that the backup has no readable
/// manifest, so some may be of the previous snapshot.
fn entries_not_listed(backup: &Path, out: &Path, both: &[PathBuf]) -> (Vec<PathBuf>, bool) {
    let previous = snapshot::read_manifest(backup).ok();
    let listed = |path: &Path| {
        let is_dir = is_dir_itself(&out.join(path));
        previous.as_ref().is_some_and(|p| {
            // A folder without objects is listed and has no directory.
            let had_files = p.files.is_none() || p.lists_files_in(&path.to_string_lossy());
            owns(p, path, is_dir) && (!is_dir || had_files)
        })
    };
    // The files an import keeps next to a snapshot are never of a run.
    let kept = [snapshot::MISSING_SECRETS_FILE, snapshot::SENT_SECRETS_FILE].map(Path::new);
    let mut entries = entries_of(out, |_| true);
    entries.retain(|path| !both.contains(path) && !listed(path) && !kept.contains(&path.as_path()));
    (entries, previous.is_some())
}

/// Up to twenty paths, each escaped and in backticks.
fn named(paths: &[PathBuf]) -> String {
    const NAMED: usize = 20;
    let mut names: Vec<String> = paths
        .iter()
        .take(NAMED)
        .map(|path| format!("`{}`", text::printable(&path.to_string_lossy())))
        .collect();
    if paths.len() > NAMED {
        names.push(format!("and {} more", paths.len() - NAMED));
    }
    names.join(", ")
}

fn shown(path: &Path) -> String {
    text::printable(&path.display().to_string())
}

/// The siblings `<out>.<tag>-<digits>` that are real directories with
/// entries, sorted. A link is never one. A sibling that cannot be read
/// counts as holding entries.
fn leftovers(out: &Path, tag: &str) -> Vec<PathBuf> {
    let Some(name) = out.file_name() else {
        return Vec::new();
    };
    let prefix = format!("{}.{tag}-", name.to_string_lossy());
    let parent = match out.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let mut found: Vec<PathBuf> = std::fs::read_dir(parent)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.strip_prefix(&prefix)
                .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
        })
        .map(|entry| out.with_file_name(entry.file_name()))
        .collect();
    // The parent may not be readable; the directory of this process is
    // looked at all the same.
    found.extend(sibling(out, tag));
    found.sort();
    found.dedup();
    found.retain(|dir| {
        std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir())
            && std::fs::read_dir(dir).map_or(true, |mut d| d.next().is_some())
    });
    found
}

/// False when the directory's mode has no write bit for its owner. Then
/// nothing could be moved into it or out of it.
#[cfg(unix)]
fn owner_can_write(dir: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(dir).map_or(true, |m| m.permissions().mode() & 0o200 != 0)
}

#[cfg(not(unix))]
fn owner_can_write(_dir: &Path) -> bool {
    true
}

pub(super) fn sibling(out: &Path, tag: &str) -> Result<PathBuf> {
    let name = out
        .file_name()
        .with_context(|| format!("--out {} must name a directory", out.display()))?;
    Ok(out.with_file_name(format!(
        "{}.{tag}-{}",
        name.to_string_lossy(),
        std::process::id()
    )))
}

/// True for the manifest files, whose presence says that a directory holds
/// a whole snapshot.
fn is_manifest(path: &Path) -> bool {
    path == Path::new(snapshot::MANIFEST) || path == Path::new(snapshot::OLD_MANIFEST)
}

/// Puts the snapshot in `staging` into `out`. A new `out` is made by one
/// rename of the staging directory. An existing `out` stays the directory it
/// is (a shell that stands in it keeps standing in the snapshot) and keeps
/// its permissions: the entries in `owned`, which the previous snapshot
/// wrote, are moved to `<out>.old-<pid>`, the staged entries are moved in
/// one by one, and the backup and the staging directory are removed. The
/// old manifest leaves first and the new one arrives last, so `out` holds a
/// manifest only while it holds a whole snapshot. A move that fails is
/// undone, and the error then says that the previous snapshot is unchanged;
/// when the undoing fails too, the error names the backup directory and the
/// new entries that are still in `out`. A backup that cannot be removed
/// after the fill went through is a warning.
pub(super) fn replace_dir(staging: &Path, out: &Path, owned: &[PathBuf]) -> Result<()> {
    if !out.exists() {
        return std::fs::rename(staging, out)
            .with_context(|| format!("move {} to {}", staging.display(), out.display()));
    }
    let backup = sibling(out, "old")?;
    let _ = std::fs::remove_dir(&backup);
    let swapped = make_staging_dir(&backup, true)
        .with_context(|| {
            format!(
                "create {}; the previous snapshot is unchanged",
                backup.display()
            )
        })
        .and_then(|()| swap_entries(staging, out, &backup, owned));
    let _ = std::fs::remove_dir_all(staging);
    swapped?;
    // A shared directory that lost its last entry goes; `remove_dir` leaves
    // one that still holds something.
    for parent in owned.iter().filter_map(|path| path.parent()) {
        if parent != Path::new("") {
            let _ = std::fs::remove_dir(out.join(parent));
        }
    }
    // The new snapshot is whole from here on, so a backup that cannot be
    // removed is no failure of the export. The next export stops at it.
    if let Err(e) = std::fs::remove_dir_all(&backup) {
        eprintln!("{}", backup_left_warning(out, &backup, &e.to_string()));
    }
    Ok(())
}

pub(super) fn backup_left_warning(out: &Path, backup: &Path, why: &str) -> String {
    format!(
        "warning: the new snapshot is in {} and is whole, but {}, which holds the entries of \
         the previous snapshot, could not be removed ({}); remove it by hand, because the \
         next export into {} stops while it holds entries",
        shown(out),
        shown(backup),
        text::printable(why),
        shown(out)
    )
}

/// How the undoing of a fill that failed ended.
#[derive(Debug, PartialEq)]
pub(super) enum Undone {
    /// Every entry is back where it was.
    Whole,
    /// A move back failed. `new` holds the entries of the new snapshot
    /// that are still in `out`.
    Half { new: Vec<PathBuf> },
}

type Move<'a> = &'a dyn Fn(&Path, &Path, &Path) -> std::io::Result<()>;

/// Moves the placed entries back to `staging` and then the parked ones
/// back to `out`, each in reverse, and stops at the first move that fails:
/// an old entry is never moved onto a new one that is still there.
pub(super) fn undo(
    (staging, out, backup): (&Path, &Path, &Path),
    placed: &[PathBuf],
    parked: &[&PathBuf],
    move_entry: Move,
) -> Undone {
    for (at, path) in placed.iter().enumerate().rev() {
        if move_entry(out, staging, path).is_err() {
            return Undone::Half {
                new: placed[..=at].to_vec(),
            };
        }
    }
    match parked
        .iter()
        .rev()
        .try_for_each(|path| move_entry(backup, out, path))
    {
        Ok(()) => Undone::Whole,
        Err(_) => Undone::Half { new: Vec::new() },
    }
}

/// What the error of a fill that failed says after the undoing.
pub(super) fn undone_message(
    out: &Path,
    backup: &Path,
    undone: &Undone,
    backup_left: Option<&str>,
) -> String {
    let put = format!("put the new snapshot into {}", shown(out));
    let new = match undone {
        Undone::Whole => {
            return match backup_left {
                None => format!("{put}; the previous snapshot is unchanged"),
                Some(why) => format!(
                    "{put}; the previous snapshot is unchanged: every entry was moved back. \
                     {} holds nothing of it any more and could not be removed ({}); remove it \
                     by hand before the next export",
                    shown(backup),
                    text::printable(why)
                ),
            }
        }
        Undone::Half { new } => new,
    };
    let half = format!(
        "{put}; the fill stopped half way and could not be undone, so {} holds no whole \
         snapshot",
        shown(out)
    );
    let restore = format!(
        "The entries of the previous snapshot that were moved away are in {}",
        shown(backup)
    );
    if new.is_empty() {
        return format!(
            "{half}. {restore}; move them back to restore it{}",
            shared_one_by_one(out)
        );
    }
    format!(
        "{half}. Entries of the new snapshot are still in {}: {}. {restore}; to restore it, \
         remove those new entries first and then move the old ones back, so that no old \
         directory lands inside a new one of its name",
        shown(out),
        named(new)
    )
}

fn swap_entries(staging: &Path, out: &Path, backup: &Path, owned: &[PathBuf]) -> Result<()> {
    let mut parked: Vec<&PathBuf> = Vec::new();
    let mut placed: Vec<PathBuf> = Vec::new();
    let failed = park(out, backup, owned, &mut parked)
        .and_then(|()| place(staging, out, &mut placed))
        .err();
    let Some(failed) = failed else {
        return Ok(());
    };
    let undone = undo((staging, out, backup), &placed, &parked, &move_entry);
    let backup_left = match undone {
        Undone::Whole => std::fs::remove_dir_all(backup).err().map(|e| e.to_string()),
        Undone::Half { .. } => None,
    };
    Err(failed).with_context(|| undone_message(out, backup, &undone, backup_left.as_deref()))
}

/// Moves the owned entries of `out` into `backup`, the manifest files first.
pub(super) fn park<'a>(
    out: &Path,
    backup: &Path,
    owned: &'a [PathBuf],
    parked: &mut Vec<&'a PathBuf>,
) -> Result<()> {
    let manifests = owned.iter().filter(|p| is_manifest(p));
    for path in manifests.chain(owned.iter().filter(|p| !is_manifest(p))) {
        move_entry(out, backup, path).with_context(|| {
            format!(
                "move `{}` out of {}",
                text::printable(&path.to_string_lossy()),
                out.display()
            )
        })?;
        parked.push(path);
    }
    Ok(())
}

/// Moves the staged entries into `out`, the manifest last. The entries of
/// a staged shared directory (`snippets`, `tenant`) that `out` still holds
/// as a real directory are moved one by one. Anything else in the place of
/// a staged entry, a link included, fails the move and is never followed.
pub(super) fn place(staging: &Path, out: &Path, placed: &mut Vec<PathBuf>) -> Result<()> {
    let read = || format!("read {}", staging.display());
    let real_dir = |path: PathBuf| path.symlink_metadata().is_ok_and(|m| m.is_dir());
    let mut staged = Vec::new();
    for entry in std::fs::read_dir(staging).with_context(read)? {
        let name = PathBuf::from(entry.with_context(read)?.file_name());
        let shared =
            name == Path::new(snapshot::SNIPPETS_DIR) || name == Path::new(snapshot::TENANT_DIR);
        if shared && real_dir(out.join(&name)) && real_dir(staging.join(&name)) {
            for child in std::fs::read_dir(staging.join(&name)).with_context(read)? {
                staged.push(name.join(child.with_context(read)?.file_name()));
            }
        } else {
            staged.push(name);
        }
    }
    staged.sort_by_key(|path| (is_manifest(path), path.clone()));
    for path in staged {
        let moved = match out.join(&path).symlink_metadata() {
            Ok(_) => Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists)),
            Err(_) => move_entry(staging, out, &path),
        };
        moved.with_context(|| {
            format!(
                "move `{}` into {}",
                text::printable(&path.to_string_lossy()),
                out.display()
            )
        })?;
        placed.push(path);
    }
    Ok(())
}

fn move_entry(from: &Path, to: &Path, path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(to.join(parent))?;
    }
    std::fs::rename(from.join(path), to.join(path))
}
