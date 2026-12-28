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
    /// created for the owner only, because `out` may be private; it gets the
    /// permissions of `out` in `replace_dir`.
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
pub(super) fn entries_to_keep(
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

/// Swaps `staging` into the place of `out`, then moves the entries named in
/// `keep` from the old directory into the new one and deletes the old one.
/// The new directory gets the permissions of the old one before the swap, so
/// a snapshot directory that only its owner can read stays that way. When
/// the old directory cannot be moved aside, the staging directory is removed.
/// If a move fails, the old directory is left next to `out` and the error
/// names it, so nothing in `keep` is lost.
pub(super) fn replace_dir(staging: &Path, out: &Path, keep: &[PathBuf]) -> Result<()> {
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
