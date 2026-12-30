//! Review of the in-place fill of `--out` (rel5a). The tests named
//! `rev5a_ok_*` are controls and pass; the others fail as long as the
//! finding they name stands.

use super::*;
use std::path::PathBuf;

/// A manifest with the folder `All`, the snippets `default` and `mine`,
/// and the tenant-level APIs `setup` and `dlp`.
const MANIFEST: &str = include_str!("../../tests/fixtures/snap_predefined_kept/manifest.yaml");

fn scratch(name: &str) -> crate::scratch::Scratch {
    crate::scratch::Scratch::new(&format!("scmuggler-rev5a-{name}"))
}

fn put(root: &Path, files: &[(&str, &str)]) {
    for (rel, text) in files {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
}

fn tree(dir: &Path) -> Vec<String> {
    fn walk(root: &Path, dir: &Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let rel = path.strip_prefix(root).unwrap().display().to_string();
            let meta = path.symlink_metadata().unwrap();
            if meta.file_type().is_symlink() {
                found.push(format!("{rel}@"));
            } else if meta.is_dir() {
                found.push(format!("{rel}/"));
                walk(root, &path, found);
            } else {
                let text = std::fs::read_to_string(&path).unwrap();
                found.push(format!("{rel}={text}"));
            }
        }
    }
    let mut found = Vec::new();
    walk(dir, dir, &mut found);
    found.sort();
    found
}

fn paths(names: &[&str]) -> Vec<PathBuf> {
    names.iter().map(PathBuf::from).collect()
}

fn siblings(base: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(base)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// The backup of a run with another process id, as a run that was killed
/// while it moved entries leaves it.
fn backup_of_another_run(out: &Path) -> PathBuf {
    let name = out.file_name().unwrap().to_string_lossy();
    let other = std::process::id().wrapping_add(1);
    out.with_file_name(format!("{name}.old-{other}"))
}

/// A run that is killed (or interrupted a second time) while the entries
/// are moved leaves the previous snapshot in `<out>.old-<pid>` and `--out`
/// without a manifest. The docs say that a later export into the same
/// `--out` stops before it asks for a token while that directory exists.
/// The later export has another process id and looks only for its own, so
/// with an `--out` that held nothing but the snapshot (now empty) it goes
/// on as a first export: the never-narrowing checks have no previous
/// manifest, and nothing names the directory that holds the old snapshot.
#[test]
fn rev5a_a_backup_that_a_killed_run_left_stops_the_next_export() {
    let base = scratch("killed-empty");
    let out = base.join("snap");
    std::fs::create_dir_all(&out).unwrap();
    let parked = backup_of_another_run(&out);
    put(
        &parked,
        &[("manifest.yaml", "old"), ("All/tags.yaml", "old")],
    );

    let checked = ensure_replaceable(&out, "0");

    let text = match checked {
        Ok(previous) => panic!(
            "the export goes on as a first export (previous manifest: {}), and {} is never \
             named",
            previous.is_some(),
            parked.display()
        ),
        Err(e) => format!("{e:#}"),
    };
    assert!(text.contains(&parked.display().to_string()), "{text}");
}

/// The same with an `--out` that holds entries of the user's own: the
/// export stops, but its message says that the directory is no snapshot
/// and does not name the directory the snapshot's entries are in.
#[test]
fn rev5a_the_refusal_after_a_killed_run_names_the_backup() {
    let base = scratch("killed-kept");
    let out = base.join("snap");
    put(&out, &[("notes.txt", "mine")]);
    let parked = backup_of_another_run(&out);
    put(
        &parked,
        &[("manifest.yaml", "old"), ("All/tags.yaml", "old")],
    );

    let text = format!("{:#}", ensure_replaceable(&out, "0").unwrap_err());

    assert!(text.contains(&parked.display().to_string()), "{text}");
}

/// `place` decides that a staged directory is a shared one with
/// `is_dir()`, which follows a link. `owned_entries` refuses such an
/// `--out` first, so this needs an entry that appears between that check
/// and the move, but then the staged files are moved into the directory
/// the link points at, outside `--out`, where every other entry in the
/// way is an error that is undone.
#[cfg(unix)]
#[test]
fn rev5a_a_staged_directory_is_never_moved_through_a_link() {
    let base = scratch("link");
    let (out, staging, elsewhere) = (base.join("snap"), base.join("staged"), base.join("far"));
    put(&out, &[("manifest.yaml", "old")]);
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, out.join("All")).unwrap();
    put(
        &staging,
        &[("manifest.yaml", "new"), ("All/tags.yaml", "new")],
    );

    let swapped = replace_dir(&staging, &out, &paths(&["manifest.yaml"]));

    assert!(
        tree(&elsewhere).is_empty(),
        "files were written outside --out: {:?}",
        tree(&elsewhere)
    );
    assert!(swapped.is_err());
    assert_eq!(tree(&out), ["All@", "manifest.yaml=old"]);
}

/// Control: the check before the swap refuses every kind of entry in the
/// way of a staged one, a link and an entry inside a shared directory
/// included, and names it.
#[cfg(unix)]
#[test]
fn rev5a_ok_an_entry_in_the_way_is_refused_before_anything_moves() {
    let previous = || {
        let dir = scratch("manifest");
        put(&dir, &[("manifest.yaml", MANIFEST)]);
        snapshot::read_manifest(&dir).unwrap()
    };
    type Way<'a> = (&'a str, &'a dyn Fn(&Path));
    let cases: [Way; 4] = [
        ("All", &|out| {
            std::os::unix::fs::symlink(out.join("far"), out.join("All")).unwrap()
        }),
        ("All", &|out| {
            std::fs::write(out.join("All"), "a file").unwrap()
        }),
        ("snippets/b", &|out| {
            put(out, &[("snippets/b/notes.txt", "mine")]);
        }),
        ("snippets", &|out| {
            std::fs::remove_dir_all(out.join("snippets")).unwrap();
            std::os::unix::fs::symlink(out.join("far"), out.join("snippets")).unwrap()
        }),
    ];
    for (at, (way, make)) in cases.iter().enumerate() {
        let base = scratch(&format!("in-the-way-{at}"));
        let (out, staging) = (base.join("snap"), base.join("staged"));
        put(
            &out,
            &[("manifest.yaml", "old"), ("snippets/mine/x.yaml", "old")],
        );
        make(&out);
        put(
            &staging,
            &[
                ("manifest.yaml", "new"),
                ("All/tags.yaml", "new"),
                ("snippets/b/tags.yaml", "new"),
            ],
        );
        let was = tree(&out);
        let err = owned_entries(&out, Some(&previous()), &staging).unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains(&format!("`{way}`")), "{at}: {text}");
        assert_eq!(tree(&out), was, "{at}");
    }
}

/// Control: what the previous snapshot owns is told entry by entry, also
/// inside the shared directories, and a manifest of either name is owned.
#[test]
fn rev5a_ok_owned_entries_are_the_listed_ones_and_both_manifest_names() {
    let base = scratch("owned");
    let (out, staging) = (base.join("snap"), base.join("staged"));
    put(
        &out,
        &[
            ("manifest.yaml", MANIFEST),
            ("manifest.json", "{}"),
            ("All/tags.yaml", "old"),
            ("Other/tags.yaml", "mine"),
            ("snippets/mine/tags.yaml", "old"),
            ("snippets/other/tags.yaml", "mine"),
            (
                "snippets/default",
                "a file with the name of a listed snippet",
            ),
            ("tenant/dlp/data-patterns.yaml", "old"),
            ("tenant/mine/topics.yaml", "mine"),
            ("notes.txt", "mine"),
        ],
    );
    put(&staging, &[("manifest.yaml", "new")]);
    let previous = snapshot::read_manifest(&out).unwrap();
    let owned = owned_entries(&out, Some(&previous), &staging).unwrap();
    assert_eq!(
        owned,
        paths(&[
            "All",
            "manifest.json",
            "manifest.yaml",
            "snippets/mine",
            "tenant/dlp"
        ])
    );
    // Without a previous snapshot nothing is owned.
    std::fs::remove_dir_all(&staging).unwrap();
    put(&staging, &[("zz/tags.yaml", "new")]);
    assert!(owned_entries(&out, None, &staging).unwrap().is_empty());
}

/// Control: both manifest names leave before any other entry, and come
/// back last when a later move fails, with the shared directories and
/// the kept entries as they were.
#[test]
fn rev5a_ok_both_manifests_leave_first_and_an_undo_restores_shared_directories() {
    let base = scratch("undo-shared");
    let (out, staging, backup) = (base.join("snap"), base.join("staged"), base.join("old"));
    let old = [
        ("manifest.yaml", "old"),
        ("manifest.json", "older"),
        ("All/tags.yaml", "old"),
        ("snippets/a/tags.yaml", "old"),
        ("snippets/mine.txt", "mine"),
        ("tenant/airs/topics.yaml", "old"),
    ];
    put(&out, &old);
    std::fs::create_dir_all(&backup).unwrap();
    let owned = paths(&[
        "All",
        "manifest.json",
        "manifest.yaml",
        "snippets/a",
        "tenant/airs",
    ]);
    let mut parked = Vec::new();
    park(&out, &backup, &owned, &mut parked).unwrap();
    assert_eq!(
        parked,
        [&owned[1], &owned[2], &owned[0], &owned[3], &owned[4]]
    );
    assert!(!out.join("manifest.yaml").exists() && !out.join("manifest.json").exists());
    // Back as it was, for the run through `replace_dir`.
    for path in parked.iter().rev() {
        std::fs::rename(backup.join(path), out.join(path)).unwrap();
    }
    std::fs::remove_dir_all(&backup).unwrap();
    let was = tree(&out);

    // `snippets/b` is placed, then `tenant/dlp` meets an entry nobody
    // declared, after every owned entry was parked.
    put(&out, &[("tenant/dlp", "in the way")]);
    let was_with = tree(&out);
    assert_ne!(was, was_with);
    put(
        &staging,
        &[
            ("manifest.yaml", "new"),
            ("All/tags.yaml", "new"),
            ("snippets/b/tags.yaml", "new"),
            ("tenant/dlp/data-patterns.yaml", "new"),
        ],
    );
    let err = replace_dir(&staging, &out, &owned).unwrap_err();
    let text = format!("{err:#}");
    assert!(
        text.contains("the previous snapshot is unchanged"),
        "{text}"
    );
    assert!(text.contains("`tenant/dlp`"), "{text}");
    assert_eq!(tree(&out), was_with);
    assert_eq!(siblings(&base), ["snap"]);
}

/// Control: after a fill in place the shared directory that lost its last
/// entry is gone, one that keeps an entry of the user stays, and neither
/// the backup nor the staging directory is left.
#[test]
fn rev5a_ok_an_emptied_shared_directory_goes_and_one_with_kept_entries_stays() {
    let base = scratch("shared-end");
    let (out, staging) = (base.join("snap"), base.join("staged"));
    put(
        &out,
        &[
            ("manifest.yaml", "old"),
            ("snippets/a/tags.yaml", "old"),
            ("tenant/airs/topics.yaml", "old"),
            ("tenant/mine.txt", "mine"),
        ],
    );
    put(&staging, &[("manifest.yaml", "new")]);
    let owned = paths(&["manifest.yaml", "snippets/a", "tenant/airs"]);
    replace_dir(&staging, &out, &owned).unwrap();
    assert_eq!(
        tree(&out),
        ["manifest.yaml=new", "tenant/", "tenant/mine.txt=mine"]
    );
    assert_eq!(siblings(&base), ["snap"]);
}

/// Control: a link or a file at the backup path is never followed or
/// removed: the fill stops before any entry moves.
#[cfg(unix)]
#[test]
fn rev5a_ok_a_link_at_the_backup_path_stops_the_fill_and_is_not_followed() {
    let base = scratch("backup-link");
    let (out, staging, far) = (base.join("snap"), base.join("staged"), base.join("far"));
    put(&out, &[("manifest.yaml", "old"), ("All/tags.yaml", "old")]);
    put(&staging, &[("manifest.yaml", "new")]);
    std::fs::create_dir_all(&far).unwrap();
    let backup = sibling(&out, "old").unwrap();
    std::os::unix::fs::symlink(&far, &backup).unwrap();
    let was = tree(&out);
    let err = replace_dir(&staging, &out, &paths(&["All", "manifest.yaml"])).unwrap_err();
    let text = format!("{err:#}");
    assert!(
        text.contains("the previous snapshot is unchanged"),
        "{text}"
    );
    assert_eq!(tree(&out), was);
    assert!(tree(&far).is_empty());
    assert!(backup.symlink_metadata().unwrap().file_type().is_symlink());
    std::fs::remove_file(&backup).unwrap();
}

/// Control: while the old entries are parked they are in a directory only
/// the owner can enter, whatever the mode of `--out`.
#[cfg(unix)]
#[test]
fn rev5a_ok_the_backup_is_for_the_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let base = scratch("backup-mode");
    std::fs::create_dir_all(&*base).unwrap();
    let backup = base.join("old");
    make_staging_dir(&backup, true).unwrap();
    let mode = std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700, "{mode:o}");
}

/// Control: an entry that appeared in the place of a staged one after the
/// check is never replaced, also where a rename would go through without
/// an error (a file over a file, a directory over an empty one): the move
/// fails, is undone, and both entries are as they were.
#[test]
fn rev5a_ok_an_entry_that_appeared_in_the_way_is_never_replaced() {
    let base = scratch("appeared");
    let (out, staging) = (base.join("snap"), base.join("staged"));
    put(
        &out,
        &[("manifest.yaml", "appeared"), ("snippets/mine.txt", "mine")],
    );
    std::fs::create_dir_all(out.join("snippets/b")).unwrap();
    put(
        &staging,
        &[("manifest.yaml", "new"), ("snippets/b/tags.yaml", "new")],
    );
    let was = tree(&out);
    let err = replace_dir(&staging, &out, &[]).unwrap_err();
    let text = format!("{err:#}");
    assert!(text.contains("`snippets/b`"), "{text}");
    assert_eq!(tree(&out), was);

    // The same for the manifest alone.
    put(&staging, &[("manifest.yaml", "new")]);
    let err = replace_dir(&staging, &out, &[]).unwrap_err();
    let text = format!("{err:#}");
    assert!(text.contains("`manifest.yaml`"), "{text}");
    assert!(
        text.contains("the previous snapshot is unchanged"),
        "{text}"
    );
    assert_eq!(tree(&out), was);
    assert_eq!(siblings(&base), ["snap"]);
}
