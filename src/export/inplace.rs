use super::*;
use std::path::PathBuf;

fn scratch(name: &str) -> crate::scratch::Scratch {
    crate::scratch::Scratch::new(&format!("scmuggler-inplace-{name}"))
}

fn tree(dir: &Path) -> Vec<String> {
    fn walk(root: &Path, dir: &Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            match path.is_dir() {
                true => walk(root, &path, found),
                false => {
                    let text = std::fs::read_to_string(&path).unwrap();
                    let rel = path.strip_prefix(root).unwrap().display().to_string();
                    found.push(format!("{rel}={text}"));
                }
            }
        }
    }
    let mut found = Vec::new();
    walk(dir, dir, &mut found);
    found.sort();
    found
}

fn put(root: &Path, files: &[(&str, &str)]) {
    for (rel, text) in files {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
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

#[cfg(unix)]
fn inode(dir: &Path) -> u64 {
    std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(dir).unwrap())
}

#[cfg(unix)]
#[test]
fn an_existing_directory_stays_the_directory_it_is() {
    let base = scratch("same-inode");
    let (out, staging) = (base.join("snap"), base.join("staged"));
    put(
        &out,
        &[
            ("manifest.yaml", "old"),
            ("Shared/tags.yaml", "old"),
            ("Gone/tags.yaml", "old"),
            ("snippets/a/tags.yaml", "old"),
            ("snippets/mine.txt", "mine"),
            ("tenant/airs/topics.yaml", "old"),
            ("notes.txt", "mine"),
        ],
    );
    put(
        &staging,
        &[
            ("manifest.yaml", "new"),
            ("Shared/tags.yaml", "new"),
            ("snippets/b/tags.yaml", "new"),
        ],
    );
    let before = inode(&out);
    let owned = paths(&[
        "Gone",
        "Shared",
        "manifest.yaml",
        "snippets/a",
        "tenant/airs",
    ]);

    replace_dir(&staging, &out, &owned).unwrap();

    assert_eq!(inode(&out), before);
    assert_eq!(
        tree(&out),
        [
            "Shared/tags.yaml=new",
            "manifest.yaml=new",
            "notes.txt=mine",
            "snippets/b/tags.yaml=new",
            "snippets/mine.txt=mine",
        ]
    );
    assert!(!out.join("tenant").exists());
    assert_eq!(siblings(&base), ["snap"]);
}

#[cfg(unix)]
#[test]
fn an_empty_directory_is_filled_in_place_and_keeps_its_mode() {
    use std::os::unix::fs::PermissionsExt;
    let base = scratch("empty");
    let (out, staging) = (base.join("snap"), base.join("staged"));
    std::fs::create_dir_all(&out).unwrap();
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o750)).unwrap();
    put(
        &staging,
        &[("manifest.yaml", "new"), ("All/tags.yaml", "new")],
    );
    let before = inode(&out);

    replace_dir(&staging, &out, &[]).unwrap();

    assert_eq!(inode(&out), before);
    let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o750, "{mode:o}");
    assert_eq!(tree(&out), ["All/tags.yaml=new", "manifest.yaml=new"]);
    assert_eq!(siblings(&base), ["snap"]);
}

#[test]
fn a_new_directory_is_the_staging_directory_renamed() {
    let base = scratch("new");
    let (out, staging) = (base.join("snap"), base.join("staged"));
    put(&staging, &[("manifest.yaml", "new")]);

    replace_dir(&staging, &out, &[]).unwrap();

    assert_eq!(tree(&out), ["manifest.yaml=new"]);
    assert_eq!(siblings(&base), ["snap"]);
}

/// The second owned entry is not there, so moving it away fails after the
/// manifest was moved.
#[test]
fn a_failure_while_the_old_entries_are_moved_away_is_undone() {
    let base = scratch("park-fails");
    let (out, staging) = (base.join("snap"), base.join("staged"));
    let old = [("manifest.yaml", "old"), ("Shared/tags.yaml", "old")];
    put(&out, &old);
    put(&staging, &[("manifest.yaml", "new")]);
    let was = tree(&out);

    let err = replace_dir(
        &staging,
        &out,
        &paths(&["Missing", "Shared", "manifest.yaml"]),
    )
    .unwrap_err();

    let text = format!("{err:#}");
    assert!(
        text.contains("the previous snapshot is unchanged"),
        "{text}"
    );
    assert!(text.contains("`Missing`"), "{text}");
    assert_eq!(tree(&out), was);
    assert_eq!(siblings(&base), ["snap"]);
}

/// An entry nobody declared sits where a staged directory goes, so the
/// move into the directory fails after another staged entry was moved in.
#[test]
fn a_failure_while_the_new_entries_are_moved_in_is_undone() {
    let base = scratch("place-fails");
    let (out, staging) = (base.join("snap"), base.join("staged"));
    put(
        &out,
        &[
            ("manifest.yaml", "old"),
            ("All/tags.yaml", "old"),
            ("Zed", "in the way"),
            ("notes.txt", "mine"),
        ],
    );
    put(
        &staging,
        &[
            ("manifest.yaml", "new"),
            ("All/tags.yaml", "new"),
            ("Zed/tags.yaml", "new"),
        ],
    );
    let was = tree(&out);

    let err = replace_dir(&staging, &out, &paths(&["All", "manifest.yaml"])).unwrap_err();

    let text = format!("{err:#}");
    assert!(
        text.contains("the previous snapshot is unchanged"),
        "{text}"
    );
    assert!(text.contains("`Zed`"), "{text}");
    assert_eq!(tree(&out), was);
    assert_eq!(siblings(&base), ["snap"]);
}

/// While the entries are swapped the directory holds no manifest: the old
/// one leaves first and the new one arrives last.
#[test]
fn the_manifest_leaves_first_and_arrives_last() {
    let base = scratch("manifest-order");
    let (out, staging, backup) = (base.join("snap"), base.join("staged"), base.join("old"));
    put(&out, &[("manifest.yaml", "old"), ("All/tags.yaml", "old")]);
    put(
        &staging,
        &[("manifest.yaml", "new"), ("zz/tags.yaml", "new")],
    );
    std::fs::create_dir_all(&backup).unwrap();
    let owned = paths(&["All", "manifest.yaml"]);

    let mut parked = Vec::new();
    park(&out, &backup, &owned, &mut parked).unwrap();
    assert_eq!(parked, [&owned[1], &owned[0]]);
    let mut placed = Vec::new();
    place(&staging, &out, &mut placed).unwrap();
    assert_eq!(placed, paths(&["zz", "manifest.yaml"]));
}

#[test]
fn a_backup_that_holds_entries_says_how_to_restore() {
    let base = scratch("backup-message");
    let out = base.join("snap");
    let parked = sibling(&out, "old").unwrap();
    put(&parked, &[("manifest.yaml", "old")]);

    let err = ensure_replaceable(&out, "0").unwrap_err();

    let text = format!("{err:#}");
    assert!(text.contains("is there and not empty"), "{text}");
    assert!(text.contains("move them back to restore"), "{text}");
}

fn refusing<'a>(refused: &'a Path) -> impl Fn(&Path, &Path, &Path) -> std::io::Result<()> + 'a {
    move |from, to, path| {
        if path == refused {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(to.join(parent))?;
        }
        std::fs::rename(from.join(path), to.join(path))
    }
}

/// A fill whose undoing stops while the new entries are moved back: the
/// old entries stay in the backup, and the error names the new entries
/// that are still in `--out` and says to remove them first.
#[test]
fn an_undo_that_stops_names_the_new_entries_that_are_left() {
    let base = scratch("undo-half");
    let (out, staging, backup) = (base.join("snap"), base.join("staged"), base.join("old"));
    put(&out, &[("All/tags.yaml", "new"), ("Mid/tags.yaml", "new")]);
    put(
        &backup,
        &[("manifest.yaml", "old"), ("All/tags.yaml", "old")],
    );
    std::fs::create_dir_all(&staging).unwrap();
    let placed = paths(&["All", "Mid"]);
    let old = paths(&["manifest.yaml", "All"]);
    let parked: Vec<&PathBuf> = old.iter().collect();

    let undone = undo(
        (&staging, &out, &backup),
        &placed,
        &parked,
        &refusing(Path::new("All")),
    );

    assert_eq!(
        undone,
        Undone::Half {
            new: paths(&["All"])
        }
    );
    assert_eq!(tree(&out), ["All/tags.yaml=new"]);
    assert_eq!(
        tree(&backup),
        ["All/tags.yaml=old", "manifest.yaml=old"],
        "an old entry was moved onto a new one"
    );
    let text = undone_message(&out, &backup, &undone, None);
    assert!(text.contains("holds no whole snapshot"), "{text}");
    assert!(
        text.contains("Entries of the new snapshot are still in"),
        "{text}"
    );
    assert!(text.contains("`All`") && !text.contains("`Mid`"), "{text}");
    assert!(text.contains("remove those new entries first"), "{text}");
    assert!(text.contains(&backup.display().to_string()), "{text}");
}

#[test]
fn an_undo_that_stops_at_an_old_entry_leaves_no_new_one_to_name() {
    let base = scratch("undo-old");
    let (out, staging, backup) = (base.join("snap"), base.join("staged"), base.join("old"));
    put(&out, &[("All/tags.yaml", "new")]);
    put(
        &backup,
        &[("manifest.yaml", "old"), ("All/tags.yaml", "old")],
    );
    std::fs::create_dir_all(&staging).unwrap();
    let old = paths(&["manifest.yaml", "All"]);
    let parked: Vec<&PathBuf> = old.iter().collect();

    let undone = undo(
        (&staging, &out, &backup),
        &paths(&["All"]),
        &parked,
        &refusing(Path::new("manifest.yaml")),
    );

    assert_eq!(undone, Undone::Half { new: Vec::new() });
    assert_eq!(tree(&out), ["All/tags.yaml=old"]);
    let text = undone_message(&out, &backup, &undone, None);
    assert!(text.contains("holds no whole snapshot"), "{text}");
    assert!(!text.contains("Entries of the new snapshot"), "{text}");
    assert!(text.contains("move them back to restore it"), "{text}");
}

/// Every entry went back and only the removal of the backup failed: the
/// previous snapshot is whole, and the error says so.
#[test]
fn a_backup_that_stays_after_a_whole_undo_is_not_a_broken_snapshot() {
    let (out, backup) = (Path::new("snap"), Path::new("snap.old-7"));
    let text = undone_message(out, backup, &Undone::Whole, Some("denied\u{1b}"));
    assert!(
        text.contains("the previous snapshot is unchanged"),
        "{text}"
    );
    assert!(!text.contains("no whole snapshot"), "{text}");
    assert!(
        text.contains("snap.old-7") && text.contains("remove it by hand"),
        "{text}"
    );
    assert!(!text.contains('\u{1b}'), "{text}");
    let plain = undone_message(out, backup, &Undone::Whole, None);
    assert!(
        plain.ends_with("the previous snapshot is unchanged"),
        "{plain}"
    );
}

/// After a fill that went through, a backup that cannot be removed is a
/// warning that names it; the export does not fail for it.
#[test]
fn a_backup_that_stays_after_a_fill_is_a_warning() {
    let text = backup_left_warning(Path::new("snap"), Path::new("snap.old-7"), "denied");
    assert!(
        text.starts_with("warning: the new snapshot is in snap and is whole"),
        "{text}"
    );
    assert!(
        text.contains("snap.old-7") && text.contains("remove it by hand"),
        "{text}"
    );
}
