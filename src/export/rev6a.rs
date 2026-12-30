//! Review of the in-place fill (rel6a). Tests named `rev6a_ok_*` are
//! controls and pass; the others fail as long as the finding stands.

use super::*;
use std::collections::BTreeMap;
use std::path::PathBuf;

fn scratch(name: &str) -> crate::scratch::Scratch {
    crate::scratch::Scratch::new(&format!("scmuggler-rev6a-{name}"))
}

fn put(root: &Path, files: &[(&str, &str)]) {
    for (rel, text) in files {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
}

fn files(dir: &Path) -> BTreeMap<String, String> {
    fn walk(root: &Path, dir: &Path, found: &mut BTreeMap<String, String>) {
        for entry in std::fs::read_dir(dir).into_iter().flatten() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, found);
            } else {
                let rel = path.strip_prefix(root).unwrap().display().to_string();
                found.insert(rel, std::fs::read_to_string(&path).unwrap());
            }
        }
    }
    let mut found = BTreeMap::new();
    walk(dir, dir, &mut found);
    found
}

fn paths(names: &[&str]) -> Vec<PathBuf> {
    names.iter().map(PathBuf::from).collect()
}

fn killed_backup(out: &Path) -> PathBuf {
    let name = out.file_name().unwrap().to_string_lossy();
    let other = std::process::id().wrapping_add(1);
    out.with_file_name(format!("{name}.old-{other}"))
}

/// A run that is killed after it placed some new entries leaves `All` both
/// in `--out` (new) and in the backup (old). The advice is `mv <old>/* <out>/`
/// and "then remove the directory". `mv` moves the old manifest and the
/// folders that are not there, and refuses `All` ("Directory not empty"), so
/// `--out` then holds the old manifest over a mix of new and old folders, and
/// removing the directory deletes the only copy of the old `All`. The message
/// for a failed undo says to remove the new entries first; this one does not.
#[test]
fn rev6a_the_restore_advice_after_a_kill_names_new_entries_that_are_in_the_way() {
    let base = scratch("kill-placed");
    let (out, staging) = (base.join("snap"), base.join("staged"));
    put(&out, &[("manifest.yaml", "old"), ("All/tags.yaml", "old")]);
    put(&staging, &[("All/tags.yaml", "new")]);
    let backup = killed_backup(&out);
    make_staging_dir(&backup, true).unwrap();
    let owned = paths(&["All", "manifest.yaml"]);
    park(&out, &backup, &owned, &mut Vec::new()).unwrap();
    place(&staging, &out, &mut Vec::new()).unwrap();

    let text = format!("{:#}", ensure_replaceable(&out, "0").unwrap_err());

    assert!(text.contains("move them back to restore it"), "{text}");
    assert!(
        text.contains("`All`") || text.contains("new entries") || text.contains("new snapshot"),
        "nothing says that `All` is in both directories and must be removed from --out first: \
         {text}"
    );
}

/// The same for a run that was killed after the new manifest arrived: `--out`
/// is whole. "To go back ... move them back" puts the old manifest over the
/// new one and leaves the new folders, so a whole snapshot is broken.
#[test]
fn rev6a_the_advice_for_a_whole_snapshot_does_not_break_it() {
    let base = scratch("kill-whole");
    let out = base.join("snap");
    put(&out, &[("manifest.yaml", "new"), ("All/tags.yaml", "new")]);
    put(
        &killed_backup(&out),
        &[("manifest.yaml", "old"), ("All/tags.yaml", "old")],
    );

    let text = format!("{:#}", ensure_replaceable(&out, "0").unwrap_err());

    assert!(
        !text.contains("move them back") || text.contains("remove") && text.contains("first"),
        "{text}"
    );
}

/// 1.0.0-rc1 and older renamed the whole `--out` to `<out>.old-<pid>` and
/// moved the user's own entries into the new directory afterwards, so what
/// such a run left when it was killed can hold `.git` and the file of
/// missing secrets, and `--out` a whole snapshot without them. The message
/// says that nothing has to be restored.
#[test]
fn rev6a_a_backup_with_entries_no_snapshot_owns_is_not_called_needless() {
    let base = scratch("kill-older");
    let out = base.join("snap");
    put(&out, &[("manifest.yaml", "new"), ("All/tags.yaml", "new")]);
    put(
        &killed_backup(&out),
        &[(".git/HEAD", "ref"), ("missing-secrets.yaml", "{}")],
    );

    let text = format!("{:#}", ensure_replaceable(&out, "0").unwrap_err());

    assert!(
        !text.contains("nothing has to be restored"),
        "the user's own entries are in the backup alone: {text}"
    );
}

/// Control: wherever a run is killed between two moves, every file of the
/// previous snapshot is in `--out` or in the backup with its old content,
/// the user's entries never leave `--out`, and `--out` holds a manifest only
/// when it holds one whole snapshot. The next export stops at each of these
/// states but the two that are whole and have no backup.
#[test]
fn rev6a_ok_a_kill_between_any_two_moves_loses_no_file() {
    let old = [
        ("manifest.yaml", "old"),
        ("All/tags.yaml", "old"),
        ("GCP/tags.yaml", "old"),
        ("snippets/a/tags.yaml", "old"),
        ("tenant/airs/topics.yaml", "old"),
    ];
    let mine = [("notes.txt", "mine"), ("snippets/mine.txt", "mine")];
    let new = [
        ("manifest.yaml", "new"),
        ("All/tags.yaml", "new"),
        ("snippets/a/tags.yaml", "new"),
        ("snippets/b/tags.yaml", "new"),
        ("tenant/dlp/x.yaml", "new"),
    ];
    let owned = paths(&["All", "GCP", "manifest.yaml", "snippets/a", "tenant/airs"]);
    let base = scratch("steps");
    let order: Vec<PathBuf> = {
        let (out, staging) = (base.join("o"), base.join("s"));
        put(&out, &mine);
        std::fs::create_dir_all(out.join("tenant")).unwrap();
        put(&staging, &new);
        let mut placed = Vec::new();
        place(&staging, &out, &mut placed).unwrap();
        placed
    };
    assert_eq!(order.last(), Some(&PathBuf::from("manifest.yaml")));
    for step in 0..=owned.len() + order.len() {
        let at = base.join(format!("step{step}"));
        let (out, staging) = (at.join("snap"), at.join("staged"));
        put(&out, &old);
        put(&out, &mine);
        put(&staging, &new);
        let backup = killed_backup(&out);
        make_staging_dir(&backup, true).unwrap();
        let mut order_out = vec![PathBuf::from("manifest.yaml")];
        order_out.extend(
            owned
                .iter()
                .filter(|p| !p.ends_with("manifest.yaml"))
                .cloned(),
        );
        for path in order_out.iter().take(step) {
            park(&out, &backup, std::slice::from_ref(path), &mut Vec::new()).unwrap();
        }
        for path in order.iter().take(step.saturating_sub(owned.len())) {
            std::fs::create_dir_all(out.join(path).parent().unwrap()).unwrap();
            std::fs::rename(staging.join(path), out.join(path)).unwrap();
        }
        let (now, parked) = (files(&out), files(&backup));
        for (path, text) in old {
            let kept = [now.get(path), parked.get(path)];
            assert!(kept.contains(&Some(&text.to_string())), "{step}: {path}");
        }
        for (path, text) in mine {
            assert_eq!(now.get(path).map(String::as_str), Some(text), "{step}");
        }
        let whole = |of: &[(&str, &str)]| {
            now.len() == of.len() + mine.len()
                && of
                    .iter()
                    .all(|(p, t)| now.get(*p).map(String::as_str) == Some(t))
        };
        assert_eq!(
            now.contains_key("manifest.yaml"),
            whole(&old) || whole(&new),
            "{step}: {now:?}"
        );
        if step > 0 {
            let text = format!("{:#}", ensure_replaceable(&out, "0").unwrap_err());
            assert!(text.contains(&backup.display().to_string()), "{text}");
        }
    }
}

/// An entry of a shared directory is named by its path, and one that only
/// the backup holds is told apart from one that is in both places.
#[test]
fn rev6a_the_message_names_what_is_in_the_way_and_what_is_only_in_the_backup() {
    let base = scratch("compare");
    let (out, backup) = (base.join("snap"), base.join("old"));
    put(
        &out,
        &[("snippets/a/x.yaml", "new"), ("snippets/mine.txt", "")],
    );
    put(
        &backup,
        &[
            ("snippets/a/x.yaml", "old"),
            ("snippets/b/x.yaml", "old"),
            (".git/HEAD", "ref"),
            ("tenant/airs/x.yaml", "old"),
        ],
    );
    let (both, only_there) = staging::compare_entries(&backup, &out);
    assert_eq!(both, paths(&["snippets/a"]));
    assert_eq!(only_there, paths(&[".git", "snippets/b", "tenant"]));
}
