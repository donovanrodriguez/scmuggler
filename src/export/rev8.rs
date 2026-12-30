//! Review of the advice for a leftover backup of `--out` (rel8), followed
//! word by word. `rev8_*` fail on the code as it is, `rev8_ok_*` are
//! controls.

use super::staging::{park, place};
use super::*;
use std::collections::BTreeMap;
use std::path::PathBuf;

fn scratch(name: &str) -> crate::scratch::Scratch {
    crate::scratch::Scratch::new(&format!("scmuggler-rev8-{name}"))
}

fn put(root: &Path, files: &[(&str, &str)]) {
    for (rel, text) in files {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
}

fn left_by_another(out: &Path) -> PathBuf {
    let name = out.file_name().unwrap().to_string_lossy();
    let other = std::process::id().wrapping_add(1);
    out.with_file_name(format!("{name}.old-{other}"))
}

fn advice(out: &Path) -> String {
    format!("{:#}", ensure_replaceable(out, "0").unwrap_err())
}

fn files(dir: &Path) -> BTreeMap<String, String> {
    fn walk(root: &Path, dir: &Path, found: &mut BTreeMap<String, String>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(root, &path, found);
            } else {
                let rel = path.strip_prefix(root).unwrap().to_str().unwrap();
                found.insert(rel.to_string(), std::fs::read_to_string(&path).unwrap());
            }
        }
    }
    let mut found = BTreeMap::new();
    walk(dir, dir, &mut found);
    found
}

/// The manifest of a snapshot of `folders`, with `more` lines in key order
/// after them.
fn manifest(before: &str, folders: &[&str], more: &str) -> String {
    let folders: String = folders.iter().map(|f| format!("  - {f}\n")).collect();
    format!(
        "exported_at: \"2026-12-30T00:00:00Z\"\n{before}folders:\n{folders}{more}\
         tool_version: \"0.1\"\ntsg_id: \"0\"\n"
    )
}

/// The names in backticks of `text`.
fn quoted(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

/// scmuggler itself writes `missing-secrets.yaml` (which the user fills
/// with secrets) and `sent-secrets.yaml` into a snapshot directory. No
/// manifest lists them, so the advice names both among the entries to
/// remove unless they "are yours". Who follows it removes the record, and
/// the template with the secrets typed into it. Neither is of the snapshot
/// that was being written, so they must not be named there.
#[test]
fn rev8_the_files_of_secrets_are_not_named_as_entries_to_remove() {
    let base = scratch("secrets");
    let out = base.join("snap");
    put(
        &out,
        &[
            ("GCP/tags.yaml", "old"),
            (snapshot::MISSING_SECRETS_FILE, "a: \"typed-by-hand\"\n"),
            (snapshot::SENT_SECRETS_FILE, "x"),
        ],
    );
    put(
        &left_by_another(&out),
        &[
            ("manifest.yaml", &manifest("", &["All", "GCP"], "")),
            ("All/tags.yaml", "old"),
        ],
    );
    let text = advice(&out);
    for file in [snapshot::MISSING_SECRETS_FILE, snapshot::SENT_SECRETS_FILE] {
        assert!(!quoted(&text).contains(&file), "{file}: {text}");
    }
}

/// Since a snapshot leaves out empty collections, a folder without objects
/// is listed in the manifest and has no directory. When the new snapshot
/// has objects there and the run is killed after it placed that directory,
/// it is a new entry that the advice does not name, because the old
/// manifest lists the folder. The restored snapshot then holds a file its
/// manifest does not list, which `diff` and `import` refuse.
#[test]
fn rev8_a_new_directory_of_a_folder_that_was_empty_is_named() {
    let base = scratch("empty");
    let out = base.join("snap");
    put(&out, &[("All/tags.yaml", "new"), ("GCP/tags.yaml", "new")]);
    let old = left_by_another(&out);
    let text = manifest(
        "collections:\n  - tags\nfiles:\n  - All/tags.yaml\n",
        &["All", "GCP"],
        "tenant:\n  - api: Empty_Files_Left_Out\n    collections: []\n",
    );
    put(&old, &[("manifest.yaml", &text), ("All/tags.yaml", "old")]);
    snapshot::read_manifest(&old).expect("setup: the manifest reads");
    let text = advice(&out);
    assert!(quoted(&text).contains(&"GCP"), "{text}");
}

/// Control: the advice followed word by word after a kill between any two
/// moves gives the previous snapshot and the user's entries back, whole.
#[test]
fn rev8_ok_the_advice_restores_the_snapshot_after_a_kill_at_any_step() {
    let base = scratch("walk");
    let text = manifest(
        "",
        &["All", "GCP"],
        "tenant:\n  - api: airs\n    collections:\n      - topics\n  - api: setup\n    \
         collections:\n      - labels\n",
    );
    let old = [
        ("manifest.yaml", text.as_str()),
        ("All/tags.yaml", "old"),
        ("GCP/tags.yaml", "old"),
        ("tenant/airs/topics.yaml", "old"),
        ("tenant/setup/labels.yaml", "old"),
    ];
    let mine = [("notes.txt", "mine"), ("tenant/mine.txt", "mine")];
    let new = [
        ("manifest.yaml", "new"),
        ("All/tags.yaml", "new"),
        ("NEW/tags.yaml", "new"),
        ("tenant/dlp/x.yaml", "new"),
        ("tenant/setup/labels.yaml", "new"),
    ];
    let paths = |names: &[&str]| names.iter().map(PathBuf::from).collect::<Vec<_>>();
    let owned = paths(&["manifest.yaml", "All", "GCP", "tenant/airs", "tenant/setup"]);
    let mut stops = 0;
    for step in 1..owned.len() + new.len() {
        let at = base.join(format!("step{step}"));
        let (out, staging) = (at.join("snap"), at.join("staged"));
        put(&out, &old);
        put(&out, &mine);
        let backup = left_by_another(&out);
        std::fs::create_dir_all(&backup).unwrap();
        let parked = step.min(owned.len());
        park(&out, &backup, &owned[..parked], &mut Vec::new()).unwrap();
        // The staged entries in the order `place` takes them.
        std::fs::create_dir_all(&staging).unwrap();
        put(&staging, &new[1..][..step - parked]);
        place(&staging, &out, &mut Vec::new()).unwrap();

        let text = advice(&out);
        let named = quoted(&text);
        // "first remove the entries of the new snapshot", and what the old
        // manifest does not list and is not the user's.
        let own = |name: &str| mine.iter().any(|(path, _)| *path == name);
        for name in &named {
            let path = out.join(name);
            if path.is_dir() && !["snippets", "tenant"].contains(name) && !own(name) {
                std::fs::remove_dir_all(path).unwrap();
            }
        }
        // "move them back", one by one below a directory that is there.
        for entry in std::fs::read_dir(&backup).unwrap().flatten() {
            let to = out.join(entry.file_name());
            if named.contains(&entry.file_name().to_str().unwrap()) && to.is_dir() {
                for child in std::fs::read_dir(entry.path()).unwrap().flatten() {
                    std::fs::rename(child.path(), to.join(child.file_name())).unwrap();
                }
            } else {
                assert!(
                    !to.exists(),
                    "{step}: {} is in the way: {text}",
                    to.display()
                );
                std::fs::rename(entry.path(), to).unwrap();
            }
        }
        let whole: BTreeMap<String, String> = old
            .iter()
            .chain(&mine)
            .map(|(path, text)| (path.to_string(), text.to_string()))
            .collect();
        assert_eq!(files(&out), whole, "{step}: {text}");
        stops += 1;
    }
    assert_eq!(stops, 9);
}

/// The last sentence is "Then remove the directory", right after one about
/// `--out` ("<out> also holds ..."), so it reads as if `--out` were meant,
/// which holds the restored snapshot by then. It has to name the backup.
#[test]
fn rev8_the_directory_to_remove_is_named() {
    let base = scratch("which");
    let out = base.join("snap");
    put(&out, &[("notes.txt", "mine")]);
    let old = left_by_another(&out);
    put(&old, &[("manifest.yaml", &manifest("", &["All"], ""))]);
    let text = advice(&out);
    let remove = format!("remove {}", old.display());
    assert!(text.contains(&remove), "{text}");
}
