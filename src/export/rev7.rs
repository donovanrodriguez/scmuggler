//! Review of the advice for a leftover backup of `--out` (rel7). `rev7_*`
//! fail on the code as it is, `rev7_ok_*` are controls.

use super::*;
use std::path::PathBuf;

fn scratch(name: &str) -> crate::scratch::Scratch {
    crate::scratch::Scratch::new(&format!("scmuggler-rev7-{name}"))
}

fn put(root: &Path, files: &[(&str, &str)]) {
    for (rel, text) in files {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
}

fn left_by_another(out: &Path, tag: &str) -> PathBuf {
    let name = out.file_name().unwrap().to_string_lossy();
    let other = std::process::id().wrapping_add(1);
    out.with_file_name(format!("{name}.{tag}-{other}"))
}

fn advice(out: &Path) -> String {
    format!("{:#}", ensure_replaceable(out, "0").unwrap_err())
}

/// A run killed while it parked the old entries leaves `tenant/` in both
/// places, each with some of the old entries. The advice is to move the
/// entries of the backup back and then to remove the directory. `mv` moves
/// the manifest and refuses `tenant` ("Directory not empty"), so `--out`
/// holds a manifest over a part, and the removal deletes the only
/// `tenant/airs`. The message has to say that such a directory is moved
/// back entry by entry (it did before this change) or name the entry.
#[test]
fn rev7_the_advice_after_a_kill_while_parking_names_the_shared_directory() {
    let base = scratch("park");
    let out = base.join("snap");
    put(&out, &[("tenant/setup/labels.yaml", "old")]);
    put(
        &left_by_another(&out, "old"),
        &[
            ("manifest.yaml", "old"),
            ("All/tags.yaml", "old"),
            ("tenant/airs/topics.yaml", "old"),
        ],
    );
    let text = advice(&out);
    assert!(
        text.contains("one by one") || text.contains("`tenant/airs`"),
        "{text}"
    );
}

/// A run killed while it placed the new entries leaves a folder the old
/// snapshot lacked in `--out`. The advice names only the entries that are
/// in both places as the ones to remove, so `NEW` stays next to the restored
/// snapshot, whose manifest does not list it, and the next export stops at
/// it after it read the whole tenant.
#[test]
fn rev7_the_advice_names_a_new_entry_the_previous_snapshot_lacked() {
    let base = scratch("place");
    let out = base.join("snap");
    put(&out, &[("All/tags.yaml", "new"), ("NEW/tags.yaml", "new")]);
    put(
        &left_by_another(&out, "old"),
        &[("manifest.yaml", "old"), ("All/tags.yaml", "old")],
    );
    put(
        &left_by_another(&out, "partial"),
        &[("manifest.yaml", "new")],
    );
    let text = advice(&out);
    assert!(text.contains("`All`"), "setup: {text}");
    assert!(text.contains("NEW"), "{text}");
}

/// Mutant killer: a whole `--out` is never told to be restored over, and
/// one without a manifest names what is in the way.
#[test]
fn rev7_ok_the_two_states_get_their_own_advice() {
    let base = scratch("states");
    let out = base.join("snap");
    put(&out, &[("All/tags.yaml", "new")]);
    let old = left_by_another(&out, "old");
    put(&old, &[("manifest.yaml", "old"), ("All/tags.yaml", "old")]);
    let half = advice(&out);
    assert!(half.contains("first remove") && half.contains("`All`"));
    put(&out, &[("manifest.yaml", "new")]);
    std::fs::create_dir_all(old.join("GONE")).unwrap();
    let whole = advice(&out);
    assert!(whole.contains("do not move it over"), "{whole}");
    assert!(whole.contains("lacks: `GONE`."), "{whole}");
}

/// With the manifest of the previous snapshot at hand, its own entries are
/// not taken for new ones: only what it does not list is named.
#[test]
fn an_entry_of_the_previous_snapshot_is_never_called_unlisted() {
    let base = scratch("listed");
    let out = base.join("snap");
    let old = left_by_another(&out, "old");
    put(
        &out,
        &[
            ("GCP/tags.yaml", "old"),
            ("NEW/tags.yaml", "new"),
            ("notes.txt", ""),
        ],
    );
    let manifest = "exported_at: \"2026-12-30T00:00:00Z\"\nfolders:\n  - All\n  - GCP\n\
                    tool_version: \"0.1\"\ntsg_id: \"0\"\n";
    put(
        &old,
        &[("manifest.yaml", manifest), ("All/tags.yaml", "old")],
    );
    let text = advice(&out);
    assert!(text.contains("also holds `NEW`, `notes.txt`."), "{text}");
    assert!(!text.contains("`GCP`"), "{text}");
}
