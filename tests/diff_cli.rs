use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// A config home with no scmuggler directory in it. A diff of two snapshot
/// directories must not read a config file, so every test here runs without
/// one, and `HOME` points at the same empty place.
fn no_config_home() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("diff-cli-no-config")
}

fn scmuggler() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_scmuggler"));
    cmd.env("XDG_CONFIG_HOME", no_config_home())
        .env("HOME", no_config_home());
    cmd
}

/// Writes a scratch snapshot with one `Shared` folder under the target tmpdir.
/// `tags` is the text of `Shared/tags.yaml`; `None` leaves the folder
/// directory out.
fn scratch_snapshot(name: &str, tags: Option<&str>) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("diff-cli")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("manifest.yaml"),
        manifest("\"1111111111\"", "Shared"),
    )
    .unwrap();
    if let Some(tags) = tags {
        std::fs::create_dir_all(dir.join("Shared")).unwrap();
        std::fs::write(dir.join("Shared/tags.yaml"), tags).unwrap();
    }
    dir
}

/// Manifest text with the given YAML scalars for `tsg_id` and the one folder.
fn manifest(tsg_id: &str, folder: &str) -> String {
    format!(
        "tsg_id: {tsg_id}\nexported_at: \"2026-12-04T00:00:00Z\"\ntool_version: \"0.1.0\"\n\
         folders:\n  - {folder}\n"
    )
}

/// Exit status 2: `diff` failed.
fn errored(out: &std::process::Output) -> bool {
    out.status.code() == Some(2)
}

/// `diff` ran to the end: exit status 0 with `no differences` as the last
/// line, or 1 with any other last line.
fn finished(out: &std::process::Output) -> bool {
    let clean = String::from_utf8_lossy(&out.stdout).ends_with("\nno differences\n");
    match out.status.code() {
        Some(0) => clean,
        Some(1) => !clean,
        _ => false,
    }
}

fn run_diff(a: &Path, b: &Path) -> std::process::Output {
    scmuggler()
        .args(["diff", "-v"])
        .arg(a)
        .arg(b)
        .output()
        .expect("run scmuggler")
}

fn diff(a: &str, b: &str) -> String {
    let out = scmuggler()
        .args(["diff", "-v"])
        .arg(fixture(a))
        .arg(fixture(b))
        .output()
        .expect("run scmuggler");
    assert!(
        finished(&out),
        "diff failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn identical_snapshots_report_no_differences() {
    let out = diff("snap_a", "snap_a");
    assert!(out.contains("no differences"), "{out}");
}

#[test]
fn reports_added_modified_and_deleted_objects() {
    let out = diff("snap_a", "snap_b");
    assert!(out.contains("A Shared/addresses/app-01"), "{out}");
    assert!(out.contains("M Shared/addresses/web-01"), "{out}");
    assert!(out.contains("D Shared/addresses/db-01"), "{out}");
    assert!(!out.contains("Shared/tags/"), "{out}");
    assert!(!out.contains("Shared/security-rules/"), "{out}");
}

#[test]
fn modified_object_shows_field_change() {
    let out = diff("snap_a", "snap_b");
    assert!(out.contains("  -ip_netmask: 10.0.0.1/32\n"), "{out}");
    assert!(out.contains("  +ip_netmask: 10.0.0.10/32\n"), "{out}");
}

#[test]
fn header_shows_both_tsg_ids() {
    let out = diff("snap_a", "snap_b");
    assert!(out.contains("tsg 1111111111"), "{out}");
    assert!(out.contains("tsg 2222222222"), "{out}");
}

#[test]
fn each_change_is_reported_once() {
    let out = diff("snap_a", "snap_b");
    assert_eq!(out.matches("M Shared/addresses/web-01").count(), 1, "{out}");
}

#[test]
fn change_to_inherited_same_name_object_is_reported() {
    let out = diff("snap_dup_a", "snap_dup_b");
    assert!(out.contains("M Shared/tags/x (folder All)"), "{out}");
    assert!(out.contains("  -color: Red\n  +color: Green\n"), "{out}");
    assert!(!out.contains("Shared/tags/x\n"), "{out}");
}

#[test]
fn deleting_inherited_same_name_object_is_reported() {
    let out = diff("snap_dup_a", "snap_dup_c");
    assert!(out.contains("D Shared/tags/x (folder All)"), "{out}");
    assert!(!out.contains("no differences"), "{out}");
}

#[test]
fn duplicate_object_keys_fail_instead_of_hiding_one() {
    let out = scmuggler()
        .args(["diff", "-v"])
        .arg(fixture("snap_dup_key"))
        .arg(fixture("snap_dup_key"))
        .output()
        .expect("run scmuggler");
    assert!(errored(&out));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("duplicate"), "{err}");
}

fn diff_failure(a: &str, b: &str) -> String {
    let out = scmuggler()
        .args(["diff", "-v"])
        .arg(fixture(a))
        .arg(fixture(b))
        .output()
        .expect("run scmuggler");
    assert!(
        errored(&out),
        "diff should fail: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn unparseable_collection_fails_instead_of_reading_as_empty() {
    for (a, b) in [("snap_a", "snap_bad_yaml"), ("snap_bad_yaml", "snap_a")] {
        let err = diff_failure(a, b);
        assert!(err.contains("tags.yaml"), "{err}");
        assert!(err.contains("duplicate key"), "{err}");
        assert!(err.contains("line 3, column 3"), "{err}");
    }
}

#[test]
fn collection_that_is_not_a_sequence_fails() {
    let err = diff_failure("snap_a", "snap_not_array");
    assert!(err.contains("tags.yaml"), "{err}");
    assert!(err.contains("expected a YAML sequence"), "{err}");
}

#[test]
fn manifest_folder_without_a_directory_fails_instead_of_listing_deletes() {
    let whole = scratch_snapshot("nodir-whole", Some("- name: prod\n"));
    let truncated = scratch_snapshot("nodir-truncated", None);
    for (a, b) in [(&whole, &truncated), (&truncated, &whole)] {
        let out = run_diff(a, b);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(errored(&out), "{stdout}");
        assert!(!stdout.contains("D Shared/"), "{stdout}");
        assert!(!stdout.contains("A Shared/"), "{stdout}");
        assert!(stderr.contains("nodir-truncated"), "{stderr}");
        assert!(stderr.contains("Shared"), "{stderr}");
        assert!(stderr.contains("manifest.yaml"), "{stderr}");
    }
    std::fs::remove_dir_all(whole).unwrap();
    std::fs::remove_dir_all(truncated).unwrap();
}

/// A manifest from before item 11 does not list its collections, so a file
/// that is not there may never have been written or may be lost. Neither
/// means the collection is empty, so the other side's objects are not
/// reported as added.
#[test]
fn a_missing_collection_file_is_not_compared_when_the_manifest_lists_no_collections() {
    let old = scratch_snapshot("nofile-old", Some("[]\n"));
    std::fs::remove_file(old.join("Shared/tags.yaml")).unwrap();
    let new = scratch_snapshot("nofile-new", Some("- name: prod\n"));
    for (a, b) in [(&old, &new), (&new, &old)] {
        let out = run_diff(a, b);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(
            changes(&out),
            [
                format!(
                    "? Shared/tags: no file in {} (its manifest is from before collections \
                     were listed, so the file was never written or is lost), not compared",
                    old.display()
                ),
                "no differences in what was compared; 1 marked `?` not compared".to_string()
            ]
        );
    }
    let neither = run_diff(&old, &old);
    assert_eq!(neither.status.code(), Some(0));
    assert_eq!(changes(&neither), ["no differences"]);
    std::fs::remove_dir_all(old).unwrap();
    std::fs::remove_dir_all(new).unwrap();
}

/// Adds the `collections` list an export writes since item 11.
fn list_collections(snapshot: &Path, names: &[&str]) {
    let path = snapshot.join("manifest.yaml");
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str("collections:\n");
    for name in names {
        text.push_str(&format!("  - {name}\n"));
    }
    std::fs::write(path, text).unwrap();
}

/// When the manifest lists a collection, its file must be there. A missing
/// one means the snapshot is damaged, and reading it as empty would report
/// every object of the other side as added or deleted.
#[test]
fn a_missing_file_of_a_collection_the_manifest_lists_fails() {
    let damaged = scratch_snapshot("listed-nofile", Some("[]\n"));
    list_collections(&damaged, &["tags"]);
    std::fs::remove_file(damaged.join("Shared/tags.yaml")).unwrap();
    let whole = scratch_snapshot("listed-whole", Some("- name: prod\n"));
    for (a, b) in [(&damaged, &whole), (&whole, &damaged)] {
        let out = run_diff(a, b);
        assert!(errored(&out));
        assert!(out.stdout.is_empty(), "nothing is printed before a failure");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("listed-nofile"), "{stderr}");
        assert!(stderr.contains("lists the collection tags"), "{stderr}");
        assert!(stderr.contains("folder Shared has no file"), "{stderr}");
    }
    std::fs::remove_dir_all(damaged).unwrap();
    std::fs::remove_dir_all(whole).unwrap();
}

/// A collection the manifest's own list leaves out was not exported. That
/// is the one case where a missing file is expected, and it is still not
/// read as empty.
#[test]
fn a_collection_the_manifest_does_not_list_is_not_compared() {
    let narrow = scratch_snapshot("unlisted-narrow", None);
    std::fs::create_dir_all(narrow.join("Shared")).unwrap();
    std::fs::write(narrow.join("Shared/addresses.yaml"), "[]\n").unwrap();
    list_collections(&narrow, &["addresses"]);
    let full = scratch_snapshot("unlisted-full", Some("- name: prod\n"));
    std::fs::write(full.join("Shared/addresses.yaml"), "- name: a\n").unwrap();
    let out = run_diff(&narrow, &full);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        changes(&out),
        [
            "A Shared/addresses/a".to_string(),
            format!(
                "? Shared/tags: not exported to {} (its manifest does not list this \
                 collection), not compared",
                narrow.display()
            ),
        ]
    );
    std::fs::remove_dir_all(narrow).unwrap();
    std::fs::remove_dir_all(full).unwrap();
}

#[test]
fn collection_item_that_is_not_an_object_fails() {
    let good = scratch_snapshot("scalar-good", Some("- name: prod\n"));
    let bad = scratch_snapshot("scalar-bad", Some("- oops\n"));
    let out = run_diff(&good, &bad);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(errored(&out));
    assert!(stderr.contains("tags.yaml"), "{stderr}");
    assert!(stderr.contains("item 0"), "{stderr}");
    std::fs::remove_dir_all(good).unwrap();
    std::fs::remove_dir_all(bad).unwrap();
}

/// Numbers compare by their text, so a different spelling of an equal number
/// is a modification. This pins the documented behavior.
#[test]
fn numbers_spelled_differently_are_reported_as_modified() {
    let a = scratch_snapshot(
        "num-a",
        Some("- name: t\n  weight: 1.0\n  count: 100\n- name: same\n  count: 7\n"),
    );
    let b = scratch_snapshot(
        "num-b",
        Some("- name: t\n  weight: 1.00\n  count: 1e2\n- name: same\n  count: 7\n"),
    );
    let out = run_diff(&a, &b);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(finished(&out));
    assert!(stdout.contains("M Shared/tags/t"), "{stdout}");
    assert!(
        stdout.contains("  -count: 100\n  +count: 1e2\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("  -weight: 1.0\n  +weight: 1.00\n"),
        "{stdout}"
    );
    assert!(!stdout.contains("Shared/tags/same"), "{stdout}");
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

#[test]
fn control_characters_in_labels_are_escaped() {
    let a = scratch_snapshot("esc-a", Some("[]\n"));
    let b = scratch_snapshot(
        "esc-b",
        Some(
            "- name: \"x\\u001b[31mRED\\u001b[2K\"\n  folder: \"All\\u001b[1A\"\n  \
             snippet: \"s\\rnip\\u009b\"\n- name: \"line\\nbreak\"\n",
        ),
    );
    let out = run_diff(&a, &b);
    assert!(finished(&out));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains(
            r"A Shared/tags/x\u{1b}[31mRED\u{1b}[2K (folder All\u{1b}[1A, snippet s\u{d}nip\u{9b})"
        ),
        "{stdout:?}"
    );
    assert!(
        stdout.contains(r"A Shared/tags/line\u{a}break"),
        "{stdout:?}"
    );
    assert!(
        !stdout.chars().any(|c| c.is_control() && c != '\n'),
        "{stdout:?}"
    );

    let dup = scratch_snapshot(
        "esc-dup",
        Some("- name: \"d\\u001b[2K\"\n  v: 1\n- name: \"d\\u001b[2K\"\n  v: 2\n"),
    );
    let out = run_diff(&a, &dup);
    assert!(errored(&out));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains(r"d\u{1b}[2K"), "{stderr:?}");
    assert!(!stderr.contains('\u{1b}'), "{stderr:?}");
    for dir in [a, b, dup] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// Characters that must never reach the terminal from snapshot content.
fn unsafe_for_terminal(c: char) -> bool {
    (c.is_control() && c != '\n')
        || matches!(
            c,
            '\u{061c}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        )
}

#[test]
fn control_characters_in_a_modified_object_body_are_escaped() {
    let a = scratch_snapshot(
        "esc-body-a",
        Some("- name: t\n  comments: plain\n  \"k\\u009bey\\u007f\": 1\n"),
    );
    let b = scratch_snapshot(
        "esc-body-b",
        Some(
            "- name: t\n  comments: \"x\\u009b2Jy\\u007f\\u001b[31m\\u202e\\u2028z\"\n  \
             \"k\\u009bey\\u007f\": 2\n",
        ),
    );
    let out = run_diff(&a, &b);
    assert!(finished(&out));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("M Shared/tags/t"), "{stdout:?}");
    assert!(
        stdout.contains(r#"  +comments: "x\u009b2Jy\u007f\u001b[31m\u202e\u2028z""#),
        "{stdout:?}"
    );
    assert!(stdout.contains(r#"  -"k\u009bey\u007f": 1"#), "{stdout:?}");
    assert!(stdout.contains(r#"  +"k\u009bey\u007f": 2"#), "{stdout:?}");
    assert!(!stdout.chars().any(unsafe_for_terminal), "{stdout:?}");
    for dir in [a, b] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn bidi_and_line_separator_characters_in_labels_are_escaped() {
    let a = scratch_snapshot("esc-bidi-a", Some("[]\n"));
    let b = scratch_snapshot(
        "esc-bidi-b",
        Some("- name: \"a\\u2028D Shared/tags/fake\\u202e\\u2066\\u200f\"\n"),
    );
    let out = run_diff(&a, &b);
    assert!(finished(&out));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains(r"A Shared/tags/a\u{2028}D Shared/tags/fake\u{202e}\u{2066}\u{200f}"),
        "{stdout:?}"
    );
    assert!(!stdout.chars().any(unsafe_for_terminal), "{stdout:?}");
    for dir in [a, b] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn control_characters_in_the_tsg_id_header_are_escaped() {
    let a = scratch_snapshot("esc-tsg-a", Some("[]\n"));
    let b = scratch_snapshot("esc-tsg-b", Some("[]\n"));
    std::fs::write(
        b.join("manifest.yaml"),
        manifest(r#""1\u001b[2K\u202e""#, "Shared"),
    )
    .unwrap();
    for (x, y, sign) in [(&a, &b, "+++"), (&b, &a, "---")] {
        let out = run_diff(x, y);
        assert!(finished(&out));
        let stdout = String::from_utf8(out.stdout).unwrap();
        let header = stdout
            .lines()
            .find(|l| l.starts_with(sign))
            .unwrap_or_default();
        assert!(header.ends_with(r"(tsg 1\u{1b}[2K\u{202e})"), "{stdout:?}");
        assert!(!stdout.chars().any(unsafe_for_terminal), "{stdout:?}");
    }
    for dir in [a, b] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn object_named_question_mark_does_not_collide_with_a_nameless_one() {
    let a = scratch_snapshot("qmark-a", Some("- name: \"?\"\n  v: 1\n- v: 2\n"));
    let b = scratch_snapshot("qmark-b", Some("- name: \"?\"\n  v: 1\n- v: 3\n"));
    let out = run_diff(&a, &b);
    assert!(finished(&out), "{}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("Shared/tags/(no name)"), "{stdout}");
    assert!(!stdout.contains("Shared/tags/?"), "{stdout}");
    for dir in [a, b] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// Objects without a name are matched by their whole content, so several of
/// them in one file do not collide, the order of the file does not matter,
/// and identical copies are counted. A changed one is a delete and an add,
/// each printed with its content, and stderr says how they were matched.
#[test]
fn objects_without_a_name_are_matched_by_content() {
    let a = scratch_snapshot(
        "nameless-a",
        Some("- v: 1\n- v: 2\n- v: 2\n- name: named\n- v: 4\n"),
    );
    let b = scratch_snapshot(
        "nameless-b",
        Some("- v: 4\n- name: named\n- v: 2\n- v: 3\n- v: 1\n"),
    );
    let out = run_diff(&a, &b);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        changes(&out),
        [
            "A Shared/tags/(no name)",
            "  +v: 3",
            "D Shared/tags/(no name)",
            "  -v: 2"
        ]
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    for side in [&a, &b] {
        let warning = format!(
            "warning: {}: Shared/tags holds 4 object(s) without a name",
            side.display()
        );
        assert!(stderr.contains(&warning), "{stderr}");
    }

    let same = run_diff(&a, &a);
    assert_eq!(same.status.code(), Some(0));
    assert_eq!(changes(&same), ["no differences"]);
    for dir in [a, b] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// The content of a nameless object is escaped like every other line.
#[test]
fn the_content_of_a_nameless_object_is_escaped() {
    let a = scratch_snapshot("nameless-esc-a", Some("[]\n"));
    let b = scratch_snapshot("nameless-esc-b", Some("- v: \"a\\u001b[2Jb\"\n"));
    let out = run_diff(&a, &b);
    let stdout = String::from_utf8(out.stdout.clone()).unwrap();
    assert!(!stdout.contains('\u{1b}'), "{stdout:?}");
    assert_eq!(
        changes(&out),
        ["A Shared/tags/(no name)", "  +v: \"a\\u001b[2Jb\""]
    );
    for dir in [a, b] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn manifest_error_names_the_snapshot_that_failed() {
    let good = scratch_snapshot("man-good", Some("[]\n"));
    let missing = good.with_file_name("man-missing");
    let _ = std::fs::remove_dir_all(&missing);
    let broken = scratch_snapshot("man-broken", Some("[]\n"));
    std::fs::write(broken.join("manifest.yaml"), "tsg_id: \"1\n").unwrap();
    for (a, b, bad) in [
        (&good, &missing, "man-missing"),
        (&missing, &good, "man-missing"),
        (&good, &broken, "man-broken"),
        (&broken, &good, "man-broken"),
    ] {
        let out = run_diff(a, b);
        assert!(errored(&out));
        let stderr = String::from_utf8_lossy(&out.stderr);
        let first = stderr.lines().next().unwrap_or_default();
        assert!(first.contains(bad), "{stderr}");
        assert!(first.contains("manifest.yaml"), "{stderr}");
    }
    for dir in [good, broken] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn unreadable_collection_file_fails_instead_of_listing_deletes() {
    let whole = scratch_snapshot("unread-whole", Some("- name: prod\n"));
    let as_dir = scratch_snapshot("unread-dir", None);
    std::fs::create_dir_all(as_dir.join("Shared/tags.yaml")).unwrap();
    let not_utf8 = scratch_snapshot("unread-utf8", Some("[]\n"));
    std::fs::write(not_utf8.join("Shared/tags.yaml"), b"- name: \xff\n").unwrap();
    for bad in [&as_dir, &not_utf8] {
        let out = run_diff(&whole, bad);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(errored(&out), "{stdout}");
        assert!(!stdout.contains("D Shared/"), "{stdout}");
        assert!(stderr.contains("tags.yaml"), "{stderr}");
    }
    for dir in [whole, as_dir, not_utf8] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn bidi_and_line_separator_characters_in_a_manifest_folder_name_never_reach_the_terminal() {
    for (i, folder) in [r"Sh\u202ederah\u2028X", r"a\u2066b", r"a\u200fb\u061c"]
        .iter()
        .enumerate()
    {
        let a = scratch_snapshot(&format!("esc-folder-a{i}"), Some("[]\n"));
        let b = scratch_snapshot(&format!("esc-folder-b{i}"), Some("- name: t\n"));
        let manifest = manifest("\"1\"", &format!("\"{folder}\""));
        for dir in [&a, &b] {
            std::fs::write(dir.join("manifest.yaml"), &manifest).unwrap();
        }
        for (x, y) in [(&a, &b), (&b, &a)] {
            let out = run_diff(x, y);
            assert!(errored(&out));
            let stdout = String::from_utf8(out.stdout).unwrap();
            let stderr = String::from_utf8(out.stderr).unwrap();
            assert!(stderr.contains("manifest.yaml"), "{stderr:?}");
            assert!(stderr.contains("folders[0]"), "{stderr:?}");
            assert!(!stdout.chars().any(unsafe_for_terminal), "{stdout:?}");
            assert!(!stderr.chars().any(unsafe_for_terminal), "{stderr:?}");
        }
        for dir in [a, b] {
            std::fs::remove_dir_all(dir).unwrap();
        }
    }
}

#[test]
fn modified_object_has_no_missing_newline_marker() {
    let a = scratch_snapshot("nonl-a", Some("- name: t\n  z: 1\n"));
    let b = scratch_snapshot("nonl-b", Some("- name: t\n  z: 2\n"));
    let out = run_diff(&a, &b);
    assert!(finished(&out));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("M Shared/tags/t\n"), "{stdout}");
    assert!(
        stdout.contains("   name: t\n  -z: 1\n  +z: 2\n"),
        "{stdout}"
    );
    assert!(stdout.ends_with("  +z: 2\n"), "{stdout}");
    assert!(!stdout.contains("No newline"), "{stdout}");
    for dir in [a, b] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn object_defined_in_the_listed_folder_has_no_folder_qualifier() {
    let a = scratch_snapshot("own-folder-a", Some("[]\n"));
    let b = scratch_snapshot("own-folder-b", Some("- name: t\n  folder: Shared\n"));
    let out = run_diff(&a, &b);
    assert!(finished(&out));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.lines().any(|l| l == "A Shared/tags/t"), "{stdout}");
    assert!(!stdout.contains("(folder"), "{stdout}");
    for dir in [a, b] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn object_without_a_folder_field_pairs_with_the_copy_naming_the_listed_folder() {
    let a = scratch_snapshot("nofolder-a", Some("- name: t\n  folder: Shared\n"));
    let b = scratch_snapshot("nofolder-b", Some("- name: t\n"));
    let out = run_diff(&a, &b);
    assert!(finished(&out));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.lines().any(|l| l == "M Shared/tags/t"), "{stdout}");
    assert!(stdout.contains("  -folder: Shared\n"), "{stdout}");
    assert!(!stdout.contains("A Shared/tags/t"), "{stdout}");
    assert!(!stdout.contains("D Shared/tags/t"), "{stdout}");
    for dir in [a, b] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn object_with_and_without_the_listed_folder_in_one_file_is_a_duplicate() {
    let a = scratch_snapshot(
        "nofolder-dup",
        Some("- name: t\n  folder: Shared\n- name: t\n"),
    );
    let out = run_diff(&a, &a);
    assert!(errored(&out));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("duplicate object Shared/tags/t "),
        "{stderr}"
    );
    std::fs::remove_dir_all(a).unwrap();
}

#[test]
fn folder_with_json_collection_files_fails_instead_of_listing_deletes() {
    let half = scratch_snapshot("half-migrated", None);
    std::fs::create_dir_all(half.join("Shared")).unwrap();
    std::fs::write(half.join("Shared/tags.json"), "[]\n").unwrap();
    let a = fixture("snap_a");
    for (left, right) in [(&a, &half), (&half, &a)] {
        let out = run_diff(left, right);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(errored(&out), "{stderr}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!stdout.contains("Shared/tags/"), "{stdout}");
        assert!(stderr.contains("tags.json"), "{stderr}");
        assert!(stderr.contains("export it again"), "{stderr}");
    }
    std::fs::remove_dir_all(&half).unwrap();
}

/// Writes a scratch snapshot from `(folder name, directory, tags.yaml text)`
/// entries. `folders` is the text of the manifest's `folders` value.
fn multi_folder_snapshot(name: &str, folders: &str, files: &[(&str, &str)]) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("diff-cli")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("manifest.yaml"),
        format!(
            "tsg_id: \"1\"\nexported_at: \"2026-12-04T00:00:00Z\"\ntool_version: \"0.1.0\"\n\
             folders:{folders}"
        ),
    )
    .unwrap();
    for (folder_dir, tags) in files {
        std::fs::create_dir_all(dir.join(folder_dir)).unwrap();
        std::fs::write(dir.join(folder_dir).join("tags.yaml"), tags).unwrap();
    }
    dir
}

/// The `folders` value of a manifest that lists each name in the mapping
/// form, with the name as its directory. A list of bare strings would mark
/// the snapshot as written before folder discovery.
fn listed(names: &[&str]) -> String {
    let mut out = String::from("\n");
    for n in names {
        out.push_str(&format!("  - dir: {n}\n    name: {n}\n"));
    }
    out
}

fn diff_with(a: &Path, b: &Path, extra: &[&str]) -> std::process::Output {
    scmuggler()
        .args(["diff", "-v"])
        .arg(a)
        .arg(b)
        .args(extra)
        .output()
        .expect("run scmuggler")
}

fn stdout_of(out: &std::process::Output) -> String {
    assert!(finished(out), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout.clone()).unwrap()
}

#[test]
fn a_folder_is_read_from_the_directory_its_manifest_names() {
    let a = multi_folder_snapshot(
        "mapped-a",
        "\n  - dir: a%2Fb\n    name: a/b\n",
        &[("a%2Fb", "- color: Red\n  name: prod\n")],
    );
    let b = multi_folder_snapshot(
        "mapped-b",
        "\n  - dir: other-dir\n    name: a/b\n",
        &[("other-dir", "- color: Blue\n  name: prod\n")],
    );
    let stdout = stdout_of(&run_diff(&a, &b));
    assert_eq!(stdout.matches("M a/b/tags/prod\n").count(), 1, "{stdout}");
    assert!(
        stdout.contains("  -color: Red\n  +color: Blue\n"),
        "{stdout}"
    );
    assert!(!stdout.contains("a%2Fb"), "{stdout}");
    assert!(!stdout.contains("other-dir"), "{stdout}");
    assert!(!stdout.contains("\nA "), "{stdout}");
    assert!(!stdout.contains("\nD "), "{stdout}");
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

#[test]
fn a_directory_the_manifest_does_not_list_is_not_read() {
    let a = multi_folder_snapshot(
        "unlisted-a",
        &listed(&["Shared"]),
        &[
            ("Shared", "- name: prod\n"),
            ("Stray", "- name: stray\n"),
            ("a%2Fb", "- name: stray\n"),
        ],
    );
    let b = multi_folder_snapshot(
        "unlisted-b",
        "\n  - Shared\n  - dir: x\n    name: Stray\n",
        &[("Shared", "- name: prod\n"), ("x", "- name: new\n")],
    );
    let stdout = stdout_of(&run_diff(&a, &b));
    assert!(stdout.contains("A Stray/tags/new\n"), "{stdout}");
    assert!(!stdout.contains("stray"), "{stdout}");
    assert_eq!(
        stdout.lines().skip(2).collect::<Vec<_>>(),
        [
            format!("folder Stray is only in {}", b.display()),
            "A Stray/tags/new".to_string()
        ]
    );
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

#[test]
fn folders_are_compared_once_each_in_manifest_order() {
    let a = multi_folder_snapshot(
        "multi-a",
        &listed(&["All", "Shared", "Gone"]),
        &[
            ("All", "- name: one\n"),
            ("Shared", "- name: two\n"),
            ("Gone", "- name: three\n"),
        ],
    );
    let b = multi_folder_snapshot(
        "multi-b",
        &listed(&["New", "Shared", "All"]),
        &[
            ("New", "- name: four\n"),
            ("Shared", "- name: two-b\n"),
            ("All", "- name: one-b\n"),
        ],
    );
    let stdout = stdout_of(&run_diff(&a, &b));
    let changes: Vec<&str> = stdout.lines().skip(2).collect();
    assert_eq!(
        changes,
        [
            "A All/tags/one-b".to_string(),
            "D All/tags/one".to_string(),
            "A Shared/tags/two-b".to_string(),
            "D Shared/tags/two".to_string(),
            format!("folder Gone is only in {}", a.display()),
            "D Gone/tags/three".to_string(),
            format!("folder New is only in {}", b.display()),
            "A New/tags/four".to_string(),
        ]
    );
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

#[test]
fn the_folder_filter_limits_the_diff_and_rejects_unknown_names() {
    let a = multi_folder_snapshot(
        "filter-a",
        &listed(&["All", "Shared"]),
        &[("All", "- name: one\n"), ("Shared", "- name: two\n")],
    );
    let b = multi_folder_snapshot(
        "filter-b",
        &listed(&["All", "Shared", "New"]),
        &[
            ("All", "[]\n"),
            ("Shared", "[]\n"),
            ("New", "- name: fresh\n"),
        ],
    );
    let stdout = stdout_of(&diff_with(&a, &b, &["--folder", "Shared"]));
    assert_eq!(
        stdout.lines().skip(2).collect::<Vec<_>>(),
        ["D Shared/tags/two"]
    );
    let stdout = stdout_of(&diff_with(
        &a,
        &b,
        &["--folder", "New", "--folder", "All", "--folder", "New"],
    ));
    assert_eq!(
        stdout.lines().skip(2).collect::<Vec<_>>(),
        [
            "D All/tags/one".to_string(),
            format!("folder New is only in {}", b.display()),
            "A New/tags/fresh".to_string()
        ]
    );

    let out = diff_with(&a, &b, &["--folder", "shared"]);
    assert!(errored(&out));
    assert!(out.stdout.is_empty(), "nothing printed before the error");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--folder `shared`"), "{stderr}");
    assert!(stderr.contains("Folders: All, Shared, New"), "{stderr}");
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

#[test]
fn a_mapped_folder_without_its_directory_fails_and_names_both() {
    let whole = multi_folder_snapshot(
        "mapped-nodir-whole",
        "\n  - dir: a%2Fb\n    name: a/b\n",
        &[("a%2Fb", "- name: prod\n")],
    );
    let broken = multi_folder_snapshot(
        "mapped-nodir-broken",
        "\n  - dir: a%2Fb\n    name: a/b\n",
        &[],
    );
    let out = run_diff(&whole, &broken);
    assert!(errored(&out));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("lists folder a/b"), "{stderr}");
    assert!(stderr.contains("no directory a%2Fb"), "{stderr}");
    assert!(!String::from_utf8_lossy(&out.stdout).contains("D "));
    std::fs::remove_dir_all(whole).unwrap();
    std::fs::remove_dir_all(broken).unwrap();
}

fn write_rules(snapshot: &Path, dir: &str, text: &str) {
    std::fs::write(snapshot.join(dir).join("security-rules.yaml"), text).unwrap();
}

fn changes(out: &std::process::Output) -> Vec<String> {
    stdout_of(out).lines().skip(2).map(str::to_string).collect()
}

#[test]
fn a_collection_one_export_could_not_list_is_not_compared() {
    let has = multi_folder_snapshot("unavail-has", "\n  - links\n", &[("links", "- name: t1\n")]);
    write_rules(&has, "links", "- name: r1\n");
    let lacks = multi_folder_snapshot(
        "unavail-lacks",
        "\n  - dir: links\n    name: links\n    unavailable:\n      - security-rules\n",
        &[("links", "- name: t2\n")],
    );
    let note = format!(
        "? links/security-rules: not available in {} (the API did not list it), not compared",
        lacks.display()
    );
    assert_eq!(
        changes(&run_diff(&has, &lacks)),
        ["A links/tags/t2", "D links/tags/t1", note.as_str()]
    );
    assert_eq!(
        changes(&run_diff(&lacks, &has)),
        ["A links/tags/t1", "D links/tags/t2", note.as_str()]
    );
    std::fs::remove_dir_all(has).unwrap();
    std::fs::remove_dir_all(lacks).unwrap();
}

#[test]
fn an_uncompared_collection_is_not_reported_as_no_differences() {
    let has = multi_folder_snapshot("unavail-clean-has", "\n  - links\n", &[("links", "[]\n")]);
    write_rules(&has, "links", "- name: r1\n");
    let lacks = multi_folder_snapshot(
        "unavail-clean-lacks",
        "\n  - dir: links\n    name: links\n    unavailable:\n      - security-rules\n",
        &[("links", "[]\n")],
    );
    for (a, b) in [(&has, &lacks), (&lacks, &has)] {
        let lines = changes(&run_diff(a, b));
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(
            lines[0].starts_with("? links/security-rules: "),
            "{lines:?}"
        );
        assert_eq!(
            lines[1],
            "no differences in what was compared; 1 marked `?` not compared"
        );
    }
    std::fs::remove_dir_all(has).unwrap();
    std::fs::remove_dir_all(lacks).unwrap();
}

#[test]
fn a_collection_neither_export_could_list_is_no_difference() {
    let folders = "\n  - dir: links\n    name: links\n    unavailable:\n      - security-rules\n";
    let a = multi_folder_snapshot("unavail-both-a", folders, &[("links", "- name: t1\n")]);
    let b = multi_folder_snapshot("unavail-both-b", folders, &[("links", "- name: t1\n")]);
    write_rules(&a, "links", "- name: left-over\n");
    assert_eq!(changes(&run_diff(&a, &b)), ["no differences"]);
    assert_eq!(changes(&run_diff(&b, &a)), ["no differences"]);
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

#[test]
fn a_folder_one_export_skipped_is_not_compared() {
    let has = multi_folder_snapshot(
        "skipped-has",
        "\n  - All\n  - links\n",
        &[("All", "- name: one\n"), ("links", "- name: t1\n")],
    );
    let lacks = multi_folder_snapshot(
        "skipped-lacks",
        "\n  - All\nskipped_folders:\n  - links\n",
        &[("All", "- name: one\n")],
    );
    let note = format!(
        "? links: skipped by the export of {} (the API listed no collection for it), not compared",
        lacks.display()
    );
    let tail = "no differences in what was compared; 1 marked `?` not compared";
    assert_eq!(changes(&run_diff(&has, &lacks)), [note.as_str(), tail]);
    assert_eq!(changes(&run_diff(&lacks, &has)), [note.as_str(), tail]);
    assert_eq!(
        changes(&diff_with(&lacks, &has, &["--folder", "links"])),
        [note.as_str(), tail]
    );
    std::fs::remove_dir_all(has).unwrap();
    std::fs::remove_dir_all(lacks).unwrap();
}

#[test]
fn a_folder_both_exports_skipped_is_no_difference_and_cannot_be_named() {
    let folders = "\n  - All\nskipped_folders:\n  - links\n";
    let a = multi_folder_snapshot("skipped-both-a", folders, &[("All", "- name: one\n")]);
    let b = multi_folder_snapshot("skipped-both-b", folders, &[("All", "- name: one\n")]);
    assert_eq!(changes(&run_diff(&a, &b)), ["no differences"]);
    let out = diff_with(&a, &b, &["--folder", "links"]);
    assert!(errored(&out));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--folder `links` was skipped by the export"),
        "{stderr}"
    );
    assert!(!stderr.contains("on neither side;"), "{stderr}");
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

#[test]
fn a_folder_left_out_by_an_export_filter_is_not_compared() {
    let full = multi_folder_snapshot(
        "filtered-full",
        "\n  - All\n  - AWS\n",
        &[("All", "- name: one\n"), ("AWS", "- name: two\n")],
    );
    let filtered = multi_folder_snapshot(
        "filtered-part",
        "\n  - All\nfilter:\n  - All\n",
        &[("All", "- name: one-b\n")],
    );
    let note = format!(
        "? AWS: not exported to {} (that export was limited with --folder), not compared",
        filtered.display()
    );
    assert_eq!(
        changes(&run_diff(&full, &filtered)),
        ["A All/tags/one-b", "D All/tags/one", note.as_str()]
    );
    assert_eq!(
        changes(&run_diff(&filtered, &full)),
        ["A All/tags/one", "D All/tags/one-b", note.as_str()]
    );
    assert_eq!(
        changes(&diff_with(&full, &filtered, &["--folder", "AWS"])),
        [
            note.as_str(),
            "no differences in what was compared; 1 marked `?` not compared"
        ]
    );
    std::fs::remove_dir_all(full).unwrap();
    std::fs::remove_dir_all(filtered).unwrap();
}

#[test]
fn the_folder_filter_accepts_the_listed_name_a_manifest_records() {
    let a = multi_folder_snapshot(
        "listed-a",
        "\n  - All\n  - dir: Shared\n    listed_as: Prisma Access\n    name: Shared\n",
        &[("All", "- name: one\n"), ("Shared", "- name: two\n")],
    );
    let b = multi_folder_snapshot(
        "listed-b",
        "\n  - All\n  - Shared\n",
        &[("All", "[]\n"), ("Shared", "[]\n")],
    );
    for (x, y, line) in [(&a, &b, "D Shared/tags/two"), (&b, &a, "A Shared/tags/two")] {
        assert_eq!(
            changes(&diff_with(x, y, &["--folder", "Prisma Access"])),
            [line]
        );
    }
    let out = diff_with(&b, &b, &["--folder", "Prisma Access"]);
    assert!(errored(&out));
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

#[test]
fn a_folder_missing_from_a_snapshot_written_before_folder_discovery_is_not_compared() {
    let old = multi_folder_snapshot(
        "legacy-old",
        "\n  - Shared\n",
        &[("Shared", "- name: one\n")],
    );
    let new = multi_folder_snapshot(
        "legacy-new",
        &listed(&["All", "Shared"]),
        &[("All", "- name: up\n"), ("Shared", "- name: one\n")],
    );
    let note = format!(
        "? All: not exported to {} (written before folder discovery, when an export covered \
         only the folders it lists), not compared",
        old.display()
    );
    let tail = "no differences in what was compared; 1 marked `?` not compared";
    for (x, y) in [(&old, &new), (&new, &old)] {
        let lines = changes(&run_diff(x, y));
        assert_eq!(lines, [note.as_str(), tail]);
        assert!(!lines.iter().any(|l| l.starts_with("folder ")), "{lines:?}");
    }
    std::fs::remove_dir_all(old).unwrap();
    std::fs::remove_dir_all(new).unwrap();
}

#[test]
fn a_folder_only_one_full_export_lists_is_a_difference_even_when_it_is_empty() {
    let a = multi_folder_snapshot(
        "empty-extra-a",
        &listed(&["All"]),
        &[("All", "- name: one\n")],
    );
    let b = multi_folder_snapshot(
        "empty-extra-b",
        &listed(&["All", "New"]),
        &[("All", "- name: one\n"), ("New", "[]\n")],
    );
    for (x, y) in [(&a, &b), (&b, &a)] {
        assert_eq!(
            changes(&run_diff(x, y)),
            [format!("folder New is only in {}", b.display())]
        );
    }
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

#[test]
fn an_unavailable_collection_in_a_folder_only_one_snapshot_lists_gets_no_note() {
    let a = multi_folder_snapshot(
        "one-sided-refused-a",
        &listed(&["All"]),
        &[("All", "- name: one\n")],
    );
    let b = multi_folder_snapshot(
        "one-sided-refused-b",
        "\n  - dir: All\n    name: All\n  - dir: New\n    name: New\n    unavailable:\n      \
         - security-rules\n",
        &[("All", "- name: one\n"), ("New", "- name: t\n")],
    );
    for (x, y, line) in [(&a, &b, "A New/tags/t"), (&b, &a, "D New/tags/t")] {
        assert_eq!(
            changes(&run_diff(x, y)),
            [
                format!("folder New is only in {}", b.display()),
                line.to_string()
            ]
        );
    }
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

/// A scratch snapshot with one folder `Shared` and the given
/// `security-rules.yaml` text. With `records_order`, the manifest lists the
/// rulebases under `ordered_collections`, as an export does since item 9.
fn rules_snapshot(name: &str, records_order: bool, rules: &str) -> PathBuf {
    let mut folders = listed(&["Shared"]);
    if records_order {
        folders.push_str("ordered_collections:\n  - security-rules\n  - security-rules-post\n");
    }
    let dir = multi_folder_snapshot(name, &folders, &[("Shared", "[]\n")]);
    write_rules(&dir, "Shared", rules);
    dir
}

fn rule_list(names: &[&str]) -> String {
    names
        .iter()
        .map(|n| format!("- action: allow\n  name: {n}\n"))
        .collect()
}

#[test]
fn a_moved_rule_is_reported_as_an_order_change() {
    let a = rules_snapshot(
        "order-a",
        true,
        &rule_list(&["r1", "r2", "r3", "r4", "r5", "r6"]),
    );
    let b = rules_snapshot(
        "order-b",
        true,
        &rule_list(&["r1", "r2", "r3", "r4", "r6", "r5"]),
    );
    assert_eq!(
        changes(&run_diff(&a, &b)),
        [
            "O Shared/security-rules: order changed",
            "  @@ -3,4 +3,4 @@",
            "   r3",
            "   r4",
            "  -r5",
            "   r6",
            "  +r5",
        ]
    );
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

#[test]
fn the_same_rule_order_is_no_difference() {
    let a = rules_snapshot("order-same-a", true, &rule_list(&["r2", "r1"]));
    let b = rules_snapshot("order-same-b", true, &rule_list(&["r2", "r1"]));
    assert_eq!(changes(&run_diff(&a, &b)), ["no differences"]);
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

#[test]
fn an_added_and_a_deleted_rule_alone_are_not_an_order_change() {
    let a = rules_snapshot("order-add-a", true, &rule_list(&["r1", "old", "r2"]));
    let b = rules_snapshot("order-add-b", true, &rule_list(&["new", "r1", "r2"]));
    assert_eq!(
        changes(&run_diff(&a, &b)),
        [
            "A Shared/security-rules/new [position 1 of 3, at the top]",
            "D Shared/security-rules/old [was position 2 of 3, after r1]"
        ]
    );
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

#[test]
fn an_order_change_is_reported_next_to_adds_changes_and_deletes() {
    let a = rules_snapshot("order-mix-a", true, &rule_list(&["r1", "old", "r2"]));
    let b = rules_snapshot(
        "order-mix-b",
        true,
        "- action: allow\n  name: r2\n- action: deny\n  name: r1\n- action: allow\n  name: new\n",
    );
    let lines = changes(&run_diff(&a, &b));
    assert_eq!(
        lines[0],
        "A Shared/security-rules/new [position 3 of 3, after r1]"
    );
    assert_eq!(lines[1], "M Shared/security-rules/r1");
    let rest: Vec<&str> = lines
        .iter()
        .map(String::as_str)
        .skip_while(|l| !l.starts_with("D "))
        .collect();
    assert_eq!(
        rest,
        [
            "D Shared/security-rules/old [was position 2 of 3, after r1]",
            "O Shared/security-rules: order changed",
            "  @@ -1,3 +1,3 @@",
            "  -r1",
            "  -old",
            "   r2",
            "  +r1",
            "  +new",
        ]
    );
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

#[test]
fn the_file_order_of_a_collection_that_is_not_a_rulebase_is_ignored() {
    let folders = format!(
        "{}ordered_collections:\n  - security-rules\n  - tags\n",
        listed(&["Shared"])
    );
    let a = multi_folder_snapshot(
        "order-tags-a",
        &folders,
        &[("Shared", "- name: t1\n- name: t2\n")],
    );
    let b = multi_folder_snapshot(
        "order-tags-b",
        &folders,
        &[("Shared", "- name: t2\n- name: t1\n")],
    );
    assert_eq!(changes(&run_diff(&a, &b)), ["no differences"]);
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

#[test]
fn rule_order_is_not_compared_with_a_snapshot_that_does_not_record_it() {
    let sorted = rules_snapshot("order-old", false, &rule_list(&["r1", "r2"]));
    let ordered = rules_snapshot("order-new", true, &rule_list(&["r2", "r1"]));
    let note = format!(
        "? Shared/security-rules: order not compared ({} was exported before rule order \
         was kept; export it again)",
        sorted.display()
    );
    for (a, b) in [(&sorted, &ordered), (&ordered, &sorted)] {
        assert_eq!(
            changes(&run_diff(a, b)),
            [
                note.as_str(),
                "no differences in what was compared; 1 marked `?` not compared"
            ]
        );
    }
    let neither = "? Shared/security-rules: order not compared (neither snapshot records \
                   rule order; export them again)";
    assert_eq!(
        changes(&run_diff(&sorted, &sorted)),
        [
            neither,
            "no differences in what was compared; 1 marked `?` not compared"
        ]
    );
    std::fs::remove_dir_all(sorted).unwrap();
    std::fs::remove_dir_all(ordered).unwrap();
}

#[test]
fn fewer_than_two_shared_rules_have_no_order_to_compare() {
    let old = rules_snapshot("order-one-old", false, &rule_list(&["r1", "gone"]));
    let new = rules_snapshot("order-one-new", true, &rule_list(&["added", "r1"]));
    assert_eq!(
        changes(&run_diff(&old, &new)),
        [
            "A Shared/security-rules/added [position 1 of 2, at the top]",
            "D Shared/security-rules/gone"
        ]
    );
    std::fs::remove_dir_all(old).unwrap();
    std::fs::remove_dir_all(new).unwrap();
}

#[test]
fn rule_names_in_an_order_change_are_escaped() {
    let a = rules_snapshot("order-esc-a", true, "- name: \"a\\u001b[31m\"\n- name: b\n");
    let b = rules_snapshot("order-esc-b", true, "- name: b\n- name: \"a\\u001b[31m\"\n");
    let out = stdout_of(&run_diff(&a, &b));
    assert!(
        out.contains("O Shared/security-rules: order changed"),
        "{out}"
    );
    assert!(out.contains("a\\u{1b}[31m"), "{out}");
    assert!(!out.contains('\u{1b}'), "{out}");
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

/// Where a new rule sits decides whether it takes effect, so the same rule
/// added above and below the others must not look alike.
#[test]
fn an_added_rule_is_reported_with_its_place_in_the_rulebase() {
    let before = rules_snapshot("place-a", true, &rule_list(&["allow", "deny"]));
    let top = rules_snapshot("place-top", true, &rule_list(&["new", "allow", "deny"]));
    let bottom = rules_snapshot("place-bot", true, &rule_list(&["allow", "deny", "new"]));
    assert_eq!(
        changes(&run_diff(&before, &top)),
        ["A Shared/security-rules/new [position 1 of 3, at the top]"]
    );
    assert_eq!(
        changes(&run_diff(&before, &bottom)),
        ["A Shared/security-rules/new [position 3 of 3, after deny]"]
    );
    assert_eq!(
        changes(&run_diff(&top, &before)),
        ["D Shared/security-rules/new [was position 1 of 3, at the top]"]
    );
    for dir in [before, top, bottom] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// A snapshot from before item 9 holds its rules sorted by name, so a place
/// in it says nothing about the rulebase.
#[test]
fn a_place_is_not_reported_from_a_snapshot_that_does_not_record_order() {
    let old = rules_snapshot("place-old", false, &rule_list(&["gone", "r1"]));
    let new = rules_snapshot("place-new", true, &rule_list(&["r1", "added"]));
    assert_eq!(
        changes(&run_diff(&old, &new)),
        [
            "A Shared/security-rules/added [position 2 of 2, after r1]",
            "D Shared/security-rules/gone"
        ]
    );
    assert_eq!(
        changes(&run_diff(&new, &old)),
        [
            "A Shared/security-rules/gone",
            "D Shared/security-rules/added [was position 2 of 2, after r1]"
        ]
    );
    std::fs::remove_dir_all(old).unwrap();
    std::fs::remove_dir_all(new).unwrap();
}

#[test]
fn an_object_outside_a_rulebase_is_reported_without_a_place() {
    let folders = format!(
        "{}ordered_collections:\n  - security-rules\n  - security-rules-post\n",
        listed(&["Shared"])
    );
    let a = multi_folder_snapshot("place-tags-a", &folders, &[("Shared", "- name: t1\n")]);
    let b = multi_folder_snapshot(
        "place-tags-b",
        &folders,
        &[("Shared", "- name: t1\n- name: t2\n")],
    );
    assert_eq!(changes(&run_diff(&a, &b)), ["A Shared/tags/t2"]);
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

/// Two different rules can print the same label. The order listing must
/// still show which one moved.
#[test]
fn an_order_change_between_rules_with_the_same_label_names_both() {
    let cases = [
        (
            "nameless",
            "- action: allow\n",
            "- name: (no name)\n",
            "(no name) {\"content\":{\"action\":\"allow\"},\"name\":null}",
            "(no name) {\"name\":\"(no name)\"}",
        ),
        (
            "qualified",
            "- folder: All\n  name: x\n",
            "- name: x (folder All)\n",
            "x (folder All) {\"folder\":\"All\",\"name\":\"x\"}",
            "x (folder All) {\"name\":\"x (folder All)\"}",
        ),
        (
            "snippet",
            "- name: x\n  snippet: s\n",
            "- name: x (snippet s)\n",
            "x (snippet s) {\"name\":\"x\",\"snippet\":\"s\"}",
            "x (snippet s) {\"name\":\"x (snippet s)\"}",
        ),
        (
            "bidi",
            "- folder: All\n  name: \"x\\u202e\"\n",
            "- name: \"x\\u202e (folder All)\"\n",
            "x\\u{202e} (folder All) {\"folder\":\"All\",\"name\":\"x\\u{202e}\"}",
            "x\\u{202e} (folder All) {\"name\":\"x\\u{202e} (folder All)\"}",
        ),
    ];
    for (tag, first, second, first_line, second_line) in cases {
        let tail = "- name: z\n";
        let a = rules_snapshot(
            &format!("same-label-{tag}-a"),
            true,
            &format!("{first}{second}{tail}"),
        );
        let b = rules_snapshot(
            &format!("same-label-{tag}-b"),
            true,
            &format!("{second}{first}{tail}"),
        );
        assert_eq!(
            changes(&run_diff(&a, &b)),
            [
                "O Shared/security-rules: order changed".to_string(),
                "  @@ -1,3 +1,3 @@".to_string(),
                format!("  -{first_line}"),
                format!("   {second_line}"),
                format!("  +{first_line}"),
                "   z".to_string(),
            ],
            "{tag}"
        );
        std::fs::remove_dir_all(a).unwrap();
        std::fs::remove_dir_all(b).unwrap();
    }
}

/// A rule whose name imitates the line of another rule (label plus JSON key)
/// gets its own key appended too, so the two lines differ and a swap of the
/// two rules shows in the body.
#[test]
fn a_rule_named_like_another_rules_order_line_is_still_told_apart() {
    let nameless = "- action: allow\n";
    let nameless_line = r#"(no name) {"content":{"action":"allow"},"name":null}"#;
    let mimic = format!("- name: {}\n", double_quoted(nameless_line));
    let tail = "- name: (no name)\n";
    let a = rules_snapshot("mimic-a", true, &format!("{nameless}{mimic}{tail}"));
    let b = rules_snapshot("mimic-b", true, &format!("{mimic}{nameless}{tail}"));
    let mimic_line = format!(
        "{nameless_line} {{\"name\":{}}}",
        double_quoted(nameless_line)
    );
    assert_eq!(
        changes(&run_diff(&a, &b)),
        [
            "O Shared/security-rules: order changed".to_string(),
            "  @@ -1,3 +1,3 @@".to_string(),
            format!("  -{nameless_line}"),
            format!("   {mimic_line}"),
            format!("  +{nameless_line}"),
            "   (no name) {\"name\":\"(no name)\"}".to_string(),
        ]
    );
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

/// `text` as a double-quoted string, which reads the same in YAML and JSON
/// for text whose only special characters are `"` and `\`.
fn double_quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

fn write_post_rules(snapshot: &Path, dir: &str, text: &str) {
    std::fs::write(snapshot.join(dir).join("security-rules-post.yaml"), text).unwrap();
}

#[test]
fn a_moved_rule_in_the_post_rulebase_is_reported() {
    let a = rules_snapshot("post-order-a", true, &rule_list(&["r1", "r2"]));
    let b = rules_snapshot("post-order-b", true, &rule_list(&["r1", "r2"]));
    write_post_rules(&a, "Shared", &rule_list(&["p1", "p2"]));
    write_post_rules(&b, "Shared", &rule_list(&["p2", "p1"]));
    let lines = changes(&run_diff(&a, &b));
    assert_eq!(lines[0], "O Shared/security-rules-post: order changed");
    assert!(
        !lines.iter().any(|l| l.contains("security-rules:")),
        "{lines:?}"
    );
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

/// `ordered_collections` is read per collection: a manifest that lists only
/// the pre rulebase says nothing about the order of the post file.
#[test]
fn order_is_compared_only_for_the_collections_a_manifest_lists() {
    let pre_only = format!(
        "{}ordered_collections:\n  - security-rules\n",
        listed(&["Shared"])
    );
    let a = multi_folder_snapshot("per-collection-a", &pre_only, &[("Shared", "[]\n")]);
    let b = rules_snapshot("per-collection-b", true, &rule_list(&["r2", "r1"]));
    write_rules(&a, "Shared", &rule_list(&["r1", "r2"]));
    write_post_rules(&a, "Shared", &rule_list(&["p1", "p2"]));
    write_post_rules(&b, "Shared", &rule_list(&["p2", "p1"]));
    let lines = changes(&run_diff(&a, &b));
    assert_eq!(lines[0], "O Shared/security-rules: order changed");
    assert_eq!(
        lines.last().unwrap(),
        &format!(
            "? Shared/security-rules-post: order not compared ({} was exported before rule \
             order was kept; export it again)",
            a.display()
        )
    );
    assert!(!lines
        .iter()
        .any(|l| l.starts_with("O Shared/security-rules-post")));
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

#[test]
fn the_exit_status_is_0_for_no_differences_1_for_differences_and_2_for_an_error() {
    let same = scmuggler()
        .args(["diff", "-v"])
        .arg(fixture("snap_a"))
        .arg(fixture("snap_a"))
        .output()
        .unwrap();
    assert_eq!(same.status.code(), Some(0));
    assert!(same.stderr.is_empty());

    let different = scmuggler()
        .args(["diff", "-v"])
        .arg(fixture("snap_a"))
        .arg(fixture("snap_b"))
        .output()
        .unwrap();
    assert_eq!(different.status.code(), Some(1));
    assert!(different.stderr.is_empty());

    let failed = scmuggler()
        .args(["diff", "-v"])
        .arg(fixture("snap_a"))
        .arg(fixture("no-such-snapshot"))
        .output()
        .unwrap();
    assert_eq!(failed.status.code(), Some(2));
    assert!(failed.stdout.is_empty());
    assert!(String::from_utf8_lossy(&failed.stderr).starts_with("Error: "));
}

fn diff_args(a: &str, b: &str, extra: &[&str]) -> std::process::Output {
    scmuggler()
        .args(extra)
        .args(["diff", "-v", a, b])
        .output()
        .expect("run scmuggler")
}

/// The config file is read only for a tenant side, and only after every
/// directory side was opened.
#[test]
fn a_tenant_side_needs_the_config_file_and_a_directory_side_is_checked_first() {
    let snap = fixture("snap_a");
    let snap = snap.to_str().unwrap();

    let out = diff_args(snap, "tenant:lab", &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("config.toml"), "{stderr}");

    let missing = fixture("no-such-snapshot");
    let out = diff_args("tenant:lab", missing.to_str().unwrap(), &[]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no-such-snapshot"), "{stderr}");
    assert!(!stderr.contains("config.toml"), "{stderr}");
}

#[test]
fn a_tenant_side_with_no_name_or_an_unknown_name_fails_before_any_connection() {
    let config = Path::new(env!("CARGO_TARGET_TMPDIR")).join("diff-cli-tenants.toml");
    std::fs::write(
        &config,
        "[tenants.lab]\ntsg_id = \"1\"\nclient_id = \"a\"\n",
    )
    .unwrap();
    let config = config.to_str().unwrap();
    let snap = fixture("snap_a");
    let snap = snap.to_str().unwrap();

    let out = diff_args(snap, "tenant:", &["-c", config]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("needs a tenant name"), "{stderr}");

    let out = diff_args("tenant:nope", snap, &["-c", config]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("nope"), "{stderr}");

    let out = scmuggler()
        .args(["-c", config, "diff", "-v", "tenant:lab", "tenant:lab"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no `client_secret`"), "{stderr}");
}

/// A directory whose name starts with `tenant:` can still be named with a
/// path prefix.
#[test]
fn a_directory_named_like_a_tenant_side_is_read_through_a_path() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("diff-cli-colon");
    let _ = std::fs::remove_dir_all(&dir);
    let snap = dir.join("tenant:x");
    std::fs::create_dir_all(snap.join("Shared")).unwrap();
    std::fs::write(snap.join("manifest.yaml"), manifest("\"1\"", "Shared")).unwrap();
    let out = scmuggler()
        .current_dir(&dir)
        .args(["diff", "-v", "./tenant:x", "./tenant:x"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::remove_dir_all(dir).unwrap();
}

/// The directory name comes from the command line, but it may be one the
/// user was handed (an unpacked archive), so it is escaped like snapshot
/// content.
#[cfg(unix)]
#[test]
fn control_characters_in_a_snapshot_path_are_escaped() {
    let plain = scratch_snapshot("path-plain", Some("- name: only-here\n"));
    let odd = scratch_snapshot("path-\u{1b}[31mred\rX", Some("[]\n"));
    let filtered = format!("{}filter:\n  - Shared\n", manifest("\"1\"", "Other"));
    std::fs::write(odd.join("manifest.yaml"), filtered).unwrap();
    std::fs::create_dir_all(odd.join("Other")).unwrap();
    let out = run_diff(&odd, &plain);
    assert!(finished(&out), "{}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("--- "), "{stdout:?}");
    assert!(
        stdout.contains(r"path-\u{1b}[31mred\u{d}X (tsg 1)"),
        "{stdout:?}"
    );
    assert!(
        stdout.contains(r"? Shared: not exported to ") && stdout.contains(r"red\u{d}X (that"),
        "{stdout:?}"
    );
    assert!(
        !stdout.chars().any(|c| c.is_control() && c != '\n'),
        "{stdout:?}"
    );
    for dir in [plain, odd] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// The same holds for errors: a folder directory the manifest lists but the
/// snapshot lacks, and a manifest that cannot be read.
#[cfg(unix)]
#[test]
fn control_characters_in_a_snapshot_path_are_escaped_in_errors() {
    let plain = scratch_snapshot("path-err-plain", Some("[]\n"));
    let odd = scratch_snapshot("path-err-\u{1b}[31mred\rX", Some("[]\n"));
    std::fs::remove_dir_all(odd.join("Shared")).unwrap();
    let mut errors = Vec::new();
    for remove_manifest in [false, true] {
        if remove_manifest {
            std::fs::remove_file(odd.join("manifest.yaml")).unwrap();
        }
        let out = run_diff(&odd, &plain);
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains(r"path-err-\u{1b}[31mred\u{d}X"),
            "{stderr:?}"
        );
        assert!(
            !stderr.chars().any(|c| c.is_control() && c != '\n'),
            "{stderr:?}"
        );
        errors.push(stderr);
    }
    assert!(errors[0].contains("lists folder Shared"), "{}", errors[0]);
    assert!(errors[1].contains("manifest.yaml"), "{}", errors[1]);
    for dir in [plain, odd] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// A scratch snapshot with one folder, `Shared`, whose pre rulebase holds
/// the marker of the snippet `s`, and the rules of that snippet.
fn snippet_snapshot(name: &str, snippet_rules: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("diff-cli")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("Shared")).unwrap();
    std::fs::create_dir_all(dir.join("snippets/s")).unwrap();
    std::fs::write(
        dir.join("manifest.yaml"),
        "attached_snippets:\n  - folder: Shared\n    snippets:\n      - s\n\
         collections:\n  - security-rules\n\
         exported_at: \"2026-12-06T00:00:00Z\"\n\
         folders:\n  - dir: Shared\n    name: Shared\n\
         ordered_collections:\n  - security-rules\n\
         snippets:\n  - dir: s\n    name: s\n\
         tool_version: \"0.1.0\"\ntsg_id: \"1111111111\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("Shared/security-rules.yaml"),
        "- folder: Shared\n  name: s\n  policy_type: Security\n",
    )
    .unwrap();
    std::fs::write(dir.join("snippets/s/security-rules.yaml"), snippet_rules).unwrap();
    dir
}

#[test]
fn snippet_rules_are_diffed_from_their_own_directory() {
    let a = snippet_snapshot(
        "snippets-a",
        "- action: allow\n  name: one\n  snippet: s\n- action: allow\n  name: two\n  snippet: s\n",
    );
    let b = snippet_snapshot(
        "snippets-b",
        "- action: deny\n  name: two\n  snippet: s\n- action: allow\n  name: one\n  snippet: s\n",
    );
    let out = run_diff(&a, &b);
    assert!(finished(&out), "{out:?}");
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8(out.stdout).unwrap();
    let body: Vec<&str> = text.lines().skip(2).collect();
    assert_eq!(
        body,
        [
            "M snippet s/security-rules/two",
            "  @@ -1,3 +1,3 @@",
            "  -action: allow",
            "  +action: deny",
            "   name: two",
            "   snippet: s",
            "O snippet s/security-rules: order changed",
            "  @@ -1,2 +1,2 @@",
            "  -one",
            "   two",
            "  +one",
        ]
    );
    let same = run_diff(&a, &a);
    assert!(finished(&same) && same.status.code() == Some(0), "{same:?}");
}

#[test]
fn a_snapshot_without_snippet_data_is_not_compared_with_snippet_rules() {
    let new = snippet_snapshot(
        "snippets-new",
        "- action: allow\n  name: one\n  snippet: s\n",
    );
    let old = snippet_snapshot("snippets-old", "[]\n");
    let manifest = std::fs::read_to_string(old.join("manifest.yaml")).unwrap();
    let start = manifest.find("collections:").unwrap();
    let end = manifest.find("snippets:\n  - dir").unwrap();
    let tail = manifest.find("tool_version").unwrap();
    let older = format!("{}{}", &manifest[start..end], &manifest[tail..]);
    std::fs::write(old.join("manifest.yaml"), older).unwrap();
    std::fs::remove_dir_all(old.join("snippets")).unwrap();

    let out = run_diff(&old, &new);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    let body: Vec<&str> = text.lines().skip(2).collect();
    assert_eq!(body.len(), 2, "{text}");
    assert!(
        body[0].starts_with("? snippet rules: not exported to ")
            && body[0].ends_with("(written before snippet rules were exported), not compared"),
        "{text}"
    );
    assert_eq!(
        body[1],
        "no differences in what was compared; 1 marked `?` not compared"
    );
}

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn tenant_level_objects_are_diffed_with_added_modified_and_deleted_lines() {
    let (a, b) = (fixture("snap_airs_a"), fixture("snap_airs_b"));
    let out = run_diff(&a, &b);
    assert_eq!(out.status.code(), Some(1));
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().skip(2).collect();
    assert_eq!(
        lines,
        [
            "A tenant airs/topics/example-new",
            "D tenant airs/topics/example-old",
            "M tenant airs/profiles/example-profile",
            "  @@ -5,5 +5,5 @@",
            "           latency:",
            "             inline-timeout-action: block",
            "  -          max-inline-latency: 5",
            "  +          max-inline-latency: 6",
            "           model-protection:",
            "             - action: block",
        ]
    );
}

#[test]
fn a_snapshot_with_tenant_level_files_equals_itself() {
    let a = fixture("snap_airs_a");
    let out = run_diff(&a, &a);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).ends_with("\nno differences\n"));
}

#[test]
fn a_snapshot_without_the_tenant_key_gets_one_question_mark_line_and_exit_status_1() {
    let old = scratch_snapshot("airs-older", Some("[]\n"));
    let new = fixture("snap_airs_a");
    let out = run_diff(&old, &new);
    assert_eq!(out.status.code(), Some(1));
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().skip(2).collect();
    assert_eq!(
        lines,
        [
            format!(
                "? tenant airs: not exported to {} (written before tenant-level config was \
                 exported, or limited with --folder), not compared",
                old.display()
            )
            .as_str(),
            "no differences in what was compared; 1 marked `?` not compared",
        ]
    );
}

#[test]
fn a_folder_filter_leaves_the_tenant_level_files_out_of_the_diff() {
    let old = scratch_snapshot("airs-older-filtered", Some("[]\n"));
    for other in [fixture("snap_airs_a"), fixture("snap_airs_b")] {
        let out = scmuggler()
            .args(["diff", "-v"])
            .arg(&old)
            .arg(&other)
            .args(["--folder", "Shared"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
        assert!(stdout(&out).ends_with("\nno differences\n"));
    }
}

#[test]
fn a_manifest_that_lists_tenant_level_files_without_their_directory_is_an_error() {
    let out = run_diff(&fixture("snap_airs_missing"), &fixture("snap_airs_a"));
    assert!(errored(&out));
    assert_eq!(stdout(&out), "");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains(
            "lists tenant-level config of airs, but the snapshot has no directory tenant/airs"
        ),
        "{err}"
    );
}

#[test]
fn collection_limits_the_comparison_to_the_named_collections() {
    let a = scratch_snapshot("collection-a", Some("- name: t\n  color: Red\n"));
    let b = scratch_snapshot("collection-b", Some("- name: t\n  color: Blue\n"));
    std::fs::write(
        a.join("Shared/addresses.yaml"),
        "- name: h\n  fqdn: a.example.com\n",
    )
    .unwrap();
    std::fs::write(
        b.join("Shared/addresses.yaml"),
        "- name: h\n  fqdn: b.example.com\n",
    )
    .unwrap();
    let all = scmuggler()
        .args(["diff", "-v"])
        .arg(&a)
        .arg(&b)
        .output()
        .unwrap();
    let all = String::from_utf8(all.stdout).unwrap();
    assert!(
        all.contains("M Shared/addresses/h") && all.contains("M Shared/tags/t"),
        "{all}"
    );

    let out = scmuggler()
        .args(["diff", "-v", "--collection", "tags"])
        .arg(&a)
        .arg(&b)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("M Shared/tags/t"), "{text}");
    assert!(!text.contains("addresses"), "{text}");

    // A collection neither snapshot holds was not compared, which is
    // said with a `?` line and exit status 1, never with a clean result.
    let none = scmuggler()
        .args(["diff", "-v", "--collection", "zones"])
        .arg(&a)
        .arg(&b)
        .output()
        .unwrap();
    assert_eq!(none.status.code(), Some(1));
    let text = String::from_utf8(none.stdout).unwrap();
    assert!(
        text.ends_with(
            "? zones: neither side holds this collection, not compared\n\
             no differences in what was compared; 1 marked `?` not compared\n"
        ),
        "{text}"
    );
}

#[test]
fn an_unknown_collection_name_fails_the_diff_before_anything_is_printed() {
    let (a, b) = (fixture("snap_a"), fixture("snap_b"));
    let out = scmuggler()
        .args(["diff", "-v", "--collection", "tag\u{1b}s"])
        .arg(&a)
        .arg(&b)
        .output()
        .unwrap();
    assert!(errored(&out));
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("`tag\\u{1b}s` is not a collection"), "{err}");
    assert!(!err.contains('\u{1b}'));
}

/// A snapshot from before the collection list grew holds the first seven
/// collections. The new ones are not exported there, which is no
/// difference when the other side lacks them too.
#[test]
fn collections_neither_snapshot_was_exported_with_are_not_reported() {
    let (a, b) = (fixture("snap_a"), fixture("snap_a"));
    let out = scmuggler()
        .args(["diff", "-v"])
        .arg(&a)
        .arg(&b)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains('?'), "{text}");
}

/// A snapshot with the snippet `s`. With `rulebases`, it also holds
/// decryption and NAT rules in the folder and in the snippet, as an export
/// since item 18 writes them; without, it is a snapshot from before.
fn rulebase_snapshot(name: &str, rulebases: bool) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("diff-cli")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("Shared")).unwrap();
    std::fs::create_dir_all(dir.join("snippets/s")).unwrap();
    let mut held = vec!["tags", "security-rules", "security-rules-post"];
    let mut ordered = vec!["security-rules", "security-rules-post"];
    if rulebases {
        held.extend(["decryption-rules", "nat-rules"]);
        ordered.extend(["decryption-rules", "nat-rules"]);
    }
    let list = |names: &[&str]| -> String { names.iter().map(|n| format!("  - {n}\n")).collect() };
    let mut manifest = format!(
        "attached_snippets:\n  - folder: Shared\n    snippets:\n      - s\n\
         collections:\n{}exported_at: \"2026-12-04T00:00:00Z\"\n\
         folders:\n  - dir: Shared\n    name: Shared\nordered_collections:\n{}",
        list(&held),
        list(&ordered)
    );
    if rulebases {
        manifest.push_str(
            "snippet_collections:\n  - security-rules\n  - decryption-rules\n  - nat-rules\n",
        );
    }
    manifest
        .push_str("snippets:\n  - dir: s\n    name: s\ntool_version: \"0.1.0\"\ntsg_id: \"1\"\n");
    std::fs::write(dir.join("manifest.yaml"), manifest).unwrap();
    for name in held {
        std::fs::write(dir.join(format!("Shared/{name}.yaml")), "[]\n").unwrap();
    }
    std::fs::write(dir.join("snippets/s/security-rules.yaml"), "[]\n").unwrap();
    if rulebases {
        let folder_rule = "- action: decrypt\n  folder: Shared\n  name: local\n";
        let nat_rule = "- folder: Shared\n  name: out\n  service: any\n";
        let snippet_rule = "- action: decrypt\n  name: from-snippet\n  snippet: s\n";
        std::fs::write(dir.join("Shared/decryption-rules.yaml"), folder_rule).unwrap();
        std::fs::write(dir.join("Shared/nat-rules.yaml"), nat_rule).unwrap();
        std::fs::write(dir.join("snippets/s/decryption-rules.yaml"), snippet_rule).unwrap();
        std::fs::write(dir.join("snippets/s/nat-rules.yaml"), "[]\n").unwrap();
    }
    dir
}

/// The rules of the rulebases an older snapshot does not hold are never
/// adds or deletes, in the folder and in the snippet, in either direction.
#[test]
fn an_older_snapshot_against_one_with_more_rulebases_prints_only_question_lines() {
    let old = rulebase_snapshot("rulebases-old", false);
    let new = rulebase_snapshot("rulebases-new", true);
    for (a, b) in [(&old, &new), (&new, &old)] {
        let out = run_diff(a, b);
        assert_eq!(out.status.code(), Some(1));
        let not_listed = |what: &str| {
            format!(
                "? {what}: not exported to {} (its manifest does not list this collection), \
                 not compared",
                old.display()
            )
        };
        let no_snippet_rules = |rulebase: &str| {
            format!(
                "? snippet rules/{rulebase}: not exported to {} (its snippets hold no file of this collection), not compared",
                old.display()
            )
        };
        assert_eq!(
            changes(&out)[..4],
            [
                not_listed("Shared/decryption-rules"),
                not_listed("Shared/nat-rules"),
                no_snippet_rules("decryption-rules"),
                no_snippet_rules("nat-rules"),
            ]
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.ends_with("no differences in what was compared; 4 marked `?` not compared\n"),
            "{stdout}"
        );
    }
    let same = run_diff(&new, &new);
    assert_eq!(same.status.code(), Some(0));
    std::fs::remove_dir_all(old).unwrap();
    std::fs::remove_dir_all(new).unwrap();
}

/// A snippet file the manifest names must be there, for every rulebase.
#[test]
fn a_missing_snippet_file_of_a_listed_rulebase_fails() {
    let damaged = rulebase_snapshot("rulebases-damaged", true);
    let whole = rulebase_snapshot("rulebases-whole", true);
    std::fs::remove_file(damaged.join("snippets/s/nat-rules.yaml")).unwrap();
    for (a, b) in [(&damaged, &whole), (&whole, &damaged)] {
        let out = run_diff(a, b);
        assert!(errored(&out));
        assert!(out.stdout.is_empty(), "nothing is printed before a failure");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("rulebases-damaged"), "{stderr}");
        assert!(
            stderr.contains("lists the snippet s, but the snapshot has no nat-rules file for it"),
            "{stderr}"
        );
    }
    std::fs::remove_dir_all(damaged).unwrap();
    std::fs::remove_dir_all(whole).unwrap();
}

/// A manifest that names a snippet rulebase this version does not know is
/// refused, so its file cannot drop out of a comparison unseen.
#[test]
fn an_unknown_snippet_rulebase_in_a_manifest_fails() {
    let odd = rulebase_snapshot("rulebases-unknown", true);
    let path = odd.join("manifest.yaml");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        &path,
        text.replace("  - nat-rules\nsnippets:", "  - future-rules\nsnippets:"),
    )
    .unwrap();
    let out = run_diff(&odd, &odd);
    assert!(errored(&out));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("snippet_collections[2] is not a collection this version"),
        "{stderr}"
    );
    std::fs::remove_dir_all(odd).unwrap();
}

/// A snapshot with the folders `Branch` and `Service Connections`, the
/// given collections in its manifest, and the given files as
/// `(folder, collection, YAML)`.
fn shaped_snapshot(name: &str, collections: &[&str], files: &[(&str, &str, &str)]) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("diff-cli")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    let mut manifest = String::from(
        "tsg_id: \"1111111111\"\nexported_at: \"2026-12-07T00:00:00Z\"\ntool_version: \"0.1.0\"\n\
         folders:\n  - dir: Branch\n    name: Branch\n  - dir: Service Connections\n    \
         name: Service Connections\ncollections:\n",
    );
    for c in collections {
        manifest.push_str(&format!("  - {c}\n"));
    }
    for (folder, collection, text) in files {
        std::fs::create_dir_all(dir.join(folder)).unwrap();
        std::fs::write(dir.join(folder).join(format!("{collection}.yaml")), text).unwrap();
    }
    std::fs::write(dir.join("manifest.yaml"), manifest).unwrap();
    dir
}

const ROUTING: &str = "- accept_route_over_SC: false\n  folder: Service Connections\n";
const SIGNATURE: &str = "- folder: Branch\n  severity: high\n  threat_id: \"15001\"\n  \
                         threatname: example\n";

/// A settings object and a custom signature have no name. A change to
/// either is one `M` line, and a collection that belongs to another folder
/// needs no file in this one.
#[test]
fn a_settings_object_and_a_signature_are_reported_as_modified() {
    let collections = ["tags", "bgp-routing", "anti-spyware-signatures"];
    let files = |routing: &'static str, signature: &'static str| {
        [
            ("Branch", "tags", "[]\n"),
            ("Branch", "anti-spyware-signatures", signature),
            ("Service Connections", "tags", "[]\n"),
            ("Service Connections", "anti-spyware-signatures", "[]\n"),
            ("Service Connections", "bgp-routing", routing),
        ]
    };
    let before = shaped_snapshot("shaped-before", &collections, &files(ROUTING, SIGNATURE));
    let changed_routing = "- accept_route_over_SC: true\n  folder: Service Connections\n";
    let changed_signature = "- folder: Branch\n  severity: low\n  threat_id: \"15001\"\n  \
                             threatname: example\n";
    let after = shaped_snapshot(
        "shaped-after",
        &collections,
        &files(changed_routing, changed_signature),
    );

    let out = run_diff(&before, &after);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        changes(&out),
        [
            "M Branch/anti-spyware-signatures/15001",
            "  @@ -1,4 +1,4 @@",
            "   folder: Branch",
            "  -severity: high",
            "  +severity: low",
            "   threat_id: \"15001\"",
            "   threatname: example",
            "M Service Connections/bgp-routing/settings",
            "  @@ -1,2 +1,2 @@",
            "  -accept_route_over_SC: false",
            "  +accept_route_over_SC: true",
            "   folder: Service Connections",
        ]
    );
    let same = run_diff(&before, &before);
    assert_eq!(same.status.code(), Some(0));
    std::fs::remove_dir_all(before).unwrap();
    std::fs::remove_dir_all(after).unwrap();
}

/// A snapshot from before the settings collections existed does not list
/// them. What the newer one holds there is not an add or a delete.
#[test]
fn a_snapshot_without_a_settings_collection_gets_a_question_mark_line() {
    let files = [
        ("Branch", "tags", "[]\n"),
        ("Service Connections", "tags", "[]\n"),
    ];
    let old = shaped_snapshot("shaped-old", &["tags"], &files);
    let mut held = files.to_vec();
    held.push(("Service Connections", "bgp-routing", ROUTING));
    let new = shaped_snapshot("shaped-new", &["tags", "bgp-routing"], &held);
    for (a, b) in [(&old, &new), (&new, &old)] {
        let out = run_diff(a, b);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(
            changes(&out),
            [
                format!(
                    "? Service Connections/bgp-routing: not exported to {} (its manifest does \
                     not list this collection), not compared",
                    old.display()
                ),
                "no differences in what was compared; 1 marked `?` not compared".to_string(),
            ]
        );
    }
    std::fs::remove_dir_all(old).unwrap();
    std::fs::remove_dir_all(new).unwrap();
}

/// The file of a collection the manifest lists must exist in the folder
/// the collection belongs to.
#[test]
fn a_lost_file_of_a_bound_collection_in_its_own_folder_fails() {
    let files = [
        ("Branch", "tags", "[]\n"),
        ("Service Connections", "tags", "[]\n"),
        ("Service Connections", "bgp-routing", ROUTING),
    ];
    let whole = shaped_snapshot("shaped-whole", &["tags", "bgp-routing"], &files);
    let damaged = shaped_snapshot("shaped-damaged", &["tags", "bgp-routing"], &files[..2]);
    let out = run_diff(&whole, &damaged);
    assert!(errored(&out));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(
            "lists the collection bgp-routing, but folder Service Connections has no file"
        ),
        "{stderr}"
    );
    std::fs::remove_dir_all(whole).unwrap();
    std::fs::remove_dir_all(damaged).unwrap();
}

/// A snapshot of one bound collection lists the folders that were asked
/// nothing and has no directory for them. It opens, and such a folder is
/// neither a difference nor a gap.
#[test]
fn a_folder_that_holds_no_file_needs_no_directory() {
    let files = [("Service Connections", "bgp-routing", ROUTING)];
    let a = shaped_snapshot("bound-alone-a", &["bgp-routing"], &files);
    let b = shaped_snapshot("bound-alone-b", &["bgp-routing"], &files);
    assert!(!a.join("Branch").exists());
    let out = run_diff(&a, &b);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).ends_with("no differences\n"));

    // The folder that holds a file still needs its directory.
    std::fs::remove_dir_all(b.join("Service Connections")).unwrap();
    let out = run_diff(&a, &b);
    assert!(errored(&out));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("lists folder Service Connections, but the snapshot has no directory"),
        "{stderr}"
    );
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

/// A comparison limited to a collection and to a folder that does not have
/// it compares nothing. It says so and does not exit with 0.
#[test]
fn a_collection_no_compared_folder_has_is_not_reported_as_no_differences() {
    let files = [
        ("Branch", "tags", "[]\n"),
        ("Service Connections", "tags", "[]\n"),
        ("Service Connections", "bgp-routing", ROUTING),
    ];
    let a = shaped_snapshot("unserved-a", &["tags", "bgp-routing"], &files);
    let b = shaped_snapshot("unserved-b", &["tags", "bgp-routing"], &files);
    let run = |folder: &str| {
        scmuggler()
            .args(["diff", "-v"])
            .arg(&a)
            .arg(&b)
            .args(["--collection", "bgp-routing", "--folder", folder])
            .output()
            .unwrap()
    };
    let out = run("Branch");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.ends_with(
            "? bgp-routing: none of the compared folders has this collection (it exists only \
             in the folder `Service Connections`), not compared\n\
             no differences in what was compared; 1 marked `?` not compared\n"
        ),
        "{stdout}"
    );
    let out = run("Service Connections");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

/// A snapshot as an export since roadmap item 20 writes it: one folder, the
/// snippet `mine` with a tags file, and the definitions under
/// `tenant/setup`. `tag` is the color of the snippet's tag `t`, and `folder`
/// the description of the folder `Shared`.
fn setup_snapshot(name: &str, tag: Option<&str>, description: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("diff-cli")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("Shared")).unwrap();
    std::fs::create_dir_all(dir.join("tenant/setup")).unwrap();
    let mut manifest = String::from(
        "attached_snippets: []\ncollections:\n  - tags\nexported_at: \"2026-12-13T00:00:00Z\"\n\
         folders:\n  - dir: Shared\n    name: Shared\nsnippet_collections:\n  - tags\n",
    );
    if let Some(color) = tag {
        manifest.push_str("snippets:\n  - dir: mine\n    name: mine\n");
        std::fs::create_dir_all(dir.join("snippets/mine")).unwrap();
        let tags = format!("- color: {color}\n  name: t\n  snippet: mine\n");
        std::fs::write(dir.join("snippets/mine/tags.yaml"), tags).unwrap();
    }
    manifest.push_str(
        "tenant:\n  - api: setup\n    collections:\n      - labels\n      - snippets\n      \
         - folders\ntool_version: \"0.1.0\"\ntsg_id: \"1\"\n",
    );
    std::fs::write(dir.join("manifest.yaml"), manifest).unwrap();
    std::fs::write(dir.join("Shared/tags.yaml"), "[]\n").unwrap();
    std::fs::write(dir.join("tenant/setup/labels.yaml"), "[]\n").unwrap();
    let snippets = match tag {
        Some(_) => "- description: made here\n  name: mine\n",
        None => "[]\n",
    };
    std::fs::write(dir.join("tenant/setup/snippets.yaml"), snippets).unwrap();
    let folders = format!(
        "- description: {description}\n  name: Shared\n  parent: \"\"\n  type: container\n"
    );
    std::fs::write(dir.join("tenant/setup/folders.yaml"), folders).unwrap();
    dir
}

/// The objects of a snippet and the definitions of the folders are compared
/// through the binary: a changed tag of a snippet, and a changed folder.
#[test]
fn a_changed_snippet_object_and_a_changed_folder_definition_are_reported() {
    let a = setup_snapshot("setup-a", Some("Red"), "old text");
    let b = setup_snapshot("setup-b", Some("Blue"), "new text");
    let out = run_diff(&a, &b);
    assert_eq!(out.status.code(), Some(1));
    let text = stdout_of(&out);
    let lines: Vec<&str> = text.lines().skip(2).collect();
    assert_eq!(
        lines,
        [
            "M snippet mine/tags/t",
            "  @@ -1,3 +1,3 @@",
            "  -color: Red",
            "  +color: Blue",
            "   name: t",
            "   snippet: mine",
            "M tenant setup/folders/Shared",
            "  @@ -1,3 +1,3 @@",
            "  -description: old text",
            "  +description: new text",
            "   name: Shared",
            "   parent: \"\"",
        ]
    );
    let same = run_diff(&a, &a);
    assert_eq!(same.status.code(), Some(0));
    for dir in [a, b] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// A snippet that only one tenant has is a difference when both snapshots
/// hold the snippet definitions, in the definitions and in its objects.
#[test]
fn a_snippet_only_one_tenant_has_is_added_with_its_objects() {
    let with = setup_snapshot("setup-with", Some("Red"), "text");
    let without = setup_snapshot("setup-without", None, "text");
    let out = run_diff(&without, &with);
    assert_eq!(out.status.code(), Some(1));
    let text = stdout_of(&out);
    let lines: Vec<&str> = text.lines().skip(2).collect();
    assert_eq!(
        lines,
        ["A snippet mine/tags/t", "A tenant setup/snippets/mine"]
    );
    for dir in [with, without] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// A snapshot whose snippet directory lost a file the manifest names fails,
/// also for a collection that is no rulebase.
#[test]
fn a_missing_object_file_of_a_snippet_fails() {
    let a = setup_snapshot("setup-lost", Some("Red"), "text");
    std::fs::remove_file(a.join("snippets/mine/tags.yaml")).unwrap();
    let out = run_diff(&a, &a);
    assert!(errored(&out));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("lists the snippet mine, but the snapshot has no tags file"),
        "{stderr}"
    );
    std::fs::remove_dir_all(a).unwrap();
}

/// A snapshot with the folder `Shared` and the snippet `mine`, whose
/// directory holds a file for each of `held`. Every file is empty but
/// `Shared/variables.yaml` and `Shared/tags.yaml`, which hold `variable`
/// and `tag`.
fn held_snapshot(name: &str, held: &[&str], variable: &str, tag: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("diff-cli")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("Shared")).unwrap();
    std::fs::create_dir_all(dir.join("snippets/mine")).unwrap();
    let all = [
        "addresses",
        "services",
        "tags",
        "regions",
        "variables",
        "security-rules",
    ];
    let mut manifest = String::from("attached_snippets: []\ncollections:\n");
    for collection in all {
        manifest.push_str(&format!("  - {collection}\n"));
    }
    manifest.push_str(
        "exported_at: \"2026-12-13T00:00:00Z\"\nfolders:\n  - dir: Shared\n    name: Shared\n\
         ordered_collections:\n  - security-rules\nsnippet_collections:\n",
    );
    for collection in held {
        manifest.push_str(&format!("  - {collection}\n"));
        std::fs::write(dir.join(format!("snippets/mine/{collection}.yaml")), "[]\n").unwrap();
    }
    manifest.push_str(
        "snippets:\n  - dir: mine\n    name: mine\ntool_version: \"0.1.0\"\ntsg_id: \"1\"\n",
    );
    std::fs::write(dir.join("manifest.yaml"), manifest).unwrap();
    for collection in all {
        let text = match collection {
            "variables" => {
                format!("- folder: Shared\n  name: $gw\n  type: fqdn\n  value: {variable}\n")
            }
            "tags" => format!("- color: {tag}\n  folder: Shared\n  name: t\n"),
            _ => "[]\n".to_string(),
        };
        std::fs::write(dir.join(format!("Shared/{collection}.yaml")), text).unwrap();
    }
    dir
}

/// A snapshot from before roadmap item 20 holds only the rules of its
/// snippets. Against a newer one, the collections its snippets lack get one
/// `? snippets` line together, and nothing is an add or a delete.
#[test]
fn the_collections_the_snippets_of_an_older_snapshot_lack_get_one_line() {
    let rules = ["security-rules"];
    let old = held_snapshot("snippets-old", &rules, "a.example.com", "Red");
    let new = held_snapshot(
        "snippets-new",
        &["addresses", "services", "tags", "regions", "security-rules"],
        "a.example.com",
        "Red",
    );
    let out = run_diff(&old, &new);
    assert_eq!(out.status.code(), Some(1));
    let text = stdout_of(&out);
    let lines: Vec<&str> = text.lines().skip(2).collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(
        lines[0]
            .starts_with("? snippets: 4 of the 5 collections of a snippet are not exported to ")
            && lines[0].ends_with(
                "snippets-old (it holds only the rules of its snippets, or was limited with \
             --collection), not compared"
            ),
        "{text}"
    );
    assert_eq!(
        lines[1],
        "no differences in what was compared; 1 marked `?` not compared"
    );
    for dir in [old, new] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// `--collection variables` compares the variables and nothing else.
#[test]
fn a_diff_limited_to_variables_reports_only_a_changed_variable() {
    let rules = ["security-rules"];
    let a = held_snapshot("variables-a", &rules, "a.example.com", "Red");
    let b = held_snapshot("variables-b", &rules, "b.example.com", "Blue");
    let out = diff_with(&a, &b, &["--collection", "variables"]);
    assert_eq!(out.status.code(), Some(1));
    let text = stdout_of(&out);
    let lines: Vec<&str> = text.lines().skip(2).collect();
    assert_eq!(
        lines,
        [
            "M Shared/variables/$gw",
            "  @@ -2,3 +2,3 @@",
            "   name: $gw",
            "   type: fqdn",
            "  -value: a.example.com",
            "  +value: b.example.com",
        ]
    );
    let whole = stdout_of(&run_diff(&a, &b));
    assert!(whole.contains("M Shared/tags/t"), "{whole}");
    let same = diff_with(&a, &a, &["--collection", "variables"]);
    assert_eq!(same.status.code(), Some(0));
    for dir in [a, b] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// A snapshot that `export --snippet` wrote holds one snippet and no
/// folder. What the other side holds outside that snippet is not compared
/// and is no difference.
#[test]
fn a_snapshot_of_one_snippet_is_compared_in_that_snippet_alone() {
    assert_eq!(
        diff("snap_snippet_part", "snap_snippet_whole")
            .lines()
            .skip(2)
            .collect::<Vec<_>>(),
        ["no differences"]
    );
    assert_eq!(
        diff("snap_snippet_whole", "snap_snippet_part")
            .lines()
            .skip(2)
            .collect::<Vec<_>>(),
        ["no differences"]
    );
}

#[test]
fn a_comparison_narrowed_by_a_snapshot_of_snippets_says_so_on_stderr() {
    let part = fixture("snap_snippet_part");
    let whole = fixture("snap_snippet_whole");
    for (a, b) in [(&part, &whole), (&whole, &part)] {
        let out = diff_with(a, b, &[]);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains(
                "holds only the snippet(s) mine, so only those snippets and their \
                 definitions are compared"
            ),
            "{stderr}"
        );
    }
    let out = diff_with(&whole, &whole, &[]);
    assert!(!String::from_utf8(out.stderr)
        .unwrap()
        .contains("holds only"));
}

#[test]
fn a_snippet_flag_limits_the_comparison_and_never_ends_clean_on_nothing() {
    // Two whole snapshots compared in one snippet: the folder, the label,
    // and the other snippet of the second are left out.
    // The second differs from the first in the folder and in the snippet
    // `other`, and not in `mine`.
    let changed = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("diff-cli")
        .join("snippet-flag-changed");
    let _ = std::fs::remove_dir_all(&changed);
    let whole = fixture("snap_snippet_whole");
    for file in [
        "manifest.yaml",
        "Shared/tags.yaml",
        "snippets/mine/tags.yaml",
        "snippets/other/tags.yaml",
        "tenant/setup/snippets.yaml",
        "tenant/setup/labels.yaml",
        "tenant/setup/folders.yaml",
    ] {
        let to = changed.join(file);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        let text = std::fs::read_to_string(whole.join(file)).unwrap();
        let text = match file {
            "Shared/tags.yaml" | "snippets/other/tags.yaml" => text.replace("Red", "Blue"),
            _ => text,
        };
        std::fs::write(to, text).unwrap();
    }
    let out = diff_with(&whole, &changed, &[]);
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("M Shared/tags/local") && text.contains("M snippet other/tags/why"),
        "{text}"
    );
    let out = diff_with(&whole, &changed, &["--snippet", "mine"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(String::from_utf8(out.stdout).unwrap().ends_with(
        "no differences
"
    ));
    let out = diff_with(&whole, &changed, &["--snippet", "other"]);
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("M snippet other/tags/why") && !text.contains("Shared"),
        "{text}"
    );
    // A snippet the first side was not exported for.
    let out = diff_with(
        &fixture("snap_snippet_part"),
        &fixture("snap_snippet_whole"),
        &["--snippet", "other"],
    );
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("? snippet other: not exported to ")
            && text.contains("(that export was limited with --snippet to other snippets)"),
        "{text}"
    );
    assert!(!text.contains("\nA ") && !text.contains("\nD "), "{text}");
    // A snippet neither side holds.
    let out = diff_with(
        &fixture("snap_snippet_whole"),
        &fixture("snap_snippet_whole"),
        &["--snippet", "nope"],
    );
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("? snippet nope: neither side holds this snippet, not compared\n"),
        "{text}"
    );
}

#[test]
fn a_snippet_flag_with_collections_no_snippet_holds_is_an_error() {
    let out = diff_with(
        &fixture("snap_snippet_whole"),
        &fixture("snap_snippet_whole"),
        &["--snippet", "mine", "--collection", "remote-networks"],
    );
    assert!(errored(&out));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        err.contains("none of the collections named with --collection exists in a snippet"),
        "{err}"
    );
    assert!(out.stdout.is_empty());
}

/// `--no-children` narrows `--folder`, so alone it is a usage error.
#[test]
fn no_children_without_a_folder_is_a_usage_error() {
    let a = scratch_snapshot("no-children-usage", Some("[]\n"));
    let out = diff_with(&a, &a, &["--no-children"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("--folder <NAME>"), "{stderr}");
    assert!(stderr.contains("Usage"), "{stderr}");
}

/// Snapshots without folder definitions do not say which folder is below
/// which: `--folder` compares the named folder and says so on stderr, and
/// `--no-children` asks for nothing more and gets no note.
#[test]
fn a_folder_diff_without_a_tree_says_that_only_the_named_folders_are_compared() {
    let a = multi_folder_snapshot(
        "no-tree-a",
        &listed(&["All", "Shared"]),
        &[("All", "[]\n"), ("Shared", "- name: one\n")],
    );
    let b = multi_folder_snapshot(
        "no-tree-b",
        &listed(&["All", "Shared"]),
        &[("All", "[]\n"), ("Shared", "[]\n")],
    );
    let out = diff_with(&a, &b, &["--folder", "All"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_eq!(
        stderr
            .matches("note: neither side records which folder is below which")
            .count(),
        1,
        "{stderr}"
    );
    assert!(stdout_of(&out).ends_with("no differences\n"));

    let out = diff_with(&a, &b, &["--folder", "All", "--no-children"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(!stderr.contains("note:"), "{stderr}");
}

/// The lines of `diff <a> <b>` below the header, and the exit status.
fn body_of(a: &Path, b: &Path, flags: &[&str]) -> (Vec<String>, Option<i32>) {
    let out = scmuggler()
        .args(["diff", "-v"])
        .arg(a)
        .arg(b)
        .args(flags)
        .output()
        .expect("run scmuggler");
    let text = String::from_utf8(out.stdout).unwrap();
    let lines = text.lines().skip(2).map(str::to_string).collect();
    (lines, out.status.code())
}

const PREDEFINED_LINE: &str =
    " leaves out what SCM ships with, so the 2 object(s) of predefined snippets in folders, 1 \
     predefined snippet(s), and 2 locked tenant-level object(s) that ";

/// `snap_predefined_left` is `snap_predefined_kept` without what SCM
/// ships with. The predefined objects of the second are never an add or a
/// delete: they are one `?` line, in either direction, with or without the
/// flag, which changes only how a tenant side is read.
#[test]
fn a_snapshot_without_predefined_content_gets_one_line_and_no_adds_or_deletes() {
    let (left, kept) = (
        fixture("snap_predefined_left"),
        fixture("snap_predefined_kept"),
    );
    for flags in [&[][..], &["--with-predefined"][..]] {
        for (a, b) in [(&left, &kept), (&kept, &left)] {
            let (lines, status) = body_of(a, b, flags);
            assert_eq!(status, Some(1));
            assert_eq!(lines.len(), 2, "{lines:#?}");
            assert!(
                lines[0].starts_with("? predefined content: ")
                    && lines[0].contains(PREDEFINED_LINE)
                    && lines[0].contains("snap_predefined_left leaves out")
                    && lines[0].contains("snap_predefined_kept holds"),
                "{lines:#?}"
            );
            assert_eq!(
                lines[1],
                "no differences in what was compared; 1 marked `?` not compared"
            );
        }
    }
    // Two snapshots without the content have nothing to say about it, and
    // two with it are compared in full, as before.
    assert_eq!(
        body_of(&left, &left, &[]),
        (vec!["no differences".to_string()], Some(0))
    );
    assert_eq!(
        body_of(&kept, &kept, &[]),
        (vec!["no differences".to_string()], Some(0))
    );
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        match entry.file_type().unwrap().is_dir() {
            true => copy_dir(&entry.path(), &target),
            false => {
                std::fs::copy(entry.path(), &target).unwrap();
            }
        }
    }
}

fn scratch_copy(fixture_name: &str, name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("diff-cli")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    copy_dir(&fixture(fixture_name), &dir);
    dir
}

/// A change of the tenant's own config still shows next to that line: an
/// own tag, an object of a custom snippet, and a custom DLP pattern.
#[test]
fn own_changes_show_next_to_the_line_about_predefined_content() {
    let kept = scratch_copy("snap_predefined_kept", "predefined-kept-changed");
    let edit = |path: &str, from: &str, to: &str| {
        let path = kept.join(path);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(from), "{text}");
        std::fs::write(&path, text.replace(from, to)).unwrap();
    };
    edit("All/tags.yaml", "- color: Red\n", "- color: Green\n");
    edit(
        "snippets/mine/tags.yaml",
        "- color: Blue\n",
        "- color: Gray\n",
    );
    edit(
        "tenant/dlp/data-patterns.yaml",
        "- name: mine\n",
        "- name: mine\n  note: changed\n",
    );
    // And a change in what SCM ships with, which is not compared.
    edit(
        "snippets/default/tags.yaml",
        "- color: Blue\n",
        "- color: Black\n",
    );
    let (lines, status) = body_of(&fixture("snap_predefined_left"), &kept, &[]);
    assert_eq!(status, Some(1));
    let changed: Vec<&str> = lines
        .iter()
        .filter(|l| !l.starts_with(' ') && !l.starts_with("? "))
        .map(String::as_str)
        .collect();
    assert_eq!(
        changed[..3],
        [
            "M All/tags/own",
            "M snippet mine/tags/custom-copy",
            "M tenant dlp/data-patterns/mine",
        ],
        "{lines:#?}"
    );
    assert_eq!(lines.iter().filter(|l| l.starts_with("? ")).count(), 1);
    assert!(
        !lines
            .iter()
            .any(|l| l.starts_with("A ") || l.starts_with("D ")),
        "{lines:#?}"
    );
}

/// The snapshot that holds predefined content has no snippet definitions
/// (as an export limited with `--folder`). The names the other snapshot
/// recorded when it left the locked snippets out still say which objects
/// are shipped, so none of them is a delete.
#[test]
fn the_recorded_snippet_names_cover_a_side_without_snippet_definitions() {
    let kept = scratch_copy("snap_predefined_kept", "predefined-kept-limited");
    std::fs::remove_dir_all(kept.join("tenant")).unwrap();
    let manifest = std::fs::read_to_string(kept.join("manifest.yaml")).unwrap();
    let (head, tail) = manifest.split_once("tenant:\n").unwrap();
    let tail = tail.split_once("tool_version").unwrap().1;
    std::fs::write(
        kept.join("manifest.yaml"),
        format!("{head}filter:\n  - All\ntool_version{tail}"),
    )
    .unwrap();
    let (lines, status) = body_of(&fixture("snap_predefined_left"), &kept, &[]);
    assert_eq!(status, Some(1));
    assert!(
        !lines
            .iter()
            .any(|l| l.starts_with("A ") || l.starts_with("D ")),
        "{lines:#?}"
    );
    assert!(
        lines.iter().any(|l| l.starts_with("? predefined content: ")
            && l.contains("2 object(s) of predefined snippets in folders")
            && l.contains("1 predefined snippet(s)")),
        "{lines:#?}"
    );
}

/// A manifest with the key and without its marker entry, or the reverse,
/// is refused, so a hand-edited snapshot cannot be read in the wrong mode.
#[test]
fn the_predefined_key_and_its_marker_must_come_together() {
    for (name, from, to, expected) in [
        (
            "predefined-no-marker",
            "  - api: Without_Predefined\n    collections: []\n",
            "",
            "has `predefined` and lacks the `tenant` entry `Without_Predefined`",
        ),
        (
            "predefined-no-key",
            "predefined: left_out\npredefined_snippets:\n  - default\n",
            "",
            "has the `tenant` entry `Without_Predefined` and lacks `predefined`",
        ),
    ] {
        let dir = scratch_copy("snap_predefined_left", name);
        let manifest = std::fs::read_to_string(dir.join("manifest.yaml")).unwrap();
        assert!(manifest.contains(from), "{manifest}");
        std::fs::write(dir.join("manifest.yaml"), manifest.replace(from, to)).unwrap();
        let out = run_diff(&dir, &fixture("snap_predefined_kept"));
        assert!(errored(&out));
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains(expected), "{stderr}");
        assert!(out.stdout.is_empty());
    }
}

/// Review of item 32. `mine` is a custom snippet with objects in the first
/// snapshot, and a locked (read-only) snippet of the tenant the second
/// snapshot was exported from, as a snippet that one tenant shares with
/// another is. Both snapshots leave predefined content out. The first
/// side's own snippet and its copies in the folder are taken out of the
/// comparison, and because that side "left the content out itself", no
/// `?` line says so: the user's objects of `mine` drop out unseen.
#[test]
fn rev32_a_custom_snippet_that_the_other_side_locks_is_not_dropped_without_a_line() {
    let own = scratch_copy("snap_predefined_left", "rev32-own-snippet");
    let locked = scratch_copy("snap_predefined_left", "rev32-locked-snippet");
    let edit = |file: &str, from: &str, to: &str| {
        let path = locked.join(file);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(from), "{file}: {text}");
        std::fs::write(&path, text.replace(from, to)).unwrap();
    };
    edit(
        "manifest.yaml",
        "predefined_snippets:\n  - default\n",
        "predefined_snippets:\n  - default\n  - mine\n",
    );
    edit(
        "manifest.yaml",
        "snippets:\n  - dir: mine\n    name: mine\n",
        "snippets: []\n",
    );
    std::fs::remove_dir_all(locked.join("snippets")).unwrap();
    edit(
        "All/tags.yaml",
        "- color: Blue\n  folder: All\n  name: custom-copy\n  snippet: mine\n",
        "",
    );
    std::fs::write(locked.join("tenant/setup/snippets.yaml"), "[]\n").unwrap();

    let (lines, status) = body_of(&own, &locked, &[]);
    assert_eq!(status, Some(1), "{lines:#?}");
    // The object of the user's snippet is either compared or named in a
    // line that says it was not.
    let about_objects =
        |l: &String| l.contains("custom-copy") || (l.starts_with("? ") && l.contains("snippet"));
    assert!(lines.iter().any(about_objects), "{lines:#?}");
}

/// Review of item 32. A manifest that lists under `predefined_snippets` a
/// snippet it holds a directory of contradicts itself (a hand edit, or a
/// merge of two manifests). It loads, and a real change in that snippet
/// and in its folder copies then reads as `no differences`.
#[test]
fn rev32_a_manifest_that_locks_a_snippet_it_holds_does_not_hide_a_change() {
    let a = scratch_copy("snap_predefined_left", "rev32-listed-a");
    let b = scratch_copy("snap_predefined_left", "rev32-listed-b");
    let edit = |file: &str, from: &str, to: &str| {
        let path = b.join(file);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(from), "{file}: {text}");
        std::fs::write(&path, text.replace(from, to)).unwrap();
    };
    edit(
        "manifest.yaml",
        "predefined_snippets:\n  - default\n",
        "predefined_snippets:\n  - default\n  - mine\n",
    );
    edit("snippets/mine/tags.yaml", "color: Blue", "color: Green");
    edit(
        "All/tags.yaml",
        "- color: Blue\n  folder: All\n  name: custom-copy",
        "- color: Green\n  folder: All\n  name: custom-copy",
    );
    let out = scmuggler()
        .args(["diff", "-v"])
        .arg(&a)
        .arg(&b)
        .output()
        .expect("run scmuggler");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    // Either the manifest is refused, or the change is shown or marked.
    assert!(
        out.status.code() != Some(0) && !stdout.contains("no differences\n"),
        "{stdout}{stderr}"
    );
}

/// The fix of the review above: the custom snippet that the other side
/// locks gets a line for its objects and folder copies, and its definition
/// gets a line of its own, so neither drops out unseen and neither is an
/// add or a delete.
#[test]
fn a_custom_snippet_that_the_other_side_locks_gets_a_line_for_its_objects_and_its_definition() {
    let own = scratch_copy("snap_predefined_left", "rev32-own-snippet-lines");
    let locked = scratch_copy("snap_predefined_left", "rev32-locked-snippet-lines");
    let edit = |file: &str, from: &str, to: &str| {
        let path = locked.join(file);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(from), "{file}: {text}");
        std::fs::write(&path, text.replace(from, to)).unwrap();
    };
    edit(
        "manifest.yaml",
        "predefined_snippets:\n  - default\n",
        "predefined_snippets:\n  - default\n  - mine\n",
    );
    edit(
        "manifest.yaml",
        "snippets:\n  - dir: mine\n    name: mine\n",
        "snippets: []\n",
    );
    std::fs::remove_dir_all(locked.join("snippets")).unwrap();
    edit(
        "All/tags.yaml",
        "- color: Blue\n  folder: All\n  name: custom-copy\n  snippet: mine\n",
        "",
    );
    std::fs::write(locked.join("tenant/setup/snippets.yaml"), "[]\n").unwrap();
    edit(
        "tenant/setup/left_out.yaml",
        "snippets:\n  - default\n",
        "snippets:\n  - default\n  - mine\n",
    );

    let (lines, status) = body_of(&own, &locked, &[]);
    assert_eq!(status, Some(1), "{lines:#?}");
    let starts = |prefix: &str| lines.iter().filter(|l| l.starts_with(prefix)).count();
    assert_eq!(starts("? snippet mine: "), 1, "{lines:#?}");
    assert_eq!(starts("? tenant setup/snippets/mine: "), 1, "{lines:#?}");
    assert!(
        lines.iter().any(|l| l.starts_with("? snippet mine: ")
            && l.contains("holds it as a custom snippet")
            && l.contains("leaves it out as a predefined or read-only snippet")),
        "{lines:#?}"
    );
    assert_eq!(starts("A "), 0, "{lines:#?}");
    assert_eq!(starts("D "), 0, "{lines:#?}");
    // Reversed, the lines name the same holder.
    let (lines, _) = body_of(&locked, &own, &[]);
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("? snippet mine: ")
                && l.contains("rev32-own-snippet-lines holds")),
        "{lines:#?}"
    );
}

/// Without `-v`, `diff` prints the differences and a last line that counts
/// them and what it left out; the `?` and `=` lines come with `-v`.
#[test]
fn the_default_output_leaves_out_the_question_lines_and_counts_them() {
    let plain = |a: &str, b: &str| {
        scmuggler()
            .args(["diff"])
            .arg(fixture(a))
            .arg(fixture(b))
            .output()
            .expect("run scmuggler")
    };
    let changed = plain("snap_a", "snap_b");
    assert_eq!(changed.status.code(), Some(1), "{changed:?}");
    let text = String::from_utf8(changed.stdout).unwrap();
    assert!(text.contains("\nA Shared/addresses/app-01\n"), "{text}");
    assert!(text.contains("\nD Shared/addresses/db-01\n"), "{text}");
    assert!(text.ends_with("\n3 difference(s)\n"), "{text}");

    let left_out = plain("snap_predefined_kept", "snap_predefined_left");
    assert_eq!(
        left_out.status.code(),
        Some(1),
        "a hidden `?` line still counts"
    );
    let text = String::from_utf8(left_out.stdout).unwrap();
    assert!(!text.lines().any(|l| l.starts_with("? ")), "{text}");
    assert!(
        text.ends_with(
            "\nno differences in what was compared; 1 marked `?` not compared (-v lists them)\n"
        ),
        "{text}"
    );
    let all = diff("snap_predefined_kept", "snap_predefined_left");
    assert!(
        all.lines().any(|l| l.starts_with("? predefined content:")),
        "{all}"
    );
    assert!(all.ends_with("\nno differences in what was compared; 1 marked `?` not compared\n"));

    let same = plain("snap_a", "snap_a");
    assert_eq!(same.status.code(), Some(0));
    assert!(String::from_utf8(same.stdout)
        .unwrap()
        .ends_with(")\nno differences\n"));
}

/// Mutation review of item 52: a snapshot with stored secrets against one
/// without gets one note on stderr that names each side in its role, and
/// two snapshots of one kind get none.
#[test]
fn rev52_mut_a_note_says_which_side_holds_stored_secrets_when_only_one_does() {
    let kept_manifest = format!(
        "{}secrets: kept\ntenant:\n  - api: Secrets_Kept\n    collections: []\n",
        manifest("\"1111111111\"", "Shared")
    );
    let with_secrets = |name: &str| {
        let dir = scratch_snapshot(name, Some("- name: t\n"));
        std::fs::write(dir.join("manifest.yaml"), &kept_manifest).unwrap();
        dir
    };
    let kept = with_secrets("rev52-mut-kept");
    let kept_too = with_secrets("rev52-mut-kept-too");
    let plain = scratch_snapshot("rev52-mut-plain", Some("- name: t\n"));
    let plain_too = scratch_snapshot("rev52-mut-plain-too", Some("- name: t\n"));
    let note = format!(
        "note: {} holds stored secrets and {} does not, so secrets are not compared",
        kept.display(),
        plain.display()
    );
    for (a, b) in [(&kept, &plain), (&plain, &kept)] {
        let out = run_diff(a, b);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(&note), "{stderr}");
    }
    for (a, b) in [(&kept, &kept_too), (&plain, &plain_too)] {
        let out = run_diff(a, b);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("stored secrets"), "{stderr}");
    }
    for dir in [kept, kept_too, plain, plain_too] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// A scratch snapshot that holds one collection in `Shared`.
fn one_collection_snapshot(name: &str, collection: &str, items: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("diff-cli")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("Shared")).unwrap();
    std::fs::write(
        dir.join("manifest.yaml"),
        format!(
            "tsg_id: \"1\"\nexported_at: \"2026-12-04T00:00:00Z\"\ntool_version: \"0.1.0\"\n\
             collections:\n  - {collection}\nfolders:{}",
            listed(&["Shared"])
        ),
    )
    .unwrap();
    std::fs::write(dir.join("Shared").join(format!("{collection}.yaml")), items).unwrap();
    dir
}

/// What the server adds on its own to an object (`ipv6: false`, the
/// default IKE version, `override: true`) is no difference, as `import`
/// plans nothing for it. A pair that differs elsewhere is `M`, and its
/// body shows those lines too.
#[test]
fn what_the_server_adds_on_its_own_is_no_difference() {
    let made =
        "- name: gw\n  peer_address:\n    ip: \"192.0.2.1\"\n  protocol:\n    ikev2:\n      \
                dpd:\n        enable: true\n";
    let listed_back = "- ipv6: false\n  name: gw\n  override: true\n  peer_address:\n    \
                       ip: \"192.0.2.1\"\n  protocol:\n    ikev2:\n      dpd:\n        enable: true\n    \
                       version: ikev2-preferred\n";
    let a = one_collection_snapshot("server-added-a", "ike-gateways", made);
    let b = one_collection_snapshot("server-added-b", "ike-gateways", listed_back);
    for (first, second) in [(&a, &b), (&b, &a)] {
        let out = diff_with(first, second, &[]);
        let stdout = stdout_of(&out);
        assert_eq!(out.status.code(), Some(0), "{stdout}");
        assert!(!stdout.contains("ike-gateways"), "{stdout}");
    }
    let moved = listed_back.replace("192.0.2.1", "192.0.2.9");
    let c = one_collection_snapshot("server-added-c", "ike-gateways", &moved);
    let out = diff_with(&a, &c, &[]);
    let stdout = stdout_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(stdout.contains("M Shared/ike-gateways/gw"), "{stdout}");
    assert!(stdout.contains("  +ipv6: false\n"), "{stdout}");
    assert!(stdout.contains("  +  ip: \"192.0.2.9\"\n"), "{stdout}");
    // What an object overrides is content of its own and is shown.
    let located = listed_back.replace("  override: true\n", "  override_loc: All\n");
    let d = one_collection_snapshot("server-added-d", "ike-gateways", &located);
    let out = diff_with(&a, &d, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout_of(&out).contains("M Shared/ike-gateways/gw"));
    for dir in [a, b, c, d] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}
