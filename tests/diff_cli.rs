use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// The CLI loads config.toml before dispatching, so point it at an empty one.
/// Written once per test binary: tests run in parallel, and rewriting the file
/// for each one lets a child process read it half-written.
fn empty_config_home() -> PathBuf {
    static HOME: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    HOME.get_or_init(|| {
        let home = Path::new(env!("CARGO_TARGET_TMPDIR")).join("xdg-config");
        let dir = home.join("scmuggler");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.toml"), "[tenants]\n").unwrap();
        home
    })
    .clone()
}

/// Writes a scratch snapshot with one `Shared` folder under the target tmpdir.
/// `tags` is the text of `Shared/tags.json`; `None` leaves the folder
/// directory out.
fn scratch_snapshot(name: &str, tags: Option<&str>) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("diff-cli")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("manifest.json"),
        r#"{"tsg_id": "1111111111", "exported_at": "unix:0", "tool_version": "0.1.0", "folders": ["Shared"]}"#,
    )
    .unwrap();
    if let Some(tags) = tags {
        std::fs::create_dir_all(dir.join("Shared")).unwrap();
        std::fs::write(dir.join("Shared/tags.json"), tags).unwrap();
    }
    dir
}

fn run_diff(a: &Path, b: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_scmuggler"))
        .args(["diff"])
        .arg(a)
        .arg(b)
        .env("XDG_CONFIG_HOME", empty_config_home())
        .output()
        .expect("run scmuggler")
}

fn diff(a: &str, b: &str) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_scmuggler"))
        .args(["diff"])
        .arg(fixture(a))
        .arg(fixture(b))
        .env("XDG_CONFIG_HOME", empty_config_home())
        .output()
        .expect("run scmuggler");
    assert!(
        out.status.success(),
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
    assert!(out.contains(r#"-  "ip_netmask": "10.0.0.1/32","#), "{out}");
    assert!(out.contains(r#"+  "ip_netmask": "10.0.0.10/32","#), "{out}");
}

#[test]
fn header_shows_both_tsg_ids() {
    let out = diff("snap_a", "snap_b");
    assert!(out.contains("tsg 1111111111"), "{out}");
    assert!(out.contains("tsg 2222222222"), "{out}");
}

#[test]
#[ignore = "known bug, roadmap item 11: a folder present in both manifests is diffed twice"]
fn each_change_is_reported_once() {
    let out = diff("snap_a", "snap_b");
    assert_eq!(out.matches("M Shared/addresses/web-01").count(), 1, "{out}");
}

#[test]
fn change_to_inherited_same_name_object_is_reported() {
    let out = diff("snap_dup_a", "snap_dup_b");
    assert!(out.contains("M Shared/tags/x (folder All)"), "{out}");
    assert!(out.contains(r#"+  "color": "Green","#), "{out}");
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
    let out = Command::new(env!("CARGO_BIN_EXE_scmuggler"))
        .args(["diff"])
        .arg(fixture("snap_dup_key"))
        .arg(fixture("snap_dup_key"))
        .env("XDG_CONFIG_HOME", empty_config_home())
        .output()
        .expect("run scmuggler");
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("duplicate"), "{err}");
}

fn diff_failure(a: &str, b: &str) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_scmuggler"))
        .args(["diff"])
        .arg(fixture(a))
        .arg(fixture(b))
        .env("XDG_CONFIG_HOME", empty_config_home())
        .output()
        .expect("run scmuggler");
    assert!(
        !out.status.success(),
        "diff should fail: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn unparseable_collection_fails_instead_of_reading_as_empty() {
    for (a, b) in [("snap_a", "snap_bad_json"), ("snap_bad_json", "snap_a")] {
        let err = diff_failure(a, b);
        assert!(err.contains("tags.json"), "{err}");
        assert!(err.contains("line 5, column 5"), "{err}");
    }
}

#[test]
fn collection_that_is_not_an_array_fails() {
    let err = diff_failure("snap_a", "snap_not_array");
    assert!(err.contains("tags.json"), "{err}");
    assert!(err.contains("expected a JSON array"), "{err}");
}

#[test]
fn manifest_folder_without_a_directory_fails_instead_of_listing_deletes() {
    let whole = scratch_snapshot("nodir-whole", Some(r#"[{"name": "prod"}]"#));
    let truncated = scratch_snapshot("nodir-truncated", None);
    for (a, b) in [(&whole, &truncated), (&truncated, &whole)] {
        let out = run_diff(a, b);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{stdout}");
        assert!(!stdout.contains("D Shared/"), "{stdout}");
        assert!(!stdout.contains("A Shared/"), "{stdout}");
        assert!(stderr.contains("nodir-truncated"), "{stderr}");
        assert!(stderr.contains("Shared"), "{stderr}");
        assert!(stderr.contains("manifest.json"), "{stderr}");
    }
    std::fs::remove_dir_all(whole).unwrap();
    std::fs::remove_dir_all(truncated).unwrap();
}

#[test]
fn missing_collection_file_in_an_existing_folder_reads_as_empty() {
    let old = scratch_snapshot("nofile-old", Some("[]"));
    std::fs::remove_file(old.join("Shared/tags.json")).unwrap();
    let new = scratch_snapshot("nofile-new", Some(r#"[{"name": "prod"}]"#));
    let out = run_diff(&old, &new);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("A Shared/tags/prod"), "{stdout}");
    std::fs::remove_dir_all(old).unwrap();
    std::fs::remove_dir_all(new).unwrap();
}

#[test]
fn collection_item_that_is_not_an_object_fails() {
    let good = scratch_snapshot("scalar-good", Some(r#"[{"name": "prod"}]"#));
    let bad = scratch_snapshot("scalar-bad", Some(r#"["oops"]"#));
    let out = run_diff(&good, &bad);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(stderr.contains("tags.json"), "{stderr}");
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
        Some(r#"[{"name": "t", "weight": 1.0, "n": 100}, {"name": "same", "n": 7}]"#),
    );
    let b = scratch_snapshot(
        "num-b",
        Some(r#"[{"name": "t", "weight": 1.00, "n": 1e2}, {"name": "same", "n": 7}]"#),
    );
    let out = run_diff(&a, &b);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success());
    assert!(stdout.contains("M Shared/tags/t"), "{stdout}");
    assert!(stdout.contains(r#"-  "n": 100,"#), "{stdout}");
    assert!(stdout.contains(r#"+  "n": 1e2,"#), "{stdout}");
    assert!(stdout.contains(r#"-  "weight": 1.0"#), "{stdout}");
    assert!(stdout.contains(r#"+  "weight": 1.00"#), "{stdout}");
    assert!(!stdout.contains("Shared/tags/same"), "{stdout}");
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
}

#[test]
fn control_characters_in_labels_are_escaped() {
    let a = scratch_snapshot("esc-a", Some("[]"));
    let b = scratch_snapshot(
        "esc-b",
        Some(
            r#"[{"name": "x\u001b[31mRED\u001b[2K", "folder": "All\u001b[1A", "snippet": "s\rnip\u009b"},
                {"name": "line\nbreak"}]"#,
        ),
    );
    let out = run_diff(&a, &b);
    assert!(out.status.success());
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
        Some(r#"[{"name": "d\u001b[2K", "v": 1}, {"name": "d\u001b[2K", "v": 2}]"#),
    );
    let out = run_diff(&a, &dup);
    assert!(!out.status.success());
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
        Some(r#"[{"name": "t", "comments": "plain", "k\u009bey\u007f": 1}]"#),
    );
    let b = scratch_snapshot(
        "esc-body-b",
        Some(
            r#"[{"name": "t", "comments": "x\u009b2Jy\u007f\u001b[31m\u202e\u2028z", "k\u009bey\u007f": 2}]"#,
        ),
    );
    let out = run_diff(&a, &b);
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("M Shared/tags/t"), "{stdout:?}");
    assert!(
        stdout.contains(r#"+  "comments": "x\u{9b}2Jy\u{7f}\u001b[31m\u{202e}\u{2028}z","#),
        "{stdout:?}"
    );
    assert!(stdout.contains(r#"-  "k\u{9b}ey\u{7f}": 1,"#), "{stdout:?}");
    assert!(stdout.contains(r#"+  "k\u{9b}ey\u{7f}": 2,"#), "{stdout:?}");
    assert!(!stdout.chars().any(unsafe_for_terminal), "{stdout:?}");
    for dir in [a, b] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn bidi_and_line_separator_characters_in_labels_are_escaped() {
    let a = scratch_snapshot("esc-bidi-a", Some("[]"));
    let b = scratch_snapshot(
        "esc-bidi-b",
        Some(r#"[{"name": "a\u2028D Shared/tags/fake\u202e\u2066\u200f"}]"#),
    );
    let out = run_diff(&a, &b);
    assert!(out.status.success());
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
    let a = scratch_snapshot("esc-tsg-a", Some("[]"));
    let b = scratch_snapshot("esc-tsg-b", Some("[]"));
    std::fs::write(
        b.join("manifest.json"),
        r#"{"tsg_id": "1\u001b[2K\u202e", "exported_at": "unix:0", "tool_version": "0.1.0", "folders": ["Shared"]}"#,
    )
    .unwrap();
    for (x, y, sign) in [(&a, &b, "+++"), (&b, &a, "---")] {
        let out = run_diff(x, y);
        assert!(out.status.success());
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
    let a = scratch_snapshot("qmark-a", Some(r#"[{"name": "?", "v": 1}, {"v": 2}]"#));
    let b = scratch_snapshot("qmark-b", Some(r#"[{"name": "?", "v": 1}, {"v": 3}]"#));
    let out = run_diff(&a, &b);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("M Shared/tags/(no name)"), "{stdout}");
    assert!(!stdout.contains("Shared/tags/?"), "{stdout}");
    for dir in [a, b] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn manifest_error_names_the_snapshot_that_failed() {
    let good = scratch_snapshot("man-good", Some("[]"));
    let missing = good.with_file_name("man-missing");
    let _ = std::fs::remove_dir_all(&missing);
    let broken = scratch_snapshot("man-broken", Some("[]"));
    std::fs::write(broken.join("manifest.json"), "{").unwrap();
    for (a, b, bad) in [
        (&good, &missing, "man-missing"),
        (&missing, &good, "man-missing"),
        (&good, &broken, "man-broken"),
        (&broken, &good, "man-broken"),
    ] {
        let out = run_diff(a, b);
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        let first = stderr.lines().next().unwrap_or_default();
        assert!(first.contains(bad), "{stderr}");
        assert!(first.contains("manifest.json"), "{stderr}");
    }
    for dir in [good, broken] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn unreadable_collection_file_fails_instead_of_listing_deletes() {
    let whole = scratch_snapshot("unread-whole", Some(r#"[{"name": "prod"}]"#));
    let as_dir = scratch_snapshot("unread-dir", None);
    std::fs::create_dir_all(as_dir.join("Shared/tags.json")).unwrap();
    let not_utf8 = scratch_snapshot("unread-utf8", Some("[]"));
    std::fs::write(not_utf8.join("Shared/tags.json"), b"[\xff]").unwrap();
    for bad in [&as_dir, &not_utf8] {
        let out = run_diff(&whole, bad);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{stdout}");
        assert!(!stdout.contains("D Shared/"), "{stdout}");
        assert!(stderr.contains("tags.json"), "{stderr}");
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
        let a = scratch_snapshot(&format!("esc-folder-a{i}"), Some("[]"));
        let b = scratch_snapshot(&format!("esc-folder-b{i}"), Some(r#"[{"name": "t"}]"#));
        let manifest = format!(
            r#"{{"tsg_id": "1", "exported_at": "unix:0", "tool_version": "0.1.0", "folders": ["{folder}"]}}"#
        );
        for dir in [&a, &b] {
            std::fs::write(dir.join("manifest.json"), &manifest).unwrap();
        }
        for (x, y) in [(&a, &b), (&b, &a)] {
            let out = run_diff(x, y);
            let stdout = String::from_utf8(out.stdout).unwrap();
            let stderr = String::from_utf8(out.stderr).unwrap();
            assert!(!out.status.success(), "{stdout:?}");
            assert!(stderr.contains("manifest.json"), "{stderr:?}");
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
    let a = scratch_snapshot("nonl-a", Some(r#"[{"name": "t", "z": 1}]"#));
    let b = scratch_snapshot("nonl-b", Some(r#"[{"name": "t", "z": 2}]"#));
    let out = run_diff(&a, &b);
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("M Shared/tags/t\n"), "{stdout}");
    assert!(
        stdout.contains("  -  \"z\": 1\n  +  \"z\": 2\n   }\n"),
        "{stdout}"
    );
    assert!(!stdout.contains("No newline"), "{stdout}");
    for dir in [a, b] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn object_defined_in_the_listed_folder_has_no_folder_qualifier() {
    let a = scratch_snapshot("own-folder-a", Some("[]"));
    let b = scratch_snapshot(
        "own-folder-b",
        Some(r#"[{"name": "t", "folder": "Shared"}]"#),
    );
    let out = run_diff(&a, &b);
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.lines().any(|l| l == "A Shared/tags/t"), "{stdout}");
    assert!(!stdout.contains("(folder"), "{stdout}");
    for dir in [a, b] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn object_without_a_folder_field_pairs_with_the_copy_naming_the_listed_folder() {
    let a = scratch_snapshot("nofolder-a", Some(r#"[{"name": "t", "folder": "Shared"}]"#));
    let b = scratch_snapshot("nofolder-b", Some(r#"[{"name": "t"}]"#));
    let out = run_diff(&a, &b);
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.lines().any(|l| l == "M Shared/tags/t"), "{stdout}");
    assert!(stdout.contains(r#"-  "folder": "Shared","#), "{stdout}");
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
        Some(r#"[{"name": "t", "folder": "Shared"}, {"name": "t"}]"#),
    );
    let out = run_diff(&a, &a);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("duplicate object Shared/tags/t "),
        "{stderr}"
    );
    std::fs::remove_dir_all(a).unwrap();
}
