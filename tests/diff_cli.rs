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
        assert!(!out.status.success(), "{stdout}");
        assert!(!stdout.contains("D Shared/"), "{stdout}");
        assert!(!stdout.contains("A Shared/"), "{stdout}");
        assert!(stderr.contains("nodir-truncated"), "{stderr}");
        assert!(stderr.contains("Shared"), "{stderr}");
        assert!(stderr.contains("manifest.yaml"), "{stderr}");
    }
    std::fs::remove_dir_all(whole).unwrap();
    std::fs::remove_dir_all(truncated).unwrap();
}

#[test]
fn missing_collection_file_in_an_existing_folder_reads_as_empty() {
    let old = scratch_snapshot("nofile-old", Some("[]\n"));
    std::fs::remove_file(old.join("Shared/tags.yaml")).unwrap();
    let new = scratch_snapshot("nofile-new", Some("- name: prod\n"));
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
    let good = scratch_snapshot("scalar-good", Some("- name: prod\n"));
    let bad = scratch_snapshot("scalar-bad", Some("- oops\n"));
    let out = run_diff(&good, &bad);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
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
    assert!(out.status.success());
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
        Some("- name: \"d\\u001b[2K\"\n  v: 1\n- name: \"d\\u001b[2K\"\n  v: 2\n"),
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
    assert!(out.status.success());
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
    let a = scratch_snapshot("esc-tsg-a", Some("[]\n"));
    let b = scratch_snapshot("esc-tsg-b", Some("[]\n"));
    std::fs::write(
        b.join("manifest.yaml"),
        manifest(r#""1\u001b[2K\u202e""#, "Shared"),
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
    let a = scratch_snapshot("qmark-a", Some("- name: \"?\"\n  v: 1\n- v: 2\n"));
    let b = scratch_snapshot("qmark-b", Some("- name: \"?\"\n  v: 1\n- v: 3\n"));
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
        assert!(!out.status.success());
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
        assert!(!out.status.success(), "{stdout}");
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
            let stdout = String::from_utf8(out.stdout).unwrap();
            let stderr = String::from_utf8(out.stderr).unwrap();
            assert!(!out.status.success(), "{stdout:?}");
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
    assert!(out.status.success());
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
    let a = scratch_snapshot("nofolder-a", Some("- name: t\n  folder: Shared\n"));
    let b = scratch_snapshot("nofolder-b", Some("- name: t\n"));
    let out = run_diff(&a, &b);
    assert!(out.status.success());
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
    assert!(!out.status.success());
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
        assert!(!out.status.success(), "{stderr}");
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
    Command::new(env!("CARGO_BIN_EXE_scmuggler"))
        .args(["diff"])
        .arg(a)
        .arg(b)
        .args(extra)
        .env("XDG_CONFIG_HOME", empty_config_home())
        .output()
        .expect("run scmuggler")
}

fn stdout_of(out: &std::process::Output) -> String {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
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
    assert!(!out.status.success());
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
    assert!(!out.status.success());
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
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--folder `links` was skipped by the export"),
        "{stderr}"
    );
    assert!(!stderr.contains("neither snapshot;"), "{stderr}");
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
    assert!(!out.status.success());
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
            "  +r6",
            "   r5",
            "  -r6",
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
            "  +r2",
            "   r1",
            "  -old",
            "  -r2",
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
            "(no name) {\"name\":null}",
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
                format!("  +{second_line}"),
                format!("   {first_line}"),
                format!("  -{second_line}"),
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
    let mimic = "- name: \"(no name) {\\\"name\\\":null}\"\n";
    let tail = "- name: (no name)\n";
    let a = rules_snapshot("mimic-a", true, &format!("{nameless}{mimic}{tail}"));
    let b = rules_snapshot("mimic-b", true, &format!("{mimic}{nameless}{tail}"));
    let mimic_line = r#"(no name) {"name":null} {"name":"(no name) {\"name\":null}"}"#;
    assert_eq!(
        changes(&run_diff(&a, &b)),
        [
            "O Shared/security-rules: order changed".to_string(),
            "  @@ -1,3 +1,3 @@".to_string(),
            format!("  +{mimic_line}"),
            "   (no name) {\"name\":null}".to_string(),
            format!("  -{mimic_line}"),
            "   (no name) {\"name\":\"(no name)\"}".to_string(),
        ]
    );
    std::fs::remove_dir_all(a).unwrap();
    std::fs::remove_dir_all(b).unwrap();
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
