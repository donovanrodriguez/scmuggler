use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// The CLI loads config.toml before dispatching, so point it at an empty one.
fn empty_config_home() -> PathBuf {
    let home = Path::new(env!("CARGO_TARGET_TMPDIR")).join("xdg-config");
    let dir = home.join("scmuggler");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("config.toml"), "[tenants]\n").unwrap();
    home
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
