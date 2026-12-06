//! Argument handling of `import`. Every case fails before a connection is
//! made, so no test here reaches the network.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// Runs `import` with no config file anywhere, so a case that passes also
/// shows that the config is not read before the arguments are checked.
fn import(args: &[&str]) -> Output {
    let empty = Path::new(env!("CARGO_TARGET_TMPDIR")).join("import-cli-no-config");
    std::fs::create_dir_all(&empty).unwrap();
    Command::new(env!("CARGO_BIN_EXE_scmuggler"))
        .arg("import")
        .args(args)
        .env("XDG_CONFIG_HOME", &empty)
        .env("HOME", &empty)
        .output()
        .expect("run scmuggler")
}

fn failure(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "{out:?}");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn apply_is_refused_and_says_nothing_was_sent() {
    let snap = fixture("snap_a");
    let out = import(&[
        "--tenant",
        "lab",
        "--from",
        snap.to_str().unwrap(),
        "--apply",
    ]);
    let stderr = failure(&out);
    assert!(
        stderr.contains("--apply is not implemented yet"),
        "{stderr}"
    );
    assert!(
        stderr.contains("Nothing was sent to the tenant"),
        "{stderr}"
    );
}

#[test]
fn a_missing_snapshot_fails_before_the_config_is_read() {
    let out = import(&[
        "--tenant",
        "lab",
        "--from",
        "/nonexistent/scmuggler-snapshot",
    ]);
    let stderr = failure(&out);
    assert!(
        stderr.contains("/nonexistent/scmuggler-snapshot"),
        "{stderr}"
    );
    assert!(!stderr.contains("config"), "{stderr}");
}

#[test]
fn a_map_folder_value_without_both_names_is_refused() {
    let snap = fixture("snap_a");
    let out = import(&[
        "--tenant",
        "lab",
        "--from",
        snap.to_str().unwrap(),
        "--map-folder",
        "Shared",
    ]);
    let stderr = failure(&out);
    assert!(
        stderr.contains("--map-folder `Shared` must have the form"),
        "{stderr}"
    );
}

#[test]
fn a_map_folder_name_the_snapshot_lacks_is_refused() {
    let snap = fixture("snap_a");
    let out = import(&[
        "--tenant",
        "lab",
        "--from",
        snap.to_str().unwrap(),
        "--map-folder",
        "Nope=Lab",
    ]);
    let stderr = failure(&out);
    assert!(
        stderr.contains("has no folder `Nope` to rename"),
        "{stderr}"
    );
}

#[test]
fn a_readable_snapshot_gets_as_far_as_the_config() {
    let snap = fixture("snap_a");
    let out = import(&["--tenant", "lab", "--from", snap.to_str().unwrap()]);
    let stderr = failure(&out);
    assert!(stderr.contains("config"), "{stderr}");
}
