//! Argument handling of `import`. Every case fails before a connection is
//! made, so no test here reaches the network.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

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
        .stdin(Stdio::null())
        .output()
        .expect("run scmuggler")
}

fn failure(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "{out:?}");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn apply_without_yes_and_without_a_terminal_is_refused_before_anything_is_read() {
    let out = import(&[
        "--tenant",
        "lab",
        "--from",
        "/nonexistent/scmuggler-snapshot",
        "--apply",
    ]);
    let stderr = failure(&out);
    assert!(
        stderr.contains(
            "--apply needs a confirmation: pass --yes, or run it with stdin, stdout, and \
             stderr on a terminal to be asked. Nothing was sent to the tenant"
        ),
        "{stderr}"
    );
    assert!(!stderr.contains("nonexistent"), "{stderr}");
    assert!(!stderr.contains("config"), "{stderr}");
}

#[test]
fn apply_with_yes_gets_as_far_as_the_config() {
    let snap = fixture("snap_a");
    let out = import(&[
        "--tenant",
        "lab",
        "--from",
        snap.to_str().unwrap(),
        "--apply",
        "--yes",
    ]);
    let stderr = failure(&out);
    assert!(stderr.contains("config"), "{stderr}");
}

#[test]
fn yes_without_apply_is_a_usage_error() {
    let snap = fixture("snap_a");
    let out = import(&["--tenant", "lab", "--from", snap.to_str().unwrap(), "--yes"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--apply"), "{stderr}");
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

/// The three terminal checks cannot be observed without a pty, so this pins
/// the lines of `main` that make them (checked by hand on a pty, 2026-12-06).
#[test]
fn main_asks_only_when_stdin_stdout_and_stderr_are_terminals() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/main.rs");
    let source: String = std::fs::read_to_string(path)
        .unwrap()
        .split_whitespace()
        .collect();
    for wanted in [
        "asks_at_a_terminal(stdin.is_terminal(),std::io::stdout().is_terminal(),std::io::stderr().is_terminal(),)",
        "letmode=import_mode(apply,yes,interactive,&mutinput);",
        "fnasks_at_a_terminal(stdin:bool,stdout:bool,stderr:bool)->bool{stdin&&stdout&&stderr}",
    ] {
        assert!(source.contains(wanted), "src/main.rs no longer has {wanted}");
    }
}

#[test]
fn an_unknown_collection_name_fails_before_the_snapshot_is_opened() {
    let out = import(&[
        "--tenant",
        "lab",
        "--from",
        "/nonexistent/scmuggler-snapshot",
        "--collection",
        "nosuch",
    ]);
    let stderr = failure(&out);
    assert!(stderr.contains("`nosuch` is not a collection"), "{stderr}");
    assert!(!stderr.contains("/nonexistent"), "{stderr}");
}

#[test]
fn a_snippet_the_snapshot_lacks_is_refused_before_the_config_is_read() {
    let snap = fixture("snap_snippet_whole");
    let out = import(&[
        "--tenant",
        "lab",
        "--from",
        snap.to_str().unwrap(),
        "--snippet",
        "nope",
    ]);
    let stderr = failure(&out);
    assert!(
        stderr.contains("--snippet `nope` is not a snippet that"),
        "{stderr}"
    );
    assert!(stderr.contains("Snippets: mine, other"), "{stderr}");
    assert!(!stderr.contains("config"), "{stderr}");
}

/// A snapshot without any snippet says so, in place of an empty list.
#[test]
fn mut30_a_snippet_named_for_a_snapshot_without_snippets_is_refused() {
    let snap = fixture("snap_a");
    let out = import(&[
        "--tenant",
        "lab",
        "--from",
        snap.to_str().unwrap(),
        "--snippet",
        "mine",
    ]);
    let stderr = failure(&out);
    assert!(
        stderr.contains("--snippet `mine` is not a snippet that"),
        "{stderr}"
    );
    assert!(stderr.contains("Snippets: (none)"), "{stderr}");
    assert!(!stderr.contains("config"), "{stderr}");
}

#[test]
fn a_snippet_flag_with_collections_no_snippet_holds_is_refused() {
    let snap = fixture("snap_snippet_whole");
    let out = import(&[
        "--tenant",
        "lab",
        "--from",
        snap.to_str().unwrap(),
        "--snippet",
        "mine",
        "--collection",
        "remote-networks",
    ]);
    let stderr = failure(&out);
    assert!(
        stderr.contains("none of the collections named with --collection exists in a snippet"),
        "{stderr}"
    );
}

#[test]
fn a_snippet_the_snapshot_holds_gets_as_far_as_the_config() {
    for snap in ["snap_snippet_whole", "snap_snippet_part"] {
        let snap = fixture(snap);
        let out = import(&[
            "--tenant",
            "lab",
            "--from",
            snap.to_str().unwrap(),
            "--snippet",
            "mine",
        ]);
        let stderr = failure(&out);
        // The error is the missing config file and not a refusal of the
        // name, which would come first and names the flag.
        assert!(
            stderr.contains("cannot read config file") && stderr.contains("config.toml"),
            "{stderr}"
        );
        assert!(
            !stderr.contains("--snippet") && !stderr.contains("is not a snippet"),
            "{stderr}"
        );
    }
    // The control: with a name the snapshot of one snippet lacks, the same
    // command ends at the name and never asks for the config.
    let snap = fixture("snap_snippet_part");
    let out = import(&[
        "--tenant",
        "lab",
        "--from",
        snap.to_str().unwrap(),
        "--snippet",
        "other",
    ]);
    let stderr = failure(&out);
    assert!(
        stderr.contains("--snippet `other` is not a snippet that") && !stderr.contains("config"),
        "{stderr}"
    );
}

/// `--with-predefined` is a flag of `import`: with a snapshot the command
/// gets as far as the config file, with and without it, and the snapshot
/// that left predefined content out opens like any other.
#[test]
fn the_predefined_flag_gets_as_far_as_the_config() {
    for snap in ["snap_predefined_left", "snap_predefined_kept"] {
        let snap = fixture(snap);
        for flag in [&[][..], &["--with-predefined"][..]] {
            let mut args = vec!["--tenant", "lab", "--from", snap.to_str().unwrap()];
            args.extend(flag);
            let stderr = failure(&import(&args));
            assert!(
                stderr.contains("cannot read config file") && stderr.contains("config.toml"),
                "{stderr}"
            );
            assert!(!stderr.contains("predefined"), "{stderr}");
        }
    }
    // The control: a flag that does not exist is a usage error.
    let snap = fixture("snap_predefined_left");
    let out = import(&[
        "--tenant",
        "lab",
        "--from",
        snap.to_str().unwrap(),
        "--with-predefine",
    ]);
    assert_eq!(out.status.code(), Some(2));
}

/// `--override-inherited` is a flag of `import` (item 33): with a snapshot
/// the command gets as far as the config file.
#[test]
fn the_override_inherited_flag_gets_as_far_as_the_config() {
    let snap = fixture("snap_predefined_left");
    let stderr = failure(&import(&[
        "--tenant",
        "lab",
        "--from",
        snap.to_str().unwrap(),
        "--override-inherited",
    ]));
    assert!(
        stderr.contains("cannot read config file") && stderr.contains("config.toml"),
        "{stderr}"
    );
}

/// Mutation review of item 33: `main` hands `--override-inherited` to the
/// import as it was given. The wiring needs a tenant to observe, so this
/// source scan pins the line, as the scan of the terminal checks does.
#[test]
fn mut33_main_passes_override_inherited_to_the_import() {
    let main =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/main.rs")).unwrap();
    assert!(
        main.contains(
            "                    with_predefined,\n                    override_inherited,\n"
        ),
        "src/main.rs no longer passes override_inherited into import::Limits"
    );
}
