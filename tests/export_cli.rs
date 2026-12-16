//! Argument handling of `export` and `folders`. Every case fails before a
//! connection is made, so no test here reaches the network.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const CONFIG: &str = r#"
[tenants.lab]
tsg_id = "1"
client_id = "a"
client_secret_env = "SCMUGGLER_TEST_UNSET_SECRET"
"#;

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("export-cli")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("config.toml"), CONFIG).unwrap();
    dir
}

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_scmuggler"))
        .arg("--config")
        .arg(dir.join("config.toml"))
        .args(args)
        .env_remove("SCMUGGLER_TEST_UNSET_SECRET")
        .output()
        .expect("run scmuggler")
}

#[test]
fn export_takes_a_repeated_folder_flag() {
    let dir = scratch("repeat");
    let out_dir = dir.join("not-a-snapshot");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::write(out_dir.join("keep.txt"), "mine").unwrap();
    let out = run(
        &dir,
        &[
            "export",
            "--tenant",
            "lab",
            "--out",
            out_dir.to_str().unwrap(),
            "--folder",
            "All",
            "--folder",
            "Mobile Users",
        ],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(stderr.contains("not a snapshot"), "{stderr}");
    assert!(!stderr.contains("Usage"), "{stderr}");
    assert_eq!(
        std::fs::read_to_string(out_dir.join("keep.txt")).unwrap(),
        "mine"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_folder_flag_without_a_value_is_a_usage_error() {
    let dir = scratch("no-value");
    let out = run(&dir, &["export", "--tenant", "lab", "--folder"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("--folder <NAME>"), "{stderr}");
    std::fs::remove_dir_all(dir).unwrap();
}

/// `--no-children` narrows `--folder`, so alone it is a usage error; with
/// a folder the command gets as far as the check of `--out`.
#[test]
fn no_children_needs_a_folder_flag() {
    let dir = scratch("no-children");
    let out = run(&dir, &["export", "--tenant", "lab", "--no-children"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("--folder <NAME>"), "{stderr}");
    assert!(stderr.contains("--no-children"), "{stderr}");

    let out_dir = dir.join("not-a-snapshot");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::write(out_dir.join("keep.txt"), "mine").unwrap();
    let args = [
        "export",
        "--tenant",
        "lab",
        "--folder",
        "All",
        "--no-children",
    ];
    let out = run(
        &dir,
        &[&args[..], &["--out", out_dir.to_str().unwrap()]].concat(),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("not a snapshot"), "{stderr}");

    let help = run(&dir, &["export", "--help"]);
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains("--no-children"), "{text}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn help_describes_the_folder_flag_and_the_folders_command() {
    let dir = scratch("help");
    let help = run(&dir, &["export", "--help"]);
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains("--folder <NAME>"), "{text}");
    let help = run(&dir, &["--help"]);
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains("folders"), "{text}");
    let help = run(&dir, &["diff", "--help"]);
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains("--folder <NAME>"), "{text}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn folders_needs_a_known_tenant_and_its_secret() {
    let dir = scratch("folders-cmd");
    let out = run(&dir, &["folders", "--tenant", "nosuch"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(stderr.contains("tenant 'nosuch' not found"), "{stderr}");

    let out = run(&dir, &["folders", "--tenant", "lab"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(stderr.contains("SCMUGGLER_TEST_UNSET_SECRET"), "{stderr}");
    assert!(out.stdout.is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_unknown_collection_name_fails_the_export_before_a_connection() {
    let dir = scratch("unknown-collection");
    let out_dir = dir.join("snap");
    let out = run(
        &dir,
        &[
            "export",
            "--tenant",
            "lab",
            "--out",
            out_dir.to_str().unwrap(),
            "--collection",
            "tags",
            "--collection",
            "nosuch",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("`nosuch` is not a collection"), "{err}");
    assert!(
        err.contains("`default` stands for these: addresses, "),
        "{err}"
    );
    assert!(err.contains("Read only when named: applications"), "{err}");
    assert!(!err.contains("SCMUGGLER_TEST_UNSET_SECRET"), "{err}");
    assert!(!out_dir.exists());
}

#[test]
fn help_describes_the_collection_flag() {
    for command in ["export", "diff", "import"] {
        let out = Command::new(env!("CARGO_BIN_EXE_scmuggler"))
            .args([command, "--help"])
            .output()
            .unwrap();
        let help = String::from_utf8(out.stdout).unwrap();
        assert!(help.contains("--collection <NAME>"), "{command}: {help}");
    }
}

/// `--jobs` takes 1 to 8 on every command that has it.
#[test]
fn jobs_outside_one_to_eight_is_a_usage_error() {
    let dir = scratch("jobs");
    let snap = dir.join("snap");
    let snap = snap.to_str().unwrap();
    let commands: [&[&str]; 3] = [
        &["export", "--tenant", "lab", "--out", snap],
        &["diff", snap, snap],
        &["import", "--tenant", "lab", "--from", snap],
    ];
    for command in commands {
        for bad in ["0", "9", "64", "x"] {
            let mut args = command.to_vec();
            args.extend(["--jobs", bad]);
            let out = run(&dir, &args);
            assert_eq!(out.status.code(), Some(2), "{args:?}");
            let err = String::from_utf8(out.stderr).unwrap();
            assert!(err.contains("--jobs"), "{args:?}: {err}");
        }
        for good in ["1", "8"] {
            let mut args = command.to_vec();
            args.extend(["--jobs", good]);
            let out = run(&dir, &args);
            let err = String::from_utf8(out.stderr).unwrap();
            assert!(!err.contains("--jobs"), "{args:?}: {err}");
        }
    }
}

#[test]
fn a_snippet_flag_with_collections_no_snippet_holds_fails_before_a_connection() {
    let dir = scratch("snippet-collection");
    let out_dir = dir.join("snap");
    let out = run(
        &dir,
        &[
            "export",
            "--tenant",
            "lab",
            "--out",
            out_dir.to_str().unwrap(),
            "--snippet",
            "branch",
            "--collection",
            "remote-networks",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        err.contains("none of the collections named with --collection exists in a snippet"),
        "{err}"
    );
    assert!(!err.contains("SCMUGGLER_TEST_UNSET_SECRET"), "{err}");
    assert!(!out_dir.exists());
}

#[test]
fn a_repeated_snippet_flag_gets_as_far_as_the_secret() {
    let dir = scratch("snippet-repeat");
    let out_dir = dir.join("snap");
    let out = run(
        &dir,
        &[
            "export",
            "--tenant",
            "lab",
            "--out",
            out_dir.to_str().unwrap(),
            "--snippet",
            "branch",
            "--snippet",
            "hub",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("SCMUGGLER_TEST_UNSET_SECRET"), "{err}");
    // Neither value was taken for a usage error or for another argument.
    assert!(
        !err.contains("--snippet") && !err.contains("Usage") && !err.contains("unexpected"),
        "{err}"
    );
    assert!(!out_dir.exists());
    // The control: both values reach the export. With a collection that no
    // snippet holds, the same two flags end before the secret is read, and
    // without them that selection gets as far as the secret. That every
    // repeated value arrives is pinned by the parser test in `src/main.rs`.
    let limited = |snippets: &[&str]| {
        let mut args = vec!["export", "--tenant", "lab", "--out"];
        args.push(out_dir.to_str().unwrap());
        args.extend(["--collection", "remote-networks"]);
        args.extend(snippets);
        let out = run(&dir, &args);
        assert_eq!(out.status.code(), Some(1));
        String::from_utf8(out.stderr).unwrap()
    };
    let err = limited(&["--snippet", "branch", "--snippet", "hub"]);
    assert!(
        err.contains("none of the collections named with --collection exists in a snippet")
            && !err.contains("SCMUGGLER_TEST_UNSET_SECRET"),
        "{err}"
    );
    let err = limited(&[]);
    assert!(err.contains("SCMUGGLER_TEST_UNSET_SECRET"), "{err}");
}

#[test]
fn a_snippet_flag_without_a_value_is_a_usage_error() {
    let dir = scratch("snippet-no-value");
    for command in [
        &["export", "--tenant", "lab", "--snippet"][..],
        &["diff", "a", "b", "--snippet"][..],
        &["import", "--tenant", "lab", "--from", "a", "--snippet"][..],
    ] {
        let out = run(&dir, command);
        assert_eq!(out.status.code(), Some(2), "{command:?}");
    }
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

/// An export leaves out what SCM ships with unless `--with-predefined` is
/// given, and it never takes that content out of a snapshot that holds it:
/// the refusal comes before the secret is read. With the flag, and into a
/// snapshot that was written without the content, the command gets as far
/// as the secret.
#[test]
fn an_export_without_the_flag_refuses_a_snapshot_that_holds_predefined_content() {
    let dir = scratch("with-predefined");
    let config = CONFIG.replace("tsg_id = \"1\"", "tsg_id = \"2222222222\"");
    std::fs::write(dir.join("config.toml"), config).unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let (kept, left) = (dir.join("kept"), dir.join("left"));
    copy_dir(&fixtures.join("snap_predefined_kept"), &kept);
    copy_dir(&fixtures.join("snap_predefined_left"), &left);
    let export = |out: &Path, flag: &[&str]| {
        let mut args = vec!["export", "--tenant", "lab", "--out", out.to_str().unwrap()];
        args.extend(flag);
        let out = run(&dir, &args);
        assert_eq!(out.status.code(), Some(1));
        String::from_utf8(out.stderr).unwrap()
    };
    let err = export(&kept, &[]);
    assert!(
        err.contains("holds the predefined content")
            && err.contains("--with-predefined")
            && err.contains("another directory"),
        "{err}"
    );
    assert!(!err.contains("SCMUGGLER_TEST_UNSET_SECRET"), "{err}");
    assert!(kept.join("snippets/default/tags.yaml").is_file());
    for (out, flag) in [
        (&kept, &["--with-predefined"][..]),
        (&left, &[][..]),
        (&left, &["--with-predefined"][..]),
        (&dir.join("new"), &[][..]),
    ] {
        let err = export(out, flag);
        assert!(err.contains("SCMUGGLER_TEST_UNSET_SECRET"), "{err}");
        assert!(!err.contains("--with-predefined"), "{err}");
    }
}

#[test]
fn help_describes_the_predefined_flag() {
    for command in ["export", "diff", "import"] {
        let dir = scratch("with-predefined-help");
        let out = run(&dir, &[command, "--help"]);
        assert!(out.status.success());
        let help = String::from_utf8(out.stdout).unwrap();
        assert!(help.contains("--with-predefined"), "{command}: {help}");
        assert!(help.contains("SCM ships with"), "{command}: {help}");
    }
}
