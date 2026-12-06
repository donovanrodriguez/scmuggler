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
