use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn write_config(name: &str, body: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&path, body).unwrap();
    // A config that holds a secret is read only when its owner alone can.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_scmuggler"))
        .args(args)
        .env(
            "XDG_CONFIG_HOME",
            Path::new(env!("CARGO_TARGET_TMPDIR")).join("no-such-dir"),
        )
        .output()
        .expect("run scmuggler")
}

const TWO_TENANTS: &str = r#"
[tenants.lab]
tsg_id = "1"
client_id = "a"

[tenants.prod]
tsg_id = "2"
client_id = "b"
"#;

#[test]
fn long_flag_before_subcommand() {
    let cfg = write_config("cfg-long.toml", TWO_TENANTS);
    let out = run(&["--config", cfg.to_str().unwrap(), "tenants"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "lab\nprod\n");
}

#[test]
fn short_flag_after_subcommand() {
    let cfg = write_config("cfg-short.toml", TWO_TENANTS);
    let out = run(&["tenants", "-c", cfg.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "lab\nprod\n");
}

#[test]
fn missing_config_file_names_the_path() {
    let out = run(&["-c", "/nonexistent/scmuggler.toml", "tenants"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("cannot read config file /nonexistent/scmuggler.toml"),
        "{err}"
    );
}

#[test]
fn invalid_config_file_names_the_path() {
    let cfg = write_config("cfg-bad.toml", "tenants = 3\n");
    let out = run(&["-c", cfg.to_str().unwrap(), "tenants"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("invalid config file"), "{err}");
    assert!(err.contains("cfg-bad.toml"), "{err}");
}

#[test]
fn without_flag_default_location_is_used() {
    let out = run(&["tenants"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no-such-dir/scmuggler/config.toml"), "{err}");
}

#[test]
fn unparseable_config_does_not_echo_its_contents() {
    let cases = [
        (
            "cfg-dotenv.toml",
            "API_TOKEN=FAKESECRETVALUE123\n",
            "line 1, column 11",
        ),
        (
            "cfg-type.toml",
            "tenants = \"FAKESECRETVALUE123\"\n",
            "line 1, column 11",
        ),
    ];
    for (name, body, location) in cases {
        let cfg = write_config(name, body);
        let out = run(&["-c", cfg.to_str().unwrap(), "tenants"]);
        assert!(!out.status.success());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!err.contains("FAKESECRETVALUE123"), "{err}");
        assert!(err.contains(location), "{err}");
    }
}

#[test]
fn without_xdg_config_home_the_file_under_home_dot_config_is_used() {
    let home = Path::new(env!("CARGO_TARGET_TMPDIR")).join("home-fallback");
    let dir = home.join(".config/scmuggler");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("config.toml"), TWO_TENANTS).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_scmuggler"))
        .arg("tenants")
        .env_remove("XDG_CONFIG_HOME")
        .env("HOME", &home)
        .output()
        .expect("run scmuggler");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "lab\nprod\n");
    std::fs::remove_dir_all(&home).unwrap();
}

#[test]
fn deeply_dotted_table_name_is_a_config_error() {
    let header = format!("[{}]\n", vec!["a"; 20_000].join("."));
    let cfg = write_config("cfg-deep.toml", &format!("{header}{TWO_TENANTS}"));
    let out = run(&["-c", cfg.to_str().unwrap(), "tenants"]);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("too many dotted parts"), "{err}");
    assert!(err.contains("line 1"), "{err}");
}

#[test]
fn escaped_control_characters_in_config_strings_never_reach_the_terminal() {
    let cases = [
        (
            "cfg-esc-name.toml",
            "[tenants.\"a\\u001b[31mred\\nfake\"]\ntsg_id = \"1\"\nclient_id = \"a\"\n",
        ),
        (
            "cfg-esc-secret.toml",
            "[tenants.lab]\ntsg_id = \"1\"\nclient_id = \"a\"\nclient_secret = \"X\\u001b[31m\"\n",
        ),
        (
            "cfg-esc-tsg.toml",
            "[tenants.lab]\ntsg_id = \"1\\u202e\"\nclient_id = \"a\"\n",
        ),
    ];
    for (name, body) in cases {
        let cfg = write_config(name, body);
        for cmd in [&["tenants"][..], &["check", "--tenant", "lab"]] {
            let mut args = vec!["-c", cfg.to_str().unwrap()];
            args.extend_from_slice(cmd);
            let out = run(&args);
            assert!(!out.status.success(), "{name}");
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(!text.contains(['\u{1b}', '\u{202e}']), "{name}: {text:?}");
            assert!(!text.contains("fake"), "{name}: {text:?}");
            assert!(text.contains("invalid config file"), "{name}: {text:?}");
        }
    }
}

/// The missing-secret error does not say which tenant lacks it, so with two
/// tenant sides of `diff` the user cannot tell which table to fix. The old
/// message named the variable, which held the tenant name.
#[test]
fn rev37_a_missing_secret_names_the_tenant_that_lacks_it() {
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rev37-two-unset.toml");
    std::fs::write(
        &path,
        "[tenants.branchlab]\ntsg_id = \"1\"\nclient_id = \"a\"\n\
         [tenants.hubprod]\ntsg_id = \"2\"\nclient_id = \"b\"\n",
    )
    .unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_scmuggler"))
        .arg("-c")
        .arg(&path)
        .args(["diff", "tenant:hubprod", "tenant:branchlab"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("no `client_secret`"), "{stderr}");
    assert!(
        stderr.contains("hubprod") || stderr.contains("branchlab"),
        "{stderr}"
    );
}
