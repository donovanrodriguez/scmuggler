use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn write_config(name: &str, body: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&path, body).unwrap();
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
client_secret_env = "X"

[tenants.prod]
tsg_id = "2"
client_id = "b"
client_secret_env = "Y"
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
