//! The verbosity flags `-v` to `-vvvv` and `--trace-file`. Every case ends before a
//! connection is made, so no test here reaches the network; what a trace
//! holds is tested in `src/trace.rs`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("trace-cli-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("scmuggler")).unwrap();
    dir
}

/// A config file with the tenant `lab`, which has no client secret,
/// so a command that needs the tenant fails before any request.
fn with_config(dir: &Path) {
    let config = "[tenants.lab]\ntsg_id = \"1000000001\"\nclient_id = \"svc@example\"\n";
    std::fs::write(dir.join("scmuggler/config.toml"), config).unwrap();
}

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_scmuggler"))
        .args(args)
        .env("XDG_CONFIG_HOME", dir)
        .env("HOME", dir)
        .stdin(Stdio::null())
        .output()
        .expect("run scmuggler")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn fixture(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    path.join(name).to_str().unwrap().to_string()
}

#[test]
fn a_trace_file_needs_v() {
    let dir = scratch("file-alone");
    for args in [
        vec!["check", "--tenant", "lab", "--trace-file", "t.jsonl"],
        vec!["--trace-file", "t.jsonl", "tenants"],
    ] {
        let out = run(&dir, &args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
        let text = stderr(&out);
        assert!(
            text.contains("--trace-file <FILE>") && text.contains("-v"),
            "{text}"
        );
    }
    assert!(!dir.join("t.jsonl").exists());
}

/// The first `v` is verbose output and no trace, so a trace file needs at
/// least `-vv`.
#[test]
fn a_trace_file_needs_a_second_v() {
    let dir = scratch("one-v");
    let out = run(&dir, &["-v", "--trace-file", "t.jsonl", "tenants"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(stderr(&out).contains("starts at -vv"), "{out:?}");
    assert!(!dir.join("t.jsonl").exists());
}

#[test]
fn a_trace_file_that_cannot_be_created_fails_before_the_config_is_read() {
    let dir = scratch("bad-path");
    let missing = dir.join("no-such-dir/trace.jsonl");
    let path = missing.to_str().unwrap();
    for (args, status) in [
        (
            vec!["check", "--tenant", "lab", "-vv", "--trace-file", path],
            1,
        ),
        (
            vec!["-vvv", "--trace-file", path, "export", "--tenant", "lab"],
            1,
        ),
        (
            vec![
                "import",
                "--tenant",
                "lab",
                "--from",
                "x",
                "-vvvv",
                "--trace-file",
                path,
            ],
            1,
        ),
        (
            vec![
                "diff",
                "tenant:lab",
                "tenant:lab",
                "--trace-file",
                path,
                "-vv",
            ],
            2,
        ),
    ] {
        let out = run(&dir, &args);
        assert_eq!(out.status.code(), Some(status), "{args:?}: {out:?}");
        let text = stderr(&out);
        assert!(text.contains("cannot create the trace file"), "{text}");
        assert!(!text.contains("config"), "nothing else was read: {text}");
        assert!(out.stdout.is_empty(), "{out:?}");
    }
    assert!(!missing.exists());
}

#[test]
fn the_trace_file_is_made_private_before_the_tenant_is_needed() {
    let dir = scratch("created");
    with_config(&dir);
    let trace = dir.join("trace.jsonl");
    std::fs::write(&trace, "an older trace\n").unwrap();
    let out = run(
        &dir,
        &[
            "check",
            "--tenant",
            "lab",
            "-vvv",
            "--trace-file",
            trace.to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let text = stderr(&out);
    assert!(text.contains("no `client_secret`"), "{text}");
    assert!(!text.contains("warning:"), "{text}");
    assert_eq!(std::fs::read_to_string(&trace).unwrap(), "");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&trace).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn only_the_fourth_v_warns_that_the_output_holds_tenant_config() {
    let dir = scratch("values");
    with_config(&dir);
    let trace = dir.join("trace.jsonl");
    let path = trace.to_str().unwrap();
    for quiet in ["-v", "-vv", "-vvv"] {
        let out = run(&dir, &["check", "--tenant", "lab", quiet]);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(!stderr(&out).contains("warning:"), "{quiet}: {out:?}");
    }
    for (args, place) in [
        (vec!["check", "--tenant", "lab", "-vvvv"], "stderr"),
        (vec!["check", "--tenant", "lab", "-vvvvvv"], "stderr"),
        (vec!["check", "-v", "--tenant", "lab", "-vvv"], "stderr"),
        (
            vec!["check", "--tenant", "lab", "-vvvv", "--trace-file", path],
            path,
        ),
    ] {
        let out = run(&dir, &args);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {out:?}");
        let text = stderr(&out);
        let warning = format!(
            "warning: -vvvv writes request and response bodies to {place}; that output holds \
             tenant config, so review it before you share it\n"
        );
        assert_eq!(text.matches("warning:").count(), 1, "{text}");
        assert!(text.starts_with(&warning), "{text}");
    }
    assert!(trace.exists());
}

#[cfg(unix)]
#[test]
fn a_symbolic_link_is_not_written_through() {
    let dir = scratch("link");
    with_config(&dir);
    let target = dir.join("target.txt");
    std::fs::write(&target, "keep me\n").unwrap();
    let link = dir.join("trace.jsonl");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let out = run(
        &dir,
        &[
            "check",
            "--tenant",
            "lab",
            "-vv",
            "--trace-file",
            link.to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(stderr(&out).contains("symbolic link"), "{out:?}");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep me\n");
}

#[test]
fn a_command_that_contacts_no_tenant_takes_v_and_is_unchanged() {
    let dir = scratch("no-tenant");
    with_config(&dir);
    let trace = dir.join("trace.jsonl");
    let path = trace.to_str().unwrap();
    let snap = fixture("snap_a");
    let plain = run(&dir, &["diff", &snap, &snap, "-v"]);
    for args in [
        vec!["diff", &snap, &snap, "-vv"],
        vec!["diff", &snap, &snap, "-vv", "--trace-file", path],
    ] {
        let traced = run(&dir, &args);
        assert_eq!(traced.status.code(), Some(0), "{traced:?}");
        assert_eq!(plain.stdout, traced.stdout);
        assert_eq!(plain.stderr, traced.stderr, "no request, no trace line");
    }
    assert_eq!(std::fs::read_to_string(&trace).unwrap(), "");
    let out = run(&dir, &["tenants", "-v"]);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "lab\n", "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
}

/// `convert` has a `--verbose` of its own, in the long form only, and `-v`
/// turns it on too; the trace from `-vv` on writes nothing, because
/// `convert` contacts no tenant. `-V` still prints the version.
#[test]
fn v_does_not_collide_with_the_verbose_of_convert_or_with_the_version() {
    let dir = scratch("convert");
    let help = run(&dir, &["convert", "--help"]);
    let text = String::from_utf8_lossy(&help.stdout).into_owned();
    assert!(
        text.contains("--verbose") && text.contains("-v..."),
        "{text}"
    );
    let missing = run(
        &dir,
        &[
            "convert",
            "-v",
            "--verbose",
            "--from",
            "/nonexistent.xml",
            "--out",
            "x",
        ],
    );
    assert_eq!(missing.status.code(), Some(1), "{missing:?}");
    assert!(stderr(&missing).contains("nonexistent.xml"), "{missing:?}");
    let version = run(&dir, &["-V"]);
    assert_eq!(version.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&version.stdout).starts_with("scmuggler "));
}

/// Test review of 2026-12-15. That a real run is traced cannot be observed
/// without a connection, so the three lines that wire the trace are pinned
/// here, as `tests/import_cli.rs` pins the terminal checks: `main`
/// installs the sink it built, and both transports of a tenant client (the
/// main one and the one of each prefetch worker) take the installed sink.
#[test]
fn mutation_review_the_trace_is_installed_and_handed_to_both_transports() {
    let source = |name: &str| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(name);
        std::fs::read_to_string(path).unwrap()
    };
    let squeezed = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let main = squeezed(&source("main.rs"));
    assert!(
        main.contains("None => trace::Sink::stderr(level),")
            && main.contains("Some(path) => match trace::Sink::create(path, level) {")
            && main.contains("trace::install(sink);"),
        "main no longer installs the trace sink"
    );
    assert!(
        main.contains("if level >= trace::VALUES_LEVEL {")
            && main.contains("count.saturating_sub(1)"),
        "main no longer warns from the level that writes bodies"
    );
    let client = squeezed(&source("client/mod.rs"));
    for transport in ["ReqwestTransport::new()?", "ReqwestTransport::for_reads()?"] {
        let wired =
            format!("RetryTransport::new(Traced::new( {transport}, crate::trace::current(), ))");
        assert!(client.contains(&wired), "missing in client.rs: {wired}");
    }
    assert_eq!(
        client.matches("Traced::new(").count(),
        2,
        "a transport built elsewhere in client.rs would not be traced"
    );
    let trace = squeezed(&source("trace.rs"));
    assert!(
        trace.contains("pub fn install(sink: Arc<Sink>) { let _ = CURRENT.set(sink); }")
            && trace.contains("pub fn current() -> Option<Arc<Sink>> { CURRENT.get().cloned() }"),
        "install and current no longer share one cell"
    );
}
