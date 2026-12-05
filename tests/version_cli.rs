use std::process::Command;

const LOGO: &str = include_str!("../src/logo.txt");

fn run(flag: &str) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_scmuggler"))
        .arg(flag)
        .output()
        .expect("run scmuggler");
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn long_version_shows_version_then_logo() {
    let out = run("--version");
    let first = out.lines().next().unwrap();
    assert_eq!(first, concat!("scmuggler ", env!("CARGO_PKG_VERSION")));
    assert!(out.contains(LOGO.trim_end()), "{out}");
}

#[test]
fn short_version_is_one_line() {
    let out = run("-V");
    assert_eq!(
        out.trim_end(),
        concat!("scmuggler ", env!("CARGO_PKG_VERSION"))
    );
}
