//! `convert` through the binary, on the invented Panorama config in
//! `tests/fixtures/panorama/`. No case reads a config file or reaches the
//! network.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/panorama/panorama.xml")
}

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("convert-cli-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs the binary with no config file anywhere.
fn run(args: &[&str]) -> Output {
    let empty = Path::new(env!("CARGO_TARGET_TMPDIR")).join("convert-cli-no-config");
    std::fs::create_dir_all(&empty).unwrap();
    Command::new(env!("CARGO_BIN_EXE_scmuggler"))
        .args(args)
        .env("XDG_CONFIG_HOME", &empty)
        .env("HOME", &empty)
        .stdin(Stdio::null())
        .output()
        .expect("run scmuggler")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn a_panorama_config_becomes_a_snapshot_that_diff_reads() {
    let base = scratch("ok");
    let out = base.join("snap");
    let from = fixture();
    let result = run(&[
        "convert",
        "--from",
        from.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
        "--device-group-prefix",
        "pano-",
        "--map-device-group",
        "DG-BRANCH=Branches",
    ]);
    let stderr = text(&result.stderr);
    assert_eq!(result.status.code(), Some(0), "{stderr}");
    assert!(result.stdout.is_empty());
    for line in [
        "(PAN-OS 11.2.9) into",
        "  Branches (from device group DG-BRANCH)\n",
        "  pano-DG-STORE (from device group DG-STORE)\n",
        " Panorama parts or fields were not converted, most of them because SCM has no \
         equivalent; run with --verbose to list them\n",
    ] {
        assert!(stderr.contains(line), "missing {line:?} in\n{stderr}");
    }
    assert!(!stderr.contains("not converted:"), "{stderr}");
    let manifest = std::fs::read_to_string(out.join("manifest.yaml")).unwrap();
    assert!(
        manifest.contains("converted_from: panorama\n"),
        "{manifest}"
    );
    assert!(out.join("tenant/setup/folders.yaml").is_file());
    assert!(out.join("pano-DG-STORE/security-rules.yaml").is_file());
    let rules = std::fs::read_to_string(out.join("Branches/nat-rules.yaml")).unwrap();
    assert!(rules.contains("translated_port: 443\n"), "{rules}");

    // `--verbose` lists what was not converted.
    let verbose = run(&[
        "convert",
        "--from",
        from.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
        "--device-group-prefix",
        "pano-",
        "--map-device-group",
        "DG-BRANCH=Branches",
        "--verbose",
    ]);
    let stderr = text(&verbose.stderr);
    assert_eq!(verbose.status.code(), Some(0), "{stderr}");
    for line in [
        "not converted: mgt-config (Panorama administrators and their password hashes)\n",
        "left out: security-rules: field `target` (1), because",
    ] {
        assert!(stderr.contains(line), "missing {line:?} in\n{stderr}");
    }
    assert!(!stderr.contains("run with --verbose"), "{stderr}");
    assert!(out.join("Branches/zones.yaml").is_file());

    // A second conversion of the same config is the same snapshot.
    let again = base.join("again");
    let args = |to: &Path, from: &Path| -> Output {
        run(&[
            "convert",
            "--from",
            from.to_str().unwrap(),
            "--out",
            to.to_str().unwrap(),
            "--device-group-prefix",
            "pano-",
            "--map-device-group",
            "DG-BRANCH=Branches",
        ])
    };
    assert_eq!(args(&again, &from).status.code(), Some(0));
    let same = run(&["diff", out.to_str().unwrap(), again.to_str().unwrap()]);
    assert_eq!(same.status.code(), Some(0), "{}", text(&same.stderr));
    assert_eq!(text(&same.stdout).lines().last(), Some("no differences"));

    // A config without one tag gives a snapshot that differs in that tag.
    let changed = base.join("changed.xml");
    let xml = std::fs::read_to_string(&from).unwrap();
    let cut = xml.replace(
        "      <entry name=\"ODD\">\n        <color>color18</color>\n      </entry>\n",
        "",
    );
    assert_ne!(cut, xml);
    std::fs::write(&changed, cut).unwrap();
    let other = base.join("other");
    assert_eq!(args(&other, &changed).status.code(), Some(0));
    let differs = run(&["diff", out.to_str().unwrap(), other.to_str().unwrap()]);
    assert_eq!(differs.status.code(), Some(1), "{}", text(&differs.stderr));
    let stdout = text(&differs.stdout);
    assert!(stdout.contains("D ngfw-shared/tags/ODD\n"), "{stdout}");
    assert!(
        stdout.contains("D Branches/tags/ODD (folder ngfw-shared)\n"),
        "{stdout}"
    );
}

#[test]
fn a_file_that_is_no_xml_fails_with_a_position_and_without_its_text() {
    let base = scratch("bad");
    let bad = base.join("bad.xml");
    std::fs::write(&bad, "<config>\n  <shared>secret-text</config>\n").unwrap();
    let out = base.join("snap");
    let result = run(&[
        "convert",
        "--from",
        bad.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]);
    let stderr = text(&result.stderr);
    assert_eq!(result.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("an end tag does not match its start tag at line 2, column 22"),
        "{stderr}"
    );
    assert!(!stderr.contains("secret-text"), "{stderr}");
    assert!(!out.exists());
}

#[test]
fn a_directory_that_holds_something_else_is_not_replaced() {
    let base = scratch("refuse");
    let out = base.join("snap");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("keep.txt"), "mine").unwrap();
    let from = fixture();
    let result = run(&[
        "convert",
        "--from",
        from.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]);
    assert_eq!(result.status.code(), Some(1));
    assert!(
        text(&result.stderr).contains("is not a snapshot"),
        "{}",
        text(&result.stderr)
    );
    assert!(out.join("keep.txt").is_file());
}

#[test]
fn a_bad_device_group_mapping_fails_before_anything_is_written() {
    let base = scratch("map");
    let out = base.join("snap");
    let from = fixture();
    for (map, expected) in [
        ("DG-BRANCH", "takes FROM=TO with two names"),
        ("NOPE=x", "`NOPE`, which is no device group of this config"),
        ("DG-BRANCH=bad/name", "do not match the SCM pattern"),
    ] {
        let result = run(&[
            "convert",
            "--from",
            from.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--map-device-group",
            map,
        ]);
        let stderr = text(&result.stderr);
        assert_eq!(result.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains(expected), "{map}: {stderr}");
        assert!(!out.exists());
    }
}

#[test]
fn out_is_required() {
    let from = fixture();
    let result = run(&["convert", "--from", from.to_str().unwrap()]);
    assert_eq!(result.status.code(), Some(2));
}
