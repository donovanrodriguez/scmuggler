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
    assert!(stdout.contains("D All/tags/ODD\n"), "{stdout}");
    assert!(
        stdout.contains("D Branches/tags/ODD (folder All)\n"),
        "{stdout}"
    );
}

/// Without a folder flag `shared` goes to the root folder `All` and the top
/// device groups below `ngfw-shared`, and the output says what that means
/// for the shared rules. The folder flags move both.
#[test]
fn shared_goes_to_the_root_folder_unless_a_flag_says_otherwise() {
    let base = scratch("folders");
    let from = fixture();
    let convert = |out: &Path, flags: &[&str]| -> Output {
        let mut args = vec![
            "convert",
            "--from",
            from.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ];
        args.extend_from_slice(flags);
        run(&args)
    };
    let out = base.join("default");
    let result = convert(&out, &[]);
    let stderr = text(&result.stderr);
    assert_eq!(result.status.code(), Some(0), "{stderr}");
    for line in [
        "  All (from shared)\n",
        "  DG-BRANCH (from device group DG-BRANCH)\n",
        "note: the 2 rule(s) of Panorama's shared rulebases are in the folder `All` (Global), \
         where they also apply to Prisma Access",
        "`--shared-folder ngfw-shared` keeps them on firewalls only\n",
    ] {
        assert!(stderr.contains(line), "missing {line:?} in\n{stderr}");
    }
    assert!(!stderr.contains("warning:"), "{stderr}");
    assert!(out.join("All/addresses.yaml").is_file());
    assert!(!out.join("ngfw-shared").exists());
    let folders = std::fs::read_to_string(out.join("tenant/setup/folders.yaml")).unwrap();
    assert!(
        folders.contains("  name: DG-BRANCH\n  parent: ngfw-shared\n"),
        "{folders}"
    );
    assert!(
        folders.contains("- name: DG-STORE\n  parent: DG-BRANCH\n"),
        "{folders}"
    );
    assert!(!folders.contains("name: All\n") && !folders.contains("name: ngfw-shared\n"));
    let interfaces = std::fs::read_to_string(out.join("DG-BRANCH/ethernet-interfaces.yaml"));
    let interfaces = interfaces.unwrap();
    assert!(
        interfaces.contains("  default_value: ethernet1/1\n")
            && interfaces.contains("  name: $ethernet1_1\n"),
        "{interfaces}"
    );

    let out = base.join("parent");
    let result = convert(&out, &["--device-group-parent", "Branch Firewalls"]);
    assert_eq!(result.status.code(), Some(0), "{}", text(&result.stderr));
    let folders = std::fs::read_to_string(out.join("tenant/setup/folders.yaml")).unwrap();
    assert!(
        folders.contains("  parent: Branch Firewalls\n"),
        "{folders}"
    );

    // The firewall container as the shared folder: the tree of before.
    let out = base.join("firewalls");
    let result = convert(&out, &["--shared-folder", "ngfw-shared"]);
    let stderr = text(&result.stderr);
    assert_eq!(result.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("  ngfw-shared (from shared)\n"), "{stderr}");
    assert!(!stderr.contains("Prisma Access"), "{stderr}");
    assert!(out.join("ngfw-shared/addresses.yaml").is_file());

    // A shared folder of its own below a parent is one tree.
    let out = base.join("tree");
    let flags = [
        "--shared-folder",
        "Panorama",
        "--shared-parent",
        "ngfw-shared",
    ];
    let result = convert(&out, &flags);
    assert_eq!(result.status.code(), Some(0), "{}", text(&result.stderr));
    let folders = std::fs::read_to_string(out.join("tenant/setup/folders.yaml")).unwrap();
    assert!(
        folders.contains("  name: DG-BRANCH\n  parent: Panorama\n"),
        "{folders}"
    );
    assert!(
        folders.contains("- name: Panorama\n  parent: ngfw-shared\n"),
        "{folders}"
    );

    for (flags, message) in [
        (
            vec!["--shared-parent", "ngfw-shared"],
            "--shared-parent cannot be used when the shared folder is `All`",
        ),
        (
            vec!["--device-group-parent", "DG-BRANCH"],
            "is the folder the device groups go below",
        ),
        (
            vec!["--device-group-parent", "a/b"],
            "--device-group-parent `a/b` does not match the SCM pattern",
        ),
    ] {
        let out = base.join("refused");
        let result = convert(&out, &flags);
        assert_eq!(result.status.code(), Some(1), "{flags:?}");
        assert!(
            text(&result.stderr).contains(message),
            "{}",
            text(&result.stderr)
        );
        assert!(!out.exists(), "{flags:?}: nothing is written");
    }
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
        // A `/` makes a folder path since item 33.
        ("DG-BRANCH=bad:name", "do not match the SCM pattern"),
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

/// `--device-group` converts the named device group with what is above
/// it, `--device-group-only` leaves the content above out, and both fail
/// before anything is written when they are used wrongly.
#[test]
fn a_device_group_can_be_converted_alone() {
    let base = scratch("select");
    let from = fixture();
    let from = from.to_str().unwrap();
    let out = base.join("store");
    let one = run(&[
        "convert",
        "--from",
        from,
        "--out",
        out.to_str().unwrap(),
        "--device-group",
        "DG-STORE",
    ]);
    let stderr = text(&one.stderr);
    assert!(one.status.success(), "{stderr}");
    for line in [
        "  All (from shared, above a selected device group)\n",
        "  DG-BRANCH (from device group DG-BRANCH, above a selected device group)\n",
        "  DG-STORE (from device group DG-STORE, selected)\n",
        "note: 2 folder(s) are converted only because a selected device group is below them \
         (`All`, `DG-BRANCH`); an import creates their objects and rules too \
         (--device-group-only leaves their content out)\n",
    ] {
        assert!(stderr.contains(line), "missing {line:?} in\n{stderr}");
    }
    assert!(out.join("DG-STORE").is_dir() && out.join("DG-BRANCH").is_dir());

    let out = base.join("branch-only");
    let only = run(&[
        "convert",
        "--from",
        from,
        "--out",
        out.to_str().unwrap(),
        "--device-group",
        "DG-BRANCH",
        "--device-group-only",
    ]);
    let stderr = text(&only.stderr);
    assert!(only.status.success(), "{stderr}");
    for line in [
        "  All (from shared, above a selected device group, folder only)\n",
        "  DG-BRANCH (from device group DG-BRANCH, selected)\n",
        "  DG-STORE (from device group DG-STORE, selected)\n",
        "  All: nothing\n",
        "needed: nat-rules name the services `TCP-8443`, which `shared` or a device group above \
         defines and --device-group-only left out; the tenant must have them in the folder of \
         the object that names them or above it\n",
    ] {
        assert!(stderr.contains(line), "missing {line:?} in\n{stderr}");
    }
    // The snapshot diffs clean against itself and holds nothing of `shared`.
    let same = run(&["diff", out.to_str().unwrap(), out.to_str().unwrap()]);
    assert!(same.status.success(), "{}", text(&same.stderr));
    // A folder with nothing of its own has no directory: no file is empty.
    assert!(!out.join("All").exists());
    let manifest = std::fs::read_to_string(out.join("manifest.yaml")).unwrap();
    assert!(!manifest.contains("  - All/"), "{manifest}");

    // An unknown name: an error that lists the device groups, nothing written.
    let out = base.join("unknown");
    let unknown = run(&[
        "convert",
        "--from",
        from,
        "--out",
        out.to_str().unwrap(),
        "--device-group",
        "DG-NONE",
    ]);
    assert_eq!(unknown.status.code(), Some(1));
    assert!(
        text(&unknown.stderr).contains(
            "--device-group names `DG-NONE`, which is no device group of this config; the \
             device groups are `DG-BRANCH`, `DG-STORE`"
        ),
        "{}",
        text(&unknown.stderr)
    );
    assert!(!out.exists());

    // `--device-group-only` alone is a usage error.
    let out = base.join("usage");
    let usage = run(&[
        "convert",
        "--from",
        from,
        "--out",
        out.to_str().unwrap(),
        "--device-group-only",
    ]);
    assert_eq!(usage.status.code(), Some(2));
    assert!(
        text(&usage.stderr).contains("--device-group <NAME>"),
        "{}",
        text(&usage.stderr)
    );
    assert!(!out.exists());
}

/// `--shared-needed` (item 33) keeps of the folders above a selected
/// device group the objects the selection names. It needs
/// `--device-group` and is a usage error next to `--device-group-only`.
#[test]
fn the_needed_objects_of_shared_can_be_kept_alone() {
    let base = scratch("needed");
    let from = fixture();
    let from = from.to_str().unwrap();
    let out = base.join("store");
    let one = run(&[
        "convert",
        "--from",
        from,
        "--out",
        out.to_str().unwrap(),
        "--device-group",
        "DG-STORE",
        "--shared-needed",
    ]);
    let stderr = text(&one.stderr);
    assert!(one.status.success(), "{stderr}");
    for line in [
        "  All (from shared, above a selected device group, needed objects only)\n",
        "  DG-BRANCH (from device group DG-BRANCH, above a selected device group, needed \
         objects only)\n",
        "note: --shared-needed: folder `All` keeps 30 of its 52 objects, the ones the selected \
         folders and the kept rules name, and leaves out 22 (--verbose lists them); its rules \
         are kept\n",
        "note: --shared-needed: folder `DG-BRANCH` keeps 1 of its 2 objects",
        "note: --shared-needed keeps the 2 custom threat signature(s) of the folders above",
    ] {
        assert!(stderr.contains(line), "missing {line:?} in\n{stderr}");
    }
    for args in [
        &["--shared-needed"][..],
        &[
            "--device-group",
            "DG-STORE",
            "--device-group-only",
            "--shared-needed",
        ][..],
    ] {
        let out = base.join("refused");
        let mut all = vec!["convert", "--from", from, "--out", out.to_str().unwrap()];
        all.extend(args);
        let refused = run(&all);
        assert_eq!(refused.status.code(), Some(2), "{}", text(&refused.stderr));
        assert!(!out.exists());
    }
}

/// A folder path in `--map-device-group` and `--create-parents` (item 33):
/// the parents are defined in the folder definitions, a bad path fails
/// before anything is written, and `--create-parents` alone is a usage
/// error.
#[test]
fn a_device_group_can_be_placed_with_a_folder_path() {
    let base = scratch("paths");
    let from = fixture();
    let from = from.to_str().unwrap();
    let out = base.join("placed");
    let ok = run(&[
        "convert",
        "--from",
        from,
        "--out",
        out.to_str().unwrap(),
        "--device-group",
        "DG-BRANCH",
        "--map-device-group",
        "DG-BRANCH=Cloud-x/branch",
        "--create-parents",
    ]);
    assert!(ok.status.success(), "{}", text(&ok.stderr));
    let folders = std::fs::read_to_string(out.join("tenant/setup/folders.yaml")).unwrap();
    for line in [
        "name: Cloud-x\n  parent: ngfw-shared\n",
        "name: branch\n  parent: Cloud-x\n",
    ] {
        assert!(folders.contains(line), "missing {line:?} in\n{folders}");
    }
    let bad = base.join("bad");
    let refused = run(&[
        "convert",
        "--from",
        from,
        "--out",
        bad.to_str().unwrap(),
        "--map-device-group",
        "DG-BRANCH=Cloud-x//branch",
    ]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(text(&refused.stderr).contains("an empty element"));
    assert!(!bad.exists());
    let usage = run(&[
        "convert",
        "--from",
        from,
        "--out",
        bad.to_str().unwrap(),
        "--create-parents",
    ]);
    assert_eq!(usage.status.code(), Some(2));
    assert!(!bad.exists());
}

/// Mutation review of item 40: `-v` turns on the verbose report of
/// `convert`, as `--verbose` does, and without it the report is short.
#[test]
fn rev40v_mut_v_lists_what_convert_did_not_convert() {
    let base = scratch("rev40v-v");
    let from = fixture();
    let convert = |out: &str, flag: Option<&str>| {
        let out = base.join(out);
        let mut args = vec![
            "convert",
            "--from",
            from.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ];
        args.extend(flag);
        let result = run(&args);
        assert_eq!(result.status.code(), Some(0), "{result:?}");
        text(&result.stderr)
    };
    let quiet = convert("quiet", None);
    assert!(!quiet.contains("not converted: mgt-config"), "{quiet}");
    assert!(quiet.contains("run with --verbose"), "{quiet}");
    let one_v = convert("one-v", Some("-v"));
    assert!(
        one_v.contains("not converted: mgt-config (Panorama administrators"),
        "{one_v}"
    );
    assert!(!one_v.contains("run with --verbose"), "{one_v}");
}

/// Mutation review of item 46: `--exclude` reaches the conversion from the
/// command line, once per value, and a value that matches nothing fails the
/// command before anything is written.
#[test]
fn rev46_mut_exclude_leaves_an_object_out_of_the_snapshot() {
    let base = scratch("rev46-exclude");
    let from = fixture();
    let convert = |out: &Path, more: &[&str]| {
        let mut args = vec![
            "convert",
            "--from",
            from.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ];
        args.extend(more);
        run(&args)
    };
    let addresses = |out: &Path| std::fs::read_to_string(out.join("All/addresses.yaml")).unwrap();
    let whole = base.join("whole");
    let result = convert(&whole, &[]);
    assert_eq!(result.status.code(), Some(0), "{result:?}");
    assert!(!text(&result.stderr).contains("excluded:"));
    assert!(addresses(&whole).contains("H-192.0.2.10"));

    let part = base.join("part");
    let result = convert(
        &part,
        &[
            "--exclude",
            "addresses/H-192.0.2.10",
            "--exclude",
            "All/tags/BLOCK",
        ],
    );
    assert_eq!(result.status.code(), Some(0), "{result:?}");
    let stderr = text(&result.stderr);
    assert!(
        stderr.contains(
            "excluded: 2 object(s) left out with --exclude: All/addresses/H-192.0.2.10, \
             All/tags/BLOCK\n"
        ),
        "{stderr}"
    );
    assert!(!addresses(&part).contains("H-192.0.2.10"));

    let bad = base.join("bad");
    let result = convert(&bad, &["--exclude", "addresses/no-such-address"]);
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(
        text(&result.stderr).contains("matches no converted object"),
        "{result:?}"
    );
    assert!(!bad.exists());
}

// Goes at the end of tests/convert_cli.rs (security review of item 51).
/// Security review of item 51. A signal that the parent set to "ignore"
/// (`nohup`, or a background job of a shell script, whose SIGINT is ignored)
/// stays ignored: installing the handler must not take that protection away,
/// or a hangup of the terminal ends a `nohup scmuggler import --apply` in the
/// middle of its plan. The run here is `convert` reading from a FIFO nobody
/// writes to, so it stays alive until it is killed and touches no tenant.
#[cfg(unix)]
mod rev51_sec {
    use super::*;
    use std::time::Duration;

    fn survives(signal: &str) -> bool {
        let base = scratch(&format!("rev51-sec-{signal}"));
        let fifo = base.join("in.xml");
        let made = Command::new("mkfifo").arg(&fifo).status().unwrap();
        assert!(made.success());
        let empty = base.join("no-config");
        std::fs::create_dir_all(&empty).unwrap();
        // The shell ignores the signal and then becomes scmuggler, as
        // `nohup` does for SIGHUP.
        let script = format!("trap '' {signal}; exec \"$0\" convert --from \"$1\" --out \"$2\"");
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(&script)
            .arg(env!("CARGO_BIN_EXE_scmuggler"))
            .arg(&fifo)
            .arg(base.join("out"))
            .env("XDG_CONFIG_HOME", &empty)
            .env("HOME", &empty)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(700));
        assert!(child.try_wait().unwrap().is_none(), "the run ended early");
        let sent = Command::new("kill")
            .arg(format!("-{signal}"))
            .arg(child.id().to_string())
            .status()
            .unwrap();
        assert!(sent.success());
        std::thread::sleep(Duration::from_millis(700));
        let alive = child.try_wait().unwrap().is_none();
        let _ = child.kill();
        let _ = child.wait();
        alive
    }

    #[test]
    fn rev51_sec_a_hangup_the_parent_ignored_stays_ignored() {
        assert!(
            survives("HUP"),
            "SIGHUP ended a run that was started with it ignored"
        );
    }

    #[test]
    fn rev51_sec_an_interrupt_the_parent_ignored_stays_ignored() {
        assert!(
            survives("INT"),
            "SIGINT ended a run that was started with it ignored"
        );
    }
}

/// A shell that stands in `--out` must still stand in the snapshot when the
/// command ends, so the directory itself is filled and never swapped for
/// another one.
#[cfg(unix)]
#[test]
fn the_working_directory_as_out_is_filled_in_place() {
    use std::os::unix::fs::MetadataExt;
    let dir = scratch("out-dot");
    let held = std::fs::File::open(&dir).unwrap();
    let inode = held.metadata().unwrap().ino();
    let from = fixture();
    let empty = Path::new(env!("CARGO_TARGET_TMPDIR")).join("convert-cli-no-config");
    std::fs::create_dir_all(&empty).unwrap();
    let convert = |prefix: &str| {
        Command::new(env!("CARGO_BIN_EXE_scmuggler"))
            .args(["convert", "--from", from.to_str().unwrap(), "--out", "."])
            .args(["--device-group-prefix", prefix])
            .current_dir(&dir)
            .env("XDG_CONFIG_HOME", &empty)
            .env("HOME", &empty)
            .stdin(Stdio::null())
            .output()
            .expect("run scmuggler")
    };
    // What a process that stood in the directory before the run sees.
    let seen = || {
        let listed = Command::new("ls")
            .current_dir(format!("/proc/self/fd/{}", {
                use std::os::fd::AsRawFd;
                held.as_raw_fd()
            }))
            .output();
        listed.map(|o| text(&o.stdout)).unwrap_or_default()
    };

    let first = convert("one-");
    assert_eq!(first.status.code(), Some(0), "{}", text(&first.stderr));
    assert_eq!(std::fs::metadata(&dir).unwrap().ino(), inode);
    assert!(dir.join("manifest.yaml").is_file());
    assert!(dir.join("one-DG-STORE").is_dir());
    std::fs::write(dir.join("notes.txt"), "mine").unwrap();

    let second = convert("two-");
    assert_eq!(second.status.code(), Some(0), "{}", text(&second.stderr));
    assert_eq!(std::fs::metadata(&dir).unwrap().ino(), inode);
    assert!(held.metadata().unwrap().nlink() > 0);
    assert!(dir.join("two-DG-STORE").is_dir());
    assert!(!dir.join("one-DG-STORE").exists());
    assert_eq!(
        std::fs::read_to_string(dir.join("notes.txt")).unwrap(),
        "mine"
    );
    let manifest = std::fs::read_to_string(dir.join("manifest.yaml")).unwrap();
    assert!(manifest.contains("two-DG-STORE"), "{manifest}");
    let parent = dir.parent().unwrap();
    for entry in std::fs::read_dir(parent).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with("convert-cli-out-dot."),
            "left behind: {name}"
        );
    }
    if cfg!(target_os = "linux") {
        let listing = seen();
        assert!(listing.contains("manifest.yaml"), "{listing}");
        assert!(listing.contains("two-DG-STORE"), "{listing}");
    }

    let diff = Command::new(env!("CARGO_BIN_EXE_scmuggler"))
        .args(["diff", ".", "."])
        .current_dir(&dir)
        .env("XDG_CONFIG_HOME", &empty)
        .env("HOME", &empty)
        .stdin(Stdio::null())
        .output()
        .expect("run scmuggler");
    assert_eq!(diff.status.code(), Some(0), "{}", text(&diff.stderr));
}
