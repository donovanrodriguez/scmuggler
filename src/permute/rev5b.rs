//! Review of the record of sent secrets, against the model tenant.

use super::*;

const RADIUS: &str = "radius-server-profiles";
const STORED: &str =
    "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
const PLACE: &str = "All/radius-server-profiles/r/server[s1].secret";
const UNSEEN: &str = "whether the secret changed cannot be seen";

fn radius() -> Value {
    json!({"name": "r", "protocol": {"PAP": {}},
           "server": [{"name": "s1", "ip_address": "192.0.2.11", "port": 1812, "secret": STORED}]})
}

/// A tenant lists a mask where the model lists the secret it was sent.
fn mask(target: &Sim) {
    target.edit(|objects| {
        for o in objects.iter_mut().filter(|o| o.name() == "r") {
            if let Some(Value::Array(servers)) = o.value.get_mut("server") {
                for server in servers.iter_mut().filter_map(Value::as_object_mut) {
                    server.insert("secret".to_string(), Value::from("********"));
                }
            }
        }
    });
}

/// A snapshot of another tenant with a RADIUS profile in the root, which
/// the two folders below list as a copy, imported with a secret from the
/// file, and the target with the secret masked as a tenant lists it.
fn settled(name: &str) -> (Scratch, std::path::PathBuf, Sim) {
    let base = Scratch::new(name);
    let sim = Sim::new(&[("All", ""), ("Mid", "All"), ("Low", "Mid")]);
    sim.seed(RADIUS, Home::folder("All"), &radius());
    let kept = base.join("kept");
    let mut client = sim.client().with_stored_secrets(true);
    export::export_of(&mut client, "999", &kept, &[], &[]).unwrap();
    let target = sim.emptied();
    let file = kept.join(snapshot::MISSING_SECRETS_FILE);
    std::fs::write(&file, format!("{PLACE}: \"first-secret-1\"\n")).unwrap();
    private(&file);
    let run = import_into(&target, &kept, true);
    assert!(run.result.is_ok(), "{:?}\n{}", run.result, run.out);
    mask(&target);
    (base, kept, target)
}

/// The pair that is handed on as modified for its file secret is the
/// object of its own folder and its copies in the folders below. The
/// planner still says one thing about it, plans nothing, and says nothing
/// about the copies.
#[test]
fn rev5b_ok_a_settled_secret_of_a_folder_above_gets_one_note_and_no_write() {
    let (_base, kept, target) = settled("rev5b-copies");
    let writes = target.written().len();
    let again = import_into(&target, &kept, true);
    assert!(again.result.is_ok(), "{:?}\n{}", again.result, again.out);
    assert_eq!(target.written().len(), writes, "{}", again.out);
    let notes = again.notes();
    assert_eq!(notes.len(), 1, "{}", again.out);
    assert!(notes[0].starts_with("? All/radius-server-profiles/r: "));
    assert!(notes[0].contains(UNSEEN), "{}", again.out);
    assert!(
        again.summary().starts_with("nothing to do"),
        "{}",
        again.out
    );
    assert!(!again.out.contains("first-secret"), "{}", again.out);
}

/// `diff` reads no file of missing secrets, so the pair is no line there
/// and the exit status of a clean comparison stays 0.
#[test]
fn rev5b_ok_a_diff_has_no_line_for_an_object_with_a_secret_of_the_file() {
    let (_base, kept, target) = settled("rev5b-diff");
    let mut out = Vec::new();
    let clean = diff::run_in(
        kept.to_str().unwrap(),
        "tenant:x",
        &[],
        &[],
        &[],
        &mut connect_to(&target),
        &mut out,
    )
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(clean, "{text}");
    assert!(!text.contains("radius-server-profiles"), "{text}");
    // The record and the file of missing secrets are no part of the
    // snapshot for a comparison, and neither is changed by it.
    // One entry, next to the check of the credentials it was made with.
    let record = std::fs::read_to_string(kept.join(snapshot::SENT_SECRETS_FILE)).unwrap();
    assert_eq!(record.lines().count(), 2, "{record}");
    let entry = |line: &&str| {
        line.starts_with(&format!("\"{TSG} {PLACE}\": "))
            || line.starts_with(&format!("{TSG} {PLACE}: "))
    };
    assert_eq!(record.lines().filter(entry).count(), 1, "{record}");
}

/// A value the file gives for another tenant's run does not count for
/// this one: the record of tenant A says nothing to an import into
/// tenant B from the same directory. B's object has a secret nobody
/// recorded, which may have been set in the product, so nothing is sent
/// to it: the file's value is noted for B, and A's entries stay.
#[test]
fn rev5b_ok_a_record_of_one_tenant_does_not_settle_another() {
    let (_base, kept, target) = settled("rev5b-two-tenants");
    let before = std::fs::read_to_string(kept.join(snapshot::SENT_SECRETS_FILE)).unwrap();
    let other = "5550001111";
    let mut connect = |_: &str| Ok((target.client(), other.to_string()));
    let limits = Limits {
        map_folders: &[],
        collections: &[],
        snippets: &[],
        with_predefined: false,
        override_inherited: false,
        use_inherited: false,
        brief: false,
        folders: &[],
        exact_folders: false,
    };
    let (mut out, mut notices) = (Vec::new(), Vec::new());
    let result = import::run_for(
        "x",
        kept.to_str().unwrap(),
        &limits,
        Mode::Apply(Consent::Yes),
        &mut connect,
        &mut out,
        &mut notices,
    );
    let out = String::from_utf8(out).unwrap();
    assert!(result.is_ok(), "{result:?}\n{out}");
    let writes = target.written().len();
    assert!(
        !out.contains("update All/radius-server-profiles/r"),
        "{out}"
    );
    assert!(out.contains("this run noted"), "{out}");
    assert!(!out.contains("first-secret"), "{out}");
    let after = std::fs::read_to_string(kept.join(snapshot::SENT_SECRETS_FILE)).unwrap();
    // Each tenant has its entry and its check.
    assert_eq!(after.lines().count(), 4, "{after}");
    for line in before.lines() {
        assert!(after.contains(line), "{after}");
    }
    assert!(after.contains(&format!("{other} {PLACE}")), "{after}");
    // B is settled from here on, and a changed value reaches it.
    let run = |apply: bool| {
        let mut connect = |_: &str| Ok((target.client(), other.to_string()));
        let mode = match apply {
            true => Mode::Apply(Consent::Yes),
            false => Mode::DryRun,
        };
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let from = kept.to_str().unwrap();
        import::run_for(
            "x",
            from,
            &limits,
            mode,
            &mut connect,
            &mut out,
            &mut notices,
        )
        .unwrap();
        String::from_utf8(out).unwrap()
    };
    let again = run(false);
    assert!(!again.contains("this run noted"), "{again}");
    assert!(!again.contains("update All"), "{again}");
    assert_eq!(target.written().len(), writes);
    let file = kept.join(snapshot::MISSING_SECRETS_FILE);
    std::fs::write(&file, format!("{PLACE}: \"second-secret-2\"\n")).unwrap();
    private(&file);
    let changed = run(true);
    assert!(
        changed.contains("update All/radius-server-profiles/r"),
        "{changed}"
    );
    assert_eq!(target.written().len(), writes + 1);
}
