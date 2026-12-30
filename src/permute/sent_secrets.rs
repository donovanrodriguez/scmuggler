use super::*;

const RADIUS: &str = "radius-server-profiles";
const STORED: &str =
    "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
const PLACE: &str = "Mid/radius-server-profiles/r/server[s1].secret";
const REPLACES: &str = "the update replaces a secret of the tenant";

fn radius() -> Value {
    json!({"name": "r", "protocol": {"PAP": {}},
           "server": [{"name": "s1", "ip_address": "192.0.2.11", "port": 1812, "secret": STORED}]})
}

/// A snapshot of another tenant (tsg 999) with one RADIUS profile, and
/// the target without it.
fn setup(name: &str) -> (Scratch, std::path::PathBuf, Sim) {
    let base = Scratch::new(name);
    let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
    sim.seed(RADIUS, Home::folder("Mid"), &radius());
    let kept = base.join("kept");
    let mut client = sim.client().with_stored_secrets(true);
    export::export_of(&mut client, "999", &kept, &[], &[]).unwrap();
    let target = sim.emptied();
    (base, kept, target)
}

fn give(kept: &Path, value: &str) {
    let file = kept.join(snapshot::MISSING_SECRETS_FILE);
    std::fs::write(&file, format!("{PLACE}: \"{value}\"\n")).unwrap();
    private(&file);
}

/// The model lists a secret as it was sent. A tenant does not, so the
/// test puts a mask in its place, which a side hands out as a secret it
/// was not given.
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

fn record(kept: &Path) -> Option<String> {
    std::fs::read_to_string(kept.join(snapshot::SENT_SECRETS_FILE)).ok()
}

fn sent_secrets(target: &Sim) -> Vec<String> {
    target
        .written()
        .iter()
        .filter_map(|w| w.body.as_ref())
        .filter_map(|b| b["server"][0]["secret"].as_str().map(str::to_string))
        .collect()
}

/// The whole story: a create with a secret from the file is recorded, the
/// next run settles, a corrected value is sent once and recorded, and the
/// run after that settles again. A dry run never writes the record, and
/// the record holds the tenant, the place, and a digest, and no secret.
#[test]
fn a_corrected_secret_reaches_an_object_that_exists_and_then_settles() {
    let (_base, kept, target) = setup("sent-story");
    give(&kept, "first-secret-1");
    let dry = import_into(&target, &kept, false);
    assert!(dry.result.is_ok(), "{:?}", dry.result);
    assert!(dry.out.contains(snapshot::SENT_SECRETS_FILE), "{}", dry.out);
    assert_eq!(record(&kept), None, "a dry run writes no record");
    let run = import_into(&target, &kept, true);
    assert!(run.result.is_ok(), "{:?}\n{}", run.result, run.out);
    let text = record(&kept).expect("the apply writes the record");
    let (entry, digest) = text.trim_end().rsplit_once(": ").unwrap();
    let digest = digest.trim_matches('"');
    assert_eq!(entry.trim_matches('"'), format!("{TSG} {PLACE}"), "{text}");
    assert_eq!(digest.len(), 64, "{text}");
    assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()), "{text}");
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(!text.contains("first-secret"), "{text}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file = kept.join(snapshot::SENT_SECRETS_FILE);
        let mode = std::fs::metadata(file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    mask(&target);
    // The same value again: nothing to do, and the record stays.
    let again = import_into(&target, &kept, false);
    assert!(again.result.is_ok(), "{:?}", again.result);
    assert!(!again.out.contains("update Mid"), "{}", again.out);
    assert!(!again.out.contains(REPLACES), "{}", again.out);
    assert!(
        again.summary().starts_with("nothing to do"),
        "{}",
        again.out
    );
    assert_eq!(record(&kept).as_deref(), Some(text.as_str()));
    // The user corrects the value: one update that says what it does.
    give(&kept, "second-secret-2");
    let dry = import_into(&target, &kept, false);
    assert!(
        dry.out.contains("update Mid/radius-server-profiles/r"),
        "{}",
        dry.out
    );
    assert!(dry.out.contains(REPLACES), "{}", dry.out);
    assert!(
        dry.out
            .contains("differs from the one sent to this tenant before"),
        "{}",
        dry.out
    );
    assert!(
        dry.out
            .contains("1 update(s) only replace a secret of the tenant"),
        "{}",
        dry.out
    );
    assert!(!dry.out.contains("second-secret"), "{}", dry.out);
    assert_eq!(record(&kept).as_deref(), Some(text.as_str()), "dry run");
    let run = import_into(&target, &kept, true);
    assert!(run.result.is_ok(), "{:?}\n{}", run.result, run.out);
    assert!(!run.out.contains("second-secret"), "{}", run.out);
    assert_eq!(sent_secrets(&target), ["first-secret-1", "second-secret-2"]);
    let corrected = record(&kept).unwrap();
    assert_ne!(corrected, text);
    assert_eq!(corrected.lines().count(), 1, "{corrected}");
    mask(&target);
    let settled = import_into(&target, &kept, false);
    assert!(
        settled.summary().starts_with("nothing to do"),
        "{}",
        settled.out
    );
    // Without the record the value counts as never sent, once.
    std::fs::remove_file(kept.join(snapshot::SENT_SECRETS_FILE)).unwrap();
    let dry = import_into(&target, &kept, false);
    assert!(
        dry.out.contains("was not sent to this tenant before"),
        "{}",
        dry.out
    );
}

/// The apply must not fail after the tenant was changed: a record that
/// cannot be written is a warning, and the next run plans the update once
/// more.
#[cfg(unix)]
#[test]
fn a_record_that_cannot_be_written_is_a_warning_and_the_update_comes_again() {
    use std::os::unix::fs::PermissionsExt;
    let (_base, kept, target) = setup("sent-readonly");
    give(&kept, "first-secret-1");
    assert!(import_into(&target, &kept, true).result.is_ok());
    mask(&target);
    give(&kept, "second-secret-2");
    let before = record(&kept).unwrap();
    let mode = |m: u32| std::fs::set_permissions(&kept, std::fs::Permissions::from_mode(m));
    mode(0o500).unwrap();
    let run = import_into(&target, &kept, true);
    mode(0o700).unwrap();
    assert!(run.result.is_ok(), "{:?}\n{}", run.result, run.notices);
    assert!(
        run.notices
            .contains("the record of the secrets that were sent could not be written"),
        "{}",
        run.notices
    );
    assert!(!run.notices.contains("second-secret"), "{}", run.notices);
    assert_eq!(sent_secrets(&target).last().unwrap(), "second-secret-2");
    assert_eq!(record(&kept).unwrap(), before);
    mask(&target);
    let next = import_into(&target, &kept, false);
    assert!(
        next.out.contains("update Mid/radius-server-profiles/r"),
        "{}",
        next.out
    );
}

/// Two tenants can be fed from one snapshot directory: each has its own
/// entries, and writing one tenant's leaves the other's alone.
#[test]
fn the_entries_of_another_tenant_stay_in_the_record() {
    let (_base, kept, target) = setup("sent-two-tenants");
    let other = format!("\"555 {PLACE}\": {}\n", "ab".repeat(32));
    let file = kept.join(snapshot::SENT_SECRETS_FILE);
    std::fs::write(&file, &other).unwrap();
    private(&file);
    give(&kept, "first-secret-1");
    // The other tenant's entry is no record for this one.
    let dry = import_into(&target, &kept, false);
    assert!(
        dry.out.contains("create Mid/radius-server-profiles/r"),
        "{}",
        dry.out
    );
    let run = import_into(&target, &kept, true);
    assert!(run.result.is_ok(), "{:?}", run.result);
    let text = record(&kept).unwrap();
    assert_eq!(text.lines().count(), 2, "{text}");
    assert!(
        text.contains(&format!("555 {PLACE}: {}", "ab".repeat(32))),
        "{text}"
    );
    assert!(text.contains(&format!("{TSG} {PLACE}")), "{text}");
    mask(&target);
    let again = import_into(&target, &kept, false);
    assert!(
        again.summary().starts_with("nothing to do"),
        "{}",
        again.out
    );
}

/// A record that is no mapping of digests, or that others can read or
/// write, stops the import before anything is sent, without quoting it.
#[test]
fn a_record_of_another_form_stops_the_import_before_anything_is_sent() {
    let (_base, kept, target) = setup("sent-bad-record");
    give(&kept, "first-secret-1");
    let file = kept.join(snapshot::SENT_SECRETS_FILE);
    std::fs::write(&file, format!("\"{TSG} {PLACE}\": \"not-a-digest\"\n")).unwrap();
    private(&file);
    let run = import_into(&target, &kept, true);
    let error = format!("{:?}", run.result.unwrap_err());
    assert!(error.contains(snapshot::SENT_SECRETS_FILE), "{error}");
    assert!(!error.contains("not-a-digest"), "{error}");
    assert!(target.written().is_empty());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(&file, "").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let run = import_into(&target, &kept, true);
        let error = format!("{:?}", run.result.unwrap_err());
        assert!(error.contains("chmod 600"), "{error}");
        assert!(target.written().is_empty());
    }
}

fn limits() -> Limits<'static> {
    Limits {
        map_folders: &[],
        collections: &[],
        snippets: &[],
        with_predefined: false,
        override_inherited: false,
        use_inherited: false,
        brief: false,
        folders: &[],
        exact_folders: false,
    }
}

/// A saved plan records what it sent too: the plan file carries the
/// entries, and `--apply-plan` writes them once the operations applied.
#[test]
fn a_saved_plan_records_what_it_sent() {
    let (base, kept, target) = setup("sent-saved-plan");
    give(&kept, "first-secret-1");
    let path = base.join("plan.json");
    let mut notices = Vec::new();
    import::run_saving(
        "x",
        kept.to_str().unwrap(),
        &limits(),
        Mode::DryRun,
        Some(&path),
        &mut connect_to(&target),
        &mut Vec::new(),
        &mut notices,
    )
    .unwrap();
    assert_eq!(record(&kept), None);
    import::run_saved(
        "x",
        &path,
        Consent::Yes,
        false,
        &mut connect_to(&target),
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(sent_secrets(&target), ["first-secret-1"]);
    let text = record(&kept).expect("the saved plan writes the record");
    assert!(text.contains(&format!("{TSG} {PLACE}")), "{text}");
    mask(&target);
    let again = import_into(&target, &kept, false);
    assert!(
        again.summary().starts_with("nothing to do"),
        "{}",
        again.out
    );
}

/// With `--map-folder` the place holds the folder's new name, as the file
/// of missing secrets has it, and the record is written into the
/// snapshot directory all the same.
#[test]
fn a_mapped_folder_records_under_its_new_name() {
    let base = Scratch::new("sent-mapped");
    let sim = Sim::new(&[("All", ""), ("Mid", "All"), ("Other", "All")]);
    sim.seed(RADIUS, Home::folder("Mid"), &radius());
    let kept = base.join("kept");
    let mut client = sim.client().with_stored_secrets(true);
    export::export_of(&mut client, "999", &kept, &["Mid".to_string()], &[]).unwrap();
    let target = sim.emptied();
    let place = "Other/radius-server-profiles/r/server[s1].secret";
    let file = kept.join(snapshot::MISSING_SECRETS_FILE);
    std::fs::write(&file, format!("{place}: \"first-secret-1\"\n")).unwrap();
    private(&file);
    let map = ["Mid=Other".to_string()];
    let mapped = Limits {
        map_folders: &map,
        ..limits()
    };
    let mut out = Vec::new();
    import::run_for(
        "x",
        kept.to_str().unwrap(),
        &mapped,
        Mode::Apply(Consent::Yes),
        &mut connect_to(&target),
        &mut out,
        &mut Vec::new(),
    )
    .unwrap_or_else(|e| panic!("{e:?}\n{}", String::from_utf8_lossy(&out)));
    let text = record(&kept).expect("the record is in the snapshot directory");
    assert!(text.contains(&format!("{TSG} {place}")), "{text}");
}

/// Only an operation that was applied is recorded: a run that stops at
/// the create records nothing, so the next run sends the secret.
#[test]
fn an_operation_that_was_not_applied_is_not_recorded() {
    let (_base, kept, target) = setup("sent-refused");
    give(&kept, "first-secret-1");
    target.refuse_creates_of("r");
    let run = import_into(&target, &kept, true);
    assert!(run.result.is_err(), "{}", run.out);
    assert_eq!(record(&kept), None);
}
