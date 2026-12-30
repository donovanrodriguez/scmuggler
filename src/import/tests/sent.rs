use super::*;

const STORED_A: &str =
    "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
const STORED_B: &str =
    "-AQ==CCCCCCCCCCCCCCCCCCCCCCCCCCC=DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=";
const UNSEEN: &str = "whether the secret changed cannot be seen";
const LDAP_KEY: &str = "Shared/ldap-server-profiles/dir/bind_password";

fn ldap(base: &str, secret: &str) -> Value {
    json!({"id": (id(1)), "name": "dir", "folder": "Shared", "base": base,
           "bind_password": secret})
}

/// The plan for one object of `collection` in `Shared` between two
/// tenants: `theirs` in the target, `ours` in a snapshot of another
/// tenant whose file of missing secrets holds `values`.
fn pair(
    collection: &'static str,
    theirs: Value,
    ours: Value,
    missing: diff::MissingSecrets,
) -> Plan {
    pair_of(collection, theirs, ours, std::sync::Arc::new(missing))
}

fn pair_of(
    collection: &'static str,
    theirs: Value,
    ours: Value,
    missing: std::sync::Arc<diff::MissingSecrets>,
) -> Plan {
    let mut m = manifest("tsg-lab", &["Shared"]);
    m.secrets_kept = true;
    let (tenant, ids) = side_with("tenant:lab", m, vec![("Shared", collection, vec![theirs])]);
    let tenant = tenant
        .secrets_as(true)
        .with_missing_secrets(std::sync::Arc::new(diff::MissingSecrets {
            foreign: true,
            ..Default::default()
        }));
    let mut kept = manifest("tsg-src", &["Shared"]);
    kept.secrets_kept = true;
    let wanted = side_with("snap", kept, vec![("Shared", collection, vec![ours])])
        .0
        .secrets_as(true)
        .with_missing_secrets(missing);
    planned(&(tenant, ids), &wanted)
}

fn file(values: &[(&str, &str)]) -> diff::MissingSecrets {
    diff::MissingSecrets {
        values: values
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        foreign: true,
        records: true,
        ..Default::default()
    }
}

fn noted(plan: &Plan, text: &str) -> usize {
    plan.notes.iter().filter(|n| n.contains(text)).count()
}

/// An object that equals the tenant's but for a secret from the file is
/// seen by the planner whether or not anything else differs: it gets the
/// quiet note, where it got one only next to a field a write does not
/// send.
#[test]
fn an_object_whose_only_difference_is_a_secret_of_the_file_is_noted() {
    let plan = pair(
        "ldap-server-profiles",
        ldap("dc=x", STORED_B),
        ldap("dc=x", STORED_A),
        file(&[(LDAP_KEY, "hunter2hunter2")]),
    );
    assert_eq!(brief(&plan), Vec::<String>::new(), "{:#?}", plan.notes);
    assert_eq!(noted(&plan, UNSEEN), 1, "{:#?}", plan.notes);
    assert!(plan.quiet.keys().any(|n| n.contains(UNSEEN)));
    assert!(!render(&plan).contains("hunter2"));
    // Without a value in the file the two are the same, and nothing is
    // said.
    let plan = pair(
        "ldap-server-profiles",
        ldap("dc=x", STORED_B),
        ldap("dc=x", STORED_A),
        file(&[]),
    );
    assert_eq!(brief(&plan), Vec::<String>::new());
    assert_eq!(noted(&plan, UNSEEN), 0, "{:#?}", plan.notes);
}

const REPLACES: &str = "the update replaces a secret of the tenant";

fn record(of: &[(&str, &str)]) -> diff::SentBefore {
    let mut sent = diff::SentBefore {
        key: [7; 32],
        tsg_id: "tsg-lab".to_string(),
        digests: BTreeMap::new(),
    };
    for (place, value) in of {
        let digest = sent.digest(place, value);
        sent.digests.insert(place.to_string(), digest);
    }
    sent
}

fn file_with(values: &[(&str, &str)], sent: diff::SentBefore) -> diff::MissingSecrets {
    diff::MissingSecrets {
        sent: Some(sent),
        ..file(values)
    }
}

fn ldap_pair(value: &str, sent: Option<diff::SentBefore>) -> Plan {
    let mut missing = file(&[(LDAP_KEY, value)]);
    missing.sent = sent;
    pair(
        "ldap-server-profiles",
        ldap("dc=x", STORED_B),
        ldap("dc=x", STORED_A),
        missing,
    )
}

/// A value of the file for which nothing is recorded is not sent to an
/// object that exists: the tenant's secret may have been set or changed
/// in the product. The plan says once that the value was noted, and the
/// place is marked for the record.
#[test]
fn a_value_without_a_record_is_noted_and_not_sent() {
    let mut missing = file(&[(LDAP_KEY, "hunter2hunter2")]);
    missing.sent = Some(record(&[]));
    let missing = std::sync::Arc::new(missing);
    let mut m = manifest("tsg-lab", &["Shared"]);
    m.secrets_kept = true;
    let theirs = vec![(
        "Shared",
        "ldap-server-profiles",
        vec![ldap("dc=x", STORED_B)],
    )];
    let (tenant, ids) = side_with("tenant:lab", m, theirs);
    let tenant = tenant
        .secrets_as(true)
        .with_missing_secrets(std::sync::Arc::new(diff::MissingSecrets {
            foreign: true,
            ..Default::default()
        }));
    let mut kept = manifest("tsg-src", &["Shared"]);
    kept.secrets_kept = true;
    let ours = vec![(
        "Shared",
        "ldap-server-profiles",
        vec![ldap("dc=x", STORED_A)],
    )];
    let wanted = side_with("snap", kept, ours)
        .0
        .secrets_as(true)
        .with_missing_secrets(missing.clone());
    let plan = planned(&(tenant, ids), &wanted);
    assert_eq!(brief(&plan), Vec::<String>::new(), "{:#?}", plan.notes);
    assert_eq!(noted(&plan, REPLACES), 0, "{:#?}", plan.notes);
    assert_eq!(noted(&plan, UNSEEN), 1, "{:#?}", plan.notes);
    assert_eq!(noted(&plan, "this run noted"), 1, "{:#?}", plan.notes);
    // The first time is worth a look: the note is not a quiet one.
    assert!(plan.quiet.is_empty(), "{:#?}", plan.quiet);
    let baseline = missing.baseline.lock().unwrap();
    let places: Vec<&str> = baseline.keys().map(String::as_str).collect();
    assert_eq!(places, [LDAP_KEY]);
    for text in [render(&plan), render_brief(&plan)] {
        assert!(!text.contains("hunter2"), "{text}");
    }
}

/// A value of the file that differs from the recorded one is sent to an
/// object that exists, and the plan says that the update replaces a
/// secret and why, never the value.
#[test]
fn a_value_that_differs_from_the_recorded_one_updates_an_object_that_exists() {
    let plan = ldap_pair(
        "hunter2hunter2",
        Some(record(&[(LDAP_KEY, "an-older-value")])),
    );
    assert_eq!(brief(&plan), ["update Shared/ldap-server-profiles/dir"]);
    let Some(Op::Update { body, .. }) = plan.ops.first() else {
        panic!("{:#?}", plan.ops);
    };
    assert_eq!(
        body["bind_password"],
        Value::from(snapshot::plain("hunter2hunter2"))
    );
    assert_eq!(noted(&plan, REPLACES), 1, "{:#?}", plan.notes);
    assert_eq!(
        noted(&plan, "differs from the one recorded for this tenant"),
        1,
        "{:#?}",
        plan.notes
    );
    assert_eq!(noted(&plan, "(the update stays planned)"), 1);
    assert_eq!(noted(&plan, UNSEEN), 0);
    assert!(plan.quiet.is_empty(), "{:#?}", plan.quiet);
    for text in [render(&plan), render_brief(&plan)] {
        assert!(!text.contains("hunter2"), "{text}");
        assert!(text.contains(REPLACES), "{text}");
    }
}

/// The value that was sent last is not sent again: the run after an
/// apply settles.
#[test]
fn the_value_that_was_sent_last_plans_nothing() {
    let sent = record(&[(LDAP_KEY, "hunter2hunter2")]);
    let plan = ldap_pair("hunter2hunter2", Some(sent));
    assert_eq!(brief(&plan), Vec::<String>::new(), "{:#?}", plan.notes);
    assert_eq!(noted(&plan, UNSEEN), 1, "{:#?}", plan.notes);
    assert_eq!(noted(&plan, REPLACES), 0);
    assert_eq!(plan.notes.len(), plan.quiet.len());
    // The note says how the secret is changed now.
    assert_eq!(noted(&plan, "change that value"), 1, "{:#?}", plan.notes);
}

/// A value the user corrected in the file is sent, and the note says
/// that it differs from the recorded one.
#[test]
fn a_corrected_value_updates_the_object() {
    let sent = record(&[(LDAP_KEY, "hunter2hunter2")]);
    let plan = ldap_pair("hunter3hunter3", Some(sent));
    assert_eq!(brief(&plan), ["update Shared/ldap-server-profiles/dir"]);
    assert_eq!(
        noted(&plan, "differs from the one recorded for this tenant"),
        1,
        "{:#?}",
        plan.notes
    );
    assert!(!render(&plan).contains("hunter"));
}

/// The digest is of the tenant, the place, and the value: the record of
/// another place or tenant, or one made under another key, says nothing
/// about this one.
#[test]
fn a_record_of_another_place_tenant_or_key_is_no_record_of_this_one() {
    let other_place = record(&[("Shared/ldap-server-profiles/other/bind_password", "v")]);
    assert_eq!(
        other_place.state(LDAP_KEY, "v"),
        diff::Sent::Never,
        "another place"
    );
    let ours = record(&[(LDAP_KEY, "v")]);
    assert_eq!(ours.state(LDAP_KEY, "v"), diff::Sent::Same);
    assert_eq!(ours.state(LDAP_KEY, "w"), diff::Sent::Other);
    let mut theirs = ours.clone();
    theirs.tsg_id = "tsg-other".to_string();
    assert_eq!(theirs.state(LDAP_KEY, "v"), diff::Sent::Other);
    let mut rekeyed = ours.clone();
    rekeyed.key = [8; 32];
    assert_eq!(rekeyed.state(LDAP_KEY, "v"), diff::Sent::Other);
    assert_ne!(
        ours.digest(LDAP_KEY, "v"),
        ours.digest("Shared/ldap-server-profiles/dir/other", "v")
    );
    assert!(!format!("{ours:?}").contains("7, 7"), "{ours:?}");
}

/// Without a record (a snapshot that has no directory) nothing tells a
/// corrected value from the tenant's, and nothing is planned.
#[test]
fn without_a_record_nothing_is_planned() {
    let plan = ldap_pair("hunter2hunter2", None);
    assert_eq!(brief(&plan), Vec::<String>::new());
    assert_eq!(noted(&plan, UNSEEN), 1, "{:#?}", plan.notes);
    assert_eq!(noted(&plan, "set it in the product"), 1);
    assert_eq!(plan.notes.len(), plan.quiet.len());
}

fn radius(servers: &[(&str, &str)]) -> Value {
    let servers: Vec<Value> = servers
        .iter()
        .map(|(name, secret)| {
            json!({"name": (*name), "ip_address": "192.0.2.11", "port": 1812,
                   "secret": (*secret)})
        })
        .collect();
    json!({"id": (id(1)), "name": "rad", "folder": "Shared", "protocol": {"PAP": {}},
           "server": servers})
}

const RAD_A: &str = "Shared/radius-server-profiles/rad/server[a].secret";
const RAD_B: &str = "Shared/radius-server-profiles/rad/server[b].secret";

/// The update is a whole-object write, so it is planned only when the
/// file gives a value for every secret the tenant's object holds: one
/// new value next to a secret the file does not give plans nothing.
#[test]
fn a_new_value_next_to_a_secret_the_file_lacks_plans_nothing() {
    let theirs = radius(&[("a", STORED_B), ("b", STORED_B)]);
    let ours = radius(&[("a", STORED_A), ("b", STORED_A)]);
    let half = file_with(&[(RAD_A, "secret-a-secret-a")], record(&[]));
    let plan = pair("radius-server-profiles", theirs.clone(), ours.clone(), half);
    assert_eq!(brief(&plan), Vec::<String>::new(), "{:#?}", plan.notes);
    assert_eq!(noted(&plan, REPLACES), 0, "{:#?}", plan.notes);
    // The same with a recorded value that differs: the update would
    // remove the secret the file does not give.
    let half = file_with(
        &[(RAD_A, "secret-a-secret-a")],
        record(&[(RAD_A, "an-older-value")]),
    );
    let plan = pair("radius-server-profiles", theirs.clone(), ours.clone(), half);
    assert_eq!(brief(&plan), Vec::<String>::new(), "{:#?}", plan.notes);
    assert_eq!(noted(&plan, REPLACES), 0, "{:#?}", plan.notes);
    // With both, one value that is recorded and one that is not:
    // nothing is known to have changed, so nothing is sent, and only the
    // place without a record is noted.
    let sent = record(&[(RAD_A, "secret-a-secret-a")]);
    let both = std::sync::Arc::new(file_with(
        &[(RAD_A, "secret-a-secret-a"), (RAD_B, "secret-b-secret-b")],
        sent,
    ));
    let plan = pair_of(
        "radius-server-profiles",
        theirs.clone(),
        ours.clone(),
        both.clone(),
    );
    assert_eq!(brief(&plan), Vec::<String>::new(), "{:#?}", plan.notes);
    assert_eq!(noted(&plan, "this run noted"), 1, "{:#?}", plan.notes);
    let noted_places: Vec<String> = both.baseline.lock().unwrap().keys().cloned().collect();
    assert_eq!(noted_places, [RAD_B]);
    // One value that differs from its record and one without a record:
    // the update goes out with both.
    let sent = record(&[(RAD_A, "an-older-value")]);
    let both = file_with(
        &[(RAD_A, "secret-a-secret-a"), (RAD_B, "secret-b-secret-b")],
        sent,
    );
    let plan = pair("radius-server-profiles", theirs.clone(), ours.clone(), both);
    assert_eq!(brief(&plan), ["update Shared/radius-server-profiles/rad"]);
    assert_eq!(noted(&plan, REPLACES), 1, "{:#?}", plan.notes);
    // Both sent before: nothing.
    let sent = record(&[(RAD_A, "secret-a-secret-a"), (RAD_B, "secret-b-secret-b")]);
    let both = file_with(
        &[(RAD_A, "secret-a-secret-a"), (RAD_B, "secret-b-secret-b")],
        sent,
    );
    let plan = pair("radius-server-profiles", theirs, ours, both);
    assert_eq!(brief(&plan), Vec::<String>::new(), "{:#?}", plan.notes);
}

/// A local user of the tenant never gets a password from a snapshot, and
/// that includes the file: a line for its password changes nothing.
#[test]
fn the_password_of_a_user_the_tenant_has_never_comes_from_the_file() {
    let user = |password: &str| json!({"id": (id(1)), "name": "amy", "folder": "Shared", "password": password});
    let key = "Shared/local-users/amy/password";
    let plan = pair(
        "local-users",
        user("********"),
        user("$5$abcdefgh$0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"),
        file_with(&[(key, "new-password-1")], record(&[])),
    );
    assert_eq!(brief(&plan), Vec::<String>::new(), "{:#?}", plan.notes);
    assert_eq!(noted(&plan, REPLACES), 0, "{:#?}", plan.notes);
    assert!(!render(&plan).contains("new-password"));
}

/// A value that was sent before goes out again with an update that is
/// planned for another reason, without the note about a replaced secret.
#[test]
fn an_update_for_another_reason_carries_the_secret_without_the_note() {
    let mut missing = file(&[(LDAP_KEY, "hunter2hunter2")]);
    missing.sent = Some(record(&[(LDAP_KEY, "hunter2hunter2")]));
    let plan = pair(
        "ldap-server-profiles",
        ldap("dc=old", STORED_B),
        ldap("dc=new", STORED_A),
        missing,
    );
    assert_eq!(brief(&plan), ["update Shared/ldap-server-profiles/dir"]);
    assert_eq!(noted(&plan, REPLACES), 0, "{:#?}", plan.notes);
}

/// An import of a converted snapshot only creates, so an object the
/// tenant has is left as it is whatever the file gives, without a note
/// that it has other content.
#[test]
fn a_converted_snapshot_sends_no_secret_to_an_object_that_exists() {
    let mut m = manifest("tsg-lab", &["Shared"]);
    m.secrets_kept = true;
    let theirs = ldap("dc=x", "********");
    let files = vec![("Shared", "ldap-server-profiles", vec![theirs])];
    let (tenant, ids) = side_with("tenant:lab", m, files);
    let mut converted = manifest("panorama", &["Shared"]);
    converted.converted_from = Some("panorama".to_string());
    let ours = ldap("dc=x", snapshot::SECRET_PLACEHOLDER);
    let files = vec![("Shared", "ldap-server-profiles", vec![ours])];
    let wanted = side_with("snap", converted, files)
        .0
        .with_missing_secrets(std::sync::Arc::new(diff::MissingSecrets {
            foreign: false,
            ..file_with(&[(LDAP_KEY, "hunter2hunter2")], record(&[]))
        }));
    let plan = planned(&(tenant, ids), &wanted);
    assert_eq!(brief(&plan), Vec::<String>::new(), "{:#?}", plan.notes);
    assert!(plan.notes.is_empty(), "{:#?}", plan.notes);
}

/// What goes into the record is what a request carries: an operation of
/// the object whose body holds the value, and no other.
#[test]
fn only_a_value_that_a_request_carries_is_recorded() {
    let other = record(&[(LDAP_KEY, "an-older-value")]);
    let mut plan = ldap_pair("hunter2hunter2", Some(other));
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/snap_a");
    let snap = Snapshot::open(&dir).unwrap();
    let given = file_with(&[(LDAP_KEY, "hunter2hunter2")], record(&[]));
    let label = "Shared/ldap-server-profiles/dir".to_string();
    let filled = BTreeMap::from([(LDAP_KEY.to_string(), label)]);
    *given.filled.lock().unwrap() = filled;
    let sent = secrets_to_record(&plan, &snap, &given);
    let entry = format!("tsg-lab {LDAP_KEY}");
    let digest = record(&[]).digest(LDAP_KEY, "hunter2hunter2");
    assert_eq!(sent.entries, [(0, entry, digest)]);
    assert!(
        sent.file.ends_with(snapshot::SENT_SECRETS_FILE),
        "{}",
        sent.file
    );
    // The same operation without the secret in its body records nothing.
    let Some(Op::Update { body, .. }) = plan.ops.first_mut() else {
        panic!("{:#?}", plan.ops);
    };
    body.as_object_mut().unwrap().remove("bind_password");
    assert!(secrets_to_record(&plan, &snap, &given).entries.is_empty());
    // Without a record to write to, nothing is to be recorded.
    let unrecorded = file(&[(LDAP_KEY, "hunter2hunter2")]);
    assert_eq!(
        secrets_to_record(&plan, &snap, &unrecorded),
        SentSecrets::default()
    );
}

/// Mutant killer (review of the fixes after release reviews 4 and 5): a
/// value next to a secret the file does not give can never be sent, so it
/// is not noted as if a later change of it would be.
#[test]
fn rev6b_ok_an_object_the_file_covers_in_part_gets_no_baseline() {
    let theirs = radius(&[("a", STORED_B), ("b", STORED_B)]);
    let ours = radius(&[("a", STORED_A), ("b", STORED_A)]);
    let half = std::sync::Arc::new(file_with(&[(RAD_A, "secret-a-secret-a")], record(&[])));
    let plan = pair_of("radius-server-profiles", theirs, ours, half.clone());
    assert_eq!(noted(&plan, "this run noted"), 0, "{:#?}", plan.notes);
    assert!(half.baseline.lock().unwrap().is_empty());
}
