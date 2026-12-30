//! Review of the record of sent secrets after release review 6 (rel7).
//! `rev7_*` fail on the code as it is, `rev7_ok_*` are controls and mutant
//! killers.

use super::*;

const KEY: [u8; 32] = [7; 32];
const V1: u32 = 1;
const V2: u32 = 2;

fn digest(n: u32) -> String {
    format!("{n:064x}")
}

/// A plan whose operations `0..` carry the value `n` for the places given.
fn plan_with(file: &Path, places: &[(usize, &str)], n: u32) -> Plan {
    let mut plan = planned(&live(&["Shared"], vec![]), &snap(&["Shared"], vec![]));
    let entry = |(index, place): &(usize, &str)| (*index, format!("tsg-lab {place}"), digest(n));
    plan.sent = SentSecrets {
        file: file.to_str().unwrap().to_string(),
        entries: places.iter().map(entry).collect(),
    };
    plan
}

fn stopped(applied: usize, index: usize, outcome: client::WriteOutcome) -> Applied {
    Applied {
        applied,
        failure: Some(Failure {
            index,
            outcome,
            message: String::new(),
        }),
    }
}

/// `V1` is recorded for each place, `V2` is sent, and the run ends as
/// `applied` says. Gives the record.
fn after(places: &[(usize, &str)], applied: &Applied) -> String {
    static RUNS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let run = RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = Scratch::new(&format!("rev7-record-{run}"));
    std::fs::create_dir_all(base.join("snap")).unwrap();
    let file = base.join("snap").join(snapshot::SENT_SECRETS_FILE);
    let all = places.len();
    record_sent(&plan_with(&file, places, V1), all, KEY).unwrap();
    let plan = plan_with(&file, places, V2);
    let marked = mark_pending(&plan, KEY).unwrap();
    settle_record(&plan, applied, &marked, KEY).unwrap();
    std::fs::read_to_string(&file).unwrap()
}

/// Mutant killers: what each outcome leaves in the record.
#[test]
fn rev7_ok_each_outcome_leaves_its_digest() {
    let places = [(0, "p/a/b/first"), (1, "p/a/b/second"), (2, "p/a/b/third")];
    let line = |record: &str, name: &str| {
        let line = record.lines().find(|l| l.contains(name)).unwrap();
        line.rsplit(' ')
            .next()
            .unwrap()
            .trim_matches('"')
            .to_string()
    };
    let marked = |d: &str| d != digest(V1) && d != digest(V2);

    let record = after(&places, &stopped(1, 1, client::WriteOutcome::Unknown));
    assert_eq!(line(&record, "first"), digest(V2));
    assert!(marked(&line(&record, "second")), "{record}");
    assert_eq!(line(&record, "third"), digest(V1));

    let record = after(&places, &stopped(1, 1, client::WriteOutcome::NotApplied));
    assert_eq!(line(&record, "second"), digest(V1));
    assert_eq!(line(&record, "third"), digest(V1));

    // A 2xx whose answer could not be read counts as applied.
    let record = after(&places, &stopped(2, 1, client::WriteOutcome::Applied));
    assert_eq!(line(&record, "second"), digest(V2));
    assert_eq!(line(&record, "third"), digest(V1));
}

/// Mutant killer: a record made under another key is not marked.
#[test]
fn rev7_ok_a_record_of_another_key_gets_no_mark() {
    let base = Scratch::new("rev7-key");
    std::fs::create_dir_all(base.join("snap")).unwrap();
    let file = base.join("snap").join(snapshot::SENT_SECRETS_FILE);
    let places = [(0, "p/a/b/c")];
    record_sent(&plan_with(&file, &places, V1), 1, [8; 32]).unwrap();
    let before = std::fs::read_to_string(&file).unwrap();
    let plan = plan_with(&file, &places, V2);
    assert!(mark_pending(&plan, KEY).unwrap().is_empty());
    assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
}

const LDAP: &str = "ldap-server-profiles";
const PLACE: &str = "Shared/ldap-server-profiles/l/bind_password";
const HELD: &str = "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

/// A snapshot of the target itself with the placeholder where the file
/// gives a value, and another value in the record.
fn changed_value_for_the_own_tenant() -> Plan {
    let ldap = |secret: &str| {
        with(
            named(1, "l", "Shared"),
            json!({"base": "dc=example", "bind_password": secret,
                "server": [{"name": "s", "address": "192.0.2.3", "port": 389}]}),
        )
    };
    let side = |shown: &str, secret: &str| {
        let mut m = manifest("tsg-lab", &["Shared"]);
        m.secrets_kept = true;
        side_with(shown, m, vec![("Shared", LDAP, vec![ldap(secret)])])
    };
    let (tenant, ids) = side("tenant:lab", HELD);
    let mut sent = diff::SentBefore {
        key: KEY,
        tsg_id: "tsg-lab".to_string(),
        digests: BTreeMap::new(),
    };
    let digest = sent.digest(PLACE, "given-secret-1");
    sent.digests.insert(PLACE.to_string(), digest);
    let snap = side("snap", snapshot::SECRET_PLACEHOLDER)
        .0
        .secrets_as(true)
        .with_missing_secrets(std::sync::Arc::new(diff::MissingSecrets {
            values: BTreeMap::from([(PLACE.to_string(), "given-secret-2".to_string())]),
            records: true,
            sent: Some(sent),
            ..Default::default()
        }));
    planned(&(tenant.secrets_as(true), ids), &snap)
}

/// Mutant killer: a value that changed in the file is sent to the tenant
/// the snapshot is of.
#[test]
fn rev7_ok_a_changed_value_is_sent_to_the_tenant_the_snapshot_is_of() {
    let plan = changed_value_for_the_own_tenant();
    assert_eq!(plan.ops.len(), 1, "{}", render(&plan));
}

/// That update only replaces a secret, and the record decided that it is
/// sent, so it has the `?` note every such update has.
#[test]
fn rev7_a_changed_value_for_the_own_tenant_has_the_note_too() {
    let mut plan = changed_value_for_the_own_tenant();
    note_replaced_secrets(&mut plan);
    let noted = plan
        .notes
        .iter()
        .any(|n| n.contains("replaces a secret of the tenant"));
    assert!(noted, "{}", render(&plan));
}
