//! Review of the fixes after release reviews 4 and 5: the record file.
//! `rev6b_*` fail on the code as it is, `rev6b_ok_*` are controls.

use super::*;

const LDAP: &str = "ldap-server-profiles";

fn plan_with(file: &Path, entries: usize) -> Plan {
    let mut plan = planned(&live(&["Shared"], vec![]), &snap(&["Shared"], vec![]));
    let entry = |n: usize| {
        let place = format!("Shared/{LDAP}/profile-{n:05}/bind_password");
        (0, format!("tsg-lab {place}"), format!("{n:064x}"))
    };
    plan.sent = SentSecrets {
        file: file.to_str().unwrap().to_string(),
        entries: (0..entries).map(entry).collect(),
    };
    plan
}

/// `write_record` writes a record of any size, and `read_record` stops the
/// import at one over 1 MiB with "is no regular file of at most 1 MiB".
/// A line takes 64 digits next to the place, so a `missing-secrets.yaml`
/// that is itself within its limit, or one snapshot imported into several
/// tenants, gives a record that ends every later import of the snapshot.
#[test]
fn rev6b_a_record_scmuggler_wrote_never_stops_the_next_import() {
    let base = Scratch::new("rev6b-size");
    std::fs::create_dir_all(base.join("snap")).unwrap();
    let file = base.join("snap").join(snapshot::SENT_SECRETS_FILE);
    let plan = plan_with(&file, 10_000);
    assert_eq!(record_sent(&plan, 1, [7; 32]).unwrap(), 10_000);
    let again = record_sent(&plan, 1, [7; 32]);
    assert!(again.is_ok(), "{:#}", again.unwrap_err());
}

const PLACE: &str = "Shared/ldap-server-profiles/l/bind_password";
const HELD: &str = "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

/// The snapshot is of the target itself (nothing is foreign) and has the
/// placeholder where the file gives the secret. The tenant lists its
/// stored form, so the pair is seen to differ on every run, although the
/// record says that the value of the file is the one sent last. Every
/// import then writes the file's value again, also over a secret that was
/// rotated in the product since.
#[test]
fn rev6b_a_settled_value_is_not_sent_again_to_the_tenant_the_snapshot_is_of() {
    let ldap = |secret: &str| {
        with(
            named(1, "l", "Shared"),
            json!({"base": "dc=example", "bind_password": secret,
                "server": [{"name": "s", "address": "192.0.2.3", "port": 389}]}),
        )
    };
    let kept = || {
        let mut m = manifest("tsg-lab", &["Shared"]);
        m.secrets_kept = true;
        m
    };
    let (tenant, ids) = side_with(
        "tenant:lab",
        kept(),
        vec![("Shared", LDAP, vec![ldap(HELD)])],
    );
    let mut sent = diff::SentBefore {
        key: [7; 32],
        tsg_id: "tsg-lab".to_string(),
        digests: BTreeMap::new(),
    };
    let digest = sent.digest(PLACE, "given-secret-1");
    sent.digests.insert(PLACE.to_string(), digest);
    let snap = side_with(
        "snap",
        kept(),
        vec![("Shared", LDAP, vec![ldap(snapshot::SECRET_PLACEHOLDER)])],
    )
    .0
    .secrets_as(true)
    .with_missing_secrets(std::sync::Arc::new(diff::MissingSecrets {
        values: BTreeMap::from([(PLACE.to_string(), "given-secret-1".to_string())]),
        records: true,
        sent: Some(sent),
        ..Default::default()
    }));
    let plan = planned(&(tenant.secrets_as(true), ids), &snap);
    assert!(plan.ops.is_empty(), "{}", render(&plan));
}

/// A run that is killed between the mark and the end leaves no digest a
/// value can match: whatever the file gives next is sent.
#[test]
fn a_killed_run_leaves_the_place_marked() {
    let base = Scratch::new("rev6b-killed");
    std::fs::create_dir_all(base.join("snap")).unwrap();
    let file = base.join("snap").join(snapshot::SENT_SECRETS_FILE);
    let mut plan = plan_with(&file, 1);
    plan.sent.entries[0].2 = format!("{:064x}", 98);
    assert!(mark_pending(&plan, [7; 32]).unwrap().is_empty());
    assert!(!file.exists(), "a place without a record gets no mark");
    record_sent(&plan, 1, [7; 32]).unwrap();
    assert!(
        mark_pending(&plan, [7; 32]).unwrap().is_empty(),
        "the same value stays as it is"
    );
    let old = plan.sent.entries[0].clone();
    let mut next = plan_with(&file, 1);
    next.sent.entries[0].2 = format!("{:064x}", 99);
    assert_eq!(
        mark_pending(&next, [7; 32]).unwrap(),
        std::slice::from_ref(&old)
    );
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(!text.contains(&old.2) && !text.contains(&next.sent.entries[0].2));
}
