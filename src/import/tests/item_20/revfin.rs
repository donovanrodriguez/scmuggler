//! Final review of the fix pass before 1.0.0-rc1 (`f52a9ce..feb32cf`):
//! the key of a certificate in a folder the plan creates. Tests named
//! `revfin_*` fail on the code as it is, `revfin_ok_*` are controls.

use super::*;

const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
const ROOT: &str = "-----BEGIN CERTIFICATE-----\nCCCC\n-----END CERTIFICATE-----\n";
const RULE: &str = "create New/decryption-rules/inbound";

fn rule() -> Value {
    json!({"id": (id(3)), "name": "inbound", "folder": "New", "action": "decrypt",
        "type": {"ssl_inbound_inspection": {"certificates": ["site"]}}})
}

fn site() -> Value {
    json!({"id": (id(1)), "name": "site", "folder": "New", "public_key": PEM,
        "ca": "false", "subject": "/CN=site", "issuer": "/CN=Corp Root"})
}

fn root(folder: &str) -> Value {
    json!({"id": (id(2)), "name": "corp-root", "folder": folder, "public_key": ROOT,
        "ca": "true", "subject": "/CN=Corp Root", "issuer": "/CN=Corp Root"})
}

/// The plan of a converted snapshot with the new folder `New` below
/// `Shared`: its own certificate `site`, whose key a file gave in this
/// run, and the rule that needs that key. `theirs` are the certificates
/// the tenant holds in `Shared`, and `ours` the ones the snapshot holds
/// there.
fn plan_for(theirs: Vec<Value>, ours: Vec<Value>) -> Plan {
    let mut live = base();
    live.files.push(("Shared", "certificates", theirs));
    let mut snap = base();
    snap.folders.push(("New", "Shared"));
    snap.files.push(("Shared", "certificates", ours.clone()));
    let mut listed = ours;
    listed.push(site());
    snap.files.push(("New", "certificates", listed));
    snap.files.push(("New", "decryption-rules", vec![rule()]));
    let (tenant, ids) = live.build("tenant:lab", "tsg-lab");
    let (wanted, _) = snap.build_with("converted", "panorama", |m| {
        m.converted_from = Some("panorama".to_string());
    });
    let given = diff::MissingSecrets::default();
    given.key_from_file("New", "site");
    let wanted = wanted.with_missing_secrets(std::sync::Arc::new(given));
    plan(&tenant, &wanted, &ids, &live.tree()).unwrap()
}

/// The tenant holds the CA that issued the certificate of the new folder
/// in the folder above it (imported by hand, as the note about a missing
/// issuer says to), and the converted config does not hold it. A
/// converted import deletes nothing, so the CA is in the line of the new
/// folder when the certificate is created, and the API keeps the key.
/// The issuer check asks the tenant only for the listing of the new
/// folder itself, which it has none of, and never for the folder above:
/// the rule is held back and the plan says that the key will be dropped.
#[test]
fn revfin_an_issuer_the_tenant_holds_above_a_new_folder_is_not_absent() {
    let plan = plan_for(vec![root("Shared")], vec![]);
    assert!(
        lines(&plan).contains(&"create New/certificates/site".to_string()),
        "setup: {:?}",
        lines(&plan)
    );
    assert!(
        lines(&plan).contains(&RULE.to_string()),
        "the rule waits for a key the tenant will keep: {:#?}\n{:#?}",
        lines(&plan),
        plan.notes
    );
}

/// Control: with the CA on neither side the key will be dropped, and the
/// rule waits.
#[test]
fn revfin_ok_a_rule_of_a_new_folder_waits_when_no_side_holds_the_issuer() {
    let plan = plan_for(vec![], vec![]);
    assert!(
        !lines(&plan).contains(&RULE.to_string()),
        "{:?}",
        lines(&plan)
    );
}

/// Control: a CA the snapshot holds above the new folder, which the plan
/// creates, arrives, and the rule is planned.
#[test]
fn revfin_ok_a_rule_of_a_new_folder_follows_an_issuer_the_plan_creates_above() {
    let plan = plan_for(vec![], vec![root("Shared")]);
    assert!(
        lines(&plan).contains(&"create Shared/certificates/corp-root".to_string()),
        "setup: {:?}",
        lines(&plan)
    );
    assert!(
        lines(&plan).contains(&RULE.to_string()),
        "{:#?}\n{:#?}",
        lines(&plan),
        plan.notes
    );
}

/// Control: the same CA on both sides above the new folder stays, and
/// the rule is planned.
#[test]
fn revfin_ok_a_rule_of_a_new_folder_follows_an_issuer_both_sides_hold_above() {
    let plan = plan_for(vec![root("Shared")], vec![root("Shared")]);
    assert!(
        lines(&plan).contains(&RULE.to_string()),
        "{:#?}\n{:#?}",
        lines(&plan),
        plan.notes
    );
}

/// The plan for a snapshot with the keyless certificate `site` as the
/// own certificate of `Shared`, and a rule that needs its key in
/// `in_folder`; the tenant has no such certificate, and `New` is a folder
/// the plan creates below `Shared`.
fn plan_with_a_keyless_certificate_above(in_folder: &'static str) -> Plan {
    let live = base();
    let mut snap = base();
    snap.folders.push(("New", "Shared"));
    let above = json!({"id": (id(1)), "name": "site", "folder": "Shared", "public_key": PEM});
    snap.files
        .push(("Shared", "certificates", vec![above.clone()]));
    snap.files.push(("New", "certificates", vec![above]));
    let mut needs = rule();
    crate::import::tests::item_26::set(&mut needs, "folder", json!(in_folder));
    snap.files
        .push((in_folder, "decryption-rules", vec![needs]));
    let (tenant, ids) = live.build("tenant:lab", "tsg-lab");
    let (wanted, _) = snap.build("snap", "tsg-src");
    plan(&tenant, &wanted, &ids, &live.tree()).unwrap()
}

/// Control: in the folder that gets the keyless certificate the rule is
/// held back.
#[test]
fn revfin_ok_a_rule_waits_for_the_key_of_a_certificate_the_plan_creates_in_its_folder() {
    let plan = plan_with_a_keyless_certificate_above("Shared");
    assert!(
        lines(&plan).contains(&"create Shared/certificates/site".to_string()),
        "setup: {:?}",
        lines(&plan)
    );
    let rule = "create Shared/decryption-rules/inbound".to_string();
    assert!(!lines(&plan).contains(&rule), "{:?}", lines(&plan));
}

/// The same certificate, seen from a new folder below the folder that
/// gets it: the tenant listed the folder above and has no certificate of
/// the name there, so the plan creates it as the snapshot has it, without
/// a key. The check reads "the tenant lists none" as "nothing is known",
/// plans the rule, and the API refuses it in the middle of the apply
/// (seen live for an inbound inspection rule).
#[test]
fn revfin_a_rule_of_a_new_folder_waits_for_a_keyless_certificate_created_above() {
    let plan = plan_with_a_keyless_certificate_above("New");
    assert!(
        lines(&plan).contains(&"create Shared/certificates/site".to_string()),
        "setup: {:?}",
        lines(&plan)
    );
    assert!(
        !lines(&plan).contains(&RULE.to_string()),
        "the certificate of Shared is created without a key, and the rule of the new \
         folder below it is planned: {:#?}\n{:#?}",
        lines(&plan),
        plan.notes
    );
}

/// Mutant killer: a copy from an existing folder above a new folder,
/// which the tenant holds there without its key, is not keyless for the
/// new folder when a file gave its key in this run.
#[test]
fn revfin_ok_a_key_from_a_file_counts_for_a_copy_from_above_in_a_new_folder() {
    let keyless = json!({"id": (id(1)), "name": "site", "folder": "Shared", "public_key": PEM,
        "private_key": null});
    let above = json!({"id": (id(1)), "name": "site", "folder": "Shared", "public_key": PEM});
    let plan_with = |from_file: bool| {
        let mut live = base();
        live.files
            .push(("Shared", "certificates", vec![keyless.clone()]));
        let mut snap = base();
        snap.folders.push(("New", "Shared"));
        snap.files
            .push(("Shared", "certificates", vec![above.clone()]));
        snap.files
            .push(("New", "certificates", vec![above.clone()]));
        snap.files.push(("New", "decryption-rules", vec![rule()]));
        let (tenant, ids) = live.build("tenant:lab", "tsg-lab");
        let (wanted, _) = snap.build("snap", "tsg-src");
        let given = diff::MissingSecrets::default();
        if from_file {
            given.key_from_file("Shared", "site");
        }
        let wanted = wanted.with_missing_secrets(std::sync::Arc::new(given));
        plan(&tenant, &wanted, &ids, &live.tree()).unwrap()
    };
    let plan = plan_with(true);
    assert!(
        lines(&plan).contains(&RULE.to_string()),
        "{:#?}\n{:#?}",
        lines(&plan),
        plan.notes
    );
    let plan = plan_with(false);
    assert!(
        !lines(&plan).contains(&RULE.to_string()),
        "{:#?}",
        lines(&plan)
    );
}

/// The case the review named and did not test: the keyless certificate
/// comes from a snippet that the plan creates and attaches to the new
/// folder. It arrives as the snapshot has it, without a key, so the rule
/// of the new folder waits for it.
#[test]
fn a_rule_of_a_new_folder_waits_for_a_keyless_certificate_of_a_snippet_the_plan_creates() {
    let live = base();
    let mut snap = base();
    snap.folders.push(("New", "Shared"));
    let mut definitions = snap.definitions.take().unwrap();
    definitions.push(custom(52, "fresh"));
    snap.definitions = Some(definitions);
    snap.attached.push(("New", vec!["fresh"]));
    let own = json!({"id": (id(1)), "name": "site", "snippet": "fresh", "public_key": PEM});
    let copy = json!({"id": (id(1)), "name": "site", "folder": "New", "snippet": "fresh",
        "public_key": PEM});
    snap.snippets = vec![("fresh", vec![("certificates", vec![own])])];
    snap.files.push(("New", "certificates", vec![copy]));
    snap.files.push(("New", "decryption-rules", vec![rule()]));
    let (tenant, ids) = live.build("tenant:lab", "tsg-lab");
    let (wanted, _) = snap.build("snap", "tsg-src");
    let plan = plan(&tenant, &wanted, &ids, &live.tree()).unwrap();
    assert!(
        lines(&plan).contains(&"create snippet fresh/certificates/site".to_string()),
        "setup: {:#?}\n{:#?}",
        lines(&plan),
        plan.notes
    );
    assert!(
        !lines(&plan).contains(&RULE.to_string()),
        "{:#?}\n{:#?}",
        lines(&plan),
        plan.notes
    );
}
