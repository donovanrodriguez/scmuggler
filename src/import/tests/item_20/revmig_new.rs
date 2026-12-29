//! Review of the migration fixes of 2026-12-29: what needs the private
//! key of a certificate in a folder the plan creates.

use super::*;

const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";

fn rule() -> Value {
    json!({"id": (id(3)), "name": "inbound", "folder": "New", "action": "decrypt",
        "type": {"ssl_inbound_inspection": {"certificates": ["site"]}}})
}

fn site(folder: &str, more: Value) -> Value {
    let cert = json!({"id": (id(1)), "name": "site", "folder": folder, "public_key": PEM});
    crate::import::tests::with(cert, more)
}

/// The plan for a tenant with `theirs` in `Shared` and a snapshot with
/// `ours` in the new folder `New` (and `above` in `Shared`), next to
/// the rule of `New` that needs the key of `site`. With `from_file`, the
/// user gave the key of the new folder's `site` from a file in this run.
fn plan_for(theirs: Vec<Value>, above: Vec<Value>, ours: Vec<Value>, from_file: bool) -> Plan {
    let mut live = base();
    live.files.push(("Shared", "certificates", theirs));
    let mut snap = base();
    snap.folders.push(("New", "Shared"));
    snap.files.push(("Shared", "certificates", above));
    snap.files.push(("New", "certificates", ours));
    snap.files.push(("New", "decryption-rules", vec![rule()]));
    let (tenant, ids) = live.build("tenant:lab", "tsg-lab");
    let (wanted, _) = snap.build("snap", "tsg-src");
    let given = diff::MissingSecrets::default();
    if from_file {
        given.key_from_file("New", "site");
    }
    let wanted = wanted.with_missing_secrets(std::sync::Arc::new(given));
    plan(&tenant, &wanted, &ids, &live.tree()).unwrap()
}

fn held(plan: &Plan) -> bool {
    plan.notes.iter().any(|n| {
        n.starts_with("New/decryption-rules/inbound: ") && n.contains("without its private key")
    })
}

const RULE: &str = "create New/decryption-rules/inbound";

/// The folder's own certificate gets its key from a file in this run:
/// the rule is planned.
#[test]
fn revmig_ok_a_rule_of_a_new_folder_is_planned_when_its_certificate_has_its_key() {
    let plan = plan_for(vec![], vec![], vec![site("New", json!({}))], true);
    assert!(lines(&plan).contains(&RULE.to_string()), "{:?}", plan.notes);
    assert!(!held(&plan), "{:?}", plan.notes);
}

/// A key from a file is of no use when the tenant will drop it: the CA that
/// issued the folder's own certificate is on neither side.
#[test]
fn revmig_ok_a_rule_of_a_new_folder_waits_when_the_key_will_be_dropped() {
    let more = json!({"subject": "/CN=site", "issuer": "/CN=Nowhere"});
    let plan = plan_for(vec![], vec![], vec![site("New", more)], true);
    assert!(
        !lines(&plan).contains(&RULE.to_string()),
        "{:?}",
        lines(&plan)
    );
    assert!(held(&plan), "{:?}", plan.notes);
}

/// A certificate the new folder only inherits is the tenant's, of which
/// the snapshot's copy says nothing: with a tenant that did not say
/// that it has no key, the rule is planned, as before the change.
#[test]
fn revmig_ok_a_copy_from_above_does_not_hold_a_rule_of_a_new_folder_back() {
    let plan = plan_for(
        vec![site("Shared", json!({}))],
        vec![site("Shared", json!({}))],
        vec![site("Shared", json!({}))],
        false,
    );
    assert!(lines(&plan).contains(&RULE.to_string()), "{:?}", plan.notes);
    assert!(!held(&plan), "{:?}", plan.notes);
}

/// Finding 4. The tenant holds the certificate in the folder above the
/// new one, and its read says that the certificate has no key
/// (`private_key: null`, no CA). In a folder the tenant has, the rule is
/// held back for that. In a folder the plan creates, the check still
/// looks at nothing but the folder's own certificates, so the rule is
/// planned, and the API refuses it in the middle of the apply, which is
/// the stop this change was made for.
#[test]
fn revmig_a_rule_of_a_new_folder_waits_for_a_key_the_tenant_lacks_above() {
    let leaf = json!({"ca": "false"});
    let keyless = json!({"private_key": null, "ca": "false"});
    let plan = plan_for(
        vec![site("Shared", keyless)],
        vec![site("Shared", leaf.clone())],
        vec![site("Shared", leaf)],
        false,
    );
    assert!(
        !lines(&plan).contains(&RULE.to_string()),
        "the rule is planned although the tenant says the certificate has no key: {:?}",
        lines(&plan)
    );
    assert!(held(&plan), "{:?}", plan.notes);
}
