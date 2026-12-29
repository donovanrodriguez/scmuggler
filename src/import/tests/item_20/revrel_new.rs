//! Review of the fixes of 2026-12-29: what needs the private key of a
//! certificate, in folders the plan creates. Tests named `revrel_ok_*`
//! are controls and mutation killers.

use super::*;

const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
fn rule(folder: &str) -> Value {
    json!({"id": (id(3)), "name": "inbound", "folder": folder, "action": "decrypt",
        "type": {"ssl_inbound_inspection": {"certificates": ["site"]}}})
}

fn site(folder: &str, more: Value) -> Value {
    let cert = json!({"id": (id(1)), "name": "site", "folder": folder, "public_key": PEM});
    crate::import::tests::with(cert, more)
}

/// The plan for a tenant without the folders `New` and `Deep` (below
/// `New`) and a snapshot with `site` as the own certificate of `New` and
/// the rule that needs its key in `in_folder`.
fn plan_for(cert: Value, in_folder: &'static str) -> Plan {
    let live = base();
    let mut snap = base();
    snap.folders.push(("New", "Shared"));
    snap.folders.push(("Deep", "New"));
    snap.files.push(("New", "certificates", vec![cert.clone()]));
    snap.files.push(("Deep", "certificates", vec![cert]));
    snap.files
        .push((in_folder, "decryption-rules", vec![rule(in_folder)]));
    let (tenant, ids) = live.build("tenant:lab", "tsg-lab");
    let (wanted, _) = snap.build("snap", "tsg-src");
    plan(&tenant, &wanted, &ids, &live.tree()).unwrap()
}

/// Control: in the folder that defines the keyless certificate the rule
/// is held back.
#[test]
fn revrel_ok_a_rule_of_a_new_folder_waits_for_the_key_of_its_own_certificate() {
    let plan = plan_for(site("New", json!({})), "New");
    let rule = "create New/decryption-rules/inbound".to_string();
    assert!(!lines(&plan).contains(&rule), "{:?}", lines(&plan));
}

/// The same certificate, seen from a second new folder below the first:
/// the plan creates it without a key, so the rule there must wait too.
#[test]
fn revrel_a_rule_below_a_new_folder_waits_for_the_key_of_the_certificate_above() {
    let plan = plan_for(site("New", json!({})), "Deep");
    let rule = "create Deep/decryption-rules/inbound".to_string();
    assert!(
        !lines(&plan).contains(&rule),
        "the certificate of New is created without a key: {:#?}\n{:#?}",
        lines(&plan),
        plan.notes
    );
}

fn hip_rule(n: u32, name: &str, profile: &str) -> Value {
    let mut r = snippet_rule(n, name);
    let fields = r.as_object_mut().unwrap();
    fields.insert("source_hip".to_string(), json!([profile]));
    r
}

const NOWHERE: &str = "no object of that name is in the snapshot or in the tenant";

/// The plan for a snippet attached to the sibling folders `Shared` and
/// `Side`, with a rule that names the HIP profile `corp`, which the
/// folders named in `holders` hold as their own on both sides.
fn plan_with_profile_in(holders: &[&'static str]) -> Plan {
    let mut live = base();
    live.folders.push(("Side", "All"));
    live.attached = vec![("Shared", vec!["mine"]), ("Side", vec!["mine"])];
    for (n, folder) in holders.iter().enumerate() {
        let profile = json!({"id": (id(70 + n as u32)), "name": "corp", "folder": (*folder),
            "match": "x"});
        live.files.push((folder, "hip-profiles", vec![profile]));
    }
    live.snippets = vec![("mine", vec![])];
    let mut snap = live.clone();
    snap.snippets = vec![(
        "mine",
        vec![("security-rules", vec![hip_rule(1, "r", "corp")])],
    )];
    planned(&live, &snap)
}

/// Mutation killer, which pins the rule as it is: one folder that lists
/// the snippet and holds the name is enough, also when another folder the
/// snippet is attached to does not hold it. No tenant was asked whether a
/// snippet rule may name an object of a folder at all (see the report).
#[test]
fn revrel_ok_a_name_one_of_the_folders_of_a_snippet_holds_is_not_nowhere() {
    let create = "create snippet mine/security-rules/r".to_string();
    let plan = plan_with_profile_in(&["Shared"]);
    assert!(lines(&plan).contains(&create), "{:#?}", plan.notes);
    assert!(!plan.notes.iter().any(|n| n.contains(NOWHERE)));
    let plan = plan_with_profile_in(&["Shared", "Side"]);
    assert!(lines(&plan).contains(&create), "{:#?}", plan.notes);
    // A profile that no folder of the snippet holds is nowhere.
    let plan = plan_with_profile_in(&[]);
    assert!(!lines(&plan).contains(&create), "{:#?}", lines(&plan));
}
