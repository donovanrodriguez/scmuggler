//! Second review of the folder planner (roadmap items 47 to 80), for the
//! cases that need folder and snippet definitions: tests named `rev2f_*`
//! fail on the code as it is, `rev2f_ok_*` are controls.
use super::*;

fn hip(n: u32, name: &str) -> Value {
    json!({"id": (id(n)), "name": name, "folder": "All", "match": "x"})
}

fn hip_rule(n: u32, name: &str, profile: &str) -> Value {
    let mut r = snippet_rule(n, name);
    let fields = r.as_object_mut().unwrap();
    fields.insert("source_hip".to_string(), json!([profile]));
    r
}

const NOWHERE: &str = "no object of that name is in the snapshot or in the tenant";

/// A rule of a custom snippet names a HIP profile that both sides hold in
/// the folder `All`, to which the snippet is attached. The check of item 69
/// looks only at the snippet's own listing, so it says that no object of
/// that name is in the snapshot or in the tenant, which is false, and
/// holds the rule back. The tenant here even holds the rule already with
/// that profile, and only its description changes.
#[test]
fn rev2f_a_hip_profile_a_folder_holds_is_not_called_nowhere_for_a_snippet_rule() {
    let mut live = base();
    live.files = vec![("All", "hip-profiles", vec![hip(7, "corp")])];
    live.snippets = vec![(
        "mine",
        vec![("security-rules", vec![hip_rule(1, "r", "corp")])],
    )];
    let mut snap = live.clone();
    let mut changed = hip_rule(1, "r", "corp");
    let fields = changed.as_object_mut().unwrap();
    fields.insert("description".to_string(), json!("new"));
    snap.snippets = vec![(
        "mine",
        vec![("security-rules", vec![changed, hip_rule(2, "s", "corp")])],
    )];
    let plan = planned(&live, &snap);
    assert!(
        !plan.notes.iter().any(|n| n.contains(NOWHERE)),
        "{:#?}",
        plan.notes
    );
}

/// Control: a name that nobody holds anywhere is still held back.
#[test]
fn rev2f_ok_a_hip_profile_nobody_holds_holds_a_snippet_rule_back() {
    let mut live = base();
    live.files = vec![("All", "hip-profiles", vec![hip(7, "corp")])];
    live.snippets = vec![("mine", vec![])];
    let mut snap = live.clone();
    snap.snippets = vec![(
        "mine",
        vec![("security-rules", vec![hip_rule(1, "r", "gone")])],
    )];
    let plan = planned(&live, &snap);
    assert!(lines(&plan).is_empty(), "{:#?}", lines(&plan));
    assert!(
        plan.notes.iter().any(|n| n.contains(NOWHERE)),
        "{:#?}",
        plan.notes
    );
}

fn bare_cert(n: u32, folder: &str) -> Value {
    json!({"id": (id(n)), "name": "site", "folder": folder,
           "public_key": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"})
}

fn tls(n: u32, folder: &str) -> Value {
    json!({"id": (id(n)), "name": "prof", "folder": folder, "certificate": "site",
           "protocol_settings": {"min_version": "tls1-0", "max_version": "tls1-2"}})
}

/// A folder the plan creates gets a certificate without its private key
/// (the snapshot holds none) and a TLS service profile that uses it. The
/// API refuses that profile (seen live, item 69), which stops an apply in
/// the middle. In a folder the tenant has the profile is held back; in a
/// new folder the check gives up because the tenant lists nothing there.
#[test]
fn rev2f_what_needs_the_key_of_a_keyless_certificate_is_held_back_in_a_new_folder() {
    let live = base();
    let mut snap = base();
    snap.folders.push(("Fresh", "Shared"));
    snap.files = vec![
        ("Fresh", "certificates", vec![bare_cert(1, "Fresh")]),
        ("Fresh", "tls-service-profiles", vec![tls(2, "Fresh")]),
    ];
    let plan = planned(&live, &snap);
    let ops = lines(&plan);
    assert!(
        ops.contains(&"create Fresh/certificates/site".to_string()),
        "{ops:#?}"
    );
    assert!(
        !ops.iter().any(|o| o.contains("tls-service-profiles/prof")),
        "the profile needs a key the new certificate will not have: {ops:#?}\n{:#?}",
        plan.notes
    );
}

/// Control: the same in a folder the tenant has.
#[test]
fn rev2f_ok_what_needs_the_key_of_a_keyless_certificate_is_held_back_in_a_folder_of_the_tenant() {
    let live = base();
    let mut snap = base();
    snap.files = vec![
        ("Shared", "certificates", vec![bare_cert(1, "Shared")]),
        ("Shared", "tls-service-profiles", vec![tls(2, "Shared")]),
    ];
    let plan = planned(&live, &snap);
    assert_eq!(lines(&plan), ["create Shared/certificates/site"]);
    assert!(
        plan.notes.iter().any(|n| n
            .starts_with("Shared/tls-service-profiles/prof: its `certificate` names")
            && n.contains("without its private key")),
        "{:#?}",
        plan.notes
    );
}

/// The same in a snippet the plan creates.
#[test]
fn rev2f_what_needs_the_key_of_a_keyless_certificate_is_held_back_in_a_new_snippet() {
    let live = base();
    let mut snap = base();
    let definitions = snap.definitions.as_mut().unwrap();
    definitions.push(custom(52, "fresh"));
    snap.snippets = vec![(
        "fresh",
        vec![
            ("certificates", vec![in_snippet(bare_cert(1, "x"), "fresh")]),
            (
                "tls-service-profiles",
                vec![in_snippet(tls(2, "x"), "fresh")],
            ),
        ],
    )];
    let plan = planned(&live, &snap);
    let ops = lines(&plan);
    assert!(
        ops.contains(&"create snippet fresh/certificates/site".to_string()),
        "{ops:#?}"
    );
    assert!(
        !ops.iter().any(|o| o.contains("tls-service-profiles/prof")),
        "the profile needs a key the new certificate will not have: {ops:#?}\n{:#?}",
        plan.notes
    );
}
