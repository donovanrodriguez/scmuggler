//! Second review of the folder planner (roadmap items 47 to 80): tests
//! named `rev2f_*` fail on the code as it is, `rev2f_ok_*` are controls.
use super::*;

const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
const KEY: &str =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\nBBBB\n-----END ENCRYPTED PRIVATE KEY-----";

fn cert(n: u32, folder: &str) -> Value {
    json!({"id": (id(n)), "name": "site", "folder": folder, "public_key": PEM})
}

fn keyless(n: u32, folder: &str) -> Value {
    with(cert(n, folder), json!({"private_key": null}))
}

fn keyed(n: u32, folder: &str) -> Value {
    with(
        cert(n, folder),
        json!({"private_key": KEY, "passphrase": "scmk1-0123456789abcdef01234567"}),
    )
}

fn tls_profile(n: u32, folder: &str) -> Value {
    json!({"id": (id(n)), "name": "prof", "folder": folder, "certificate": "site",
           "protocol_settings": {"min_version": "tls1-0", "max_version": "tls1-2"}})
}

fn kept_snap(folders: &[&str], filter: &[&str], files: Files) -> Snapshot {
    let mut kept = manifest("tsg-src", folders);
    kept.secrets_kept = true;
    kept.filter = filter.iter().map(|f| f.to_string()).collect();
    side_with("snap", kept, files).0.secrets_as(true)
}

/// No delete of a rule of the name without a create of it right behind.
fn no_lone_delete(plan: &Plan, name: &str) {
    let ops = brief(plan);
    for (i, op) in ops.iter().enumerate() {
        if op.starts_with("delete ") && op.ends_with(&format!("/{name}")) {
            let next = ops.get(i + 1).map(String::as_str).unwrap_or("");
            assert!(
                next.starts_with("create ") && next.ends_with(&format!("/{name}")),
                "a delete without its create: {ops:#?}\n{:#?}",
                plan.notes
            );
        }
    }
}

/// Control: with the certificate in scope and keyless on both sides, the
/// profile that needs the key is held back.
#[test]
fn rev2f_ok_a_profile_on_a_keyless_certificate_is_held_back() {
    let folders = ["All", "Branch"];
    let (tenant, ids) = live(
        &folders,
        vec![("Branch", "certificates", vec![keyless(1, "Branch")])],
    );
    let wanted = kept_snap(
        &folders,
        &[],
        vec![
            ("Branch", "certificates", vec![cert(1, "Branch")]),
            (
                "Branch",
                "tls-service-profiles",
                vec![tls_profile(2, "Branch")],
            ),
        ],
    );
    let plan = planned(&(tenant.secrets_as(true), ids), &wanted);
    assert!(
        !brief(&plan).iter().any(|o| o.contains("prof")),
        "{:#?}\n{:#?}",
        brief(&plan),
        plan.notes
    );
}

/// Control: in a full import the snapshot's key is written with the
/// certificate, before the profile that needs it.
#[test]
fn rev2f_ok_a_key_the_plan_writes_counts() {
    let folders = ["All", "Branch"];
    let (tenant, ids) = live(
        &folders,
        vec![("Branch", "certificates", vec![keyless(1, "Branch")])],
    );
    let wanted = kept_snap(
        &folders,
        &[],
        vec![
            ("Branch", "certificates", vec![keyed(1, "Branch")]),
            (
                "Branch",
                "tls-service-profiles",
                vec![tls_profile(2, "Branch")],
            ),
        ],
    );
    let plan = planned(&(tenant.secrets_as(true), ids), &wanted);
    assert_eq!(
        brief(&plan),
        [
            "update Branch/certificates/site",
            "create Branch/tls-service-profiles/prof"
        ],
        "{:#?}",
        plan.notes
    );
}

/// `--collection tls-service-profiles`: the snapshot's certificate has its
/// key, the tenant's has none, and the certificate is not written by this
/// import. The profile that needs the key must not be planned.
#[test]
fn rev2f_a_key_the_plan_does_not_write_does_not_count_for_a_limited_import() {
    let folders = ["All", "Branch"];
    let (tenant, ids) = live(
        &folders,
        vec![("Branch", "certificates", vec![keyless(1, "Branch")])],
    );
    let tenant = tenant.secrets_as(true);
    let wanted = kept_snap(
        &folders,
        &[],
        vec![
            ("Branch", "certificates", vec![keyed(1, "Branch")]),
            (
                "Branch",
                "tls-service-profiles",
                vec![tls_profile(2, "Branch")],
            ),
        ],
    );
    let only = collection_named("tls-service-profiles").1;
    let plan = plan_in(&tenant, &wanted, &ids, &chain(&tenant), Some(&[only])).unwrap();
    let ops = brief(&plan);
    assert!(
        !ops.iter().any(|o| o.contains("certificates/site")),
        "the certificate is out of scope: {ops:#?}"
    );
    assert!(
        !ops.iter().any(|o| o.contains("prof")),
        "the profile needs a key the tenant will not have: {ops:#?}\n{:#?}",
        plan.notes
    );
}

/// A snapshot limited to `Branch` lists the copy of a certificate of `All`
/// with its key. The tenant's certificate in `All` has none and is not
/// written (the folder is not covered). The profile in `Branch` that needs
/// the key must not be planned.
#[test]
fn rev2f_a_key_of_a_certificate_in_a_folder_the_import_does_not_cover_does_not_count() {
    let (tenant, ids) = live(
        &["All", "Branch"],
        vec![
            ("All", "certificates", vec![keyless(1, "All")]),
            ("Branch", "certificates", vec![keyless(1, "All")]),
        ],
    );
    let tenant = tenant.secrets_as(true);
    let wanted = kept_snap(
        &["Branch"],
        &["Branch"],
        vec![
            ("Branch", "certificates", vec![keyed(1, "All")]),
            (
                "Branch",
                "tls-service-profiles",
                vec![tls_profile(2, "Branch")],
            ),
        ],
    );
    let plan = planned(&(tenant, ids), &wanted);
    let ops = brief(&plan);
    assert!(
        !ops.iter().any(|o| o.contains("certificates/site")),
        "the certificate of All is not written: {ops:#?}"
    );
    assert!(
        !ops.iter().any(|o| o.contains("prof")),
        "the profile needs a key the tenant will not have: {ops:#?}\n{:#?}",
        plan.notes
    );
}

/// A placeholder under `private_key` is no key: the profile that needs
/// the key of the tenant's keyless certificate is held back.
#[test]
fn rev2f_a_placeholder_in_the_place_of_a_key_is_no_key() {
    let folders = ["All", "Branch"];
    let (tenant, ids) = live(
        &folders,
        vec![("Branch", "certificates", vec![keyless(1, "Branch")])],
    );
    let hidden = with(
        cert(1, "Branch"),
        json!({"private_key": (crate::snapshot::SECRET_PLACEHOLDER)}),
    );
    let wanted = kept_snap(
        &folders,
        &[],
        vec![
            ("Branch", "certificates", vec![hidden]),
            (
                "Branch",
                "tls-service-profiles",
                vec![tls_profile(2, "Branch")],
            ),
        ],
    );
    let plan = planned(&(tenant.secrets_as(true), ids), &wanted);
    assert!(
        !brief(&plan).iter().any(|o| o.contains("prof")),
        "{:#?}\n{:#?}",
        brief(&plan),
        plan.notes
    );
}

/// The note of a rulebase change that `--collection` keeps out names the
/// rulebase that is left out.
#[test]
fn rev2f_a_rule_in_a_rulebase_left_out_gets_the_true_reason() {
    let moved = rule(1, "moved", "Shared");
    let (tenant, ids) = live(
        &["Shared"],
        vec![("Shared", "security-rules", vec![moved.clone()])],
    );
    let wanted = snap(
        &["Shared"],
        vec![("Shared", "security-rules-post", vec![moved])],
    );
    let pre = collection_named("security-rules").1;
    let plan = plan_in(&tenant, &wanted, &ids, &chain(&tenant), Some(&[pre])).unwrap();
    assert!(brief(&plan).is_empty(), "{:#?}", brief(&plan));
    assert!(
        plan.notes.iter().any(|n| n.contains(
            "this import leaves security-rules-post out (--collection), so the rule would \
             not be created there"
        )),
        "{:#?}",
        plan.notes
    );
}

/// A rule that changes its rulebase, written into the snapshot by hand
/// without a `folder` (which counts as the listed folder), and without
/// content: the tenant's rule must stay.
#[test]
fn rev2f_a_rulebase_change_to_a_stub_without_a_folder_field_keeps_the_rule() {
    let stub = json!({"id": (id(9)), "name": "deny-all"});
    let tenant = live(
        &["Shared"],
        vec![(
            "Shared",
            "security-rules",
            vec![rule(1, "deny-all", "Shared")],
        )],
    );
    let wanted = snap(
        &["Shared"],
        vec![("Shared", "security-rules-post", vec![stub])],
    );
    let plan = planned(&tenant, &wanted);
    no_lone_delete(&plan, "deny-all");
}

/// Control for the above: with the `folder` field the rule stays.
#[test]
fn rev2f_ok_a_rulebase_change_to_a_stub_with_a_folder_field_keeps_the_rule() {
    let stub = json!({"id": (id(9)), "name": "deny-all", "folder": "Shared"});
    let tenant = live(
        &["Shared"],
        vec![(
            "Shared",
            "security-rules",
            vec![rule(1, "deny-all", "Shared")],
        )],
    );
    let wanted = snap(
        &["Shared"],
        vec![("Shared", "security-rules-post", vec![stub])],
    );
    let plan = planned(&tenant, &wanted);
    no_lone_delete(&plan, "deny-all");
}

fn nat(n: u32, name: &str, source: &str) -> Value {
    json!({"id": (id(n)), "name": name, "folder": "Shared", "service": "any",
           "from": ["any"], "to": ["z"], "source": [source], "destination": ["any"]})
}

/// Control: a rule of a rulebase without a move request that would be
/// deleted and created again for its place, and whose changed content names
/// an object the plan does not write, stays as it is: no operation, and the
/// order is noted.
#[test]
fn rev2f_ok_a_rule_that_cannot_be_created_again_is_not_deleted_for_its_place() {
    let theirs = json!({"id": (id(7)), "name": "theirs", "folder": "Shared",
                        "snippet": "s", "fqdn": "a.example"});
    let tenant = live(
        &["Shared"],
        vec![(
            "Shared",
            "nat-rules",
            vec![nat(1, "a", "any"), nat(2, "b", "any"), nat(3, "c", "any")],
        )],
    );
    let wanted = snap(
        &["Shared"],
        vec![
            ("Shared", "addresses", vec![theirs]),
            (
                "Shared",
                "nat-rules",
                vec![
                    nat(1, "a", "any"),
                    nat(3, "c", "any"),
                    nat(2, "b", "theirs"),
                ],
            ),
        ],
    );
    let plan = planned(&tenant, &wanted);
    assert_eq!(brief(&plan), Vec::<String>::new(), "{:#?}", plan.notes);
    assert!(
        plan.notes
            .iter()
            .any(|n| n.starts_with("Shared/nat-rules: the order of the rules differs")),
        "{:#?}",
        plan.notes
    );
    assert!(
        plan.notes.iter().any(
            |n| n.starts_with("Shared/nat-rules/b: its `source` names `theirs`")
                && n.ends_with("so this update is not planned either")
        ),
        "{:#?}",
        plan.notes
    );
}

/// Control: a reorder by deleting and creating again next to a rule that
/// changes its rulebase: every delete is followed at once by its create.
#[test]
fn rev2f_ok_a_reorder_next_to_a_rulebase_change_pairs_every_delete() {
    let tenant = live(
        &["Shared"],
        vec![(
            "Shared",
            "nat-rules",
            vec![
                nat(1, "a", "any"),
                nat(2, "b", "any"),
                nat(3, "c", "any"),
                nat(4, "d", "any"),
            ],
        )],
    );
    let wanted = snap(
        &["Shared"],
        vec![
            (
                "Shared",
                "nat-rules",
                vec![nat(4, "d", "any"), nat(1, "a", "any"), nat(3, "c", "any")],
            ),
            ("Shared", "nat-rules-post", vec![nat(2, "b", "any")]),
        ],
    );
    let plan = planned(&tenant, &wanted);
    for name in ["a", "b", "c", "d"] {
        no_lone_delete(&plan, name);
    }
    assert_eq!(
        brief(&plan),
        [
            "delete Shared/nat-rules/a",
            "create Shared/nat-rules/a",
            "delete Shared/nat-rules/c",
            "create Shared/nat-rules/c",
            "delete Shared/nat-rules/b",
            "create Shared/nat-rules-post/b",
        ]
    );
}

/// `--collection security-rules`: the snapshot holds the rule, whole, in
/// the post rulebase, which the import leaves out. Whatever the plan does
/// with the tenant's rule in the pre rulebase, it must not tell the user
/// that the snapshot's rule holds no content or cannot be carried by a
/// request: the rule is fine, and only `--collection` keeps it out.
#[test]
fn rev2f_a_rule_in_a_rulebase_left_out_is_not_called_a_rule_without_content() {
    let moved = rule(1, "moved", "Shared");
    let (tenant, ids) = live(
        &["Shared"],
        vec![("Shared", "security-rules", vec![moved.clone()])],
    );
    let wanted = snap(
        &["Shared"],
        vec![("Shared", "security-rules-post", vec![moved])],
    );
    let pre = collection_named("security-rules").1;
    let plan = plan_in(&tenant, &wanted, &ids, &chain(&tenant), Some(&[pre])).unwrap();
    no_lone_delete(&plan, "moved");
    assert!(
        !plan
            .notes
            .iter()
            .any(|n| n.contains("it holds no content") || n.contains("cannot be created as it is")),
        "{:#?}",
        plan.notes
    );
}

const STORED: &str =
    "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
const STORED_B: &str =
    "-AQ==CCCCCCCCCCCCCCCCCCCCCCCCCCC=DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=";

fn ldap(n: u32, base: &str, secret: &str) -> Value {
    json!({"id": (id(n)), "name": "dir", "folder": "Shared", "base": base,
           "bind_password": secret})
}

/// The plan for a tenant that holds the LDAP profile `dir` with a secret
/// of its own, and a snapshot of another tenant that holds it with another
/// base, with the values of the file of missing secrets.
fn ldap_plan(values: &[(&str, &str)]) -> Plan {
    ldap_plan_over(ldap(1, "dc=old", STORED_B), values)
}

/// As `ldap_plan`, over the object the tenant holds.
fn ldap_plan_over(theirs: Value, values: &[(&str, &str)]) -> Plan {
    let mut m = manifest("tsg-lab", &["Shared"]);
    m.secrets_kept = true;
    let (tenant, ids) = side_with(
        "tenant:lab",
        m,
        vec![("Shared", "ldap-server-profiles", vec![theirs])],
    );
    let tenant = tenant
        .secrets_as(true)
        .with_missing_secrets(std::sync::Arc::new(diff::MissingSecrets {
            foreign: true,
            ..Default::default()
        }));
    let mut kept = manifest("tsg-src", &["Shared"]);
    kept.secrets_kept = true;
    let given = std::sync::Arc::new(diff::MissingSecrets {
        values: values
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        foreign: true,
        records: true,
        ..Default::default()
    });
    let wanted = side_with(
        "snap",
        kept,
        vec![(
            "Shared",
            "ldap-server-profiles",
            vec![ldap(1, "dc=new", STORED)],
        )],
    )
    .0
    .secrets_as(true)
    .with_missing_secrets(given);
    planned(&(tenant, ids), &wanted)
}

/// Between two tenants the user gave the secret of a changed object in
/// `missing-secrets.yaml`, so the update carries every secret the object
/// has. It must be planned (as a tenant-level update is since item 67),
/// and no note may say that the snapshot's object holds no secret.
#[test]
fn rev2f_an_update_whose_secret_comes_from_the_file_is_planned() {
    let plan = ldap_plan(&[(
        "Shared/ldap-server-profiles/dir/bind_password",
        "hunter2hunter2",
    )]);
    let text = render(&plan);
    assert!(!text.contains("hunter2"), "{text}");
    assert!(
        !plan
            .notes
            .iter()
            .any(|n| n.contains("the snapshot's does not")),
        "{:#?}",
        plan.notes
    );
    assert_eq!(
        brief(&plan),
        ["update Shared/ldap-server-profiles/dir"],
        "{:#?}",
        plan.notes
    );
}

/// Control: without a value in the file the update is not planned.
#[test]
fn rev2f_ok_an_update_without_its_secret_is_not_planned() {
    let plan = ldap_plan(&[]);
    assert_eq!(brief(&plan), Vec::<String>::new());
    assert_eq!(plan.notes.len(), 1, "{:#?}", plan.notes);
}

/// Seen live on 2026-12-29: after an apply that sent a secret of the file,
/// the next run planned the same update again, because the tenant's
/// hidden secret never equals the text of the file. Where nothing else a
/// write sends differs, no update is planned.
#[test]
fn a_secret_from_the_file_alone_plans_no_update() {
    let theirs = json!({"id": (id(1)), "name": "dir", "folder": "Shared", "base": "dc=new",
                        "bind_password": STORED_B, "override": true});
    let plan = ldap_plan_over(
        theirs,
        &[(
            "Shared/ldap-server-profiles/dir/bind_password",
            "hunter2hunter2",
        )],
    );
    assert_eq!(brief(&plan), Vec::<String>::new(), "{:#?}", plan.notes);
    assert!(
        plan.notes
            .iter()
            .any(|n| n.contains("whether the secret changed cannot be seen")),
        "{:#?}",
        plan.notes
    );
    assert!(!render(&plan).contains("hunter2"));
}
