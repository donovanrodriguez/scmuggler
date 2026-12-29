//! Review of the fixes of 2026-12-29 (commits 091a6ae to 16b76dc): tests
//! named `revrel_*` fail on the code as it is, `revrel_ok_*` are controls
//! and mutation killers.
use super::*;

const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
const OTHER: &str = "-----BEGIN CERTIFICATE-----\nCCCC\n-----END CERTIFICATE-----";
const KEY: &str =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\nBBBB\n-----END ENCRYPTED PRIVATE KEY-----";
const PASS: &str = "scmk1-0123456789abcdef01234567";

fn cert(n: u32, folder: &str, pem: &str) -> Value {
    json!({"id": (id(n)), "name": "site", "folder": folder, "public_key": pem})
}

fn keyless(n: u32, folder: &str, pem: &str) -> Value {
    with(cert(n, folder, pem), json!({"private_key": null}))
}

fn keyed(n: u32, folder: &str, pem: &str) -> Value {
    with(
        cert(n, folder, pem),
        json!({"private_key": KEY, "passphrase": PASS}),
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

fn has(plan: &Plan, what: &str) -> bool {
    brief(plan).iter().any(|o| o.contains(what))
}

/// A key the snapshot holds counts only when the plan writes the
/// certificate. The scope alone does not say that: the snapshot's
/// certificate holds its key without the passphrase, so no request can
/// carry it and its update is not planned. The tenant keeps its keyless
/// certificate, and the profile that needs the key must not be planned.
#[test]
fn revrel_a_key_of_a_certificate_whose_update_is_left_out_does_not_count() {
    let folders = ["All", "Branch"];
    let (tenant, ids) = live(
        &folders,
        vec![("Branch", "certificates", vec![keyless(1, "Branch", PEM)])],
    );
    let bare = with(cert(1, "Branch", OTHER), json!({"private_key": KEY}));
    let wanted = kept_snap(
        &folders,
        &[],
        vec![
            ("Branch", "certificates", vec![bare]),
            (
                "Branch",
                "tls-service-profiles",
                vec![tls_profile(2, "Branch")],
            ),
        ],
    );
    let plan = planned(&(tenant.secrets_as(true), ids), &wanted);
    assert!(
        !has(&plan, "certificates/site"),
        "setup: the certificate cannot be written: {:#?}",
        brief(&plan)
    );
    assert!(
        !has(&plan, "prof"),
        "the profile needs a key the tenant will not have: {:#?}\n{:#?}",
        brief(&plan),
        plan.notes
    );
}

/// The same for a converted snapshot, whose import never replaces what
/// the tenant has: the tenant's keyless certificate stays, so the
/// converted key never arrives.
#[test]
fn revrel_ok_a_converted_key_does_not_count_for_a_certificate_the_tenant_keeps() {
    let folders = ["All", "Branch"];
    let (tenant, ids) = live(
        &folders,
        vec![("Branch", "certificates", vec![keyless(1, "Branch", PEM)])],
    );
    let mut converted = manifest("panorama", &folders);
    converted.converted_from = Some("panorama".to_string());
    let files = vec![
        ("Branch", "certificates", vec![keyed(1, "Branch", OTHER)]),
        (
            "Branch",
            "tls-service-profiles",
            vec![tls_profile(2, "Branch")],
        ),
    ];
    let wanted = side_with("converted", converted, files).0;
    let plan = planned(&(tenant.secrets_as(true), ids), &wanted);
    assert!(
        !has(&plan, "certificates/site"),
        "setup: a converted import replaces nothing: {:#?}",
        brief(&plan)
    );
    assert!(
        !has(&plan, "prof"),
        "the profile needs a key the tenant will not have: {:#?}\n{:#?}",
        brief(&plan),
        plan.notes
    );
}

fn ca(n: u32, folder: &str) -> Value {
    json!({"id": (id(n)), "name": "root", "folder": folder, "public_key": OTHER,
           "ca": "true", "subject": "/CN=root", "issuer": "/CN=root"})
}

fn leaf(n: u32, folder: &str) -> Value {
    with(
        keyed(n, folder, PEM),
        json!({"ca": "false", "subject": "/CN=leaf", "issuer": "/CN=root"}),
    )
}

/// A snapshot limited to `Branch` lists the copy of the issuing CA of
/// `All`. The tenant has no such CA, and the import does not write `All`,
/// so the CA never arrives and the API drops the key of the leaf (seen
/// live). The profile that needs that key must not be planned.
#[test]
fn revrel_an_issuer_in_a_folder_the_import_does_not_write_does_not_arrive() {
    let (tenant, ids) = live(&["All", "Branch"], Vec::new());
    let wanted = kept_snap(
        &["Branch"],
        &["Branch"],
        vec![
            (
                "Branch",
                "certificates",
                vec![ca(1, "All"), leaf(2, "Branch")],
            ),
            (
                "Branch",
                "tls-service-profiles",
                vec![tls_profile(3, "Branch")],
            ),
        ],
    );
    let plan = planned(&(tenant.secrets_as(true), ids), &wanted);
    assert!(
        !has(&plan, "certificates/root"),
        "setup: the CA of All is not written: {:#?}",
        brief(&plan)
    );
    assert!(
        !has(&plan, "prof"),
        "the leaf loses its key without its issuer: {:#?}\n{:#?}",
        brief(&plan),
        plan.notes
    );
}

/// Control: with the CA in the tenant's `All` the leaf keeps its key and
/// the profile is planned.
#[test]
fn revrel_ok_an_issuer_the_tenant_holds_above_counts() {
    let (tenant, ids) = live(
        &["All", "Branch"],
        vec![
            ("All", "certificates", vec![ca(1, "All")]),
            ("Branch", "certificates", vec![ca(1, "All")]),
        ],
    );
    let wanted = kept_snap(
        &["Branch"],
        &["Branch"],
        vec![
            (
                "Branch",
                "certificates",
                vec![ca(1, "All"), leaf(2, "Branch")],
            ),
            (
                "Branch",
                "tls-service-profiles",
                vec![tls_profile(3, "Branch")],
            ),
        ],
    );
    let plan = planned(&(tenant.secrets_as(true), ids), &wanted);
    assert!(
        has(&plan, "create Branch/tls-service-profiles/prof"),
        "{:#?}\n{:#?}",
        brief(&plan),
        plan.notes
    );
}

/// Control: `--collection tls-service-profiles` with a certificate that
/// has its key in the tenant: the profile is planned, also though the
/// snapshot's key does not count.
#[test]
fn revrel_ok_a_limited_import_uses_the_key_the_tenant_holds() {
    let folders = ["All", "Branch"];
    let (tenant, ids) = live(
        &folders,
        vec![("Branch", "certificates", vec![keyed(1, "Branch", PEM)])],
    );
    let mut m = manifest("tsg-lab", &folders);
    m.secrets_kept = true;
    let (tenant, ids) = {
        let _ = (tenant, ids);
        side_with(
            "tenant:lab",
            m,
            vec![("Branch", "certificates", vec![keyed(1, "Branch", PEM)])],
        )
    };
    let tenant = tenant.secrets_as(true);
    let wanted = kept_snap(
        &folders,
        &[],
        vec![
            ("Branch", "certificates", vec![keyed(1, "Branch", PEM)]),
            (
                "Branch",
                "tls-service-profiles",
                vec![tls_profile(2, "Branch")],
            ),
        ],
    );
    let only = collection_named("tls-service-profiles").1;
    let plan = plan_in(&tenant, &wanted, &ids, &chain(&tenant), Some(&[only])).unwrap();
    assert_eq!(
        brief(&plan),
        ["create Branch/tls-service-profiles/prof"],
        "{:#?}",
        plan.notes
    );
}

fn user(n: u32, password: &str, disabled: bool) -> Value {
    json!({"id": (id(n)), "name": "u", "folder": "Branch", "password": password,
           "disabled": disabled})
}

fn kept_tenant(folders: &[&str], files: Files) -> (Snapshot, IdMap) {
    let mut m = manifest("tsg-lab", folders);
    m.secrets_kept = true;
    let (tenant, ids) = side_with("tenant:lab", m, files);
    (tenant.secrets_as(true), ids)
}

/// A local user the tenant has is never updated: its password cannot be
/// read, and an update is a PUT of the whole object. Since the update
/// that "carries" the tenant's secrets is planned, a text in the plain
/// form at `password` of the snapshot's user (written by hand; no export
/// puts one there) counts as carrying it, and the plan updates the user
/// with that text as its new password, shown as `<secret>`.
#[test]
fn revrel_a_local_user_of_the_tenant_gets_no_password_from_the_snapshot() {
    let folders = ["All", "Branch"];
    for theirs in [
        "********",
        "$5$rounds=5000$abcdefgh$ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq",
    ] {
        let tenant = kept_tenant(
            &folders,
            vec![("Branch", "local-users", vec![user(1, theirs, false)])],
        );
        let typed = snapshot::plain("chosen-by-the-snapshot");
        let wanted = kept_snap(
            &folders,
            &[],
            vec![("Branch", "local-users", vec![user(1, &typed, true)])],
        );
        let plan = planned(&tenant, &wanted);
        assert!(
            !has(&plan, "update Branch/local-users/u"),
            "the user's password would be replaced: {:#?}\n{:#?}",
            brief(&plan),
            plan.notes
        );
    }
}

/// Control: a secret the tenant holds in a form no request can carry is
/// not replaced when the snapshot's object holds nothing a request can
/// carry there.
#[test]
fn revrel_ok_an_update_over_a_secret_the_snapshot_cannot_give_is_not_planned() {
    let folders = ["All", "Branch"];
    let tenant = kept_tenant(
        &folders,
        vec![("Branch", "local-users", vec![user(1, "********", false)])],
    );
    let wanted = kept_snap(
        &folders,
        &[],
        vec![("Branch", "local-users", vec![user(1, "********", true)])],
    );
    let plan = planned(&tenant, &wanted);
    assert!(brief(&plan).is_empty(), "{:#?}", brief(&plan));
}

/// Control: the snapshot, limited to `Branch`, lists there a certificate
/// of a folder the import does not write (`Mid`), where the tenant lists
/// the one of `All` with its key. The name keeps resolving to the
/// tenant's certificate, so the profile is planned.
#[test]
fn revrel_ok_an_override_the_plan_does_not_write_leaves_the_tenants_key_in_use() {
    let (tenant, ids) = kept_tenant(
        &["All", "Branch"],
        vec![
            ("All", "certificates", vec![keyed(1, "All", PEM)]),
            ("Branch", "certificates", vec![keyed(1, "All", PEM)]),
        ],
    );
    let wanted = kept_snap(
        &["Branch"],
        &["Branch"],
        vec![
            ("Branch", "certificates", vec![cert(5, "Mid", OTHER)]),
            (
                "Branch",
                "tls-service-profiles",
                vec![tls_profile(2, "Branch")],
            ),
        ],
    );
    let plan = planned(&(tenant, ids), &wanted);
    assert!(
        has(&plan, "create Branch/tls-service-profiles/prof"),
        "{:#?}\n{:#?}",
        brief(&plan),
        plan.notes
    );
}

/// Control: the same with a tenant certificate that has no key. A key the
/// user gave from a file for the tenant's certificate counts, and nothing
/// else does: not the override the plan does not write.
#[test]
fn revrel_ok_only_a_key_from_a_file_helps_a_keyless_certificate_the_tenant_keeps() {
    let plan_with_key = |from_file: bool| {
        let (tenant, ids) = kept_tenant(
            &["All", "Branch"],
            vec![
                ("All", "certificates", vec![keyless(1, "All", PEM)]),
                ("Branch", "certificates", vec![keyless(1, "All", PEM)]),
            ],
        );
        let wanted = kept_snap(
            &["Branch"],
            &["Branch"],
            vec![
                ("Branch", "certificates", vec![keyed(5, "Mid", OTHER)]),
                (
                    "Branch",
                    "tls-service-profiles",
                    vec![tls_profile(2, "Branch")],
                ),
            ],
        );
        let given = diff::MissingSecrets::default();
        if from_file {
            given.key_from_file("All", "site");
        }
        let wanted = wanted.with_missing_secrets(std::sync::Arc::new(given));
        planned(&(tenant, ids), &wanted)
    };
    assert!(!has(&plan_with_key(false), "prof"));
    let plan = plan_with_key(true);
    assert!(
        has(&plan, "create Branch/tls-service-profiles/prof"),
        "{:#?}\n{:#?}",
        brief(&plan),
        plan.notes
    );
}

/// Control: the note of a rulebase change that cannot be completed in a
/// full import says that the snapshot's rule cannot be created, and does
/// not speak of `--collection`.
#[test]
fn revrel_ok_a_rulebase_change_to_a_stub_is_not_blamed_on_a_selection() {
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
    assert!(brief(&plan).is_empty(), "{:#?}", brief(&plan));
    assert!(
        !plan.notes.iter().any(|n| n.contains("--collection")),
        "{:#?}",
        plan.notes
    );
}
