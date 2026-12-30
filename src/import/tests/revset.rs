//! Review of "Plan no update for a secret that cannot be compared or a
//! server default" (release review 3): tests named `revset_*` fail on the
//! code as it is, `revset_ok_*` are controls.
use super::*;

const STORED_A: &str =
    "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
const STORED_B: &str =
    "-AQ==CCCCCCCCCCCCCCCCCCCCCCCCCCC=DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=";
const UNSEEN: &str = "whether the secret changed cannot be seen";
const UNSENT: &str = "differs only in fields a write does not send";

/// The plan for one object of `collection` in `Shared`: `theirs` in the
/// tenant, `ours` in a snapshot with kept secrets. With `foreign` the
/// snapshot is of another tenant and `values` is its file of missing
/// secrets.
fn pair(
    collection: &'static str,
    theirs: Value,
    ours: Value,
    foreign: bool,
    values: &[(&str, &str)],
) -> Plan {
    let mut m = manifest("tsg-lab", &["Shared"]);
    m.secrets_kept = true;
    let (tenant, ids) = side_with("tenant:lab", m, vec![("Shared", collection, vec![theirs])]);
    let mut tenant = tenant.secrets_as(true);
    if foreign {
        tenant = tenant.with_missing_secrets(std::sync::Arc::new(diff::MissingSecrets {
            foreign: true,
            ..Default::default()
        }));
    }
    let mut kept = manifest(
        match foreign {
            true => "tsg-src",
            false => "tsg-lab",
        },
        &["Shared"],
    );
    kept.secrets_kept = true;
    let wanted = side_with("snap", kept, vec![("Shared", collection, vec![ours])])
        .0
        .secrets_as(true);
    let wanted = wanted.with_missing_secrets(std::sync::Arc::new(diff::MissingSecrets {
        values: values
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        foreign,
        records: true,
        ..Default::default()
    }));
    planned(&(tenant, ids), &wanted)
}

fn noted(plan: &Plan, text: &str) -> usize {
    plan.notes.iter().filter(|n| n.contains(text)).count()
}

fn ldap(base: &str, secret: Value) -> Value {
    json!({"id": (id(1)), "name": "dir", "folder": "Shared", "base": base,
           "bind_password": secret})
}

fn gateway(extra: Value) -> Value {
    with(
        json!({"id": (id(1)), "name": "gw", "folder": "Shared",
               "peer_address": {"ip": "192.0.2.20"},
               "authentication": {"pre_shared_key": {"key": STORED_A}}}),
        extra,
    )
}

const GW_KEY: &str = "Shared/ike-gateways/gw/authentication.pre_shared_key.key";

/// Finding 1. The server default leaves its parent behind: a tenant
/// gateway that lists `protocol: {version: ikev2-preferred}` and a
/// snapshot gateway without `protocol` (a hand-made or converted one) are
/// `protocol: {}` against no key after the default is dropped, so the
/// same update is planned on every run, which is what the field was added
/// to end.
#[test]
fn revset_ok_a_default_that_is_all_its_parent_holds_is_still_an_update() {
    let theirs = gateway(json!({"protocol": {"version": "ikev2-preferred"}}));
    let ours = gateway(json!({}));
    let plan = pair("ike-gateways", theirs, ours, false, &[]);
    // Declined: no tenant showed a gateway without `protocol`, and a
    // create without the whole object was never sent, so it stays.
    assert_eq!(brief(&plan).len(), 1, "{:#?}", plan.notes);
}

/// The same between two tenants with the key from the file: the state
/// right after the apply the change was made for.
#[test]
fn revset_ok_a_default_that_is_all_its_parent_holds_is_still_an_update_after_an_apply() {
    let theirs = with(
        gateway(json!({"protocol": {"version": "ikev2-preferred"}})),
        json!({"authentication": {"pre_shared_key": {"key": STORED_B}}}),
    );
    let ours = gateway(json!({}));
    let plan = pair(
        "ike-gateways",
        theirs,
        ours,
        true,
        &[(GW_KEY, "hunter2hunter2")],
    );
    assert_eq!(brief(&plan).len(), 1, "{:#?}", plan.notes);
}

/// Control: with something else under `protocol` the default alone is no
/// update, with and without the key from the file, and each run has one
/// note for the gateway.
#[test]
fn revset_ok_the_state_after_an_apply_plans_nothing_and_has_one_note() {
    let theirs = with(
        gateway(json!({"protocol": {"version": "ikev2-preferred",
                                     "ikev2": {"dpd": {"enable": true}}}})),
        json!({"authentication": {"pre_shared_key": {"key": STORED_B}}}),
    );
    let ours = gateway(json!({"protocol": {"ikev2": {"dpd": {"enable": true}}}}));
    let plan = pair(
        "ike-gateways",
        theirs.clone(),
        ours.clone(),
        true,
        &[(GW_KEY, "hunter2hunter2")],
    );
    assert_eq!(brief(&plan), Vec::<String>::new(), "{:#?}", plan.notes);
    assert_eq!(noted(&plan, UNSEEN), 1, "{:#?}", plan.notes);
    assert_eq!(plan.notes.len(), 1, "{:#?}", plan.notes);
    assert!(!render(&plan).contains("hunter2"));
    // Without the file both sides hold the placeholder.
    let plan = pair("ike-gateways", theirs.clone(), ours.clone(), true, &[]);
    assert_eq!(brief(&plan), Vec::<String>::new(), "{:#?}", plan.notes);
    assert_eq!(noted(&plan, UNSEEN), 0, "{:#?}", plan.notes);
    // The default alone is the same object for the comparison, so the
    // pair is no item and gets no note.
    assert_eq!(noted(&plan, UNSENT), 0, "{:#?}", plan.notes);
    assert!(plan.notes.is_empty(), "{:#?}", plan.notes);
    // Next to a key that is shown and never sent, the note names the
    // default.
    let marked = with(theirs.clone(), json!({"override_loc": "All"}));
    let plan = pair("ike-gateways", marked, ours.clone(), true, &[]);
    assert_eq!(brief(&plan), Vec::<String>::new(), "{:#?}", plan.notes);
    assert_eq!(
        noted(&plan, "protocol.version (when it is `ikev2-preferred`)"),
        1,
        "{:#?}",
        plan.notes
    );
}

/// Control, and the assumption of `unsent_defaults`: a snapshot that says
/// `ikev2-preferred` over a tenant gateway with `ikev1` is an update
/// whose body has no `version`. That only gives `ikev2-preferred` when a
/// PUT without the key stores the default as a create was seen to.
#[test]
fn revset_ok_a_default_over_another_version_is_an_update_without_the_key() {
    let theirs = gateway(json!({"protocol": {"version": "ikev1", "ikev1": {}}}));
    let ours = gateway(json!({"protocol": {"version": "ikev2-preferred", "ikev1": {}}}));
    let plan = pair("ike-gateways", theirs, ours, false, &[]);
    assert_eq!(brief(&plan), ["update Shared/ike-gateways/gw"]);
    let Some(Op::Update { body, before, .. }) = plan.ops.first() else {
        panic!("{:#?}", plan.ops);
    };
    assert_eq!(before["protocol"]["version"], json!("ikev1"));
    assert_eq!(body["protocol"], json!({"ikev1": {}}));
}

/// Control: in the tenant the snapshot is of, both sides hold the stored
/// form, and a changed secret is an update.
#[test]
fn revset_ok_a_changed_stored_secret_of_the_same_tenant_is_updated() {
    let theirs = with(ldap("dc=x", json!(STORED_B)), json!({"override": true}));
    let plan = pair(
        "ldap-server-profiles",
        theirs,
        ldap("dc=x", json!(STORED_A)),
        false,
        &[],
    );
    assert_eq!(brief(&plan), ["update Shared/ldap-server-profiles/dir"]);
    assert_eq!(noted(&plan, UNSEEN), 0);
}

/// Control: a tenant object without the secret (`null`) is not taken for
/// one whose secret cannot be seen. (It gets the older note that an update
/// would remove a secret, which was so before the change.)
#[test]
fn revset_ok_a_secret_the_tenant_lacks_is_not_called_unseen() {
    let theirs = with(ldap("dc=x", Value::Null), json!({"override": true}));
    let plan = pair(
        "ldap-server-profiles",
        theirs,
        ldap("dc=x", json!(STORED_A)),
        true,
        &[(
            "Shared/ldap-server-profiles/dir/bind_password",
            "hunter2hunter2",
        )],
    );
    assert_eq!(noted(&plan, UNSEEN), 0, "{:#?}", plan.notes);
    assert_eq!(noted(&plan, UNSENT), 0, "{:#?}", plan.notes);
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

/// Control: secrets inside list members. Members in another order or one
/// more are an update, one fewer is the older note about a secret an
/// update would remove, and the same members are the new note.
#[test]
fn revset_ok_list_members_with_secrets_are_matched_one_to_one() {
    let values = [
        (
            "Shared/radius-server-profiles/rad/server[a].secret",
            "secret-a-secret-a",
        ),
        (
            "Shared/radius-server-profiles/rad/server[b].secret",
            "secret-b-secret-b",
        ),
        (
            "Shared/radius-server-profiles/rad/server[c].secret",
            "secret-c-secret-c",
        ),
    ];
    let theirs = || {
        with(
            radius(&[("a", STORED_B), ("b", STORED_B)]),
            json!({"override": true}),
        )
    };
    let run = |ours: Value| pair("radius-server-profiles", theirs(), ours, true, &values);
    let same = run(radius(&[("a", STORED_A), ("b", STORED_A)]));
    assert_eq!(brief(&same), Vec::<String>::new(), "{:#?}", same.notes);
    assert_eq!(noted(&same, UNSEEN), 1);
    for ours in [
        radius(&[("b", STORED_A), ("a", STORED_A)]),
        radius(&[("a", STORED_A), ("b", STORED_A), ("c", STORED_A)]),
    ] {
        let plan = run(ours);
        assert_eq!(
            brief(&plan),
            ["update Shared/radius-server-profiles/rad"],
            "{:#?}",
            plan.notes
        );
        assert_eq!(noted(&plan, UNSEEN), 0);
    }
    let fewer = run(radius(&[("a", STORED_A)]));
    assert_eq!(brief(&fewer), Vec::<String>::new());
    assert_eq!(noted(&fewer, UNSEEN), 0, "{:#?}", fewer.notes);
    assert_eq!(
        noted(&fewer, "an update would remove it"),
        1,
        "{:#?}",
        fewer.notes
    );
}

/// Control: every secret place counts. One place the tenant does not
/// give out next to one whose stored secret changed is no unseen secret,
/// and one next to an equal stored secret is.
#[test]
fn revset_ok_an_object_with_two_secrets_is_judged_place_by_place() {
    let theirs = |b: &str| {
        with(
            radius(&[("a", "********"), ("b", b)]),
            json!({"override": true}),
        )
    };
    let ours = radius(&[("a", "<secret not exported>"), ("b", STORED_A)]);
    let changed = pair(
        "radius-server-profiles",
        theirs(STORED_B),
        ours.clone(),
        false,
        &[],
    );
    assert_eq!(noted(&changed, UNSEEN), 0, "{:#?}", changed.notes);
    assert_eq!(noted(&changed, UNSENT), 0, "{:#?}", changed.notes);
    assert_eq!(changed.notes.len(), 1, "{:#?}", changed.notes);
    let same = pair(
        "radius-server-profiles",
        theirs(STORED_A),
        ours,
        false,
        &[(
            "Shared/radius-server-profiles/rad/server[a].secret",
            "secret-a-secret-a",
        )],
    );
    assert_eq!(brief(&same), Vec::<String>::new(), "{:#?}", same.notes);
    assert_eq!(noted(&same, UNSEEN), 1, "{:#?}", same.notes);
}

/// Control: a certificate whose key the export encrypted anew is not
/// called a secret that cannot be seen, and neither is a local user.
#[test]
fn revset_ok_keys_and_new_secrets_get_no_note_about_an_unseen_secret() {
    const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
    let key = |body: &str| {
        format!(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\n{body}\n-----END ENCRYPTED PRIVATE KEY-----"
        )
    };
    let cert = |body: &str, pass: &str| {
        json!({"id": (id(1)), "name": "site", "folder": "Shared", "public_key": PEM,
               "private_key": (key(body)), "passphrase": pass})
    };
    let plan = pair(
        "certificates",
        with(
            cert("BBBB", "scmk1-0123456789abcdef01234567"),
            json!({"override": true}),
        ),
        cert("CCCC", "scmk1-89abcdef0123456701234567"),
        false,
        &[],
    );
    assert_eq!(noted(&plan, UNSEEN), 0, "{:#?}", plan.notes);
    let user = |password: &str| json!({"id": (id(1)), "name": "amy", "folder": "Shared", "password": password});
    let plan = pair(
        "local-users",
        with(user("********"), json!({"override": true})),
        user("$5$abcdefgh$0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"),
        false,
        &[],
    );
    assert_eq!(brief(&plan), Vec::<String>::new(), "{:#?}", plan.notes);
    assert_eq!(noted(&plan, UNSEEN), 0, "{:#?}", plan.notes);
}

/// Control that pins a limit of the change: a value the user corrects in
/// the file of missing secrets for an object the tenant already has is
/// not sent while nothing else differs and nothing records what was sent
/// before (a snapshot without a directory); the note is all the plan
/// says. With the record of `sent-secrets.yaml` it is sent (`sent.rs`).
#[test]
fn revset_ok_a_corrected_value_of_the_file_is_not_sent_to_an_object_that_exists() {
    let theirs = with(ldap("dc=x", json!(STORED_B)), json!({"override": true}));
    let plan = pair(
        "ldap-server-profiles",
        theirs,
        ldap("dc=x", json!(STORED_A)),
        true,
        &[(
            "Shared/ldap-server-profiles/dir/bind_password",
            "corrected-secret",
        )],
    );
    assert_eq!(brief(&plan), Vec::<String>::new());
    assert_eq!(noted(&plan, UNSEEN), 1, "{:#?}", plan.notes);
    assert!(!render(&plan).contains("corrected"));
}
