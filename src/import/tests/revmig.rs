//! Review of the migration fixes of 2026-12-29 (keyless certificates of
//! new folders, issuing CAs, `unsent_when_false`, `override`). Tests
//! named `revmig_ok_*` pin what the change does; the others are findings
//! of the review and fail until the code is changed.

use super::*;

const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
const NEW: &str = "-----BEGIN CERTIFICATE-----\nCCCC\n-----END CERTIFICATE-----";
const KEY: &str =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\nBBBB\n-----END ENCRYPTED PRIVATE KEY-----";
const F: &str = "Shared";
const C: &str = "certificates";

fn cert(n: u32, name: &str, folder: &str, pem: &str, more: Value) -> Value {
    with(
        with(named(n, name, folder), json!({"public_key": pem})),
        more,
    )
}

fn ca(dn: &str) -> Value {
    json!({"ca": "true", "subject": dn, "issuer": dn})
}

fn leaf(dn: &str) -> Value {
    json!({"ca": "false", "subject": "/CN=leaf", "issuer": dn})
}

fn key() -> Value {
    json!({"private_key": KEY, "passphrase": "scmk1-0123456789abcdef01234567"})
}

/// A tenant and a snapshot that both keep secrets, with the given
/// certificates of `Shared`.
fn sides(theirs: Vec<Value>, ours: Vec<Value>) -> ((Snapshot, IdMap), Snapshot) {
    sides_of(vec![(F, C, theirs)], vec![(F, C, ours)])
}

fn sides_of(theirs: Files, ours: Files) -> ((Snapshot, IdMap), Snapshot) {
    let mut kept = manifest("tsg-src", &["All", F]);
    kept.secrets_kept = true;
    let snap = side_with("snap", kept, ours).0.secrets_as(true);
    let (tenant, ids) = live(&["All", F], theirs);
    ((tenant.secrets_as(true), ids), snap)
}

/// `note_keys` as the command calls it.
fn noted(mut plan: Plan, tenant: &(Snapshot, IdMap), snap: &Snapshot) -> Plan {
    note_keys(&mut plan, &|with_key, writes, at, body| {
        let place = (at.collection, at.folder.as_str());
        let arrivals = Arrivals {
            sides: (&tenant.0, snap),
            written: &|home, name| {
                writes.contains(&(at.collection, home.to_string(), name.to_string()))
            },
            keys: with_key,
        };
        issuer_absent(body, place, &arrivals).unwrap()
    });
    plan
}

fn names(plan: &Plan) -> Vec<String> {
    plan.ops
        .iter()
        .map(|op| {
            let verb = match op {
                Op::Create { .. } => "create",
                Op::Update { .. } => "update",
                Op::Delete { .. } => "delete",
                Op::Move { .. } => "move",
                Op::Complete { .. } => "complete",
            };
            let at = at_of(op);
            format!("{verb} {}/{}/{}", at.folder, at.collection, at.name)
        })
        .collect()
}

/// `issuer_absent` for a plan that writes every certificate the snapshot
/// holds, or none of them.
fn absent_when(
    cert: &Value,
    place: (&str, &str),
    (tenant, snap): (&(Snapshot, IdMap), &Snapshot),
    writes: bool,
) -> bool {
    let arrivals = Arrivals {
        sides: (&tenant.0, snap),
        written: &|_, _| writes,
        keys: &BTreeSet::new(),
    };
    issuer_absent(cert, place, &arrivals).unwrap()
}

fn absent(cert: &Value, folder: &str, tenant: &(Snapshot, IdMap), snap: &Snapshot) -> bool {
    absent_when(cert, (C, folder), (tenant, snap), true)
}

// ---------------------------------------------------------------- findings

/// Finding 1. The tenant holds its own CA and a leaf of it. The snapshot
/// holds another CA under that name (no key: the API never gives one
/// out) and a leaf of that CA with its key. At a terminal the user names
/// the key file of the CA, so the plan replaces the CA with that key.
/// `issuer_absent` looks only at the key the snapshot holds, takes the
/// CA to stay out, and `note_keys` removes the update of the leaf with
/// the note "Import the issuing CA first", in the run that imports it.
#[test]
fn revmig_a_leaf_follows_a_ca_that_is_replaced_with_a_key_from_a_file() {
    let (tenant, snap) = sides(
        vec![
            cert(1, "cookie-ca", F, PEM, ca("/CN=Dst CA")),
            cert(2, "cookie", F, PEM, leaf("/CN=Dst CA")),
        ],
        vec![
            cert(1, "cookie-ca", F, NEW, ca("/CN=Src CA")),
            cert(2, "cookie", F, NEW, with(leaf("/CN=Src CA"), key())),
        ],
    );
    let mut plan = planned(&tenant, &snap);
    // What `supply_keys` and `with_keys_given` leave in the plan: the
    // body of the CA with the key of the file.
    for op in &mut plan.ops {
        if let Op::Update { at, body, .. } = op {
            if at.name == "cookie-ca" {
                let fields = body.as_object_mut().unwrap();
                fields.insert("private_key".to_string(), Value::from(KEY));
                let typed = snapshot::supplied("typed passphrase");
                fields.insert("passphrase".to_string(), Value::from(typed));
            }
        }
    }
    let plan = noted(plan, &tenant, &snap);
    let left = names(&plan);
    assert!(
        left.contains(&"update Shared/certificates/cookie-ca".to_string()),
        "{left:?}"
    );
    assert!(
        left.contains(&"update Shared/certificates/cookie".to_string()),
        "the leaf is held out although this plan replaces its CA with a key: {left:?}\n{:?}",
        plan.notes
    );
}

/// Finding 2. `issuers_first` moves only the create of a CA. A CA that
/// the plan replaces (an update, with the key the snapshot holds) stays
/// behind the leaf it issued, which sorts first by name. The leaf is
/// then imported while the tenant holds the old CA, which is the case
/// in which the API was seen to drop the key, and `issuer_absent` said
/// that the CA arrives, so the plan has no note about it.
#[test]
fn revmig_a_ca_that_is_replaced_goes_in_front_of_the_leaf_it_issued() {
    let (tenant, snap) = sides(
        vec![
            cert(1, "cookie-ca", F, PEM, ca("/CN=Dst CA")),
            cert(2, "cookie", F, PEM, leaf("/CN=Dst CA")),
        ],
        vec![
            cert(1, "cookie-ca", F, NEW, with(ca("/CN=Src CA"), key())),
            cert(2, "cookie", F, NEW, with(leaf("/CN=Src CA"), key())),
        ],
    );
    let plan = noted(planned(&tenant, &snap), &tenant, &snap);
    assert_eq!(
        names(&plan),
        [
            "update Shared/certificates/cookie-ca",
            "update Shared/certificates/cookie",
        ],
        "{:?}",
        plan.notes
    );
}

/// Finding 3. A difference that is only `ipv6: false` against no `ipv6`
/// is no change (`unsent_when_false`): since the comparison takes what
/// the server adds on its own for the same object, such a pair is no
/// item at all and gets no note. Next to another field a write does not
/// send, the note that says so lists that key with `(when false)`, where
/// an `unsent_when_empty` key is listed with `(when empty)`.
#[test]
fn revmig_the_note_about_unsent_fields_names_a_flag_left_out_when_false() {
    let tunnel = |more: Value| with(named(1, "t", F), more);
    let tenant = live(
        &["All", F],
        vec![(F, "ipsec-tunnels", vec![tunnel(json!({}))])],
    );
    let alone = snap(
        &["All", F],
        vec![(F, "ipsec-tunnels", vec![tunnel(json!({"ipv6": false}))])],
    );
    let plan = planned(&tenant, &alone);
    assert!(plan.ops.is_empty(), "{:?}", names(&plan));
    assert!(plan.notes.is_empty(), "{:?}", plan.notes);
    let more = json!({"ipv6": false, "override_loc": "All"});
    let snap = snap(&["All", F], vec![(F, "ipsec-tunnels", vec![tunnel(more)])]);
    let plan = planned(&tenant, &snap);
    assert!(plan.ops.is_empty(), "{:?}", names(&plan));
    assert!(
        plan.notes
            .iter()
            .any(|n| n.starts_with("Shared/ipsec-tunnels/t: ") && n.contains("ipv6 (when false)")),
        "{:?}",
        plan.notes
    );
}

/// Finding 7 of the review, declined after a live check on 2026-12-29:
/// the API goes by the name of the issuer. A leaf with its key was
/// imported next to a CA that only has the subject of its issuer and
/// another key, and the tenant kept the leaf's key. So a CA of the same
/// subject in the tenant counts as the issuer, and the leaf with its key
/// is replaced (item 75), while the CA without a key stays.
#[test]
fn revmig_ok_a_ca_of_the_same_subject_counts_as_the_issuer() {
    let (tenant, snap) = sides(
        vec![
            cert(1, "cookie-ca", F, PEM, ca("/CN=Cookie CA")),
            cert(2, "cookie", F, PEM, leaf("/CN=Cookie CA")),
        ],
        vec![
            cert(1, "cookie-ca", F, NEW, ca("/CN=Cookie CA")),
            cert(2, "cookie", F, NEW, with(leaf("/CN=Cookie CA"), key())),
        ],
    );
    let plan = noted(planned(&tenant, &snap), &tenant, &snap);
    assert_eq!(
        names(&plan),
        ["update Shared/certificates/cookie"],
        "{:?}",
        plan.notes
    );
}

// ---------------------------------------------------------------- controls

/// `ipv6: false` against no `ipv6` is no update for the two collections
/// that declare it, in either direction, and it is an update for a
/// collection that does not.
#[test]
fn revmig_ok_a_false_flag_the_server_adds_is_no_update_only_where_declared() {
    for (collection, settles) in [
        ("ipsec-tunnels", true),
        ("ike-gateways", true),
        ("gre-tunnels", false),
    ] {
        for flip in [false, true] {
            let object = |more: Value| with(named(1, "t", F), more);
            let (a, b) = (object(json!({})), object(json!({"ipv6": false})));
            let (theirs, ours) = if flip { (b, a) } else { (a, b) };
            let tenant = live(&["All", F], vec![(F, collection, vec![theirs])]);
            let snap = snap(&["All", F], vec![(F, collection, vec![ours])]);
            let plan = planned(&tenant, &snap);
            assert_eq!(plan.ops.is_empty(), settles, "{collection} {flip}");
        }
    }
}

/// `ipv6: true` is config: against `false` and against nothing it is an
/// update in both directions, the body carries `true`, and a body never
/// carries the `false`.
#[test]
fn revmig_ok_a_true_flag_is_a_difference_and_is_sent() {
    for collection in ["ipsec-tunnels", "ike-gateways"] {
        let object = |more: Value| with(named(1, "t", F), more);
        let cases = [
            (json!({"ipv6": true}), json!({"ipv6": false}), None),
            (json!({"ipv6": true}), json!({}), None),
            (json!({"ipv6": false}), json!({"ipv6": true}), Some(true)),
            (json!({}), json!({"ipv6": true}), Some(true)),
        ];
        for (theirs, ours, sent) in cases {
            let tenant = live(
                &["All", F],
                vec![(F, collection, vec![object(theirs.clone())])],
            );
            let snap = snap(&["All", F], vec![(F, collection, vec![object(ours)])]);
            let plan = planned(&tenant, &snap);
            let [Op::Update { body, .. }] = &plan.ops[..] else {
                panic!("{collection} {theirs:?}: {:?}", names(&plan));
            };
            assert_eq!(
                body.get("ipv6").map(|v| v == &Value::Bool(true)),
                sent,
                "{collection}: {body:?}"
            );
        }
    }
    // A create leaves the `false` out and sends a `true`.
    for (flag, sent) in [(false, None), (true, Some(Value::Bool(true)))] {
        let tenant = live(&["All", F], vec![]);
        let object = with(named(1, "t", F), json!({"ipv6": flag}));
        let snap = snap(&["All", F], vec![(F, "ike-gateways", vec![object])]);
        let plan = planned(&tenant, &snap);
        let [Op::Create { body, .. }] = &plan.ops[..] else {
            panic!("{:?}", names(&plan));
        };
        assert_eq!(body.get("ipv6").cloned(), sent);
    }
}

/// The mark `override` of the server is left out at the top of an
/// object only: the `override` inside a service's protocol is config
/// and is compared and sent.
#[test]
fn revmig_ok_only_the_top_level_override_mark_is_left_out() {
    let service = |top: Value, timeout: u32| {
        with(
            with(
                named(1, "s", F),
                json!({"protocol": {"tcp": {"port": "80",
                    "override": {"timeout": (timeout)}}}}),
            ),
            top,
        )
    };
    let tenant = live(
        &["All", F],
        vec![(F, "services", vec![service(json!({"override": true}), 10)])],
    );
    let same = snap(
        &["All", F],
        vec![(F, "services", vec![service(json!({}), 10)])],
    );
    assert!(planned(&tenant, &same).ops.is_empty());
    let other = snap(
        &["All", F],
        vec![(F, "services", vec![service(json!({"override": true}), 20)])],
    );
    let plan = planned(&tenant, &other);
    let [Op::Update { body, .. }] = &plan.ops[..] else {
        panic!("{:?}", names(&plan));
    };
    assert!(body.get("override").is_none(), "{body:?}");
    assert_eq!(body["protocol"]["tcp"]["override"]["timeout"], json!(20));
}

/// What `issuer_absent` answers, case by case.
#[test]
fn revmig_ok_the_issuer_is_judged_from_both_listings() {
    let wanted = cert(2, "cookie", F, NEW, with(leaf("/CN=Src CA"), key()));
    let src_ca = |more: Value| cert(1, "ca", F, NEW, with(ca("/CN=Src CA"), more));
    // No issuer, and a certificate that issued itself, are never judged.
    let (tenant, snap) = sides(vec![], vec![wanted.clone()]);
    let mut bare = wanted.clone();
    bare.as_object_mut().unwrap().remove("issuer");
    assert!(!absent(&bare, F, &tenant, &snap));
    assert!(!absent(&src_ca(json!({})), F, &tenant, &snap));
    // The CA is on neither side.
    assert!(absent(&wanted, F, &tenant, &snap));
    // The tenant lists the CA, under any name, also a copy from above.
    let (tenant, snap) = sides(
        vec![cert(7, "other-name", "All", PEM, ca("/CN=Src CA"))],
        vec![wanted.clone()],
    );
    assert!(!absent(&wanted, F, &tenant, &snap));
    // The snapshot holds the CA and the tenant lacks it: it is created.
    let (tenant, snap) = sides(vec![], vec![src_ca(json!({})), wanted.clone()]);
    assert!(!absent(&wanted, F, &tenant, &snap));
    // The tenant holds another certificate under the CA's name: the CA
    // arrives only with its key.
    let held = cert(1, "ca", F, PEM, ca("/CN=Dst CA"));
    let (tenant, snap) = sides(vec![held.clone()], vec![src_ca(json!({})), wanted.clone()]);
    assert!(absent(&wanted, F, &tenant, &snap));
    let (tenant, snap) = sides(vec![held.clone()], vec![src_ca(key()), wanted.clone()]);
    assert!(!absent(&wanted, F, &tenant, &snap));
    // Another certificate of the tenant in that folder, under another
    // name, does not stand in the way of the create of the CA.
    let (tenant, snap) = sides(
        vec![cert(9, "unrelated", F, PEM, ca("/CN=Dst CA"))],
        vec![src_ca(json!({})), wanted.clone()],
    );
    assert!(!absent(&wanted, F, &tenant, &snap));
    // Nor does a certificate of the CA's name in another folder.
    let (tenant, snap) = sides_of(
        vec![("All", C, vec![cert(9, "ca", "All", PEM, ca("/CN=Dst CA"))])],
        vec![(F, C, vec![src_ca(json!({})), wanted.clone()])],
    );
    assert!(!absent(&wanted, F, &tenant, &snap));
    // A copy the CA's folder lists from the folder above, or of a
    // snippet, under the CA's name is not the folder's own certificate:
    // the CA is created next to it.
    for more in [json!({"folder": "All"}), json!({"snippet": "mine"})] {
        let copy = with(cert(9, "ca", F, PEM, ca("/CN=Dst CA")), more);
        let (tenant, snap) = sides(vec![copy], vec![src_ca(json!({})), wanted.clone()]);
        assert!(!absent(&wanted, F, &tenant, &snap));
    }
    // The tenant holds the same CA certificate, listed without a
    // subject: it stays, so the issuer is there.
    let mut plain = src_ca(json!({}));
    plain.as_object_mut().unwrap().remove("subject");
    let (tenant, snap) = sides(vec![plain], vec![src_ca(json!({})), wanted.clone()]);
    assert!(!absent(&wanted, F, &tenant, &snap));
    // A CA the snapshot lists as a snippet's arrives when the plan writes
    // it there.
    let of_snippet = with(src_ca(json!({})), json!({"snippet": "mine"}));
    let (tenant, snap) = sides(vec![held.clone()], vec![of_snippet, wanted.clone()]);
    assert!(!absent(&wanted, F, &tenant, &snap));
    assert!(absent_when(&wanted, (C, F), (&tenant, &snap), false));
    // So does a CA of a folder the tenant did not list.
    let mut kept = manifest("tsg-src", &["All", F]);
    kept.secrets_kept = true;
    let elsewhere = cert(1, "ca", "Elsewhere", NEW, ca("/CN=Src CA"));
    let snap = side_with("snap", kept, vec![(F, C, vec![elsewhere, wanted.clone()])])
        .0
        .secrets_as(true);
    let (tenant, _) = sides(vec![held], vec![]);
    assert!(!absent(&wanted, F, &tenant, &snap));
    assert!(absent_when(&wanted, (C, F), (&tenant, &snap), false));
    // A collection without private keys is never judged.
    assert!(!absent_when(
        &wanted,
        ("addresses", F),
        (&tenant, &snap),
        false
    ));
}

/// A snapshot that holds no certificates for the folder cannot bring
/// the CA.
#[test]
fn revmig_ok_a_snapshot_without_certificates_cannot_bring_the_ca() {
    let wanted = cert(2, "cookie", F, NEW, with(leaf("/CN=Src CA"), key()));
    let (tenant, _) = sides(vec![], vec![]);
    let mut m = manifest("tsg-src", &["All", F]);
    m.collections.retain(|c| c != C);
    let snap = side_with("snap", m, vec![]).0;
    assert!(absent(&wanted, F, &tenant, &snap));
}

/// A key counts for what needs it only when the tenant will keep it: a
/// rule that needs the key of a new leaf whose CA stays out is held
/// back, and it is planned when the CA comes along.
#[test]
fn revmig_ok_what_needs_a_key_the_tenant_will_drop_is_held_back() {
    let rule = with(
        named(9, "inbound", F),
        json!({"action": "decrypt",
            "type": {"ssl_inbound_inspection": {"certificates": ["cookie"]}}}),
    );
    let wanted = cert(2, "cookie", F, NEW, with(leaf("/CN=Src CA"), key()));
    let run = |certs: Vec<Value>| {
        let (tenant, snap) = sides_of(
            vec![],
            vec![(F, C, certs), (F, "decryption-rules", vec![rule.clone()])],
        );
        let plan = noted(planned(&tenant, &snap), &tenant, &snap);
        (names(&plan), plan)
    };
    let (left, plan) = run(vec![wanted.clone()]);
    assert_eq!(
        left,
        ["create Shared/certificates/cookie"],
        "{:?}",
        plan.notes
    );
    assert!(
        plan.notes.iter().any(|n| {
            n.starts_with("Shared/decryption-rules/inbound: ")
                && n.contains("without its private key")
        }),
        "{:?}",
        plan.notes
    );
    assert!(
        plan.info
            .iter()
            .any(|n| n.contains("although the snapshot holds it") && n.contains("(cookie)")),
        "{:?}",
        plan.info
    );
    let (left, plan) = run(vec![wanted, cert(1, "z-ca", F, NEW, ca("/CN=Src CA"))]);
    assert_eq!(
        left,
        [
            "create Shared/certificates/z-ca",
            "create Shared/certificates/cookie",
            "create Shared/decryption-rules/inbound",
            "move Shared/decryption-rules/inbound",
        ],
        "{:?}",
        plan.notes
    );
    assert!(
        !plan
            .info
            .iter()
            .any(|n| n.contains("although the snapshot holds it")),
        "{:?}",
        plan.info
    );
}

/// An update is taken out for its issuer only when it brings a key: a
/// leaf without a key that replaces a keyless leaf of the tenant stays
/// planned, as before, and a create without a key is not in the note
/// about dropped keys.
#[test]
fn revmig_ok_only_a_certificate_with_a_key_is_judged_by_its_issuer() {
    let (tenant, snap) = sides(
        vec![cert(2, "cookie", F, PEM, leaf("/CN=Dst CA"))],
        vec![
            cert(2, "cookie", F, NEW, leaf("/CN=Src CA")),
            cert(3, "fresh", F, NEW, leaf("/CN=Src CA")),
        ],
    );
    let plan = noted(planned(&tenant, &snap), &tenant, &snap);
    assert_eq!(
        names(&plan),
        [
            "update Shared/certificates/cookie",
            "create Shared/certificates/fresh",
        ],
        "{:?}",
        plan.notes
    );
    assert!(
        !plan
            .info
            .iter()
            .any(|n| n.contains("although the snapshot holds it")),
        "{:?}",
        plan.info
    );
    assert!(
        !plan
            .notes
            .iter()
            .any(|n| n.contains("drops the private key")),
        "{:?}",
        plan.notes
    );
}

/// The note about an update that is taken out escapes the name.
#[test]
fn revmig_ok_the_notes_about_an_issuer_escape_names_and_hold_no_key() {
    let odd = "co\u{1b}[31mokie";
    let (tenant, snap) = sides(
        vec![cert(2, odd, F, PEM, leaf("/CN=Dst CA"))],
        vec![
            cert(2, odd, F, NEW, with(leaf("/CN=Src CA"), key())),
            cert(3, "ne\u{202e}w", F, NEW, with(leaf("/CN=Src CA"), key())),
        ],
    );
    let plan = noted(planned(&tenant, &snap), &tenant, &snap);
    let text = format!("{:?}\n{:?}", plan.notes, plan.info);
    let said: String = plan.notes.iter().chain(&plan.info).cloned().collect();
    assert!(said.contains("drops the private key"), "{text}");
    assert!(said.contains("although the snapshot holds it"), "{text}");
    assert!(
        !said.contains('\u{1b}') && !said.contains('\u{202e}'),
        "{text}"
    );
    assert!(!said.contains("BBBB") && !said.contains("scmk1-"), "{text}");
}

/// A chain is written from its root down, whatever the names are, and
/// creates of leaves are moved behind their CA like updates.
#[test]
fn revmig_ok_a_chain_of_new_certificates_is_written_from_the_root_down() {
    let inter = json!({"ca": "true", "subject": "/CN=Inter", "issuer": "/CN=Root"});
    let (tenant, snap) = sides(
        vec![],
        vec![
            cert(1, "a-leaf", F, NEW, with(leaf("/CN=Inter"), key())),
            cert(2, "m-inter", F, NEW, inter),
            cert(3, "z-root", F, NEW, ca("/CN=Root")),
            cert(4, "b-alone", F, NEW, ca("/CN=Alone")),
        ],
    );
    let plan = noted(planned(&tenant, &snap), &tenant, &snap);
    assert_eq!(
        names(&plan),
        [
            "create Shared/certificates/z-root",
            "create Shared/certificates/m-inter",
            "create Shared/certificates/a-leaf",
            "create Shared/certificates/b-alone",
        ]
    );
}

/// Certificates that issued each other, and two that issued themselves
/// under one subject, end the ordering and keep every operation once.
#[test]
fn revmig_ok_cross_signed_certificates_do_not_trade_places_for_ever() {
    let signed = |subject: &str, issuer: &str| json!({"subject": subject, "issuer": issuer});
    let (tenant, snap) = sides(
        vec![],
        vec![
            cert(1, "a", F, NEW, signed("/CN=A", "/CN=B")),
            cert(2, "b", F, NEW, signed("/CN=B", "/CN=A")),
            cert(3, "c", F, NEW, ca("/CN=Same")),
            cert(4, "d", F, NEW, ca("/CN=Same")),
        ],
    );
    let plan = noted(planned(&tenant, &snap), &tenant, &snap);
    let mut left = names(&plan);
    // Two certificates of one subject that issued themselves stay in
    // the order of their names.
    let at = |name: &str| left.iter().position(|l| l.ends_with(name)).unwrap();
    assert!(at("/c") < at("/d"), "{left:?}");
    left.sort();
    assert_eq!(
        left,
        [
            "create Shared/certificates/a",
            "create Shared/certificates/b",
            "create Shared/certificates/c",
            "create Shared/certificates/d",
        ]
    );
}

/// Only the create of a certificate is moved up: an object of another
/// collection that happens to hold a `subject` stays where it is, and
/// so does everything that is no certificate.
#[test]
fn revmig_ok_only_certificates_are_moved_in_front_of_what_they_issued() {
    let (tenant, snap) = sides_of(
        vec![],
        vec![
            (
                F,
                C,
                vec![
                    cert(1, "a-leaf", F, NEW, with(leaf("/CN=Root"), key())),
                    cert(2, "z-root", F, NEW, ca("/CN=Root")),
                ],
            ),
            (
                F,
                "tags",
                vec![with(named(5, "t", F), json!({"subject": "/CN=Root"}))],
            ),
            (
                F,
                "addresses",
                vec![with(
                    address(6, "h", F, "10.0.0.1"),
                    json!({"issuer": "/CN=Root", "subject": "/CN=h"}),
                )],
            ),
        ],
    );
    let before = names(&planned(&tenant, &snap));
    let plan = noted(planned(&tenant, &snap), &tenant, &snap);
    let after = names(&plan);
    let certs = |l: &&String| l.contains("/certificates/");
    assert_eq!(
        after.iter().filter(certs).collect::<Vec<_>>(),
        [
            "create Shared/certificates/z-root",
            "create Shared/certificates/a-leaf"
        ]
    );
    let others =
        |all: &[String]| -> Vec<String> { all.iter().filter(|l| !certs(l)).cloned().collect() };
    assert_eq!(others(&before), others(&after));
    // The address came first in the plan and still does.
    assert!(after[0].contains("/addresses/"), "{after:?}");
}

/// Two certificates of one subject that issued themselves are not each
/// other's issuer: they stay in the order of their names, whatever the
/// number of operations is.
#[test]
fn revmig_ok_certificates_that_issued_themselves_are_never_moved() {
    for extra in 0..3u32 {
        let mut ours = vec![
            cert(1, "c", F, NEW, ca("/CN=Same")),
            cert(2, "d", F, NEW, ca("/CN=Same")),
        ];
        for n in 0..extra {
            let name = format!("e{n}");
            ours.push(cert(10 + n, &name, F, NEW, ca(&format!("/CN={name}"))));
        }
        let (tenant, snap) = sides(vec![], ours);
        let plan = noted(planned(&tenant, &snap), &tenant, &snap);
        let left = names(&plan);
        assert_eq!(
            left[..2],
            [
                "create Shared/certificates/c",
                "create Shared/certificates/d"
            ],
            "{extra}: {left:?}"
        );
    }
}

/// An object of a collection that ranks after the certificates and
/// happens to hold the subject a leaf names as its issuer is no CA, and
/// its create stays behind the leaf.
#[test]
fn revmig_ok_a_later_object_that_is_no_certificate_is_not_moved_up() {
    let (tenant, snap) = sides_of(
        vec![],
        vec![
            (
                F,
                C,
                vec![cert(1, "a-leaf", F, NEW, with(leaf("/CN=Root"), key()))],
            ),
            (
                F,
                "certificate-profiles",
                vec![with(named(5, "p", F), json!({"subject": "/CN=Root"}))],
            ),
        ],
    );
    let plan = noted(planned(&tenant, &snap), &tenant, &snap);
    assert_eq!(
        names(&plan),
        [
            "create Shared/certificates/a-leaf",
            "create Shared/certificate-profiles/p",
        ]
    );
}

/// Final review of the fix pass before 1.0.0-rc1.
mod revfin;

/// Review of the fixes after release reviews 4 and 5.
mod rev6b;
