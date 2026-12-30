//! Review of the fixes after release reviews 4 and 5: where a certificate
//! is written decides which CA it finds. `rev6b_*` fail on the code as it
//! is, `rev6b_ok_*` are controls.

use super::*;

/// `Shared` holds a leaf with its key, the CA that issued it is only in
/// the folder `Mid` below, and an inbound inspection rule of `Mid` names
/// the leaf.
fn issued_below(ca_in: &'static str) -> (Vec<String>, Plan) {
    let cookie = || cert(2, "cookie", F, NEW, with(leaf("/CN=Src CA"), key()));
    let issuer = || cert(1, "src-ca", ca_in, PEM, ca("/CN=Src CA"));
    let rule = with(
        named(9, "inbound", "Mid"),
        json!({"action": "decrypt",
            "type": {"ssl_inbound_inspection": {"certificates": ["cookie"]}}}),
    );
    let up = |mut list: Vec<Value>| {
        if ca_in == F {
            list.push(issuer());
        }
        list
    };
    let mut kept = manifest("tsg-src", &["All", F, "Mid"]);
    kept.secrets_kept = true;
    let snap = side_with(
        "snap",
        kept,
        vec![
            (F, C, up(vec![cookie()])),
            ("Mid", C, vec![cookie(), issuer()]),
            ("Mid", "decryption-rules", vec![rule]),
        ],
    )
    .0
    .secrets_as(true);
    let (tenant, ids) = live(
        &["All", F, "Mid"],
        vec![(F, C, up(vec![])), ("Mid", C, vec![issuer()])],
    );
    let tenant = (tenant.secrets_as(true), ids);
    let plan = noted(planned(&tenant, &snap), &tenant, &snap);
    (names(&plan), plan)
}

/// The leaf goes to `Shared`, whose line does not hold the CA, so the plan
/// itself says that the API drops its key (`note_keys` asks about the
/// folder of the certificate). `KeyCheck::has_key` asks the same question
/// about the folder of the rule, finds the CA there, and leaves the rule
/// in the plan: the API refuses a rule that needs the key of a keyless
/// certificate (seen live), so the apply stops at it.
#[test]
fn rev6b_a_rule_is_held_back_when_the_issuer_is_only_below_the_certificate() {
    let (left, plan) = issued_below("Mid");
    assert!(
        plan.info
            .iter()
            .any(|n| n.contains("although the snapshot holds it") && n.contains("(cookie)")),
        "setup: {:?}",
        plan.info
    );
    assert!(
        !left.contains(&"create Mid/decryption-rules/inbound".to_string()),
        "the plan says the key is dropped and still writes what needs it: {left:?}"
    );
}

/// Control: with the CA in the certificate's own folder both are written.
#[test]
fn rev6b_ok_a_rule_below_stays_when_the_issuer_is_next_to_the_certificate() {
    let (left, plan) = issued_below(F);
    assert!(
        left.contains(&"create Mid/decryption-rules/inbound".to_string()),
        "{left:?}\n{:#?}",
        plan.notes
    );
}

/// Mutant killer for the guard of `issuer_absent_in`: two CAs that issued
/// each other, both replaced with a key, end the question, and what one of
/// them issued has no issuer the tenant is sure to hold.
#[test]
fn rev6b_ok_replaced_cas_that_issued_each_other_end_the_question() {
    let crossed = |of: &str, by: &str| {
        let ca = json!({"ca": "true", "subject": of, "issuer": by});
        with(ca, key())
    };
    let site = cert(3, "site", F, NEW, with(leaf("/CN=A"), key()));
    let (tenant, snap) = sides(
        vec![
            cert(1, "a", F, PEM, ca("/CN=Old A")),
            cert(2, "b", F, PEM, ca("/CN=Old B")),
        ],
        vec![
            cert(1, "a", F, NEW, crossed("/CN=A", "/CN=B")),
            cert(2, "b", F, NEW, crossed("/CN=B", "/CN=A")),
            site.clone(),
        ],
    );
    assert!(absent(&site, F, &tenant, &snap));
}
