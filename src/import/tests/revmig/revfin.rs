//! Final review of the fix pass before 1.0.0-rc1 (`f52a9ce..feb32cf`):
//! which CA arrives with a plan. Tests named `revfin_*` fail on the code
//! as it is, `revfin_ok_*` are controls and mutant killers.

use super::*;

/// The body of the update of `name` as `supply_keys` and
/// `with_keys_given` leave it: with the key of a file.
fn give_key(plan: &mut Plan, name: &str) {
    for op in &mut plan.ops {
        if let Op::Update { at, body, .. } = op {
            if at.name == name {
                let fields = body.as_object_mut().unwrap();
                fields.insert("private_key".to_string(), Value::from(KEY));
                let typed = snapshot::supplied("typed passphrase");
                fields.insert("passphrase".to_string(), Value::from(typed));
            }
        }
    }
}

fn mid(subject: &str, issuer: &str) -> Value {
    json!({"ca": "true", "subject": subject, "issuer": issuer})
}

/// A chain of three. The tenant holds its own intermediate CA `mid-ca`
/// and a leaf of it with its key. The snapshot holds another intermediate
/// under that name, issued by a root that is on neither side, and a leaf
/// of that intermediate with its key; the user gives the key file of the
/// intermediate. `note_keys` takes the update of the intermediate out,
/// because its own issuer will not be in the tenant, and still counts the
/// intermediate as arriving when it judges the leaf: what the plan writes
/// was collected before anything was taken out. The leaf is then replaced
/// while no CA of its issuer's subject is in the tenant, so the API drops
/// its key (seen live), and the tenant's own leaf has lost the key it had.
#[test]
fn revfin_a_leaf_does_not_follow_a_ca_whose_update_is_taken_out() {
    let (tenant, snap) = sides(
        vec![
            cert(1, "mid-ca", F, PEM, ca("/CN=Dst Mid")),
            cert(2, "site", F, PEM, with(leaf("/CN=Dst Mid"), key())),
        ],
        vec![
            cert(1, "mid-ca", F, NEW, mid("/CN=Src Mid", "/CN=Src Root")),
            cert(2, "site", F, NEW, with(leaf("/CN=Src Mid"), key())),
        ],
    );
    let mut plan = planned(&tenant, &snap);
    give_key(&mut plan, "mid-ca");
    let before = names(&plan);
    let (ca_update, leaf_update) = (
        "update Shared/certificates/mid-ca".to_string(),
        "update Shared/certificates/site".to_string(),
    );
    assert!(before.contains(&ca_update), "setup: {before:?}");
    assert!(before.contains(&leaf_update), "setup: {before:?}");
    let plan = noted(plan, &tenant, &snap);
    let after = names(&plan);
    assert!(
        !after.contains(&ca_update),
        "setup: the intermediate's own issuer is nowhere, so it is not replaced: {after:?}"
    );
    assert!(
        !after.contains(&leaf_update),
        "the leaf is replaced although the CA that issued it stays out, so the API drops \
         its key: {after:?}\n{:#?}",
        plan.notes
    );
}

/// Control: with the root in the tenant the intermediate is replaced with
/// the key of the file, and the leaf follows it.
#[test]
fn revfin_ok_a_leaf_follows_an_intermediate_that_is_replaced() {
    let (tenant, snap) = sides(
        vec![
            cert(3, "root", F, PEM, ca("/CN=Src Root")),
            cert(1, "mid-ca", F, PEM, ca("/CN=Dst Mid")),
            cert(2, "site", F, PEM, with(leaf("/CN=Dst Mid"), key())),
        ],
        vec![
            cert(3, "root", F, PEM, ca("/CN=Src Root")),
            cert(1, "mid-ca", F, NEW, mid("/CN=Src Mid", "/CN=Src Root")),
            cert(2, "site", F, NEW, with(leaf("/CN=Src Mid"), key())),
        ],
    );
    let mut plan = planned(&tenant, &snap);
    give_key(&mut plan, "mid-ca");
    let plan = noted(plan, &tenant, &snap);
    let after = names(&plan);
    let at = |name: &str| {
        let line = format!("update Shared/certificates/{name}");
        after.iter().position(|l| *l == line)
    };
    assert!(at("mid-ca").is_some() && at("site").is_some(), "{after:?}");
    assert!(at("mid-ca") < at("site"), "{after:?}");
}

/// Mutant killer for `Arrivals::written`: a CA the tenant lacks arrives
/// only with a plan that writes it, and one the tenant holds with another
/// certificate only with its key.
#[test]
fn revfin_ok_a_ca_arrives_only_when_the_plan_writes_it() {
    let leaf_cert = cert(2, "site", F, NEW, with(leaf("/CN=Src CA"), key()));
    // The tenant lacks the CA.
    let (tenant, snap) = sides(
        vec![],
        vec![
            cert(1, "src-ca", F, NEW, ca("/CN=Src CA")),
            leaf_cert.clone(),
        ],
    );
    assert!(!absent_when(&leaf_cert, (C, F), (&tenant, &snap), true));
    assert!(absent_when(&leaf_cert, (C, F), (&tenant, &snap), false));
    // The tenant holds another certificate under the name, and the
    // snapshot has no key for its own: written or not, it stays out.
    let (tenant, snap) = sides(
        vec![cert(1, "src-ca", F, PEM, ca("/CN=Dst CA"))],
        vec![
            cert(1, "src-ca", F, NEW, ca("/CN=Src CA")),
            leaf_cert.clone(),
        ],
    );
    assert!(absent_when(&leaf_cert, (C, F), (&tenant, &snap), true));
    // With a key block it arrives when the plan writes it.
    let with_key = cert(1, "src-ca", F, NEW, with(ca("/CN=Src CA"), key()));
    let (tenant, snap) = sides(
        vec![cert(1, "src-ca", F, PEM, ca("/CN=Dst CA"))],
        vec![with_key, leaf_cert.clone()],
    );
    assert!(!absent_when(&leaf_cert, (C, F), (&tenant, &snap), true));
    assert!(absent_when(&leaf_cert, (C, F), (&tenant, &snap), false));
    // The same certificate under the name stays, written or not.
    let (tenant, snap) = sides(
        vec![cert(1, "src-ca", F, NEW, ca("/CN=Src CA"))],
        vec![
            cert(1, "src-ca", F, NEW, ca("/CN=Src CA")),
            leaf_cert.clone(),
        ],
    );
    assert!(!absent_when(&leaf_cert, (C, F), (&tenant, &snap), false));
}

/// The same chain as the pass asks about it, before anything is taken
/// out of a plan: the intermediate is written with a key, and its own
/// issuer is on neither side, so its replacement will not stay and the
/// issuer of the leaf counts as absent.
#[test]
fn a_ca_whose_own_issuer_is_absent_does_not_arrive() {
    let (tenant, snap) = sides(
        vec![cert(1, "mid-ca", F, PEM, ca("/CN=Dst Mid"))],
        vec![
            cert(1, "mid-ca", F, NEW, mid("/CN=Src Mid", "/CN=Src Root")),
            cert(2, "site", F, NEW, with(leaf("/CN=Src Mid"), key())),
        ],
    );
    let keys = BTreeSet::from([(F.to_string(), "mid-ca".to_string())]);
    let arrivals = Arrivals {
        sides: (&tenant.0, &snap),
        written: &|_, _| true,
        keys: &keys,
    };
    let site = cert(2, "site", F, NEW, with(leaf("/CN=Src Mid"), key()));
    assert!(issuer_absent(&site, (C, F), &arrivals).unwrap());
    // Two certificates that name each other as issuer end the question.
    let (tenant, snap) = sides(
        vec![
            cert(1, "a", F, PEM, ca("/CN=Dst A")),
            cert(3, "b", F, PEM, ca("/CN=Dst B")),
        ],
        vec![
            cert(1, "a", F, NEW, mid("/CN=A", "/CN=B")),
            cert(3, "b", F, NEW, mid("/CN=B", "/CN=A")),
            cert(2, "site", F, NEW, with(leaf("/CN=A"), key())),
        ],
    );
    let keys = BTreeSet::from([
        (F.to_string(), "a".to_string()),
        (F.to_string(), "b".to_string()),
    ]);
    let arrivals = Arrivals {
        sides: (&tenant.0, &snap),
        written: &|_, _| true,
        keys: &keys,
    };
    assert!(issuer_absent(&site, (C, F), &arrivals).unwrap());
}
