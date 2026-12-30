//! Review of the one rule for a secret that cannot be compared
//! (`Unseen`): the two tests it replaced, as they were written in
//! `diff::differ` and in the import planner, against the new functions on
//! generated pairs.

use super::*;
use crate::json::json;

const SECRETS: &[&str] = &["bind_password", "server.secret", "auth.keys.key"];
const STORED: &str =
    "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

/// The test of `diff::differ` for a pair of which a side holds a plain
/// form, as it was before the refactor.
fn old_seen_to_differ(a: &Value, b: &Value, secrets: &[&str]) -> bool {
    let (at_a, at_b) = (secret_values(a, secrets), secret_values(b, secrets));
    let hidden = |v: &Value| v.as_str() == Some(SECRET_PLACEHOLDER);
    let unknown = |x: &Value, y: &Value| {
        (hidden(x) && plain_text(y).is_some()) || (hidden(y) && plain_text(x).is_some())
    };
    at_a.len() != at_b.len()
        || at_a
            .iter()
            .zip(&at_b)
            .any(|(x, y)| x != y && !unknown(x, y))
}

/// `only_unseen_secrets_differ` of the import planner, as it was.
fn old_only_unseen_secrets_differ(old: &Value, new: &Value, secrets: &[&str]) -> bool {
    let hidden = |v: &Value| {
        let mut v = v.clone();
        hide_secret_values(&mut v, secrets);
        v
    };
    if secrets.is_empty() || hidden(old) != hidden(new) {
        return false;
    }
    let theirs = secret_values(old, secrets);
    let ours = secret_values(new, secrets);
    theirs.len() == ours.len()
        && theirs
            .iter()
            .zip(&ours)
            .all(|(t, o)| t == o || t.as_str() == Some(SECRET_PLACEHOLDER))
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

fn secret(rng: &mut Rng) -> Option<Value> {
    Some(match rng.next() % 9 {
        0 => return None,
        1 | 2 => Value::from(SECRET_PLACEHOLDER),
        3 => Value::from(plain("one")),
        4 => Value::from(plain("two")),
        5 => Value::from(STORED),
        6 => Value::from("typed by hand"),
        7 => Value::Null,
        _ => Value::from(plain("")),
    })
}

fn object(rng: &mut Rng) -> Value {
    let mut v =
        json!({"name": "o", "base": (["dc=a", "dc=b"][usize::from(rng.next().is_multiple_of(5))])});
    let fields = v.as_object_mut().unwrap();
    if let Some(s) = secret(rng) {
        fields.insert("bind_password".to_string(), s);
    }
    let mut servers = Vec::new();
    for name in ["a", "b"].iter().take((rng.next() % 3) as usize) {
        let mut server = json!({"name": (*name)});
        if let Some(s) = secret(rng) {
            server
                .as_object_mut()
                .unwrap()
                .insert("secret".to_string(), s);
        }
        servers.push(server);
    }
    if !rng.next().is_multiple_of(4) {
        fields.insert("server".to_string(), Value::Array(servers));
    }
    if rng.next().is_multiple_of(3) {
        let key = secret(rng).unwrap_or(Value::Null);
        fields.insert("auth".to_string(), json!({"keys": [{"key": key}]}));
    }
    v
}

/// The refactor changed neither test: on generated pairs the functions
/// with `Unseen` answer as the code they replaced, with the secret paths
/// and without any.
#[test]
fn rev5b_ok_the_one_rule_for_an_unseen_secret_answers_as_the_two_it_replaced() {
    let mut rng = Rng(0x5EED_5B5B_0000_0002);
    let (mut differ, mut unseen, mut pairs) = (0, 0, 0);
    for round in 0..6_000 {
        let a = object(&mut rng);
        // Often the same object with one side's secrets drawn again.
        let b = match round % 3 {
            0 => object(&mut rng),
            _ => {
                let mut b = a.clone();
                if let Some(s) = secret(&mut rng) {
                    b.as_object_mut()
                        .unwrap()
                        .insert("bind_password".to_string(), s);
                }
                b
            }
        };
        for secrets in [SECRETS, &[][..]] {
            let old = old_seen_to_differ(&a, &b, secrets);
            let new = secrets_seen_to_differ(&a, &b, secrets, Unseen::AgainstPlain);
            assert_eq!(old, new, "{a}\n{b}");
            let old = old_only_unseen_secrets_differ(&a, &b, secrets);
            let new = differ_at_most_in_unseen_secrets(&a, &b, secrets, Unseen::OnFirst);
            assert_eq!(old, new, "{a}\n{b}");
            differ += usize::from(secrets_seen_to_differ(
                &a,
                &b,
                secrets,
                Unseen::AgainstPlain,
            ));
            unseen += usize::from(new && a != b);
            pairs += 1;
        }
    }
    assert!(differ > 500 && differ < pairs - 500, "{differ} of {pairs}");
    assert!(
        unseen > 100,
        "the control: {unseen} pairs differ only unseen"
    );
}

/// The two kinds are not one: against a tenant its placeholder hides a
/// stored secret, a typed text, and no text at all, which between two
/// sides are differences; and the placeholder of the second side hides
/// nothing against a tenant.
#[test]
fn rev5b_ok_the_two_kinds_of_unseen_differ_where_they_should() {
    let with = |secret: Value| json!({"name": "o", "bind_password": secret});
    let hidden = with(Value::from(SECRET_PLACEHOLDER));
    for other in [Value::from(STORED), Value::from("typed"), Value::Null] {
        let other = with(other);
        assert!(secrets_seen_to_differ(
            &hidden,
            &other,
            SECRETS,
            Unseen::AgainstPlain
        ));
        assert!(secrets_seen_to_differ(
            &other,
            &hidden,
            SECRETS,
            Unseen::AgainstPlain
        ));
        assert!(!secrets_seen_to_differ(
            &hidden,
            &other,
            SECRETS,
            Unseen::OnFirst
        ));
        assert!(secrets_seen_to_differ(
            &other,
            &hidden,
            SECRETS,
            Unseen::OnFirst
        ));
    }
    let given = with(Value::from(plain("one")));
    assert!(!secrets_seen_to_differ(
        &given,
        &hidden,
        SECRETS,
        Unseen::AgainstPlain
    ));
    assert!(secrets_seen_to_differ(
        &given,
        &hidden,
        SECRETS,
        Unseen::OnFirst
    ));
    // A secret place that only one side has is seen, whatever the kind.
    let none = json!({"name": "o"});
    for kind in [Unseen::AgainstPlain, Unseen::OnFirst] {
        assert!(secrets_seen_to_differ(&hidden, &none, SECRETS, kind));
        assert!(!differ_at_most_in_unseen_secrets(
            &hidden, &none, SECRETS, kind
        ));
        // Equal objects differ in nothing, and that counts as "at most".
        assert!(differ_at_most_in_unseen_secrets(
            &given, &given, SECRETS, kind
        ));
    }
}
