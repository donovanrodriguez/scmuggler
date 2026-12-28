use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::json::json;

const ID: &str = "11111111-2222-3333-4444-555555555555";

fn client(t: &FakeTransport) -> ScmClient {
    ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
}

/// Items 53 and 59 together: the answer by id of a local user is put
/// into the item before `encode_listed_secrets` runs. A hash that
/// `is_password_hash` does not know (a scheme name of more than three
/// characters, a `+` or `-` in it) is then taken for a listed text,
/// kept in the plain form, and a write would send the hash text as the
/// user's password.
#[test]
fn final_bug_a_hash_of_an_unknown_scheme_is_never_a_text_to_send_back() {
    let (_, c) = collection_named("local-users").unwrap();
    let hash = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG";
    let mut user = json!({"name": "u", "folder": "Mid", "password": hash});
    crate::snapshot::encode_listed_secrets(&mut user, c.secret.paths);
    let kept = crate::snapshot::canonicalize_keeping(vec![user], c, true);
    assert!(
        c.holds_unsendable_secret(&kept[0]),
        "the hash of the answer by id is kept as a text a write sends: {}",
        crate::snapshot::masked(&kept[0])
    );
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900)).respond(200, "{}");
    let sent =
        client(&t)
            .with_stored_secrets(true)
            .update_in(c, ID, Container::Folder("Mid"), &kept[0]);
    let bodies: Vec<String> = t
        .requests()
        .iter()
        .map(|r| String::from_utf8_lossy(&r.body).to_string())
        .collect();
    assert!(
        !bodies.iter().any(|b| b.contains("argon2id")),
        "the hash went out as the password ({sent:?}): {bodies:?}"
    );
}

/// Item 56: a password scmuggler made is for a user an import creates.
/// `holds_unsendable_secret` lets it through for any write, so the
/// client's second line does not stop an update that would set a new
/// password for a user the tenant has.
#[test]
fn final_bug_an_update_never_carries_a_made_password() {
    let (_, c) = collection_named("local-users").unwrap();
    let made = crate::snapshot::new_password(&[7; 16]);
    let user = json!({"name": "u", "password": (made.clone())});
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900)).respond(200, "{}");
    let sent = client(&t).update_in(c, ID, Container::Folder("Mid"), &user);
    assert!(matches!(sent, Err(ClientError::BadArgument(_))), "{sent:?}");
    assert!(t.all_requests().is_empty(), "something was sent");
}

/// Items 58 and 59 together: `decode_plain` hides a decoded text of
/// fewer than eight characters only under a key named like a secret.
/// The SCEP challenge is a secret under the key `fixed`, so a short
/// one that a refusal echoes is in the error on stderr.
#[test]
fn final_bug_a_short_decoded_secret_is_not_shown_in_a_refusal() {
    let (_, c) = collection_named("scep-profiles").unwrap();
    let secret = "Zq7-xyz";
    let profile = json!({"name": "s",
            "scep_challenge": {"fixed": (crate::snapshot::plain(secret))}});
    assert_eq!(write_refusal(c, "Mid", &profile), None);
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900))
        .respond(400, &format!("value '{secret}' is invalid"));
    let e = client(&t)
        .with_stored_secrets(true)
        .create_in(c, Container::Folder("Mid"), &profile)
        .unwrap_err();
    let text = format!("{e} {e:?}");
    assert!(!text.contains(secret), "{text}");
}
