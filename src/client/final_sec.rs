use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::json::json;

fn client(t: &FakeTransport) -> ScmClient {
    ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
}

/// Since items 58 and 59 a write carries secrets as their text. The API
/// words a refusal with part of a value (seen live on 2026-12-24 for a
/// passphrase that is too long), and the client hides a sent text only
/// as one whole string, so the start of the secret is in the error.
#[test]
fn final_sec_a_refusal_that_echoes_a_cut_secret_does_not_show_its_start() {
    let (_, c) = collection_named("radius-server-profiles").unwrap();
    let secret = "Sup3rSecretRadiusKey-0123456789abcdefXYZ";
    let profile = json!({"name": "r", "server": [{"name": "s1",
            "ip_address": "192.0.2.1", "port": 1812,
            "secret": (crate::snapshot::plain(secret))}]});
    assert_eq!(write_refusal(c, "Mid", &profile), None);
    let t = FakeTransport::default();
    let answer = format!(
        "secret '{}' Node can be at most 31 characters",
        &secret[..31]
    );
    t.respond(200, &token_body("tok-1", 900))
        .respond(400, &answer);
    let e = client(&t)
        .with_stored_secrets(true)
        .create_in(c, Container::Folder("Mid"), &profile)
        .unwrap_err();
    let text = format!("{e} {e:?}");
    assert!(!text.contains(&secret[..12]), "{text}");
}

/// `scep_challenge.fixed` is a password by the registry, under a key
/// whose name holds no secret word. A challenge under eight characters
/// that the API echoes is printed, because only the key name and the
/// length decide what is hidden, and not the registry path.
#[test]
fn final_sec_a_short_secret_at_a_registry_secret_path_is_hidden_in_a_refusal() {
    let (_, c) = collection_named("scep-profiles").unwrap();
    let profile = json!({"name": "s",
            "scep_challenge": {"fixed": (crate::snapshot::plain("Zq7!xW"))}});
    assert_eq!(write_refusal(c, "Mid", &profile), None);
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900))
        .respond(400, "challenge 'Zq7!xW' is invalid");
    let e = client(&t)
        .with_stored_secrets(true)
        .create_in(c, Container::Folder("Mid"), &profile)
        .unwrap_err();
    let text = format!("{e} {e:?}");
    assert!(!text.contains("Zq7!xW"), "{text}");
}

/// The password of a local user is read by id and is a hash the API
/// never takes back. A hash `is_password_hash` does not know (a scheme
/// name over three characters) is wrapped into the plain form by
/// `encode_listed_secrets`, which makes it a text a write sends: an
/// update would set the user's password to the hash string.
#[test]
fn final_sec_a_password_read_by_id_is_never_kept_as_a_text_a_write_sends() {
    let (_, c) = collection_named("local-users").unwrap();
    let hash = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG";
    let mut user = json!({"name": "u", "folder": "Mid", "password": (hash)});
    crate::snapshot::encode_listed_secrets(&mut user, c.secret.paths);
    let kept = crate::snapshot::canonicalize_keeping(vec![user], c, true);
    assert!(
        !crate::snapshot::is_sendable_secret(&kept[0]["password"]),
        "a hash is held as a sendable text"
    );
    assert!(c.holds_unsendable_secret(&kept[0]));
}
