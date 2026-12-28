use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::json::json;

const ID: &str = "11111111-2222-3333-4444-555555555555";
const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
const KEY: &str =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\nBBBB\n-----END ENCRYPTED PRIVATE KEY-----";
const PASS: &str = "scmk1-0123456789abcdef01234567";

fn client(t: &FakeTransport) -> ScmClient {
    ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
}

fn certs() -> &'static Collection {
    collection_named("certificates").unwrap().1
}

/// The lab tenant answered a refused key import with HTTP 400 and
/// still created the certificate, without its key. The outcome of
/// such an answer is therefore not "not applied": the report must not
/// tell the user that nothing changed.
#[test]
fn rev54_bug_a_refused_key_import_is_not_reported_as_not_applied() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900)).respond(
        400,
        r#"{"_errors":[{"code":"API_I00013","message":"passphrase is invalid"}]}"#,
    );
    let mut c = client(&t).with_stored_secrets(true);
    let cert = json!({"name": "a", "public_key": PEM, "private_key": KEY, "passphrase": PASS});
    let err = c.create(certs(), "Shared", &cert).unwrap_err();
    assert_eq!(t.requests().len(), 2, "the import was sent");
    assert_ne!(
        err.write_outcome(),
        WriteOutcome::NotApplied,
        "the API can leave the certificate behind without its key: {err}"
    );
}

/// The export of a key reads and changes nothing. After a stop was
/// asked for it is not sent, like every other read of an export.
#[test]
fn rev54_bug_an_interrupted_export_asks_for_no_further_key() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900))
        .respond(200, &json!({"certificate": PEM}).to_string());
    let stop = crate::interrupt::Interrupt::new();
    let mut c = client(&t).with_interrupt(stop.clone());
    stop.request();
    let result = c.export_key(certs(), ID, PASS);
    assert!(
        matches!(result, Err(ClientError::Interrupted { .. })),
        "{result:?}"
    );
    assert!(t.requests().is_empty(), "{:?}", t.requests());
}

/// The export of a key is a read under the method POST: it is safe to
/// repeat, so a passing HTTP 502 or a lost connection must not end an
/// export that has read the tenant for minutes.
#[test]
fn rev54_bug_the_export_of_a_key_is_repeated_like_a_read() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900))
        .respond(200, &json!({"certificate": PEM}).to_string());
    client(&t).export_key(certs(), ID, PASS).unwrap();
    let reqs = t.requests();
    assert!(reqs[1].url.ends_with(":export"), "{}", reqs[1].url);
    assert!(
        reqs[1].retry_safe,
        "a key export is sent once and never repeated"
    );
}
