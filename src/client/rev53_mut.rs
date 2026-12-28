use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::json::json;

const ID: &str = "11111111-2222-3333-4444-555555555555";
const HASH: &str = "$5$salt$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn client(t: &FakeTransport) -> ScmClient {
    ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
}

/// The read by id refuses an id that is no UUID before anything is
/// sent, gives the value of a key the answer holds, and gives nothing
/// for a key that is `null` or missing.
#[test]
fn rev53_mut_a_secret_by_id_needs_a_uuid_and_skips_a_null() {
    let (_, c) = collection_named("local-users").unwrap();
    assert_eq!(c.secrets_by_id, ["password"]);
    let t = FakeTransport::default();
    let e = client(&t).secrets_by_id(c, "../folders").unwrap_err();
    assert!(matches!(e, ClientError::BadArgument(_)), "{e}");
    assert!(t.all_requests().is_empty(), "something was sent");

    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900)).respond(
        200,
        &json!({"id": ID, "name": "u", "password": HASH}).to_string(),
    );
    let found = client(&t).secrets_by_id(c, ID).unwrap();
    assert_eq!(found, vec![("password", Value::from(HASH))]);
    let sent = t.requests();
    assert_eq!(sent[1].method, Method::Get);
    assert!(
        sent[1].url.ends_with(&format!("/local-users/{ID}")),
        "{}",
        sent[1].url
    );

    for answer in [
        json!({"id": ID, "name": "u", "password": null}),
        json!({"id": ID, "name": "u"}),
    ] {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &answer.to_string());
        let found = client(&t).secrets_by_id(c, ID).unwrap();
        assert!(found.is_empty(), "{found:?}");
    }
}
