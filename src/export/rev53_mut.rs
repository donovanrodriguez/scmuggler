use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::json::json;

const ID: &str = "11111111-2222-3333-4444-555555555555";
const HASH: &str = "$5$salt$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn client(t: &FakeTransport) -> ScmClient {
    ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
}

/// An object the listing shows without the key, one without a UUID
/// id, and a collection without such keys cost no request and stay as
/// listed.
#[test]
fn rev53_mut_only_a_masked_object_with_a_uuid_is_read_by_id() {
    let (_, users) = client::collection_named("local-users").unwrap();
    let (_, tags) = client::collection_named("tags").unwrap();
    let listed = vec![
        json!({"id": ID, "name": "no-password"}),
        json!({"id": "not-a-uuid", "name": "odd-id", "password": "********"}),
        json!({"name": "no-id", "password": "********"}),
    ];
    let t = FakeTransport::default();
    let mut items = listed.clone();
    let mut read = SecretsById::new();
    read_secrets_by_id(&mut client(&t), users, &mut items, &mut read).unwrap();
    assert_eq!(items, listed);
    assert!(t.all_requests().is_empty(), "{:?}", t.all_requests());
    let mut items = vec![json!({"id": ID, "name": "t", "password": "x"})];
    read_secrets_by_id(&mut client(&t), tags, &mut items, &mut read).unwrap();
    assert!(t.all_requests().is_empty() && read.is_empty());
}

/// The answer by id replaces the mask, one answer serves every
/// listing of the object, and a `null` in the answer leaves the mask.
#[test]
fn rev53_mut_one_read_by_id_serves_every_listing_of_an_object() {
    let (_, users) = client::collection_named("local-users").unwrap();
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900)).respond(
        200,
        &json!({"id": ID, "name": "u", "password": HASH}).to_string(),
    );
    let mut c = client(&t);
    let mut read = SecretsById::new();
    for _ in 0..2 {
        let mut items = vec![json!({"id": ID, "name": "u", "password": "********"})];
        read_secrets_by_id(&mut c, users, &mut items, &mut read).unwrap();
        assert_eq!(items[0]["password"], HASH);
    }
    assert_eq!(t.requests().len(), 2, "{:?}", t.requests());

    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900)).respond(
        200,
        &json!({"id": ID, "name": "u", "password": null}).to_string(),
    );
    let mut items = vec![json!({"id": ID, "name": "u", "password": "********"})];
    read_secrets_by_id(&mut client(&t), users, &mut items, &mut SecretsById::new()).unwrap();
    assert_eq!(items[0]["password"], "********");
}
