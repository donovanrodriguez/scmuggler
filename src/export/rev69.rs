use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::json::json;

const ID: &str = "11111111-2222-3333-4444-555555555555";
const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";

/// A key export the API refuses (a service account that may only
/// read, a key that may not be exported) says nothing about whether
/// the certificate has a key. The tenant side of an import marks such
/// a certificate as one without a key all the same, and since item 69
/// every write that needs the key of a certificate so marked is left
/// out, for every snapshot.
#[test]
fn rev69_a_refused_key_export_does_not_mark_the_certificate_as_keyless() {
    let (_, certs) = client::collection_named("certificates").unwrap();
    for status in [400, 403] {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900)).respond(
            status,
            r#"{"_errors":[{"code":"E","message":"refused"}],"_request_id":"x"}"#,
        );
        let mut client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        let mut keys = KeysRead::new(true).unwrap();
        let mut items = vec![json!({"id": ID, "name": "c", "public_key": PEM})];
        keys.read(&mut client, certs, &mut items, &|_| false)
            .unwrap();
        assert!(
            items[0].get("private_key").is_none(),
            "HTTP {status}: {}",
            items[0]
        );
    }
}
