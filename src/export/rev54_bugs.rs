use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::json::json;

const ID: &str = "11111111-2222-3333-4444-555555555555";
const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";

/// A service account that may read and not export (HTTP 403), or a
/// certificate that went away after it was listed (HTTP 404), leaves
/// that certificate without its key, with the warning. It does not end
/// the whole export: until this change an export needed no more than
/// read access, and there is no flag that leaves the keys out.
#[test]
fn rev54_bug_a_key_export_that_is_refused_with_403_or_404_does_not_end_the_export() {
    let (_, certs) = client::collection_named("certificates").unwrap();
    for status in [403, 404] {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900)).respond(
            status,
            r#"{"_errors":[{"code":"E","message":"refused"}],"_request_id":"x"}"#,
        );
        let mut client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        let mut keys = KeysRead::new(false).unwrap();
        let mut items = vec![json!({"id": ID, "name": "c", "public_key": PEM})];
        let result = keys.read(&mut client, certs, &mut items, &|_| false);
        assert!(result.is_ok(), "HTTP {status}: {result:?}");
        assert!(items[0].get("private_key").is_none());
        assert_eq!(keys.warnings().len(), 1, "HTTP {status}");
    }
}
