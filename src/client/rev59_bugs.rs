use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::json::json;

/// Since item 59 an export keeps the parameter values of an HTTP server
/// profile and the app settings of an agent profile, which are words
/// such as `no`, `yes`, or `1`. The answer to a refused write must
/// still be readable: such a word is no credential the server echoed.
#[test]
fn rev59_bug_a_refusal_stays_readable_when_a_kept_value_is_a_common_word() {
    let (_, c) = collection_named("http-server-profiles").unwrap();
    let profile = json!({"name": "hook",
            "server": [{"name": "s1", "address": "192.0.2.5"}],
            "format": {"system": {"params": [
                {"name": "retry", "value": (crate::snapshot::plain("no"))},
                {"name": "version", "value": (crate::snapshot::plain("1"))}]}}});
    let refusal = r#"{"_errors":[{"code":"API_I00013","message":"Node can be at most 31 characters","details":{}}],"_request_id":"r-1"}"#;
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900))
        .respond(400, refusal);
    let e = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
        .with_stored_secrets(true)
        .create_in(c, Container::Folder("Mid"), &profile)
        .unwrap_err();
    let text = e.to_string();
    assert!(text.contains("Node can be at most 31 characters"), "{text}");
}
