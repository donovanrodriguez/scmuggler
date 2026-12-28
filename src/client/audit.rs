use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;

/// Every `ClientError` that quotes the server's answer
/// (`body_snippet`) prints it on stderr. An error page that echoes the
/// request headers (a proxy, a WAF, a debug page of a gateway) puts the
/// bearer token into the message; the client holds the token and could
/// take it out.
#[test]
fn audit_an_error_answer_that_reflects_the_bearer_token_does_not_reach_the_error() {
    const TOKEN: &str = "eyJhbGciOiJSUzI1NiJ9.reflected-access-token-value";
    for status in [400, 403, 500] {
        let t = FakeTransport::default();
        t.respond(200, &token_body(TOKEN, 900));
        t.respond(
            status,
            &format!("<pre>request headers: Authorization: Bearer {TOKEN}</pre>"),
        );
        let mut c = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        let err = c
            .list_all("/config/objects/v1/addresses", "Shared", &[])
            .unwrap_err();
        let text = format!("{err} {err:#?}");
        assert!(
            !text.contains("reflected-access-token-value"),
            "HTTP {status}: the error prints the access token: {text}"
        );
    }
}
