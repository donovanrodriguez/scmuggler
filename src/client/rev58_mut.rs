use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::json::json;

fn client(t: &FakeTransport) -> ScmClient {
    ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
}

fn radius(secret: &str) -> Value {
    json!({"name": "r", "protocol": {"PAP": {}},
               "server": [{"name": "s1", "ip_address": "192.0.2.11", "port": 1812,
                           "secret": (crate::snapshot::plain(secret))}]})
}

#[test]
fn rev58_mut_an_answer_that_echoes_a_decoded_secret_does_not_show_it() {
    let (_, c) = collection_named("radius-server-profiles").unwrap();
    for secret in ["Zq7-plain-radius-text", "Zq7!"] {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(400, &format!("secret {secret} is invalid"));
        let e = client(&t)
            .with_stored_secrets(true)
            .create_in(c, Container::Folder("Mid"), &radius(secret))
            .unwrap_err();
        assert!(matches!(e, ClientError::Status { .. }), "{e:?}");
        let sent = t.requests();
        let body = String::from_utf8_lossy(&sent[1].body).to_string();
        assert!(body.contains(secret) && !body.contains("scmx1-"), "{body}");
        let text = format!("{e} {e:?}");
        assert!(!text.contains(secret), "{text}");
        assert!(text.contains("<hidden>"), "{text}");
    }
}

/// Without the flag of a run that works with secrets, a plain secret
/// is refused before anything is sent.
#[test]
fn rev58_mut_a_plain_secret_is_not_sent_by_a_run_without_secrets() {
    let (_, c) = collection_named("radius-server-profiles").unwrap();
    let t = FakeTransport::default();
    let e = client(&t)
        .create_in(
            c,
            Container::Folder("Mid"),
            &radius("Zq7-plain-radius-text"),
        )
        .unwrap_err();
    assert!(matches!(e, ClientError::BadArgument(_)), "{e:?}");
    assert!(t.all_requests().is_empty(), "something was sent");
}
