use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::json::json;

const STORED: &str =
    "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
const ID: &str = "11111111-2222-3333-4444-555555555555";

fn client(t: &FakeTransport) -> ScmClient {
    ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
}

fn radius() -> Value {
    json!({"name": "r", "protocol": {"PAP": {}},
               "server": [{"name": "s1", "ip_address": "192.0.2.11", "port": 1812, "secret": STORED}]})
}

fn refused(e: &ClientError) -> bool {
    matches!(e, ClientError::BadArgument(_)) && e.to_string().contains("stored secret")
}

#[test]
fn rev52_mut_an_update_by_id_refuses_a_stored_secret_unless_the_run_works_with_them() {
    let (_, c) = collection_named("radius-server-profiles").unwrap();
    let t = FakeTransport::default();
    let e = client(&t)
        .update_in(c, ID, Container::Folder("Mid"), &radius())
        .unwrap_err();
    assert!(refused(&e), "{e}");
    assert!(t.all_requests().is_empty(), "something was sent");
    t.respond(200, &token_body("tok-1", 900))
        .respond(200, &radius().to_string());
    client(&t)
        .with_stored_secrets(true)
        .update_in(c, ID, Container::Folder("Mid"), &radius())
        .unwrap();
    let sent = t.requests();
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(sent[1].method, Method::Put);
    assert!(String::from_utf8_lossy(&sent[1].body).contains(STORED));
}

#[test]
fn rev52_mut_an_update_by_name_refuses_a_stored_secret_before_anything_is_sent() {
    let (_, c) = collection_named("agent-profiles").unwrap();
    assert_eq!(c.write.address, Address::Name);
    let profile = json!({"name": "p", "agent_ui": {"passcode": STORED}});
    let t = FakeTransport::default();
    let e = client(&t)
        .update_named(c, "Mobile Users", &profile)
        .unwrap_err();
    // Since item 69 an agent profile has no update at all, which is
    // refused before the secret is looked at.
    assert!(matches!(e, ClientError::BadArgument(_)), "{e}");
    assert!(t.all_requests().is_empty(), "something was sent");
}

/// The one collection that is replaced whole and has a secret sends
/// only the keys its request takes (since 2026-12-24), so the stored
/// secret of the listed object is no part of the write.
#[test]
fn rev52_mut_a_whole_object_replace_never_carries_the_stored_secret() {
    let (_, c) = collection_named("shared-infrastructure-settings").unwrap();
    assert_eq!(c.write.address, Address::Whole);
    let settings = json!({"api_key": STORED, "infra_bgp_as": "65000"});
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    t.respond_shaped(200, "{}");
    client(&t).replace(c, "Shared", &settings).unwrap();
    let sent = t.shaped_requests();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        String::from_utf8_lossy(&sent[0].body),
        r#"{"infra_bgp_as":"65000"}"#
    );
}

/// A refusal that repeats the request must not put the stored secret
/// of that request into the error, wherever in the body it sat.
#[test]
fn rev52_mut_an_answer_that_echoes_the_request_shows_no_stored_secret() {
    let (_, c) = collection_named("radius-server-profiles").unwrap();
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900))
        .respond(400, &format!("secret {STORED} is invalid"));
    let e = client(&t)
        .with_stored_secrets(true)
        .create_in(c, Container::Folder("Mid"), &radius())
        .unwrap_err();
    assert!(matches!(e, ClientError::Status { .. }), "{e:?}");
    let text = format!("{e} {e:?}");
    assert!(!text.contains("-AQ=="), "{text}");
    assert!(text.contains("<hidden>"), "{text}");
}
