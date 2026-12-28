use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::json::json;

const STORED: &str =
    "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

/// The client's own check of a tenant-level body (`tenant_body`, the
/// second line behind the planner) lets a stored-form text at a secret
/// path through, for a client that was never told to work with stored
/// secrets. Before item 52 any value there was refused.
#[test]
fn rev52_sec_the_client_refuses_a_tenant_level_body_with_a_stored_secret() {
    let c = crate::scope::LOG_FORWARDING
        .collections
        .iter()
        .find(|c| c.secret.paths.contains(&"destination.profileToken"))
        .expect("a log forwarding collection with a token");
    let typed = json!({"destination": {"displayName": "d", "profileToken": "typed by hand"}});
    assert!(tenant_body(c, &typed, true).is_err(), "the control");
    let stored = json!({"destination": {"displayName": "d", "profileToken": STORED}});
    assert!(
        tenant_body(c, &stored, true).is_err(),
        "a tenant-level write body with a stored-form token passes the client's check"
    );
}

/// A text in the stored form at a path the registry does not list as a
/// secret (a Panorama `-AQ==` value that `convert` carried over in a
/// field typed `s`, or a text typed into an older snapshot) is sent by a
/// client that was never told to work with stored secrets, while the
/// plan prints `<secret>` in its place (`snapshot::masked` masks by
/// form anywhere). `may_send` looks at the registry's secret paths
/// alone, so what is masked in the plan and what the gate holds back
/// are two different sets.
#[test]
fn rev52_sec_a_stored_form_outside_the_secret_paths_is_not_sent_without_the_gate() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    t.respond(
        201,
        r#"{"id": "00000000-0000-4000-8000-0000000000a1", "name": "a"}"#,
    );
    let mut c = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
    assert!(!c.stored_secrets());
    let (_, addresses) = collection_named("addresses").unwrap();
    let object = json!({"name": "a", "fqdn": "a.example.com", "description": STORED});
    // What the plan shows of this object holds no trace of the value.
    let shown = crate::snapshot::masked(&object).to_string();
    assert!(!shown.contains("-AQ=="), "{shown}");
    let result = c.create(addresses, "All", &object);
    let sent: Vec<String> = t
        .all_requests()
        .iter()
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .filter(|body| body.contains(STORED))
        .collect();
    assert!(
        result.is_err() && sent.is_empty(),
        "a stored-form text was sent by a client without stored secrets: {sent:?}"
    );
}
