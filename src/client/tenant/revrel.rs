//! Review of the fixes of 2026-12-29: what a tenant-level write keeps out
//! of a server answer. A mutation killer, which passes.
use crate::auth::test_support::{authenticator, FakeClock};
use crate::client::ScmClient;
use crate::http::fake::FakeTransport;
use crate::json::json;

/// A value the user gave for a browser policy rule: at the path the
/// registry marks as listed in plain text a short one is no text to hide
/// in an answer, a long one is, and a short one at any other secret path
/// is hidden too.
#[test]
fn revrel_ok_a_given_tenant_level_value_is_hidden_by_the_listed_mark_of_its_collection() {
    let api = crate::scope::api("browser").unwrap();
    let c = api.collection("access-and-data-policy").unwrap();
    let listed = "controls.enterpriseBrowserPolicies.policies.value";
    assert!(c.secret.listed.contains(&listed));
    let header = "controls.customHttpHeader.customHeaderValue";
    assert!(c.secret.paths.contains(&header) && !c.secret.listed.contains(&header));
    let plain = crate::snapshot::plain;
    let mut body = json!({"name": "r", "controls": {
        "customHttpHeader": {"customHeaderValue": (plain("pin"))},
        "enterpriseBrowserPolicies": {"policies": [
            {"name": "A", "value": (plain("1"))},
            {"name": "B", "value": (plain("a long policy value"))}]}}});
    let transport = FakeTransport::default();
    let mut client = ScmClient::new(Box::new(transport), authenticator(&FakeClock::new()));
    client.decode_given(c, &mut body);
    let policies = &body["controls"]["enterpriseBrowserPolicies"]["policies"];
    assert_eq!(policies[0]["value"], "1");
    let mut hidden: Vec<&str> = client.also_hidden.iter().map(String::as_str).collect();
    hidden.sort_unstable();
    hidden.dedup();
    assert_eq!(hidden, ["a long policy value", "pin"]);
}
