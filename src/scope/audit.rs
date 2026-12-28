use super::*;
use crate::json::json;

/// A Device Security group directly under the top-level group lists
/// the tenant's name as its `parent`, which `localize` removes
/// (`top_parent`). The update request of the spec
/// (`UpdateOrganizationGroupItem`) says of `parent`: "Empty or `null`
/// moves it directly under the top-level group. Omit it to leave the
/// group where it is." An update of a group that the snapshot holds at
/// the top and the tenant holds below another group therefore sends no
/// `parent`, the API leaves the group where it is, the run reports the
/// update as applied, and every later import plans it again.
#[test]
fn audit_an_update_of_a_top_group_moves_it_to_the_top() {
    let groups = IOT.collection("groups").unwrap();
    let mut raw = vec![
        json!({"name": "region", "parent": "Example Tenant", "type": "group"}),
        json!({"name": "g", "parent": "Example Tenant", "type": "group"}),
    ];
    groups.localize(&mut raw, &|_, _| None).unwrap();
    let wanted = groups.canonical_one(raw[1].clone());
    let current = json!({"name": "g", "parent": "region"});
    let body = groups.sent_for(true, &wanted);
    let old = groups.sent_for(true, &groups.canonical_one(current));
    assert_ne!(body, old, "the plan sees a difference to send");
    assert!(
        matches!(body.get("parent"), Some(Value::Null)) || body["parent"] == json!(""),
        "the update body {body} omits `parent`, which leaves the group under `region`"
    );
}
