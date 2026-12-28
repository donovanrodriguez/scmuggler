use super::*;
use crate::json::json;

fn of(a: &str, c: &str) -> &'static TenantCollection {
    api(a).unwrap().collection(c).unwrap()
}

/// A pattern whose own name starts with the name of another collection
/// of the reference comes back as the object of that collection.
#[test]
fn rev71_sec_a_name_with_a_collection_in_front_means_the_object_it_is() {
    let c = of("dlp", "data-profiles");
    let name_of = |to: &str, id: &str| match (to, id) {
        ("data-patterns", "11") => Some("dictionaries/HR".to_string()),
        ("dictionaries", "22") => Some("HR".to_string()),
        _ => None,
    };
    let has_name = |to: &str, name: &str| {
        matches!(
            (to, name),
            ("data-patterns", "dictionaries/HR") | ("dictionaries", "HR")
        )
    };
    let mut items = vec![json!({"name": "p", "detection_rules": [{"rule_item": {"id": "11"}}]})];
    c.localize_with(&mut items, &name_of, &has_name).unwrap();
    let known = |to: &str, name: &str| match (to, name) {
        ("data-patterns", "dictionaries/HR") => Some(("11".to_string(), None)),
        ("dictionaries", "HR") => Some(("22".to_string(), None)),
        _ => None,
    };
    let sent = c.fill_refs(items.remove(0), &known).unwrap().to_string();
    assert!(sent.contains("\"11\""), "another object is named: {sent}");
}

/// The IP and UDP rules of an application definition have no schema
/// and can hold ids of prefix filters, which are ids of the source
/// tenant.
#[test]
fn rev71_sec_ids_in_the_rules_of_an_application_keep_it_in_its_tenant() {
    let c = of("sdwan", "appdefs-custom");
    for key in ["ip_rules", "udp_rules"] {
        let mut v = json!({"display_name": "app", "app_type": "custom"});
        v.as_object_mut().unwrap().insert(
            key.to_string(),
            json!([{"dest_filters": ["15184213911980227"]}]),
        );
        assert!(c.holds_ids(&v), "{key}");
    }
}
