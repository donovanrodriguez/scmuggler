use super::*;
use crate::json::json;

fn product(api_name: &str, name: &str) -> &'static TenantCollection {
    api(api_name).unwrap().collection(name).unwrap()
}

/// A URL with user info is a secret for a resolver EDL and an SD-WAN
/// service endpoint (`secret_urls`), and the browser's applications
/// keep `urls`, `primaryUrl`, and `address` as they are listed.
#[test]
fn sec_review_a_browser_application_url_with_user_info_reaches_the_snapshot() {
    let apps = product("browser", "applications");
    let out = apps.canonicalize(vec![
        json!({"id": "i", "name": "intranet", "type": "private",
            "urls": ["https://svc:hunter2@intranet.example.com/"],
            "primaryUrl": "https://svc:hunter2@intranet.example.com/"}),
    ]);
    let text = out[0].to_string();
    assert!(!text.contains("hunter2"), "{text}");
}

/// A prefix filter id whose name the global and the local family both
/// hold stays in the rule as the source tenant's id (`IdRef::or`), and
/// nothing marks the rule as holding an id.
#[test]
fn sec_review_an_ambiguous_prefix_reference_leaves_an_unmarked_id_in_the_rule() {
    let rules = product("sdwan", "natpolicyrules");
    let mut items = vec![json!({"id": "1700000000000000001", "name": "r",
            "policyset": "set", "source_prefixes_id": "1700000000000000042"})];
    let name_of = |to: &str, id: &str| {
        (to == "natglobalprefixes" && id == "1700000000000000042").then(|| "pfx".to_string())
    };
    let has_name = |to: &str, name: &str| to == "natlocalprefixes" && name == "pfx";
    rules
        .localize_with(&mut items, &name_of, &has_name)
        .unwrap();
    let out = rules.canonicalize(items);
    let kept = out[0].to_string().contains("1700000000000000042");
    assert!(
        !kept || rules.holds_ids(&out[0]),
        "the snapshot holds the id and the rule is not marked: {}",
        out[0]
    );
}
