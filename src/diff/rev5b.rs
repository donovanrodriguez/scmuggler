//! Review of the comparison that takes what the server adds for no
//! difference: where the rule ends.

use super::*;
use crate::json::json;

fn place(collection: &'static str, scope: Scope) -> Place {
    Place {
        folder: "Shared".to_string(),
        collection,
        scope,
    }
}

/// A tenant-level collection can have the name of a collection of folder
/// config (`tags`, `applications`, `sites`). Its objects are compared as
/// they are: no rule of the folder registry and no override mark applies
/// to them.
#[test]
fn rev5b_ok_a_tenant_level_object_is_compared_as_it_is_whatever_its_collection_is_called() {
    for name in ["tags", "applications", "ike-gateways", "ipsec-tunnels"] {
        assert!(client::collection_named(name).is_some(), "{name}");
        let bare = json!({"name": "t"});
        for added in [
            json!({"name": "t", "override": true}),
            json!({"name": "t", "ipv6": false}),
        ] {
            let at = place(name, Scope::Tenant);
            assert!(differ(&at, &bare, &added), "{name}: {added}");
            assert!(differ(&at, &added, &bare), "{name}: {added}");
        }
        // In a snippet the rule of folder config holds.
        let at = place(name, Scope::Snippet);
        assert!(!differ(&at, &bare, &json!({"name": "t", "override": true})));
    }
}

/// The mark is the top-level `override: true` and nothing else: `false`,
/// another value, and a nested key of that name are content, and so is
/// every difference next to the mark.
#[test]
fn rev5b_ok_only_the_top_level_true_mark_is_no_difference() {
    let at = place("services", Scope::Folder);
    let plain = json!({"name": "s", "protocol": {"tcp": {"port": "80"}}});
    let marked = json!({"name": "s", "override": true, "protocol": {"tcp": {"port": "80"}}});
    assert!(!differ(&at, &plain, &marked));
    for other in [
        json!({"name": "s", "override": false, "protocol": {"tcp": {"port": "80"}}}),
        json!({"name": "s", "override": "true", "protocol": {"tcp": {"port": "80"}}}),
        json!({"name": "s", "protocol": {"tcp": {"port": "80", "override": true}}}),
        json!({"name": "s", "override": true, "protocol": {"tcp": {"port": "81"}}}),
        json!({"name": "s", "override": true, "override_loc": "All",
               "protocol": {"tcp": {"port": "80"}}}),
    ] {
        assert!(differ(&at, &plain, &other), "{other}");
        assert!(differ(&at, &other, &plain), "{other}");
    }
    // A collection the registry does not know has no rule at all.
    let at = place("no-such-collection", Scope::Folder);
    assert!(differ(
        &at,
        &json!({"name": "s"}),
        &json!({"name": "s", "override": true})
    ));
}
