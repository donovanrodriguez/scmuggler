use super::tests::memory_of;
use super::*;
use crate::json::json;

fn place(collection: &'static str, scope: Scope) -> Place {
    Place {
        folder: "Shared".to_string(),
        collection,
        scope,
    }
}

fn in_folder(collection: &'static str) -> Place {
    place(collection, Scope::Folder)
}

/// The server adds `ipv6: false` to a tunnel or gateway created without
/// it, so the two are one object. Any other value is a difference.
#[test]
fn a_false_flag_the_server_adds_is_no_difference() {
    for collection in ["ipsec-tunnels", "ike-gateways"] {
        let at = in_folder(collection);
        let bare = json!({"name": "t", "folder": "Shared"});
        let listed = json!({"name": "t", "folder": "Shared", "ipv6": false});
        let on = json!({"name": "t", "folder": "Shared", "ipv6": true});
        assert!(!differ(&at, &bare, &listed), "{collection}");
        assert!(!differ(&at, &listed, &bare), "{collection}");
        assert!(differ(&at, &bare, &on), "{collection}");
        assert!(differ(&at, &listed, &on), "{collection}");
    }
    // The flag means something in a collection that does not declare it.
    let at = in_folder("addresses");
    assert!(differ(
        &at,
        &json!({"name": "t"}),
        &json!({"name": "t", "ipv6": false})
    ));
}

/// The default the server stores for a gateway created without the key is
/// no difference; another version is, and so is a `protocol` object that
/// only one side has.
#[test]
fn a_default_the_server_writes_out_is_no_difference() {
    let at = in_folder("ike-gateways");
    let gateway = |protocol: Value| json!({"name": "g", "protocol": protocol});
    let bare = gateway(json!({"ikev2": {"dpd": {"enable": true}}}));
    let listed = gateway(json!({"ikev2": {"dpd": {"enable": true}}, "version": "ikev2-preferred"}));
    let other = gateway(json!({"ikev2": {"dpd": {"enable": true}}, "version": "ikev2"}));
    assert!(!differ(&at, &bare, &listed));
    assert!(!differ(&at, &listed, &bare));
    assert!(differ(&at, &bare, &other));
    assert!(differ(&at, &listed, &other));
    let without = json!({"name": "g"});
    assert!(differ(
        &at,
        &without,
        &gateway(json!({"version": "ikev2-preferred"}))
    ));
}

/// Decryption settings that were ever written list the two forward trust
/// objects empty, and settings that never were do not list them.
#[test]
fn an_empty_object_the_server_keeps_is_no_difference() {
    let at = in_folder("ssl-decryption-settings");
    let bare = json!({"folder": "Shared", "ssl_decrypt": {"trusted_root_CA": ["a"]}});
    let listed = json!({"folder": "Shared", "ssl_decrypt": {
        "trusted_root_CA": ["a"],
        "forward_trust_certificate": {},
        "forward_untrust_certificate": {}}});
    let set = json!({"folder": "Shared", "ssl_decrypt": {
        "trusted_root_CA": ["a"],
        "forward_trust_certificate": {"rsa": "ca"}}});
    assert!(!differ(&at, &bare, &listed));
    assert!(!differ(&at, &listed, &bare));
    assert!(differ(&at, &bare, &set));
    assert!(differ(&at, &listed, &set));
}

/// `override: true` only says that a folder above has an object of the
/// name. What the object overrides (`override_loc`, `override_type`) is
/// still shown.
#[test]
fn the_override_mark_is_no_difference_and_what_is_overridden_is() {
    for scope in [Scope::Folder, Scope::Snippet] {
        let at = place("addresses", scope);
        let bare = json!({"name": "a", "fqdn": "a.example"});
        let marked = json!({"name": "a", "fqdn": "a.example", "override": true});
        assert!(!differ(&at, &bare, &marked));
        assert!(!differ(&at, &marked, &bare));
        let located = json!({"name": "a", "fqdn": "a.example", "override": true,
            "override_loc": "All", "override_type": "container"});
        assert!(differ(&at, &bare, &located));
        assert!(differ(&at, &marked, &located));
        let off = json!({"name": "a", "fqdn": "a.example", "override": false});
        assert!(differ(&at, &bare, &off));
        let nested = json!({"name": "a", "fqdn": "a.example", "x": {"override": true}});
        assert!(differ(&at, &bare, &nested));
    }
    // A tenant-level object is not folder config; a key of that name is
    // its own.
    let at = Place {
        folder: "airs".to_string(),
        collection: "topics",
        scope: Scope::Tenant,
    };
    assert!(differ(
        &at,
        &json!({"topic_name": "t"}),
        &json!({"topic_name": "t", "override": true})
    ));
}

/// What a request cannot carry is still content the two sides hold, so
/// it stays a difference: an empty list the API refuses, a word it
/// refuses, and entries it does not take.
#[test]
fn what_a_request_cannot_carry_is_still_a_difference() {
    let routing = in_folder("bgp-routing");
    assert!(differ(
        &routing,
        &json!({"routing_preference": {"default": {}}}),
        &json!({"routing_preference": {"default": {}}, "outbound_routes_for_services": []})
    ));
    let profiles = in_folder("agent-profiles");
    assert!(differ(
        &profiles,
        &json!({"name": "p"}),
        &json!({"name": "p", "os": ["any"]})
    ));
    assert!(differ(
        &profiles,
        &json!({"name": "p", "gp_app_config": {"config": []}}),
        &json!({"name": "p", "gp_app_config": {"config": [{"name": "x", "value": ["1"]}]}})
    ));
}

/// A pair that also differs in a real field is a difference, and a
/// server default next to a secret that cannot be compared is none.
#[test]
fn the_rules_combine_with_real_differences_and_unseen_secrets() {
    let at = in_folder("ike-gateways");
    let key = |v: &str| json!({"pre_shared_key": {"key": v}});
    let ours = json!({"name": "g", "authentication": (key(&snapshot::plain("psk"))),
        "peer_address": {"ip": "192.0.2.1"}});
    let theirs = json!({"name": "g", "authentication": (key(snapshot::SECRET_PLACEHOLDER)),
        "peer_address": {"ip": "192.0.2.1"}, "ipv6": false, "override": true});
    assert!(!differ(&at, &theirs, &ours));
    let moved = json!({"name": "g", "authentication": (key(snapshot::SECRET_PLACEHOLDER)),
        "peer_address": {"ip": "192.0.2.9"}, "ipv6": false});
    assert!(differ(&at, &moved, &ours));
}

/// Through `compare`: no item for such a pair, and the objects are
/// handed on unchanged in a pair that differs for another reason.
#[test]
fn compare_reports_no_item_for_a_pair_the_server_made_differ() {
    let bare = json!({"name": "t", "folder": "Shared", "tunnel_interface": "tunnel"});
    let listed = json!({"name": "t", "folder": "Shared", "tunnel_interface": "tunnel",
        "ipv6": false, "override": true});
    let a = memory_of("left", "ipsec-tunnels", vec![bare.clone()]);
    let b = memory_of("right", "ipsec-tunnels", vec![listed.clone()]);
    let report = compare(&a, &b, &[]).unwrap();
    assert!(report.clean(), "{:?}", report.items);
    let changed = json!({"name": "t", "folder": "Shared", "tunnel_interface": "tunnel.2",
        "ipv6": false});
    let c = memory_of("right", "ipsec-tunnels", vec![changed.clone()]);
    let report = compare(&a, &c, &[]).unwrap();
    assert!(matches!(
        &report.items[..],
        [Item::Modified { before, after, .. }] if *before == bare && *after == changed
    ));
}
