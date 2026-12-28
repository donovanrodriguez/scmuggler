use super::*;
use crate::client::collection;
use crate::json;
use crate::json::json;
use crate::yaml;

const PLAIN: Collection = collection("things", "");

fn fixture_items(name: &str) -> Vec<Value> {
    let (_, c) = crate::client::collection_named(name).expect("a registry collection");
    crate::client::fixture_items(c)
}

/// The fixture of every collection that declares secrets holds the
/// text `example-secret-value` at each kind of place its entry names.
/// None of it may reach the snapshot text, whatever the collection.
#[test]
fn no_secret_of_any_secret_bearing_collection_reaches_the_snapshot() {
    let bearing: Vec<&Collection> = crate::client::all_collections()
        .filter(|c| !c.secret.paths.is_empty())
        .collect();
    let names: Vec<&str> = bearing.iter().map(|c| c.name).collect();
    assert_eq!(
        names,
        [
            "certificates",
            "external-dynamic-lists",
            "http-server-profiles",
            "scep-profiles",
            "ldap-server-profiles",
            "radius-server-profiles",
            "tacacs-server-profiles",
            "mfa-servers",
            "local-users",
            "authentication-profiles",
            "ethernet-interfaces",
            "aggregate-interfaces",
            "layer3-subinterfaces",
            "vlan-interfaces",
            "ike-gateways",
            "bgp-auth-profiles",
            "ospf-auth-profiles",
            "logical-routers",
            "virtual-routers",
            "url-admin-override",
            "autoscale",
            "service-settings",
            "shared-infrastructure-settings",
            "remote-networks",
            "service-connections",
            "agent-profiles",
        ]
    );
    for c in bearing {
        let raw = fixture_items(c.name);
        let before = json::to_string(&Value::Array(raw.clone()));
        let secrets = before.matches("example-secret-value").count();
        assert!(secrets > 0, "{}: the fixture holds no secret", c.name);
        let items = canonicalize(raw, c);
        let text = yaml::emit(&Value::Array(items.clone()));
        assert!(!text.contains("example-secret-value"), "{}: {text}", c.name);
        assert_eq!(
            text.matches(SECRET_PLACEHOLDER).count(),
            secrets,
            "{}: one placeholder per secret\n{text}",
            c.name
        );
        assert!(
            items.iter().all(|i| has_secret_field(i, c.secret.paths)),
            "{}",
            c.name
        );
        // Every path the registry names is exercised by the fixture, so
        // a path that is dropped from the registry fails this test.
        let mut hit = vec![false; c.secret.paths.len()];
        for item in &items {
            for (seen, now) in hit.iter_mut().zip(secret_hits(item, c.secret.paths)) {
                *seen |= now;
            }
        }
        for (pattern, seen) in c.secret.paths.iter().zip(hit) {
            assert!(seen, "{}: the fixture has no value at `{pattern}`", c.name);
        }
        assert_eq!(
            yaml::parse(&text).unwrap(),
            Value::Array(items),
            "{}",
            c.name
        );
    }
}

/// A list of name and value pairs is hidden but for the entries whose
/// name is on the allowlist of the pattern (the app settings of an
/// agent profile). An entry of any other shape is hidden too.
#[test]
fn a_secret_pattern_with_an_allowlist_hides_every_other_entry() {
    let c = collection("things", "").secrets(&["app.config.value@!connect-method,tunnel-mtu"]);
    let hidden = SECRET_PLACEHOLDER;
    let raw = json!({"name": "connect-method", "value": "outside the list", "app": {"config": [
        {"name": "connect-method", "value": ["user-logon"]},
        {"name": "tunnel-mtu", "value": [1400]},
        {"name": "Connect-Method", "value": "another letter case"},
        {"name": "connect-method-2", "value": "a longer name"},
        {"name": "agent-user-override-key", "value": ["one", "two"]},
        {"name": "quiet", "value": null},
        {"value": "no name"},
        {"name": 7, "value": "a name that is no string"},
        {"name": "tunnel-mtu", "value": [1400], "note": "another key"},
        {"connect-method": "map style"}
    ]}});
    let items = canonicalize(vec![raw], &c);
    assert_eq!(
        items,
        [
            json!({"name": "connect-method", "value": "outside the list", "app": {"config": [
                {"name": "connect-method", "value": ["user-logon"]},
                {"name": "tunnel-mtu", "value": [1400]},
                {"name": "Connect-Method", "value": hidden},
                {"name": "connect-method-2", "value": hidden},
                {"name": "agent-user-override-key", "value": [hidden, hidden]},
                {"name": "quiet", "value": null},
                {"value": hidden},
                {"name": hidden, "value": hidden},
                {"name": "tunnel-mtu", "value": [1400], "note": hidden},
                {"connect-method": hidden}
            ]}})
        ]
    );
    assert!(has_secret_field(&items[0], c.secret.paths));
    let hit = |config: Value| has_secret_field(&json!({"app": {"config": config}}), c.secret.paths);
    assert!(!hit(json!([{"name": "connect-method", "value": ["x"]}])));
    assert!(!hit(json!([])));
    assert!(hit(json!([{"name": "other", "value": ["x"]}])));
    assert!(hit(json!([{"name": "other", "value": null}])));
    assert!(hit(json!([{"value": ["x"]}])));
    assert!(hit(json!({"connect-method": ["user-logon"]})));
    // The same keys outside the list are no secret.
    assert!(!has_secret_field(
        &json!({"config": [{"name": "other", "value": 1}], "app": {"value": 2}}),
        c.secret.paths
    ));
}

#[test]
fn a_secret_pattern_matches_by_its_path_and_its_allowlist() {
    let open = "a.b.value@!x,y";
    assert!(!secret_at(open, &["a", "b", "value"], Some("x")));
    assert!(!secret_at(open, &["a", "b", "value"], Some("y")));
    assert!(secret_at(open, &["a", "b", "value"], Some("z")));
    assert!(secret_at(open, &["a", "b", "value"], Some("X")));
    assert!(secret_at(open, &["a", "b", "value"], Some("")));
    assert!(secret_at(open, &["a", "b", "value"], None));
    assert!(secret_at(open, &["a", "b", "other"], Some("x")));
    assert!(!secret_at(open, &["a", "b", "name"], Some("z")));
    assert!(secret_at(open, &["a", "b", "name"], None));
    assert!(!secret_at(open, &["a", "b"], Some("z")));
    assert!(!secret_at(open, &["a", "value"], Some("z")));
    assert!(!secret_at(open, &["a", "b", "value", "deep"], Some("z")));
    assert!(!secret_at(open, &["value"], None));
    assert!(secret_at("a.b", &["a", "b"], None));
    assert!(!secret_at("a.b", &["a", "c"], None));
}

#[test]
fn a_collection_without_secrets_keeps_a_field_named_like_one() {
    let items = canonicalize(vec![json!({"name": "a", "password": "kept"})], &PLAIN);
    assert_eq!(items, [json!({"name": "a", "password": "kept"})]);
    assert!(!has_secret_field(&items[0], PLAIN.secret.paths));
}

#[test]
fn a_secret_is_replaced_at_its_path_only_and_whatever_its_type() {
    let c = collection("things", "").secrets(&[
        "password",
        "server.secret",
        "format.*.headers.value",
        "keys.key",
    ]);
    let items = canonicalize(
        vec![json!({
            "name": "a",
            "password": {"hashed": "x"},
            "nested": {"password": "not at the path"},
            "server": [{"name": "s1", "secret": "one"}, {"name": "s2", "secret": 7}, {"name": "s3"}],
            "format": {
                "traffic": {"headers": [{"name": "h", "value": "v1"}], "payload": "p"},
                "threat": {"headers": [{"name": "h", "value": "v2"}]}
            },
            "keys": {"key": ["k1", "k2", null]},
            "secret": "top level is not server.secret"
        })],
        &c,
    );
    let hidden = SECRET_PLACEHOLDER;
    assert_eq!(
        items,
        [json!({
            "name": "a",
            "password": hidden,
            "nested": {"password": "not at the path"},
            "server": [{"name": "s1", "secret": hidden}, {"name": "s2", "secret": hidden}, {"name": "s3"}],
            "format": {
                "traffic": {"headers": [{"name": "h", "value": hidden}], "payload": "p"},
                "threat": {"headers": [{"name": "h", "value": hidden}]}
            },
            "keys": {"key": [hidden, hidden, null]},
            "secret": "top level is not server.secret"
        })]
    );
}

/// The server returns a secret hashed or encrypted (seen live), and the
/// same secret can come back as another text. The snapshot does not
/// depend on it.
#[test]
fn two_spellings_of_one_secret_give_the_same_bytes() {
    let c = collection("things", "").secrets(&["password"]);
    let text = |secret: &str| {
        let item = json!({"id": "1", "name": "a", "password": secret});
        yaml::emit(&Value::Array(canonicalize(vec![item], &c)))
    };
    assert_eq!(text("$5$salt$one"), text("-AQ==other"));
}

#[test]
fn a_secret_field_is_found_by_its_path_and_not_by_the_placeholder_text() {
    let secrets: &[&str] = &["password", "server.secret"];
    let hit = |v: Value| has_secret_field(&v, secrets);
    assert!(hit(json!({"name": "a", "password": (SECRET_PLACEHOLDER)})));
    assert!(hit(json!({"name": "a", "password": "written by hand"})));
    assert!(hit(json!({"name": "a", "password": null})));
    assert!(hit(
        json!({"name": "a", "server": [{"name": "s"}, {"secret": 1}]})
    ));
    assert!(!hit(
        json!({"name": "a", "description": (SECRET_PLACEHOLDER)})
    ));
    assert!(!hit(json!({"name": "a", "server": [{"name": "s"}]})));
    assert!(!hit(json!({"name": "a", "nested": {"password": "x"}})));
    assert_eq!(
        secret_hits(&json!({"server": {"secret": "x"}}), secrets),
        [false, true]
    );
}

#[test]
fn a_null_at_a_secret_path_stays_null_in_the_snapshot() {
    let c = collection("things", "").secrets(&["password"]);
    let items = canonicalize(vec![json!({"name": "a", "password": null})], &c);
    assert_eq!(items, [json!({"name": "a", "password": null})]);
    assert!(has_secret_field(&items[0], c.secret.paths));
}

#[test]
fn a_secret_path_matches_whole_keys_and_a_star_matches_one_key() {
    assert!(path_matches("a.b", &["a", "b"]));
    assert!(!path_matches("a.b", &["a"]));
    assert!(!path_matches("a", &["a", "b"]));
    assert!(!path_matches("a.b", &["a", "bc"]));
    assert!(path_matches("a.*.c", &["a", "x", "c"]));
    assert!(!path_matches("a.*.c", &["a", "c"]));
    assert!(!path_matches("a.*.c", &["a", "x", "y", "c"]));
}

#[test]
fn the_predefined_catalog_is_left_out_only_where_the_collection_says_so() {
    let (_, apps) = crate::client::collection_named("applications").unwrap();
    let kept = canonicalize(fixture_items("applications"), apps);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0]["name"], "example-custom-app");
    let (_, services) = crate::client::collection_named("services").unwrap();
    let listed = vec![json!({"name": "service-http", "snippet": "predefined-snippet"})];
    assert_eq!(canonicalize(listed.clone(), services), listed);
}

const RULEBASE: Collection = collection("rules", "")
    .in_order()
    .strip(&["position"])
    .sets(&["source", "profile.members", "entries.tag"]);

fn scratch_dir(name: &str) -> crate::scratch::Scratch {
    crate::scratch::Scratch::new(name)
}

#[test]
fn canonicalize_strips_ids() {
    let out = canonicalize(vec![json!({"id": "abc-123", "name": "web-01"})], &PLAIN);
    assert_eq!(out, vec![json!({"name": "web-01"})]);
}

fn canon_one(item: Value, c: &Collection) -> Value {
    canonicalize(vec![item], c).remove(0)
}

#[test]
fn canonicalize_strips_the_server_ids_and_keeps_the_location_fields() {
    let out = canon_one(
        json!({
            "id": "11111111-1111-4111-8111-111111111111",
            "override_id": "22222222-2222-4222-8222-222222222222",
            "override_loc": "default",
            "override_type": "snippet",
            "folder": "Shared",
            "snippet": "optional-default",
            "name": "prod",
            "position": "pre"
        }),
        &PLAIN,
    );
    assert_eq!(
        out,
        json!({
            "override_loc": "default",
            "override_type": "snippet",
            "folder": "Shared",
            "snippet": "optional-default",
            "name": "prod",
            "position": "pre"
        })
    );
}

#[test]
fn strip_keys_are_removed_from_the_top_level_only() {
    let out = canon_one(
        json!({
            "id": "a",
            "name": "r",
            "position": "pre",
            "nested": {"id": "kept", "override_id": "kept", "position": "kept"},
            "entries": [{"id": "kept", "position": "1"}]
        }),
        &RULEBASE,
    );
    assert_eq!(
        out,
        json!({
            "name": "r",
            "nested": {"id": "kept", "override_id": "kept", "position": "kept"},
            "entries": [{"id": "kept", "position": "1"}]
        })
    );
}

#[test]
fn a_dotted_strip_key_removes_a_server_id_inside_the_members_of_a_site() {
    let (_, sites) = crate::client::collection_named("sites").unwrap();
    let out = canon_one(
        json!({
            "id": "11111111-1111-4111-8111-111111111111",
            "name": "branch",
            "members": [
                {"id": "22222222-2222-4222-8222-222222222222", "name": "rn", "remote_network": "rn", "mode": "active"},
                {"name": "rn2", "remote_network": "rn2", "mode": "backup"}
            ],
            "qos": {"id": "kept"}
        }),
        sites,
    );
    assert_eq!(
        out,
        json!({
            "name": "branch",
            "members": [
                {"name": "rn", "remote_network": "rn", "mode": "active"},
                {"name": "rn2", "remote_network": "rn2", "mode": "backup"}
            ],
            "qos": {"id": "kept"}
        })
    );
}

#[test]
fn a_dotted_strip_key_removes_the_key_at_its_own_depth_only() {
    let (_, sites) = crate::client::collection_named("sites").unwrap();
    let out = canon_one(
        json!({
            "name": "branch",
            "members": [
                {"id": "a", "name": "rn", "peer": {"id": "kept below a member"}},
                {"id": "b", "name": "rn2", "members": [{"id": "kept in a nested list"}]},
                "a member that is no object",
                null,
                [{"id": "c", "name": "in a list inside the list"}]
            ],
            "site": {"members": [{"id": "kept under another key"}]}
        }),
        sites,
    );
    assert_eq!(
        out,
        json!({
            "name": "branch",
            "members": [
                {"name": "rn", "peer": {"id": "kept below a member"}},
                {"name": "rn2", "members": [{"id": "kept in a nested list"}]},
                "a member that is no object",
                null,
                [{"name": "in a list inside the list"}]
            ],
            "site": {"members": [{"id": "kept under another key"}]}
        })
    );
    // `members` that is one object, a scalar, or absent is no error.
    for (given, kept) in [
        (
            json!({"name": "s", "members": {"id": "x", "name": "m"}}),
            json!({"name": "s", "members": {"name": "m"}}),
        ),
        (
            json!({"name": "s", "members": "none"}),
            json!({"name": "s", "members": "none"}),
        ),
        (json!({"name": "s"}), json!({"name": "s"})),
    ] {
        assert_eq!(canon_one(given, sites), kept);
    }
}

#[test]
fn a_dotted_strip_key_leaves_a_key_of_that_name_at_the_top_level_and_deeper() {
    let (_, sites) = crate::client::collection_named("sites").unwrap();
    let made = Collection {
        canon: crate::client::Canonical {
            strip: &["a.b.gone", "plain"],
            ..sites.canon
        },
        ..*sites
    };
    let out = canon_one(
        json!({
            "name": "n",
            "plain": 1,
            "gone": "kept at the top level",
            "b": {"gone": "kept: no a above it"},
            "a": [
                {"gone": "kept one level up", "plain": "kept below the top level",
                 "b": [{"gone": 1, "stays": 2, "b": {"gone": "kept one level down"}}]},
                {"b": {"gone": 3}}
            ]
        }),
        &made,
    );
    assert_eq!(
        out,
        json!({
            "name": "n",
            "gone": "kept at the top level",
            "b": {"gone": "kept: no a above it"},
            "a": [
                {"gone": "kept one level up", "plain": "kept below the top level",
                 "b": [{"stays": 2, "b": {"gone": "kept one level down"}}]},
                {"b": {}}
            ]
        })
    );
}

/// A dotted strip key names a place inside the item only. A key that
/// is literally called `members.id` at the top level is ordinary
/// content, and `holds_strip_key` finds what `canonicalize` strips.
#[test]
fn a_dotted_strip_key_is_a_path_and_never_a_top_level_key() {
    let (_, sites) = crate::client::collection_named("sites").unwrap();
    let item = json!({"name": "s", "members.id": "kept", "members": [{"id": "x"}]});
    assert!(holds_strip_key(&item, "members.id"));
    assert!(holds_strip_key(&item, "name"));
    assert!(!holds_strip_key(&item, "members.name"));
    let out = canon_one(item, sites);
    assert_eq!(
        out,
        json!({"name": "s", "members.id": "kept", "members": [{}]})
    );
    assert!(!holds_strip_key(&out, "members.id"));
    assert!(!holds_strip_key(&json!({"members.id": 1}), "members.id"));
    assert!(holds_strip_key(&json!({"a": [[{"b": 1}]]}), "a.b"));
    assert!(!holds_strip_key(&json!("text"), "a"));
}

#[test]
fn a_collection_strips_its_own_keys_and_other_collections_keep_them() {
    let item = json!({"name": "r", "position": "post"});
    assert_eq!(canon_one(item.clone(), &RULEBASE), json!({"name": "r"}));
    assert_eq!(canon_one(item.clone(), &PLAIN), item);
}

#[test]
fn set_arrays_are_sorted_and_other_arrays_keep_their_order() {
    let out = canon_one(
        json!({
            "name": "r",
            "source": ["web", "Db", "app", "10.0.0.0"],
            "source_hip": ["zeta", "alpha"]
        }),
        &RULEBASE,
    );
    assert_eq!(out["source"], json!(["10.0.0.0", "Db", "app", "web"]));
    assert_eq!(out["source_hip"], json!(["zeta", "alpha"]));
}

#[test]
fn a_collection_without_sets_keeps_every_array_as_listed() {
    let item = json!({"name": "g", "source": ["b", "a"], "static": ["z", "y"]});
    assert_eq!(canon_one(item.clone(), &PLAIN), item);
}

#[test]
fn set_arrays_are_found_at_any_depth_by_their_path() {
    let out = canon_one(
        json!({
            "name": "r",
            "profile": {"members": ["b", "a"], "source": ["b", "a"]},
            "entries": [
                {"tag": ["y", "x"], "members": ["b", "a"]},
                {"tag": ["d", "c"]}
            ],
            "members": ["b", "a"]
        }),
        &RULEBASE,
    );
    assert_eq!(
        out,
        json!({
            "name": "r",
            "profile": {"members": ["a", "b"], "source": ["b", "a"]},
            "entries": [
                {"tag": ["x", "y"], "members": ["b", "a"]},
                {"tag": ["c", "d"]}
            ],
            "members": ["b", "a"]
        })
    );
}

#[test]
fn a_key_with_a_dot_is_not_taken_for_a_nested_path() {
    let item = json!({"name": "r", "profile.members": ["b", "a"]});
    assert_eq!(canon_one(item.clone(), &RULEBASE), item);
}

#[test]
fn a_set_keeps_duplicates_and_a_set_with_a_member_that_is_not_a_string_is_left_alone() {
    let out = canon_one(json!({"name": "r", "source": ["b", "a", "b"]}), &RULEBASE);
    assert_eq!(out["source"], json!(["a", "b", "b"]));
    let mixed = json!({"name": "r", "source": ["b", 1, "a"]});
    assert_eq!(canon_one(mixed.clone(), &RULEBASE), mixed);
    let objects = json!({"name": "r", "source": [{"n": "b"}, {"n": "a"}]});
    assert_eq!(canon_one(objects.clone(), &RULEBASE), objects);
}

#[test]
fn the_order_of_set_members_does_not_change_the_bytes() {
    let text = |c: &Collection, items| yaml::emit(&Value::Array(canonicalize(items, c)));
    for c in [
        &RULEBASE,
        &Collection {
            shape: crate::client::Shape {
                order: crate::client::Order::Unordered,
                ..RULEBASE.shape
            },
            ..RULEBASE
        },
    ] {
        let a = vec![
            json!({"id": "1", "name": "r1", "source": ["a", "b", "c"], "profile": {"members": ["x", "y"]}}),
            json!({"id": "2", "name": "r2", "source": ["k"], "position": "pre"}),
        ];
        let b = vec![
            json!({"id": "9", "name": "r1", "source": ["c", "a", "b"], "profile": {"members": ["y", "x"]}}),
            json!({"id": "8", "name": "r2", "source": ["k"]}),
        ];
        assert_eq!(text(c, a), text(c, b));
    }
}

#[test]
fn items_that_differ_only_in_set_order_sort_the_same_way_from_either_input_order() {
    let sorted = Collection {
        shape: crate::client::Shape {
            order: crate::client::Order::Unordered,
            ..RULEBASE.shape
        },
        ..RULEBASE
    };
    let x = json!({"name": "same", "source": ["b", "a"], "note": "x"});
    let y = json!({"name": "same", "source": ["a", "c"], "note": "y"});
    let one = canonicalize(vec![x.clone(), y.clone()], &sorted);
    let two = canonicalize(vec![y, x], &sorted);
    assert_eq!(one, two);
    assert_eq!(one[0]["note"], "x");
}

#[test]
fn an_ordered_collection_keeps_item_order_while_its_sets_are_sorted() {
    let out = canonicalize(
        vec![
            json!({"name": "zz", "source": ["b", "a"]}),
            json!({"name": "aa", "source": ["d", "c"]}),
        ],
        &RULEBASE,
    );
    assert_eq!(
        out,
        vec![
            json!({"name": "zz", "source": ["a", "b"]}),
            json!({"name": "aa", "source": ["c", "d"]}),
        ]
    );
}

#[test]
fn canonicalize_is_idempotent() {
    let items = vec![
        json!({"id": "1", "name": "b", "source": ["z", "a"], "position": "pre"}),
        json!({"id": "2", "name": "a", "entries": [{"tag": ["q", "p"]}]}),
    ];
    for c in [&RULEBASE, &PLAIN] {
        let once = canonicalize(items.clone(), c);
        assert_eq!(canonicalize(once.clone(), c), once);
    }
}

fn key(name: &str, folder: &str) -> ObjectKey {
    ObjectKey {
        name: Some(name.to_string()),
        folder: folder.to_string(),
        snippet: None,
    }
}

#[test]
fn the_id_map_gives_the_id_of_an_object_by_collection_and_key() {
    let mut ids = IdMap::default();
    ids.record(
        "addresses",
        "Shared",
        &[
            json!({"id": "id-web", "name": "web", "folder": "Shared"}),
            json!({"id": "id-all", "name": "web", "folder": "All"}),
            json!({"id": "id-snip", "name": "web", "folder": "All", "snippet": "office"}),
        ],
    );
    ids.record(
        "tags",
        "Shared",
        &[json!({"id": "id-tag", "name": "web", "folder": "Shared"})],
    );
    assert_eq!(
        ids.get("addresses", &key("web", "Shared")),
        IdLookup::Known("id-web")
    );
    assert_eq!(
        ids.get("addresses", &key("web", "All")),
        IdLookup::Known("id-all")
    );
    let snip = ObjectKey {
        snippet: Some("office".into()),
        ..key("web", "All")
    };
    assert_eq!(ids.get("addresses", &snip), IdLookup::Known("id-snip"));
    assert_eq!(
        ids.get("tags", &key("web", "Shared")),
        IdLookup::Known("id-tag")
    );
    assert_eq!(
        ids.get("services", &key("web", "Shared")),
        IdLookup::Unknown
    );
    assert_eq!(
        ids.get("addresses", &key("db", "Shared")),
        IdLookup::Unknown
    );
    assert_eq!(ids.len(), 4);
    assert_eq!(ids.ambiguous(), 0);
}

#[test]
fn the_id_map_takes_an_inherited_copy_from_every_listing_as_one_object() {
    let mut ids = IdMap::default();
    let inherited = json!({"id": "id-1", "name": "web", "folder": "All"});
    ids.record("addresses", "All", std::slice::from_ref(&inherited));
    ids.record("addresses", "Shared", std::slice::from_ref(&inherited));
    assert_eq!(ids.len(), 1);
    assert_eq!(
        ids.get("addresses", &key("web", "All")),
        IdLookup::Known("id-1")
    );
}

#[test]
fn an_object_without_a_folder_is_recorded_under_the_listed_folder() {
    let mut ids = IdMap::default();
    ids.record(
        "addresses",
        "Shared",
        &[json!({"id": "id-1", "name": "web"})],
    );
    assert_eq!(
        ids.get("addresses", &key("web", "Shared")),
        IdLookup::Known("id-1")
    );
}

#[test]
fn an_object_without_a_string_id_is_unknown_to_the_id_map() {
    let mut ids = IdMap::default();
    ids.record(
        "services",
        "All",
        &[
            json!({"name": "predefined"}),
            json!({"id": 7, "name": "numbered"}),
        ],
    );
    assert_eq!(
        ids.get("services", &key("predefined", "All")),
        IdLookup::Unknown
    );
    assert_eq!(
        ids.get("services", &key("numbered", "All")),
        IdLookup::Unknown
    );
    assert_eq!(ids.len(), 0);
}

#[test]
fn two_ids_for_one_key_are_ambiguous_whichever_listing_they_come_from() {
    let mut ids = IdMap::default();
    ids.record(
        "addresses",
        "All",
        &[
            json!({"id": "id-1", "name": "twin", "folder": "All"}),
            json!({"id": "id-2", "name": "twin", "folder": "All"}),
        ],
    );
    ids.record(
        "addresses",
        "All",
        &[json!({"id": "id-3", "name": "moved", "folder": "All"})],
    );
    ids.record(
        "addresses",
        "Shared",
        &[json!({"id": "id-4", "name": "moved", "folder": "All"})],
    );
    assert_eq!(
        ids.get("addresses", &key("twin", "All")),
        IdLookup::Ambiguous
    );
    assert_eq!(
        ids.get("addresses", &key("moved", "All")),
        IdLookup::Ambiguous
    );
    assert_eq!(ids.ambiguous(), 2);
}

#[test]
fn canonicalize_sorts_by_name() {
    let out = canonicalize(
        vec![
            json!({"name": "web-02"}),
            json!({"name": "app-01"}),
            json!({"name": "db-01"}),
        ],
        &PLAIN,
    );
    let names: Vec<_> = out.iter().map(|v| v["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["app-01", "db-01", "web-02"]);
}

#[test]
fn an_ordered_collection_keeps_the_given_order_and_still_strips_ids() {
    let rules = vec![
        json!({"id": "1", "name": "web-02"}),
        json!({"id": "2", "name": "app-01"}),
        json!({"id": "3", "name": "db-01"}),
    ];
    let out = canonicalize(rules, &RULEBASE);
    assert_eq!(
        out,
        vec![
            json!({"name": "web-02"}),
            json!({"name": "app-01"}),
            json!({"name": "db-01"}),
        ]
    );
}

#[test]
fn an_ordered_collection_writes_identical_bytes_for_the_same_order() {
    let a = vec![
        json!({"id": "1", "name": "web", "action": "allow"}),
        json!({"id": "2", "name": "app", "action": "deny"}),
    ];
    let b = vec![
        json!({"action": "allow", "name": "web", "id": "8"}),
        json!({"action": "deny", "name": "app", "id": "9"}),
    ];
    let text = |items| yaml::emit(&Value::Array(canonicalize(items, &RULEBASE)));
    let (text_a, text_b) = (text(a), text(b.clone()));
    assert_eq!(text_a, text_b);
    assert_eq!(
        text_a,
        "- action: allow\n  name: web\n- action: deny\n  name: app\n"
    );
    let mut swapped = b;
    swapped.reverse();
    assert_ne!(text(swapped), text_a);
}

#[test]
fn manifest_records_the_ordered_collections() {
    let dir = scratch_dir("manifest-ordered");
    let mut m = Manifest {
        tsg_id: "1".into(),
        exported_at: "2026-12-04T00:00:00Z".into(),
        tool_version: "0.1.0".into(),
        folders: vec![FolderEntry::plain("Shared")],
        skipped_folders: Vec::new(),
        filter: Vec::new(),
        ordered_collections: vec!["security-rules".into(), "security-rules-post".into()],
        collections: Vec::new(),
        before_discovery: false,
        snippets: None,
        tenant: None,
        converted_from: None,
        snippet_filter: Vec::new(),
        without_predefined: None,
        secrets_kept: false,
        tenant_secrets: false,
        files: None,
    };
    write_manifest(&dir, &m).unwrap();
    let text = std::fs::read_to_string(dir.join(MANIFEST)).unwrap();
    assert!(
        text.contains("ordered_collections:\n  - security-rules\n  - security-rules-post\n"),
        "{text}"
    );
    assert_eq!(read_manifest(&dir).unwrap(), m);

    m.ordered_collections.clear();
    write_manifest(&dir, &m).unwrap();
    let text = std::fs::read_to_string(dir.join(MANIFEST)).unwrap();
    assert!(!text.contains("ordered_collections"), "{text}");
    assert_eq!(read_manifest(&dir).unwrap(), m);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn manifest_with_ordered_collections_that_is_not_a_list_of_strings_fails() {
    let dir = scratch_dir("manifest-ordered-bad");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join(MANIFEST),
        "exported_at: \"2026-12-04T00:00:00Z\"\nfolders:\n  - Shared\n\
             ordered_collections: security-rules\ntool_version: \"0.1.0\"\ntsg_id: \"1\"\n",
    )
    .unwrap();
    let err = format!("{:#}", read_manifest(&dir).unwrap_err());
    assert!(
        err.contains("\"ordered_collections\" is not a list of strings"),
        "{err}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn same_state_in_any_order_writes_identical_bytes() {
    let a = vec![
        json!({"id": "1", "name": "web-01", "ip_netmask": "10.0.0.1/32"}),
        json!({"id": "2", "name": "db-01", "ip_netmask": "10.0.0.2/32"}),
    ];
    let b = vec![
        json!({"id": "9", "name": "db-01", "ip_netmask": "10.0.0.2/32"}),
        json!({"id": "8", "name": "web-01", "ip_netmask": "10.0.0.1/32"}),
    ];
    let dir = scratch_dir("determinism");
    write_collection(&dir.join("a"), "addresses", &canonicalize(a, &PLAIN)).unwrap();
    write_collection(&dir.join("b"), "addresses", &canonicalize(b, &PLAIN)).unwrap();
    let bytes_a = std::fs::read(dir.join("a/addresses.yaml")).unwrap();
    let bytes_b = std::fs::read(dir.join("b/addresses.yaml")).unwrap();
    assert_eq!(bytes_a, bytes_b);
    assert!(bytes_a.ends_with(b"\n"));
    std::fs::remove_dir_all(&dir).unwrap();
}

fn canonical_bytes(items: Vec<Value>) -> String {
    json::to_string(&Value::Array(canonicalize(items, &PLAIN)))
}

#[test]
fn nameless_items_sort_the_same_in_any_order() {
    let a = vec![json!({"id": "1", "v": 1}), json!({"id": "2", "v": 2})];
    let b = vec![json!({"id": "2", "v": 2}), json!({"id": "1", "v": 1})];
    assert_eq!(canonical_bytes(a), canonical_bytes(b));
}

#[test]
fn same_name_items_sort_the_same_in_any_order() {
    let all = json!({"name": "x", "folder": "All", "value": "a"});
    let shared = json!({"name": "x", "folder": "Shared", "value": "b"});
    let snip = json!({"name": "x", "folder": "Shared", "snippet": "s", "value": "c"});
    let a = vec![all.clone(), shared.clone(), snip.clone()];
    let b = vec![snip, shared, all];
    let out = canonical_bytes(a);
    assert_eq!(out, canonical_bytes(b));
    let parsed = json::parse(&out).unwrap();
    let folders: Vec<Value> = parsed
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["folder"].clone())
        .collect();
    assert_eq!(folders, [json!("All"), json!("Shared"), json!("Shared")]);
}

#[test]
fn collection_round_trips() {
    let items = canonicalize(vec![json!({"name": "prod", "color": "Red"})], &PLAIN);
    let dir = scratch_dir("roundtrip");
    write_collection(&dir, "tags", &items).unwrap();
    assert_eq!(read_collection(&dir, "tags").unwrap(), items);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn collection_file_is_block_yaml_with_one_trailing_newline() {
    let dir = scratch_dir("collection-bytes");
    let items = vec![
        json!({"name": "prod", "color": "Red"}),
        json!({"name": "web", "tag": ["a", "b"], "count": 1, "on": "yes"}),
    ];
    write_collection(&dir, "tags", &items).unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join("tags.yaml")).unwrap(),
        "- color: Red\n  name: prod\n- count: 1\n  name: web\n  \"on\": \"yes\"\n  tag:\n    \
             - a\n    - b\n"
    );
    write_collection(&dir, "empty", &[]).unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join("empty.yaml")).unwrap(),
        "[]\n"
    );
    assert!(read_collection(&dir, "empty").unwrap().is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn values_yaml_could_mistype_survive_a_collection_round_trip() {
    let items = canonicalize(
        vec![json!({
            "name": "007",
            "description": "yes",
            "comments": "line one\nline two: with # and trailing space ",
            "tag": ["null", "~", "1e3", "0x1F", "", " padded ", "- dash", "2026-12-04"],
            "port": 443,
            "ratio": (json::parse("1.50").unwrap()),
            "enabled": true,
            "nothing": null,
            "nested": {"off": "on", "list": [], "map": {}}
        })],
        &PLAIN,
    );
    let dir = scratch_dir("mistype");
    write_collection(&dir, "tags", &items).unwrap();
    assert_eq!(read_collection(&dir, "tags").unwrap(), items);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn manifest_round_trips() {
    let m = Manifest {
        tsg_id: "1234567890".into(),
        exported_at: "2026-12-04T10:20:30Z".into(),
        tool_version: "0.1.0".into(),
        folders: vec![
            FolderEntry {
                listed_as: Some("Prisma Access".into()),
                ..FolderEntry::plain("Shared")
            },
            FolderEntry {
                name: "a/b".into(),
                dir: "a%2Fb".into(),
                listed_as: None,
                unavailable: vec!["security-rules".into(), "security-rules-post".into()],
            },
        ],
        skipped_folders: vec!["Colo Connect".into()],
        filter: vec!["Shared".into(), "a/b".into()],
        ordered_collections: Vec::new(),
        collections: vec!["addresses".into(), "tags".into()],
        before_discovery: false,
        snippets: None,
        tenant: None,
        converted_from: None,
        snippet_filter: Vec::new(),
        without_predefined: None,
        secrets_kept: false,
        tenant_secrets: false,
        files: None,
    };
    let dir = scratch_dir("manifest");
    write_manifest(&dir, &m).unwrap();
    assert_eq!(read_manifest(&dir).unwrap(), m);
    assert_eq!(
        std::fs::read_to_string(dir.join("manifest.yaml")).unwrap(),
        "collections:\n  - addresses\n  - tags\n\
             exported_at: \"2026-12-04T10:20:30Z\"\nfilter:\n  - Shared\n  - a/b\n\
             folders:\n  - dir: Shared\n    listed_as: Prisma Access\n    name: Shared\n  \
             - dir: a%2Fb\n    name: a/b\n    unavailable:\n      - security-rules\n      \
             - security-rules-post\nskipped_folders:\n  - Colo Connect\n\
             tool_version: \"0.1.0\"\ntsg_id: \"1234567890\"\n"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A manifest names the rule collections its snippets hold only when
/// they are more than the security rules, so a snapshot of security
/// rules alone reads and writes as it did before item 18.
#[test]
fn the_rule_collections_of_the_snippets_round_trip_through_the_manifest() {
    let mut m = Manifest::from_value(
        &yaml::parse(
            "attached_snippets: []\nexported_at: \"2026-12-04T10:20:30Z\"\nfolders: []\n\
             tool_version: \"0\"\ntsg_id: \"1\"\n",
        )
        .unwrap(),
    )
    .unwrap();
    let data = m.snippets.clone().unwrap();
    assert!(data.collections.is_empty());
    assert_eq!(data.held(), ["security-rules"]);
    assert!(!yaml::emit(&m.to_value()).contains("snippet_collections"));

    m.snippets.as_mut().unwrap().collections =
        vec!["security-rules".to_string(), "nat-rules".to_string()];
    let text = yaml::emit(&m.to_value());
    assert!(
        text.contains("snippet_collections:\n  - security-rules\n  - nat-rules\n"),
        "{text}"
    );
    let back = Manifest::from_value(&yaml::parse(&text).unwrap()).unwrap();
    assert_eq!(back, m);
    assert_eq!(
        back.snippets.unwrap().held(),
        ["security-rules", "nat-rules"]
    );

    let bad = Manifest::from_value(
        &yaml::parse(
            "attached_snippets: []\nexported_at: \"2026-12-04T10:20:30Z\"\nfolders: []\n\
             snippet_collections: x\ntool_version: \"0\"\ntsg_id: \"1\"\n",
        )
        .unwrap(),
    );
    let err = format!("{:#}", bad.unwrap_err());
    assert!(
        err.contains("\"snippet_collections\" is not a list of strings"),
        "{err}"
    );

    // A name that is no collection a snippet holds is refused, and the
    // error gives its place and not its text.
    for unknown in ["future-rules", "nat-rules-post", "remote-networks"] {
        let text = format!(
            "attached_snippets: []\nexported_at: \"2026-12-04T10:20:30Z\"\nfolders: []\n\
                 snippet_collections:\n  - security-rules\n  - {unknown}\n\
                 tool_version: \"0\"\ntsg_id: \"1\"\n"
        );
        let err = Manifest::from_value(&yaml::parse(&text).unwrap()).unwrap_err();
        let err = format!("{err:#}");
        assert!(
            err.contains("snippet_collections[1] is not a collection this version"),
            "{unknown}: {err}"
        );
        assert!(!err.contains(unknown), "{err}");
    }
}

fn snippet_data() -> Snippets {
    Snippets {
        attached: BTreeMap::from([
            ("All".to_string(), vec!["default".to_string()]),
            (
                "Shared".to_string(),
                vec!["office365".to_string(), "rbi".to_string()],
            ),
        ]),
        exported: vec![
            SnippetEntry {
                name: "office365".into(),
                dir: "office365".into(),
            },
            SnippetEntry {
                name: "a/b".into(),
                dir: "a%2Fb".into(),
            },
        ],
        skipped: vec!["rbi".into()],
        collections: Vec::new(),
    }
}

#[test]
fn manifest_snippet_data_round_trips_with_exact_bytes() {
    let mut m = manifest_with_folders(&["All"]);
    m.snippets = Some(snippet_data());
    let dir = scratch_dir("manifest-snippets");
    write_manifest(&dir, &m).unwrap();
    assert_eq!(read_manifest(&dir).unwrap(), m);
    assert_eq!(
        std::fs::read_to_string(dir.join("manifest.yaml")).unwrap(),
        "attached_snippets:\n  - folder: All\n    snippets:\n      - default\n  \
             - folder: Shared\n    snippets:\n      - office365\n      - rbi\n\
             exported_at: \"2026-12-04T10:20:30Z\"\nfolders:\n  - dir: All\n    name: All\n\
             skipped_snippets:\n  - rbi\n\
             snippets:\n  - dir: office365\n    name: office365\n  - dir: a%2Fb\n    name: a/b\n\
             tool_version: \"0.1.0\"\ntsg_id: \"1\"\n"
    );
}

#[test]
fn a_manifest_with_no_attached_snippet_still_says_it_has_snippet_data() {
    let mut m = manifest_with_folders(&["All"]);
    m.snippets = Some(Snippets::default());
    let dir = scratch_dir("manifest-no-snippets");
    write_manifest(&dir, &m).unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join("manifest.yaml")).unwrap(),
        "attached_snippets: []\nexported_at: \"2026-12-04T10:20:30Z\"\n\
             folders:\n  - dir: All\n    name: All\ntool_version: \"0.1.0\"\ntsg_id: \"1\"\n"
    );
    assert_eq!(
        read_manifest(&dir).unwrap().snippets,
        Some(Snippets::default())
    );
    // An older manifest has no such key and no snippet data.
    write_manifest(&dir, &manifest_with_folders(&["All"])).unwrap();
    assert_eq!(read_manifest(&dir).unwrap().snippets, None);
}

#[test]
fn bad_snippet_data_in_a_manifest_is_refused() {
    let base = "exported_at: x\nfolders:\n  - dir: All\n    name: All\ntool_version: x\n\
                    tsg_id: x\n";
    let cases = [
        ("attached_snippets: x\n", "attached_snippets"),
        (
            "attached_snippets:\n  - folder: All\n",
            "attached_snippets[0]",
        ),
        (
            "attached_snippets:\n  - folder: All\n    snippets: []\n  - folder: All\n    \
                 snippets: []\n",
            "attached_snippets[1] repeats",
        ),
        (
            "attached_snippets: []\nsnippets: x\n",
            "\"snippets\" is not a list",
        ),
        (
            "attached_snippets: []\nsnippets:\n  - name: a\n",
            "snippets[0]",
        ),
        (
            "attached_snippets: []\nsnippets:\n  - dir: \"../x\"\n    name: a\n",
            "snippets[0] has no plain directory name",
        ),
        (
            "attached_snippets: []\nsnippets:\n  - dir: a\n    name: a\n  - dir: A\n    \
                 name: b\n",
            "snippets[1] has the same directory",
        ),
        (
            "attached_snippets: []\nsnippets:\n  - dir: a\n    name: a\n  - dir: b\n    \
                 name: a\n",
            "snippets[1] has the same name",
        ),
        (
            "attached_snippets: []\nskipped_snippets: x\n",
            "skipped_snippets",
        ),
        (
            "attached_snippets: []\nsnippets:\n  - dir: a\n    name: \"\"\n",
            "snippets[0] has an empty name",
        ),
    ];
    for (extra, want) in cases {
        let dir = scratch_dir("manifest-bad-snippets");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("manifest.yaml"), format!("{extra}{base}")).unwrap();
        let err = format!("{:#}", read_manifest(&dir).unwrap_err());
        assert!(err.contains(want), "{extra:?}: {err}");
    }
}

#[test]
fn snippet_keys_without_attached_snippets_are_not_read() {
    let dir = scratch_dir("manifest-snippets-only");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("manifest.yaml"),
        "exported_at: x\nfolders:\n  - dir: All\n    name: All\nskipped_snippets:\n  - b\n\
             snippets:\n  - dir: a\n    name: a\ntool_version: x\ntsg_id: x\n",
    )
    .unwrap();
    assert_eq!(read_manifest(&dir).unwrap().snippets, None);
}

#[test]
fn a_folder_directory_named_snippets_is_refused_only_next_to_snippet_rules() {
    let mut m = manifest_with_folders(&["Snippets"]);
    let dir = scratch_dir("manifest-snippets-dir");
    write_manifest(&dir, &m).unwrap();
    m.snippets = Some(Snippets::default());
    write_manifest(&dir, &m).unwrap();
    m.snippets = Some(snippet_data());
    let err = format!("{:#}", write_manifest(&dir, &m).unwrap_err());
    assert!(
        err.contains("folders[0] uses the directory `snippets`"),
        "{err}"
    );
}

fn tenant_data() -> Vec<TenantEntry> {
    vec![TenantEntry {
        api: "airs".to_string(),
        collections: vec!["topics".to_string(), "profiles".to_string()],
        unavailable: vec!["profiles".to_string()],
    }]
}

#[test]
fn manifest_tenant_data_round_trips_with_exact_bytes() {
    let mut m = manifest_with_folders(&["All"]);
    m.tenant = Some(tenant_data());
    let dir = scratch_dir("manifest-tenant");
    write_manifest(&dir, &m).unwrap();
    let text = std::fs::read_to_string(dir.join("manifest.yaml")).unwrap();
    assert!(
        text.contains(
            "tenant:\n  - api: airs\n    collections:\n      - topics\n      - profiles\n    \
                 unavailable:\n      - profiles\n"
        ),
        "{text}"
    );
    assert_eq!(read_manifest(&dir).unwrap(), m);
    let entry = m.tenant_entry("airs").unwrap();
    assert!(entry.holds("topics") && !entry.holds("profiles") && !entry.holds("other"));
    assert!(entry.has_dir());
    assert!(m.tenant_entry("other").is_none());
}

#[test]
fn a_manifest_without_the_tenant_key_has_no_tenant_data_and_an_empty_list_has() {
    let mut m = manifest_with_folders(&["All"]);
    let dir = scratch_dir("manifest-tenant-none");
    write_manifest(&dir, &m).unwrap();
    let text = std::fs::read_to_string(dir.join("manifest.yaml")).unwrap();
    assert!(!text.contains("tenant"), "{text}");
    assert_eq!(read_manifest(&dir).unwrap().tenant, None);
    m.tenant = Some(Vec::new());
    write_manifest(&dir, &m).unwrap();
    assert_eq!(read_manifest(&dir).unwrap().tenant, Some(Vec::new()));
}

#[test]
fn bad_tenant_data_in_a_manifest_is_refused() {
    let base = "exported_at: x\nfolders:\n  - dir: All\n    name: All\ntool_version: x\n";
    let cases = [
        ("tenant: x\n", "\"tenant\" is not a list"),
        ("tenant:\n  - api: airs\n", "tenant[0] is not a mapping"),
        (
            "tenant:\n  - api: airs\n    collections: x\n",
            "tenant[0] is not a mapping",
        ),
        (
            "tenant:\n  - api: ../x\n    collections: []\n",
            "tenant[0] has an `api` that is not a plain name",
        ),
        (
            "tenant:\n  - api: Airs\n    collections: []\n",
            "tenant[0] has an `api` that is not a plain name",
        ),
        (
            "tenant:\n  - api: \"\"\n    collections: []\n",
            "tenant[0] has an `api` that is not a plain name",
        ),
        (
            "tenant:\n  - api: airs\n    collections: []\n  - api: airs\n    collections: []\n",
            "tenant[1] repeats the `api` of an earlier entry",
        ),
        (
            "tenant:\n  - api: airs\n    collections: []\n    unavailable: x\n",
            "tenant[0] is not a mapping",
        ),
    ];
    for (extra, want) in cases {
        let dir = scratch_dir("manifest-bad-tenant");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("manifest.yaml"),
            format!("{base}{extra}tsg_id: x\n"),
        )
        .unwrap();
        let err = format!("{:#}", read_manifest(&dir).unwrap_err());
        assert!(err.contains(want), "{extra:?}: {err}");
        assert!(!err.contains("../x"), "{err}");
    }
}

#[test]
fn a_folder_directory_named_tenant_is_refused_only_next_to_tenant_files() {
    let mut m = manifest_with_folders(&["Tenant"]);
    let dir = scratch_dir("manifest-tenant-dir");
    write_manifest(&dir, &m).unwrap();
    let mut refused = tenant_data();
    refused[0].unavailable = refused[0].collections.clone();
    m.tenant = Some(refused);
    write_manifest(&dir, &m).unwrap();
    m.tenant = Some(tenant_data());
    let err = format!("{:#}", write_manifest(&dir, &m).unwrap_err());
    assert!(
        err.contains("folders[0] uses the directory `tenant`"),
        "{err}"
    );
}

#[test]
fn the_id_map_keeps_every_revision_of_a_tenant_object_lowest_first() {
    let listed = |revision: u64| scope::Listed {
        name: "p".to_string(),
        id: format!("id-{revision}"),
        revision: Some(revision),
        names: Vec::new(),
    };
    let mut ids = IdMap::default();
    for revision in [3, 1, 2] {
        ids.record_tenant("airs", "profiles", listed(revision));
    }
    let found: Vec<&str> = ids
        .revisions("airs", "profiles", "p")
        .iter()
        .map(|l| l.id.as_str())
        .collect();
    assert_eq!(found, ["id-1", "id-2", "id-3"]);
    assert!(ids.revisions("airs", "topics", "p").is_empty());
    assert!(ids.revisions("other", "profiles", "p").is_empty());
    assert_eq!(ids.tenant_objects("airs", "profiles").count(), 1);
    assert_eq!(ids.tenant_objects("airs", "topics").count(), 0);
}

#[test]
fn a_marker_is_an_item_with_marker_keys_named_after_an_attached_snippet() {
    let attached = snippet_data().attached;
    let marker = |v: Value, listed: &str| is_marker(&attached, &v, listed);
    assert!(marker(
        json!({"folder": "Shared", "id": "1", "name": "rbi", "policy_type": "Security",
                   "position": "pre"}),
        "Mobile Users"
    ));
    assert!(marker(
        json!({"folder": "All", "name": "default"}),
        "Shared"
    ));
    assert!(
        marker(json!({"name": "default"}), "All"),
        "no folder: the listed one"
    );
    // Every key a marker may carry, and one more.
    let mut full = json!({"folder": "Shared", "id": "1", "name": "rbi",
                              "policy_type": "Security", "position": "pre",
                              "snippet_ref": "yes", "loc": "Shared", "type": "container"});
    assert_eq!(full.as_object().unwrap().len(), MARKER_KEYS.len());
    assert!(marker(full.clone(), "Shared"));
    for extra in ["description", "disabled", "tag", "override_id"] {
        let fields = full.as_object_mut().unwrap();
        fields.insert(extra.to_string(), json!("x"));
        assert!(!marker(full.clone(), "Shared"), "{extra}");
        full.as_object_mut().unwrap().remove(extra);
    }
    // A snippet attached to another folder, an extra key, and odd types.
    assert!(!marker(json!({"folder": "All", "name": "rbi"}), "All"));
    assert!(!marker(json!({"folder": "Other", "name": "rbi"}), "Shared"));
    assert!(!marker(
        json!({"folder": "Shared", "name": "rbi", "action": "allow"}),
        "Shared"
    ));
    assert!(!marker(
        json!({"folder": "Shared", "name": "rbi", "snippet": "x"}),
        "Shared"
    ));
    assert!(!marker(json!({"folder": "Shared"}), "Shared"));
    assert!(!marker(json!({"folder": 1, "name": "rbi"}), "Shared"));
    assert!(!marker(json!("rbi"), "Shared"));

    let mut m = super::tests::manifest_with_folders(&["Shared"]);
    let item = json!({"folder": "Shared", "name": "rbi", "policy_type": "Security"});
    assert!(!m.is_marker(&item, "Shared"), "no snippet data, no marker");
    m.snippets = Some(snippet_data());
    assert!(m.is_marker(&item, "Shared"));
}

#[test]
fn manifest_without_skips_has_no_optional_keys() {
    let dir = scratch_dir("manifest-minimal");
    write_manifest(&dir, &manifest_with_folders(&["All"])).unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join("manifest.yaml")).unwrap(),
        "exported_at: \"2026-12-04T10:20:30Z\"\nfolders:\n  - dir: All\n    name: All\n\
             tool_version: \"0.1.0\"\ntsg_id: \"1\"\n"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn manifest_from_before_item_8_lists_folders_as_strings() {
    let dir = scratch_dir("manifest-strings");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("manifest.yaml"),
        "exported_at: x\nfolders:\n  - Shared\n  - dir: m%2Fu\n    name: m/u\n\
             tool_version: x\ntsg_id: \"1\"\n",
    )
    .unwrap();
    let m = read_manifest(&dir).unwrap();
    assert_eq!(
        m.folders,
        [
            FolderEntry::plain("Shared"),
            FolderEntry {
                name: "m/u".into(),
                dir: "m%2Fu".into(),
                listed_as: None,
                unavailable: vec![]
            }
        ]
    );
    assert_eq!(m.folder("m/u").unwrap().dir, "m%2Fu");
    assert!(m.folder("m%2Fu").is_none());
    assert!(m.skipped_folders.is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn manifest_folder_entries_must_be_well_formed_and_distinct() {
    let dir = scratch_dir("manifest-entries");
    std::fs::create_dir_all(&dir).unwrap();
    let head = "exported_at: x\ntool_version: x\ntsg_id: \"1\"\n";
    for (tail, needle) in [
        ("folders:\n  - name: a\n", "\"folders\" list"),
        ("folders:\n  - dir: a\n", "\"folders\" list"),
        ("folders:\n  - dir: a\n    name: 7\n", "\"folders\" list"),
        ("folders:\n  - dir: 7\n    name: a\n", "\"folders\" list"),
        ("folders:\n  - - a\n", "\"folders\" list"),
        (
            "folders:\n  - dir: a\n    name: a\n    unavailable: tags\n",
            "\"folders\" list",
        ),
        (
            "folders:\n  - dir: a\n    name: a\n    unavailable:\n      - 1\n",
            "\"folders\" list",
        ),
        (
            "folders:\n  - dir: a\n    name: \"\"\n",
            "folders[0] has an empty name",
        ),
        (
            "folders:\n  - dir: a/b\n    name: x\n",
            "folders[0] has no plain directory name",
        ),
        (
            "folders:\n  - dir: \"..\"\n    name: x\n",
            "folders[0] has no plain directory name",
        ),
        (
            "folders:\n  - dir: .git\n    name: x\n",
            "folders[0] has no plain directory name",
        ),
        (
            "folders:\n  - dir: \"C:x\"\n    name: x\n",
            "folders[0] has no plain directory name",
        ),
        (
            "folders:\n  - dir: \"a:b\"\n    name: x\n",
            "folders[0] has no plain directory name",
        ),
        (
            "folders:\n  - dir: a.\n    name: x\n",
            "folders[0] has no plain directory name",
        ),
        (
            "folders:\n  - dir: \"a \"\n    name: x\n",
            "folders[0] has no plain directory name",
        ),
        (
            "folders:\n  - dir: \" a\"\n    name: x\n",
            "folders[0] has no plain directory name",
        ),
        (
            "folders:\n  - dir: \"\"\n    name: x\n",
            "folders[0] has no plain directory name",
        ),
        (
            "folders:\n  - dir: caf\u{e9}\n    name: x\n",
            "folders[0] has no plain directory name",
        ),
        (
            "folders:\n  - \"a:b\"\n",
            "folders[0] has no plain directory name",
        ),
        (
            "folders:\n  - a\n  - dir: b\n    name: a\n",
            "folders[1] has the same name as folders[0]",
        ),
        (
            "folders:\n  - a\n  - x\n  - dir: a\n    name: b\n",
            "folders[2] has the same directory as folders[0]",
        ),
        (
            "folders:\n  - Shared\n  - dir: shared\n    name: other\n",
            "folders[1] has the same directory as folders[0]",
        ),
        ("folders: []\nskipped_folders: x\n", "skipped_folders"),
        ("folders: []\nfilter: x\n", "filter"),
        ("folders: []\nfilter:\n  - 1\n", "filter"),
        (
            "folders:\n  - dir: a\n    name: a\n    listed_as: 1\n",
            "listed_as",
        ),
        ("folders: []\nskipped_folders:\n  - 1\n", "skipped_folders"),
    ] {
        std::fs::write(dir.join("manifest.yaml"), format!("{head}{tail}")).unwrap();
        let e = read_manifest(&dir).unwrap_err();
        assert!(format!("{e:#}").contains(needle), "{tail}: {e:#}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn manifest_folder_name_may_hold_anything_when_its_directory_is_plain() {
    let dir = scratch_dir("manifest-odd-name");
    let mut m = manifest_with_folders(&["All"]);
    for (i, name) in ["../x", ".git", "a\u{1b}[2K", "manifest.yaml", "x\u{202e}y"]
        .iter()
        .enumerate()
    {
        m.folders.push(FolderEntry {
            name: name.to_string(),
            dir: format!("d{i}"),
            listed_as: None,
            unavailable: vec![],
        });
    }
    write_manifest(&dir, &m).unwrap();
    assert_eq!(read_manifest(&dir).unwrap(), m);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn manifest_in_any_key_order_with_extra_keys_is_read() {
    let dir = scratch_dir("manifest-order");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("manifest.yaml"),
        "tsg_id: \"1\"\nfuture_field:\n  x: 1\nfolders:\n  - Shared\n  - All\n\
             tool_version: \"0.0.9\"\nexported_at: \"2026-12-04T10:20:30Z\"\n",
    )
    .unwrap();
    let m = read_manifest(&dir).unwrap();
    assert_eq!(m.tsg_id, "1");
    assert_eq!(
        m.folders,
        [FolderEntry::plain("Shared"), FolderEntry::plain("All")]
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn manifest_with_missing_or_mistyped_fields_is_an_error() {
    let dir = scratch_dir("manifest-bad");
    std::fs::create_dir_all(&dir).unwrap();
    for (body, needle) in [
        ("exported_at: x\ntool_version: x\nfolders: []\n", "tsg_id"),
        (
            "tsg_id: 1\nexported_at: x\ntool_version: x\nfolders: []\n",
            "tsg_id",
        ),
        (
            "tsg_id: \"1\"\nexported_at: x\ntool_version: x\nfolders:\n  - 1\n",
            "folders",
        ),
        ("[]\n", "tsg_id"),
        ("tsg_id: \"1\n", "line 1, column 9"),
    ] {
        std::fs::write(dir.join("manifest.yaml"), body).unwrap();
        let e = read_manifest(&dir).unwrap_err();
        let path = dir.join("manifest.yaml");
        assert_eq!(e.to_string(), format!("parse {}", path.display()), "{body}");
        assert!(format!("{e:#}").contains(needle), "{body}: {e:#}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn missing_collection_is_absent_but_a_corrupt_one_is_an_error() {
    let dir = scratch_dir("if-present");
    std::fs::create_dir_all(&dir).unwrap();
    assert_eq!(read_collection_if_present(&dir, "tags").unwrap(), None);
    std::fs::write(dir.join("tags.yaml"), "[]\n").unwrap();
    assert_eq!(
        read_collection_if_present(&dir, "tags").unwrap(),
        Some(vec![])
    );
    std::fs::write(dir.join("tags.yaml"), "- name: a\n- name: \"b\n").unwrap();
    let e = read_collection_if_present(&dir, "tags").unwrap_err();
    assert!(format!("{e:#}").contains("line 2, column 9"), "{e:#}");
    std::fs::write(dir.join("tags.yaml"), "{}\n").unwrap();
    assert!(read_collection_if_present(&dir, "tags").is_err());
    std::fs::write(dir.join("tags.yaml"), "").unwrap();
    let e = read_collection_if_present(&dir, "tags").unwrap_err();
    assert!(format!("{e:#}").contains("empty document"), "{e:#}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn json_collection_file_without_a_yaml_file_is_an_error_not_an_empty_collection() {
    let dir = scratch_dir("old-json-collection");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("tags.json"), "[]\n").unwrap();
    let text = read_collection_if_present(&dir, "tags")
        .unwrap_err()
        .to_string();
    assert!(text.contains("tags.json"), "{text}");
    assert!(text.contains("export it again"), "{text}");
    assert_eq!(read_collection_if_present(&dir, "addresses").unwrap(), None);
    std::fs::write(dir.join("tags.yaml"), "[]\n").unwrap();
    assert_eq!(
        read_collection_if_present(&dir, "tags").unwrap(),
        Some(vec![])
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn missing_manifest_error_names_the_file() {
    let dir = scratch_dir("manifest-missing");
    let e = read_manifest(&dir).unwrap_err();
    let path = dir.join("manifest.yaml");
    assert_eq!(e.to_string(), format!("read {}", path.display()));
}

#[test]
fn json_snapshot_from_before_yaml_is_named_as_such() {
    let dir = scratch_dir("manifest-old-json");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
            dir.join("manifest.json"),
            r#"{"tsg_id": "1", "exported_at": "unix:0", "tool_version": "0.1.0", "folders": ["Shared"]}"#,
        )
        .unwrap();
    let text = read_manifest(&dir).unwrap_err().to_string();
    assert!(text.contains("manifest.yaml"), "{text}");
    assert!(text.contains("JSON snapshot"), "{text}");
    assert!(text.contains("export it again"), "{text}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn collection_read_error_other_than_missing_is_an_error() {
    let dir = scratch_dir("if-present-unreadable");
    std::fs::create_dir_all(dir.join("tags.yaml")).unwrap();
    let e = read_collection_if_present(&dir, "tags").unwrap_err();
    assert!(e.to_string().starts_with("read "), "{e}");
    assert!(e.to_string().contains("tags.yaml"), "{e}");
    std::fs::remove_dir(dir.join("tags.yaml")).unwrap();

    std::fs::write(dir.join("tags.yaml"), b"- name: \xff\n").unwrap();
    let e = read_collection_if_present(&dir, "tags").unwrap_err();
    assert!(e.to_string().starts_with("read "), "{e}");
    assert!(e.to_string().contains("tags.yaml"), "{e}");
    assert!(format!("{e:#}").contains("UTF-8"), "{e:#}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn collection_that_is_not_a_sequence_is_an_error() {
    let dir = scratch_dir("not-array");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("tags.yaml"), "name: x\n").unwrap();
    let e = read_collection(&dir, "tags").unwrap_err();
    assert!(e.to_string().contains("expected a YAML sequence"), "{e}");
    std::fs::write(dir.join("tags.yaml"), "- name: x\n   color: Red\n").unwrap();
    let e = read_collection(&dir, "tags").unwrap_err();
    assert!(format!("{e:#}").contains("line 2, column 4"), "{e:#}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn collection_item_that_is_not_a_mapping_is_an_error() {
    let dir = scratch_dir("not-objects");
    std::fs::create_dir_all(&dir).unwrap();
    for (body, index) in [
        ("- oops\n", 0),
        ("- name: a\n- null\n", 1),
        ("- name: a\n- name: b\n- - name: c\n", 2),
        ("- name: a\n- 7\n- x\n", 1),
    ] {
        std::fs::write(dir.join("tags.yaml"), body).unwrap();
        for e in [
            read_collection(&dir, "tags").unwrap_err(),
            read_collection_if_present(&dir, "tags").unwrap_err(),
        ] {
            let text = e.to_string();
            assert!(text.contains("tags.yaml"), "{body}: {text}");
            assert!(text.contains(&format!("item {index} ")), "{body}: {text}");
            assert!(!text.contains("oops"), "{text}");
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

pub(super) fn manifest_with_folders(folders: &[&str]) -> Manifest {
    Manifest {
        tsg_id: "1".into(),
        exported_at: "2026-12-04T10:20:30Z".into(),
        tool_version: "0.1.0".into(),
        folders: folders.iter().map(|f| FolderEntry::plain(f)).collect(),
        skipped_folders: Vec::new(),
        filter: Vec::new(),
        ordered_collections: Vec::new(),
        collections: Vec::new(),
        before_discovery: false,
        snippets: None,
        tenant: None,
        converted_from: None,
        snippet_filter: Vec::new(),
        without_predefined: None,
        secrets_kept: false,
        tenant_secrets: false,
        files: None,
    }
}

#[test]
fn the_source_of_a_converted_snapshot_round_trips_and_an_export_names_none() {
    let mut m = manifest_with_folders(&["Shared"]);
    let text = yaml::emit(&m.to_value());
    assert!(!text.contains("converted_from"), "{text}");
    m.converted_from = Some("panorama".into());
    let text = yaml::emit(&m.to_value());
    assert!(text.contains("converted_from: panorama\n"), "{text}");
    let back = Manifest::from_value(&yaml::parse(&text).unwrap()).unwrap();
    assert_eq!(back, m);
    let bad = text.replace("converted_from: panorama", "converted_from: []");
    let e = Manifest::from_value(&yaml::parse(&bad).unwrap()).unwrap_err();
    assert!(
        format!("{e:#}").contains("\"converted_from\" is not a string"),
        "{e:#}"
    );
}

/// A converted manifest carries the marker entry in `tenant`, which a
/// reader without the special case refuses (its `api` is not a plain
/// name), so an older scmuggler cannot read the snapshot without the
/// guard of `converted_from`. Key and marker must come together.
#[test]
fn a_converted_manifest_holds_a_marker_that_an_older_reader_refuses() {
    let mut m = manifest_with_folders(&["Shared"]);
    m.converted_from = Some("panorama".into());
    m.tenant = Some(vec![TenantEntry {
        api: "setup".into(),
        collections: vec!["folders".into()],
        unavailable: Vec::new(),
    }]);
    let text = yaml::emit(&m.to_value());
    assert!(
        text.contains(&format!("  - api: {CONVERTED_MARKER}\n")),
        "{text}"
    );
    let back = Manifest::from_value(&yaml::parse(&text).unwrap()).unwrap();
    assert_eq!(back, m);
    // What a reader without the special case does with the marker.
    let mut old = m.clone();
    old.converted_from = None;
    old.tenant.as_mut().unwrap().push(TenantEntry {
        api: CONVERTED_MARKER.into(),
        collections: Vec::new(),
        unavailable: Vec::new(),
    });
    let e = check_tenant(&old).unwrap_err();
    assert!(e.to_string().contains("not a plain name"), "{e}");
    // The key without the marker, and the marker without the key.
    let no_marker: String = text
        .lines()
        .filter(|l| !l.contains(CONVERTED_MARKER))
        .map(|l| format!("{l}\n"))
        .collect();
    let no_marker = no_marker.replace("    collections: []\n", "");
    let e = Manifest::from_value(&yaml::parse(&no_marker).unwrap()).unwrap_err();
    assert!(
        format!("{e:#}").contains("has `converted_from` and lacks"),
        "{e:#}"
    );
    let no_key = text.replace("converted_from: panorama\n", "");
    let e = Manifest::from_value(&yaml::parse(&no_key).unwrap()).unwrap_err();
    assert!(format!("{e:#}").contains("lacks `converted_from`"), "{e:#}");
    let full = text.replace(
        &format!("  - api: {CONVERTED_MARKER}\n    collections: []\n"),
        &format!("  - api: {CONVERTED_MARKER}\n    collections:\n      - x\n"),
    );
    assert!(Manifest::from_value(&yaml::parse(&full).unwrap()).is_err());
}

/// The marker of an export limited with `--snippet` is one entry
/// without collections, as the marker of a converted snapshot is.
#[test]
fn mut30_the_snippet_marker_appears_once_and_lists_nothing() {
    let mut m = manifest_with_folders(&[]);
    m.snippet_filter = vec!["branch".into()];
    let text = yaml::emit(&m.to_value());
    let entry = format!("  - api: {SNIPPET_MARKER}\n    collections: []\n");
    assert!(text.contains(&entry), "{text}");
    // A manifest whose `tenant` holds the marker alone has no
    // tenant-level data.
    let back = Manifest::from_value(&yaml::parse(&text).unwrap()).unwrap();
    assert_eq!(back.tenant, None);
    assert_eq!(back, m);
    let twice = text.replace(&entry, &format!("{entry}{entry}"));
    let e = Manifest::from_value(&yaml::parse(&twice).unwrap()).unwrap_err();
    assert!(
        format!("{e:#}").contains(&format!(
            "the `tenant` entry `{SNIPPET_MARKER}` appears more than once"
        )),
        "{e:#}"
    );
    let listing = text.replace(
        &entry,
        &format!("  - api: {SNIPPET_MARKER}\n    collections:\n      - snippets\n"),
    );
    let e = Manifest::from_value(&yaml::parse(&listing).unwrap()).unwrap_err();
    assert!(
        format!("{e:#}").contains(&format!(
            "the `tenant` entry `{SNIPPET_MARKER}` lists collections, which it never has"
        )),
        "{e:#}"
    );
}

/// An export limited with `--snippet` records the names and carries a
/// marker entry that a reader from before `snippet_filter` refuses, so
/// that reader cannot take the few definitions for the whole tenant's.
#[test]
fn a_snippet_filter_round_trips_with_a_marker_that_an_older_reader_refuses() {
    let mut m = manifest_with_folders(&[]);
    let text = yaml::emit(&m.to_value());
    assert!(!text.contains("snippet_filter"), "{text}");
    assert!(!text.contains(SNIPPET_MARKER), "{text}");
    m.snippet_filter = vec!["branch".into(), "hub".into()];
    m.snippets = Some(Snippets {
        exported: vec![SnippetEntry {
            name: "branch".into(),
            dir: "branch".into(),
        }],
        collections: vec!["tags".into(), "security-rules".into()],
        ..Snippets::default()
    });
    m.tenant = Some(vec![TenantEntry {
        api: "setup".into(),
        collections: vec!["snippets".into()],
        unavailable: Vec::new(),
    }]);
    let text = yaml::emit(&m.to_value());
    assert!(
        text.contains("snippet_filter:\n  - branch\n  - hub\n"),
        "{text}"
    );
    assert!(
        text.contains(&format!("  - api: {SNIPPET_MARKER}\n    collections: []\n")),
        "{text}"
    );
    let back = Manifest::from_value(&yaml::parse(&text).unwrap()).unwrap();
    assert_eq!(back, m);
    // What a reader without the special case does with the marker.
    let mut old = m.clone();
    old.snippet_filter.clear();
    old.tenant.as_mut().unwrap().push(TenantEntry {
        api: SNIPPET_MARKER.into(),
        collections: Vec::new(),
        unavailable: Vec::new(),
    });
    let e = check_tenant(&old).unwrap_err();
    assert!(e.to_string().contains("not a plain name"), "{e}");
    // The key without the marker, the marker without the key, and a
    // key that names nothing.
    let no_marker = text.replace(
        &format!("  - api: {SNIPPET_MARKER}\n    collections: []\n"),
        "",
    );
    let e = Manifest::from_value(&yaml::parse(&no_marker).unwrap()).unwrap_err();
    assert!(
        format!("{e:#}").contains("has `snippet_filter` and lacks"),
        "{e:#}"
    );
    let no_key = text.replace("snippet_filter:\n  - branch\n  - hub\n", "");
    let e = Manifest::from_value(&yaml::parse(&no_key).unwrap()).unwrap_err();
    assert!(format!("{e:#}").contains("lacks `snippet_filter`"), "{e:#}");
    let empty = text.replace(
        "snippet_filter:\n  - branch\n  - hub\n",
        "snippet_filter: []\n",
    );
    let e = Manifest::from_value(&yaml::parse(&empty).unwrap()).unwrap_err();
    assert!(format!("{e:#}").contains("names no snippet"), "{e:#}");
    let bad = text.replace(
        "snippet_filter:\n  - branch\n  - hub\n",
        "snippet_filter: x\n",
    );
    let e = Manifest::from_value(&yaml::parse(&bad).unwrap()).unwrap_err();
    assert!(format!("{e:#}").contains("\"snippet_filter\""), "{e:#}");
    // A converted and limited manifest carries both markers.
    m.converted_from = Some("panorama".into());
    let both = yaml::emit(&m.to_value());
    assert!(both.contains(CONVERTED_MARKER) && both.contains(SNIPPET_MARKER));
    let back = Manifest::from_value(&yaml::parse(&both).unwrap()).unwrap();
    assert_eq!(back, m);
}

/// A snapshot without predefined content says so in `predefined` and
/// names the locked snippets it left out. The marker entry makes a
/// reader from before the key refuse the manifest: it would report the
/// predefined objects of the other side as added or deleted.
#[test]
fn a_manifest_with_secrets_round_trips_with_its_key_and_marker() {
    let mut m = manifest_with_folders(&["Shared"]);
    let text = yaml::emit(&m.to_value());
    assert!(
        !text.contains("secrets:") && !text.contains(SECRETS_MARKER),
        "{text}"
    );
    m.secrets_kept = true;
    let text = yaml::emit(&m.to_value());
    assert!(text.contains("secrets: kept\n"), "{text}");
    let marker = format!("  - api: {SECRETS_MARKER}\n    collections: []\n");
    assert!(text.contains(&marker), "{text}");
    let parse = |t: &str| Manifest::from_value(&yaml::parse(t).unwrap());
    assert_eq!(parse(&text).unwrap(), m);
    let e = parse(&text.replace("secrets: kept\n", "")).unwrap_err();
    assert!(format!("{e:#}").contains(SECRETS_MARKER), "{e:#}");
    let e = parse(&text.replace(SECRETS_MARKER, "airs")).unwrap_err();
    assert!(format!("{e:#}").contains(SECRETS_MARKER), "{e:#}");
    let e = parse(&text.replace("secrets: kept", "secrets: some")).unwrap_err();
    assert!(format!("{e:#}").contains("secrets"), "{e:#}");
    // `all` says that the tenant-level files hold their secrets too.
    m.tenant_secrets = true;
    let text = yaml::emit(&m.to_value());
    assert!(
        text.contains("secrets: all\n") && text.contains(&marker),
        "{text}"
    );
    assert_eq!(parse(&text).unwrap(), m);
}

/// A password hash is kept at a secret path like the stored form, is
/// never taken for something a write can send, and is masked wherever
/// it is printed. A variable name and a short text are no hash.
#[test]
fn a_password_hash_is_kept_masked_and_never_sendable() {
    const HASH: &str = "$5$rounds=5000$abcdefgh$0123456789abcdefghijABCDEFGHIJ./0123456789a";
    let hash = Value::from(HASH);
    assert!(is_password_hash(&hash) && is_kept_secret(&hash) && !is_stored_secret(&hash));
    for no in [
        "$eth-internet",
        "$5$short",
        "$5$has a space in it and is long enough to count",
        "5$abc$0123456789abcdefghijABCDEFGHIJ",
        "$$0123456789abcdefghijABCDEFGHIJabcdef",
    ] {
        assert!(!is_password_hash(&Value::from(no)), "{no}");
    }
    let users = crate::client::collection_named("local-users").unwrap().1;
    let item = json!({"name": "u", "password": HASH});
    let kept = canonicalize_keeping(vec![item.clone()], users, true);
    assert_eq!(kept[0]["password"], HASH);
    let hidden = canonicalize(vec![item.clone()], users);
    assert_eq!(hidden[0]["password"], SECRET_PLACEHOLDER);
    assert!(has_secret_field(&kept[0], users.secret.paths));
    assert_eq!(masked(&kept[0])["password"], SECRET_SHOWN);
    let line = format!("x {HASH} y $var z");
    assert_eq!(masked_text(&line), format!("x {SECRET_SHOWN} y $var z"));
    let other = json!({"name": "u", "password": (HASH.replace("0123", "9999"))});
    let (before, after) = shown_pair(&kept[0], &other);
    assert_eq!(before["password"], SECRET_SHOWN);
    assert_eq!(after["password"], SECRET_SHOWN_CHANGED);
}

/// The private key of a certificate and the passphrase scmuggler made
/// for it are secrets by their form: sendable, masked in an object
/// and in raw text (also with the `\n` of a JSON string), and replaced
/// by the placeholder on a side that keeps no secrets.
#[test]
fn a_private_key_and_its_passphrase_are_found_by_form() {
    const KEY: &str =
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIB\nxyz=\n-----END ENCRYPTED PRIVATE KEY-----";
    let pass = key_passphrase(&[7u8; 12]);
    assert_eq!(pass.len(), 30);
    assert!(is_key_passphrase(&Value::from(pass.as_str())));
    assert!(!is_key_passphrase(&Value::from("scmk1-short")));
    assert!(!is_key_passphrase(&Value::from(format!("{pass}0"))));
    let key = Value::from(KEY);
    assert!(is_key_block(&key) && is_sendable_secret(&key) && is_kept_secret(&key));
    for no in [
        "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----",
        "text -----BEGIN PRIVATE KEY-----\nAA\n-----END PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----\nAA\n-----END PRIVATE KEY----- and more",
    ] {
        assert!(!is_key_block(&Value::from(no)), "{no}");
    }
    assert_eq!(
        key_block_in(&format!(
            "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n{KEY}\n"
        )),
        Some(KEY)
    );
    assert_eq!(key_block_in("-----BEGIN CERTIFICATE-----\nAA"), None);
    let cert = json!({"name": "c", "private_key": KEY, "passphrase": (pass.as_str())});
    let shown = masked(&cert);
    assert_eq!(shown["private_key"], SECRET_SHOWN);
    assert_eq!(shown["passphrase"], SECRET_SHOWN);
    assert!(holds_stored_secret(&cert));
    let line = format!("a {} b {pass} c -----BEGIN x", cert["private_key"]);
    let out = masked_text(&line);
    assert!(!out.contains("MIIB") && !out.contains(&pass), "{out}");
    assert!(out.ends_with(" c -----BEGIN x"), "{out}");
    let mut plain = cert.clone();
    // Without the secret paths these are texts in the form of a
    // secret outside a secret field, which get the marker.
    without_stored(&mut plain, &[]);
    assert_eq!(plain["private_key"], HIDDEN_TEXT);
    assert_eq!(plain["passphrase"], HIDDEN_TEXT);
}

/// Tenant-level secrets are found by place: a printed object shows
/// neither value and still says that one changed. A `null`, the
/// placeholder, and a field elsewhere stay as they are.
#[test]
fn a_secret_found_by_its_place_is_printed_as_a_changed_or_unchanged_token() {
    let secrets = &["auth.token", "list.value"];
    let old = json!({"name": "n", "auth": {"token": "plain one", "user": "kept"},
                         "list": [{"value": 7}, {"value": null}], "token": "elsewhere"});
    let new = json!({"name": "n", "auth": {"token": "plain two", "user": "kept"},
                         "list": [{"value": 7}, {"value": SECRET_PLACEHOLDER}], "token": "elsewhere"});
    let (a, b) = (disguised(&old, secrets), disguised(&new, secrets));
    assert_eq!(a["auth"]["user"], "kept");
    assert_eq!(a["token"], "elsewhere");
    assert_eq!(a["list"][1]["value"], Value::Null);
    assert_eq!(b["list"][1]["value"], SECRET_PLACEHOLDER);
    let (before, after) = shown_pair(&a, &b);
    let text = format!("{before} {after}");
    assert!(!text.contains("plain") && !text.contains(":7"), "{text}");
    assert_eq!(before["auth"]["token"], SECRET_SHOWN);
    assert_eq!(after["auth"]["token"], SECRET_SHOWN_CHANGED);
    assert_eq!(after["list"][0]["value"], SECRET_SHOWN);
    assert_eq!(disguised(&old, &[]), old);
}

#[test]
fn only_the_stored_form_of_a_secret_is_kept_and_only_when_asked() {
    let (_, c) = crate::client::collection_named("bgp-auth-profiles").unwrap();
    let stored = format!("{STORED_SECRET_PREFIX}{}", "Ab+/".repeat(12));
    for (value, is_stored) in [
        (Value::from(stored.clone()), true),
        (Value::from("-AQ==short"), false),
        (
            Value::from(format!("{STORED_SECRET_PREFIX}{}", "a b ".repeat(12))),
            false,
        ),
        (Value::from(format!("x{stored}")), false),
        (Value::from("********"), false),
        (Value::from(SECRET_PLACEHOLDER), false),
        (Value::from(7), false),
    ] {
        assert_eq!(is_stored_secret(&value), is_stored, "{value:?}");
        let item = json!({"name": "p", "folder": "All", "secret": (value.clone())});
        let hidden = canonicalize(vec![item.clone()], c).remove(0);
        assert_eq!(
            hidden["secret"],
            Value::from(SECRET_PLACEHOLDER),
            "{value:?}"
        );
        let kept = canonicalize_keeping(vec![item.clone()], c, true).remove(0);
        let expected = if is_stored {
            value.clone()
        } else {
            Value::from(SECRET_PLACEHOLDER)
        };
        assert_eq!(kept["secret"], expected, "{value:?}");
        assert_eq!(
            has_secret_field(&item, c.secret.paths),
            !is_stored,
            "{value:?}"
        );
        assert_eq!(
            stored_secrets(&item, c.secret.paths).len(),
            usize::from(is_stored)
        );
    }
    let null = json!({"name": "p", "secret": null});
    assert!(has_secret_field(&null, c.secret.paths));
    assert!(!has_secret_field(&json!({"name": "p"}), c.secret.paths));
}

#[test]
fn a_printed_object_shows_no_stored_secret() {
    let one = format!("{STORED_SECRET_PREFIX}{}", "A".repeat(40));
    let two = format!("{STORED_SECRET_PREFIX}{}", "B".repeat(40));
    let v = json!({"name": "p", "note": (one.clone()), "server": [{"secret": (one.clone())}, {"secret": (two.clone())}]});
    let text = masked(&v).to_string();
    assert!(!text.contains(STORED_SECRET_PREFIX), "{text}");
    assert_eq!(text.matches(SECRET_SHOWN).count(), 3, "{text}");
    assert!(holds_stored_secret(&v) && !holds_stored_secret(&masked(&v)));
    let changed = json!({"name": "p", "note": (one.clone()), "server": [{"secret": (one.clone())}, {"secret": (one.clone())}]});
    let (before, after) = shown_pair(&v, &changed);
    assert_eq!(before, masked(&v));
    assert_eq!(after["server"][0]["secret"], Value::from(SECRET_SHOWN));
    assert_eq!(
        after["server"][1]["secret"],
        Value::from(SECRET_SHOWN_CHANGED)
    );
    let fewer = json!({"name": "p", "server": [{"secret": (one.clone())}]});
    let (_, after) = shown_pair(&v, &fewer);
    assert_eq!(after["server"][0]["secret"], Value::from(SECRET_SHOWN));
    let (_, same) = shown_pair(&v, &v);
    assert_eq!(same, masked(&v));
}

#[test]
fn a_manifest_without_predefined_content_round_trips_with_its_key_and_marker() {
    let mut m = manifest_with_folders(&["Shared"]);
    let text = yaml::emit(&m.to_value());
    assert!(!text.contains("predefined"), "{text}");
    assert!(!text.contains(PREDEFINED_MARKER), "{text}");
    assert_eq!(
        Manifest::from_value(&yaml::parse(&text).unwrap())
            .unwrap()
            .without_predefined,
        None
    );
    m.without_predefined = Some(vec!["default".into(), "office365".into()]);
    let text = yaml::emit(&m.to_value());
    let key = "predefined: left_out\npredefined_snippets:\n  - default\n  - office365\n";
    let marker = format!("  - api: {PREDEFINED_MARKER}\n    collections: []\n");
    assert!(text.contains(key), "{text}");
    assert!(text.contains(&marker), "{text}");
    let back = Manifest::from_value(&yaml::parse(&text).unwrap()).unwrap();
    assert_eq!(back, m);
    // A manifest whose only `tenant` entry is the marker holds no
    // tenant-level data, as an export limited with --folder.
    assert_eq!(back.tenant, None);
    // What a reader without the special case does with the marker.
    let mut old = m.clone();
    old.without_predefined = None;
    old.tenant = Some(vec![TenantEntry {
        api: PREDEFINED_MARKER.into(),
        collections: Vec::new(),
        unavailable: Vec::new(),
    }]);
    let e = check_tenant(&old).unwrap_err();
    assert!(e.to_string().contains("not a plain name"), "{e}");
    // The key without the marker, the marker without the key, a value
    // this version does not know, and the key without its list.
    let parse = |text: &str| Manifest::from_value(&yaml::parse(text).unwrap());
    let e = parse(&text.replace(&format!("tenant:\n{marker}"), "")).unwrap_err();
    assert!(
        format!("{e:#}").contains("has `predefined` and lacks"),
        "{e:#}"
    );
    let e = parse(&text.replace(key, "")).unwrap_err();
    assert!(format!("{e:#}").contains("lacks `predefined`"), "{e:#}");
    let e = parse(&text.replace("predefined: left_out", "predefined: kept")).unwrap_err();
    assert!(format!("{e:#}").contains("does not know"), "{e:#}");
    let e = parse(&text.replace("predefined: left_out\n", "")).unwrap_err();
    assert!(format!("{e:#}").contains("lacks `predefined`"), "{e:#}");
    let no_list = text.replace("predefined_snippets:\n  - default\n  - office365\n", "");
    let e = parse(&no_list).unwrap_err();
    assert!(format!("{e:#}").contains("predefined_snippets"), "{e:#}");
    // An empty list is a tenant without a locked snippet.
    m.without_predefined = Some(Vec::new());
    let text = yaml::emit(&m.to_value());
    assert!(text.contains("predefined_snippets: []\n"), "{text}");
    assert_eq!(parse(&text).unwrap(), m);
    // With tenant-level data and the other markers.
    m.tenant = Some(vec![TenantEntry {
        api: "setup".into(),
        collections: vec!["snippets".into()],
        unavailable: Vec::new(),
    }]);
    m.snippet_filter = vec!["branch".into()];
    m.snippets = Some(Snippets::default());
    let all = yaml::emit(&m.to_value());
    assert!(all.contains(SNIPPET_MARKER) && all.contains(PREDEFINED_MARKER));
    assert_eq!(parse(&all).unwrap(), m);
}

/// Review of item 32: the keys of the tenant-level objects a snapshot
/// left out round-trip through `left_out.yaml`, a missing file is
/// `None`, and a file of another shape is an error. No collection of
/// any tenant-level API has the file's name.
#[test]
fn the_left_out_keys_round_trip_and_a_missing_file_is_none() {
    let dir = scratch_dir("left-out");
    assert_eq!(read_left_out(&dir).unwrap(), None);
    let mut keys = LeftOutKeys::new();
    keys.insert("zones".into(), vec!["b".into(), "a".into(), "a".into()]);
    keys.insert("rules".into(), Vec::new());
    write_left_out(&dir, &keys).unwrap();
    let text = std::fs::read_to_string(dir.join("left_out.yaml")).unwrap();
    assert_eq!(text, "rules: []\nzones:\n  - a\n  - b\n");
    let back = read_left_out(&dir).unwrap().unwrap();
    assert_eq!(back["zones"], ["a", "b"].map(String::from).into());
    assert!(back["rules"].is_empty());
    std::fs::write(dir.join("left_out.yaml"), "- a\n").unwrap();
    assert!(read_left_out(&dir).is_err());
    std::fs::write(dir.join("left_out.yaml"), "zones:\n  - a: 1\n").unwrap();
    assert!(read_left_out(&dir).is_err());
    for api in crate::scope::TENANT_APIS {
        for c in api.collections {
            assert_ne!(c.name, LEFT_OUT_FILE, "{}", api.name);
        }
    }
}

/// Review of item 32 (**live**, a read-only export of the lab tenant on
/// 2026-12-16): a folder's own object that overrides an object of the
/// predefined catalog carries `override_loc: predefined-snippet` and
/// `override_type: snippet` and no `snippet` field. It is the user's
/// object and is kept. A copy of a locked snippet's object that
/// overrides a predefined one carries `snippet` too and is left out.
#[test]
fn a_folder_object_that_overrides_a_predefined_one_is_kept() {
    let shipped = Shipped::with(["default".to_string()]);
    let own = crate::json::json!({
        "name": "tag", "folder": "All",
        "override_loc": "predefined-snippet", "override_type": "snippet"
    });
    assert!(!shipped.folder_item(&own));
    let above = crate::json::json!({
        "name": "tag", "folder": "Branch",
        "override_loc": "All", "override_type": "container"
    });
    assert!(!shipped.folder_item(&above));
    let copy = crate::json::json!({
        "name": "tag", "folder": "All", "snippet": "default",
        "override_loc": "predefined-snippet", "override_type": "snippet"
    });
    assert!(shipped.folder_item(&copy));
}

/// Review of item 32: a manifest that lists a snippet it holds under
/// `predefined_snippets` is refused, on read and on write.
#[test]
fn a_manifest_that_left_out_a_snippet_it_holds_is_refused() {
    let mut m = manifest_with_folders(&["Shared"]);
    m.snippets = Some(Snippets {
        exported: vec![SnippetEntry {
            name: "mine".into(),
            dir: "mine".into(),
        }],
        ..Snippets::default()
    });
    m.without_predefined = Some(vec!["default".into()]);
    let text = yaml::emit(&m.to_value());
    assert!(Manifest::from_value(&yaml::parse(&text).unwrap()).is_ok());
    m.without_predefined = Some(vec!["default".into(), "mine".into()]);
    let text = yaml::emit(&m.to_value());
    let e = Manifest::from_value(&yaml::parse(&text).unwrap()).unwrap_err();
    assert!(format!("{e:#}").contains("predefined_snippets"), "{e:#}");
    assert!(write_manifest(&scratch_dir("locked-held"), &m).is_err());
}

#[test]
fn manifest_folder_that_is_not_a_plain_name_is_rejected() {
    let dir = scratch_dir("manifest-folders");
    std::fs::create_dir_all(&dir).unwrap();
    for bad in [
        "",
        ".",
        "..",
        "/etc",
        "../other",
        "a/b",
        r"a\\b",
        r"C:\\x",
        r"a\u001b[2Kb",
        r"a\u0000b",
        r"a\u009bb",
        r"Sh\u202ederah",
        r"a\u2028b",
        r"a\u2029b",
        r"a\u2066b",
        r"a\u200fb",
        r"a\u061cb",
        ".git",
        ".gitignore",
        ".hidden",
        "manifest.yaml",
        "manifest.json",
    ] {
        let body = format!(
            "tsg_id: \"1\"\nexported_at: x\ntool_version: x\nfolders:\n  - Shared\n  - \"{bad}\"\n"
        );
        std::fs::write(dir.join("manifest.yaml"), body).unwrap();
        let e = read_manifest(&dir).unwrap_err();
        let text = format!("{e:#}");
        assert!(text.contains("folders[1]"), "{bad:?}: {text}");
        assert!(
            !text.chars().any(crate::text::is_unsafe_for_terminal),
            "{bad:?}: {text:?}"
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn manifest_folder_names_seen_live_are_accepted() {
    let dir = scratch_dir("manifest-folders-ok");
    let m = manifest_with_folders(&["Shared", "All", "ngfw-shared", "Mobile Users", "a.b_c"]);
    write_manifest(&dir, &m).unwrap();
    assert_eq!(read_manifest(&dir).unwrap(), m);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn write_manifest_refuses_a_folder_that_is_not_a_plain_name() {
    let dir = scratch_dir("manifest-write-bad");
    for bad in ["..", "a/b", "/abs", "", ".git", "manifest.yaml"] {
        let e = write_manifest(&dir, &manifest_with_folders(&[bad])).unwrap_err();
        assert!(format!("{e:#}").contains("folders[0]"), "{bad:?}: {e:#}");
    }
    assert!(!dir.join("manifest.yaml").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn every_directory_name_the_export_writes_passes_the_manifest_check() {
    for name in [
        "Shared",
        "Mobile Users",
        "a/b",
        "..",
        ".git",
        "C:\\x",
        "a:b",
        "trailing.",
        " padded ",
        "caf\u{e9}",
        "100%",
        "v1.2_x-y",
    ] {
        let entry = FolderEntry {
            dir: crate::folders::dir_name(name).unwrap(),
            ..FolderEntry::plain(name)
        };
        check_folders(&[entry]).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn a_bare_string_folder_list_marks_a_manifest_from_before_folder_discovery() {
    let head = "tsg_id: \"1\"\nexported_at: x\ntool_version: x\n";
    let dir = scratch_dir("manifest-legacy");
    std::fs::create_dir_all(&dir).unwrap();
    for (folders, expected) in [
        ("folders:\n  - Shared\n", true),
        ("folders:\n  - Shared\n  - dir: All\n    name: All\n", true),
        ("folders:\n  - dir: Shared\n    name: Shared\n", false),
        ("folders: []\n", false),
    ] {
        std::fs::write(dir.join("manifest.yaml"), format!("{head}{folders}")).unwrap();
        let m = read_manifest(&dir).unwrap();
        assert_eq!(m.before_discovery, expected, "{folders}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_marker_id_is_kept_by_listed_folder_and_only_when_it_is_the_only_one() {
    let mut ids = IdMap::default();
    ids.record_markers(
        "security-rules",
        "Shared",
        &[json!({"id": "m1", "name": "s"})],
    );
    let key = |folder: &str| ObjectKey {
        name: Some("s".to_string()),
        folder: folder.to_string(),
        snippet: None,
    };
    assert_eq!(ids.marker("security-rules", &key("Shared")), Some("m1"));
    assert_eq!(ids.marker("security-rules", &key("")), None);
    assert_eq!(ids.marker("nat-rules", &key("Shared")), None);
    assert_eq!(ids.get("security-rules", &key("Shared")), IdLookup::Unknown);
    let again = json!({"id": "m2", "name": "s", "folder": "Shared"});
    ids.record_markers("security-rules", "Shared", &[again]);
    assert_eq!(ids.marker("security-rules", &key("Shared")), None);
}

#[test]
fn audit_a_manifest_dir_that_dir_name_never_writes_is_refused() {
    // `is_plain_dir` says it accepts what `folders::dir_name` can write,
    // but `dir_name` encodes the first character of a Windows device name,
    // and a manifest with `dir: NUL` or `dir: con.txt` loads. On Windows
    // `root.join("NUL")` is the null device, not a directory.
    for dir in ["NUL", "con.txt", "COM1", "lpt9"] {
        assert_ne!(crate::folders::dir_name(dir).unwrap(), dir);
        let entry = FolderEntry {
            name: "x".to_string(),
            dir: dir.to_string(),
            listed_as: None,
            unavailable: Vec::new(),
        };
        assert!(
            check_folders(&[entry]).is_err(),
            "a manifest dir `{dir}` loads although dir_name never writes it"
        );
    }
}

#[test]
fn the_filter_children_key_is_written_with_a_filter_and_read_back() {
    let dir = scratch_dir("manifest-filter-children");
    let mut m = Manifest {
        tsg_id: "1".into(),
        exported_at: "2026-12-04T00:00:00Z".into(),
        tool_version: "0.1.0".into(),
        folders: Vec::new(),
        skipped_folders: Vec::new(),
        filter: Vec::new(),
        ordered_collections: Vec::new(),
        collections: Vec::new(),
        before_discovery: false,
        snippets: None,
        tenant: None,
        converted_from: None,
        snippet_filter: Vec::new(),
        without_predefined: None,
        secrets_kept: false,
        tenant_secrets: false,
        files: None,
    };
    write_manifest_marked(&dir, &m, true).unwrap();
    assert_eq!(read_manifest_marked(&dir).unwrap(), (m.clone(), false));
    m.filter = vec!["Mid".into()];
    write_manifest_marked(&dir, &m, true).unwrap();
    let text = std::fs::read_to_string(dir.join(MANIFEST)).unwrap();
    assert!(text.contains("filter_children: true\n"), "{text}");
    assert_eq!(read_manifest_marked(&dir).unwrap(), (m.clone(), true));
    assert_eq!(read_manifest(&dir).unwrap(), m);
    write_manifest(&dir, &m).unwrap();
    assert_eq!(read_manifest_marked(&dir).unwrap(), (m.clone(), false));
    let head = "exported_at: \"2026-12-04T00:00:00Z\"\nfolders: []\n";
    let tail = "tool_version: \"0.1.0\"\ntsg_id: \"1\"\n";
    for bad in [
        "filter:\n  - Mid\nfilter_children: \"yes\"\n",
        "filter_children: true\n",
    ] {
        std::fs::write(dir.join(MANIFEST), format!("{head}{bad}{tail}")).unwrap();
        let e = format!("{:#}", read_manifest_marked(&dir).unwrap_err());
        assert!(e.contains("filter_children"), "{e}");
    }
}

#[test]
fn a_repeated_name_or_directory_is_found_at_its_first_repeat() {
    let entry = |name: &str, dir: &str| FolderEntry {
        name: name.to_string(),
        dir: dir.to_string(),
        listed_as: None,
        unavailable: Vec::new(),
    };
    let err = |entries: &[FolderEntry]| format!("{:#}", check_folders(entries).unwrap_err());
    let names = [entry("a", "a"), entry("b", "b"), entry("a", "c")];
    assert!(err(&names).contains("folders[2] has the same name as folders[0]"));
    let dirs = [entry("a", "a"), entry("b", "Dir"), entry("c", "dIR")];
    assert!(err(&dirs).contains("folders[2] has the same directory as folders[1]"));
    assert!(check_folders(&[entry("a", "a"), entry("b", "b")]).is_ok());
}

#[cfg(unix)]
#[test]
fn a_linked_directory_or_a_fifo_is_no_snapshot_part() {
    let root = scratch_dir("snapshot-linked-parts");
    std::fs::create_dir_all(root.join("real")).unwrap();
    std::fs::create_dir_all(root.join("snap")).unwrap();
    std::os::unix::fs::symlink(root.join("real"), root.join("snap").join("Shared")).unwrap();
    let snap = root.join("snap");
    assert!(real_dir(&snap, "Shared").is_err());
    assert!(read_collection_in(&snap, "Shared", "tags").is_err());
    assert!(!real_dir(&snap, "Missing").unwrap());
    assert_eq!(read_collection_in(&snap, "Missing", "tags").unwrap(), None);
    std::fs::create_dir_all(snap.join("snippets")).unwrap();
    std::fs::create_dir_all(root.join("real").join("x")).unwrap();
    std::os::unix::fs::symlink(root.join("real"), snap.join("tenant")).unwrap();
    assert!(real_dir(&snap, "tenant/x").is_err());
    let fifo = snap.join("snippets").join("tags.yaml");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status();
    if made.is_ok_and(|s| s.success()) {
        assert!(read_collection_if_present(&snap.join("snippets"), "tags").is_err());
    }
}
