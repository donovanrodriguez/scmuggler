use super::*;
use crate::json::json;

fn topics() -> &'static TenantCollection {
    AIRS.collection("topics").unwrap()
}

fn profiles() -> &'static TenantCollection {
    AIRS.collection("profiles").unwrap()
}

fn profile(name: &str, revision: u64, topics: &[&str]) -> Value {
    let refs: Vec<Value> = topics
            .iter()
            .map(|t| json!({"topic_name": (*t), "topic_id": (format!("id-{t}")), "revision": 4, "severity": "medium"}))
            .collect();
    json!({
        "profile_name": name,
        "profile_id": (format!("id-{name}-{revision}")),
        "revision": revision,
        "active": true,
        "tsg_id": "1",
        "csp_id": "2",
        "created_by": "a@example.com",
        "updated_by": "a@example.com",
        "last_modified_ts": "2026-01-01T00:00:00Z",
        "policy": {
            "dlp-data-profiles": [],
            "ai-security-profiles": [{
                "model-type": "default",
                "model-configuration": {
                    "latency": {"max-inline-latency": 5},
                    "model-protection": [
                        {"name": "prompt-injection", "action": "block"},
                        {"name": "topic-guardrails", "action": "block",
                         "topic-list": [{"action": "block", "topic": refs}]}
                    ]
                }
            }]
        }
    })
}

#[test]
fn every_api_and_collection_has_a_plain_unique_name() {
    let plain = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    };
    for (i, a) in TENANT_APIS.iter().enumerate() {
        assert!(plain(a.name), "{}", a.name);
        assert!(a.base_url.starts_with("https://"));
        assert!(!a.base_url.ends_with('/'));
        assert!(TENANT_APIS[..i].iter().all(|b| b.name != a.name));
        for (j, c) in a.collections.iter().enumerate() {
            assert!(plain(c.name), "{}", c.name);
            assert!(a.collections[..j].iter().all(|d| d.name != c.name));
            assert_eq!(c.allow.creates, !c.create_path.is_empty(), "{}", c.name);
            assert_eq!(c.allow.changes, !c.update_path.is_empty(), "{}", c.name);
            assert_eq!(c.allow.deletes, !c.delete_path.is_empty(), "{}", c.name);
            let paths = [c.list_path, c.create_path, c.update_path, c.delete_path];
            for path in paths.into_iter().filter(|p| !p.is_empty()) {
                assert!(!path.ends_with('/'), "{path}");
                let rest = path.strip_prefix(a.prefix);
                assert!(
                    rest.is_some_and(|r| r.is_empty() || r.starts_with('/')),
                    "{path} is not under {}",
                    a.prefix
                );
            }
            assert!(a.prefix.starts_with('/') && !a.prefix.ends_with('/'));
            if c.uses_id() {
                assert!(!c.id_key.is_empty(), "{} names objects by an id", c.name);
            }
            if c.request.create_reply == Reply::Id {
                assert!(!c.id_key.is_empty(), "{}", c.name);
            }
        }
    }
}

#[test]
fn a_collection_comes_after_the_collections_it_refers_to() {
    for a in TENANT_APIS {
        for (i, c) in a.collections.iter().enumerate() {
            for r in c.refs {
                let at = a.collections.iter().position(|d| d.name == r.to);
                // An API that is planned before this one.
                if let Some((home, _)) = r.to.split_once(':') {
                    let rank = |name| TENANT_APIS.iter().position(|b| b.name == name);
                    assert!(rank(home) < rank(a.name), "{}", c.name);
                    continue;
                }
                // A profile of profiles names its own collection, and is
                // written after the ones it names.
                let before = |at| at < i || (at == i && r.form == RefForm::Number);
                assert!(at.is_some_and(before), "{} -> {}", c.name, r.to);
            }
        }
    }
}

#[test]
fn no_tenant_api_path_reads_or_writes_api_keys() {
    for api in TENANT_APIS {
        for c in api.collections {
            for path in [c.list_path, c.create_path, c.update_path, c.delete_path] {
                assert!(!path.to_ascii_lowercase().contains("apikey"), "{path}");
            }
        }
    }
}

/// The token goes to every host named here, so the list is pinned.
#[test]
fn the_tenant_api_hosts_are_exactly_the_known_ones() {
    let hosts: Vec<(&str, &str, &str)> = TENANT_APIS
        .iter()
        .map(|a| (a.name, a.base_url, a.prefix))
        .collect();
    assert_eq!(
        hosts,
        [
            ("airs", "https://api.sase.paloaltonetworks.com", "/aisec"),
            (
                "setup",
                "https://api.strata.paloaltonetworks.com",
                "/config/setup/v1"
            ),
            ("dlp", "https://api.dlp.paloaltonetworks.com", "/v2/api"),
            (
                "iot",
                "https://api.strata.paloaltonetworks.com",
                "/iot/pub/v1"
            ),
            (
                "log-forwarding",
                "https://api.sase.paloaltonetworks.com",
                "/logging-service/logforwarding/v1"
            ),
            (
                "posture",
                "https://api.strata.paloaltonetworks.com",
                "/posture/checks/v1"
            ),
            ("iam", "https://api.sase.paloaltonetworks.com", "/iam/v1"),
            (
                "adns",
                "https://api.strata.paloaltonetworks.com",
                "/adns-resolver/v1"
            ),
            (
                "agentless-access",
                "https://api.strata.paloaltonetworks.com",
                "/secure-agentless-access/v1"
            ),
            (
                "compliance",
                "https://api.strata.paloaltonetworks.com",
                "/posture/compliance-frameworks/v1"
            ),
            (
                "ztna-connector",
                "https://api.sase.paloaltonetworks.com",
                "/sse/connector/v2.0/api"
            ),
            (
                "airs-model-security",
                "https://api.sase.paloaltonetworks.com",
                "/aims/mgmt"
            ),
            (
                "airs-red-teaming",
                "https://api.sase.paloaltonetworks.com",
                "/ai-red-teaming/mgmt-plane"
            ),
            (
                "browser",
                "https://api.sase.paloaltonetworks.com",
                "/seb-api/v1"
            ),
            (
                "tls-protect",
                "https://api.strata.paloaltonetworks.com",
                "/ngts"
            ),
            ("sdwan", "https://api.sase.paloaltonetworks.com", "/sdwan"),
        ]
    );
}

/// Two APIs on one host must not share a path prefix, or the requests
/// of one would be taken for the other's.
#[test]
fn no_two_tenant_apis_on_one_host_share_a_path_prefix() {
    for (i, a) in TENANT_APIS.iter().enumerate() {
        for b in &TENANT_APIS[..i] {
            if a.base_url != b.base_url {
                continue;
            }
            let nested = |x: &str, y: &str| {
                x.strip_prefix(y)
                    .is_some_and(|r| r.is_empty() || r.starts_with('/'))
            };
            assert!(!nested(a.prefix, b.prefix) && !nested(b.prefix, a.prefix));
            assert!(
                !a.prefix.starts_with("/config/") || a.name == SETUP.name,
                "{} shares the path of the config API",
                a.name
            );
        }
    }
}

#[test]
fn nameless_items_are_kept_and_sorted_by_their_json_text() {
    let a = json!({"description": "a"});
    let b = json!({"description": "b"});
    let named = json!({"topic_name": "n", "topic_id": "x", "revision": 1});
    let raw = vec![b.clone(), named.clone(), a.clone()];
    let current = topics().current(raw).unwrap();
    assert_eq!(current.len(), 3);
    let out = topics().canonicalize(current);
    assert_eq!(out, vec![a.clone(), b.clone(), json!({"topic_name": "n"})]);
    let again = topics().canonicalize(vec![a.clone(), named, b.clone()]);
    assert_eq!(out, again);
    let both = profiles().current(vec![a.clone(), b.clone()]).unwrap();
    assert_eq!(both, vec![a, b]);
}

#[test]
fn two_items_with_one_name_sort_by_their_json_text() {
    let one = json!({"topic_name": "n", "description": "1"});
    let two = json!({"topic_name": "n", "description": "2"});
    let out = topics().canonicalize(vec![two.clone(), one.clone()]);
    assert_eq!(out, vec![one, two]);
}

#[test]
fn a_topic_loses_every_key_the_server_assigns() {
    let raw = json!({"topic_name": "t", "topic_id": "x", "revision": 2, "active": true,
            "description": "d", "examples": ["e"], "created_ts": "2026-01-01T00:00:00Z",
            "last_modified_ts": "2026-01-01T00:00:00Z", "created_by": "a@example.com",
            "updated_by": "a@example.com", "csp_id": "1", "tsg_id": "2"});
    assert_eq!(
        topics().canonicalize(vec![raw]),
        vec![json!({"topic_name": "t", "active": true, "description": "d", "examples": ["e"]})]
    );
}

#[test]
fn a_reference_without_a_name_is_not_a_reference_and_cannot_be_written() {
    let p = json!({"profile_name": "a", "policy": {"ai-security-profiles": [{
        "model-configuration": {"model-protection": [
            {"name": "topic-guardrails", "topic-list": [{"action": "block",
                "topic": [{"severity": "medium"}]}]}
        ]}
    }]}});
    assert!(profiles().referenced(&p).is_empty());
    let e = profiles()
        .write_body(&p, &|_, _| Some((String::new(), None)))
        .unwrap_err();
    assert_eq!(
        e,
        "a reference under \
             `policy.ai-security-profiles.model-configuration.model-protection.topic-list.topic` \
             has no `topic_name`"
    );
}

#[test]
fn write_body_refuses_an_empty_name() {
    let e = topics()
        .write_body(&json!({"topic_name": ""}), &|_, _| None)
        .unwrap_err();
    assert_eq!(e, "the object has no `topic_name`");
}

#[test]
fn write_body_leaves_out_a_revision_the_tenant_did_not_give() {
    let stored = profiles()
        .canonicalize(vec![profile("a", 3, &["t"])])
        .pop()
        .unwrap();
    let body = profiles()
        .write_body(&stored, &|_, _| Some(("id-1".to_string(), None)))
        .unwrap();
    let topic = &body["policy"]["ai-security-profiles"][0]["model-configuration"]
        ["model-protection"][1]["topic-list"][0]["topic"][0];
    assert_eq!(
        topic.to_string(),
        r#"{"severity":"medium","topic_id":"id-1","topic_name":"t"}"#
    );
}

#[test]
fn canonicalize_strips_server_keys_and_reference_ids_and_sorts_by_name() {
    let items = vec![profile("b", 2, &["t"]), profile("a", 1, &[])];
    let out = profiles().canonicalize(items);
    assert_eq!(profiles().name_of(&out[0]), Some("a"));
    let text = out[1].to_string();
    for gone in [
        "profile_id",
        "tsg_id",
        "csp_id",
        "created_by",
        "updated_by",
        "last_modified_ts",
        "topic_id",
        "revision",
    ] {
        assert!(!text.contains(gone), "{gone} in {text}");
    }
    assert!(text.contains("\"topic_name\":\"t\""));
    assert!(text.contains("\"severity\":\"medium\""));
    assert!(text.contains("\"active\":true"));
}

#[test]
fn two_listing_orders_give_the_same_canonical_items() {
    let a = vec![profile("b", 2, &["t"]), profile("a", 1, &[])];
    let b = vec![profile("a", 1, &[]), profile("b", 2, &["t"])];
    assert_eq!(profiles().canonicalize(a), profiles().canonicalize(b));
}

#[test]
fn a_null_topic_list_is_left_alone() {
    let p = json!({"profile_name": "a", "policy": {"ai-security-profiles": [{
        "model-configuration": {"model-protection": [
            {"name": "topic-guardrails", "topic-list": [{"action": "block", "topic": null}]}
        ]}
    }]}});
    let out = profiles().canonicalize(vec![p.clone()]);
    assert!(out[0].to_string().contains("\"topic\":null"));
    assert!(profiles().referenced(&p).is_empty());
}

#[test]
fn current_keeps_the_highest_revision_of_each_name() {
    let raw = vec![
        profile("a", 3, &[]),
        profile("b", 1, &[]),
        profile("a", 1, &[]),
        profile("a", 2, &[]),
    ];
    let out = profiles().current(raw).unwrap();
    let seen: Vec<(String, u64)> = out
        .iter()
        .map(|v| {
            (
                v["profile_name"].as_str().unwrap().to_string(),
                v["revision"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(seen, [("a".to_string(), 3), ("b".to_string(), 1)]);
}

#[test]
fn current_refuses_a_listing_that_does_not_say_which_revision_is_latest() {
    let twice = vec![profile("a", 2, &[]), profile("a", 2, &[])];
    let e = profiles().current(twice).unwrap_err();
    assert_eq!(e, "item 1 has the name and the revision of an earlier item");
    let mut bare = profile("a", 1, &[]);
    bare.as_object_mut().unwrap().remove("revision");
    let e = profiles().current(vec![bare]).unwrap_err();
    assert_eq!(e, "item 0 has no integer revision");
}

#[test]
fn current_refuses_two_topics_with_one_name() {
    let t = json!({"topic_name": "t", "topic_id": "x", "revision": 1});
    let e = topics().current(vec![t.clone(), t]).unwrap_err();
    assert_eq!(e, "item 1 has the name of an earlier item");
}

#[test]
fn listed_gives_the_id_the_revision_and_the_names_referred_to() {
    let l = profiles().listed(&profile("a", 3, &["t", "u"])).unwrap();
    assert_eq!(l.name, "a");
    assert_eq!(l.id, "id-a-3");
    assert_eq!(l.revision, Some(3));
    assert_eq!(
        l.names,
        [("topics", "t".to_string()), ("topics", "u".to_string())]
    );
    assert!(profiles().listed(&json!({"profile_name": "a"})).is_none());
}

#[test]
fn write_body_fills_the_id_and_revision_of_each_reference() {
    let stored = profiles()
        .canonicalize(vec![profile("a", 3, &["t"])])
        .pop()
        .unwrap();
    let known = |c: &str, n: &str| {
        (c == "topics" && n == "t")
            .then(|| ("11111111-2222-3333-4444-555555555555".to_string(), Some(7)))
    };
    let body = profiles().write_body(&stored, &known).unwrap();
    let topic = &body["policy"]["ai-security-profiles"][0]["model-configuration"]
        ["model-protection"][1]["topic-list"][0]["topic"][0];
    assert_eq!(
        topic.to_string(),
        r#"{"revision":7,"severity":"medium","topic_id":"11111111-2222-3333-4444-555555555555","topic_name":"t"}"#
    );
    assert!(body.get("profile_id").is_none());
    assert!(body.get("revision").is_none());
}

#[test]
fn write_body_drops_server_keys_a_hand_written_object_still_has() {
    let body = profiles()
        .write_body(&profile("a", 3, &[]), &|_, _| None)
        .unwrap();
    assert!(body.get("profile_id").is_none());
    assert!(body.get("tsg_id").is_none());
}

#[test]
fn write_body_refuses_a_reference_it_cannot_fill_and_never_quotes_the_object() {
    let stored = profiles()
        .canonicalize(vec![profile("secret-name", 3, &["secret-topic"])])
        .pop()
        .unwrap();
    let e = profiles().write_body(&stored, &|_, _| None).unwrap_err();
    assert!(e.contains("whose id in the tenant is not known"), "{e}");
    assert!(!e.contains("secret"), "{e}");
    let e = profiles()
        .write_body(&json!({"policy": {}}), &|_, _| None)
        .unwrap_err();
    assert_eq!(e, "the object has no `profile_name`");
    let e = topics().write_body(&json!([1]), &|_, _| None).unwrap_err();
    assert_eq!(e, "the object to write must be a JSON object");
}

fn setup(name: &str) -> &'static TenantCollection {
    SETUP.collection(name).unwrap()
}

/// The setup API as an import may use it: what is config, what is
/// locked, what is never deleted, and what a write sends.
#[test]
fn the_setup_collections_say_what_is_written_and_what_never_is() {
    let names: Vec<&str> = SETUP.collections.iter().map(|c| c.name).collect();
    assert_eq!(names, ["labels", "snippets", "folders"]);
    assert_eq!(SETUP.paging, Paging::OffsetWithTotal);
    assert_eq!(
        (SETUP.effect, AIRS.effect),
        (Effect::Unknown, Effect::AtOnce)
    );
    let deletes: Vec<bool> = SETUP.collections.iter().map(|c| c.allow.deletes).collect();
    assert_eq!(deletes, [false, false, false]);

    let folders = setup(SETUP_FOLDERS);
    assert!(folders.identity.is_folders);
    assert_eq!(folders.detail.keys, ["description", "labels", "snippets"]);
    assert!(folders.holds(&json!({"name": "a", "type": "container"})));
    assert!(folders.holds(&json!({"name": "a", "type": "cloud"})));
    assert!(!folders.holds(&json!({"name": "0001", "type": "on-prem"})));
    assert!(!folders.holds(&json!({"name": "a"})));
    for resource in [
        json!({"name": "000000000000009", "type": "cloud", "serial_number": "000000000000009"}),
        json!({"name": "r", "type": "container", "device_only": true}),
        json!({"name": "r", "type": "example-new-type", "model": "example-model"}),
        json!({"name": "r", "type": "cloud", "model": "example-model"}),
    ] {
        assert!(!folders.holds(&resource), "{resource:?}");
        assert_eq!(
            folders.holds(&resource),
            crate::folders::is_config_folder(&resource)
        );
    }
    for locked in [
        json!({"name": "All", "parent": "", "type": "container"}),
        json!({"name": "Root", "type": "container"}),
        json!({"name": "Root", "parent": null, "type": "container"}),
        json!({"name": "Mobile Users", "parent": "x", "type": "cloud"}),
        json!({"name": "Prisma Access", "parent": "All", "type": "container"}),
        json!({"name": "ngfw-shared", "parent": "All", "type": "container"}),
        json!({"name": "Mobile Users Container", "parent": "x", "type": "container"}),
    ] {
        assert!(folders.is_locked(&locked), "{locked:?}");
    }
    assert!(!folders.is_locked(&json!({"name": "Branch", "parent": "All", "type": "container"})));
    assert_eq!(
        folders.body.updates,
        Some(&["description", "labels", "snippets"][..])
    );
    assert_eq!(folders.content.parent_key, Some("parent"));
    let full = json!({"name": "b", "parent": "All", "type": "container", "display_name": "B",
                          "description": "d", "labels": ["l"], "snippets": ["s"]});
    assert_eq!(
        folders.sent(&full),
        json!({"name": "b", "parent": "All", "description": "d", "labels": ["l"],
                   "snippets": ["s"]})
    );
    assert_eq!(
        folders.named(&full),
        [("labels", "labels", "l"), ("snippets", "snippets", "s")]
    );

    let detailed = json!({"id": "i", "name": "b", "parent": "All", "type": "container",
                              "description": "d", "children": ["000000000000001"],
                              "serial_number": "000000000000001", "model": "m",
                              "devices": ["000000000000001"], "last_update": "t"});
    assert_eq!(
        folders.canonicalize(vec![detailed]),
        [json!({"name": "b", "parent": "All", "type": "container", "description": "d"})],
        "only the allowlisted keys of a folder reach a snapshot"
    );

    let snippets = setup(SETUP_SNIPPETS);
    assert_eq!(
        snippets.canonicalize(vec![json!({"name": "s", "type": "custom", "owner": "x"})]),
        [json!({"name": "s", "type": "custom"})]
    );
    assert!(snippets.is_locked(&json!({"name": "x", "type": "predefined"})));
    assert!(snippets.is_locked(&json!({"name": "x", "type": "readonly"})));
    assert!(snippets.is_locked(&json!({"name": "predefined-snippet"})));
    assert!(!snippets.is_locked(&json!({"name": "mine", "enable_prefix": false})));
    assert!(!snippets.is_locked(&json!({"name": "mine", "type": "custom"})));
    // A type this version does not know locks the snippet.
    assert!(snippets.is_locked(&json!({"name": "x", "type": "shared"})));
    assert!(snippets.is_locked(&json!({"name": "x", "type": null})));
    assert!(snippets.is_locked(&json!({"name": "x", "type": ""})));
    let listed = json!({"id": "i", "name": "mine", "description": "d", "labels": ["l"],
                            "enable_prefix": false, "last_update": "t", "created_in": "t",
                            "shared_in": "local", "folders": [{"id": "f", "name": "All"}]});
    assert_eq!(
        snippets.canonicalize(vec![listed.clone()]),
        [json!({"name": "mine", "description": "d", "labels": ["l"], "enable_prefix": false})]
    );
    assert_eq!(
        snippets.sent(&listed),
        json!({"name": "mine", "description": "d", "labels": ["l"]})
    );
    assert_eq!(
        setup("labels").sent(&json!({"name": "l", "x": 1})),
        json!({"name": "l", "x": 1})
    );
}

/// A literal that ends in `..SDWAN_OBJECT` and writes `..PLAIN.request`
/// inside its `request` group would lose what the SD-WAN base sets there,
/// and the compiler would say nothing. Every entry had the etag key before
/// the fields were grouped, and every entry but these five the schema fill.
#[test]
fn every_sdwan_entry_keeps_the_request_fields_of_its_base() {
    const WITHOUT_SCHEMA_FILL: [&str; 5] = [
        "sites-service-binding",
        "appdefs",
        "natpolicyset-order",
        "ngfwsecuritypolicyset-order",
        "perfmgmtpolicyset-order",
    ];
    let entries = crate::sdwan::SDWAN.collections;
    assert_eq!(entries.len(), 96);
    for name in WITHOUT_SCHEMA_FILL {
        assert!(entries.iter().any(|c| c.name == name), "{name}");
    }
    for c in entries {
        assert_eq!(c.request.body_etag, Some("_etag"), "{}", c.name);
        assert_eq!(
            c.request.whole_schema,
            !WITHOUT_SCHEMA_FILL.contains(&c.name),
            "{}",
            c.name
        );
    }
}

/// The order of each browser policy is made from the listing of that
/// policy by `browser::policy_order`. Each of the four entries writes its
/// own `list` group, so each could take the rest of that group from
/// another base than `BROWSER_ORDER` and lose the function.
#[test]
fn every_browser_policy_order_is_made_from_the_listing_of_its_policy() {
    let listed = || {
        vec![
            json!({"type": "Section", "id": "s1", "name": "first"}),
            json!({"type": "Rule", "id": "r1", "section": {"id": "s1"}}),
            json!({"type": "Rule", "id": "base", "isBaseline": true}),
        ]
    };
    let wanted = crate::browser::policy_order(listed()).unwrap();
    assert_eq!(wanted[0]["positions"].as_array().map(Vec::len), Some(2));
    for policy in [
        "sign-in-policy",
        "security-policy",
        "access-and-data-policy",
        "customization-policy",
    ] {
        let c = product("browser", &format!("{policy}-order"));
        let gather = c
            .list
            .gather
            .unwrap_or_else(|| panic!("{policy}: the order is not gathered"));
        assert_eq!(gather(listed()).unwrap(), wanted, "{policy}");
        assert_eq!(c.list.reuse, Some(policy), "{policy}");
    }
}

/// A registry literal that ends in `..BASE` and holds a group that ends in
/// `..OTHER.group` loses what `BASE` sets in that group, and neither the
/// compiler nor a test of another entry says so. In the registry files
/// every group therefore takes its rest from the base its literal names.
#[test]
fn a_group_of_a_registry_literal_takes_its_rest_from_the_base_of_the_literal() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![root.join("sdwan.rs"), root.join("scope/collection.rs")];
    for entry in std::fs::read_dir(root.join("scope/apis")).unwrap() {
        files.push(entry.unwrap().path());
    }
    files.sort();
    let is_const = |word: &str| {
        !word.is_empty()
            && word
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    };
    let mut checked = 0;
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        let shown = file.display();
        // (indent of the group's own line, base, group, line number)
        let mut open: Vec<(usize, String, String, usize)> = Vec::new();
        for (at, line) in text.lines().enumerate() {
            let code = line.trim();
            if code.is_empty() || code.starts_with("//") {
                continue;
            }
            let indent = line.len() - line.trim_start().len();
            if let Some((_, base, group, opened)) = open.iter().find(|o| o.0 > indent) {
                panic!(
                    "{shown}:{}: ..{base}.{group} is in a literal without a base",
                    opened + 1
                );
            }
            let Some(rest) = code.strip_prefix("..") else {
                continue;
            };
            match rest.split_once('.') {
                Some((base, group)) if is_const(base) => {
                    assert!(indent >= 4, "{shown}:{}", at + 1);
                    open.push((indent - 4, base.to_string(), group.to_string(), at));
                }
                None if is_const(rest) => {
                    for (_, base, group, opened) in open.iter().filter(|o| o.0 == indent) {
                        assert_eq!(
                            base,
                            rest,
                            "{shown}:{}: the group `{group}` of a literal that ends in ..{rest}",
                            opened + 1
                        );
                        checked += 1;
                    }
                    open.retain(|o| o.0 != indent);
                }
                _ => panic!("{shown}:{}: a base this test cannot read: {code}", at + 1),
            }
        }
        assert!(open.is_empty(), "{shown}: {open:?}");
    }
    assert!(checked >= 250, "only {checked} groups were found");
}

fn product(api: &str, name: &str) -> &'static TenantCollection {
    super::api(api).unwrap().collection(name).unwrap()
}

/// Test review of item 71: the forms of a reference it added.
mod rev71_mut {
    use super::*;

    /// A name with a collection of the reference in front means that
    /// one alone. A reference to one collection takes every name whole,
    /// also one that looks like it.
    #[test]
    fn rev71_mut_only_a_reference_to_several_collections_reads_a_prefix() {
        const TWO: IdRef = IdRef::id("", "k", "aa").or(&["bb"]);
        assert_eq!(TWO.points("x"), [("aa", "x"), ("bb", "x")]);
        assert_eq!(TWO.points("bb/x"), [("bb", "x")]);
        assert_eq!(TWO.points("cc/x"), [("aa", "cc/x"), ("bb", "cc/x")]);
        assert_eq!(TWO.points("aax"), [("aa", "aax"), ("bb", "aax")]);
        const ONE: IdRef = IdRef::id("", "k", "aa");
        assert_eq!(ONE.points("aa/x"), [("aa", "aa/x")]);
    }

    /// A number at the top of an object and below it becomes the name,
    /// and goes back as a number; an empty text is no id.
    #[test]
    fn rev71_mut_an_id_that_is_a_number_becomes_a_name_and_a_number_again() {
        let policies = product("dlp", "endpoint-policies");
        let mut items = vec![json!({"name": "p", "data_profile_id": 7,
                "classifiers": {"data_profile_id": 8, "data_profile_ids": [7, 9]},
                "list": [{"data_profile_id": ""}]})];
        let name = |to: &str, id: &str| match (to, id) {
            ("data-profiles", "7") => Some("seven".to_string()),
            ("data-profiles", "8") => Some("eight".to_string()),
            ("data-profiles", "") => Some("empty".to_string()),
            _ => None,
        };
        policies
            .localize_with(&mut items, &name, &|_, _| false)
            .unwrap();
        assert_eq!(
            items[0],
            json!({"name": "p", "data_profile_id": "seven",
                    "classifiers": {"data_profile_id": "eight", "data_profile_ids": ["seven", 9]},
                    "list": [{"data_profile_id": ""}]})
        );
        // The number no listing had is an id of the source tenant.
        assert!(policies.holds_ids(&items[0]));
        assert!(policies.holds_ids(&json!({"name": "p", "data_profile_id": 9})));
        assert!(!policies.holds_ids(&json!({"name": "p", "data_profile_ids": ["seven"]})));
        let sent = policies
            .fill_refs(
                json!({"name": "p", "data_profile_id": "seven", "data_profile_ids": ["seven"]}),
                &|_, _| Some(("70".to_string(), None)),
            )
            .unwrap();
        assert_eq!(
            sent,
            json!({"name": "p", "data_profile_id": 70, "data_profile_ids": [70]})
        );
    }

    /// The version a detection rule names is left out at any depth,
    /// also in the lists of an expression tree, and a version anywhere
    /// else stays.
    #[test]
    fn rev71_mut_the_versions_of_detection_rules_go_at_any_depth() {
        let profiles = product("dlp", "data-profiles");
        let item = json!({"name": "p", "version": 9, "detection_rules": [
                {"version": 1, "expression_tree": {"sub_expressions": [
                    [{"rule_item": {"id": "x", "version": 2}}], {"version": 3}]}}]});
        assert_eq!(
            profiles.canonical_one(item),
            json!({"name": "p", "detection_rules": [
                    {"expression_tree": {"sub_expressions": [
                        [{"rule_item": {"id": "x"}}], {}]}}]})
        );
    }

    /// The endpoints of a service binding come in another order each
    /// time, and the bindings themselves keep theirs.
    #[test]
    fn rev71_mut_a_set_is_sorted_and_the_list_that_holds_it_is_not() {
        let maps = product("sdwan", "servicebindingmaps");
        let of = |label: &str, ids: Value| json!({"service_label_id": label, "service_endpoint_ids": ids});
        let map = |first: Value, second: Value| {
            maps.canonical_one(json!({"name": "m", "service_bindings": [
                    (of("z", first)), (of("a", second))]}))
        };
        let sorted = map(json!(["a", "b", "c"]), json!(["d", "e"]));
        assert_eq!(map(json!(["c", "a", "b"]), json!(["e", "d"])), sorted);
        assert_eq!(sorted["service_bindings"][0]["service_label_id"], "z");
        assert_eq!(
            sorted["service_bindings"][0]["service_endpoint_ids"],
            json!(["a", "b", "c"])
        );
    }

    /// What goes into a body at a secret path is a text in the plain
    /// form, a `null`, or the placeholder, and never another text.
    #[test]
    fn rev71_mut_a_body_holds_no_secret_that_is_not_in_the_plain_form() {
        let profiles = product("sdwan", "deviceidprofiles");
        let given = crate::snapshot::plain("given");
        let sendable = profiles.sendable_one(json!({"name": "d",
                "v2_config": {"snmp_community_string": "typed"},
                "v3_config": {"snmp_auth_password": (given.as_str()),
                    "snmp_privacy_password": null}}));
        assert_eq!(
            sendable,
            json!({"name": "d",
                    "v2_config": {"snmp_community_string": (crate::snapshot::SECRET_PLACEHOLDER)},
                    "v3_config": {"snmp_auth_password": (given.as_str()),
                        "snmp_privacy_password": null}})
        );
    }

    /// A request that takes no name is built for an object without one,
    /// and one that takes a name is not.
    #[test]
    fn rev71_mut_a_body_without_a_name_is_built_only_for_a_request_that_takes_none() {
        let none = |_: &str, _: &str| None;
        let filtering = product("dlp", "data-filtering-profiles");
        let body = filtering
            .write_body(&json!({"description": "d"}), &none)
            .unwrap();
        assert_eq!(body, json!({"description": "d"}));
        let patterns = product("dlp", "data-patterns");
        assert_eq!(
            patterns.write_body(&json!({"description": "d"}), &none),
            Err("the object has no `name`".to_string())
        );
    }
}

/// The raw items of a product fixture, as the listing gives them. The
/// items of a collection whose objects belong to another one get the
/// name of the first fixture object of that one, as the client gives it.
fn raw(api: &str, name: &str) -> Vec<Value> {
    let c = product(api, name);
    let mut body = json::parse(fixtures::body(api, name)).unwrap();
    // A settings object is the one item, under the name the client
    // gives it.
    if c.paging == Some(Paging::Object) {
        let fields = body.as_object_mut().unwrap();
        fields.insert(c.name_key.to_string(), Value::from(SINGLE_NAME));
        return vec![body];
    }
    let mut items = match (&mut body, c.list_key) {
        (Value::Array(items), _) => std::mem::take(items),
        (other, key) => match other.get_mut(key).map(Value::take) {
            Some(Value::Array(items)) => items,
            _ => panic!("{api}/{name}: no item array"),
        },
    };
    if let Some(gather) = c.list.gather {
        items = gather(items).unwrap();
    }
    if let Some(within) = c.within {
        let holder = product(api, within.parent);
        let parents = raw(api, within.parent);
        let parent = holder.name_of(&parents[0]).unwrap().to_string();
        for item in &mut items {
            let fields = item.as_object_mut().unwrap();
            fields.insert(within.key.to_string(), Value::from(parent.as_str()));
        }
    }
    // What the answer by id adds, as the client merges it.
    if let Some(detail) = fixtures::detail(api, name) {
        for item in items.iter_mut().filter(|item| c.reads_detail(item)) {
            c.merge_detail(item, json::parse(detail).unwrap()).unwrap();
        }
    }
    items
}

/// What each collection of the APIs of item 26 lets an import do, and
/// why when it does not.
#[test]
fn the_product_apis_say_what_is_written_and_what_never_is() {
    let table: Vec<(&str, &str, bool, bool, bool)> = TENANT_APIS[2..ITEM_27]
        .iter()
        .flat_map(|a| {
            a.collections.iter().map(move |c| {
                (
                    a.name,
                    c.name,
                    c.allow.creates,
                    c.allow.changes,
                    c.allow.deletes,
                )
            })
        })
        .collect();
    assert_eq!(
        table,
        [
            ("dlp", "data-patterns", true, true, true),
            ("dlp", "dictionaries", true, true, true),
            ("dlp", "document-types", true, true, true),
            ("dlp", "edm-datasets", false, false, false),
            ("dlp", "data-profiles", true, true, false),
            ("dlp", "data-filtering-profiles", true, true, false),
            ("dlp", "peripherals", true, true, true),
            ("dlp", "endpoint-policies", true, true, true),
            ("dlp", "ocr", false, true, false),
            ("iot", "groups", true, true, true),
            ("iot", "sites", true, true, true),
            ("iot", "network-segments", true, true, true),
            ("iot", "subnets", true, true, true),
            ("iot", "filters", false, false, false),
            ("iot", "custom-attributes", true, true, true),
            ("log-forwarding", "syslog-profiles", true, true, true),
            ("log-forwarding", "https-profiles", true, true, true),
            ("log-forwarding", "email-profiles", true, true, true),
            ("posture", "checks", true, true, true),
            ("iam", "custom-roles", true, true, false),
        ]
    );
    for a in &TENANT_APIS[2..ITEM_27] {
        let effect = match a.name {
            "iam" => Effect::Access,
            _ => Effect::Unknown,
        };
        assert_eq!(a.effect, effect, "{}", a.name);
        assert_eq!(a.absent_when, [403, 404], "{}", a.name);
        for c in a.collections {
            let refuses = !(c.allow.creates && c.allow.changes && c.allow.deletes);
            assert_eq!(refuses, !c.allow.reason.is_empty(), "{}/{}", a.name, c.name);
        }
    }
    assert_eq!(
        product("dlp", "ocr").paging,
        Some(Paging::Single {
            size: None,
            count: None
        })
    );
    assert_eq!(
        product("iot", "subnets").paging,
        Some(Paging::Offset {
            limit: "pagelength"
        })
    );
}

#[test]
fn a_predefined_or_parent_managed_object_is_locked() {
    let patterns = product("dlp", "data-patterns");
    assert!(patterns.is_locked(&json!({"name": "p", "type": "predefined"})));
    assert!(patterns.is_locked(&json!({"name": "p", "type": "file_property"})));
    assert!(patterns.is_locked(&json!({"name": "p"})));
    assert!(patterns.is_locked(&json!({"name": "p", "type": "custom", "is_parent_managed": true})));
    assert!(patterns.is_locked(&json!({"name": "p", "type": "custom", "is_parent_managed": "yes"})));
    assert!(
        !patterns.is_locked(&json!({"name": "p", "type": "custom", "is_parent_managed": false}))
    );
    assert!(!patterns.is_locked(&json!({"name": "p", "type": "custom", "is_parent_managed": null})));
    let checks = product("posture", "checks");
    assert!(checks.is_locked(&json!({"name": "c", "type": "predefined"})));
    assert!(checks.is_locked(&json!({"name": "c"})));
    assert!(!checks.is_locked(&json!({"name": "c", "type": "custom"})));
    let filtering = product("dlp", "data-filtering-profiles");
    assert!(filtering.is_locked(&json!({"name": "f", "type": "custom", "is_parent_managed": true})));
    assert!(filtering.is_locked(&json!({"name": "f", "type": "dlp"})));
    assert!(filtering.is_locked(&json!({"name": "f"})));
    assert!(!filtering.is_locked(&json!({"name": "f", "type": "custom"})));
}

/// Every collection of an API with a secret field hides it in a
/// snapshot, and the fixture holds a value there, so the check is not
/// empty.
#[test]
fn no_secret_of_any_secret_bearing_tenant_collection_reaches_the_snapshot() {
    let mut checked = Vec::new();
    for a in TENANT_APIS {
        // `raw` holds what the answer by id adds as well, so a secret
        // that only that answer has is checked like any other.
        for c in a.collections.iter().filter(|c| !c.secret.paths.is_empty()) {
            let mut items = raw(a.name, c.name);
            c.localize(&mut items, &|_, _| None).unwrap();
            assert!(
                items.iter().any(|v| c.has_secret(v)),
                "{}/{}",
                a.name,
                c.name
            );
            let text = format!("{:?}", c.canonicalize(c.current(items).unwrap()));
            assert!(!text.contains("example-secret-value"), "{text}");
            assert!(text.contains(crate::snapshot::SECRET_PLACEHOLDER), "{text}");
            checked.push(c.name);
        }
    }
    assert_eq!(
        checked,
        [
            "syslog-profiles",
            "https-profiles",
            "edls",
            "applications",
            "adapters",
            "targets",
            "device-groups",
            "cloud-storage",
            "access-and-data-policy",
            "customization-policy",
            "apnprofiles",
            "deviceidprofiles",
            "ipsecprofiles",
            "tacacs-plus-profiles",
            "useridagents",
            "site-extensions"
        ]
    );
}

#[test]
fn a_log_forwarding_profile_is_named_by_its_display_name() {
    let syslog = product("log-forwarding", "syslog-profiles");
    let items = syslog.canonicalize(raw("log-forwarding", "syslog-profiles"));
    assert_eq!(syslog.name_of(&items[0]), Some("example-syslog"));
    assert!(items[0].get("profileId").is_none() && items[0].get("status").is_none());
    assert_eq!(
        items[0]["destination"]["profileToken"].as_str(),
        Some(crate::snapshot::SECRET_PLACEHOLDER)
    );
    assert_eq!(syslog.name_of(&json!({"destination": "x"})), None);
    assert_eq!(
        syslog.name_of(&json!({"destination": {"displayName": 1}})),
        None
    );
    let listed = syslog
        .listed(&raw("log-forwarding", "syslog-profiles")[0])
        .unwrap();
    assert_eq!(listed.id, "00000000-0000-0000-0000-0000000000e1");
    assert!(syslog.uses_id());
}

#[test]
fn a_site_id_becomes_the_site_name_and_the_top_group_goes() {
    let names = |from: &str, id: &str| match (from, id) {
        ("sites", "32") => Some("example-site".to_string()),
        _ => None,
    };
    let segments = product("iot", "network-segments");
    let mut items = raw("iot", "network-segments");
    segments.localize(&mut items, &names).unwrap();
    let out = segments.canonicalize(items);
    assert_eq!(
        out,
        [
            json!({"name": "example-segment", "description": "An example segment",
                    "site": "example-site"})
        ],
        "no firewall serial number and no server id reaches a snapshot"
    );
    let mut unknown = vec![json!({"name": "s", "siteid": "99"})];
    assert_eq!(
        segments.localize(&mut unknown, &names).unwrap_err(),
        "item 0 names an object of `sites` by an id its listing does not hold"
    );
    let mut empty = vec![
        json!({"name": "s", "siteid": ""}),
        json!({"name": "t", "siteid": null}),
    ];
    segments.localize(&mut empty, &names).unwrap();
    assert_eq!(empty, [json!({"name": "s"}), json!({"name": "t"})]);

    let groups = product("iot", "groups");
    let mut items = raw("iot", "groups");
    items.retain(|v| groups.holds(v));
    groups.localize(&mut items, &names).unwrap();
    assert_eq!(
        groups.canonicalize(items),
        [
            json!({"name": "example-country", "parent": "example-region"}),
            json!({"name": "example-region"}),
        ]
    );
    assert!(!groups.holds(&json!({"name": "example-tenant", "type": "root"})));
    assert!(!groups.holds(&json!({"name": "example-site", "type": "site"})));
}

#[test]
fn a_subnet_listed_once_per_segment_is_one_object() {
    let subnets = product("iot", "subnets");
    let current = subnets.current(raw("iot", "subnets")).unwrap();
    assert_eq!(current.len(), 2);
    let mut differing = raw("iot", "subnets");
    differing[2]
        .as_object_mut()
        .unwrap()
        .insert("description".to_string(), Value::from("another"));
    assert_eq!(
        subnets.current(differing).unwrap_err(),
        "item 2 has the name of an earlier item"
    );
    let sites = product("iot", "sites");
    let twice = vec![json!({"external_id": "s"}), json!({"external_id": "s"})];
    assert!(sites.current(twice).is_err(), "only subnets merge copies");
}

#[test]
fn an_id_of_another_object_is_found_at_any_depth() {
    let profiles = product("dlp", "data-profiles");
    let listed = profiles.canonicalize(raw("dlp", "data-profiles"));
    assert!(!profiles.holds_ids(&listed[0]), "item 71: names, no ids");
    let policies = product("dlp", "endpoint-policies");
    assert!(!policies.holds_ids(&json!({"name": "p", "euc_template_id": null})));
    assert!(policies.holds_ids(&json!({"name": "p", "a": [{"b": {"euc_template_id": "1"}}]})));
    let patterns = product("dlp", "data-patterns");
    assert!(!patterns.holds_ids(&json!({"name": "p", "x": {"id": "1"}})));
}

#[test]
fn an_update_sends_its_own_keys_and_ids_have_a_shape() {
    let roles = product("iam", "custom-roles");
    let role = roles.canonicalize(raw("iam", "custom-roles")).remove(0);
    assert!(role.get("name").is_some());
    assert!(roles.sent_for(true, &role).get("name").is_none());
    assert!(roles.sent_for(false, &role).get("label").is_some());
    assert!(!roles.uses_id() && roles.usable_id(""));
    let patterns = product("dlp", "data-patterns");
    assert!(patterns.usable_id("1001") && patterns.usable_id("a-b_c.d"));
    for bad in ["", ".x", "a/b", "a?b", "1%2F", &"1".repeat(129)] {
        assert!(!patterns.usable_id(bad), "{bad}");
    }
    assert!(!AIRS.collection("topics").unwrap().usable_id("1001"));
    let filtering = product("dlp", "data-filtering-profiles");
    let f = filtering
        .canonicalize(raw("dlp", "data-filtering-profiles"))
        .remove(0);
    assert!(filtering.sent_for(true, &f).get("name").is_none());
}

/// Every key the server assigns is in the fixture and is gone from the
/// snapshot form, and each collection names its objects by the key the
/// spec gives, so the fixture names come out as they went in.
#[test]
fn every_server_key_of_a_product_fixture_is_stripped_and_the_names_are_kept() {
    let table: &[(&str, &str, &[&str], &[&str])] = &[
        (
            "dlp",
            "data-patterns",
            &["id", "version", "tenant_id", "audit_metadata"],
            &["example-credit-card", "example-employee-id"],
        ),
        (
            "dlp",
            "dictionaries",
            &["id", "version", "audit_metadata"],
            &["example-dictionary"],
        ),
        (
            "dlp",
            "document-types",
            &["id", "version", "audit_metadata"],
            &["example-contract"],
        ),
        (
            "dlp",
            "edm-datasets",
            &["id", "tenant_id", "audit_metadata", "index_status"],
            &["example-dataset"],
        ),
        (
            "dlp",
            "data-profiles",
            &["id", "version", "tenant_id", "audit_metadata"],
            &["example-profile"],
        ),
        (
            "dlp",
            "data-filtering-profiles",
            &["id", "version", "tenant_id", "audit_metadata"],
            &["example-profile"],
        ),
        (
            "dlp",
            "peripherals",
            &["id", "version", "audit_metadata"],
            &["example-usb"],
        ),
        (
            "dlp",
            "endpoint-policies",
            &["id", "audit_metadata"],
            &["example-endpoint-policy"],
        ),
        (
            "dlp",
            "ocr",
            &["audit_metadata"],
            &["ngfw", "prisma-access"],
        ),
        (
            "iot",
            "groups",
            &["type", "path"],
            &["example-country", "example-region"],
        ),
        (
            "iot",
            "sites",
            &["siteid", "segmentIdsList"],
            &["example-lab", "example-site"],
        ),
        (
            "iot",
            "network-segments",
            &[
                "_id",
                "segmentId",
                "tenantid",
                "siteCreation",
                "firewall",
                "firewallsList",
                "siteid",
            ],
            &["example-segment"],
        ),
        (
            "iot",
            "subnets",
            &["segmentId", "parent", "siteid"],
            &["192.0.2.0/24", "198.51.100.0/24"],
        ),
        ("iot", "filters", &["filterId"], &["example-filter"]),
        (
            "iot",
            "custom-attributes",
            &["customAttributeId"],
            &["example-owner"],
        ),
        (
            "log-forwarding",
            "syslog-profiles",
            &["profileId", "status"],
            &["example-syslog"],
        ),
        (
            "log-forwarding",
            "https-profiles",
            &["profileId", "status"],
            &["example-basic", "example-splunk"],
        ),
        (
            "log-forwarding",
            "email-profiles",
            &["profileId", "status"],
            &["example-email"],
        ),
        (
            "posture",
            "checks",
            &["id", "created_at", "updated_at"],
            &["example-custom-check", "example-predefined-check"],
        ),
        (
            "iam",
            "custom-roles",
            &["id", "tsg_id", "aggregated_permissions"],
            &["example_viewer"],
        ),
    ];
    let names = |from: &str, id: &str| match (from, id) {
        ("sites", "32") => Some("example-site".to_string()),
        _ => None,
    };
    let covered: Vec<(&str, &str)> = table.iter().map(|(a, c, _, _)| (*a, *c)).collect();
    let seen: Vec<&str> = TENANT_APIS[..ITEM_27].iter().map(|a| a.name).collect();
    let all: Vec<(&str, &str)> = fixtures::PRODUCTS
        .iter()
        .filter(|(a, _, _)| seen.contains(a))
        .map(|(a, c, _)| (*a, *c))
        .collect();
    assert_eq!(covered, all);
    for (api, name, server, expected) in table {
        let c = product(api, name);
        let mut items = raw(api, name);
        items.retain(|v| c.holds(v));
        for key in *server {
            assert!(
                items.iter().any(|v| v.get(key).is_some()),
                "{api}/{name}: the fixture has no `{key}`"
            );
        }
        c.localize(&mut items, &names).unwrap();
        let out = c.canonicalize(c.current(items).unwrap());
        for item in &out {
            for key in *server {
                assert!(
                    item.get(key).is_none(),
                    "{api}/{name}: `{key}` kept: {item:?}"
                );
            }
        }
        let shown: Vec<&str> = out.iter().filter_map(|v| c.name_of(v)).collect();
        assert_eq!(shown, *expected, "{api}/{name}");
    }
}

/// Each key that holds the id of another DLP object marks the object
/// on its own, in each DLP collection whose objects can hold one.
#[test]
fn every_dlp_id_key_marks_an_object_of_each_collection_that_holds_ids() {
    let holding: Vec<&str> = DLP
        .collections
        .iter()
        .filter(|c| !c.links.id_keys.is_empty())
        .map(|c| c.name)
        .collect();
    // Since item 71 the ids of data profiles, patterns, dictionaries,
    // and document types are names in a snapshot.
    assert_eq!(holding, ["data-filtering-profiles", "endpoint-policies"]);
    for name in holding {
        let c = product("dlp", name);
        for key in ["euc_template_id", "unique_id", "user_ids", "user_group_ids"] {
            let mut inner = json::Map::new();
            inner.insert(key.to_string(), Value::from("1"));
            let v = json!({"name": "p", "a": [{"b": (Value::Object(inner))}]});
            assert!(c.holds_ids(&v), "{name}: {key}");
        }
    }
    let policy = product("dlp", "endpoint-policies");
    assert!(policy.holds_ids(&json!({"name": "p", "classifiers": {"data_profile_id": 7}})));
}

#[test]
fn a_data_profile_without_a_custom_type_is_locked() {
    let profiles = product("dlp", "data-profiles");
    assert!(profiles.is_locked(&json!({"name": "p", "type": "predefined"})));
    assert!(profiles.is_locked(&json!({"name": "p"})));
    assert!(profiles.is_locked(&json!({"name": "p", "type": ""})));
    assert!(profiles.is_locked(&json!({"name": "p", "type": "custom", "is_parent_managed": true})));
    assert!(!profiles.is_locked(&json!({"name": "p", "type": "custom"})));
}

#[test]
fn a_site_id_that_is_no_string_stops_the_listing() {
    let segments = product("iot", "network-segments");
    let names = |_: &str, _: &str| Some("example-site".to_string());
    let mut items = vec![json!({"name": "s", "siteid": 32})];
    assert_eq!(
        segments.localize(&mut items, &names).unwrap_err(),
        "item 0 has a `siteid` that is no string"
    );
}

/// Every product collection keeps only the keys of its allowlist, so a
/// key the server adds later, or one that names a device or a person,
/// never reaches a snapshot.
#[test]
fn every_product_collection_keeps_only_its_allowlisted_keys() {
    for a in &TENANT_APIS[2..] {
        for c in a.collections {
            let keep = c
                .keep
                .unwrap_or_else(|| panic!("{}/{} has no keep", a.name, c.name));
            for key in c
                .sends
                .into_iter()
                .flatten()
                .chain(c.body.update_sends.into_iter().flatten())
            {
                assert!(
                    keep.contains(key),
                    "{}/{} sends `{key}` and drops it",
                    a.name,
                    c.name
                );
            }
            let key = c.name_key.split('.').next().unwrap();
            assert!(
                keep.contains(&key),
                "{}/{} drops its name key",
                a.name,
                c.name
            );
        }
    }
    let segments = product("iot", "network-segments");
    let out = segments.canonicalize(vec![json!({"name": "seg",
            "firewallsList": ["000000000000001"], "firewallSerial": "000000000000001",
            "devices": [{"serial_number": "000000000000001"}]})]);
    assert_eq!(out, [json!({"name": "seg"})]);
    let patterns = product("dlp", "data-patterns");
    let out = patterns.canonicalize(vec![json!({"id": "1", "name": "p", "type": "custom",
            "license_type": "enterprise", "status": "active", "tenant_id": "0",
            "audit_metadata": {}, "version": 3})]);
    assert_eq!(out, [json!({"name": "p", "type": "custom"})]);
}

/// A peripheral's serial number is config and is exported (the user's
/// decision of 2026-12-15); an HTTPS profile's URI is a secret.
#[test]
fn a_peripheral_serial_number_is_kept_and_a_receiver_uri_is_hidden() {
    let hidden = crate::snapshot::SECRET_PLACEHOLDER;
    let peripherals = product("dlp", "peripherals");
    let out = peripherals.canonicalize(vec![json!({"id": "1", "name": "u", "type": "usb",
            "serial_number": "SN-1", "ip_address": "192.0.2.1"})]);
    assert_eq!(out[0]["serial_number"].as_str(), Some("SN-1"));
    assert_eq!(out[0]["ip_address"].as_str(), Some("192.0.2.1"));
    assert!(!peripherals.has_secret(&out[0]));
    let https = product("log-forwarding", "https-profiles");
    let out = https.canonicalize(vec![json!({"profileId": "x", "destination": {
            "displayName": "d", "uri": "https://u:pw@example.com/f?code=1",
            "clientAuthType": "None"}, "logtypes": []})]);
    assert_eq!(out[0]["destination"]["uri"].as_str(), Some(hidden));
    assert!(https.has_secret(&out[0]));
}

/// The directory users and groups of a policy scope are ids too.
#[test]
fn a_directory_user_or_group_id_marks_an_endpoint_policy() {
    let policies = product("dlp", "endpoint-policies");
    for v in [
        json!({"name": "p", "scope": {"users": {"in": {"ids": [{"unique_id": "S-1"}]}}}}),
        json!({"name": "p", "scope": {"users": {"in": {"user_ids": ["a"]}}}}),
        json!({"name": "p", "scope": {"users": {"nin": {"user_group_ids": ["g"]}}}}),
    ] {
        assert!(policies.holds_ids(&v), "{v:?}");
    }
}

/// A deleted data profile is left out; a deprecated pattern stays.
#[test]
fn deleted_dlp_objects_are_left_out_and_deprecated_ones_stay() {
    let profiles = product("dlp", "data-profiles");
    let deleted = json!({"name": "p", "type": "custom", "profile_status": "deleted"});
    assert!(profiles.canonicalize(vec![deleted.clone()]).is_empty());
    assert_eq!(
        profiles.current(vec![deleted]).unwrap(),
        Vec::<Value>::new()
    );
    let patterns = product("dlp", "data-patterns");
    let deprecated = json!({"name": "q", "type": "predefined", "status": "deprecated"});
    assert_eq!(patterns.canonicalize(vec![deprecated]).len(), 1);
    assert!(patterns
        .canonical_one(json!({"name": "q", "status": "deleted"}))
        .get("status")
        .is_none());
}

/// A data profile names its patterns, dictionaries, and document types
/// by id at any depth of its detection rules.
#[test]
fn the_ids_a_data_profile_holds_are_found_with_their_collections() {
    let profiles = product("dlp", "data-profiles");
    let v = json!({"name": "p", "detection_rules": [{"expression_tree": {
            "rule_item": {"id": "1"},
            "sub_expressions": [{"rule_item": {"id": "2", "edm_dataset_id": "e"}}]}},
            {"multi_profile": {"data_profile_ids": [7]}}]});
    let found = profiles.referenced(&v);
    let shown: Vec<(&str, &str)> = found.iter().map(|(r, name)| (*name, r.to)).collect();
    assert_eq!(
        shown,
        [
            ("1", "data-patterns"),
            ("2", "data-patterns"),
            ("e", "edm-datasets"),
        ]
    );
    // Ids become names at any depth, a number too, and go back as the
    // ids of the target tenant.
    let mut items = vec![v];
    let names = |to: &str, id: &str| match (to, id) {
        ("data-patterns", "1") => Some("ssn".to_string()),
        ("dictionaries", "2") => Some("words".to_string()),
        ("edm-datasets", "e") => Some("staff".to_string()),
        ("data-profiles", "7") => Some("base".to_string()),
        _ => None,
    };
    let twice = |to: &str, name: &str| to == "document-types" && name == "ssn";
    profiles.localize_with(&mut items, &names, &twice).unwrap();
    let text = items[0].to_string();
    for name in ["data-patterns/ssn", "\"words\"", "\"staff\"", "[\"base\"]"] {
        assert!(text.contains(name), "{name}: {text}");
    }
    let known = |to: &str, name: &str| match (to, name) {
        ("data-patterns", "ssn") => Some(("901".to_string(), None)),
        ("document-types", "ssn") => Some(("902".to_string(), None)),
        ("dictionaries", "words") => Some(("903".to_string(), None)),
        ("edm-datasets", "staff") => Some(("904".to_string(), None)),
        ("data-profiles", "base") => Some(("905".to_string(), None)),
        _ => None,
    };
    let sent = profiles
        .fill_refs(items.remove(0), &known)
        .unwrap()
        .to_string();
    for id in ["\"901\"", "\"903\"", "\"904\"", "[905]"] {
        assert!(sent.contains(id), "{id}: {sent}");
    }
    assert!(!sent.contains("902"), "{sent}");
    let roles = product("iam", "custom-roles");
    let role = json!({"name": "r", "permissions": ["x.get", "iam.role.update"],
            "permission_sets": [{"id": "iam.access", "access_types": ["read"]}, {"id": "other"}]});
    assert_eq!(roles.granted(&role), ["iam.access", "iam.role.update"]);
    assert!(!roles.name_ok("..") && !roles.name_ok(" . ") && !roles.name_ok(" "));
    assert!(roles.name_ok("a.b"));
    assert!(product("dlp", "data-patterns").name_ok(".."), "named by id");
    assert!(!product("iot", "sites").name_ok(" "));
}

/// A custom role of another tenant service group is marked and locked;
/// one of the tenant itself is not.
#[test]
fn a_role_of_another_tenant_service_group_is_locked() {
    let roles = product("iam", "custom-roles");
    let mut raw = vec![
        json!({"name": "own", "tsg_id": "1"}),
        json!({"name": "up", "tsg_id": "2"}),
        json!({"name": "none"}),
    ];
    roles.own_tenant(&mut raw, "1");
    let out = roles.canonicalize(raw);
    assert_eq!(
        out,
        [
            json!({"name": "none"}),
            json!({"name": "own"}),
            json!({"name": "up", "inherited_from": "2"}),
        ]
    );
    assert_eq!(
        out.iter().map(|v| roles.is_locked(v)).collect::<Vec<_>>(),
        [false, false, true]
    );
}

fn duplicates() -> Vec<Value> {
    let body = json::parse(include_str!(
        "../../tests/fixtures/api/posture-checks-duplicates.json"
    ));
    match body.unwrap().get_mut("data").map(Value::take) {
        Some(Value::Array(items)) => items,
        _ => panic!("fixture shape"),
    }
}

/// A posture check is identified by its name, management type, and
/// object type together.
#[test]
fn a_posture_check_is_keyed_by_name_management_type_and_object_type() {
    let checks = product("posture", "checks");
    let keys: Vec<Option<String>> = duplicates().iter().map(|v| checks.key_of(v)).collect();
    assert_eq!(
        keys[0].as_deref(),
        Some("example-twice (cloud, security_rule)")
    );
    assert_eq!(
        keys[1].as_deref(),
        Some("example-twice (panorama, panorama_security_rule)")
    );
    assert_eq!(
        checks.key_of(&json!({"name": "n"})).as_deref(),
        Some("n (-, -)")
    );
    assert_eq!(checks.key_of(&json!({"type": "custom"})), None);
    assert_eq!(
        checks.key_names(),
        "`name`, `management_type`, and `object_type`"
    );
    let topics = AIRS.collection("topics").unwrap();
    assert_eq!(
        topics.key_of(&json!({"topic_name": "t"})).as_deref(),
        Some("t")
    );
    assert_eq!(topics.key_names(), "`topic_name`");
    let listed = checks.listed(&duplicates()[0]).unwrap();
    assert_eq!(listed.name, "example-twice (cloud, security_rule)");
}

/// Copies with one key that are equal after canonicalization are one
/// object; locked copies with other content are both kept; writable
/// ones with one key still fail.
#[test]
fn copies_of_one_posture_check_merge_or_stay_by_their_content_and_lock() {
    let checks = product("posture", "checks");
    let current = checks.current(duplicates()).unwrap();
    let mut keys: Vec<String> = current.iter().filter_map(|v| checks.key_of(v)).collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "example-differ (cloud, address)",
            "example-differ (cloud, address)",
            "example-equal (ngfw, address)",
            "example-twice (cloud, security_rule)",
            "example-twice (panorama, panorama_security_rule)",
        ]
    );
    let mut custom = duplicates();
    custom.retain(|v| v["name"] == "example-differ");
    for v in custom.iter_mut() {
        v.as_object_mut()
            .unwrap()
            .insert("type".to_string(), json!("custom"));
    }
    assert_eq!(
        checks.current(custom).unwrap_err(),
        "item 1 has the name of an earlier item"
    );
    let out = checks.canonicalize(checks.current(duplicates()).unwrap());
    let again = {
        let mut reversed = duplicates();
        reversed.reverse();
        checks.canonicalize(checks.current(reversed).unwrap())
    };
    assert_eq!(out, again, "the order of the listing does not matter");
}
/// Item 45, from a tenant's listing of 75,915 browser applications
/// (75,832 `catalog`, 77 `localdesktopcatalog`, 6 `private`, and 26
/// names held twice, all in the catalog): the catalog is shipped
/// content, and two of its entries may share a name.
#[test]
fn a_catalog_application_of_the_browser_is_shipped_and_may_repeat_a_name() {
    let apps = product("browser", "applications");
    let app = |name: &str, kind: Option<&str>, catalog: &str| {
        let mut v = json!({"id": (format!("id-{name}-{catalog}")), "name": name,
                               "classification": "Sanctioned", "tags": [],
                               "catalog_name": catalog});
        if let Some(kind) = kind {
            v.as_object_mut()
                .unwrap()
                .insert("type".to_string(), json!(kind));
        }
        v
    };
    for kind in ["custom", "private", "non-web", "localdesktopcustom"] {
        let own = app("mine", Some(kind), "");
        assert!(!apps.is_locked(&own), "{kind}");
        assert!(!apps.ships(&own, &BTreeSet::new()), "{kind}");
    }
    // The vendor's types, and a type this version does not know.
    for kind in ["catalog", "localdesktopcatalog", "something-new"] {
        let shipped = app("theirs", Some(kind), "c");
        assert!(apps.is_locked(&shipped), "{kind}");
        assert!(apps.ships(&shipped, &BTreeSet::new()), "{kind}");
    }
    // Two catalog entries of one name do not stop the listing. A
    // snapshot keeps the name, type, classification, and tags of a
    // catalog entry, so two that differ only in their catalog are one
    // entry there, and two that differ in what is kept are both kept.
    let mut blocked = app("Portal", Some("catalog"), "portal-ap");
    blocked
        .as_object_mut()
        .unwrap()
        .insert("classification".to_string(), json!("Unsanctioned"));
    let listing = vec![
        app("Portal", Some("catalog"), "portal-eu"),
        app("mine", Some("private"), ""),
        app("Portal", Some("catalog"), "portal-us"),
        blocked,
    ];
    let current = apps.current(listing.clone()).unwrap();
    assert_eq!(current.len(), 3);
    let portals = current.iter().filter(|v| v["name"] == "Portal");
    assert_eq!(portals.count(), 2);
    let mut reversed = listing.clone();
    reversed.reverse();
    assert_eq!(
        apps.canonicalize(current),
        apps.canonicalize(apps.current(reversed).unwrap())
    );
    // Two applications of a tenant's own with one name still stop it.
    let twice = vec![
        app("mine", Some("private"), ""),
        app("mine", Some("custom"), "x"),
    ];
    assert_eq!(
        apps.current(twice).unwrap_err(),
        "item 1 has the name of an earlier item"
    );
    assert_eq!(crate::scope::api("browser").unwrap().page_size, 1000);
}

/// Security review of item 45.
mod rev45_sec {
    use super::*;

    /// A lock fails safe: an application whose listing gives no
    /// `type` (or one that is no string) is not known to be the
    /// tenant's own, so it is locked, as every other `Lock::Other`
    /// of this file is paired with `Lock::Empty`.
    #[test]
    fn rev45_sec_a_browser_application_without_a_type_is_locked() {
        let apps = product("browser", "applications");
        for (case, item) in [
            ("no type", json!({"id": "a-1", "name": "unknown"})),
            (
                "null",
                json!({"id": "a-1", "name": "unknown", "type": null}),
            ),
            ("empty", json!({"id": "a-1", "name": "unknown", "type": ""})),
        ] {
            assert!(apps.is_locked(&item), "{case}");
            assert!(apps.ships(&item, &BTreeSet::new()), "{case}");
        }
    }
}

mod item_27 {
    use super::*;

    /// The names of the fixture objects of an API by collection and id,
    /// as an export knows them from the listings.
    pub(super) fn names(api: &'static str) -> impl Fn(&str, &str) -> Option<String> {
        let mut known: BTreeMap<(String, String), String> = BTreeMap::new();
        let own = super::super::api(api).unwrap();
        for c in own.collections {
            for item in raw(api, c.name) {
                let id = item.get(c.id_key).and_then(Value::as_str);
                if let (Some(id), Some(name)) = (id, c.key_of(&item)) {
                    known.insert((c.name.to_string(), id.to_string()), name);
                }
            }
        }
        // What the collections name in another API.
        let targets = own.collections.iter().flat_map(|c| c.refs);
        for to in targets.map(|r| r.to).filter(|to| to.contains(':')) {
            let (home, of) = home_of(api, to);
            let home = super::super::api(home).unwrap();
            let c = home.collection(of).unwrap();
            for item in raw(home.name, of) {
                let id = item.get(c.id_key).and_then(Value::as_str);
                if let (Some(id), Some(name)) = (id, c.key_of(&item)) {
                    known.insert((to.to_string(), id.to_string()), name);
                }
            }
        }
        move |from: &str, id: &str| known.get(&(from.to_string(), id.to_string())).cloned()
    }

    /// The snapshot form of a fixture.
    pub(super) fn exported(api: &'static str, name: &str) -> Vec<Value> {
        let c = product(api, name);
        let mut items = raw(api, name);
        c.localize(&mut items, &names(api)).unwrap();
        c.canonicalize(c.current(items).unwrap())
    }

    #[test]
    fn an_api_no_tenant_answered_counts_every_first_page_failure_but_401_as_absent() {
        let unseen: Vec<&str> = TENANT_APIS
            .iter()
            .filter(|a| a.unseen)
            .map(|a| a.name)
            .collect();
        assert_eq!(
            unseen,
            [
                "agentless-access",
                "ztna-connector",
                "airs-model-security",
                "tls-protect",
            ]
        );
        for api in TENANT_APIS.iter().filter(|a| a.unseen) {
            assert_eq!(api.absent_when, [403, 404], "{}", api.name);
            for status in [400, 403, 404, 424, 500, 503] {
                assert!(api.absent(status), "{} {status}", api.name);
            }
            assert!(!api.absent(401) && !api.absent(429), "{}", api.name);
        }
        // An API that was seen to answer fails on what no tenant
        // without the product was seen to give.
        let seen: Vec<&str> = TENANT_APIS
            .iter()
            .filter(|a| !a.unseen)
            .map(|a| a.name)
            .collect();
        assert_eq!(
            seen,
            [
                "airs",
                "setup",
                "dlp",
                "iot",
                "log-forwarding",
                "posture",
                "iam",
                "adns",
                "compliance",
                "airs-red-teaming",
                "browser",
                "sdwan"
            ]
        );
        for api in TENANT_APIS.iter().filter(|a| !a.unseen) {
            for status in [424, 500, 502, 503] {
                assert!(!api.absent(status), "{} {status}", api.name);
            }
            let optional = api.name != "setup";
            assert_eq!(api.absent(403) && api.absent(404), optional, "{}", api.name);
        }
        // One request tells that a tenant lacks a product of item 27,
        // seen or not, and every API with a session call is asked so.
        for api in TENANT_APIS {
            let once = api.unseen || api.session_path.is_some();
            assert!(!once || api.asked_once, "{}", api.name);
        }
        let once: Vec<&str> = TENANT_APIS
            .iter()
            .filter(|a| a.asked_once && !a.unseen)
            .map(|a| a.name)
            .collect();
        assert_eq!(
            once,
            ["adns", "compliance", "airs-red-teaming", "browser", "sdwan"]
        );
    }

    /// Prisma SD-WAN answered the lab tenant on 2026-12-15, and a
    /// tenant service group without it answered the profile call with
    /// HTTP 400, so that status means the product is absent and a 5xx
    /// is a failure again.
    #[test]
    fn sdwan_was_seen_and_counts_400_403_and_404_as_absent() {
        let api = &crate::sdwan::SDWAN;
        assert!(!api.unseen);
        assert_eq!(api.absent_when, [400, 403, 404]);
        for status in [400, 403, 404] {
            assert!(api.absent(status), "{status}");
        }
        for status in [401, 424, 429, 500, 502, 503] {
            assert!(!api.absent(status), "{status}");
        }
    }

    /// What each collection of the APIs of item 27 lets an import do.
    #[test]
    fn the_apis_of_item_27_say_what_is_written_and_what_never_is() {
        let table: Vec<(&str, &str, bool, bool, bool)> = TENANT_APIS[ITEM_27..]
            .iter()
            .flat_map(|a| {
                a.collections.iter().map(move |c| {
                    (
                        a.name,
                        c.name,
                        c.allow.creates,
                        c.allow.changes,
                        c.allow.deletes,
                    )
                })
            })
            .collect();
        assert_eq!(
            table,
            [
                ("adns", "ca-certs", true, false, true),
                ("adns", "edls", true, true, true),
                ("adns", "custom-fqdns", true, true, true),
                ("adns", "internal-domains", true, true, true),
                ("adns", "misconfigured-domains", true, true, true),
                ("adns", "categories", false, false, false),
                ("adns", "profiles", true, true, true),
                ("adns", "connection-sources", true, true, true),
                ("adns", "connection-source-subnets", true, false, true),
                ("adns", "security-policy-rules", true, true, true),
                ("agentless-access", "application-profiles", true, true, true),
                ("agentless-access", "applications", true, true, true),
                ("agentless-access", "application-groups", true, true, true),
                ("agentless-access", "application-policies", true, true, true),
                ("compliance", "definitions", true, true, true),
                ("ztna-connector", "connector-groups", true, true, false),
                ("ztna-connector", "connectors", true, true, false),
                ("ztna-connector", "applications", true, true, true),
                ("ztna-connector", "subnets", true, true, true),
                ("ztna-connector", "wildcards", true, true, true),
                ("airs-model-security", "security-groups", true, true, true),
                (
                    "airs-model-security",
                    "supply-chain-security-groups",
                    true,
                    true,
                    true
                ),
                ("airs-model-security", "custom-rules", true, true, false),
                (
                    "airs-model-security",
                    "custom-rule-assignments",
                    true,
                    false,
                    true
                ),
                ("airs-model-security", "rule-instances", true, true, false),
                ("airs-red-teaming", "adapters", true, true, true),
                ("airs-red-teaming", "targets", true, true, true),
                ("airs-red-teaming", "property-names", true, false, false),
                ("airs-red-teaming", "property-values", true, false, false),
                ("airs-red-teaming", "custom-prompt-sets", true, true, false),
                ("airs-red-teaming", "custom-prompts", true, true, true),
                ("browser", "user-groups", true, false, true),
                ("browser", "users", false, false, false),
                ("browser", "user-group-members", true, false, true),
                ("browser", "tags", true, false, true),
                ("browser", "applications", true, true, true),
                ("browser", "catalog-applications", false, true, false),
                ("browser", "application-groups", true, true, true),
                ("browser", "device-groups", true, true, true),
                ("browser", "cloud-storage", true, true, true),
                ("browser", "sign-in-policy", true, true, true),
                ("browser", "sign-in-policy-order", false, true, false),
                ("browser", "security-policy", true, true, true),
                ("browser", "security-policy-order", false, true, false),
                ("browser", "access-and-data-policy", true, true, true),
                (
                    "browser",
                    "access-and-data-policy-order",
                    false,
                    true,
                    false
                ),
                ("browser", "customization-policy", true, true, true),
                ("browser", "customization-policy-order", false, true, false),
                ("tls-protect", "tags", true, false, true),
                ("tls-protect", "issuer-policies", true, true, true),
                ("tls-protect", "tag-values", true, false, false),
                ("tls-protect", "issuing-templates", false, false, false),
                ("tls-protect", "request-approval-rules", false, false, false),
                (
                    "tls-protect",
                    "revocation-approval-rules",
                    false,
                    false,
                    false
                ),
                ("tls-protect", "auto-renewal", false, true, false),
                (
                    "tls-protect",
                    "expiration-notifications",
                    false,
                    true,
                    false
                ),
                ("tls-protect", "updates-config", false, true, false),
                ("sdwan", "networkcontexts", true, true, true),
                ("sdwan", "securityzones", true, true, true),
                ("sdwan", "natzones", true, true, true),
                ("sdwan", "natpolicypools", true, true, true),
                ("sdwan", "natglobalprefixes", true, true, true),
                ("sdwan", "natlocalprefixes", true, true, true),
                ("sdwan", "networkpolicyglobalprefixes", true, true, true),
                ("sdwan", "networkpolicylocalprefixes", true, true, true),
                ("sdwan", "prioritypolicyglobalprefixes", true, true, true),
                ("sdwan", "prioritypolicylocalprefixes", true, true, true),
                (
                    "sdwan",
                    "ngfwsecuritypolicyglobalprefixes",
                    true,
                    true,
                    true
                ),
                ("sdwan", "ngfwsecuritypolicylocalprefixes", true, true, true),
                ("sdwan", "globalprefixfilters", true, true, true),
                ("sdwan", "localprefixfilters", true, true, true),
                ("sdwan", "ipfixcollectorcontexts", true, true, true),
                ("sdwan", "ipfixfiltercontexts", true, true, true),
                ("sdwan", "ipfixglobalprefixes", true, true, true),
                ("sdwan", "ipfixlocalprefixes", true, true, true),
                ("sdwan", "ipfixtemplates", true, true, true),
                ("sdwan", "ipfixprofiles", true, true, true),
                ("sdwan", "dnsserviceroles", true, true, true),
                ("sdwan", "dnsserviceprofiles", true, true, true),
                ("sdwan", "elementsystemlimitprofiles", true, true, true),
                ("sdwan", "pathgroups", true, true, true),
                ("sdwan", "wannetworks", true, true, true),
                ("sdwan", "wanoverlays", true, true, true),
                ("sdwan", "vrfcontexts", true, true, true),
                ("sdwan", "vrfcontextprofiles", true, true, true),
                ("sdwan", "probeconfigs", true, true, true),
                ("sdwan", "probeprofiles", true, true, true),
                ("sdwan", "waninterfacelabels", false, true, false),
                ("sdwan", "perfmgmtthresholdprofiles", true, true, true),
                ("sdwan", "natpolicysets", true, true, true),
                ("sdwan", "networkpolicysets", true, true, true),
                ("sdwan", "prioritypolicysets", true, true, true),
                ("sdwan", "ngfwsecuritypolicysets", true, true, true),
                ("sdwan", "perfmgmtpolicysets", true, true, true),
                ("sdwan", "natpolicysetstacks", true, true, true),
                ("sdwan", "networkpolicysetstacks", true, true, true),
                ("sdwan", "prioritypolicysetstacks", true, true, true),
                ("sdwan", "ngfwsecuritypolicysetstacks", true, true, true),
                ("sdwan", "perfmgmtpolicysetstacks", true, true, true),
                ("sdwan", "securityprofilegroups", true, true, true),
                ("sdwan", "syslogserverprofiles", true, true, true),
                ("sdwan", "ntp-templates", true, true, true),
                ("sdwan", "apnprofiles", true, true, true),
                ("sdwan", "deviceidprofiles", true, true, true),
                ("sdwan", "ipsecprofiles", true, true, true),
                ("sdwan", "tacacs-plus-profiles", true, true, true),
                ("sdwan", "servicelabels", true, true, true),
                ("sdwan", "multicastpeergroups", true, true, true),
                ("sdwan", "securitypolicysets", true, true, true),
                ("sdwan", "policysets", true, true, true),
                ("sdwan", "sites", true, true, false),
                ("sdwan", "serviceendpoints", true, true, true),
                ("sdwan", "servicebindingmaps", true, true, true),
                ("sdwan", "sites-service-binding", false, true, false),
                ("sdwan", "useridagents", true, true, true),
                ("sdwan", "appdefs", false, false, false),
                ("sdwan", "appdefs-custom", true, true, true),
                ("sdwan", "networkpolicyrules", true, true, true),
                ("sdwan", "prioritypolicyrules", true, true, true),
                ("sdwan", "natpolicyrules", true, true, true),
                ("sdwan", "ngfwsecuritypolicyrules", true, true, true),
                ("sdwan", "perfmgmtpolicyrules", true, true, true),
                ("sdwan", "natpolicyset-order", false, true, false),
                ("sdwan", "ngfwsecuritypolicyset-order", false, true, false),
                ("sdwan", "perfmgmtpolicyset-order", false, true, false),
                ("sdwan", "securitypolicyrules", true, true, true),
                ("sdwan", "securitypolicyset-order", false, true, false),
                ("sdwan", "policyrules", true, true, true),
                ("sdwan", "eventcorrelationpolicysets", true, true, true),
                ("sdwan", "eventcorrelationpolicyrules", true, true, true),
                (
                    "sdwan",
                    "eventcorrelationpolicyset-order",
                    false,
                    true,
                    false
                ),
                ("sdwan", "enterpriseprefixset", false, true, false),
                ("sdwan", "site-waninterfaces", true, true, true),
                ("sdwan", "site-lannetworks", true, true, true),
                ("sdwan", "site-dhcpservers", true, true, true),
                ("sdwan", "site-hubclusters", true, true, true),
                ("sdwan", "site-spokeclusters", true, true, true),
                ("sdwan", "site-securityzones", true, true, true),
                ("sdwan", "site-natlocalprefixes", true, true, true),
                ("sdwan", "site-networkpolicylocalprefixes", true, true, true),
                (
                    "sdwan",
                    "site-prioritypolicylocalprefixes",
                    true,
                    true,
                    true
                ),
                (
                    "sdwan",
                    "site-ngfwsecuritypolicylocalprefixes",
                    true,
                    true,
                    true
                ),
                ("sdwan", "site-ipfixlocalprefixes", true, true, true),
                ("sdwan", "site-prefixfilters", true, true, true),
                ("sdwan", "site-multicastsourcesiteconfigs", true, true, true),
                ("sdwan", "site-demsiteconfigs", true, true, false),
                ("sdwan", "site-deviceidconfigs", true, true, false),
                ("sdwan", "site-extensions", true, true, true),
                (
                    "sdwan",
                    "site-pathprefixdistributionfilters",
                    true,
                    true,
                    true
                ),
                (
                    "sdwan",
                    "site-pathprefixdistributionfilterassociation",
                    true,
                    true,
                    true
                ),
                (
                    "sdwan",
                    "site-prefixdistributionspokelists",
                    true,
                    true,
                    true
                ),
                ("sdwan", "site-prismaaccess-configs", true, true, true),
                ("sdwan", "site-ciphers", true, true, false),
            ]
        );
        for a in &TENANT_APIS[ITEM_27..] {
            for c in a.collections {
                let refuses = !(c.allow.creates && c.allow.changes && c.allow.deletes);
                assert_eq!(refuses, !c.allow.reason.is_empty(), "{}/{}", a.name, c.name);
                assert_eq!(c.identity.id_shape, IdShape::Token, "{}/{}", a.name, c.name);
                assert!(!c.identity.every_revision_listed, "{}/{}", a.name, c.name);
            }
        }
        let effects: Vec<(&str, Effect, Option<&str>)> = TENANT_APIS[ITEM_27..]
            .iter()
            .map(|a| (a.name, a.effect, a.region_header))
            .collect();
        assert_eq!(
            effects,
            [
                ("adns", Effect::Unknown, None),
                ("agentless-access", Effect::Unknown, None),
                ("compliance", Effect::Candidate, Some("X-PANW-Region")),
                ("ztna-connector", Effect::Unknown, Some("x-panw-region")),
                ("airs-model-security", Effect::Unknown, None),
                ("airs-red-teaming", Effect::Unknown, None),
                ("browser", Effect::Candidate, None),
                ("tls-protect", Effect::Unknown, None),
                ("sdwan", Effect::Unknown, None),
            ]
        );
    }

    /// The ids the fixtures use all have this form, so the check below
    /// finds one that was left in a file.
    const FIXTURE_ID: &str = "00000000-0000-4000-8000-";

    /// No id a listing gives reaches a snapshot: a reference holds the
    /// name of its object. The exceptions are ids of catalogs and
    /// directories no listing of the API holds, which `id_keys` mark
    /// where a write would carry them into another tenant.
    /// What the review of the rest of item 28 took out of a snapshot,
    /// from the fixtures: the relay agent ids of a LAN network, the
    /// resource ids of an event correlation rule, the DLP profile id of
    /// a browser rule, and the script of an adapter.
    #[test]
    fn the_fixtures_lose_what_the_review_took_out() {
        let text = |api: &'static str, name: &'static str| {
            crate::yaml::emit(&Value::Array(exported(api, name)))
        };
        let lan = text("sdwan", "site-lannetworks");
        assert!(
            lan.contains("option_82") && lan.contains("reforwarding_policy"),
            "{lan}"
        );
        // Item 71: the ids a relay adds are config like the rest.
        assert!(
            lan.contains("remote_id") && lan.contains("circuit_id"),
            "{lan}"
        );
        let event = text("sdwan", "eventcorrelationpolicyrules");
        assert!(
            event.contains("resource_type") && event.contains("resource_ids"),
            "{event}"
        );
        let rule = text("browser", "access-and-data-policy");
        assert!(rule.contains("profileId: example-profile"), "{rule}");
        assert!(
            rule.contains("customHeaderName: X-Managed-Browser")
                && rule.contains("customHeaderValue: <secret not exported>"),
            "{rule}"
        );
        let adapter = text("airs-red-teaming", "adapters");
        assert!(
            adapter.contains("script_b64: <secret not exported>"),
            "{adapter}"
        );
        assert!(
            adapter.contains("key: API_KEY") && adapter.contains("type: SECRET"),
            "{adapter}"
        );
        // Every URL of a rule that carries user info is hidden.
        for policy in [
            "security-policy",
            "access-and-data-policy",
            "customization-policy",
        ] {
            let rule = text("browser", policy);
            assert!(!rule.contains("user:"), "{policy}: {rule}");
        }
    }

    #[test]
    fn no_listed_id_of_a_fixture_reaches_the_snapshot() {
        let kept: &[(&str, &str, &str)] = &[
            ("adns", "profiles", "category_id"),
            // The ids of the customer's own Entra tenant and client.
            ("browser", "cloud-storage", "tenantId"),
            ("browser", "cloud-storage", "clientId"),
        ];
        for api in &TENANT_APIS[ITEM_27..] {
            for c in api.collections {
                let items = exported(api.name, c.name);
                assert!(!items.is_empty(), "{}/{}", api.name, c.name);
                for item in &items {
                    assert!(c.key_of(item).is_some(), "{}/{}", api.name, c.name);
                    let mut text = item.to_string();
                    for (_, _, key) in kept
                        .iter()
                        .filter(|(a, n, _)| *a == api.name && *n == c.name)
                    {
                        assert!(text.contains(key), "{}/{}: no {key}", api.name, c.name);
                        text = text
                            .split_inclusive(',')
                            .filter(|part| !part.contains(key))
                            .collect();
                    }
                    // An id under one of the collection's `id_keys`
                    // stays, and marks the object for its own tenant.
                    for key in c.links.id_keys {
                        text = text
                            .split_inclusive(',')
                            .filter(|part| !part.contains(&format!("\"{key}\"")))
                            .collect();
                    }
                    assert!(
                        !text.contains(FIXTURE_ID),
                        "{}/{} keeps an id: {text}",
                        api.name,
                        c.name
                    );
                    assert!(!text.contains("example-secret-value"), "{text}");
                    for key in c.strip.iter().filter(|k| !k.contains('.')) {
                        assert!(item.get(key).is_none(), "{}/{}: {key}", api.name, c.name);
                    }
                }
            }
        }
    }

    #[test]
    fn a_listed_id_becomes_the_name_of_its_object_and_a_write_puts_the_id_back() {
        let sources = exported("adns", "connection-sources");
        assert_eq!(
            sources,
            [
                json!({"name": "example-source", "description": "example-description",
                    "is_dynamic_ip": true, "profile_id": "example-profile", "type": "Custom"})
            ]
        );
        let c = product("adns", "connection-sources");
        assert_eq!(
            c.referenced(&sources[0])
                .iter()
                .map(|(r, n)| (r.to, *n))
                .collect::<Vec<_>>(),
            [("profiles", "example-profile")]
        );
        let known = |to: &str, name: &str| match (to, name) {
            ("profiles", "example-profile") => Some(("target-id".to_string(), None)),
            _ => None,
        };
        let body = c.write_body(&sources[0], &known).unwrap();
        assert_eq!(body["profile_id"], "target-id");
        let err = c.write_body(&sources[0], &|_, _| None).unwrap_err();
        assert_eq!(
            err,
            "a reference under `` names an object of `profiles` whose id in the tenant is \
                 not known"
        );
        assert!(!err.contains("example"));
        // A raw item holds ids, which are no names of other objects.
        let raw = &raw("adns", "connection-sources")[0];
        assert!(c.listed(raw).unwrap().names.is_empty());
    }

    #[test]
    fn an_array_of_ids_and_a_comma_list_of_ids_are_swapped_member_by_member() {
        let groups = exported("agentless-access", "application-groups");
        assert_eq!(
            groups[0]["app_ids"],
            json!(["example-web-app", "example-ssh-app"])
        );
        let c = product("agentless-access", "application-groups");
        let body = c
            .write_body(&groups[0], &|_, name| Some((format!("id-of-{name}"), None)))
            .unwrap();
        assert_eq!(
            body["app_ids"],
            json!(["id-of-example-web-app", "id-of-example-ssh-app"])
        );
        let mut holder = json!({"group": "a1, b2"});
        swap_each(
            RefForm::IdsWithCommas,
            true,
            holder.as_object_mut().unwrap(),
            "group",
            &mut |id| Ok(format!("<{id}>")),
        )
        .unwrap();
        assert_eq!(holder, json!({"group": "<a1>,<b2>"}));
        assert_eq!(
            swap_values(RefForm::IdsWithCommas, holder.get("group")),
            ["<a1>", "<b2>"]
        );
    }

    /// An id the listings do not hold stays as it is, and a write of
    /// the object then finds no object of that name.
    #[test]
    fn an_id_no_listing_holds_stays_and_cannot_be_written() {
        let c = product("adns", "connection-sources");
        let mut items = vec![json!({"id": "s1", "name": "s", "profile_id": "gone-id"})];
        c.localize(&mut items, &|_, _| None).unwrap();
        assert_eq!(items[0]["profile_id"], "gone-id");
        let wanted = c.canonical_one(items.remove(0));
        assert!(c.write_body(&wanted, &|_, _| None).is_err());
    }

    /// A DNS profile names its lists by id and name; a snapshot keeps
    /// the name, and a write sends the id alone, as the request schema
    /// has it.
    #[test]
    fn an_override_keeps_the_name_and_is_sent_with_the_id_alone() {
        let profiles = exported("adns", "profiles");
        let custom = profiles
            .iter()
            .find(|p| p["name"] == "example-profile")
            .unwrap();
        assert_eq!(
            custom["edl_overrides"],
            json!([{"action": "allow", "is_custom_sinkhole": true, "name": "example-edl"}])
        );
        let c = product("adns", "profiles");
        let body = c
            .write_body(custom, &|to, name| Some((format!("{to}:{name}"), None)))
            .unwrap();
        assert_eq!(
            body["edl_overrides"],
            json!([{"action": "allow", "is_custom_sinkhole": true, "id": "edls:example-edl"}])
        );
        assert_eq!(
            body["custom_fqdn_overrides"][0]["id"],
            "custom-fqdns:example-fqdns"
        );
        assert!(c.is_locked(&profiles[0]) != c.is_locked(&profiles[1]));
        assert!(c.holds_ids(&json!({"edl_overrides": [{"custom_sinkhole_id": "x"}]})));
        // The category of an override travels by its name, so the
        // snapshot holds no id of the tenant's catalog.
        assert!(!c.holds_ids(custom));
        assert_eq!(
            custom["category_overrides"][0]["category_id"],
            "example-category"
        );
    }

    /// A listing says that an object has a secret without giving it:
    /// the snapshot then holds the placeholder, so the object is never
    /// written.
    #[test]
    fn a_flag_for_a_secret_the_listing_leaves_out_becomes_the_placeholder() {
        let hidden = crate::snapshot::SECRET_PLACEHOLDER;
        let edls = exported("adns", "edls");
        let c = product("adns", "edls");
        let with: Vec<bool> = edls.iter().map(|e| c.has_secret(e)).collect();
        assert_eq!(with, [true, false, true], "{edls:?}");
        assert_eq!(edls[2]["url"], hidden, "a URL with user info is a secret");
        assert_eq!(edls[0]["password"], hidden);
        assert_eq!(edls[0]["ca_cert_id"], "example-ca");
        assert!(edls.iter().all(|e| e.get("has_password").is_none()));
        let apps = exported("agentless-access", "applications");
        let ssh = apps.iter().find(|a| a["type"] == "ssh").unwrap();
        assert_eq!(
            ssh["ssh_settings"],
            json!({"credentials": {"username": "example-username"},
                    "host_key": "example-host-key", "private_key": hidden})
        );
        let apps_c = product("agentless-access", "applications");
        assert!(apps_c.has_secret(ssh));
        let web = apps.iter().find(|a| a["type"] == "private_webapp").unwrap();
        assert!(!apps_c.has_secret(web));
        let domain = &web["webapp_settings"]["access_domains"][0];
        assert!(domain.get("fqdn_id").is_none() && domain.get("generated_cname").is_none());
        assert!(web["destinations"][0].get("id").is_none());
        assert!(web.get("app_group_ids").is_none());
    }

    /// A connector's tokens and addresses never reach a snapshot, and
    /// what names connector groups holds their names.
    #[test]
    fn a_connector_keeps_its_name_and_group_and_an_application_names_its_groups() {
        assert_eq!(
            exported("ztna-connector", "connectors"),
            [
                json!({"name": "example-connector", "description": "example-description",
                    "group": "example-connector-group"})
            ]
        );
        let apps = exported("ztna-connector", "applications");
        assert_eq!(
            apps[0]["group"],
            "example-connector-group,example-second-group"
        );
        let c = product("ztna-connector", "applications");
        let named: Vec<&str> = c.referenced(&apps[0]).iter().map(|(_, n)| *n).collect();
        assert_eq!(named, ["example-connector-group", "example-second-group"]);
        let body = c
            .write_body(&apps[0], &|_, name| Some((format!("<{name}>"), None)))
            .unwrap();
        assert_eq!(
            body["group"],
            "<example-connector-group>,<example-second-group>"
        );
        let groups = exported("ztna-connector", "connector-groups");
        assert!(groups.iter().all(|g| g.get("token_secret").is_none()));
    }

    /// What the server keeps after a delete or an archive is no config.
    #[test]
    fn tombstones_and_archived_objects_are_left_out() {
        for (api, name, kept) in [
            (
                "airs-model-security",
                "security-groups",
                "example-security-group",
            ),
            ("airs-model-security", "custom-rules", "example-custom-rule"),
            (
                "airs-red-teaming",
                "custom-prompt-sets",
                "example-prompt-set",
            ),
        ] {
            assert_eq!(raw(api, name).len(), 2, "{api}/{name}");
            let names: Vec<String> = exported(api, name)
                .iter()
                .map(|v| v["name"].as_str().unwrap().to_string())
                .collect();
            assert_eq!(names, [kept], "{api}/{name}");
        }
        let sets = exported("airs-red-teaming", "custom-prompt-sets");
        assert_eq!(sets[0]["language"], "example-code");
        let targets = exported("airs-red-teaming", "targets");
        assert_eq!(targets[0]["adapter_uuid"], "example-adapter");
    }

    /// scmuggler never pushes, publishes, or discards: no path of any
    /// tenant API names such an action.
    #[test]
    fn no_tenant_api_path_publishes_pushes_or_discards() {
        for api in TENANT_APIS {
            for c in api.collections {
                for path in [c.list_path, c.create_path, c.update_path, c.delete_path] {
                    let lower = path.to_ascii_lowercase();
                    // The upload of a certificate is the create.
                    let lower = lower.replace("ca-certs:upload", "ca-certs");
                    for action in ["publish", "discard", "push", ":", "release", "enable"] {
                        assert!(!lower.contains(action), "{path}");
                    }
                }
            }
        }
    }

    /// A browser policy is the list of its rules and sections with
    /// their positions; a baseline rule is locked.
    #[test]
    fn a_browser_policy_keeps_its_order_as_positions() {
        let order = exported("browser", "security-policy-order");
        assert_eq!(
            order[0]["positions"],
            json!([
                {"type": "Rule", "id": "example-security-rule (Rule)"},
                {"type": "Section", "id": "example-section (Section)"},
            ])
        );
        let policy = exported("browser", "security-policy");
        let c = product("browser", "security-policy");
        assert!(c.stands(&policy[0]) && !c.stands(&policy[2]));
        assert!(!c.is_locked(&policy[0]), "item 72: a baseline is changed");
        let groups = exported("browser", "application-groups");
        assert_eq!(
            groups[0]["applications"],
            json!(["example-private-app", "example-custom-app"])
        );
        let apps = exported("browser", "applications");
        assert_eq!(apps[0]["tags"], json!(["example-app-tag"]));
        let users = product("browser", "user-groups");
        assert!(users.is_locked(&json!({"name": "g", "provider": "sso"})));
        assert!(!users.is_locked(&json!({"name": "g", "provider": "local"})));
        let devices = exported("browser", "device-groups");
        assert_eq!(
            devices[0]["attributes"]["serialNumber"]["serials"],
            json!([(crate::snapshot::SECRET_PLACEHOLDER)])
        );
        assert!(devices[0].get("devices").is_none());
    }

    /// A policy set stack holds its sets in order, by name, and a
    /// site names its stacks and profiles by name.
    #[test]
    fn an_sdwan_stack_names_its_sets_and_a_site_names_its_stacks() {
        let stacks = exported("sdwan", "natpolicysetstacks");
        assert_eq!(stacks[0]["policyset_ids"], json!(["example-natpolicysets"]));
        let site = &exported("sdwan", "sites")[0];
        assert_eq!(site["nat_policysetstack_id"], "example-natpolicysetstacks");
        assert_eq!(site["vrf_context_profile_id"], "example-vrfcontextprofiles");
        let sites = product("sdwan", "sites");
        assert!(!sites.holds_ids(site), "item 71: every id is a name");
        assert!(sites.allow.creates && sites.allow.changes && !sites.allow.deletes);
        let endpoints = exported("sdwan", "serviceendpoints");
        assert_eq!(endpoints[0]["site_id"], "example-sites");
        for c in crate::sdwan::SDWAN.collections {
            for path in [c.list_path, c.create_path, c.update_path, c.delete_path] {
                let rest = path.strip_prefix("/sdwan/v").unwrap_or(path);
                // Only the id of the object a rule belongs to is a
                // variable part of a path.
                let fixed = |family: &str| match c.within {
                    Some(_) => family.matches('{').count() == 1 && family.contains(PARENT),
                    None => !family.contains('{'),
                };
                let versioned = rest.split_once("/api/").is_some_and(|(version, family)| {
                    version.split('.').all(|n| n.parse::<u8>().is_ok()) && fixed(family)
                });
                assert!(path.is_empty() || versioned, "{path}");
            }
            assert_eq!(c.request.body_etag, Some("_etag"), "{}", c.name);
            assert!(
                c.strip.contains(&"_etag") && c.strip.contains(&"id"),
                "{}",
                c.name
            );
        }
        let stacks = product("sdwan", "natpolicysetstacks");
        assert!(stacks.is_locked(&json!({"name": "s", "default_policysetstack": true})));
        assert!(!stacks.is_locked(&json!({"name": "s", "default_policysetstack": false})));
    }

    #[test]
    fn a_predefined_framework_and_a_read_only_profile_are_locked() {
        let frameworks = product("compliance", "definitions");
        assert!(!frameworks.is_locked(&json!({"name": "f", "category": "CCF"})));
        assert!(frameworks.is_locked(&json!({"name": "f", "category": "PCF"})));
        assert!(frameworks.is_locked(&json!({"name": "f", "category": "NEW"})));
        assert!(frameworks.is_locked(&json!({"name": "f"})));
        let exported = exported("compliance", "definitions");
        assert!(exported.iter().all(|f| f.get("status").is_none()));
        let profiles = product("agentless-access", "application-profiles");
        assert!(profiles.is_locked(&json!({"name": "p", "is_read_only": true})));
        assert!(profiles.is_locked(&json!({"name": "p", "is_read_only": "yes"})));
        assert!(!profiles.is_locked(&json!({"name": "p", "is_read_only": false})));
        let policies = product("agentless-access", "application-policies");
        assert!(policies.holds_ids(&json!({"rules": {"actions": [{"users": [{"id": "u"}]}]}})));
        assert!(!policies.holds_ids(&json!({"rules": {"actions": [{"action": "allow"}]}})));
    }

    /// An object with one key and one value.
    fn only(key: &str, value: Value) -> Value {
        Value::Object([(key.to_string(), value)].into_iter().collect())
    }

    /// Review of item 27: each of the eight flags of an agentless
    /// application puts the placeholder where its secret would be, so
    /// such an application is never written. The fixture has only the
    /// private key of an SSH application.
    #[test]
    fn review_every_credential_flag_of_an_agentless_application_hides_its_secret() {
        let c = product("agentless-access", "applications");
        let hidden = crate::snapshot::SECRET_PLACEHOLDER;
        let cases: [(&str, &str, &[&str]); 8] = [
            ("rdp_settings", "has_password", &["credentials", "password"]),
            ("ssh_settings", "has_password", &["credentials", "password"]),
            ("ssh_settings", "has_passphrase", &["passphrase"]),
            ("ssh_settings", "has_private_key", &["private_key"]),
            ("vnc_settings", "has_password", &["credentials", "password"]),
            ("vnc_settings", "has_sftp_password", &["sftp_password"]),
            ("vnc_settings", "has_sftp_passphrase", &["sftp_passphrase"]),
            (
                "vnc_settings",
                "has_sftp_private_key",
                &["sftp_private_key"],
            ),
        ];
        for (settings, flag, path) in cases {
            for set in [true, false] {
                let flags = only("has_credentials", only(flag, Value::Bool(set)));
                let mut app = json!({"app_id": "a1", "name": "a", "type": "t"});
                app.as_object_mut()
                    .unwrap()
                    .insert(settings.to_string(), flags);
                let mut items = vec![app];
                c.localize(&mut items, &|_, _| None).unwrap();
                let app = c.canonical_one(items.remove(0));
                let at = path.iter().fold(&app[settings], |v, key| &v[*key]);
                let what = format!("{settings} {flag} {set}: {app}");
                assert_eq!(c.has_secret(&app), set, "{what}");
                assert_eq!(at.as_str() == Some(hidden), set, "{what}");
                assert!(app[settings].get("has_credentials").is_none(), "{what}");
            }
            // A value typed into a snapshot at that place is a secret too.
            let typed = path
                .iter()
                .rev()
                .fold(Value::from("typed-by-hand"), |v, key| only(key, v));
            let app = only(settings, typed);
            assert!(c.has_secret(&app), "{settings} {flag}: {app}");
        }
    }

    /// Review of item 27: a reserved tag of TLS Protect Cloud is locked.
    #[test]
    fn review_a_reserved_tls_protect_tag_is_locked() {
        let c = product("tls-protect", "tags");
        let locked: Vec<(String, bool)> = raw("tls-protect", "tags")
            .iter()
            .map(|tag| (tag["name"].as_str().unwrap().to_string(), c.is_locked(tag)))
            .collect();
        assert_eq!(
            locked,
            [
                ("example-tls-tag".to_string(), false),
                ("example-reserved-tag".to_string(), true),
            ]
        );
        assert!(c.is_locked(&json!({"name": "t", "isReserved": "yes"})));
        assert!(!c.is_locked(&json!({"name": "t"})));
    }

    /// Review of item 27: a subnet of the resolver is identified by its
    /// CIDR and its connection source, so one CIDR under two sources is
    /// two objects and no duplicate.
    #[test]
    fn review_a_resolver_subnet_is_keyed_by_its_cidr_and_its_source() {
        let c = product("adns", "connection-source-subnets");
        let listed = exported("adns", "connection-source-subnets");
        assert_eq!(
            c.key_of(&listed[0]).unwrap(),
            "192.0.2.0/24 (example-source)"
        );
        let two = vec![
            json!({"id": "s1", "cidr": "192.0.2.0/24", "connection_source_id": "a"}),
            json!({"id": "s2", "cidr": "192.0.2.0/24", "connection_source_id": "b"}),
        ];
        let kept = c.current(two).unwrap();
        let keys: Vec<String> = kept.iter().map(|s| c.key_of(s).unwrap()).collect();
        assert_eq!(keys, ["192.0.2.0/24 (a)", "192.0.2.0/24 (b)"]);
        let same = vec![
            json!({"id": "s1", "cidr": "192.0.2.0/24", "connection_source_id": "a"}),
            json!({"id": "s2", "cidr": "192.0.2.0/24", "connection_source_id": "a"}),
        ];
        assert!(c.current(same).is_err());
    }

    /// Review of item 27: the client refuses a write by the flags of a
    /// collection, and the registry also leaves the path of a request
    /// that is never sent empty, so neither check stands alone.
    #[test]
    fn review_a_request_that_is_never_sent_has_no_path() {
        for api in &TENANT_APIS[ITEM_27..] {
            for c in api.collections {
                let what = format!("{}/{}", api.name, c.name);
                assert_eq!(c.allow.creates, !c.create_path.is_empty(), "{what}");
                assert_eq!(c.allow.changes, !c.update_path.is_empty(), "{what}");
                assert_eq!(c.allow.deletes, !c.delete_path.is_empty(), "{what}");
            }
        }
    }

    /// Review of item 27: an update sends only the keys its request
    /// takes, where the spec gives the update a smaller schema than
    /// the create.
    #[test]
    fn review_an_update_leaves_out_the_keys_only_a_create_takes() {
        let cases: [(&str, &str, Value, &[&str]); 4] = [
            (
                "adns",
                "connection-sources",
                json!({"name": "s", "description": "d", "is_dynamic_ip": true,
                        "profile_id": "p"}),
                &["is_dynamic_ip"],
            ),
            (
                "ztna-connector",
                "connector-groups",
                json!({"name": "g", "description": "d", "is_autoscale": true,
                        "preserve_user_id": true, "is_ngfw": true, "pba_project_name": "p"}),
                &["name", "is_autoscale", "preserve_user_id", "is_ngfw"],
            ),
            (
                "airs-model-security",
                "custom-rules",
                json!({"name": "r", "description": "d", "artifact_type": "MODEL",
                        "compatible_sources": ["LOCAL"], "condition": "c",
                        "remediation_message": "m", "rule_action": "BLOCK",
                        "violation_message": "v"}),
                &["artifact_type", "compatible_sources"],
            ),
            (
                "airs-red-teaming",
                "custom-prompt-sets",
                json!({"name": "s", "description": "d", "language": "en",
                        "property_names": ["p"]}),
                &["language"],
            ),
        ];
        for (api, name, object, left_out) in cases {
            let c = product(api, name);
            assert_eq!(c.sent_for(false, &object), object, "{api}/{name}");
            let mut update = object.clone();
            for key in left_out {
                update.as_object_mut().unwrap().remove(*key);
            }
            assert_eq!(c.sent_for(true, &object), update, "{api}/{name}");
        }
    }

    /// Review of item 27: the resolver answers every create and update
    /// with the stored object under `item` (spec), and both AIRS model
    /// security group listings leave out what the server keeps of a
    /// deleted group.
    #[test]
    fn review_the_resolver_replies_under_item_and_tombstones_are_no_groups() {
        for name in [
            "edls",
            "internal-domains",
            "misconfigured-domains",
            "profiles",
            "connection-sources",
        ] {
            let c = product("adns", name);
            assert_eq!(
                (c.request.create_reply, c.request.update_reply),
                (Reply::Under("item"), Reply::Under("item")),
                "{name}"
            );
        }
        for name in ["security-groups", "supply-chain-security-groups"] {
            let gone = product("airs-model-security", name).list.archived.unwrap();
            assert!(gone(&json!({"name": "g", "is_tombstone": true})), "{name}");
            assert!(
                !gone(&json!({"name": "g", "is_tombstone": false})),
                "{name}"
            );
            assert!(!gone(&json!({"name": "g"})), "{name}");
        }
    }

    /// Review of item 27: the generated table of `src/sdwan.rs`, family
    /// by family: the API version and the path of its requests, the
    /// flag that locks an object, and how many secret paths, keys with
    /// ids of other products, and references to other families it
    /// declares. A change to a family shows here; the table itself was
    /// copied from the code and not checked against the spec again.
    #[test]
    fn review_the_sdwan_table_states_version_lock_secrets_and_ids_of_each_family() {
        let expected: [(&str, &str, &str, &str, usize, usize, usize); 96] = [
            ("networkcontexts", "v2.0", "networkcontexts", "", 0, 0, 0),
            ("securityzones", "v2.2", "securityzones", "", 0, 0, 0),
            (
                "natzones",
                "v2.0",
                "natzones",
                "default_for_public_interfaces",
                0,
                0,
                0,
            ),
            ("natpolicypools", "v2.0", "natpolicypools", "", 0, 0, 0),
            (
                "natglobalprefixes",
                "v2.0",
                "natglobalprefixes",
                "",
                0,
                0,
                0,
            ),
            ("natlocalprefixes", "v2.0", "natlocalprefixes", "", 0, 0, 0),
            (
                "networkpolicyglobalprefixes",
                "v2.1",
                "networkpolicyglobalprefixes",
                "",
                0,
                0,
                0,
            ),
            (
                "networkpolicylocalprefixes",
                "v2.0",
                "networkpolicylocalprefixes",
                "",
                0,
                0,
                0,
            ),
            (
                "prioritypolicyglobalprefixes",
                "v2.1",
                "prioritypolicyglobalprefixes",
                "",
                0,
                0,
                0,
            ),
            (
                "prioritypolicylocalprefixes",
                "v2.0",
                "prioritypolicylocalprefixes",
                "",
                0,
                0,
                0,
            ),
            (
                "ngfwsecuritypolicyglobalprefixes",
                "v2.1",
                "ngfwsecuritypolicyglobalprefixes",
                "",
                0,
                0,
                0,
            ),
            (
                "ngfwsecuritypolicylocalprefixes",
                "v2.0",
                "ngfwsecuritypolicylocalprefixes",
                "",
                0,
                0,
                0,
            ),
            (
                "globalprefixfilters",
                "v2.0",
                "globalprefixfilters",
                "",
                0,
                0,
                0,
            ),
            (
                "localprefixfilters",
                "v2.0",
                "localprefixfilters",
                "",
                0,
                0,
                0,
            ),
            (
                "ipfixcollectorcontexts",
                "v2.0",
                "ipfixcollectorcontexts",
                "",
                0,
                0,
                0,
            ),
            (
                "ipfixfiltercontexts",
                "v2.0",
                "ipfixfiltercontexts",
                "",
                0,
                0,
                0,
            ),
            (
                "ipfixglobalprefixes",
                "v2.0",
                "ipfixglobalprefixes",
                "",
                0,
                0,
                0,
            ),
            (
                "ipfixlocalprefixes",
                "v2.0",
                "ipfixlocalprefixes",
                "",
                0,
                0,
                0,
            ),
            ("ipfixtemplates", "v2.0", "ipfixtemplates", "", 0, 0, 0),
            ("ipfixprofiles", "v2.0", "ipfixprofiles", "", 0, 3, 3),
            ("dnsserviceroles", "v2.0", "dnsserviceroles", "", 0, 0, 0),
            (
                "dnsserviceprofiles",
                "v2.1",
                "dnsserviceprofiles",
                "",
                0,
                0,
                3,
            ),
            (
                "elementsystemlimitprofiles",
                "v2.0",
                "elementsystemlimitprofiles",
                "",
                0,
                0,
                0,
            ),
            ("pathgroups", "v2.1", "pathgroups", "", 0, 0, 0),
            ("wannetworks", "v2.1", "wannetworks", "", 0, 0, 0),
            ("wanoverlays", "v2.0", "wanoverlays", "", 0, 0, 0),
            (
                "vrfcontexts",
                "v2.0",
                "vrfcontexts",
                "default_vrf_context",
                0,
                0,
                0,
            ),
            (
                "vrfcontextprofiles",
                "v2.0",
                "vrfcontextprofiles",
                "default_vrf_context_profile",
                0,
                0,
                3,
            ),
            ("probeconfigs", "v2.1", "probeconfigs", "", 0, 0, 0),
            ("probeprofiles", "v2.0", "probeprofiles", "", 0, 0, 1),
            (
                "waninterfacelabels",
                "v2.6",
                "waninterfacelabels",
                "",
                0,
                0,
                2,
            ),
            (
                "perfmgmtthresholdprofiles",
                "v2.1",
                "perfmgmtthresholdprofiles",
                "is_default",
                0,
                0,
                0,
            ),
            ("natpolicysets", "v2.0", "natpolicysets", "", 0, 0, 0),
            (
                "networkpolicysets",
                "v2.0",
                "networkpolicysets",
                "defaultrule_policyset",
                0,
                0,
                0,
            ),
            (
                "prioritypolicysets",
                "v2.0",
                "prioritypolicysets",
                "defaultrule_policyset",
                0,
                0,
                0,
            ),
            (
                "ngfwsecuritypolicysets",
                "v2.0",
                "ngfwsecuritypolicysets",
                "defaultrule_policyset",
                0,
                0,
                0,
            ),
            (
                "perfmgmtpolicysets",
                "v2.0",
                "perfmgmtpolicysets",
                "defaultrule_policyset",
                0,
                0,
                0,
            ),
            (
                "natpolicysetstacks",
                "v2.0",
                "natpolicysetstacks",
                "default_policysetstack",
                0,
                0,
                1,
            ),
            (
                "networkpolicysetstacks",
                "v2.0",
                "networkpolicysetstacks",
                "default_policysetstack",
                0,
                0,
                2,
            ),
            (
                "prioritypolicysetstacks",
                "v2.0",
                "prioritypolicysetstacks",
                "default_policysetstack",
                0,
                0,
                2,
            ),
            (
                "ngfwsecuritypolicysetstacks",
                "v2.0",
                "ngfwsecuritypolicysetstacks",
                "",
                0,
                0,
                2,
            ),
            (
                "perfmgmtpolicysetstacks",
                "v2.0",
                "perfmgmtpolicysetstacks",
                "default_policysetstack",
                0,
                0,
                2,
            ),
            (
                "securityprofilegroups",
                "v2.0",
                "securityprofilegroups",
                "predefined",
                0,
                0,
                0,
            ),
            (
                "syslogserverprofiles",
                "v2.1",
                "syslogserverprofiles",
                "",
                0,
                0,
                0,
            ),
            (
                "ntp-templates",
                "v2.0",
                "templates/ntp",
                "default_template",
                0,
                0,
                0,
            ),
            ("apnprofiles", "v2.0", "apnprofiles", "", 1, 0, 0),
            ("deviceidprofiles", "v2.0", "deviceidprofiles", "", 5, 0, 0),
            (
                "ipsecprofiles",
                "v2.3",
                "ipsecprofiles",
                "name: Auto_PA_SDWAN_IPSecCrypto",
                18,
                4,
                0,
            ),
            (
                "tacacs-plus-profiles",
                "v2.0",
                "tacacs_plus_profiles",
                "",
                1,
                0,
                0,
            ),
            ("servicelabels", "v2.1", "servicelabels", "", 0, 0, 0),
            (
                "multicastpeergroups",
                "v2.1",
                "multicastpeergroups",
                "",
                0,
                1,
                0,
            ),
            (
                "securitypolicysets",
                "v2.0",
                "securitypolicysets",
                "",
                0,
                0,
                0,
            ),
            (
                "policysets",
                "v3.0",
                "policysets",
                "default_policy",
                0,
                0,
                0,
            ),
            ("sites", "v4.13", "sites", "", 0, 0, 10),
            (
                "serviceendpoints",
                "v3.1",
                "serviceendpoints",
                "is_sase",
                0,
                0,
                1,
            ),
            (
                "servicebindingmaps",
                "v2.1",
                "servicebindingmaps",
                "is_default",
                0,
                0,
                2,
            ),
            ("sites-service-binding", "v4.13", "sites", "", 0, 0, 1),
            ("useridagents", "v2.0", "useridagents", "", 4, 0, 1),
            ("appdefs", "v2.6", "appdefs", "", 0, 0, 0),
            ("appdefs-custom", "v2.6", "appdefs", "", 0, 0, 6),
            (
                "networkpolicyrules",
                "v2.5",
                "networkpolicysets/{parent}/networkpolicyrules",
                "",
                0,
                4,
                7,
            ),
            (
                "prioritypolicyrules",
                "v2.2",
                "prioritypolicysets/{parent}/prioritypolicyrules",
                "",
                0,
                4,
                4,
            ),
            (
                "natpolicyrules",
                "v2.0",
                "natpolicysets/{parent}/natpolicyrules",
                "",
                0,
                0,
                5,
            ),
            (
                "ngfwsecuritypolicyrules",
                "v2.3",
                "ngfwsecuritypolicysets/{parent}/ngfwsecuritypolicyrules",
                "",
                0,
                4,
                6,
            ),
            (
                "perfmgmtpolicyrules",
                "v2.3",
                "perfmgmtpolicysets/{parent}/perfmgmtpolicyrules",
                "",
                0,
                0,
                4,
            ),
            ("natpolicyset-order", "v2.0", "natpolicysets", "", 0, 0, 2),
            (
                "ngfwsecuritypolicyset-order",
                "v2.0",
                "ngfwsecuritypolicysets",
                "defaultrule_policyset",
                0,
                0,
                1,
            ),
            (
                "perfmgmtpolicyset-order",
                "v2.0",
                "perfmgmtpolicysets",
                "defaultrule_policyset",
                0,
                0,
                1,
            ),
            (
                "securitypolicyrules",
                "v2.0",
                "securitypolicysets/{parent}/securitypolicyrules",
                "",
                0,
                0,
                5,
            ),
            (
                "securitypolicyset-order",
                "v2.0",
                "securitypolicysets",
                "",
                0,
                0,
                1,
            ),
            (
                "policyrules",
                "v3.1",
                "policysets/{parent}/policyrules",
                "default_rule",
                0,
                1,
                4,
            ),
            (
                "eventcorrelationpolicysets",
                "v2.0",
                "eventcorrelationpolicysets",
                "",
                0,
                0,
                0,
            ),
            (
                "eventcorrelationpolicyrules",
                "v2.1",
                "eventcorrelationpolicysets/{parent}/eventcorrelationpolicyrules",
                "",
                0,
                0,
                1,
            ),
            (
                "eventcorrelationpolicyset-order",
                "v2.0",
                "eventcorrelationpolicysets",
                "",
                0,
                0,
                1,
            ),
            (
                "enterpriseprefixset",
                "v2.1",
                "enterpriseprefixset",
                "",
                0,
                0,
                0,
            ),
            (
                "site-waninterfaces",
                "v2.10",
                "sites/{parent}/waninterfaces",
                "",
                0,
                0,
                5,
            ),
            (
                "site-lannetworks",
                "v3.3",
                "sites/{parent}/lannetworks",
                "",
                0,
                0,
                2,
            ),
            (
                "site-dhcpservers",
                "v2.3",
                "sites/{parent}/dhcpservers",
                "",
                0,
                0,
                2,
            ),
            (
                "site-hubclusters",
                "v4.0",
                "sites/{parent}/hubclusters",
                "",
                0,
                0,
                1,
            ),
            (
                "site-spokeclusters",
                "v2.0",
                "sites/{parent}/spokeclusters",
                "",
                0,
                0,
                0,
            ),
            (
                "site-securityzones",
                "v2.1",
                "sites/{parent}/sitesecurityzones",
                "",
                0,
                0,
                2,
            ),
            (
                "site-natlocalprefixes",
                "v2.0",
                "sites/{parent}/natlocalprefixes",
                "",
                0,
                0,
                1,
            ),
            (
                "site-networkpolicylocalprefixes",
                "v2.1",
                "sites/{parent}/networkpolicylocalprefixes",
                "",
                0,
                0,
                1,
            ),
            (
                "site-prioritypolicylocalprefixes",
                "v2.1",
                "sites/{parent}/prioritypolicylocalprefixes",
                "",
                0,
                0,
                1,
            ),
            (
                "site-ngfwsecuritypolicylocalprefixes",
                "v2.1",
                "sites/{parent}/ngfwsecuritypolicylocalprefixes",
                "",
                0,
                0,
                1,
            ),
            (
                "site-ipfixlocalprefixes",
                "v2.0",
                "sites/{parent}/ipfixlocalprefixes",
                "",
                0,
                0,
                1,
            ),
            (
                "site-prefixfilters",
                "v2.0",
                "sites/{parent}/prefixfilters",
                "",
                0,
                0,
                1,
            ),
            (
                "site-multicastsourcesiteconfigs",
                "v2.0",
                "sites/{parent}/multicastsourcesiteconfigs",
                "",
                0,
                0,
                0,
            ),
            (
                "site-demsiteconfigs",
                "v2.0",
                "sites/{parent}/demsiteconfigs",
                "",
                0,
                0,
                0,
            ),
            (
                "site-deviceidconfigs",
                "v2.1",
                "sites/{parent}/deviceidconfigs",
                "",
                0,
                0,
                1,
            ),
            (
                "site-extensions",
                "v2.0",
                "sites/{parent}/extensions",
                "",
                1,
                0,
                1,
            ),
            (
                "site-pathprefixdistributionfilters",
                "v2.0",
                "sites/{parent}/pathprefixdistributionfilters",
                "",
                0,
                0,
                1,
            ),
            (
                "site-pathprefixdistributionfilterassociation",
                "v2.0",
                "sites/{parent}/pathprefixdistributionfilterassociation",
                "",
                0,
                0,
                2,
            ),
            (
                "site-prefixdistributionspokelists",
                "v2.0",
                "sites/{parent}/prefixdistributionspokelists",
                "",
                0,
                0,
                1,
            ),
            (
                "site-prismaaccess-configs",
                "v2.0",
                "sites/{parent}/prismaaccess_configs",
                "",
                0,
                0,
                0,
            ),
            (
                "site-ciphers",
                "v2.1",
                "sites/{parent}/siteciphers",
                "",
                0,
                0,
                0,
            ),
        ];
        let families = crate::sdwan::SDWAN.collections;
        assert_eq!(families.len(), expected.len());
        for (c, (name, version, family, lock, secrets, ids, refs)) in families.iter().zip(expected)
        {
            let path = format!("/sdwan/{version}/api/{family}");
            let flag = match c.locked {
                [] => "",
                [Lock::Flag(key)] => key,
                // The profile Prisma Access makes itself, which no
                // listed field marks (seen live).
                [Lock::In("name", ["Auto_PA_SDWAN_IPSecCrypto"])] => {
                    "name: Auto_PA_SDWAN_IPSecCrypto"
                }
                _ => "another kind of lock",
            };
            assert_eq!(
                (c.name, c.list_path, flag),
                (name, path.as_str(), lock),
                "{name}"
            );
            assert_eq!(
                (c.secret.paths.len(), c.links.id_keys.len(), c.refs.len()),
                (secrets, ids, refs),
                "{name}"
            );
            // Every request of a family goes to the version it is listed at.
            for written in [c.create_path, c.update_path, c.delete_path] {
                assert!(written.is_empty() || written == path, "{name}: {written}");
            }
            if let Some(named) = lock.strip_prefix("name: ") {
                assert!(c.is_locked(&json!({"name": named})), "{name}");
                assert!(!c.is_locked(&json!({"name": "x"})), "{name}");
            } else if !lock.is_empty() {
                let with = |value: Value| {
                    let mut object = json!({"name": "x"});
                    object
                        .as_object_mut()
                        .unwrap()
                        .insert(lock.to_string(), value);
                    object
                };
                assert!(c.is_locked(&with(Value::Bool(true))), "{name}");
                assert!(!c.is_locked(&with(Value::Bool(false))), "{name}");
                assert!(!c.is_locked(&json!({"name": "x"})), "{name}");
                assert!(
                    c.keep.is_some_and(|keys| keys.contains(&lock)),
                    "{name}: the flag must reach the snapshot, or a locked object is \
                         planned from it"
                );
                assert!(
                    !c.sends.is_some_and(|keys| keys.contains(&lock)),
                    "{name}: the flag is not sent"
                );
            }
        }
    }
}

/// The resolver's connection sources: the one the lab tenant has is
/// `Predefined`, and the spec gives no other type.
#[test]
fn a_connection_source_of_any_type_but_custom_is_locked() {
    let sources = product("adns", "connection-sources");
    let source = |kind: Value| {
        let mut v = json!({"name": "s", "profile_id": "p"});
        if !matches!(kind, Value::Null) {
            v.as_object_mut().unwrap().insert("type".to_string(), kind);
        }
        v
    };
    assert!(sources.is_locked(&source(json!("Predefined"))));
    assert!(sources.is_locked(&source(json!("predefined"))));
    assert!(sources.is_locked(&source(json!("a later kind"))));
    assert!(sources.is_locked(&source(json!(7))));
    assert!(!sources.is_locked(&source(json!("Custom"))));
    assert!(
        sources.is_locked(&source(Value::Null)),
        "a missing type locks, as an unknown one does"
    );
    assert!(sources.keep.unwrap().contains(&"type"));
    for sent in [sources.sends, sources.body.update_sends] {
        assert!(!sent.unwrap().contains(&"type"), "the server sets it");
    }
    // The profile id the lab tenant listed is no UUID.
    assert!(product("adns", "profiles").usable_id("1"));
    assert!(sources.usable_id("7"));
}

/// The documentation review of the four products the lab will not have
/// (ZTNA Connector, Prisma Access Browser, Secure Agentless Access, TLS
/// Protect Cloud): what the specs and guides said that the registry now
/// holds as data.
mod docs_review {
    use super::item_27::exported;
    use super::*;

    fn keys(v: &Value) -> Vec<&str> {
        v.as_object().unwrap().keys().map(String::as_str).collect()
    }

    /// The update request of a ZTNA application marks the `fqdn` of
    /// each `spec` entry read-only, so a change there is found, and a
    /// change of a port next to it is not one.
    #[test]
    fn the_fqdn_of_a_ztna_application_is_fixed_and_its_notes_are_data() {
        let apps = product("ztna-connector", "applications");
        assert_eq!(apps.body.update_fixed, ["spec.fqdn"]);
        let app = |fqdn: &str, port: &str| {
            json!({"name": "a",
                "spec": [{"fqdn": fqdn, "tcp_port": port}, {"fqdn": "two.example.com"}]})
        };
        let same =
            apps.fixed_differences(&app("a.example.com", "443"), &app("a.example.com", "8443"));
        assert!(same.is_empty());
        assert_eq!(
            apps.fixed_differences(&app("a.example.com", "443"), &app("b.example.com", "443")),
            ["spec.fqdn"]
        );
        let fewer = json!({"name": "a", "spec": [{"fqdn": "a.example.com"}]});
        assert_eq!(
            apps.fixed_differences(&app("a.example.com", "443"), &fewer),
            ["spec.fqdn"]
        );
        assert!(apps
            .notes
            .many_deletes
            .contains("at least 30 seconds apart"));
        let wildcards = product("ztna-connector", "wildcards");
        assert!(wildcards
            .notes
            .side_effect
            .contains("commit on the Prisma Access side"));
        assert!(wildcards
            .body
            .update_sends
            .is_some_and(|k| !k.contains(&"fqdn")));
        // No other collection got one of these by accident.
        let with: Vec<(&str, &str)> = TENANT_APIS
            .iter()
            .flat_map(|a| a.collections.iter().map(move |c| (a.name, c)))
            .filter(|(_, c)| {
                !c.body.update_fixed.is_empty()
                    || !c.notes.many_deletes.is_empty()
                    || !c.notes.side_effect.is_empty()
                    || !c.notes.no_rename.is_empty()
                    || c.links.member_lock.is_some()
                    || c.content.keep_by.is_some()
                    || !c.body.send_as.is_empty()
                    || c.links.membership.is_some()
            })
            .map(|(a, c)| (a, c.name))
            .collect();
        assert_eq!(
            with,
            [
                ("iot", "custom-attributes"),
                ("adns", "connection-source-subnets"),
                ("agentless-access", "applications"),
                ("ztna-connector", "connectors"),
                ("ztna-connector", "applications"),
                ("ztna-connector", "wildcards"),
                ("airs-red-teaming", "targets"),
                ("browser", "tags"),
                ("browser", "applications"),
                ("browser", "application-groups"),
            ]
        );
    }

    /// Test review of 2026-12-15: an FQDN that only one side has is a
    /// difference in the fixed path (the update would add or remove
    /// it), and two entries without one are none.
    #[test]
    fn mutation_review_a_fixed_value_that_only_one_side_has_is_a_difference() {
        let apps = product("ztna-connector", "applications");
        let with = json!({"name": "a", "spec": [{"fqdn": "a.example.com", "tcp_port": "443"}]});
        let without = json!({"name": "a", "spec": [{"tcp_port": "443"}]});
        assert_eq!(apps.fixed_differences(&with, &without), ["spec.fqdn"]);
        assert_eq!(apps.fixed_differences(&without, &with), ["spec.fqdn"]);
        assert!(apps.fixed_differences(&without, &without).is_empty());
        let no_spec = json!({"name": "a"});
        assert_eq!(apps.fixed_differences(&with, &no_spec), ["spec.fqdn"]);
        assert!(apps.fixed_differences(&no_spec, &no_spec).is_empty());
    }

    /// An application of the browser's catalog keeps only what a
    /// tenant sets on it; every other type keeps its config, and a tag
    /// an application carries is a name of the tags collection.
    #[test]
    fn a_catalog_application_keeps_four_keys_and_the_others_keep_their_config() {
        let apps = exported("browser", "applications");
        let by_name = |name: &str| apps.iter().find(|a| a["name"] == name).unwrap();
        assert_eq!(
            by_name("example-catalog-app"),
            &json!({"name": "example-catalog-app", "type": "catalog",
                    "classification": "Sanctioned", "tags": ["example-app-tag"]})
        );
        assert_eq!(
            keys(by_name("example-desktop-catalog-app")),
            ["classification", "name", "tags", "type"]
        );
        let desktop = by_name("example-desktop-app");
        assert_eq!(desktop["executables"][0]["processName"], "example.exe");
        assert!(desktop.get("description").is_some());
        let custom = by_name("example-custom-app");
        assert!(custom.get("urls").is_some() && custom.get("description").is_some());
        let c = product("browser", "applications");
        for key in [
            "rdsGatewayHostname",
            "bypassRdsGatewayForLocalAddresses",
            "catalog_name",
            "tenant_condition_key",
            "executables",
        ] {
            assert!(c.keep.unwrap().contains(&key), "{key}");
        }
        let named = c.referenced(by_name("example-catalog-app"));
        assert_eq!(named[0].1, "example-app-tag");
        assert!(c.allow.creates && c.allow.changes && c.allow.deletes);
        // A group names a catalog application like any other.
        let groups = exported("browser", "application-groups");
        let catalog = groups.iter().find(|g| g["name"] == "example-catalog-group");
        assert_eq!(
            catalog.unwrap()["applications"],
            json!(["example-catalog-app"])
        );
    }

    /// A group whose applications are all of the catalog is never
    /// written; one with any other application, or with none, is.
    #[test]
    fn a_group_of_only_catalog_applications_is_locked_by_what_it_holds() {
        let groups = product("browser", "application-groups");
        let lock = groups.links.member_lock.unwrap();
        assert_eq!(
            (lock.key, lock.of, lock.field),
            ("applications", "applications", "type")
        );
        assert_eq!(
            lock.open,
            ["custom", "private", "non-web", "localdesktopcustom"]
        );
        let kind = |_: &str, name: &str, field: &str| -> Option<String> {
            assert_eq!(field, "type");
            match name {
                "docs" | "mail" => Some("catalog".to_string()),
                "wiki" => Some("custom".to_string()),
                "notes" => Some("localdesktopcatalog".to_string()),
                _ => None,
            }
        };
        let group = |members: Value| json!({"name": "g", "applications": members});
        assert!(groups.locked_by_members(&group(json!(["docs", "mail"])), &kind));
        assert!(groups.locked_by_members(&group(json!(["docs"])), &kind));
        // Changed by the second review of item 45: a member of the
        // desktop catalog, and one whose type is not known, lock too.
        assert!(groups.locked_by_members(&group(json!(["docs", "unknown"])), &kind));
        assert!(groups.locked_by_members(&group(json!(["notes"])), &kind));
        for open in [json!(["docs", "wiki"]), json!([]), Value::Null] {
            assert!(
                !groups.locked_by_members(&group(open.clone()), &kind),
                "{open}"
            );
        }
        assert!(
            !groups.is_locked(&group(json!(["docs"]))),
            "no field marks it"
        );
        let users = product("browser", "user-groups");
        assert!(!users.locked_by_members(&group(json!(["docs"])), &kind));
        assert!(users.allow.reason.contains("user-group-members"));
        assert!(!users.allow.changes && users.allow.creates);
        let tags = product("browser", "tags");
        assert!(!tags.allow.changes && tags.notes.no_rename.contains("a delete and a create"));
        let hinted: Vec<&str> = TENANT_APIS
            .iter()
            .filter(|a| !a.refusal_hint.is_empty())
            .map(|a| a.name)
            .collect();
        assert_eq!(hinted, ["browser"]);
        assert!(BROWSER
            .refusal_hint
            .contains("Super User and View-Only Administrator"));
    }

    /// The subdomain of an agentless web application is kept as the
    /// listing names it and sent as the request names it.
    #[test]
    fn an_agentless_subdomain_is_kept_and_sent_under_the_request_name() {
        let apps = exported("agentless-access", "applications");
        let web = apps
            .iter()
            .find(|a| a["name"] == "example-web-app")
            .unwrap();
        let domain = &web["webapp_settings"]["access_domains"][0];
        assert_eq!(domain["assigned_subdomain"], "example-assigned-subdomain");
        assert!(domain.get("fqdn_id").is_none() && domain.get("generated_cname").is_none());
        let c = product("agentless-access", "applications");
        let body = c.write_body(&c.sent(web), &|_, _| None).unwrap();
        let sent = &body["webapp_settings"]["access_domains"][0];
        assert_eq!(sent["subdomain"], "example-assigned-subdomain");
        assert!(sent.get("assigned_subdomain").is_none());
        assert_eq!(sent["custom_domain"], "example-custom-domain");
        // An update body goes the same way.
        let update = c.fill_refs(c.sent_for(true, web), &|_, _| None).unwrap();
        assert_eq!(update, body);
        let m = c.links.membership.unwrap();
        assert_eq!((m.by, m.key), ("application-groups", "app_ids"));
        assert!(SAA.unseen, "seen in part only");
    }

    /// The TLS Protect Cloud listings the review found to be lists or
    /// settings objects: what a snapshot keeps of each, without an id
    /// of an account, a workspace, an application, or a person.
    #[test]
    fn the_tls_protect_collections_keep_config_and_no_id() {
        let names: Vec<&str> = TLS_PROTECT.collections.iter().map(|c| c.name).collect();
        assert_eq!(
            names,
            [
                "tags",
                "issuer-policies",
                "tag-values",
                "issuing-templates",
                "request-approval-rules",
                "revocation-approval-rules",
                "auto-renewal",
                "expiration-notifications",
                "updates-config",
            ]
        );
        for c in TLS_PROTECT.collections {
            assert!(c.keep.is_some(), "{}", c.name);
        }
        let policy = &exported("tls-protect", "issuer-policies")[0];
        assert_eq!(policy["shareWithAll"], json!(false));
        for gone in [
            "sharedWithSubTsgIds",
            "sharedWithWorkspaceIds",
            "configurations",
        ] {
            assert!(policy.get(gone).is_none(), "{gone}");
        }
        assert_eq!(
            exported("tls-protect", "tag-values"),
            [
                json!({"value": "example-value", "tag": "example-reserved-tag"}),
                json!({"value": "example-value", "tag": "example-tls-tag"}),
            ]
        );
        let values = product("tls-protect", "tag-values");
        assert_eq!(
            values.key_of(&json!({"value": "v", "tag": "t"})).as_deref(),
            Some("v (t)")
        );
        let template = &exported("tls-protect", "issuing-templates")[0];
        assert_eq!(template["name"], "example-issuing-template");
        assert_eq!(template["product"]["validityPeriod"], "P90D");
        assert_eq!(
            template["recommendedSettings"]["key"]["length"],
            json!(2048)
        );
        for gone in [
            "certificateAuthorityAccountId",
            "certificateAuthorityProductOptionId",
            "consumerTsgIds",
            "consumerWorkspaceIds",
            "driverId",
            "driverIds",
            "keyPairId",
            "locationId",
            "referencingApplicationIds",
            "resourceConsumerTeamIds",
            "resourceConsumerUserIds",
            "status",
            "reason",
            "trackingData",
            "id",
            "companyId",
        ] {
            assert!(template.get(gone).is_none(), "{gone}");
        }
        assert_eq!(
            exported("tls-protect", "request-approval-rules"),
            [
                json!({"name": "example-request-rule", "type": "AT_LEAST", "priority": 1,
                    "atLeast": 1, "autoApproveOnRenew": true, "autoRejectionThreshold": 7})
            ]
        );
        assert_eq!(
            exported("tls-protect", "revocation-approval-rules"),
            [
                json!({"name": "example-revocation-rule", "type": "AT_LEAST", "priority": 1,
                    "atLeast": 1, "autoRejectionThreshold": 7})
            ]
        );
        // A settings object is one item named `settings`.
        assert_eq!(
            exported("tls-protect", "auto-renewal"),
            [
                json!({"name": "settings", "defaultIssuingTemplateId": "example-issuing-template",
                    "renewalActions": {"provision": true, "renew": true},
                    "renewalWindow": {"days": 30}})
            ]
        );
        assert_eq!(
            exported("tls-protect", "expiration-notifications"),
            [
                json!({"name": "settings", "channels": ["EMAIL"], "enabled": true,
                    "fallbackToPKIAdmin": true, "includeCertificateDetails": false,
                    "personas": ["OWNER"]})
            ]
        );
        assert_eq!(
            exported("tls-protect", "updates-config"),
            [json!({"name": "settings",
                    "updateConfigSchedulerPattern": {"type": "DAILY", "time": "02:00"}})]
        );
        for name in ["auto-renewal", "expiration-notifications", "updates-config"] {
            assert_eq!(product("tls-protect", name).paging, Some(Paging::Object));
        }
    }
}

/// Item 28: collections whose objects belong to objects of another
/// collection (the rules of the Prisma SD-WAN policy sets), references
/// into more than one collection, collections read only for names, and
/// second views of a listing.
mod item_28 {
    use super::item_27::{exported, names};
    use super::*;

    fn sdwan(name: &str) -> &'static TenantCollection {
        product("sdwan", name)
    }

    const RULES: [(&str, &str); 5] = [
        ("networkpolicyrules", "networkpolicysets"),
        ("prioritypolicyrules", "prioritypolicysets"),
        ("natpolicyrules", "natpolicysets"),
        ("ngfwsecuritypolicyrules", "ngfwsecuritypolicysets"),
        ("perfmgmtpolicyrules", "perfmgmtpolicysets"),
    ];

    /// What every collection below a parent must declare, for every
    /// API: the parent comes first and is keyed by its name alone, the
    /// parent's name is part of the item's identity and a name of the
    /// parent collection, a snapshot keeps it, no write sends it, and
    /// every path holds the parent's id exactly once.
    #[test]
    fn a_collection_below_a_parent_declares_its_parent_in_every_place() {
        let mut found = Vec::new();
        let mut read_only = Vec::new();
        for api in TENANT_APIS {
            for (at, c) in api.collections.iter().enumerate() {
                let Some(within) = c.within else {
                    for path in [c.list_path, c.create_path, c.update_path, c.delete_path] {
                        let path = path.replace(KIND, "").replace(NAMED, "");
                        assert!(!path.contains('{'), "{}/{}: {path}", api.name, c.name);
                    }
                    continue;
                };
                let written = c.allow.creates || c.allow.changes || c.allow.deletes;
                match written {
                    true => found.push((c.name, within.parent)),
                    false => read_only.push((api.name, c.name, within.parent)),
                }
                let before = &api.collections[..at];
                let parent = before
                    .iter()
                    .find(|p| p.name == within.parent)
                    .unwrap_or_else(|| panic!("{}: its parent is not listed first", c.name));
                assert!(parent.key_also.is_empty() && parent.within.is_none());
                assert!(!parent.list.lookup && parent.links.view_of.is_none());
                assert_eq!(parent.name_key, "name", "{}", c.name);
                // The parent's name is part of what identifies the
                // item: as the name itself (one object per site) or
                // next to it.
                assert!(
                    c.key_also.contains(&within.key) || c.name_key == within.key,
                    "{}",
                    c.name
                );
                assert!(c.names.contains(&(within.key, within.parent)), "{}", c.name);
                assert!(
                    c.keep.is_some_and(|k| k.contains(&within.key)),
                    "{}",
                    c.name
                );
                assert_eq!(c.list_path.matches(PARENT).count(), 1, "{}", c.name);
                assert_eq!(c.list_path.matches('{').count(), 1, "{}", c.name);
                assert!(
                    c.detail.keys.is_empty() && c.request.etag.is_none(),
                    "{}",
                    c.name
                );
                if !written {
                    let paths = [c.create_path, c.update_path, c.delete_path];
                    assert!(paths.iter().all(|p| p.is_empty()), "{}", c.name);
                    assert!(
                        c.sends.is_none() && !c.allow.reason.is_empty(),
                        "{}",
                        c.name
                    );
                    continue;
                }
                // A prompt of a red teaming set is created with the id
                // of its set in the body and at a path without it: the
                // key that holds the set's name is a reference that a
                // create sends and an update does not.
                let in_body = c.refs.iter().any(|r| r.id_key == within.key);
                assert_eq!(in_body, (api.name, c.name) == PARENT_IN_BODY, "{}", c.name);
                let sent = c.sends.unwrap_or_default().contains(&within.key);
                assert_eq!(sent, in_body, "{}", c.name);
                if !c.allow.deletes {
                    // What the server makes with its site is updated.
                    assert!(c.plan.server_made && c.delete_path.is_empty(), "{}", c.name);
                    assert_eq!(c.update_path.matches(PARENT).count(), 1, "{}", c.name);
                    continue;
                }
                if in_body {
                    assert_eq!(c.create_path.matches('{').count(), 0, "{}", c.name);
                    let later = c.body.update_sends.unwrap_or_default();
                    assert!(!later.contains(&within.key), "{}", c.name);
                }
                // A member of a group is only there or not.
                let update = c.allow.changes.then_some(c.update_path);
                for path in [c.delete_path]
                    .into_iter()
                    .chain(update)
                    .chain((!in_body).then_some(c.create_path))
                {
                    assert_eq!(path.matches(PARENT).count(), 1, "{}: {path}", c.name);
                    assert_eq!(path.matches('{').count(), 1, "{}: {path}", c.name);
                }
            }
        }
        let written = |name: &str| found.iter().any(|(n, _)| *n == name);
        assert!(written("custom-prompts"));
        assert!(RULES.iter().all(|(name, _)| written(name)));
        let sites = found.iter().filter(|(_, parent)| *parent == "sites");
        assert_eq!(
            sites.count(),
            21,
            "item 71: the config of a site is written"
        );
        let below = |api: &str| -> Vec<(&str, &str)> {
            let of_api = read_only.iter().filter(|(a, _, _)| *a == api);
            of_api.map(|(_, c, p)| (*c, *p)).collect()
        };
        assert!(below("airs-model-security").is_empty(), "item 72");
        assert!(below("sdwan").is_empty());
        assert!(read_only.is_empty(), "{read_only:?}");
    }

    /// Each file a rule can name is an id key too, is sent below the
    /// prefix of its API, and is found at any depth with its place.
    #[test]
    fn the_files_a_browser_rule_names_are_found_with_their_places() {
        let c = product("browser", "customization-policy");
        let keys: Vec<_> = c
            .request
            .assets
            .iter()
            .map(|a| (a.key, a.path, a.reply))
            .collect();
        let at = |kind: &str| format!("/seb-api/v1/assets/{kind}");
        let want = [
            ("companyLogoId", at("company-logo"), "companyLogoId"),
            ("browserIconId", at("browser-icon"), "browserIconId"),
            (
                "backgroundImageId",
                at("background-image"),
                "backgroundImageId",
            ),
            ("pacFileId", at("pac-file"), "pacFileId"),
            ("webAppIconId", at("web-app-icon"), "webAppIconId"),
            ("shortcutIconId", String::new(), "shortcutIconId"),
            ("contentId", at("eula"), "eulaId"),
        ];
        assert_eq!(keys.len(), want.len());
        for ((key, path, reply), (k, p, r)) in keys.iter().zip(&want) {
            assert_eq!((key, *path, reply), (k, p.as_str(), r));
            assert!(c.links.id_keys.contains(key));
            assert!(path.is_empty() || path.starts_with(BROWSER.prefix));
        }
        for other in BROWSER.collections {
            let policy = other.name.ends_with("-policy");
            assert_eq!(!other.request.assets.is_empty(), policy, "{}", other.name);
        }
        let rule = json!({"name": "r", "controls": {
                "companyLogo": {"companyLogoId": "a"},
                "none": {"companyLogoId": "", "pacFileId": null},
                "webAppForceList": {"webApps": [{"x": 1}, {"webAppIcon": {"webAppIconId": "b"}}]},
                "twice": [{"name": "n", "pacFileId": "d"}, {"name": "n", "pacFileId": "e"}],
                "managedShortcuts": {"shortcuts": [{"name": "s", "shortcutIconId": "c"}]}}});
        let found: Vec<_> = c
            .assets_of(&rule)
            .into_iter()
            .map(|(at, _, id)| (at, id))
            .collect();
        let want = [
            ("controls.companyLogo.companyLogoId", "a"),
            (
                "controls.managedShortcuts.shortcuts[=s].shortcutIconId",
                "c",
            ),
            ("controls.twice[0].pacFileId", "d"),
            ("controls.twice[1].pacFileId", "e"),
            (
                "controls.webAppForceList.webApps[1].webAppIcon.webAppIconId",
                "b",
            ),
        ];
        assert_eq!(found, want.map(|(at, id)| (at.to_string(), id.to_string())));
        assert!(!c.holds_ids(&c.without_assets(&rule)));
        let other = json!({"controls": {"x": {"idpAppsProviderId": "i", "pacFileId": "p"}}});
        assert!(
            c.holds_ids(&c.without_assets(&other)),
            "no file, so it stays an id"
        );
    }

    /// Second review of item 74 (r74b): a member whose name reads like
    /// an index and a member that goes by its index must not share a
    /// place, or one file goes to both and one of the tenant's files
    /// stands for the other.
    #[test]
    fn r74b_two_members_of_a_list_never_share_a_place() {
        let c = product("browser", "customization-policy");
        let app = |name: &str, icon: &str| json!({"displayName": (name), "webAppIcon": {"webAppIconId": (icon)}});
        let list = vec![app("1", "a"), app("dup", "b"), app("dup", "c")];
        let rule = json!({"controls": {"webAppForceList": {"webApps": (list)}}});
        let places: Vec<String> = c.assets_of(&rule).into_iter().map(|(at, ..)| at).collect();
        let distinct: std::collections::BTreeSet<&String> = places.iter().collect();
        assert_eq!(places.len(), 3, "{places:?}");
        assert_eq!(distinct.len(), 3, "two files share a place: {places:?}");
    }

    /// A collection that no tenant showed, in an API that tenants did
    /// answer, is marked so, is never written, and is one of the
    /// Prisma SD-WAN families of item 28.
    #[test]
    fn a_collection_first_written_in_item_71_is_marked() {
        let unseen: Vec<(&str, &str)> = TENANT_APIS
            .iter()
            .flat_map(|a| a.collections.iter().map(move |c| (a, c)))
            .filter(|(_, c)| c.list.unseen)
            .map(|(a, c)| {
                assert!(!a.unseen, "{}: the API is unseen as a whole", a.name);
                assert!(
                    c.allow.changes && c.request.whole_schema && c.sends.is_some(),
                    "{}",
                    c.name
                );
                (a.name, c.name)
            })
            .collect();
        assert_eq!(unseen.len(), 30, "{unseen:?}");
        assert!(unseen.iter().all(|(api, _)| *api == "sdwan"));
        let seen = sdwan("appdefs-custom");
        assert!(!seen.list.unseen && seen.list.only.is_some());
        assert!(seen.holds(&json!({"display_name": "x", "app_type": "custom"})));
        assert!(!seen.holds(&json!({"display_name": "x", "app_type": "system"})));
        assert!(!seen.holds(&json!({"display_name": "x"})));
    }

    /// The one collection whose create names its parent in the body.
    const PARENT_IN_BODY: (&str, &str) = ("airs-red-teaming", "custom-prompts");

    /// A rule is identified by the name of its set and its own name,
    /// so two sets may hold rules of one name, and one set may not.
    #[test]
    fn a_rule_is_keyed_by_its_set_and_its_name() {
        let rules = sdwan("natpolicyrules");
        let rule = |id: &str, set: &str| json!({"id": id, "name": "web", "policyset": set});
        assert_eq!(
            rules.key_of(&rule("1", "Branch")).as_deref(),
            Some("web (Branch)")
        );
        assert_eq!(rules.key_names(), "`name`, and `policyset`");
        assert_eq!(rules.parent_of(&rule("1", "Branch")), Some("Branch"));
        assert_eq!(sdwan("natpolicysets").parent_of(&rule("1", "Branch")), None);
        let two = rules.current(vec![rule("1", "Branch"), rule("2", "Hub")]);
        assert_eq!(two.unwrap().len(), 2);
        let twice = rules.current(vec![rule("1", "Branch"), rule("2", "Branch")]);
        assert_eq!(twice.unwrap_err(), "item 1 has the name of an earlier item");
        let listed = rules.listed(&rule("17", "Branch")).unwrap();
        assert_eq!(
            (listed.name.as_str(), listed.id.as_str()),
            ("web (Branch)", "17")
        );
    }

    /// The snapshot form of each rule fixture: the set by name, every
    /// reference by name, the application by its display name, and
    /// only the ids of devices and directory users left, under keys
    /// that keep the rule in its own tenant.
    #[test]
    fn a_rule_names_its_set_and_everything_it_refers_to() {
        let network = &exported("sdwan", "networkpolicyrules")[0];
        assert_eq!(network["policyset"], "example-networkpolicysets");
        assert_eq!(network["app_def_ids"], json!(["example-appdefs"]));
        assert_eq!(
            network["source_prefixes_id"],
            "example-networkpolicyglobalprefixes"
        );
        assert_eq!(
            network["destination_prefixes_id"],
            "example-networkpolicylocalprefixes"
        );
        assert_eq!(network["network_context_id"], "example-networkcontexts");
        assert_eq!(
            network["best_path_config"]["probe_config_id"],
            "example-probeconfigs"
        );
        assert_eq!(
            network["service_context"]["active_service_label_id"],
            "example-servicelabels"
        );
        assert_eq!(
            network["service_context"]["backup_service_label_id"],
            Value::Null
        );
        assert_eq!(network["order_number"], json!(1024));
        assert!(network.get("id").is_none() && network.get("_etag").is_none());
        let c = sdwan("networkpolicyrules");
        assert!(c.holds_ids(network), "device and user ids stay");
        let mut plain = network.clone();
        for key in ["dest_device_ids", "src_device_ids"] {
            plain
                .as_object_mut()
                .unwrap()
                .insert(key.to_string(), json!([]));
        }
        plain.as_object_mut().unwrap().insert(
            "user_or_group".to_string(),
            json!({"user_ids": [], "user_group_ids": null}),
        );
        assert!(!c.holds_ids(&plain), "an empty list holds no id");

        let priority = &exported("sdwan", "prioritypolicyrules")[0];
        assert_eq!(
            priority["source_prefixes_id"],
            "example-prioritypolicyglobalprefixes"
        );
        assert_eq!(
            priority["destination_prefixes_id"],
            "example-prioritypolicylocalprefixes"
        );
        assert_eq!(priority["priority_number"], json!(1));

        let nat = &exported("sdwan", "natpolicyrules")[0];
        assert_eq!(nat["policyset"], "example-natpolicysets");
        assert_eq!(nat["actions"][0]["nat_pool_id"], "example-natpolicypools");
        assert_eq!(nat["source_zone_id"], "example-natzones");
        assert_eq!(nat["source_prefixes_id"], "example-natglobalprefixes");
        assert_eq!(nat["destination_prefixes_id"], "example-natlocalprefixes");
        assert!(!sdwan("natpolicyrules").holds_ids(nat));

        let security = &exported("sdwan", "ngfwsecuritypolicyrules")[0];
        assert_eq!(
            security["source_zone_ids"],
            json!(["example-securityzones"])
        );
        assert_eq!(
            security["source_prefix_ids"],
            json!(["example-ngfwsecuritypolicyglobalprefixes"])
        );
        assert_eq!(
            security["destination_prefix_ids"],
            json!(["example-ngfwsecuritypolicylocalprefixes"])
        );
        assert_eq!(
            security["security_profile_group_id"],
            "example-securityprofilegroups"
        );

        let perf = &exported("sdwan", "perfmgmtpolicyrules")[0];
        assert_eq!(
            perf["app_filters"]["application_ids"],
            json!(["example-appdefs"])
        );
        assert_eq!(perf["service_label_ids"], json!(["example-servicelabels"]));
        assert_eq!(
            perf["thresholdprofile_id"],
            "example-perfmgmtthresholdprofiles"
        );
        assert_eq!(
            perf["network_context_ids"],
            json!(["example-networkcontexts"])
        );
    }

    /// A write of a rule sends no `policyset`, and puts the target
    /// tenant's ids back, also for a prefix filter that is a local one.
    #[test]
    fn a_rule_write_puts_the_ids_of_the_target_back_and_sends_no_set_name() {
        let c = sdwan("natpolicyrules");
        let rule = &exported("sdwan", "natpolicyrules")[0];
        let known = |to: &str, name: &str| {
            let id = match (to, name) {
                ("natpolicypools", "example-natpolicypools") => "pool-9",
                ("natzones", "example-natzones") => "zone-9",
                ("natglobalprefixes", "example-natglobalprefixes") => "global-9",
                ("natlocalprefixes", "example-natlocalprefixes") => "local-9",
                _ => return None,
            };
            Some((id.to_string(), None))
        };
        let body = c.write_body(&c.sent(rule), &known).unwrap();
        assert!(body.get("policyset").is_none());
        assert_eq!(body["actions"][0]["nat_pool_id"], "pool-9");
        assert_eq!(body["source_zone_id"], "zone-9");
        assert_eq!(body["source_prefixes_id"], "global-9");
        assert_eq!(body["destination_prefixes_id"], "local-9");
        let err = c.write_body(&c.sent(rule), &|_, _| None).unwrap_err();
        assert!(err.contains("whose id in the tenant is not known"), "{err}");
        assert!(!err.contains("example"), "{err}");
        // A name that a global and a local prefix filter both have
        // does not say which one is meant.
        let both = |to: &str, name: &str| match to {
            "natglobalprefixes" | "natlocalprefixes" => Some((format!("{to}-{name}"), None)),
            other => known(other, name),
        };
        let err = c.write_body(&c.sent(rule), &both).unwrap_err();
        assert!(err.contains("more than one of the collections"), "{err}");
    }

    /// A data profile whose name is a number is a name in a snapshot,
    /// told apart from an id no listing had.
    #[test]
    fn rev71_bug_a_data_profile_named_by_digits_stays_a_name() {
        let c = super::super::api("dlp")
            .and_then(|a| a.collection("data-filtering-profiles"))
            .unwrap();
        let name_of =
            |to: &str, id: &str| ((to, id) == ("data-profiles", "7")).then(|| "2024".to_string());
        let mut items = vec![json!({"name": "2024", "data_profile_id": 7})];
        c.localize_with(&mut items, &name_of, &|_, _| false)
            .unwrap();
        assert!(
            !c.holds_ids(&items[0]),
            "the name is taken for an id of the source tenant: {}",
            items[0]
        );
    }

    /// A name that starts like the form that says the collection names
    /// the object it was exported for.
    #[test]
    fn rev71_bug_a_name_that_looks_like_a_told_collection_means_itself() {
        let c = super::super::api("dlp")
            .and_then(|a| a.collection("data-profiles"))
            .unwrap();
        let name_of = |to: &str, id: &str| {
            ((to, id) == ("data-patterns", "1")).then(|| "dictionaries/acme".to_string())
        };
        let mut items = vec![json!({"name": "p", "detection_rules": [{"rule_item": {"id": "1"}}]})];
        c.localize_with(&mut items, &name_of, &|_, _| false)
            .unwrap();
        let known = |to: &str, name: &str| match (to, name) {
            ("data-patterns", "dictionaries/acme") => Some(("901".to_string(), None)),
            ("dictionaries", "acme") => Some(("902".to_string(), None)),
            _ => None,
        };
        let sent = c.fill_refs(items.remove(0), &known).unwrap();
        assert_eq!(sent["detection_rules"][0]["rule_item"]["id"], "901");
    }

    /// In a listing, an id whose name two of the collections of a
    /// reference hold stays an id, and so does an id no listing has.
    #[test]
    fn an_id_whose_name_is_in_two_collections_says_which() {
        let c = sdwan("natpolicyrules");
        let name_of = |from: &str, id: &str| match (from, id) {
            ("natglobalprefixes", "g1") => Some("lan".to_string()),
            ("natlocalprefixes", "l1") => Some("lan".to_string()),
            ("natlocalprefixes", "l2") => Some("dmz".to_string()),
            _ => None,
        };
        let has_name = |from: &str, name: &str| {
            matches!(
                (from, name),
                ("natglobalprefixes", "lan") | ("natlocalprefixes", "lan" | "dmz")
            )
        };
        let mut items = vec![
            json!({"name": "a", "source_prefixes_id": "g1", "destination_prefixes_id": "l1"}),
            json!({"name": "b", "source_prefixes_id": "l2", "destination_prefixes_id": "x9"}),
        ];
        c.localize_with(&mut items, &name_of, &has_name).unwrap();
        // Item 71: the collection in front says which one is meant.
        assert_eq!(items[0]["source_prefixes_id"], "natglobalprefixes/lan");
        assert_eq!(items[0]["destination_prefixes_id"], "natlocalprefixes/lan");
        assert_eq!(items[1]["source_prefixes_id"], "dmz");
        assert_eq!(items[1]["destination_prefixes_id"], "x9");
        let reference = &c.refs[1];
        assert_eq!(
            reference.targets().collect::<Vec<_>>(),
            ["natglobalprefixes", "natlocalprefixes"]
        );
        assert!(reference.names("natlocalprefixes") && !reference.names("natzones"));
    }

    /// Every collection a reference can point into is listed before
    /// the collection that holds the reference, also the second one.
    #[test]
    fn every_collection_a_reference_can_name_is_listed_first() {
        for api in TENANT_APIS {
            for (at, c) in api.collections.iter().enumerate() {
                for reference in c.refs {
                    for to in reference.targets().filter(|to| !to.contains(':')) {
                        let earlier = api.collections[..at].iter().any(|p| p.name == to);
                        assert!(
                            earlier || to == c.name,
                            "{}/{} refers to {to}, which is not listed first",
                            api.name,
                            c.name
                        );
                    }
                }
            }
        }
    }

    /// The application definitions are read for their names alone.
    #[test]
    fn a_lookup_collection_is_never_written_and_has_no_file() {
        let lookups: Vec<(&str, &str)> = TENANT_APIS
            .iter()
            .flat_map(|a| a.collections.iter().map(move |c| (a.name, c)))
            .filter(|(_, c)| c.list.lookup)
            .map(|(api, c)| {
                assert!(
                    !c.allow.creates && !c.allow.changes && !c.allow.deletes,
                    "{}",
                    c.name
                );
                assert!(
                    c.within.is_none() && c.links.view_of.is_none(),
                    "{}",
                    c.name
                );
                assert!(c.refs.is_empty() && c.secret.paths.is_empty(), "{}", c.name);
                (api, c.name)
            })
            .collect();
        assert_eq!(
            lookups,
            [
                ("iot", "filters"),
                ("adns", "categories"),
                ("browser", "users"),
                ("sdwan", "appdefs")
            ]
        );
        let c = sdwan("appdefs");
        assert_eq!(
            (c.list_path, c.name_key),
            ("/sdwan/v2.6/api/appdefs", "display_name")
        );
        assert!(!fixtures::has_file("sdwan", "appdefs"));
        assert!(fixtures::has_file("sdwan", "natpolicyrules"));
    }

    /// The rule order of a set is a second view of the sets listing:
    /// only updated, after the deletes of a plan, and its lists hold
    /// the rules by their keys.
    #[test]
    fn the_rule_order_of_a_set_is_a_view_that_is_only_updated() {
        let views: Vec<(&str, &str)> = crate::sdwan::SDWAN
            .collections
            .iter()
            .filter(|c| c.allow.changes)
            .filter_map(|c| Some((c.name, c.links.view_of?)))
            .collect();
        assert_eq!(
            views,
            [
                ("sites-service-binding", "sites"),
                ("natpolicyset-order", "natpolicysets"),
                ("ngfwsecuritypolicyset-order", "ngfwsecuritypolicysets"),
                ("perfmgmtpolicyset-order", "perfmgmtpolicysets"),
                ("securitypolicyset-order", "securitypolicysets"),
                (
                    "eventcorrelationpolicyset-order",
                    "eventcorrelationpolicysets"
                ),
            ]
        );
        for (name, of) in views.into_iter().skip(1) {
            let (view, viewed) = (sdwan(name), sdwan(of));
            assert_eq!(view.list_path, viewed.list_path, "{name}");
            assert_eq!(view.update_path, viewed.update_path, "{name}");
            assert!(view.create_path.is_empty() && view.delete_path.is_empty());
            assert!(
                !view.allow.creates && view.allow.changes && !view.allow.deletes,
                "{name}"
            );
            // The NAT set refuses the delete of a rule its order names
            // (seen live), so its order is written before the deletes.
            // The security set took such a delete, and the performance
            // set was not seen either way; both keep the late update.
            assert_eq!(
                view.blocks_deletes(),
                name == "natpolicyset-order",
                "{name}"
            );
            // The lists of a view are top-level lists of names, the
            // form `without_listed` takes names out of.
            assert!(view
                .refs
                .iter()
                .all(|r| r.path.is_empty() && r.form == RefForm::Id));
            assert!(
                view.after_deletes() != view.blocks_deletes()
                    && view.request.body_etag == Some("_etag"),
                "{name}"
            );
            assert_eq!(
                (view.name_key, view.id_key),
                (viewed.name_key, viewed.id_key)
            );
            assert!(view.key_also.is_empty() && viewed.key_also.is_empty());
            // The view sends its lists and nothing the set sends.
            let sent = view.sends.unwrap();
            assert!(
                sent.iter().all(|k| k.ends_with("policyrule_order")),
                "{name}"
            );
            assert!(
                sent.iter().all(|k| !viewed.sends.unwrap().contains(k)),
                "{name}"
            );
            assert!(view.refs.iter().all(|r| sent.contains(&r.id_key)), "{name}");
            // A lock of the set locks its order too.
            let locks = |c: &TenantCollection| format!("{:?}", c.locked);
            assert_eq!(locks(view), locks(viewed), "{name}");
        }
        assert_eq!(
            exported("sdwan", "natpolicyset-order"),
            [json!({"name": "example-natpolicysets",
                    "destination_zone_policyrule_order":
                        ["example-natpolicyrules (example-natpolicysets)"],
                    "source_zone_policyrule_order":
                        ["example-natpolicyrules (example-natpolicysets)"]})]
        );
        assert_eq!(
            exported("sdwan", "ngfwsecuritypolicyset-order"),
            [
                json!({"name": "example-ngfwsecuritypolicysets", "defaultrule_policyset": false,
                    "policyrule_order":
                        ["example-ngfwsecuritypolicyrules (example-ngfwsecuritypolicysets)"]})
            ]
        );
        let order = sdwan("perfmgmtpolicyset-order");
        let listed = &exported("sdwan", "perfmgmtpolicyset-order")[0];
        let known = |to: &str, name: &str| {
            let rule = "example-perfmgmtpolicyrules (example-perfmgmtpolicysets)";
            ((to, name) == ("perfmgmtpolicyrules", rule)).then(|| ("r-5".to_string(), None))
        };
        let body = order
            .fill_refs(order.sent_for(true, listed), &known)
            .unwrap();
        assert_eq!(body, json!({"link_health_policyrule_order": ["r-5"]}));
        // The names of an API are those an export knows.
        assert_eq!(
            names("sdwan")("natpolicyrules", "00000000-0000-4000-8000-0000000020c2"),
            Some("example-natpolicyrules (example-natpolicysets)".to_string())
        );
    }

    /// The priority policy set keeps the keys the live listing has
    /// besides the ones every set has; none of them holds an id.
    #[test]
    fn a_priority_policy_set_keeps_its_template_flag_and_its_mappings() {
        let set = &exported("sdwan", "prioritypolicysets")[0];
        for key in [
            "template",
            "default_rule_dscp_mappings",
            "business_priority_names",
            "bandwidth_allocation_schemes",
        ] {
            assert!(set.get(key).is_some(), "{key}");
            assert!(sdwan("prioritypolicysets").sends.unwrap().contains(&key));
        }
    }
}

/// Mutation review of item 72.
mod rev72_mut {
    use super::item_27::{exported, names};
    use super::*;

    fn changed(v: &Value, change: fn(&mut Value)) -> Value {
        let mut v = v.clone();
        change(&mut v);
        v
    }

    /// The id every object gets that a snapshot names, by its
    /// collection and name.
    fn new_id(to: &str, name: &str) -> Option<Known> {
        Some((format!("{to}/{name}"), None))
    }

    /// The rule of the access and data policy as a tenant lists it,
    /// with a reference of every kind.
    fn full_rule() -> Value {
        let person = "00000000-0000-4000-8000-0000000004f1";
        let group = "00000000-0000-4000-8000-000000000401";
        let app = "00000000-0000-4000-8000-000000000404";
        json!({"id": "r", "name": "rule", "type": "Rule", "mode": "active",
                "scope": {
                    "users": {
                        "users": [{"id": person, "name": "P"}],
                        "excludedUsers": [{"id": person, "name": "P"}],
                        "userGroups": [{"id": group, "name": "G"}],
                        "excludedUserGroups": [{"id": group, "name": "G"}]
                    },
                    "deviceGroups": {"deviceGroups": [
                        {"id": "00000000-0000-4000-8000-00000000040c", "name": "D"}]}
                },
                "applications": {
                    "saas": {"specific": {"applicationIds": [{"id": app, "name": "A"}],
                        "urls": ["https://a.example"]}},
                    "private": {"specific": {"applicationIds": [{"id": app, "name": "A"}]}},
                    "nonWeb": {"specific": {"applicationIds": [{"id": app, "name": "A"}]}},
                    "localDesktop": {"specific": {"applicationIds": [{"id": app, "name": "A"}]}},
                    "applicationGroups": {"specific": {"applicationGroupIds": [
                        {"id": "00000000-0000-4000-8000-000000000409", "name": "AG"}]}}
                },
                "dlp": {"profileId": "2001", "profile": {"id": "2001", "name": "x"}},
                "dataControls": {"dlpProfileId": "2001",
                    "dlpProfile": {"id": "2001", "name": "x"}}})
    }

    /// Every object a rule names is a name in the snapshot and the id
    /// of the target tenant in the request, at each of the twelve
    /// places, and the URLs go out as objects.
    #[test]
    fn rev72_mut_every_reference_of_a_browser_rule_becomes_a_name_and_an_id_again() {
        let c = product("browser", "access-and-data-policy");
        let mut items = vec![full_rule()];
        c.localize(&mut items, &names("browser")).unwrap();
        let held = c.canonical_one(items.remove(0));
        let person = json!(["person@example.com"]);
        let group = json!(["example-local-group"]);
        let app = json!(["example-custom-app"]);
        let users = &held["scope"]["users"];
        assert_eq!(users["users"], person);
        assert_eq!(users["excludedUsers"], person);
        assert_eq!(users["userGroups"], group);
        assert_eq!(users["excludedUserGroups"], group);
        assert_eq!(
            held["scope"]["deviceGroups"]["deviceGroups"],
            json!(["example-device-group"])
        );
        for kind in ["saas", "private", "nonWeb", "localDesktop"] {
            let named = &held["applications"][kind]["specific"]["applicationIds"];
            assert_eq!(*named, app, "{kind}");
        }
        assert_eq!(held["dlp"], json!({"profileId": "example-profile"}));
        assert_eq!(
            held["dataControls"],
            json!({"dlpProfileId": "example-profile"})
        );
        let sent = c.fill_refs(c.sent(&held), &new_id).unwrap();
        let person = json!(["users/person@example.com"]);
        let group = json!(["user-groups/example-local-group"]);
        let app = json!(["applications/example-custom-app"]);
        assert_eq!(
            sent,
            json!({"name": "rule", "type": "Rule", "mode": "active",
                    "scope": {
                        "users": {"users": (person.clone()), "excludedUsers": person,
                            "userGroups": (group.clone()), "excludedUserGroups": group},
                        "deviceGroups": {
                            "deviceGroups": ["device-groups/example-device-group"]}
                    },
                    "applications": {
                        "saas": {"specific": {"applicationIds": (app.clone()),
                            "urls": [{"url": "https://a.example"}]}},
                        "private": {"specific": {"applicationIds": (app.clone())}},
                        "nonWeb": {"specific": {"applicationIds": (app.clone())}},
                        "localDesktop": {"specific": {"applicationIds": app}},
                        "applicationGroups": {"specific": {"applicationGroupIds": [
                            "application-groups/example-browser-app-group"]}}
                    },
                    "dlp": {"profileId": "dlp:data-profiles/example-profile"},
                    "dataControls": {
                        "dlpProfileId": "dlp:data-profiles/example-profile"}})
        );
    }

    /// The two controls the API refuses in the form it lists for them
    /// go only when they are off.
    #[test]
    fn rev72_mut_a_control_that_is_off_is_left_out_of_a_rule_request() {
        use crate::browser::policy_request;
        let off = json!({
                "dataControls": {"webpageDataMasking": {"action": "disable"}, "print": 1},
                "controls": {"customHttpHeader": {"mode": "default"}, "eula": 1}});
        assert_eq!(
            changed(&off, policy_request),
            json!({"dataControls": {"print": 1}, "controls": {"eula": 1}})
        );
        let on = json!({
                "dataControls": {"webpageDataMasking": {"action": "mask"}},
                "controls": {"customHttpHeader": {"mode": "enabled"}}});
        assert_eq!(changed(&on, policy_request), on);
    }

    /// The vendor's application counts as changed when it has a tag, or
    /// a classification other than the one it comes with, and an
    /// application of the tenant never does.
    #[test]
    fn rev72_mut_a_catalog_application_is_changed_by_a_tag_or_a_classification() {
        use crate::browser::is_changed_catalog;
        let app = |kind: &str, tags: Value, class: Value| json!({"type": kind, "tags": tags, "classification": class});
        let none = || json!([]);
        let tag = || json!([{"id": "t"}]);
        for kind in ["catalog", "localdesktopcatalog"] {
            assert!(is_changed_catalog(&app(kind, tag(), json!("Unclassified"))));
            assert!(is_changed_catalog(&app(kind, none(), json!("Sanctioned"))));
            assert!(!is_changed_catalog(&app(
                kind,
                none(),
                json!("Unclassified")
            )));
            assert!(!is_changed_catalog(&app(kind, none(), Value::Null)));
        }
        assert!(!is_changed_catalog(&app(
            "custom",
            tag(),
            json!("Sanctioned")
        )));
    }

    /// A snapshot holds no `null` of an application and not the URL the
    /// server makes for a non-web one; a request has the URLs as
    /// objects, one that is an object stays, and the tags are `tagIDs`.
    #[test]
    fn rev72_mut_an_application_loses_its_nulls_and_gets_the_request_form() {
        use crate::browser::{application_listed, application_request};
        assert_eq!(
            changed(
                &json!({"type": "non-web", "urls": ["u"], "category": null, "port": 1}),
                application_listed
            ),
            json!({"type": "non-web", "port": 1})
        );
        let custom = json!({"type": "custom", "urls": ["u"]});
        assert_eq!(changed(&custom, application_listed), custom);
        assert_eq!(
            changed(
                &json!({"urls": ["u", {"url": "v", "strict_mode": true}], "tags": ["t"]}),
                application_request
            ),
            json!({"urls": [{"url": "u"}, {"url": "v", "strict_mode": true}],
                    "tagIDs": ["t"]})
        );
    }

    /// The order of a policy names the section a rule is in, in each of
    /// the four policies, and goes back with the ids.
    #[test]
    fn rev72_mut_the_section_of_a_rule_is_a_reference_of_every_policy_order() {
        for policy in [
            "sign-in-policy",
            "security-policy",
            "access-and-data-policy",
            "customization-policy",
        ] {
            let name = format!("{policy}-order");
            let c = product("browser", &name);
            let mut items = crate::browser::policy_order(vec![
                json!({"id": "s", "type": "Section"}),
                json!({"id": "r", "type": "Rule", "section": {"id": "s", "name": "x"}}),
            ])
            .unwrap();
            let known = |to: &str, id: &str| (to == policy).then(|| format!("name of {id}"));
            c.localize(&mut items, &known).unwrap();
            assert_eq!(
                items[0]["positions"],
                json!([{"type": "Section", "id": "name of s"},
                        {"type": "Rule", "id": "name of r", "sectionId": "name of s"}]),
                "{policy}"
            );
            assert_eq!(
                (c.list.reuse, c.after_deletes(), c.request.update_at),
                (Some(policy), true, At::Path),
                "{policy}"
            );
        }
        assert_eq!(
            product("browser", "catalog-applications").list.reuse,
            Some("applications")
        );
    }

    /// The body that takes a user out of a group.
    #[test]
    fn rev72_mut_a_member_is_removed_by_its_id() {
        assert_eq!(
            crate::browser::member_removed("u1"),
            json!({"users": [{"userId": "u1", "action": "remove"}]})
        );
    }

    /// Which collections an older snapshot holds in part, because their
    /// objects have more in them since item 72.
    #[test]
    fn rev72_mut_the_collections_older_snapshots_hold_in_part_are_marked() {
        let marked: Vec<String> = TENANT_APIS
            .iter()
            .flat_map(|a| a.collections.iter().map(move |c| (a, c)))
            .filter(|(_, c)| c.notes.whole_since == WHOLE_72)
            .map(|(a, c)| format!("{}/{}", a.name, c.name))
            .collect();
        assert_eq!(
            marked,
            [
                "airs/profiles",
                "dlp/document-types",
                "iot/custom-attributes",
                "adns/security-policy-rules",
                "airs-red-teaming/adapters",
                "airs-red-teaming/targets",
                "browser/applications",
                "browser/cloud-storage",
                "browser/sign-in-policy",
                "browser/security-policy",
                "browser/access-and-data-policy",
                "browser/customization-policy",
                "tls-protect/tag-values",
            ]
        );
    }

    /// The segment of a path by the type in the body, or by the type at
    /// the end of the key, also of a numbered copy.
    #[test]
    fn rev72_mut_the_kind_of_a_numbered_copy_is_read_from_its_key() {
        let kind = crate::browser::POLICY_KIND;
        assert_eq!(kind.segment(None, "a (Rule)"), Some("rules"));
        assert_eq!(kind.segment(None, "a (Section) (copy 2)"), Some("sections"));
        assert_eq!(kind.segment(None, "a (Rule) b"), None);
        let section = json!({"type": "Section"});
        assert_eq!(kind.segment(Some(&section), "a (Rule)"), Some("sections"));
    }

    /// What clears a description: a blank for a folder, and no key for
    /// a label. Any other text goes as it is.
    #[test]
    fn rev72_mut_an_empty_description_has_its_own_request_form() {
        let known = |_: &str, _: &str| None;
        let sent = |name: &str, text: &str| {
            let c = product("setup", name);
            c.fill_refs(json!({"name": "n", "description": text}), &known)
                .unwrap()
        };
        assert_eq!(
            sent("folders", ""),
            json!({"name": "n", "description": " "})
        );
        assert_eq!(sent("labels", ""), json!({"name": "n"}));
        for name in ["folders", "labels"] {
            assert_eq!(sent(name, "d"), json!({"name": "n", "description": "d"}));
        }
    }

    /// An AI Security profile holds the names of its DLP profiles and
    /// nothing of what the server fills in, and a request has the empty
    /// list the server wants.
    #[test]
    fn rev72_mut_an_airs_profile_names_its_dlp_profiles_alone() {
        let c = product("airs", "profiles");
        let leak = |member: Value| {
            json!([{"model-configuration": {"data-protection": {
                    "data-leak-detection": {"action": "block", "member": [member]}}}}])
        };
        let mut items = vec![json!({"profile_name": "p", "revision": 1, "policy": {
                "ai-security-profiles":
                    (leak(json!({"text": "one", "id": "7", "version": "2"}))),
                "dlp-data-profiles": [{"name": "one", "uuid": "7"}]}})];
        c.localize(&mut items, &|_, _| None).unwrap();
        let held = c.canonical_one(items.remove(0));
        assert_eq!(
            held["policy"],
            json!({"ai-security-profiles": (leak(json!({"text": "one"})))})
        );
        let sent = c.fill_refs(held.clone(), &|_, _| None).unwrap();
        assert_eq!(sent["policy"]["dlp-data-profiles"], json!([]));
        let (path, target) = c.links.needs[0];
        assert_eq!(target, "dlp:data-profiles");
        assert_eq!(texts_at(&held, path), ["one"]);
    }

    /// The name of the training file is taken from the metadata of a
    /// listing, and the files a create needs follow the technique.
    #[test]
    fn rev72_mut_a_document_type_says_which_files_it_is_made_from() {
        let c = product("dlp", "document-types");
        let mut items = vec![json!({"id": "1", "name": "d", "type": "custom",
                "metadata": {"original_file_name": "a.pdf", "size": 1}})];
        c.localize(&mut items, &|_, _| None).unwrap();
        assert_eq!(
            c.canonical_one(items.remove(0)),
            json!({"name": "d", "type": "custom", "original_file_name": "a.pdf"})
        );
        let parts = c.request.upload.unwrap().training.unwrap();
        let of = |t: &str| parts(&json!({"detection_technique": t}));
        assert_eq!(of("document_fingerprint"), ["file"]);
        assert_eq!(of("trainable_classifier"), ["positive", "negative"]);
        // The planner asks no text of such an upload.
        assert_eq!(c.upload_text(&json!({"name": "d"})), Ok(None));
    }

    /// A custom attribute names its saved filters, and nothing the
    /// server gives a rule stays.
    #[test]
    fn rev72_mut_a_custom_attribute_names_its_filters_and_is_sent_under_another_key() {
        let held = exported("iot", "custom-attributes");
        assert_eq!(
            held[0]["ruleOrders"],
            json!([{"customAttributeValue": "example-value", "filterId": "example-filter"}])
        );
        let c = product("iot", "custom-attributes");
        let sent = c.fill_refs(held[0].clone(), &new_id).unwrap();
        assert!(sent.get("ruleOrders").is_none(), "{sent:?}");
        assert_eq!(
            sent["valueFilterMapping"],
            json!([{"customAttributeValue": "example-value",
                    "filterId": "filters/example-filter"}])
        );
        assert_eq!(c.request.delete_at, At::IdInQuery("customAttributeId"));
        assert!(c.uses_id());
        // An update or a delete that names the object by its id in the
        // body or the query needs that id, also on its own.
        let body = TenantCollection {
            allow: Verbs {
                changes: true,
                deletes: false,
                ..PLAIN.allow
            },
            request: RequestSpec {
                update_at: At::Body(&[("id", Part::Id)]),
                ..PLAIN.request
            },
            ..PLAIN
        };
        assert!(body.uses_id());
        let query = TenantCollection {
            allow: Verbs {
                changes: false,
                deletes: true,
                ..PLAIN.allow
            },
            request: RequestSpec {
                delete_at: At::IdInQuery("id"),
                ..PLAIN.request
            },
            ..PLAIN
        };
        assert!(query.uses_id());
    }

    /// The groups of a DNS rule condition are the texts a request takes.
    #[test]
    fn rev72_mut_the_groups_of_a_dns_rule_are_texts() {
        let held = exported("adns", "security-policy-rules");
        assert_eq!(
            held[0]["rule"]["conditions"],
            json!([{"type": "usergroup", "values": ["example-value"]}])
        );
    }

    /// The keys that differ between a create and an update, or that the
    /// request wants besides the object.
    #[test]
    fn rev72_mut_the_request_forms_of_the_new_writes_are_pinned() {
        let connectors = product("ztna-connector", "connectors");
        let v = json!({"name": "n", "description": "d", "group": "g"});
        assert_eq!(connectors.sent_for(false, &v), v);
        assert_eq!(connectors.sent_for(true, &v), json!({"description": "d"}));
        let storage = product("browser", "cloud-storage");
        let v = json!({"displayName": "n", "type": "google", "google": {}});
        assert_eq!(storage.sent_for(false, &v), v);
        assert_eq!(storage.sent_for(true, &v), json!({"google": {}}));
        let adapters = product("airs-red-teaming", "adapters");
        let sent = adapters
            .fill_refs(json!({"name": "a"}), &|_, _| None)
            .unwrap();
        assert_eq!(sent, json!({"name": "a", "prompt": "Hello"}));
        let targets = product("airs-red-teaming", "targets");
        assert_eq!(targets.request.write_query, [("validate", "false")]);
        assert_eq!(targets.links.id_keys, ["network_broker_channel_uuid"]);
        let sets = product("airs-red-teaming", "custom-prompt-sets");
        assert_eq!(sets.names, [("property_names", "property-names")]);
        let apps = product("browser", "applications");
        assert_eq!(apps.body.update_fixed, ["type"]);
        let subnets = product("adns", "connection-source-subnets");
        assert_eq!(subnets.request.create_reply, Reply::Under("item"));
        let segments = product("iot", "network-segments");
        assert_eq!(segments.body.carried, ["firewallsList"]);
        assert_eq!(
            segments.request.update_at,
            At::Body(&[("segmentId", Part::Id)])
        );
        let verb = |api: &str, name: &str| product(api, name).request.update_verb;
        assert_eq!(verb("tls-protect", "issuer-policies"), Verb::Patch);
        assert_eq!(verb("tls-protect", "updates-config"), Verb::Patch);
        assert_eq!(verb("tls-protect", "auto-renewal"), Verb::Put);
        assert_eq!(
            product("tls-protect", "tags").request.delete_at,
            At::NameInPath
        );
    }

    /// The credentials of a target are secret fields, and the command
    /// line that repeats them is no part of a snapshot.
    #[test]
    fn rev72_mut_the_credentials_of_a_red_teaming_target_are_hidden() {
        let c = product("airs-red-teaming", "targets");
        let text = "example-secret-value";
        let held = c.canonical_one(json!({"name": "t",
                "auth_config": {"token": text},
                "adapter_variable_overrides": [{"key": "k", "value": text}],
                "connection_params": {"request_headers": {"X-Api-Key": text},
                    "target_connection_config": {"password": text},
                    "curl": text, "audio_curl": text, "response_key": "a"}}));
        let whole = held.to_string();
        assert!(!whole.contains(text), "{whole}");
        let params = held["connection_params"].as_object().unwrap();
        assert!(!params.contains_key("curl") && !params.contains_key("audio_curl"));
    }

    /// The secret of a storage integration is asked for although no
    /// answer holds it, and one the server echoes is not replaced
    /// before it is seen as a secret.
    #[test]
    fn rev72_mut_a_secret_no_answer_holds_gets_the_placeholder() {
        let c = product("browser", "cloud-storage");
        let hidden = crate::snapshot::SECRET_PLACEHOLDER;
        let mut items = vec![
            json!({"displayName": "m", "microsoft": {"clientId": "c"}}),
            json!({"displayName": "g", "google": {"serviceAccountKey": "echoed"}}),
        ];
        c.localize(&mut items, &|_, _| None).unwrap();
        assert_eq!(
            items,
            [
                json!({"displayName": "m",
                        "microsoft": {"clientId": "c", "clientSecret": hidden}}),
                json!({"displayName": "g", "google": {"serviceAccountKey": "echoed"}}),
            ]
        );
    }

    /// Two objects of one name get numbers by their content, whatever
    /// the order of the listing, and the number is in the key, in the
    /// snapshot, and in no request.
    #[test]
    fn rev72_mut_two_objects_of_one_name_are_numbered_by_content() {
        let groups = product("browser", "application-groups");
        let a = json!({"id": "2", "name": "n", "description": "a"});
        let b = json!({"id": "1", "name": "n", "description": "b"});
        let c = json!({"id": "3", "name": "n", "description": "c"});
        let numbers = |mut raw: Vec<Value>| -> Vec<(String, Option<u64>)> {
            groups.number_copies(&mut raw);
            let mut found: Vec<_> = raw
                .iter()
                .map(|v| {
                    let text = v["description"].as_str().unwrap().to_string();
                    (text, v.get(COPY).and_then(Value::as_u64))
                })
                .collect();
            found.sort();
            found
        };
        let wanted = [
            ("a".to_string(), None),
            ("b".to_string(), Some(2)),
            ("c".to_string(), Some(3)),
        ];
        assert_eq!(numbers(vec![a.clone(), b.clone(), c.clone()]), wanted);
        assert_eq!(numbers(vec![c, b.clone(), a]), wanted);
        let mut second = b;
        second
            .as_object_mut()
            .unwrap()
            .insert(COPY.to_string(), json!(2));
        assert_eq!(groups.key_of(&second).as_deref(), Some("n (copy 2)"));
        let held = groups.canonical_one(second);
        assert_eq!(held[COPY], json!(2));
        assert!(groups.sent(&held).get(COPY).is_none());
        // Also where a request holds the whole object.
        let whole = TenantCollection {
            sends: None,
            ..PLAIN
        };
        assert_eq!(
            whole.sent(&json!({"name": "n", "copy": 2})),
            json!({"name": "n"})
        );
    }

    /// The vendor's object keeps the plain name, so the one of the
    /// tenant is the copy, equal copies of a collection that may list
    /// an object twice are one, and a listing of revisions or of a
    /// lookup collection is left alone.
    #[test]
    fn rev72_mut_shipped_equal_and_listed_only_objects_get_no_number() {
        let copies = |c: &TenantCollection, mut raw: Vec<Value>| -> Vec<Option<u64>> {
            c.number_copies(&mut raw);
            raw.iter()
                .map(|v| v.get(COPY).and_then(Value::as_u64))
                .collect()
        };
        let patterns = product("dlp", "data-patterns");
        let shipped = json!({"id": "1", "name": "n", "type": "predefined"});
        let own = json!({"id": "2", "name": "n", "type": "custom"});
        assert_eq!(copies(patterns, vec![own, shipped]), [Some(2), None]);
        let apps = product("browser", "catalog-applications");
        let app = |id: &str, class: &str| json!({"id": id, "name": "n", "type": "catalog", "classification": class});
        assert!(apps.identity.same_name_twice);
        assert_eq!(
            copies(apps, vec![app("1", "a"), app("2", "a"), app("3", "b")]),
            [None, None, Some(2)]
        );
        let users = product("browser", "users");
        let user = |id: &str| json!({"id": id, "email": "e"});
        assert_eq!(copies(users, vec![user("1"), user("2")]), [None, None]);
        let profiles = product("airs", "profiles");
        let revision = |n: u64| json!({"profile_id": "x", "profile_name": "p", "revision": n});
        assert_eq!(
            copies(profiles, vec![revision(1), revision(2)]),
            [None, None]
        );
    }

    /// A key that a snapshot holds a name under is found in a raw item
    /// under the id, and one that is flattened under its field.
    #[test]
    fn rev72_mut_the_key_of_a_raw_item_reads_the_id_and_the_flattened_field() {
        let values = product("tls-protect", "tag-values");
        assert_eq!(
            values
                .key_of(&json!({"value": "v", "tagId": "t1"}))
                .as_deref(),
            Some("v (t1)")
        );
        assert_eq!(
            values
                .key_of(&json!({"value": "v", "tag": "name", "tagId": "t1"}))
                .as_deref(),
            Some("v (name)")
        );
        let flat = TenantCollection {
            key_also: &["kind"],
            content: Content {
                flatten: &[("kind", "code")],
                ..PLAIN.content
            },
            ..PLAIN
        };
        assert_eq!(
            flat.key_of(&json!({"name": "n", "kind": {"code": "x", "name": "X"}}))
                .as_deref(),
            Some("n (x)")
        );
    }

    /// A URL with a credential is kept in the plain form next to the
    /// other secrets, and a side that compares none hands it out as the
    /// placeholder; another URL stays as it is.
    #[test]
    fn rev72_mut_a_url_with_a_credential_is_kept_like_a_secret() {
        let c = product("browser", "applications");
        let url = "https://svc:hunter2@intranet.example.com/";
        let app = json!({"name": "a", "type": "custom", "urls": [url, "https://b.example"]});
        let held = c.canonical_one_keeping(app, true);
        assert_eq!(
            held["urls"],
            json!([(crate::snapshot::plain(url)), "https://b.example"])
        );
        assert_eq!(
            c.without_secrets(held)["urls"],
            json!([(crate::snapshot::SECRET_PLACEHOLDER), "https://b.example"])
        );
    }

    /// The id of an Enterprise DLP profile is a short number, so one no
    /// listing resolved is told from a name by the target alone.
    #[test]
    fn rev72_mut_a_short_number_is_an_unresolved_id_only_for_another_api() {
        let c = product("browser", "access-and-data-policy");
        let rule = json!({"dlp": {"profileId": "2001"},
                "dataControls": {"dlpProfileId": "a-name"},
                "scope": {"users": {"userGroups": ["2002"]}}});
        assert_eq!(c.unresolved_ids(&rule), ["2001"]);
    }
}
