use super::*;
use crate::json::json;

type Own = Vec<BTreeMap<&'static str, Vec<Value>>>;

/// Folders by name and converted parent, parents first.
fn folders(pairs: &[(&str, Option<&str>)]) -> Vec<Container<'static>> {
    pairs
        .iter()
        .map(|(folder, parent)| Container {
            element: None,
            description: None,
            from: format!("device group {folder}"),
            folder: folder.to_string(),
            below: None,
            parent: parent.map(str::to_string),
        })
        .collect()
}

fn own_of(files: &[&[(&'static str, Vec<Value>)]]) -> Own {
    files
        .iter()
        .map(|folder| folder.iter().cloned().collect())
        .collect()
}

fn names(own: &Own, at: usize, collection: &str) -> Vec<String> {
    own[at]
        .get(collection)
        .into_iter()
        .flatten()
        .map(|v| v["name"].as_str().unwrap_or_default().to_string())
        .collect()
}

fn ethernet(name: &str, folder: &str, comment: &str) -> Value {
    json!({"name": name, "folder": folder, "comment": comment, "layer3": {}})
}

/// A subinterface whose tag is the number behind the dot of its name.
/// (The reviewer's helper gave every unit the tag 7; since the review
/// the name is built from the tag, so a unit `.8` with tag 7 would be
/// named `.7`.)
fn sub(name: &str, folder: &str, parent: &str) -> Value {
    let tag: u32 = name
        .rsplit('.')
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap();
    json!({"name": name, "folder": folder, "parent_interface": parent, "tag": tag})
}

fn zone(name: &str, folder: &str, members: &[&str]) -> Value {
    let members: Vec<Value> = members.iter().map(|m| Value::from(*m)).collect();
    json!({"name": name, "folder": folder, "network": {"layer3": members}})
}

/// An interface that a folder above also defines gets the variable
/// name it has there, without a line: the two are one name in the
/// tenant, and a number behind it would make them two ports of one
/// PAN-OS name.
#[test]
fn an_interface_a_folder_above_defines_keeps_the_name_it_has_there() {
    let containers = folders(&[("Top", None), ("Low", Some("Top"))]);
    let mut own = own_of(&[
        &[(
            "ethernet-interfaces",
            vec![ethernet("ethernet1/1", "Top", "top")],
        )],
        &[
            (
                "ethernet-interfaces",
                vec![ethernet("ethernet1/1", "Low", "low")],
            ),
            ("zones", vec![zone("z", "Low", &["ethernet1/1"])]),
        ],
    ]);
    let mut report = Report::default();
    rename_interfaces(&containers, &mut own, &mut report);
    assert_eq!(names(&own, 0, "ethernet-interfaces"), ["$ethernet1_1"]);
    assert_eq!(names(&own, 1, "ethernet-interfaces"), ["$ethernet1_1"]);
    assert_eq!(
        own[1]["zones"][0]["network"]["layer3"],
        json!(["$ethernet1_1"])
    );
    assert!(report.notes.is_empty(), "{:?}", report.notes);
}

/// A `default_value` an item already has is kept, and an interface
/// that already has a variable name is left as it is: no second `$`,
/// no `default_value` made of the variable name.
#[test]
fn a_default_value_and_a_variable_name_that_are_there_are_kept() {
    let containers = folders(&[("F", None)]);
    let mut held = ethernet("ethernet1/3", "F", "c");
    if let Value::Object(m) = &mut held {
        m.insert("default_value".into(), "ethernet1/13".into());
    }
    let mut own = own_of(&[&[
        (
            "ethernet-interfaces",
            vec![held, ethernet("$uplink", "F", "named")],
        ),
        (
            "layer3-subinterfaces",
            vec![sub("$uplink.7", "F", "$uplink")],
        ),
    ]]);
    let mut report = Report::default();
    rename_interfaces(&containers, &mut own, &mut report);
    let interfaces = &own[0]["ethernet-interfaces"];
    assert_eq!(interfaces[0]["name"], json!("$ethernet1_3"));
    assert_eq!(interfaces[0]["default_value"], json!("ethernet1/13"));
    assert_eq!(interfaces[1]["name"], json!("$uplink"));
    assert!(interfaces[1].get("default_value").is_none());
    let unit = &own[0]["layer3-subinterfaces"][0];
    assert_eq!(unit["name"], json!("$uplink.7"));
    assert_eq!(unit["parent_interface"], json!("$uplink"));
}

/// Seen live: a subinterface must be named `<variable name of the
/// parent>.<tag>`. When the parent got a number behind its name,
/// because another interface has the plain one, the subinterface is
/// named after the name the parent really has; and below a parent that
/// a folder above defines, after the name it has there.
#[test]
fn a_subinterface_is_named_after_the_name_its_parent_really_got() {
    let containers = folders(&[("Top", None), ("Low", Some("Top"))]);
    let mut own = own_of(&[
        &[
            (
                "ethernet-interfaces",
                vec![
                    ethernet("ethernet1/1", "Top", "slash"),
                    ethernet("ethernet1_1", "Top", "underscore"),
                ],
            ),
            (
                "layer3-subinterfaces",
                vec![sub("ethernet1_1.7", "Top", "ethernet1_1")],
            ),
        ],
        &[(
            "layer3-subinterfaces",
            vec![sub("ethernet1_1.8", "Low", "ethernet1_1")],
        )],
    ]);
    let mut report = Report::default();
    rename_interfaces(&containers, &mut own, &mut report);
    assert_eq!(
        names(&own, 0, "ethernet-interfaces"),
        ["$ethernet1_1", "$ethernet1_1-2"]
    );
    let unit = &own[0]["layer3-subinterfaces"][0];
    assert_eq!(unit["name"], json!("$ethernet1_1-2.7"));
    assert_eq!(unit["parent_interface"], json!("$ethernet1_1-2"));
    let below = &own[1]["layer3-subinterfaces"][0];
    assert_eq!(below["name"], json!("$ethernet1_1-2.8"));
    assert_eq!(below["parent_interface"], json!("$ethernet1_1-2"));
    assert_eq!(report.notes.len(), 1, "{:?}", report.notes);
}

/// An object goes to the topmost folders below that define what it
/// lacks, and to no folder below one of those: a folder further down
/// lists the copy of the folder above it.
#[test]
fn a_dependent_goes_to_the_topmost_folders_that_define_what_it_names_only() {
    let containers = folders(&[
        ("P", None),
        ("A", Some("P")),
        ("A1", Some("A")),
        ("B", Some("P")),
    ]);
    let mut own = own_of(&[
        &[(
            "layer3-subinterfaces",
            vec![sub("ethernet1/1.7", "P", "ethernet1/1")],
        )],
        &[(
            "ethernet-interfaces",
            vec![ethernet("ethernet1/1", "A", "a")],
        )],
        &[("addresses", vec![json!({"name": "x", "folder": "A1"})])],
        &[(
            "ethernet-interfaces",
            vec![ethernet("ethernet1/1", "B", "b")],
        )],
    ]);
    let mut report = Report::default();
    place_dependents(&containers, &mut own, &mut report);
    assert!(names(&own, 0, "layer3-subinterfaces").is_empty());
    assert_eq!(names(&own, 1, "layer3-subinterfaces"), ["ethernet1/1.7"]);
    assert!(names(&own, 2, "layer3-subinterfaces").is_empty());
    assert_eq!(names(&own, 3, "layer3-subinterfaces"), ["ethernet1/1.7"]);
    assert_eq!(own[1]["layer3-subinterfaces"][0]["folder"], json!("A"));
    assert_eq!(own[3]["layer3-subinterfaces"][0]["folder"], json!("B"));
    assert_eq!(report.placed.len(), 1, "{:?}", report.placed);
    assert!(
        report.placed[0].ends_with("(`A`, `B`)"),
        "{:?}",
        report.placed
    );
    assert!(report.not_converted.is_empty());
}

/// What names a moved object follows it, round after round: an IKE
/// gateway goes where its interface is, and the IPsec tunnel that names
/// the gateway goes after it; a logical router goes where the
/// interface of its `vrf` is, and the router whose static route names
/// it goes after it.
#[test]
fn a_tunnel_follows_its_gateway_and_a_logical_router_the_router_it_names() {
    let containers = folders(&[("P", None), ("A", Some("P")), ("B", Some("P"))]);
    let gateway = json!({"name": "gw", "folder": "P",
            "local_address": {"interface": "ethernet1/1"}});
    let tunnel = json!({"name": "vpn", "folder": "P",
            "auto_key": {"ike_gateway": [{"name": "gw"}]}});
    let edge = json!({"name": "edge", "folder": "P",
            "vrf": [{"name": "default", "interface": ["ethernet1/1"]}]});
    let hub = json!({"name": "hub", "folder": "P", "vrf": [{"name": "default",
            "routing_table": {"ip": {"static_route": [
                {"name": "r", "destination": "10.0.0.0/8", "nexthop": {"next_lr": "edge"}}]}}}]});
    let mut own = own_of(&[
        &[
            ("ike-gateways", vec![gateway]),
            ("ipsec-tunnels", vec![tunnel]),
            ("logical-routers", vec![edge, hub]),
        ],
        &[(
            "ethernet-interfaces",
            vec![ethernet("ethernet1/1", "A", "a")],
        )],
        &[(
            "ethernet-interfaces",
            vec![ethernet("ethernet1/1", "B", "b")],
        )],
    ]);
    let mut report = Report::default();
    place_dependents(&containers, &mut own, &mut report);
    for collection in ["ike-gateways", "ipsec-tunnels", "logical-routers"] {
        assert!(names(&own, 0, collection).is_empty(), "{collection}");
    }
    for at in [1, 2] {
        assert_eq!(names(&own, at, "ike-gateways"), ["gw"]);
        assert_eq!(names(&own, at, "ipsec-tunnels"), ["vpn"]);
        assert_eq!(names(&own, at, "logical-routers"), ["edge", "hub"]);
    }
    assert!(
        report.not_converted.is_empty(),
        "{:?}",
        report.not_converted
    );
    assert_eq!(report.placed.len(), 1, "{:?}", report.placed);
    assert!(report.placed[0].starts_with("4 object(s) of folder `P`"));
}

/// A layer 2 subinterface cannot exist without its parent either
/// (spec only): with no folder that defines the parent it is not
/// converted, and a line says so.
#[test]
fn a_layer_2_subinterface_without_a_parent_is_not_converted() {
    let containers = folders(&[("P", None)]);
    let mut own = own_of(&[&[(
        "layer2-subinterfaces",
        vec![json!({"name": "ethernet1/9.5", "folder": "P",
                "parent_interface": "ethernet1/9", "vlan_tag": "5"})],
    )]]);
    let mut report = Report::default();
    place_dependents(&containers, &mut own, &mut report);
    assert!(names(&own, 0, "layer2-subinterfaces").is_empty());
    assert_eq!(report.not_converted.len(), 1);
    assert!(
        report.not_converted[0]
            .starts_with("layer2-subinterfaces `ethernet1/9.5` of folder `P`: its"),
        "{:?}",
        report.not_converted
    );
}

/// The object a folder below defines under the same name is that
/// folder's own and wins over the copy that comes down.
#[test]
fn a_folders_own_object_wins_over_a_dependent_that_comes_down() {
    let containers = folders(&[("P", None), ("A", Some("P"))]);
    let mut own = own_of(&[
        &[("zones", vec![zone("inside", "P", &["ethernet1/1"])])],
        &[
            (
                "ethernet-interfaces",
                vec![ethernet("ethernet1/1", "A", "a")],
            ),
            (
                "zones",
                vec![zone("inside", "A", &["ethernet1/1", "ethernet1/2"])],
            ),
        ],
    ]);
    let mut report = Report::default();
    place_dependents(&containers, &mut own, &mut report);
    assert!(names(&own, 0, "zones").is_empty());
    assert_eq!(
        own[1]["zones"],
        [zone("inside", "A", &["ethernet1/1", "ethernet1/2"])]
    );
}

/// An object that names two interfaces which no single folder below
/// defines together stays where it is, with a line: a copy in a folder
/// that defines only one of them would be refused there as well.
#[test]
fn a_dependent_whose_names_no_single_folder_defines_stays_with_a_line() {
    let containers = folders(&[("P", None), ("A", Some("P")), ("B", Some("P"))]);
    let mut own = own_of(&[
        &[(
            "zones",
            vec![zone("both", "P", &["ethernet1/1", "ethernet1/2"])],
        )],
        &[(
            "ethernet-interfaces",
            vec![ethernet("ethernet1/1", "A", "a")],
        )],
        &[(
            "ethernet-interfaces",
            vec![ethernet("ethernet1/2", "B", "b")],
        )],
    ]);
    let mut report = Report::default();
    place_dependents(&containers, &mut own, &mut report);
    assert_eq!(names(&own, 0, "zones"), ["both"]);
    assert!(names(&own, 1, "zones").is_empty());
    assert!(names(&own, 2, "zones").is_empty());
    assert!(report.placed.is_empty(), "{:?}", report.placed);
    assert_eq!(
        report.not_converted,
        [
            "zones `both` of folder `P` names `ethernet1/1`, `ethernet1/2`, which only \
              folders below it define, and no single folder below defines all of them; it stays \
              in `P`, where the tenant will refuse it"
        ]
    );
}

fn dns_profile(domains: Value) -> Own {
    own_of(&[&[(
        "dns-security-profiles",
        vec![json!({"name": "AS", "folder": "F", "botnet_domains": domains})],
    )]])
}

/// Seen live: a profile whose list or category action is `sinkhole`
/// is refused without both addresses. A profile that sinkholes only
/// through a category gets them, and one that sinkholes nothing gets
/// no sinkhole at all.
#[test]
fn a_category_that_sinkholes_gets_the_sinkhole_and_a_profile_without_one_gets_none() {
    let wanted = json!({"ipv4_address": "pan-sinkhole-default-ip", "ipv6_address": "::1"});
    let mut by_category = dns_profile(json!({"dns_security_categories": [
            {"name": "pan-dns-sec-malware", "action": "sinkhole"},
            {"name": "pan-dns-sec-grayware", "action": "block"}]}));
    let mut report = Report::default();
    normalize_sinkholes(&mut by_category, &mut report);
    let profile = &by_category[0]["dns-security-profiles"][0];
    assert_eq!(profile["botnet_domains"]["sinkhole"], wanted);

    let quiet = json!({"dns_security_categories": [
            {"name": "pan-dns-sec-malware", "action": "block"}],
            "lists": [{"name": "default-paloalto-dns", "action": {"alert": {}}}]});
    let mut none = dns_profile(quiet.clone());
    normalize_sinkholes(&mut none, &mut report);
    assert_eq!(none[0]["dns-security-profiles"][0]["botnet_domains"], quiet);
    assert!(
        report.not_converted.is_empty(),
        "{:?}",
        report.not_converted
    );

    // An address Panorama gave is taken to mean that the profile
    // sinkholes, and a custom one has no SCM value: a line says so.
    let mut custom = dns_profile(json!({"sinkhole": {"ipv4_address": "192.0.2.9"}}));
    normalize_sinkholes(&mut custom, &mut report);
    assert_eq!(
        custom[0]["dns-security-profiles"][0]["botnet_domains"]["sinkhole"],
        wanted
    );
    assert_eq!(
        report.not_converted,
        [
            "dns-security-profiles `AS`: the sinkhole address `192.0.2.9`, because SCM takes \
              only 127.0.0.1 or the Palo Alto Networks sinkhole; the profile uses the Palo Alto \
              Networks sinkhole"
        ]
    );
}

/// The PAN-OS antivirus and WildFire analysis profiles `default` are
/// predefined too: a group's antivirus member takes the place of a
/// missing WildFire member first, and then names `best-practice`, as
/// `strict file blocking` does. A name PAN-OS does not ship is kept.
#[test]
fn a_predefined_antivirus_or_wildfire_member_names_best_practice() {
    let group = |members: &str| {
        let root = xml::parse(&format!(
            "<config><shared><profile-group><entry name='G'>{members}</entry>\
                 </profile-group></shared></config>"
        ))
        .unwrap();
        let opts = Options {
            shared_folder: "ngfw-shared".to_string(),
            ..Options::default()
        };
        let c = convert(&root, &opts).unwrap();
        let groups = &c
            .files
            .iter()
            .find(|(dir, name, _)| dir == "ngfw-shared" && *name == "profile-groups")
            .expect("the profile groups")
            .2;
        groups[0].clone()
    };
    let av = group(
        "<virus><member>default</member></virus>\
             <file-blocking><member>strict file blocking</member></file-blocking>",
    );
    assert_eq!(av["virus_and_wildfire_analysis"], json!(["best-practice"]));
    assert_eq!(av["file_blocking"], json!(["best-practice"]));
    assert!(av.get("virus").is_none(), "{av:?}");
    // Without a replaced anti-spyware member the group gets no DNS
    // security profile.
    assert!(av.get("dns_security").is_none(), "{av:?}");
    let wildfire = group("<wildfire-analysis><member>default</member></wildfire-analysis>");
    assert_eq!(
        wildfire["virus_and_wildfire_analysis"],
        json!(["best-practice"])
    );
    let own = group(
        "<virus><member>strict</member></virus>\
             <url-filtering><member>strict</member></url-filtering>",
    );
    assert_eq!(own["virus_and_wildfire_analysis"], json!(["strict"]));
    assert_eq!(own["url_filtering"], json!(["strict"]));
}

/// A group that names its own DNS security profile keeps it when its
/// anti-spyware member is replaced by `best-practice`.
#[test]
fn a_group_keeps_the_dns_security_profile_it_names_when_its_spyware_is_replaced() {
    let containers = folders(&[("F", None)]);
    let mut own = own_of(&[&[(
        "profile-groups",
        vec![json!({"name": "G", "folder": "F", "spyware": ["strict"],
                        "dns_security": ["Mine"], "url_filtering": ["Kept"]})],
    )]]);
    let mut report = Report::default();
    substitute_predefined_profiles(&containers, &mut own, &mut report);
    let group = &own[0]["profile-groups"][0];
    assert_eq!(group["spyware"], json!(["best-practice"]));
    assert_eq!(group["dns_security"], json!(["Mine"]));
    assert_eq!(group["url_filtering"], json!(["Kept"]));
    assert_eq!(report.not_converted.len(), 1, "{:?}", report.not_converted);
}
