use super::*;
use crate::json::json;

fn opts() -> Options {
    Options {
        shared_folder: "ngfw-shared".to_string(),
        ..Options::default()
    }
}

fn tmpl(name: &str, devices: &str, extra: &str) -> String {
    format!(
        "<entry name='{name}'><config>{extra}<devices><entry name='localhost.localdomain'>\
             {devices}</entry></devices></config></entry>"
    )
}

fn config(groups: &str, templates: &str, stacks: &str, parents: &str) -> Element {
    xml::parse(&format!(
        "<config><shared/><devices><entry name='localhost.localdomain'>\
             <device-group>{groups}</device-group><template>{templates}</template>\
             <template-stack>{stacks}</template-stack></entry></devices><readonly><devices>\
             <entry name='localhost.localdomain'><device-group>{parents}</device-group>\
             </entry></devices></readonly></config>"
    ))
    .unwrap()
}

fn items<'c>(c: &'c Converted, dir: &str, collection: &str) -> &'c [Value] {
    &c.files
        .iter()
        .find(|(d, n, _)| d == dir && *n == collection)
        .unwrap()
        .2
}

fn vr(name: &str, ifaces: &[&str]) -> String {
    let m: String = ifaces
        .iter()
        .map(|i| format!("<member>{i}</member>"))
        .collect();
    format!("<entry name='{name}'><interface>{m}</interface></entry>")
}

/// A child device group's firewalls get only their own stack in
/// Panorama, but the folder of the parent group passes its template's
/// routers and zones down to the child folder.
#[test]
fn review_template_config_of_a_parent_group_does_not_reach_a_child_folder() {
    let net = |v: &str| {
        format!(
            "<network><interface><ethernet><entry name='ethernet1/1'><layer3>\
                 <dhcp-client/></layer3></entry></ethernet></interface>\
                 <virtual-router>{v}</virtual-router></network>"
        )
    };
    let root = config(
        "<entry name='DG-A'><reference-templates><member>T-A</member>\
             </reference-templates></entry><entry name='DG-B'><reference-templates>\
             <member>T-B</member></reference-templates></entry>",
        &format!(
            "{}{}",
            tmpl("T-A", &net(&vr("vr-a", &["ethernet1/1"])), ""),
            tmpl("T-B", &net(&vr("vr-b", &["ethernet1/1"])), "")
        ),
        "",
        "<entry name='DG-A'/><entry name='DG-B'><parent-dg>DG-A</parent-dg></entry>",
    );
    let c = convert(&root, &opts()).unwrap();
    let routers = items(&c, "DG-B", "virtual-routers");
    let holding: Vec<&Value> = routers
        .iter()
        .filter(|r| {
            r["interface"]
                .as_array()
                .unwrap()
                .contains(&json!("$ethernet1_1"))
        })
        .collect();
    assert_eq!(
        holding.len(),
        1,
        "ethernet1/1 in several routers: {holding:?}"
    );
}

/// The chain of the live dry run of 2026-12-16: the tenant folder
/// `ngfw-shared` holds interfaces on two ports, and the conversion
/// defines its shared folder below it and three levels of device
/// groups below that. The interfaces on those ports sit three and four
/// new folders down, and each is left out with the router that names
/// it; nothing is sent.
#[test]
fn a_port_taken_above_is_seen_three_and_four_new_folders_down() {
    use crate::import::{self, Limits, Mode};
    use crate::sim::{Home, Sim};
    let net = |ports: &[&str], v: &str| {
        let entries: String = ports
            .iter()
            .map(|p| format!("<entry name='{p}'><layer3><dhcp-client/></layer3></entry>"))
            .collect();
        format!(
            "<network><interface><ethernet>{entries}</ethernet></interface>\
                 <virtual-router>{v}</virtual-router></network>"
        )
    };
    let group = |name: &str, template: &str| {
        format!(
            "<entry name='{name}'><reference-templates><member>{template}</member>\
                 </reference-templates></entry>"
        )
    };
    let root = config(
        &format!(
            "<entry name='DG-A'/>{}{}",
            group("DG-B", "T-B"),
            group("DG-C", "T-C")
        ),
        &format!(
            "{}{}",
            tmpl(
                "T-B",
                &net(&["ethernet1/1"], &vr("vr-b", &["ethernet1/1"])),
                ""
            ),
            tmpl(
                "T-C",
                &net(
                    &["ethernet1/1", "ethernet1/2", "ethernet1/3"],
                    &format!(
                        "{}{}",
                        vr("vr-c", &["ethernet1/2"]),
                        vr("vr-free", &["ethernet1/3"])
                    )
                ),
                ""
            )
        ),
        "",
        "<entry name='DG-A'/><entry name='DG-B'><parent-dg>DG-A</parent-dg></entry>\
             <entry name='DG-C'><parent-dg>DG-B</parent-dg></entry>",
    );
    let opts = Options {
        shared_folder: "T-shared".to_string(),
        shared_parent: Some("ngfw-shared".to_string()),
        ..Options::default()
    };
    let c = convert(&root, &opts).unwrap();
    let base = crate::scratch::Scratch::new("convert-port-chain");
    let dir = base.join("converted");
    crate::export::write_built(&dir, &c.manifest, &c.files).unwrap();

    let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All")]);
    for (name, port) in [
        ("$eth-internet", "ethernet1/1"),
        ("$eth-local", "ethernet1/2"),
    ] {
        sim.seed(
            "ethernet-interfaces",
            Home::folder("ngfw-shared"),
            &json!({"name": name, "default_value": port, "layer3": {}}),
        );
    }
    let (mut out, mut notices) = (Vec::new(), Vec::new());
    let limits = Limits {
        map_folders: &[],
        collections: &[],
        snippets: &[],
        with_predefined: false,
        override_inherited: false,
        use_inherited: false,
        brief: false,
        folders: &[],
        exact_folders: false,
    };
    let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
    let result = import::run_for(
        "lab",
        dir.to_str().unwrap(),
        &limits,
        Mode::DryRun,
        &mut connect,
        &mut out,
        &mut notices,
    );
    let out = String::from_utf8(out).unwrap();
    result.unwrap_or_else(|e| panic!("{e:?}\n{out}"));
    let about: Vec<&str> = out
        .lines()
        .filter(|l| l.contains("ethernet-interfaces/$ethernet") || l.contains("virtual-routers/"))
        .map(|l| l.split(": ").next().unwrap())
        .collect();
    assert_eq!(
        about,
        [
            "create DG-C/ethernet-interfaces/$ethernet1_3",
            "create DG-C/virtual-routers/vr-free",
            "? DG-B/ethernet-interfaces/$ethernet1_1",
            "? DG-B-firewalls/virtual-routers/vr-b",
            "? DG-C/ethernet-interfaces/$ethernet1_2",
            "? DG-C/virtual-routers/vr-c",
        ],
        "{out}"
    );
    assert!(sim.written().is_empty());
}

/// A stack that overrides an interface's address choice must replace
/// the template's choice, not add to it.
#[test]
fn review_a_stack_override_of_a_choice_replaces_the_template_choice() {
    let eth = |l3: &str| {
        format!(
            "<network><interface><ethernet><entry name='ethernet1/1'><layer3>{l3}</layer3>\
                 </entry></ethernet></interface></network>"
        )
    };
    let root = config(
        "<entry name='DG-A'><reference-templates><member>S</member>\
             </reference-templates></entry>",
        &tmpl("T", &eth("<ip><entry name='192.0.2.1/24'/></ip>"), ""),
        &format!(
            "<entry name='S'><templates><member>T</member></templates><config><devices>\
                 <entry name='localhost.localdomain'>{}</entry></devices></config></entry>",
            eth("<dhcp-client/>")
        ),
        "<entry name='DG-A'/>",
    );
    let c = convert(&root, &opts()).unwrap();
    let eth = &items(&c, "DG-A", "ethernet-interfaces")[0]["layer3"];
    assert!(
        eth.get("ip").is_none() || eth.get("dhcp_client").is_none(),
        "both choices: {eth:?}"
    );
}

/// Two virtual systems with a zone of one name: one is dropped (or the
/// two mixed) without a line.
#[test]
fn review_two_vsys_with_one_zone_name_are_reported() {
    let zone = |i: &str| {
        format!(
            "<zone><entry name='Z'><network><layer3><member>{i}</member></layer3>\
                 </network></entry></zone>"
        )
    };
    let root = config(
        "<entry name='DG-A'><reference-templates><member>T</member>\
             </reference-templates></entry>",
        &tmpl(
            "T",
            &format!(
                "<vsys><entry name='vsys1'>{}</entry><entry name='vsys2'>{}</entry></vsys>",
                zone("ethernet1/1"),
                zone("ethernet1/2")
            ),
            "",
        ),
        "",
        "<entry name='DG-A'/>",
    );
    let c = convert(&root, &opts()).unwrap();
    let z = items(&c, "DG-A", "zones");
    let lines = c.report.render(true);
    assert!(
        z.len() == 2 || lines.contains("vsys2"),
        "zones {z:?}, report:\n{lines}"
    );
}

/// A RADIUS profile of one name in a template's shared area and in its
/// virtual system is mixed field by field without a line.
#[test]
fn review_shared_and_vsys_objects_of_one_name_are_not_mixed() {
    let radius = |t: &str, extra: &str| {
        format!(
            "<server-profile><radius><entry name='R'><timeout>{t}</timeout>{extra}\
                 </entry></radius></server-profile>"
        )
    };
    let root = config(
        "<entry name='DG-A'><reference-templates><member>T</member>\
             </reference-templates></entry>",
        &tmpl(
            "T",
            &format!(
                "<vsys><entry name='vsys1'>{}</entry></vsys>",
                radius("9", "<retries>4</retries>")
            ),
            &format!("<shared>{}</shared>", radius("3", "")),
        ),
        "",
        "<entry name='DG-A'/>",
    );
    let c = convert(&root, &opts()).unwrap();
    let r = &items(&c, "DG-A", "radius-server-profiles")[0];
    let lines = c.report.render(true);
    let mixed = r["timeout"] == json!(3) && r["retries"] == json!(4);
    assert!(!mixed || lines.contains("vsys1"), "{r:?}\n{lines}");
}

/// A DHCP server on a VLAN interface is named by that interface, and
/// the top-level `name` is never renamed, so it names `vlan.30` while
/// the interface is `$vlan.30`.
#[test]
fn review_a_dhcp_server_follows_the_dollar_name_of_its_interface() {
    let root = config(
        "<entry name='DG-A'><reference-templates><member>T</member>\
             </reference-templates></entry>",
        &tmpl(
            "T",
            "<network><interface><vlan><units><entry name='vlan.30'/></units></vlan>\
                 </interface><dhcp><interface><entry name='vlan.30'><server><mode>enabled\
                 </mode></server></entry></interface></dhcp></network>",
            "",
        ),
        "",
        "<entry name='DG-A'/>",
    );
    let c = convert(&root, &opts()).unwrap();
    let vlan = &items(&c, "DG-A", "vlan-interfaces")[0];
    let dhcp = &items(&c, "DG-A", "dhcp-interfaces")[0];
    assert_eq!(dhcp["name"], vlan["name"], "{dhcp:?} {vlan:?}");
}

/// Item 25 review, A6: the rename of an interface reaches only the
/// interface fields of the folders that see the interface, so a sibling
/// folder's rule and an address whose value happens to be the name keep
/// the PAN-OS name.
#[test]
fn review_the_interface_rename_stays_in_interface_fields_of_the_folders_that_see_it() {
    let root = config(
        "<entry name='DG-A'><reference-templates><member>T</member>\
             </reference-templates><address><entry name='odd'><fqdn>tunnel.1</fqdn></entry>\
             </address></entry><entry name='DG-B'><pre-rulebase><nat><rules>\
             <entry name='n'><to-interface>tunnel.1</to-interface><service>any</service>\
             </entry></rules></nat></pre-rulebase></entry>",
        &tmpl(
            "T",
            "<network><interface><tunnel><units><entry name='tunnel.1'/></units></tunnel>\
                 </interface><tunnel><gre><entry name='g'><tunnel-interface>tunnel.1\
                 </tunnel-interface></entry></gre></tunnel></network>",
            "",
        ),
        "",
        "<entry name='DG-A'/><entry name='DG-B'/>",
    );
    let c = convert(&root, &opts()).unwrap();
    assert_eq!(
        items(&c, "DG-A", "gre-tunnels")[0]["tunnel_interface"],
        json!("$tunnel.1")
    );
    assert_eq!(items(&c, "DG-A", "addresses")[0]["fqdn"], json!("tunnel.1"));
    assert_eq!(
        items(&c, "DG-B", "nat-rules")[0]["to_interface"],
        json!("tunnel.1")
    );
}

/// Item 25 review, A6: a profile group whose anti-spyware profile gives
/// no DNS security profile gets a line. Since item 29 a PAN-OS
/// predefined profile (`strict`) is replaced by the SCM predefined one
/// with its DNS security profile, so the line is for a profile the
/// config names and does not convert.
#[test]
fn review_a_group_with_a_predefined_spyware_profile_gets_a_line() {
    let group = |member: &str| {
        xml::parse(&format!(
            "<config><shared><profile-group><entry name='G'><spyware><member>{member}\
                 </member></spyware></entry></profile-group></shared></config>"
        ))
        .unwrap()
    };
    let c = convert(&group("Elsewhere-AS"), &opts()).unwrap();
    assert!(items(&c, "ngfw-shared", "profile-groups")[0]
        .get("dns_security")
        .is_none());
    let lines = c.report.render(true);
    assert!(
        lines.contains(
            "profile-groups `G` of folder `ngfw-shared`: its anti-spyware profile \
                 `Elsewhere-AS` gives no converted DNS security profile"
        ),
        "{lines}"
    );
    let c = convert(&group("strict"), &opts()).unwrap();
    let g = &items(&c, "ngfw-shared", "profile-groups")[0];
    assert_eq!(g["spyware"], json!(["best-practice"]));
    assert_eq!(g["dns_security"], json!(["best-practice"]));
    assert!(!c.report.render(true).contains("gives no converted DNS"));
}

/// Item 25 review, A1: what a parent group's template gives and a child
/// group's does not is placed in the folder below the parent that holds
/// no template config, not in the parent's folder; what both give the
/// same stays in the parent.
#[test]
fn review_a_parent_groups_template_config_moves_to_a_child_folder_without_a_stack() {
    let net = |v: &str| {
        format!(
            "<network><interface><loopback><units><entry name='loopback.1'/></units>\
                 </loopback></interface><virtual-router>{v}</virtual-router></network>"
        )
    };
    let root = config(
        "<entry name='DG-A'><reference-templates><member>T-A</member>\
             </reference-templates></entry><entry name='DG-B'><reference-templates>\
             <member>T-B</member></reference-templates></entry><entry name='DG-C'/>",
        &format!(
            "{}{}",
            tmpl("T-A", &net(&vr("vr-a", &["ethernet1/1"])), ""),
            tmpl("T-B", &net(&vr("vr-b", &["ethernet1/1"])), "")
        ),
        "",
        "<entry name='DG-A'/><entry name='DG-B'><parent-dg>DG-A</parent-dg></entry>\
             <entry name='DG-C'><parent-dg>DG-A</parent-dg></entry>",
    );
    let c = convert(&root, &opts()).unwrap();
    let names = |dir: &str| -> Vec<(String, String)> {
        items(&c, dir, "virtual-routers")
            .iter()
            .map(|r| {
                (
                    r["name"].as_str().unwrap().into(),
                    r["folder"].as_str().unwrap().into(),
                )
            })
            .collect()
    };
    assert!(names("DG-A").is_empty(), "{:?}", names("DG-A"));
    assert_eq!(names("DG-B"), [("vr-b".to_string(), "DG-B".to_string())]);
    assert_eq!(names("DG-C"), [("vr-a".to_string(), "DG-C".to_string())]);
    // The loopback both templates give stays in DG-A.
    assert_eq!(items(&c, "DG-A", "loopback-interfaces").len(), 1);
    assert_eq!(
        c.report.counts[&("DG-B".to_string(), "loopback-interfaces")],
        0
    );
    let lines = c.report.render(true);
    assert!(
        lines.contains(
            "1 template object(s) of folder `DG-A` are not placed in it, because device \
                 groups below it get other template config and a firewall gets only its own \
                 stack; the folders below it that get no template config of their own get them \
                 instead (`DG-C`)"
        ),
        "{lines}"
    );
}

/// Item 25 review, A2: the interface mode and a static route's next hop
/// are choices too.
#[test]
fn review_a_stack_override_replaces_the_mode_and_the_next_hop() {
    let net = |mode: &str, hop: &str| {
        format!(
            "<network><interface><ethernet><entry name='ethernet1/1'>{mode}</entry>\
                 </ethernet></interface><virtual-router><entry name='vr'><routing-table><ip>\
                 <static-route><entry name='r'><nexthop>{hop}</nexthop></entry></static-route>\
                 </ip></routing-table></entry></virtual-router></network>"
        )
    };
    let root = config(
        "<entry name='DG-A'><reference-templates><member>S</member>\
             </reference-templates></entry>",
        &tmpl(
            "T",
            &net("<layer2/>", "<ip-address>192.0.2.1</ip-address>"),
            "",
        ),
        &format!(
            "<entry name='S'><templates><member>T</member></templates><config><devices>\
                 <entry name='localhost.localdomain'>{}</entry></devices></config></entry>",
            net("<layer3><dhcp-client/></layer3>", "<discard/>")
        ),
        "<entry name='DG-A'/>",
    );
    let c = convert(&root, &opts()).unwrap();
    let eth = &items(&c, "DG-A", "ethernet-interfaces")[0];
    assert!(eth.get("layer2").is_none(), "{eth:?}");
    assert_eq!(eth["layer3"], json!({"dhcp_client": {}}));
    let route = &items(&c, "DG-A", "virtual-routers")[0]["routing_table"]["ip"]["static_route"][0];
    assert_eq!(route["nexthop"], json!({"discard": {}}), "{route:?}");
}

/// Item 25 review, A1: when no folder below a group is free of template
/// config, the template objects that cannot stay in the group's folder
/// go to a new folder below it for the group's own firewalls.
#[test]
fn review_a_groups_own_firewalls_get_a_folder_for_the_template_config_that_cannot_stay() {
    let net = |v: &str| {
        format!(
            "<network><interface><loopback><units><entry name='loopback.1'/></units>\
                 </loopback></interface><virtual-router>{v}</virtual-router></network>"
        )
    };
    let root = config(
        "<entry name='DG-A'><reference-templates><member>T-A</member>\
             </reference-templates></entry><entry name='DG-B'><reference-templates>\
             <member>T-B</member></reference-templates></entry>",
        &format!(
            "{}{}",
            tmpl("T-A", &net(&vr("vr-a", &["ethernet1/1"])), ""),
            tmpl("T-B", &net(&vr("vr-b", &["ethernet1/1"])), "")
        ),
        "",
        "<entry name='DG-A'/><entry name='DG-B'><parent-dg>DG-A</parent-dg></entry>",
    );
    let c = convert(&root, &opts()).unwrap();
    let routers: Vec<&str> = items(&c, "DG-A-firewalls", "virtual-routers")
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(routers, ["vr-a"]);
    assert!(items(&c, "DG-A", "virtual-routers").is_empty());
    let defs = items(&c, "tenant/setup", "folders");
    let def = defs
        .iter()
        .find(|d| d["name"] == json!("DG-A-firewalls"))
        .unwrap();
    assert_eq!(def["parent"], json!("DG-A"));
    assert!(
        def["description"]
            .as_str()
            .unwrap()
            .contains("firewalls assigned directly to device group DG-A"),
        "{def:?}"
    );
    let text = c.report.render(false);
    assert!(
        text.contains(
            "  DG-A-firewalls (from the template config Panorama pushed to the \
                           firewalls assigned directly to device group DG-A)\n"
        ),
        "{text}"
    );
    let verbose = c.report.render(true);
    assert!(!verbose.contains("not converted, and"), "{verbose}");
    assert!(
        verbose.contains("they go to the new folder `DG-A-firewalls` below it"),
        "{verbose}"
    );
}

/// The name of such a folder fits the SCM limits and never takes the
/// name of a converted folder.
#[test]
fn review_a_firewalls_folder_name_is_shortened_and_numbered() {
    let taken: BTreeSet<String> = ["G-firewalls".to_string()].into();
    assert_eq!(firewalls_folder("G", &taken), "G-firewalls-2");
    let long = "x".repeat(64);
    let name = firewalls_folder(&long, &BTreeSet::new());
    assert_eq!(name.chars().count(), 64);
    assert!(
        name.ends_with("-firewalls") && is_folder_name(&name),
        "{name}"
    );
}
