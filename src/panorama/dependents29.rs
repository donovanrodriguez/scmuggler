use super::*;
use crate::json::json;

fn opts() -> Options {
    Options {
        shared_folder: "ngfw-shared".to_string(),
        ..Options::default()
    }
}

fn tmpl(name: &str, devices: &str) -> String {
    format!(
        "<entry name='{name}'><config><devices><entry name='localhost.localdomain'>\
             {devices}</entry></devices></config></entry>"
    )
}

fn config(groups: &str, templates: &str, parents: &str) -> Element {
    xml::parse(&format!(
        "<config><shared/><devices><entry name='localhost.localdomain'>\
             <device-group>{groups}</device-group><template>{templates}</template>\
             </entry></devices><readonly><devices>\
             <entry name='localhost.localdomain'><device-group>{parents}</device-group>\
             </entry></devices></readonly></config>"
    ))
    .unwrap()
}

fn group(name: &str, template: &str) -> String {
    format!(
        "<entry name='{name}'><reference-templates><member>{template}</member>\
             </reference-templates></entry>"
    )
}

fn items<'c>(c: &'c Converted, dir: &str, collection: &str) -> &'c [Value] {
    &c.files
        .iter()
        .find(|(d, n, _)| d == dir && *n == collection)
        .unwrap_or_else(|| panic!("no file {dir}/{collection}"))
        .2
}

/// The names of the items of `collection` that `dir` itself defines.
fn own(c: &Converted, dir: &str, collection: &str) -> Vec<String> {
    items(c, dir, collection)
        .iter()
        .filter(|v| v["folder"] == json!(dir))
        .map(|v| v["name"].as_str().unwrap_or_default().to_string())
        .collect()
}

/// A template whose ethernet interface has `comment`, with a layer 3
/// subinterface, a zone that lists it, a router that holds it, and
/// whatever `more` adds to the network.
fn network(kind: &str, port: &str, comment: &str, more: &str) -> String {
    let unit = format!("{port}.102");
    format!(
        "<network><interface><{kind}><entry name='{port}'><comment>{comment}</comment>\
             <layer3><units><entry name='{unit}'><tag>102</tag></entry></units></layer3>\
             </entry></{kind}></interface><virtual-router><entry name='vr'><interface>\
             <member>{unit}</member></interface></entry>{more}</virtual-router></network>\
             <vsys><entry name='vsys1'><zone><entry name='inside'><network><layer3>\
             <member>{unit}</member></layer3></network></entry></zone></entry></vsys>"
    )
}

/// The shape of the AWS lab config: a parent group and two child
/// groups, each with its own template. The ethernet interface differs
/// between the templates, and the subinterface, the zone, and the
/// router do not.
fn aws_shaped(kind: &str, port: &str, more: &str) -> Converted {
    let templates: String = [("T-P", "parent"), ("T-A", "a"), ("T-B", "b")]
        .iter()
        .map(|(t, comment)| tmpl(t, &network(kind, port, comment, more)))
        .collect();
    let root = config(
        &format!(
            "{}{}{}",
            group("DG-P", "T-P"),
            group("DG-A", "T-A"),
            group("DG-B", "T-B")
        ),
        &templates,
        "<entry name='DG-P'/><entry name='DG-A'><parent-dg>DG-P</parent-dg></entry>\
             <entry name='DG-B'><parent-dg>DG-P</parent-dg></entry>",
    );
    convert(&root, &opts()).unwrap()
}

const BELOW: [&str; 3] = ["DG-P-firewalls", "DG-A", "DG-B"];

/// Seen live: a layer 3 subinterface is refused in a folder that does
/// not list its parent interface, and its name and `parent_interface`
/// must use the parent's variable name.
#[test]
fn a_subinterface_goes_to_the_folders_that_define_its_parent() {
    let c = aws_shaped("ethernet", "ethernet1/1", "");
    assert!(own(&c, "DG-P", "layer3-subinterfaces").is_empty());
    assert!(own(&c, "DG-P", "ethernet-interfaces").is_empty());
    for dir in BELOW {
        assert_eq!(
            own(&c, dir, "ethernet-interfaces"),
            ["$ethernet1_1"],
            "{dir}"
        );
        assert_eq!(
            own(&c, dir, "layer3-subinterfaces"),
            ["$ethernet1_1.102"],
            "{dir}"
        );
        let sub = &items(&c, dir, "layer3-subinterfaces")[0];
        assert_eq!(sub["parent_interface"], json!("$ethernet1_1"), "{dir}");
        assert_eq!(sub["tag"], json!(102), "{dir}");
        assert!(sub.get("default_value").is_none(), "{dir}: {sub:?}");
    }
}

/// What names the moved subinterface moves with it, under the name the
/// subinterface has in the new folder.
#[test]
fn a_zone_and_a_router_follow_the_interface_they_name() {
    let c = aws_shaped("ethernet", "ethernet1/1", "");
    assert!(own(&c, "DG-P", "zones").is_empty());
    assert!(own(&c, "DG-P", "virtual-routers").is_empty());
    for dir in BELOW {
        assert_eq!(own(&c, dir, "zones"), ["inside"], "{dir}");
        assert_eq!(own(&c, dir, "virtual-routers"), ["vr"], "{dir}");
        let zone = &items(&c, dir, "zones")[0];
        assert_eq!(zone["network"]["layer3"], json!(["$ethernet1_1.102"]));
        let router = &items(&c, dir, "virtual-routers")[0];
        assert_eq!(router["interface"], json!(["$ethernet1_1.102"]));
    }
    // Every folder's counts are the items it holds, and a line says
    // where the objects went.
    for ((folder, collection), count) in &c.report.counts {
        let dir = folder.as_str();
        let held = c.files.iter().find(|(d, n, _)| d == dir && n == collection);
        let mine = held.map_or(0, |(_, _, list)| {
            list.iter().filter(|v| v["folder"] == json!(dir)).count()
        });
        assert_eq!(*count, mine, "{folder}/{collection}");
    }
    let lines: Vec<&String> = c
        .report
        .placed
        .iter()
        .filter(|l| l.contains("only folders below it define"))
        .collect();
    assert_eq!(
        lines,
        [
            "3 object(s) of folder `DG-P` name an interface or another object that only \
              folders below it define (layer3-subinterfaces `ethernet1/1.102`, virtual-routers \
              `vr`, zones `inside`); each goes to the folders below that define what it names \
              (`DG-P-firewalls`, `DG-A`, `DG-B`)"
        ]
    );
}

/// A router that names a moved router through a next hop moves too.
#[test]
fn a_router_follows_the_router_its_static_route_names() {
    let hub = "<entry name='hub'><routing-table><ip><static-route><entry name='r'>\
                   <destination>10.0.0.0/8</destination><nexthop><next-vr>vr</next-vr>\
                   </nexthop></entry></static-route></ip></routing-table></entry>";
    let c = aws_shaped("ethernet", "ethernet1/1", hub);
    assert!(own(&c, "DG-P", "virtual-routers").is_empty());
    for dir in BELOW {
        assert_eq!(own(&c, dir, "virtual-routers"), ["hub", "vr"], "{dir}");
    }
}

/// The same holds below an aggregate interface (spec only).
#[test]
fn a_subinterface_of_an_aggregate_interface_follows_it() {
    let c = aws_shaped("aggregate-ethernet", "ae1", "");
    assert!(own(&c, "DG-P", "layer3-subinterfaces").is_empty());
    for dir in BELOW {
        assert_eq!(own(&c, dir, "aggregate-interfaces"), ["$ae1"], "{dir}");
        let sub = &items(&c, dir, "layer3-subinterfaces")[0];
        assert_eq!(sub["name"], json!("$ae1.102"), "{dir}");
        assert_eq!(sub["parent_interface"], json!("$ae1"), "{dir}");
    }
}

/// A layer 2 subinterface is named and placed the same way (spec
/// only; its tag is `vlan_tag`).
#[test]
fn a_layer_2_subinterface_follows_its_parent() {
    let net = |comment: &str| {
        format!(
            "<network><interface><ethernet><entry name='ethernet1/3'>\
                 <comment>{comment}</comment><layer2><units><entry name='ethernet1/3.7'>\
                 <tag>7</tag></entry></units></layer2></entry></ethernet></interface></network>"
        )
    };
    let root = config(
        &format!("{}{}", group("DG-P", "T-P"), group("DG-A", "T-A")),
        &format!("{}{}", tmpl("T-P", &net("p")), tmpl("T-A", &net("a"))),
        "<entry name='DG-P'/><entry name='DG-A'><parent-dg>DG-P</parent-dg></entry>",
    );
    let c = convert(&root, &opts()).unwrap();
    assert!(own(&c, "DG-P", "layer2-subinterfaces").is_empty());
    for dir in ["DG-P-firewalls", "DG-A"] {
        let sub = &items(&c, dir, "layer2-subinterfaces")[0];
        assert_eq!(sub["name"], json!("$ethernet1_3.7"), "{dir}");
        assert_eq!(sub["parent_interface"], json!("$ethernet1_3"), "{dir}");
        assert_eq!(sub["vlan_tag"], json!("7"), "{dir}");
    }
}

/// PAN-OS lets the number behind the dot of a subinterface differ from
/// its tag. The lab tenant took a layer 3 subinterface only under the
/// name `<variable name of the parent>.<tag>`, so the name is built
/// from the tag; this case itself was sent to no tenant.
#[test]
fn a_subinterface_is_named_by_its_tag_and_not_by_its_panos_suffix() {
    let net = "<network><interface><ethernet><entry name='ethernet1/1'><layer3><units>\
                   <entry name='ethernet1/1.5'><tag>102</tag></entry>\
                   <entry name='ethernet1/1.7'/></units></layer3></entry></ethernet></interface>\
                   </network><vsys><entry name='vsys1'><zone><entry name='z'><network><layer3>\
                   <member>ethernet1/1.5</member></layer3></network></entry></zone></entry></vsys>";
    let root = config(&group("DG", "T"), &tmpl("T", net), "<entry name='DG'/>");
    let c = convert(&root, &opts()).unwrap();
    assert_eq!(
        own(&c, "DG", "layer3-subinterfaces"),
        ["$ethernet1_1.102", "$ethernet1_1.7"]
    );
    let sub = &items(&c, "DG", "layer3-subinterfaces")[0];
    assert_eq!(sub["tag"], json!(102));
    assert_eq!(sub["parent_interface"], json!("$ethernet1_1"));
    // What names the subinterface follows the new name.
    let zone = &items(&c, "DG", "zones")[0];
    assert_eq!(zone["network"]["layer3"], json!(["$ethernet1_1.102"]));
}

/// Where every folder gets the same ethernet interface nothing moves.
#[test]
fn a_subinterface_whose_parent_is_in_its_folder_stays() {
    let root = config(
        &format!("{}{}", group("DG-P", "T"), group("DG-A", "T")),
        &tmpl("T", &network("ethernet", "ethernet1/1", "same", "")),
        "<entry name='DG-P'/><entry name='DG-A'><parent-dg>DG-P</parent-dg></entry>",
    );
    let c = convert(&root, &opts()).unwrap();
    assert_eq!(
        own(&c, "DG-P", "layer3-subinterfaces"),
        ["$ethernet1_1.102"]
    );
    assert_eq!(own(&c, "DG-P", "zones"), ["inside"]);
    assert!(own(&c, "DG-A", "layer3-subinterfaces").is_empty());
    assert!(c.report.placed.is_empty(), "{:?}", c.report.placed);
}

/// A subinterface whose parent no folder defines cannot be created
/// anywhere, so it is not converted and a line names it and the parent.
#[test]
fn a_subinterface_without_a_parent_in_the_conversion_is_not_converted() {
    // The units of a parent whose own entry holds nothing but them
    // still give the parent; a layer 3 unit under a hand-written
    // item list without it does not exist in XML, so the parent is
    // taken away by a device group that defines an interface of that
    // name: the test builds the items directly.
    let containers = [Container {
        element: None,
        description: None,
        from: "device group `DG`".to_string(),
        folder: "DG".to_string(),
        below: None,
        parent: None,
    }];
    let mut items: BTreeMap<&'static str, Vec<Value>> = BTreeMap::new();
    items.insert(
        "layer3-subinterfaces",
        vec![json!({"name": "ethernet1/9.5", "folder": "DG",
                        "parent_interface": "ethernet1/9", "tag": 5})],
    );
    items.insert(
        "zones",
        vec![json!({"name": "z", "folder": "DG",
                        "network": {"layer3": ["ethernet1/9.5"]}})],
    );
    let mut own = vec![items];
    let mut report = Report::default();
    place_dependents(&containers, &mut own, &mut report);
    assert!(own[0]["layer3-subinterfaces"].is_empty());
    // The zone names an interface no folder defines; it stays, as a
    // zone that names an interface outside the conversion does.
    assert_eq!(own[0]["zones"].len(), 1);
    assert_eq!(
        report.not_converted,
        [
            "layer3-subinterfaces `ethernet1/9.5` of folder `DG`: its `parent_interface` \
              `ethernet1/9` is an interface that neither this folder, a folder above it, nor a \
              folder below it defines, and the API takes a subinterface only where its parent \
              interface is"
        ]
    );
}

/// Review: a variable is what template stacks most often differ in.
/// The placement rule moves the parent group's value to its
/// `-firewalls` folder, while the interface that names the variable is
/// the same in every stack and stays in the parent group's folder,
/// where no folder in its line defines the variable (seen live: a
/// write that names a variable the folder does not list is refused).
#[test]
fn review_an_object_follows_the_variable_it_names() {
    let t = "<entry name='T'><config><devices><entry name='localhost.localdomain'>\
                 <network><interface><ethernet><entry name='ethernet1/1'><layer3><ip>\
                 <entry name='$ip'/></ip></layer3></entry></ethernet></interface></network>\
                 </entry></devices></config></entry>";
    let stack = |name: &str, value: &str| {
        format!(
            "<entry name='{name}'><templates><member>T</member></templates><variable>\
                 <entry name='$ip'><type><ip-netmask>{value}</ip-netmask></type></entry>\
                 </variable></entry>"
        )
    };
    let doc = format!(
        "<config><shared/><devices><entry name='localhost.localdomain'>\
             <device-group>{}{}</device-group><template>{t}</template>\
             <template-stack>{}{}</template-stack></entry></devices><readonly><devices>\
             <entry name='localhost.localdomain'><device-group><entry name='DG-P'/>\
             <entry name='DG-A'><parent-dg>DG-P</parent-dg></entry></device-group></entry>\
             </devices></readonly></config>",
        group("DG-P", "S-P"),
        group("DG-A", "S-A"),
        stack("S-P", "10.0.0.1/24"),
        stack("S-A", "10.0.1.1/24"),
    );
    let c = convert(&xml::parse(&doc).unwrap(), &opts()).unwrap();
    // Every folder that defines the interface lists the variable its
    // address names (a folder's file holds what the folders above
    // define), or a line says that it does not.
    let mut defining = 0;
    for (dir, name, list) in &c.files {
        if *name != "ethernet-interfaces" {
            continue;
        }
        for interface in list.iter().filter(|v| v["folder"] == json!(dir.as_str())) {
            defining += 1;
            assert_eq!(interface["layer3"]["ip"][0]["name"], json!("$ip"));
            let listed = items(&c, dir, "variables")
                .iter()
                .any(|v| v["name"] == json!("$ip"));
            let said = c
                .report
                .not_converted
                .iter()
                .chain(&c.report.warnings)
                .chain(&c.report.notes)
                .any(|l| l.contains("$ip"));
            assert!(
                listed || said,
                "folder `{dir}` defines an interface that names `$ip`, and neither it nor \
                     a folder above it defines that variable; placed: {:?}",
                c.report.placed
            );
        }
    }
    assert!(defining > 0);
}

/// Review: a zone that follows its subinterface into the folders below
/// leaves the device group's own rules behind. The rules stay in the
/// group's folder and name a zone that only folders below it define.
/// The reviewer took that for a refused create; the lab tenant took
/// such rules (the AWS apply of 2026-12-15), so the rule stays and the
/// assertion was changed from "the zone is in the rule's line" to the
/// `needed:` line that says where the zone is.
#[test]
fn review_a_rule_keeps_the_zone_it_names_in_its_line() {
    let templates: String = [("T-P", "parent"), ("T-A", "a"), ("T-B", "b")]
        .iter()
        .map(|(t, comment)| tmpl(t, &network("ethernet", "ethernet1/1", comment, "")))
        .collect();
    let rule = "<pre-rulebase><security><rules><entry name='R'><from><member>inside</member>\
                    </from><to><member>any</member></to><source><member>any</member></source>\
                    <destination><member>any</member></destination><application>\
                    <member>any</member></application><service><member>any</member></service>\
                    <action>allow</action></entry></rules></security></pre-rulebase>";
    let parent = format!(
        "<entry name='DG-P'><reference-templates><member>T-P</member>\
             </reference-templates>{rule}</entry>"
    );
    let root = config(
        &format!("{parent}{}{}", group("DG-A", "T-A"), group("DG-B", "T-B")),
        &templates,
        "<entry name='DG-P'/><entry name='DG-A'><parent-dg>DG-P</parent-dg></entry>\
             <entry name='DG-B'><parent-dg>DG-P</parent-dg></entry>",
    );
    let c = convert(&root, &opts()).unwrap();
    // The rule is not moved: the lab tenant took security and NAT
    // rules in a folder whose line does not define the zones they name
    // (seen live on 2026-12-15). The output says where the zone is.
    let text = c.report.render(false);
    assert!(
        text.contains(
            "needed: security-rules of folder `DG-P` name the zones `inside`, which the \
                 conversion defines only in folders below that folder, so the folder of the \
                 rule does not list them; a lab tenant took rules that name a zone their \
                 folder does not list\n"
        ),
        "{text}"
    );
    assert!(
        !text.contains("which the conversion does not define"),
        "{text}"
    );
    let mut rules = 0;
    for (dir, name, list) in &c.files {
        if *name != "security-rules" {
            continue;
        }
        for rule in list.iter().filter(|v| v["folder"] == json!(dir.as_str())) {
            rules += 1;
            assert_eq!(dir, "DG-P");
            assert_eq!(rule["from"], json!(["inside"]));
        }
    }
    assert_eq!(rules, 1);
}
