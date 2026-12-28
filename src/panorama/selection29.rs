use super::*;
use crate::json::json;

fn defaults() -> Options {
    Options {
        shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
        ..Options::default()
    }
}

fn only(names: &[&str]) -> Options {
    Options {
        only_groups: names.iter().map(|n| n.to_string()).collect(),
        ..defaults()
    }
}

fn folder_only(names: &[&str]) -> Options {
    Options {
        selected_only: true,
        ..only(names)
    }
}

fn address(name: &str) -> String {
    format!("<address><entry name='{name}'><fqdn>{name}.example.com</fqdn></entry></address>")
}

fn template(name: &str) -> String {
    format!(
        "<entry name='{name}'><config><devices><entry name='localhost.localdomain'>\
             <network><interface><loopback><units><entry name='loopback.1'><comment>{name}\
             </comment></entry></units></loopback></interface></network></entry></devices>\
             </config><variable><entry name='$v-{name}'><type><fqdn>v.example.com</fqdn></type>\
             </entry></variable></entry>"
    )
}

fn group(name: &str, template: &str, more: &str) -> String {
    let refs = match template {
        "" => String::new(),
        t => format!("<reference-templates><member>{t}</member></reference-templates>"),
    };
    format!(
        "<entry name='{name}'>{refs}{}{more}</entry>",
        address(&format!("addr-{name}"))
    )
}

/// `shared`, and this tree of device groups: DG-P above DG-A and DG-B,
/// DG-A above DG-A1, and DG-X alone. DG-P, DG-A1, and DG-B reference a
/// template of their own and DG-X a stack; DG-A references none.
/// DG-A has a rule that names an address of `shared`, one of DG-P, and
/// one of its own, and a tag of `shared`.
fn tree() -> Element {
    let rule = "<pre-rulebase><security><rules><entry name='R'><from><member>any</member>\
                    </from><to><member>any</member></to><source><member>addr-shared</member>\
                    <member>addr-DG-P</member><member>addr-DG-A</member></source><destination>\
                    <member>any</member></destination><application><member>any</member>\
                    </application><service><member>any</member></service><action>allow</action>\
                    <tag><member>t-shared</member></tag></entry></rules></security>\
                    </pre-rulebase>";
    let groups: String = [
        group("DG-P", "T-P", ""),
        group("DG-A", "", rule),
        group("DG-A1", "T-A1", ""),
        group("DG-B", "T-B", ""),
        group("DG-X", "S-X", ""),
    ]
    .concat();
    let templates: String = ["T-P", "T-A1", "T-B", "T-X"]
        .iter()
        .map(|t| template(t))
        .collect();
    xml::parse(&format!(
        "<config><shared>{}<tag><entry name='t-shared'/></tag></shared><devices>\
             <entry name='localhost.localdomain'><device-group>{groups}</device-group>\
             <template>{templates}</template><template-stack><entry name='S-X'><templates>\
             <member>T-X</member></templates></entry></template-stack></entry></devices>\
             <readonly><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG-P'/><entry name='DG-X'/>\
             <entry name='DG-A'><parent-dg>DG-P</parent-dg></entry>\
             <entry name='DG-B'><parent-dg>DG-P</parent-dg></entry>\
             <entry name='DG-A1'><parent-dg>DG-A</parent-dg></entry>\
             </device-group></entry></devices></readonly></config>",
        address("addr-shared")
    ))
    .unwrap()
}

fn folders(c: &Converted) -> Vec<(&str, Option<&str>)> {
    let roles = &c.report.roles;
    let named = c.report.folders.iter();
    named
        .map(|(f, _)| (f.as_str(), roles.get(f).copied()))
        .collect()
}

fn own(c: &Converted, dir: &str, collection: &str) -> Vec<String> {
    let file = c
        .files
        .iter()
        .find(|(d, n, _)| d == dir && *n == collection);
    let items = file
        .map(|(_, _, items)| items.as_slice())
        .unwrap_or_default();
    items
        .iter()
        .filter(|v| v["folder"] == json!(dir))
        .map(|v| v["name"].as_str().unwrap_or_default().to_string())
        .collect()
}

fn defined(c: &Converted) -> Vec<String> {
    let setup = c
        .files
        .iter()
        .find(|(d, _, _)| d == "tenant/setup")
        .unwrap();
    setup
        .2
        .iter()
        .map(|v| v["name"].as_str().unwrap().to_string())
        .collect()
}

/// Without the flag every device group is converted and the output
/// says nothing of a selection.
#[test]
fn without_the_flag_everything_is_converted_as_before() {
    let c = convert(&tree(), &defaults()).unwrap();
    let names: Vec<&str> = folders(&c).iter().map(|(f, _)| *f).collect();
    assert_eq!(
        names,
        [
            "All",
            "DG-P",
            "DG-P-firewalls",
            "DG-X",
            "DG-A",
            "DG-B",
            "DG-A1"
        ]
    );
    assert!(c.report.roles.is_empty() && c.report.left_out_groups == 0);
    assert!(c.report.left_templates.is_empty());
    let text = c.report.render(true);
    assert!(
        !text.contains("selected") && !text.contains("left out: "),
        "{text}"
    );
    assert!(c.report.notes.iter().all(|n| !n.contains("--device-group")));
}

#[test]
fn a_leaf_brings_the_groups_above_it_and_shared() {
    let c = convert(&tree(), &only(&["DG-A1"])).unwrap();
    assert_eq!(
        folders(&c),
        [
            ("All", Some(ROLE_ABOVE)),
            ("DG-P", Some(ROLE_ABOVE)),
            ("DG-A", Some(ROLE_ABOVE)),
            ("DG-A1", Some(ROLE_SELECTED)),
        ]
    );
    assert_eq!(c.report.left_out_groups, 2);
    assert_eq!(c.manifest.filter, ["All", "DG-P", "DG-A", "DG-A1"]);
    assert_eq!(defined(&c), ["DG-A", "DG-A1", "DG-P"]);
    // The groups above are converted in full, with their templates.
    assert_eq!(own(&c, "All", "addresses"), ["addr-shared"]);
    assert_eq!(own(&c, "DG-P", "addresses"), ["addr-DG-P"]);
    assert_eq!(own(&c, "DG-A", "security-rules"), ["R"]);
    assert_eq!(own(&c, "DG-A1", "variables"), ["$v-T-A1"]);
    // Nothing of the groups left out, and no line that calls their
    // templates unreferenced.
    let all = c.files.iter().flat_map(|(_, _, items)| items.iter());
    let text: String = all.map(Value::to_string).collect();
    assert!(!text.contains("DG-B") && !text.contains("DG-X"), "{text}");
    assert!(!text.contains("T-B") && !text.contains("T-X"), "{text}");
    let lines = &c.report.not_converted;
    assert!(
        lines
            .iter()
            .all(|l| !l.contains("no device group references")),
        "{lines:?}"
    );
    assert_eq!(
        c.report.notes,
        [
            "3 folder(s) are converted only because a selected device group is below them \
                 (`All`, `DG-P`, `DG-A`); an import creates their objects and rules too \
                 (--device-group-only leaves their content out)",
            "2 device group(s) and 3 template stack(s) or template(s) that only left-out \
                 device groups reference are left out (--device-group)",
            "2 template object(s) of folder `DG-P` are left out: only the firewalls \
                 assigned directly to that device group get them, and the device group is \
                 converted only because a selected one is below it (--device-group); name it \
                 with --device-group to get them in the folder `DG-P-firewalls`",
        ]
    );
}

/// The template objects that cannot stay in the folder of DG-P belong
/// to the firewalls assigned directly to DG-P. When DG-P is converted
/// only because a selected group is below it, those firewalls are not
/// selected: the objects get no folder and are counted in a note.
#[test]
fn a_group_that_is_only_above_a_selected_one_gets_no_firewalls_folder() {
    let whole = convert(&tree(), &defaults()).unwrap();
    let lost = own(&whole, "DG-P-firewalls", "variables");
    assert_eq!(lost, ["$v-T-P"]);
    for names in [&["DG-A1"][..], &["DG-A"][..], &["DG-B", "DG-X"][..]] {
        let c = convert(&tree(), &only(names)).unwrap();
        let listed: Vec<&str> = folders(&c).iter().map(|(f, _)| *f).collect();
        assert!(!listed.contains(&"DG-P-firewalls"), "{names:?}: {listed:?}");
        assert!(!c.manifest.filter.iter().any(|f| f.contains("firewalls")));
        assert!(!defined(&c).iter().any(|f| f.contains("firewalls")));
        let all = c.files.iter().flat_map(|(_, _, items)| items.iter());
        let text: String = all.map(Value::to_string).collect();
        assert!(
            !text.contains("firewalls") && !text.contains("$v-T-P"),
            "{text}"
        );
        let note = "2 template object(s) of folder `DG-P` are left out: only the firewalls \
                        assigned directly to that device group get them, and the device group \
                        is converted only because a selected one is below it (--device-group); \
                        name it with --device-group to get them in the folder `DG-P-firewalls`";
        assert!(
            c.report.notes.iter().any(|n| n == note),
            "{names:?}: {:#?}",
            c.report.notes
        );
        let shown = c.report.render(false);
        assert!(shown.contains(&format!("note: {note}\n")), "{shown}");
        let placed = &c.report.placed;
        assert_eq!(placed.len(), 1, "{placed:#?}");
        assert!(
            placed[0].starts_with("2 template object(s) of folder `DG-P` are not placed in it")
                && placed[0].ends_with("so they are left out (--device-group)"),
            "{placed:#?}"
        );
    }
    // What stays in the folder of the group above is still converted,
    // and the selected folder keeps its own template config.
    let c = convert(&tree(), &only(&["DG-A1"])).unwrap();
    assert_eq!(own(&c, "DG-P", "addresses"), ["addr-DG-P"]);
    assert_eq!(own(&c, "DG-A1", "variables"), ["$v-T-A1"]);
    // A selected group keeps the folder for its own firewalls.
    let c = convert(&tree(), &only(&["DG-P"])).unwrap();
    assert_eq!(own(&c, "DG-P-firewalls", "variables"), ["$v-T-P"]);
    assert!(c
        .report
        .notes
        .iter()
        .all(|n| !n.contains("are left out: only")));
}

/// A selected rule that names a zone which only the firewalls of a
/// group above would get is told so, with or without that folder.
#[test]
fn a_selected_rule_that_names_a_zone_of_the_left_out_firewalls_gets_a_needed_line() {
    let zone = "<vsys><entry name='vsys1'><zone><entry name='Z-P'><network><layer3/>\
                    </network></entry></zone></entry></vsys>";
    let with_zone = template("T-P").replace(
        "<network><interface>",
        &format!("{zone}<network><interface>"),
    );
    let rule = "<pre-rulebase><security><rules><entry name='R1'><from><member>Z-P</member>\
                    </from><to><member>any</member></to><source><member>any</member></source>\
                    <destination><member>any</member></destination><application>\
                    <member>any</member></application><service><member>any</member></service>\
                    <action>allow</action></entry></rules></security></pre-rulebase>";
    let groups: String = [group("DG-P", "T-P", ""), group("DG-A1", "T-A1", rule)].concat();
    let root = xml::parse(&format!(
        "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
             {groups}</device-group><template>{with_zone}{}</template></entry></devices>\
             <readonly><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG-P'/><entry name='DG-A1'><parent-dg>DG-P</parent-dg></entry>\
             </device-group></entry></devices></readonly></config>",
        template("T-A1")
    ))
    .unwrap();
    let whole = convert(&root, &defaults()).unwrap();
    assert_eq!(own(&whole, "DG-P-firewalls", "zones"), ["Z-P"]);
    let c = convert(&root, &only(&["DG-A1"])).unwrap();
    let all = c.files.iter().flat_map(|(_, _, items)| items.iter());
    assert!(all.filter(|v| v["name"] == json!("Z-P")).count() == 0);
    let text = c.report.render(false);
    assert!(
        text.contains(
            "needed: security-rules name the zones `Z-P`, which the conversion \
                           does not define"
        ),
        "{text}"
    );
}

#[test]
fn a_middle_group_brings_its_subtree_and_what_is_above_it() {
    let c = convert(&tree(), &only(&["DG-A"])).unwrap();
    assert_eq!(
        folders(&c),
        [
            ("All", Some(ROLE_ABOVE)),
            ("DG-P", Some(ROLE_ABOVE)),
            ("DG-A", Some(ROLE_SELECTED)),
            ("DG-A1", Some(ROLE_SELECTED)),
        ]
    );
    assert_eq!(c.report.left_out_groups, 2);
}

#[test]
fn two_names_select_two_branches() {
    let c = convert(&tree(), &only(&["DG-B", "DG-X"])).unwrap();
    assert_eq!(
        folders(&c),
        [
            ("All", Some(ROLE_ABOVE)),
            ("DG-P", Some(ROLE_ABOVE)),
            ("DG-X", Some(ROLE_SELECTED)),
            ("DG-B", Some(ROLE_SELECTED)),
        ]
    );
    assert_eq!(c.report.left_out_groups, 2);
    // The stack of DG-X and its template are converted.
    assert_eq!(own(&c, "DG-X", "variables"), ["$v-T-X"]);
    let left: Vec<&str> = c.report.left_templates.iter().map(String::as_str).collect();
    assert_eq!(left, ["T-A1"]);
}

/// A named group above another named one covers it: the whole subtree
/// of the upper one is selected.
#[test]
fn a_name_above_another_name_selects_the_whole_subtree() {
    let c = convert(&tree(), &only(&["DG-A1", "DG-P"])).unwrap();
    assert_eq!(
        folders(&c),
        [
            ("All", Some(ROLE_ABOVE)),
            ("DG-P", Some(ROLE_SELECTED)),
            ("DG-P-firewalls", Some(ROLE_SELECTED)),
            ("DG-A", Some(ROLE_SELECTED)),
            ("DG-B", Some(ROLE_SELECTED)),
            ("DG-A1", Some(ROLE_SELECTED)),
        ]
    );
    assert_eq!(c.report.left_out_groups, 1);
    assert_eq!(
        c.report.notes,
        [
            "1 folder(s) are converted only because a selected device group is below them \
                 (`All`); an import creates their objects and rules too (--device-group-only \
                 leaves their content out)",
            "1 device group(s) and 2 template stack(s) or template(s) that only left-out \
                 device groups reference are left out (--device-group)",
        ]
    );
}

/// The names are Panorama names, also when the folders get other names.
#[test]
fn the_names_are_panorama_names_before_mapping_and_prefix() {
    let opts = Options {
        prefix: "pan-".to_string(),
        device_groups: vec![("DG-A1".to_string(), "Leaf".to_string())],
        ..only(&["DG-A1"])
    };
    let c = convert(&tree(), &opts).unwrap();
    assert_eq!(
        folders(&c),
        [
            ("All", Some(ROLE_ABOVE)),
            ("pan-DG-P", Some(ROLE_ABOVE)),
            ("pan-DG-A", Some(ROLE_ABOVE)),
            ("Leaf", Some(ROLE_SELECTED)),
        ]
    );
    let Err(e) = convert(&tree(), &only(&["pan-DG-A"])) else {
        panic!("a folder name was taken for a device group");
    };
    assert!(e.to_string().starts_with("--device-group names `pan-DG-A`"));
}

#[test]
fn a_name_that_is_no_device_group_is_an_error_that_lists_the_groups() {
    let Err(e) = convert(&tree(), &only(&["DG-A", "DG\u{202e}Z"])) else {
        panic!("converted");
    };
    assert_eq!(
        e.to_string(),
        "--device-group names `DG\\u{202e}Z`, which is no device group of this config; the \
             device groups are `DG-A`, `DG-A1`, `DG-B`, `DG-P`, `DG-X`"
    );
}

/// A group left out is not checked for a folder name every tenant has.
#[test]
fn a_group_left_out_is_not_checked_for_its_folder_name() {
    let doc = "<config><shared/><devices><entry name='p'><device-group>\
                   <entry name='Mobile Users'/><entry name='DG'/></device-group></entry>\
                   </devices></config>";
    let root = xml::parse(doc).unwrap();
    assert!(convert(&root, &defaults()).is_err());
    let c = convert(&root, &only(&["DG"])).unwrap();
    assert_eq!(c.report.left_out_groups, 1);
    assert!(convert(&root, &only(&["Mobile Users"])).is_err());
}

/// `--device-group-only`: the folders above keep their place and lose
/// their content, the selected group keeps its template config, and
/// what its objects name in the content that was left out is listed.
#[test]
fn folder_only_leaves_out_the_content_above_and_lists_what_is_needed() {
    let c = convert(&tree(), &folder_only(&["DG-A"])).unwrap();
    assert_eq!(
        folders(&c),
        [
            ("All", Some(ROLE_FOLDER_ONLY)),
            ("DG-P", Some(ROLE_FOLDER_ONLY)),
            ("DG-A", Some(ROLE_SELECTED)),
            ("DG-A1", Some(ROLE_SELECTED)),
        ]
    );
    // The chain of folders is still defined.
    assert_eq!(defined(&c), ["DG-A", "DG-A1", "DG-P"]);
    for dir in ["All", "DG-P"] {
        let held: usize = c
            .files
            .iter()
            .filter(|(d, _, _)| d == dir)
            .map(|(_, _, items)| items.len())
            .sum();
        assert_eq!(held, 0, "{dir}");
    }
    // The selected folder lists no copy of what was left out.
    let listed = &c
        .files
        .iter()
        .find(|(d, n, _)| d == "DG-A" && *n == "addresses")
        .unwrap()
        .2;
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(own(&c, "DG-A", "addresses"), ["addr-DG-A"]);
    // The template config of a selected group stays, and the one of
    // a group that keeps only its folder is left out with it.
    assert_eq!(own(&c, "DG-A1", "variables"), ["$v-T-A1"]);
    assert_eq!(own(&c, "DG-A1", "loopback-interfaces"), ["$loopback.1"]);
    assert!(c.report.folders.iter().all(|(f, _)| f != "DG-P-firewalls"));

    // A selected group that references a stack keeps it.
    let x = convert(&tree(), &folder_only(&["DG-X"])).unwrap();
    assert_eq!(
        folders(&x),
        [
            ("All", Some(ROLE_FOLDER_ONLY)),
            ("DG-X", Some(ROLE_SELECTED))
        ]
    );
    assert_eq!(own(&x, "DG-X", "variables"), ["$v-T-X"]);
    assert_eq!(x.report.left_out_groups, 4);
    let text = c.report.render(true);
    for line in [
        "  All (from shared, above a selected device group, folder only)\n",
        "  DG-A (from device group DG-A, selected)\n",
        "  left out: 2 device group(s) that --device-group does not cover\n",
        "needed: security-rules name the addresses `addr-DG-P`, `addr-shared`, which \
             `shared` or a device group above defines and --device-group-only left out; the \
             tenant must have them in the folder of the object that names them or above it\n",
        "needed: security-rules name the tags `t-shared`, which `shared` or a device group \
             above defines and --device-group-only left out; the tenant must have them in the \
             folder of the object that names them or above it\n",
        "note: --device-group-only: the content of 2 folder(s) above the selected device \
             groups is left out (`All`, `DG-P`); the folders are kept so the selected ones \
             have a place, and what the selected objects name there is listed under \
             `needed:`\n",
        "note: 2 device group(s) and 4 template stack(s) or template(s) that only left-out \
             device groups reference are left out (--device-group)\n",
    ] {
        assert!(text.contains(line), "missing {line:?} in\n{text}");
    }
    assert!(!text.contains("addr-DG-A`"), "{text}");
    assert!(!text.contains("no device group references"), "{text}");
}

/// Without `--device-group-only` nothing is listed as needed: what the
/// rule names is converted above it.
#[test]
fn a_selection_with_its_ancestors_needs_nothing() {
    let c = convert(&tree(), &only(&["DG-A"])).unwrap();
    assert!(c.report.left_out_names.is_empty());
    let listed = &c
        .files
        .iter()
        .find(|(d, n, _)| d == "DG-A" && *n == "addresses")
        .unwrap()
        .2;
    assert_eq!(listed.len(), 3, "{listed:?}");
}

/// Mutation review of item 33: a group that `--shared-needed` keeps
/// only because a selected one is below it gets no folder for its own
/// firewalls either.
#[test]
fn mut33_a_needed_group_gets_no_firewalls_folder() {
    let opts = Options {
        shared_needed: true,
        ..only(&["DG-A1"])
    };
    let c = convert(&tree(), &opts).unwrap();
    assert_eq!(c.report.roles.get("DG-P").copied(), Some(ROLE_NEEDED));
    let listed: Vec<&str> = folders(&c).iter().map(|(f, _)| *f).collect();
    assert!(!listed.contains(&"DG-P-firewalls"), "{listed:?}");
    assert!(!defined(&c).iter().any(|f| f.contains("firewalls")));
}
