use super::*;
use crate::json::json;

fn addr(name: &str, tag: &str) -> String {
    let tag = match tag {
        "" => String::new(),
        t => format!("<tag><member>{t}</member></tag>"),
    };
    format!("<entry name='{name}'><fqdn>{name}.example.com</fqdn>{tag}</entry>")
}

fn rule(name: &str, sources: &[&str], tag: &str) -> String {
    let sources: String = sources
        .iter()
        .map(|s| format!("<member>{s}</member>"))
        .collect();
    let tag = match tag {
        "" => String::new(),
        t => format!("<tag><member>{t}</member></tag>"),
    };
    format!(
        "<pre-rulebase><security><rules><entry name='{name}'><from><member>any</member>\
             </from><to><member>any</member></to><source>{sources}</source><destination>\
             <member>any</member></destination><application><member>any</member>\
             </application><service><member>any</member></service><action>allow</action>\
             {tag}</entry></rules></security></pre-rulebase>"
    )
}

/// `shared`, DG-P above DG-A and DG-B. DG-A's rule names objects of
/// `shared`, of DG-P, and its own; `shared` has a rule of its own, a
/// group that names an address, and a dynamic group.
fn tree(filter: &str, more_a: &str) -> Element {
    let shared = format!(
        "<shared><address>{}{}{}{}{}{}</address><address-group>\
             <entry name='g-chain'><static><member>a-chain</member></static></entry>\
             <entry name='g-dyn'><dynamic><filter>{filter}</filter></dynamic></entry>\
             </address-group><tag><entry name='t-used'/><entry name='t-dyn'/>\
             <entry name='t-other'/><entry name='t-unused'/></tag>{}</shared>",
        addr("a-used", ""),
        addr("a-unused", ""),
        addr("a-rule", ""),
        addr("a-dyn", "t-dyn"),
        addr("a-chain", ""),
        addr("a-other", "t-other"),
        rule("SR", &["a-rule"], ""),
    );
    let groups = format!(
        "<entry name='DG-P'><reference-templates><member>T-P</member>\
             </reference-templates><address>{}{}</address></entry>\
             <entry name='DG-A'><address>{}</address>{}{more_a}</entry>\
             <entry name='DG-B'><address>{}</address>{}</entry>",
        addr("p-used", ""),
        addr("p-unused", ""),
        addr("own-a", ""),
        rule(
            "R",
            &["a-used", "p-used", "g-chain", "g-dyn", "own-a"],
            "t-used"
        ),
        addr("own-b", ""),
        rule("RB", &["a-used", "own-b"], ""),
    );
    xml::parse(&format!(
        "<config>{shared}<devices><entry name='localhost.localdomain'><device-group>\
             {groups}</device-group><template><entry name='T-P'><config><devices>\
             <entry name='localhost.localdomain'><network><interface><loopback><units>\
             <entry name='loopback.1'><comment>p</comment></entry></units></loopback>\
             </interface></network></entry></devices></config></entry></template></entry>\
             </devices><readonly><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG-P'/><entry name='DG-A'><parent-dg>DG-P</parent-dg></entry>\
             <entry name='DG-B'><parent-dg>DG-P</parent-dg></entry></device-group></entry>\
             </devices></readonly></config>"
    ))
    .unwrap()
}

fn needed(groups: &[&str]) -> Options {
    Options {
        shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
        only_groups: groups.iter().map(|g| g.to_string()).collect(),
        shared_needed: true,
        ..Options::default()
    }
}

fn own(c: &Converted, dir: &str, collection: &str) -> Vec<String> {
    let file = c
        .files
        .iter()
        .find(|(d, n, _)| d == dir && *n == collection);
    let items = file.map(|(_, _, i)| i.as_slice()).unwrap_or_default();
    let mut names: Vec<String> = items
        .iter()
        .filter(|v| v["folder"] == json!(dir))
        .map(|v| v["name"].as_str().unwrap_or_default().to_string())
        .collect();
    names.sort();
    names
}

/// Review of item 46: failing tests for what the bug review found.
mod rev46_bugs {
    use super::*;

    fn whole(exclude: &[&str]) -> Options {
        Options {
            shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
            exclude: exclude.iter().map(|e| e.to_string()).collect(),
            ..Options::default()
        }
    }

    /// `shared`, and one device group `DG` that references the
    /// template `T`: `shared` and `group` are the children of those
    /// elements, `tshared` and `network` the children of the
    /// template's `config/shared` and `network`.
    fn cfg(shared: &str, group: &str, tshared: &str, network: &str) -> Element {
        xml::parse(&format!(
            "<config><shared>{shared}</shared><devices><entry name='localhost.localdomain'>\
                 <device-group><entry name='DG'><reference-templates><member>T</member>\
                 </reference-templates>{group}</entry></device-group><template>\
                 <entry name='T'><config><shared>{tshared}</shared><devices>\
                 <entry name='localhost.localdomain'><network>{network}</network></entry>\
                 </devices></config></entry></template></entry></devices><readonly><devices>\
                 <entry name='localhost.localdomain'><device-group><entry name='DG'/>\
                 </device-group></entry></devices></readonly></config>"
        ))
        .unwrap()
    }

    fn unused(c: &Converted, collection: &str) -> Vec<String> {
        let found = c
            .report
            .unused
            .iter()
            .filter(|((_, n), _)| *n == collection);
        found.flat_map(|(_, names)| names.iter().cloned()).collect()
    }

    /// An interface management profile that a loopback interface (or a
    /// tunnel, VLAN, or aggregate interface, or a subinterface) names
    /// is converted into that interface's `interface_management_profile`
    /// and is in use. `named_by` follows that field only as
    /// `layer3.interface_management_profile` of an ethernet interface,
    /// so the report calls the profile unused and points at --exclude.
    #[test]
    fn rev46_bug_a_management_profile_a_loopback_interface_names_is_not_unused() {
        let root = cfg(
            "",
            "",
            "",
            "<interface><loopback><units><entry name='loopback.1'>\
                 <interface-management-profile>M</interface-management-profile></entry></units>\
                 </loopback></interface><profiles><interface-management-profile>\
                 <entry name='M'><ping>yes</ping></entry></interface-management-profile>\
                 </profiles>",
        );
        let c = convert(&root, &whole(&[])).unwrap();
        // The converted interface does name the profile.
        let names_it = c.files.iter().any(|(_, n, items)| {
            *n == "loopback-interfaces"
                && items
                    .iter()
                    .any(|v| v["interface_management_profile"] == json!("M"))
        });
        assert!(names_it, "the loopback interface names M");
        assert_eq!(
            unused(&c, "interface-management-profiles"),
            Vec::<String>::new(),
            "{}",
            c.report.render(true)
        );
    }

    /// An address object that an interface takes its IP address from
    /// (`<ip><entry name='fw-ip'/></ip>`, which PAN-OS allows) is
    /// named by the converted interface and is reported as unused.
    #[test]
    fn rev46_bug_an_address_an_interface_takes_its_ip_from_is_not_unused() {
        let root = cfg(
            "",
            &format!("<address>{}</address>", addr("fw-ip", "")),
            "",
            "<interface><loopback><units><entry name='loopback.1'><ip>\
                 <entry name='fw-ip'/></ip></entry></units></loopback></interface>",
        );
        let c = convert(&root, &whole(&[])).unwrap();
        let names_it = c.files.iter().any(|(_, n, items)| {
            *n == "loopback-interfaces"
                && items.iter().any(|v| v["ip"][0]["name"] == json!("fw-ip"))
        });
        assert!(names_it, "the loopback interface names fw-ip");
        assert_eq!(
            unused(&c, "addresses"),
            Vec::<String>::new(),
            "{}",
            c.report.render(true)
        );
    }

    /// The certificate an IKE gateway authenticates with
    /// (`authentication.certificate.local_certificate`) is named by a
    /// converted object, and the `certificates:` line says `Not named`.
    #[test]
    fn rev46_bug_the_certificate_of_an_ike_gateway_is_listed_as_named() {
        let root = cfg(
            "",
            "",
            "<certificate><entry name='vpn-cert'><common-name>vpn</common-name></entry>\
                 </certificate>",
            "<ike><gateway><entry name='GW'><authentication><certificate>\
                 <local-certificate><name>vpn-cert</name></local-certificate></certificate>\
                 </authentication><peer-address><ip>203.0.113.9</ip></peer-address></entry>\
                 </gateway></ike>",
        );
        let c = convert(&root, &whole(&[])).unwrap();
        let names_it = c.files.iter().any(|(_, n, items)| {
            *n == "ike-gateways"
                && items.iter().any(|v| {
                    v["authentication"]["certificate"]["local_certificate"]
                        ["local_certificate_name"]
                        == json!("vpn-cert")
                })
        });
        assert!(names_it, "the gateway names the certificate");
        let certs: Vec<&(String, bool)> = c.report.certificates.values().flatten().collect();
        assert_eq!(certs, [&("vpn-cert".to_string(), true)]);
    }

    /// A device group overrides a shared address of the same name, and
    /// its rule names it. With the group's own object excluded the
    /// name still resolves, in the conversion itself: the group's file
    /// lists the copy of the shared address. The warning says that an
    /// import creates the rule only when the tenant has such an object.
    #[test]
    fn rev46_bug_a_name_that_still_resolves_in_a_folder_above_gets_no_warning() {
        let root = cfg(
            &format!("<address>{}</address>", addr("web", "")),
            &format!(
                "<address>{}</address>{}",
                addr("web", ""),
                rule("R", &["web"], "")
            ),
            "",
            "",
        );
        let c = convert(&root, &whole(&["DG/addresses/web"])).unwrap();
        assert_eq!(c.report.excluded, ["DG/addresses/web"]);
        // The folder of the rule still lists an address `web`.
        let file = c
            .files
            .iter()
            .find(|(d, n, _)| d == "DG" && *n == "addresses")
            .unwrap();
        assert!(file.2.iter().any(|v| v["name"] == json!("web")));
        let text = c.report.render(true);
        assert!(!text.contains("--exclude left out"), "{text}");
    }

    /// A profile group names an anti-spyware profile with DNS
    /// policies, from which a DNS security profile of its name is
    /// converted. With the anti-spyware profile excluded,
    /// `link_profiles` (which runs after `note_unused`) still gives
    /// the group that DNS security profile, so the profile is named by
    /// a converted object in the snapshot and is reported as unused.
    #[test]
    fn rev46_bug_the_dns_profile_a_group_ends_up_naming_is_not_unused() {
        let shared = "<profiles><spyware><entry name='S'><botnet-domains><sinkhole>\
                 <ipv4-address>pan-sinkhole-default-ip</ipv4-address></sinkhole>\
                 </botnet-domains></entry></spyware></profiles><profile-group>\
                 <entry name='G'><spyware><member>S</member></spyware></entry></profile-group>\
                 <pre-rulebase><security><rules><entry name='R'><from><member>any</member>\
                 </from><to><member>any</member></to><source><member>any</member></source>\
                 <destination><member>any</member></destination><application>\
                 <member>any</member></application><service><member>any</member></service>\
                 <action>allow</action><profile-setting><group><member>G</member></group>\
                 </profile-setting></entry></rules></security></pre-rulebase>";
        let root = cfg(shared, "", "", "");
        let c = convert(&root, &whole(&["anti-spyware-profiles/S"])).unwrap();
        let group = c
            .files
            .iter()
            .filter(|(_, n, _)| *n == "profile-groups")
            .flat_map(|(_, _, items)| items)
            .find(|v| v["name"] == json!("G"))
            .expect("the group");
        assert_eq!(group["dns_security"], json!(["S"]), "the group names it");
        assert_eq!(
            unused(&c, "dns-security-profiles"),
            Vec::<String>::new(),
            "{}",
            c.report.render(true)
        );
    }

    /// The DNS security profile converted from an anti-spyware profile
    /// can be excluded. The anti-spyware profile holds no field that
    /// names it (only `link_profiles` puts it into a group), so its
    /// create does not depend on the tenant having that DNS security
    /// profile, which is what the warning says.
    #[test]
    fn rev46_bug_an_excluded_dns_profile_gives_no_warning_about_its_spyware_profile() {
        let shared = "<profiles><spyware><entry name='S'><botnet-domains><sinkhole>\
                 <ipv4-address>pan-sinkhole-default-ip</ipv4-address></sinkhole>\
                 </botnet-domains></entry></spyware></profiles>";
        let root = cfg(shared, "", "", "");
        let c = convert(&root, &whole(&["dns-security-profiles/S"])).unwrap();
        assert_eq!(c.report.excluded, ["All/dns-security-profiles/S"]);
        let text = c.report.render(true);
        assert!(
            !text.contains("which All/anti-spyware-profiles/S still name(s)"),
            "{text}"
        );
    }

    /// With `--shared-needed` the warning names a referrer that
    /// `keep_needed` then leaves out: the group `g-chain` of `shared`
    /// is named by nothing the selection keeps, so no converted object
    /// names the excluded address.
    #[test]
    fn rev46_bug_a_warning_names_no_object_that_shared_needed_leaves_out() {
        let opts = Options {
            exclude: vec!["addresses/a-chain".to_string()],
            ..needed(&["DG-B"])
        };
        let c = convert(&tree("'t-dyn'", ""), &opts).unwrap();
        assert_eq!(own(&c, "All", "address-groups"), Vec::<String>::new());
        let text = c.report.render(true);
        assert!(!text.contains("All/address-groups/g-chain still"), "{text}");
    }

    /// The docs say `<folder>/<collection>/<name>` leaves an object out
    /// in one converted folder. For a folder whose name is a
    /// collection name (a device group called `tags`) the value is
    /// read as collection `tags` and name `addresses/x`, and fails.
    #[test]
    fn rev46_bug_an_object_of_a_folder_named_like_a_collection_can_be_excluded() {
        let root = xml::parse(&format!(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='tags'><address>{}</address></entry></device-group></entry>\
                 </devices></config>",
            addr("x", "")
        ))
        .unwrap();
        let c = convert(&root, &whole(&["tags/addresses/x"]));
        let c = c
            .map_err(|e| format!("{e:#}"))
            .expect("the value names tags/addresses/x");
        assert_eq!(c.report.excluded, ["tags/addresses/x"]);
    }

    /// The verbose `unused:` line says that a filter of a dynamic
    /// group is not followed, while `reach` follows the filter of a
    /// dynamic address group (and the docs say so).
    #[test]
    fn rev46_bug_the_unused_line_does_not_say_dynamic_filters_are_not_followed() {
        let c = convert(&tree("'t-dyn'", ""), &whole(&[])).unwrap();
        // `a-dyn` and `t-dyn` are used only through the filter.
        assert!(!unused(&c, "addresses").contains(&"a-dyn".to_string()));
        assert!(!unused(&c, "tags").contains(&"t-dyn".to_string()));
        let text = c.report.render(true);
        assert!(
            !text.contains("a filter of a dynamic group and a few profile fields are not"),
            "{text}"
        );
    }
}

/// Bug review of item 54 (certificates with private keys).
mod rev54_bugs {
    use super::*;

    /// Since item 54 an import creates a certificate, from the
    /// certificate alone when the snapshot holds no key. The line
    /// `convert` prints about certificates must not say that an import
    /// never writes one and that the tenant must already have them.
    #[test]
    fn rev54_bug_convert_does_not_say_that_an_import_never_writes_a_certificate() {
        let root = xml::parse(
            "<config><shared><certificate><entry name='used'><common-name>a</common-name>\
                 </entry></certificate></shared><devices>\
                 <entry name='localhost.localdomain'/></devices></config>",
        )
        .unwrap();
        let options = Options {
            shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
            ..Options::default()
        };
        let c = convert(&root, &options).unwrap();
        let text = c.report.render(false);
        assert!(
            text.contains("certificates: folder `All` holds 1"),
            "{text}"
        );
        assert!(
            !text.contains("an import never writes a certificate"),
            "{text}"
        );
    }
}

/// Item 46: `--exclude`, and the objects nothing names.
mod exclude46 {
    use super::*;

    fn whole(exclude: &[&str]) -> Options {
        Options {
            shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
            exclude: exclude.iter().map(|e| e.to_string()).collect(),
            ..Options::default()
        }
    }

    fn refused(exclude: &[&str]) -> String {
        let result = convert(&tree("'t-dyn'", ""), &whole(exclude));
        format!("{:#}", result.err().expect("an error"))
    }

    #[test]
    fn an_excluded_object_is_left_out_and_listed() {
        let c = convert(
            &tree("'t-dyn'", ""),
            &whole(&[
                "addresses/a-unused",
                "DG-A/security-rules/R",
                "tags/t-unused",
            ]),
        )
        .unwrap();
        assert!(!own(&c, "All", "addresses").contains(&"a-unused".to_string()));
        assert!(own(&c, "All", "addresses").contains(&"a-used".to_string()));
        assert_eq!(own(&c, "DG-A", "security-rules"), Vec::<String>::new());
        assert_eq!(own(&c, "DG-B", "security-rules"), ["RB"]);
        assert_eq!(
            c.report.excluded,
            [
                "All/addresses/a-unused",
                "All/tags/t-unused",
                "DG-A/security-rules/R"
            ]
        );
        // No file below lists a copy of what was left out.
        for (dir, collection, items) in &c.files {
            for item in items {
                let gone = *collection == "addresses" && item["name"] == "a-unused";
                assert!(!gone, "{dir}/{collection}");
            }
        }
        let text = c.report.render(false);
        assert!(
            text.contains(
                "excluded: 3 object(s) left out with --exclude: All/addresses/a-unused, \
                     All/tags/t-unused, DG-A/security-rules/R\n"
            ),
            "{text}"
        );
        // Nothing named them, so no warning says that something still
        // names one. The rule that went gets a warning of its own.
        assert!(!text.contains("still name(s)"), "{text}");
        assert!(
            text.contains(
                "warning: --exclude left out the rule DG-A/security-rules/R (action allow), \
                     so it is not in the converted policy, and what it matched falls to the \
                     rules below it\n"
            ),
            "{text}"
        );
    }

    /// A value with a folder leaves the object of that folder out and
    /// keeps the one of the same name elsewhere.
    #[test]
    fn a_folder_limits_an_exclusion_to_that_folder() {
        let c = convert(&tree("'t-dyn'", ""), &whole(&["DG-B/addresses/own-b"])).unwrap();
        assert_eq!(own(&c, "DG-B", "addresses"), Vec::<String>::new());
        assert_eq!(own(&c, "DG-A", "addresses"), ["own-a"]);
        assert_eq!(c.report.excluded, ["DG-B/addresses/own-b"]);
        // The rule of that folder still names it.
        let text = c.report.render(false);
        assert!(
            text.contains(
                "warning: --exclude left out DG-B/addresses/own-b, which \
                     DG-B/security-rules/RB still name(s); an import creates what names it only \
                     when the tenant has an object of that name in that folder or above it, and \
                     what names it then uses the tenant's object, whatever that holds\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn a_value_that_matches_nothing_or_has_no_form_is_an_error() {
        assert!(refused(&["addresses/nope"]).contains("matches no converted object"));
        assert!(refused(&["addresses/A-USED"]).contains("matches no converted object"));
        assert!(refused(&["DG-A/addresses/own-b"]).contains("matches no converted object"));
        assert!(refused(&["Nowhere/addresses/own-a"])
            .contains("the conversion has no folder `Nowhere`"));
        for bad in [
            "a-used",
            "addresses/",
            "no-such/a-used",
            "DG-A/no-such/x",
            "",
        ] {
            let e = refused(&[bad]);
            assert!(
                e.contains("is not <collection>/<name> or <folder>/<collection>/<name>"),
                "{bad}: {e}"
            );
        }
        // An escape in a value does not reach the terminal.
        let e = refused(&["addresses/x\u{1b}[2J"]);
        assert!(!e.contains('\u{1b}'), "{e:?}");
    }

    /// A name may hold a slash, as an interface does, and a settings
    /// object goes by `settings`.
    #[test]
    fn a_name_with_a_slash_and_a_settings_object_can_be_excluded() {
        assert_eq!(
            exclusion("ethernet-interfaces/ethernet1/1").unwrap(),
            (None, "ethernet-interfaces", "ethernet1/1")
        );
        assert_eq!(
            exclusion("DG/ethernet-interfaces/ethernet1/1").unwrap(),
            (Some("DG"), "ethernet-interfaces", "ethernet1/1")
        );
        assert_eq!(
            exclusion("DG/service-settings/settings").unwrap(),
            (Some("DG"), "service-settings", "settings")
        );
        // A folder may be named like a collection.
        assert_eq!(
            exclusion("tags/addresses/x").unwrap(),
            (None, "tags", "addresses/x")
        );
    }

    /// With `--shared-needed` the objects above are kept by what names
    /// them, counted from the first of them; an exclusion among them
    /// does not shift that.
    #[test]
    fn an_exclusion_does_not_shift_what_shared_needed_keeps() {
        let opts = Options {
            exclude: vec!["addresses/a-used".to_string()],
            ..needed(&["DG-A"])
        };
        let c = convert(&tree("'t-dyn' or t-none", ""), &opts).unwrap();
        assert_eq!(own(&c, "All", "addresses"), ["a-chain", "a-dyn", "a-rule"]);
        assert_eq!(own(&c, "DG-P", "addresses"), ["p-used"]);
        assert_eq!(own(&c, "DG-P", "loopback-interfaces").len(), 1);
        let text = c.report.render(false);
        assert!(
            text.contains("--exclude left out All/addresses/a-used, which DG-A/security-rules/R"),
            "{text}"
        );
    }

    #[test]
    fn the_objects_nothing_names_are_reported() {
        let c = convert(&tree("'t-dyn'", ""), &whole(&[])).unwrap();
        let unused = |folder: &str, collection: &'static str| -> Vec<String> {
            let found = c.report.unused.get(&(folder.to_string(), collection));
            found.into_iter().flatten().cloned().collect()
        };
        // `a-dyn` carries the tag of a dynamic group a rule names;
        // `a-chain` is in a group a rule names; `a-other` and its tag
        // `t-other` hang on nothing.
        assert_eq!(unused("All", "addresses"), ["a-other", "a-unused"]);
        assert_eq!(unused("All", "tags"), ["t-other", "t-unused"]);
        assert_eq!(unused("All", "address-groups"), Vec::<String>::new());
        assert_eq!(unused("DG-P", "addresses"), ["p-unused"]);
        assert_eq!(unused("DG-A", "addresses"), Vec::<String>::new());
        // A rule and an interface are config by themselves.
        assert!(c.report.unused.keys().all(|(_, collection)| {
            !collection.contains("rules") && !collection.contains("interfaces")
        }));
        let short = c.report.render(false);
        assert!(
            short.contains(
                "unused: 5 object(s) that nothing in use names through a field the \
                     conversion follows (--verbose lists them; check one before you leave it \
                     out with --exclude)\n"
            ),
            "{short}"
        );
        let full = c.report.render(true);
        assert!(
            full.contains(
                "unused: All/addresses: nothing in use names `a-other`, `a-unused` \
                     through a field the conversion follows"
            ),
            "{full}"
        );
        assert!(!full.contains("unused: 5 object(s)"), "{full}");
    }

    /// What an excluded rule alone named becomes unused.
    #[test]
    fn what_only_an_excluded_rule_named_is_unused() {
        let c = convert(&tree("'t-dyn'", ""), &whole(&["DG-A/security-rules/R"])).unwrap();
        let names = &c.report.unused[&("DG-A".to_string(), "addresses")];
        assert!(names.contains("own-a"), "{names:?}");
    }

    /// The certificates of a folder are listed with whether a converted
    /// object names them, because an import never writes one.
    #[test]
    fn certificates_are_listed_by_whether_something_names_them() {
        let root = xml::parse(
            "<config><shared><certificate><entry name='used'><common-name>a</common-name>\
                 </entry><entry name='spare'><common-name>b</common-name></entry></certificate>\
                 <ssl-tls-service-profile><entry name='tls'><certificate>used</certificate>\
                 </entry></ssl-tls-service-profile></shared><devices>\
                 <entry name='localhost.localdomain'/></devices></config>",
        )
        .unwrap();
        let c = convert(&root, &whole(&[])).unwrap();
        assert_eq!(
            c.report.certificates["All"],
            [("used".to_string(), true), ("spare".to_string(), false)]
        );
        assert!(c
            .report
            .unused
            .keys()
            .all(|(_, collection)| *collection != "certificates"));
        let text = c.report.render(false);
        assert!(
            text.contains(
                "Named by converted objects: `used`. Not named through a field the \
                     conversion follows: `spare`\n"
            ),
            "{text}"
        );
    }
}

/// Security review of item 46.
mod rev46_sec {
    use super::*;

    fn whole(exclude: &[&str]) -> Options {
        Options {
            shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
            exclude: exclude.iter().map(|e| e.to_string()).collect(),
            ..Options::default()
        }
    }

    fn unused(c: &Converted, folder: &str, collection: &'static str) -> Vec<String> {
        let found = c.report.unused.get(&(folder.to_string(), collection));
        found.into_iter().flatten().cloned().collect()
    }

    /// `shared` and one device group `DG` that references the template
    /// `T`, whose `config/shared` and network config are given.
    fn with_template(shared: &str, group: &str, t_shared: &str, t_network: &str) -> Element {
        xml::parse(&format!(
            "<config><shared>{shared}</shared><devices>\
                 <entry name='localhost.localdomain'><device-group><entry name='DG'>\
                 <reference-templates><member>T</member></reference-templates>{group}</entry>\
                 </device-group><template><entry name='T'><config><shared>{t_shared}</shared>\
                 <devices><entry name='localhost.localdomain'><network>{t_network}</network>\
                 </entry></devices></config></entry></template></entry></devices><readonly>\
                 <devices><entry name='localhost.localdomain'><device-group><entry name='DG'/>\
                 </device-group></entry></devices></readonly></config>"
        ))
        .unwrap()
    }

    /// `a-dyn` is a member of the dynamic group `g-dyn` through its tag,
    /// and the rule `R` matches on `g-dyn`. `reach` knows that (the
    /// address is not `unused`), but the warning of `--exclude` follows
    /// `named_by` alone, so leaving the address out shrinks the group a
    /// rule matches on without a word.
    #[test]
    fn rev46_sec_excluding_a_member_of_a_dynamic_group_gets_a_warning() {
        let plain = convert(&tree("'t-dyn'", ""), &whole(&[])).unwrap();
        assert!(!unused(&plain, "All", "addresses").contains(&"a-dyn".to_string()));
        let c = convert(&tree("'t-dyn'", ""), &whole(&["addresses/a-dyn"])).unwrap();
        let text = c.report.render(true);
        let warned = text.lines().any(|l| {
            l.starts_with("warning:") && l.contains("All/addresses/a-dyn") && l.contains("g-dyn")
        });
        assert!(warned, "{text}");
    }

    /// The same for the tag itself: the filter of `g-dyn` names `t-dyn`
    /// and the warning names only the address that carries the tag.
    #[test]
    fn rev46_sec_excluding_a_tag_a_dynamic_filter_names_warns_about_the_group() {
        let c = convert(&tree("'t-dyn'", ""), &whole(&["tags/t-dyn"])).unwrap();
        let text = c.report.render(true);
        let warned = text.lines().any(|l| {
            l.starts_with("warning:") && l.contains("All/tags/t-dyn") && l.contains("g-dyn")
        });
        assert!(warned, "{text}");
    }

    /// The device group overrides the shared address `X` with a narrow
    /// one, and its rule matches on `X`. With the group's `X` left out
    /// the snapshot still holds the shared `X`, which the folder lists
    /// as a copy, so an import creates the rule and it matches the
    /// shared (wider) object. The warning says the opposite: that the
    /// rule is created only when the tenant has an object of that name.
    #[test]
    fn rev46_sec_an_exclusion_that_uncovers_an_object_above_says_so() {
        let root = xml::parse(&format!(
            "<config><shared><address><entry name='X'><ip-netmask>10.0.0.0/8</ip-netmask>\
                 </entry></address></shared><devices><entry name='localhost.localdomain'>\
                 <device-group><entry name='DG'><address><entry name='X'>\
                 <ip-netmask>10.1.1.1/32</ip-netmask></entry></address>{}</entry>\
                 </device-group></entry></devices><readonly><devices>\
                 <entry name='localhost.localdomain'><device-group><entry name='DG'/>\
                 </device-group></entry></devices></readonly></config>",
            rule("R", &["X"], "")
        ))
        .unwrap();
        let c = convert(&root, &whole(&["DG/addresses/X"])).unwrap();
        // The file of DG still lists an `X`: the copy of the shared one.
        let file = c
            .files
            .iter()
            .find(|(d, n, _)| d == "DG" && *n == "addresses")
            .unwrap();
        assert!(file.2.iter().any(|v| v["name"] == "X"));
        let text = c.report.render(true);
        let line = text
            .lines()
            .find(|l| l.starts_with("warning:") && l.contains("DG/addresses/X"))
            .unwrap_or_else(|| panic!("{text}"));
        assert!(line.contains("All/addresses/X"), "{line}");
        assert!(!line.contains("only when the tenant has"), "{line}");
    }

    /// A loopback interface names an interface management profile. The
    /// registry follows that field for ethernet interfaces only, so the
    /// profile is listed as `unused`, and leaving it out gets no warning.
    #[test]
    fn rev46_sec_a_management_profile_a_loopback_names_is_not_unused() {
        let network = "<interface><loopback><units><entry name='loopback.1'>\
                           <interface-management-profile>MGMT</interface-management-profile>\
                           </entry></units></loopback></interface><profiles>\
                           <interface-management-profile><entry name='MGMT'><ping>yes</ping>\
                           <permitted-ip><entry name='10.0.0.0/8'/></permitted-ip></entry>\
                           </interface-management-profile></profiles>";
        let c = convert(&with_template("", "", "", network), &whole(&[])).unwrap();
        let loopbacks: Vec<&Value> = c
            .files
            .iter()
            .filter(|(_, n, _)| *n == "loopback-interfaces")
            .flat_map(|(_, _, items)| items)
            .collect();
        assert!(
            loopbacks
                .iter()
                .any(|l| l["interface_management_profile"] == "MGMT"),
            "{loopbacks:?}"
        );
        let all: Vec<_> = c.report.unused.iter().collect();
        assert!(
            c.report
                .unused
                .iter()
                .all(|((_, collection), _)| *collection != "interface-management-profiles"),
            "{all:?}"
        );
    }

    #[test]
    fn rev46_sec_excluding_a_management_profile_a_loopback_names_gets_a_warning() {
        let network = "<interface><loopback><units><entry name='loopback.1'>\
                           <interface-management-profile>MGMT</interface-management-profile>\
                           </entry></units></loopback></interface><profiles>\
                           <interface-management-profile><entry name='MGMT'><ping>yes</ping>\
                           </entry></interface-management-profile></profiles>";
        let c = convert(
            &with_template("", "", "", network),
            &whole(&["interface-management-profiles/MGMT"]),
        )
        .unwrap();
        let text = c.report.render(true);
        assert!(text.contains("--exclude left out"), "{text}");
    }

    /// A log forwarding profile of `shared` sends to a syslog server
    /// profile that the template of `DG` defines. `place_dependents`
    /// (which runs after `note_unused`) moves the forwarding profile to
    /// `DG`, where it names the server profile; but names are resolved
    /// upward only and before that move, so the server profile is listed
    /// as `unused` and its exclusion gets no warning.
    #[test]
    fn rev46_sec_a_template_object_named_from_above_is_not_unused() {
        // A rule uses the forwarding profile. (The review's form had no
        // rule, so the profile was unused itself, and the server profile
        // that only an unused object names is unused too.)
        let logged = rule("R", &["any"], "").replace(
            "<action>allow</action>",
            "<action>allow</action><log-setting>LFP</log-setting>",
        );
        let shared = format!(
            "<log-settings><profiles><entry name='LFP'><match-list>\
                 <entry name='all'><log-type>traffic</log-type><filter>All Logs</filter>\
                 <send-syslog><member>SYS</member></send-syslog></entry></match-list>\
                 </entry></profiles></log-settings>{logged}"
        );
        let t_shared = "<log-settings><syslog><entry name='SYS'><server><entry name='s1'>\
                            <server>192.0.2.80</server></entry></server></entry></syslog>\
                            </log-settings>";
        let c = convert(&with_template(&shared, "", t_shared, ""), &whole(&[])).unwrap();
        // The forwarding profile ends up in DG, next to the server
        // profile it sends to.
        let profiles: Vec<&Value> = c
            .files
            .iter()
            .filter(|(d, n, _)| d == "DG" && *n == "log-forwarding-profiles")
            .flat_map(|(_, _, items)| items)
            .collect();
        assert!(
            profiles
                .iter()
                .any(|p| p["folder"] == "DG" && p["match_list"][0]["send_syslog"][0] == "SYS"),
            "{profiles:?}"
        );
        let all: Vec<_> = c.report.unused.iter().collect();
        assert!(
            c.report
                .unused
                .iter()
                .all(|((_, collection), _)| *collection != "syslog-server-profiles"),
            "{all:?}"
        );
    }

    #[test]
    fn rev46_sec_excluding_a_template_object_named_from_above_gets_a_warning() {
        let shared = "<log-settings><profiles><entry name='LFP'><match-list>\
                          <entry name='all'><log-type>traffic</log-type><filter>All Logs</filter>\
                          <send-syslog><member>SYS</member></send-syslog></entry></match-list>\
                          </entry></profiles></log-settings>";
        let t_shared = "<log-settings><syslog><entry name='SYS'><server><entry name='s1'>\
                            <server>192.0.2.80</server></entry></server></entry></syslog>\
                            </log-settings>";
        let c = convert(
            &with_template(shared, "", t_shared, ""),
            &whole(&["syslog-server-profiles/SYS"]),
        )
        .unwrap();
        let text = c.report.render(true);
        assert!(text.contains("--exclude left out"), "{text}");
    }

    /// The certificate an IKE gateway authenticates with is in use, and
    /// the `certificates:` line says `Not named`.
    #[test]
    fn rev46_sec_the_certificate_of_an_ike_gateway_is_named() {
        let t_shared = "<certificate><entry name='vpn-cert'><common-name>vpn</common-name>\
                            </entry></certificate>";
        let network = "<ike><gateway><entry name='GW'><authentication><certificate>\
                           <local-certificate><name>vpn-cert</name></local-certificate>\
                           </certificate></authentication><peer-address><ip>198.51.100.1</ip>\
                           </peer-address></entry></gateway></ike>";
        let c = convert(&with_template("", "", t_shared, network), &whole(&[])).unwrap();
        let gateways: Vec<&Value> = c
            .files
            .iter()
            .filter(|(_, n, _)| *n == "ike-gateways")
            .flat_map(|(_, _, items)| items)
            .collect();
        assert!(
            gateways.iter().any(|g| {
                g["authentication"]["certificate"]["local_certificate"]["local_certificate_name"]
                    == "vpn-cert"
            }),
            "{gateways:?}"
        );
        let certs: Vec<&(String, bool)> = c.report.certificates.values().flatten().collect();
        assert_eq!(certs, [&("vpn-cert".to_string(), true)]);
    }

    /// Leaving a deny rule out makes the converted policy allow what
    /// Panorama denied. The output lists the rule among the excluded
    /// objects, in the same line and words as an unused address, and
    /// no `warning:` line says that a rule is gone from the policy.
    #[test]
    fn rev46_sec_an_excluded_rule_gets_a_warning_of_its_own() {
        let deny = rule("DENY-BAD", &["a-used"], "").replace("allow", "deny");
        let root = xml::parse(&format!(
            "<config><shared><address>{}</address>{deny}</shared><devices>\
                 <entry name='localhost.localdomain'/></devices></config>",
            addr("a-used", "")
        ))
        .unwrap();
        let c = convert(&root, &whole(&["security-rules/DENY-BAD"])).unwrap();
        assert_eq!(c.report.excluded, ["All/security-rules/DENY-BAD"]);
        let text = c.report.render(false);
        let said = text
            .lines()
            .any(|l| l.starts_with("warning:") && l.contains("DENY-BAD"));
        assert!(said, "{text}");
    }
}

/// Mutation review of item 46.
mod rev46_mut {
    use super::*;

    fn whole(exclude: &[&str]) -> Options {
        Options {
            shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
            exclude: exclude.iter().map(|e| e.to_string()).collect(),
            ..Options::default()
        }
    }

    fn refused(exclude: &[&str]) -> String {
        let result = convert(&tree("'t-dyn'", ""), &whole(exclude));
        format!("{:#}", result.err().expect("an error"))
    }

    fn unused(c: &Converted, folder: &str, collection: &'static str) -> Vec<String> {
        let found = c.report.unused.get(&(folder.to_string(), collection));
        found.into_iter().flatten().cloned().collect()
    }

    /// A tag of the name `t-used` in DG-A too, which the rule of DG-A
    /// then means.
    const OWN_TAG: &str = "<tag><entry name='t-used'><color>color1</color></entry></tag>";

    /// A bidi override, which XML allows in a name and a terminal must
    /// not get.
    const RLO: char = '\u{202e}';

    #[test]
    fn rev46_mut_a_value_with_a_folder_needs_a_name() {
        let e = format!("{:#}", exclusion("DG-A/addresses/").unwrap_err());
        assert!(e.contains("is not <collection>/<name> or"), "{e}");
        let e = refused(&["DG-A/addresses/"]);
        assert!(e.contains("is not <collection>/<name> or"), "{e}");
    }

    /// A settings object has no name, and `settings` is the word for it.
    #[test]
    fn rev46_mut_a_settings_object_is_left_out_by_the_word_settings() {
        let root = xml::parse(
            "<config><shared><ssl-decrypt><forward-trust-certificate><rsa>CA</rsa>\
                 </forward-trust-certificate></ssl-decrypt></shared><devices>\
                 <entry name='localhost.localdomain'/></devices></config>",
        )
        .unwrap();
        let kept = convert(&root, &whole(&[])).unwrap();
        let held = |c: &Converted| {
            c.files
                .iter()
                .any(|(_, n, items)| *n == "ssl-decryption-settings" && !items.is_empty())
        };
        assert!(held(&kept));
        let c = convert(&root, &whole(&["ssl-decryption-settings/settings"])).unwrap();
        assert!(!held(&c));
        assert_eq!(c.report.excluded, ["All/ssl-decryption-settings/settings"]);
        let c = convert(&root, &whole(&["All/ssl-decryption-settings/settings"])).unwrap();
        assert!(!held(&c));
    }

    /// A rule that is left out with the address it names is no reason
    /// for a warning about that address.
    #[test]
    fn rev46_mut_a_referrer_that_is_left_out_too_gets_no_warning() {
        let c = convert(
            &tree("'t-dyn'", ""),
            &whole(&["DG-B/addresses/own-b", "DG-B/security-rules/RB"]),
        )
        .unwrap();
        assert_eq!(
            c.report.excluded,
            ["DG-B/addresses/own-b", "DG-B/security-rules/RB"]
        );
        let text = c.report.render(true);
        assert!(!text.contains("still name(s)"), "{text}");
    }

    /// A name resolves in the nearest folder: the rule of DG-A means
    /// the tag of DG-A, so the tag of the same name above is not named
    /// by it, for the warning and for the unused list.
    #[test]
    fn rev46_mut_a_name_means_the_object_of_the_nearest_folder() {
        let c = convert(&tree("'t-dyn'", OWN_TAG), &whole(&[])).unwrap();
        assert_eq!(unused(&c, "All", "tags"), ["t-other", "t-unused", "t-used"]);
        assert_eq!(unused(&c, "DG-A", "tags"), Vec::<String>::new());

        let c = convert(&tree("'t-dyn'", OWN_TAG), &whole(&["All/tags/t-used"])).unwrap();
        assert_eq!(c.report.excluded, ["All/tags/t-used"]);
        let text = c.report.render(true);
        assert!(!text.contains("--exclude left out"), "{text}");

        let c = convert(&tree("'t-dyn'", OWN_TAG), &whole(&["DG-A/tags/t-used"])).unwrap();
        assert_eq!(c.report.excluded, ["DG-A/tags/t-used"]);
        let text = c.report.render(true);
        assert!(
            text.contains(
                "warning: --exclude left out DG-A/tags/t-used, which DG-A/security-rules/R \
                     still name(s);"
            ),
            "{text}"
        );
    }

    /// A value without a folder leaves the object out of every folder
    /// that holds it, and the list is sorted.
    #[test]
    fn rev46_mut_a_value_without_a_folder_covers_every_folder_and_the_list_is_sorted() {
        let c = convert(&tree("'t-dyn'", OWN_TAG), &whole(&["tags/t-used"])).unwrap();
        assert_eq!(c.report.excluded, ["All/tags/t-used", "DG-A/tags/t-used"]);
        assert!(!own(&c, "All", "tags").contains(&"t-used".to_string()));
        assert_eq!(own(&c, "DG-A", "tags"), Vec::<String>::new());

        let c = convert(
            &tree("'t-dyn'", ""),
            &whole(&[
                "addresses/p-unused",
                "addresses/own-b",
                "addresses/own-a",
                "addresses/a-unused",
            ]),
        )
        .unwrap();
        assert_eq!(
            c.report.excluded,
            [
                "All/addresses/a-unused",
                "DG-A/addresses/own-a",
                "DG-B/addresses/own-b",
                "DG-P/addresses/p-unused"
            ]
        );
    }

    /// With `--shared-needed` only a folder's own objects are kept by
    /// what names them, counted from the first; its template objects
    /// stay. An exclusion of an own object lowers that count by one and
    /// an exclusion of a template object leaves it.
    #[test]
    fn rev46_mut_an_exclusion_keeps_the_line_between_own_and_template_objects() {
        let root = xml::parse(&format!(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG-P'><reference-templates><member>T-P</member>\
                 </reference-templates><log-settings><syslog><entry name='own-1'><server/>\
                 </entry><entry name='own-2'><server/></entry></syslog></log-settings></entry>\
                 <entry name='DG-A'>{}</entry></device-group><template><entry name='T-P'>\
                 <config><shared><log-settings><syslog><entry name='tpl-1'><server/></entry>\
                 <entry name='tpl-2'><server/></entry></syslog></log-settings></shared>\
                 </config></entry></template></entry></devices><readonly><devices>\
                 <entry name='localhost.localdomain'><device-group><entry name='DG-P'/>\
                 <entry name='DG-A'><parent-dg>DG-P</parent-dg></entry></device-group></entry>\
                 </devices></readonly></config>",
            rule("R", &["any"], "")
        ))
        .unwrap();
        let with = |exclude: &[&str]| {
            let opts = Options {
                exclude: exclude.iter().map(|e| e.to_string()).collect(),
                ..needed(&["DG-A"])
            };
            let c = convert(&root, &opts).unwrap();
            own(&c, "DG-P", "syslog-server-profiles")
        };
        assert_eq!(with(&[]), ["tpl-1", "tpl-2"]);
        assert_eq!(with(&["syslog-server-profiles/own-1"]), ["tpl-1", "tpl-2"]);
        assert_eq!(with(&["syslog-server-profiles/tpl-1"]), ["tpl-2"]);
        assert_eq!(
            with(&[
                "syslog-server-profiles/own-2",
                "syslog-server-profiles/tpl-2"
            ]),
            ["tpl-1"]
        );
    }

    /// `--exclude` works before `--shared-needed` decides what is
    /// needed, and the unused list is made after it.
    #[test]
    fn rev46_mut_an_exclusion_comes_before_shared_needed_and_the_unused_list_after() {
        let opts = Options {
            exclude: vec!["DG-A/security-rules/R".to_string()],
            ..needed(&["DG-A"])
        };
        let c = convert(&tree("'t-dyn'", ""), &opts).unwrap();
        assert_eq!(own(&c, "All", "addresses"), ["a-rule"]);
        assert_eq!(own(&c, "DG-P", "addresses"), Vec::<String>::new());

        let c = convert(&tree("'t-dyn'", ""), &needed(&["DG-A"])).unwrap();
        assert!(own(&c, "All", "addresses").contains(&"a-used".to_string()));
        let above: Vec<_> = c
            .report
            .unused
            .iter()
            .filter(|((folder, _), _)| folder == "All" || folder == "DG-P")
            .collect();
        assert!(above.is_empty(), "{above:?}");
    }

    /// Services, service groups, and profile groups are kinds that do
    /// something only when they are named.
    #[test]
    fn rev46_mut_services_and_profile_groups_nothing_names_are_unused() {
        let more = "<service><entry name='s-unused'><protocol><tcp><port>80</port></tcp>\
                        </protocol></entry><entry name='s-member'><protocol><tcp><port>81</port>\
                        </tcp></protocol></entry></service><service-group>\
                        <entry name='sg-unused'><members><member>s-member</member></members>\
                        </entry></service-group><profile-group><entry name='pg-unused'>\
                        <url-filtering><member>default</member></url-filtering></entry>\
                        </profile-group>";
        let c = convert(&tree("'t-dyn'", more), &whole(&[])).unwrap();
        assert_eq!(own(&c, "DG-A", "services"), ["s-member", "s-unused"]);
        assert_eq!(own(&c, "DG-A", "profile-groups"), ["pg-unused"]);
        assert_eq!(unused(&c, "DG-A", "services"), ["s-member", "s-unused"]);
        assert_eq!(unused(&c, "DG-A", "service-groups"), ["sg-unused"]);
        assert_eq!(unused(&c, "DG-A", "profile-groups"), ["pg-unused"]);
    }

    /// Every kind is a collection of the registry that is no rulebase
    /// and no settings object, and is listed once.
    #[test]
    fn rev46_mut_every_referenced_kind_is_a_named_collection_that_is_no_rulebase() {
        let mut seen = BTreeSet::new();
        for kind in REFERENCED_KINDS {
            let (_, c) = client::collection_named(kind).expect(kind);
            assert!(c.rulebase().is_none(), "{kind}");
            assert!(c.shape.identity != client::Identity::Single, "{kind}");
            assert!(seen.insert(*kind), "{kind} twice");
        }
        for kind in [
            "addresses",
            "address-groups",
            "services",
            "service-groups",
            "tags",
            "certificates",
            "profile-groups",
            "log-forwarding-profiles",
            "url-access-profiles",
        ] {
            assert!(REFERENCED_KINDS.contains(&kind), "{kind}");
        }
    }

    /// The report lines of a report that holds nothing of item 46, and
    /// the words for an empty certificate list.
    #[test]
    fn rev46_mut_the_report_says_nothing_about_what_it_does_not_hold() {
        for verbose in [false, true] {
            let text = Report::default().render(verbose);
            assert!(!text.contains("excluded:"), "{text}");
            assert!(!text.contains("unused:"), "{text}");
            assert!(!text.contains("certificates:"), "{text}");
        }
        let mut report = Report::default();
        report
            .certificates
            .insert("A".to_string(), vec![("c1".to_string(), true)]);
        report
            .certificates
            .insert("B".to_string(), vec![("c2".to_string(), false)]);
        let text = report.render(false);
        assert!(
            text.contains("folder `A` holds 1 certificate(s)."),
            "{text}"
        );
        assert!(
            text.contains(
                "Named by converted objects: `c1`. Not named through a field the \
                     conversion follows: none\n"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "Named by converted objects: none. Not named through a field the \
                     conversion follows: `c2`\n"
            ),
            "{text}"
        );
    }

    /// The short report counts the unused objects and names none, and
    /// the count is of objects, not of places.
    #[test]
    fn rev46_mut_the_short_report_counts_unused_objects_and_lists_none() {
        let mut report = Report::default();
        report.unused.insert(
            ("All".to_string(), "addresses"),
            ["a".to_string(), "b".to_string()].into(),
        );
        report
            .unused
            .insert(("All".to_string(), "tags"), ["t".to_string()].into());
        let short = report.render(false);
        assert!(
            short.contains("unused: 3 object(s) that nothing in use names"),
            "{short}"
        );
        assert!(!short.contains("unused: All/"), "{short}");
        assert!(!short.contains("In use is"), "{short}");
        let full = report.render(true);
        assert!(full.contains("unused: All/addresses: nothing in use names `a`, `b` "));
        assert!(full.contains("unused: All/tags: nothing in use names `t` "));
        assert!(!full.contains("object(s) that nothing"), "{full}");
    }

    /// A name from the config goes through `printable` in each of the
    /// three report blocks.
    #[test]
    fn rev46_mut_names_in_the_report_blocks_are_escaped() {
        let name = format!("x{RLO}y");
        let mut report = Report::default();
        report.excluded.push(format!("All/addresses/{name}"));
        let folder = format!("F{RLO}");
        report
            .certificates
            .insert(folder.clone(), vec![(name.clone(), false)]);
        report
            .unused
            .insert((folder, "addresses"), [name.clone()].into());
        let text = report.render(true);
        assert!(!text.contains(RLO), "{text:?}");
        assert!(
            text.contains("certificates: folder `F\\u{202e}` holds"),
            "{text}"
        );
        assert!(
            text.contains("unused: F\\u{202e}/addresses: nothing"),
            "{text}"
        );
        assert!(
            text.contains("--exclude: All/addresses/x\\u{202e}y\n"),
            "{text}"
        );
        assert!(
            text.contains("conversion follows: `x\\u{202e}y`\n"),
            "{text}"
        );
        assert!(text.contains("names `x\\u{202e}y` through"), "{text}");
    }

    /// A name from the config or from the command line goes through
    /// `printable` in the warning and in each error.
    #[test]
    fn rev46_mut_names_in_the_warning_and_the_errors_are_escaped() {
        let address = format!("a{RLO}b");
        let rule_name = format!("R{RLO}");
        let root = xml::parse(&format!(
            "<config><shared><address>{}</address>{}</shared><devices>\
                 <entry name='localhost.localdomain'/></devices></config>",
            addr(&address, ""),
            rule(&rule_name, &[&address], "")
        ))
        .unwrap();
        let value = format!("addresses/{address}");
        let c = convert(&root, &whole(&[&value])).unwrap();
        let text = c.report.render(true);
        assert!(!text.contains(RLO), "{text:?}");
        assert!(
            text.contains(
                "warning: --exclude left out All/addresses/a\\u{202e}b, which \
                     All/security-rules/R\\u{202e} still name(s);"
            ),
            "{text}"
        );
        for bad in [
            format!("{RLO}"),
            format!("no{RLO}/x"),
            format!("No{RLO}where/addresses/own-a"),
            format!("addresses/x{RLO}"),
            format!("DG-A/addresses/x{RLO}"),
        ] {
            let e = refused(&[&bad]);
            assert!(!e.contains(RLO), "{e:?}");
            assert!(e.contains("\\u{202e}"), "{e}");
        }
        let e = refused(&[&format!("No{RLO}where/addresses/own-a")]);
        assert!(
            e.contains("the conversion has no folder `No\\u{202e}where`"),
            "{e}"
        );
    }
}

// Second security review of the fix pass of item 46 (2026-12-23). Goes into
// `mod needed33` of src/panorama.rs, right after `mod rev46_mut`.
mod rev2_sec {
    use super::*;

    fn whole(exclude: &[&str]) -> Options {
        Options {
            shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
            exclude: exclude.iter().map(|e| e.to_string()).collect(),
            ..Options::default()
        }
    }

    fn unused(c: &Converted, folder: &str, collection: &'static str) -> Vec<String> {
        let found = c.report.unused.get(&(folder.to_string(), collection));
        found.into_iter().flatten().cloned().collect()
    }

    /// `shared` and one device group `DG` with the given content.
    fn two(shared: &str, group: &str) -> Element {
        xml::parse(&format!(
            "<config><shared>{shared}</shared><devices><entry name='localhost.localdomain'>\
                 <device-group><entry name='DG'>{group}</entry></device-group></entry></devices>\
                 <readonly><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'/></device-group></entry></devices></readonly></config>"
        ))
        .unwrap()
    }

    fn ip(name: &str, value: &str) -> String {
        format!("<entry name='{name}'><ip-netmask>{value}</ip-netmask></entry>")
    }

    fn warnings(c: &Converted) -> Vec<String> {
        let text = c.report.render(true);
        text.lines()
            .filter(|l| l.starts_with("warning:"))
            .map(str::to_string)
            .collect()
    }

    /// `shared` and the device group each define the address `a` (other
    /// content) and the group `G` with the same text, `static: [a]`. The
    /// group of the device group holds the device group's `a`, the
    /// shared one the shared `a`. With the device group's `G` left out,
    /// the rule `R` resolves `G` to the shared group, whose member is
    /// the wide shared address. The comparison of the fix pass strips
    /// only `folder`, finds the two groups equal, and prints no warning.
    #[test]
    fn rev2_sec_a_group_of_the_same_text_whose_members_differ_above_is_not_the_same_content() {
        let shared = format!(
            "<address>{}</address><address-group><entry name='G'><static>\
                 <member>a</member></static></entry></address-group>",
            ip("a", "10.0.0.0/8")
        );
        let group = format!(
            "<address>{}</address><address-group><entry name='G'><static>\
                 <member>a</member></static></entry></address-group>{}",
            ip("a", "10.1.1.1/32"),
            rule("R", &["G"], "")
        );
        let c = convert(&two(&shared, &group), &whole(&["DG/address-groups/G"])).unwrap();
        assert_eq!(c.report.excluded, ["DG/address-groups/G"]);
        let lines = warnings(&c);
        let warned = lines
            .iter()
            .any(|l| l.contains("DG/address-groups/G") && l.contains("DG/security-rules/R"));
        assert!(warned, "{}", c.report.render(true));
    }

    /// The device group overrides the shared address `X` with a narrow
    /// one. The shared rule `SR` names `X`, and on the firewalls of the
    /// device group that name is the device group's object (Panorama
    /// resolves a name in the device group first, and the folder of the
    /// device group lists its own `X` over the inherited one). Nothing
    /// in the device group names `X`, so it is listed as unused, and
    /// leaving it out gets no warning although the shared rule then
    /// matches the wide shared address on those firewalls.
    #[test]
    fn rev2_sec_excluding_an_override_that_a_rule_above_names_warns() {
        let shared = format!(
            "<address>{}</address>{}",
            ip("X", "10.0.0.0/8"),
            rule("SR", &["X"], "")
        );
        let group = format!("<address>{}</address>", ip("X", "10.1.1.1/32"));
        let c = convert(&two(&shared, &group), &whole(&["DG/addresses/X"])).unwrap();
        let lines = warnings(&c);
        assert!(
            lines.iter().any(|l| l.contains("DG/addresses/X")),
            "{}",
            c.report.render(true)
        );
    }

    /// The same override is listed as unused, which invites the operator
    /// to leave it out.
    #[test]
    fn rev2_sec_an_override_that_a_rule_above_names_is_not_unused() {
        let shared = format!(
            "<address>{}</address>{}",
            ip("X", "10.0.0.0/8"),
            rule("SR", &["X"], "")
        );
        let group = format!("<address>{}</address>", ip("X", "10.1.1.1/32"));
        let plain = convert(&two(&shared, &group), &whole(&[])).unwrap();
        assert_eq!(
            unused(&plain, "DG", "addresses"),
            Vec::<String>::new(),
            "{}",
            plain.report.render(true)
        );
    }

    /// A profile group gets its DNS security profile from `link_profiles`,
    /// by the name of its anti-spyware profile, and only when the
    /// conversion still holds that profile. With the DNS security
    /// profile left out the group is written without `dns_security`, so
    /// an import creates it whatever the tenant has and the rules that
    /// use it lose DNS security. The warning says the opposite: that the
    /// group is created only when the tenant has the profile and then
    /// uses the tenant's.
    #[test]
    fn rev2_sec_a_group_does_not_lose_its_dns_security_without_a_word() {
        let shared = "<profiles><spyware><entry name='S'><botnet-domains><sinkhole>\
                 <ipv4-address>pan-sinkhole-default-ip</ipv4-address></sinkhole>\
                 </botnet-domains></entry></spyware></profiles><profile-group>\
                 <entry name='G'><spyware><member>S</member></spyware></entry></profile-group>\
                 <pre-rulebase><security><rules><entry name='R'><from><member>any</member>\
                 </from><to><member>any</member></to><source><member>any</member></source>\
                 <destination><member>any</member></destination><application>\
                 <member>any</member></application><service><member>any</member></service>\
                 <action>allow</action><profile-setting><group><member>G</member></group>\
                 </profile-setting></entry></rules></security></pre-rulebase>";
        let plain = convert(&two(shared, ""), &whole(&[])).unwrap();
        let group_of = |c: &Converted| -> Value {
            c.files
                .iter()
                .filter(|(d, n, _)| d == "All" && *n == "profile-groups")
                .flat_map(|(_, _, items)| items)
                .find(|v| v["name"] == json!("G"))
                .expect("the group")
                .clone()
        };
        assert_eq!(group_of(&plain)["dns_security"], json!(["S"]));
        let c = convert(&two(shared, ""), &whole(&["dns-security-profiles/S"])).unwrap();
        let group = group_of(&c);
        let text = c.report.render(false);
        let names_it = group["dns_security"] == json!(["S"]);
        let says_so = text.lines().any(|l| {
            l.starts_with("warning:")
                && l.contains("profile-groups/G")
                && (l.contains("no DNS security") || l.contains("without"))
        });
        assert!(
            names_it || says_so,
            "the group names no DNS security profile ({group:?}) and the default output \
                 does not say so:\n{text}"
        );
        let false_claim = text.lines().any(|l| {
            l.starts_with("warning:")
                && l.contains("All/dns-security-profiles/S")
                && l.contains("only when the tenant has")
        });
        assert!(names_it || !false_claim, "{text}");
    }

    /// An address object that only a static route of a template's
    /// virtual router names (as its destination and its next hop) is
    /// in use: the router is config by itself. It is listed as unused,
    /// and leaving it out gets no warning.
    #[test]
    fn rev2_sec_an_address_a_static_route_names_is_not_unused() {
        let network = "<virtual-router><entry name='VR'><routing-table><ip><static-route>\
                 <entry name='r1'><destination>NET-OBJ</destination><nexthop>\
                 <ip-address>GW-OBJ</ip-address></nexthop></entry></static-route></ip>\
                 </routing-table></entry></virtual-router>";
        let shared = format!(
            "<address>{}{}</address>",
            ip("NET-OBJ", "192.168.50.0/24"),
            ip("GW-OBJ", "10.0.0.1/32")
        );
        let root = xml::parse(&format!(
            "<config><shared>{shared}</shared><devices>\
                 <entry name='localhost.localdomain'><device-group><entry name='DG'>\
                 <reference-templates><member>T</member></reference-templates></entry>\
                 </device-group><template><entry name='T'><config>\
                 <devices><entry name='localhost.localdomain'><network>{network}</network>\
                 </entry></devices></config></entry></template></entry></devices><readonly>\
                 <devices><entry name='localhost.localdomain'><device-group><entry name='DG'/>\
                 </device-group></entry></devices></readonly></config>"
        ))
        .unwrap();
        let c = convert(&root, &whole(&[])).unwrap();
        let routers: Vec<&Value> = c
            .files
            .iter()
            .filter(|(_, n, _)| *n == "virtual-routers")
            .flat_map(|(_, _, items)| items)
            .collect();
        let text = crate::json::to_string(routers[0]);
        assert!(
            text.contains("GW-OBJ") && text.contains("NET-OBJ"),
            "{text}"
        );
        assert_eq!(
            unused(&c, "All", "addresses"),
            Vec::<String>::new(),
            "{}",
            c.report.render(true)
        );
        let c = convert(&root, &whole(&["addresses/GW-OBJ"])).unwrap();
        assert!(
            warnings(&c)
                .iter()
                .any(|l| l.contains("All/addresses/GW-OBJ")),
            "{}",
            c.report.render(true)
        );
    }
}

/// Second review of the fix pass of item 46.
mod rev2_bugs {
    use super::*;

    fn whole(exclude: &[&str]) -> Options {
        Options {
            shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
            exclude: exclude.iter().map(|e| e.to_string()).collect(),
            ..Options::default()
        }
    }

    /// `shared` with `shared_more`, and the sibling device groups DG-A
    /// and DG-B with the given children.
    fn siblings(shared_more: &str, a: &str, b: &str) -> Element {
        xml::parse(&format!(
            "<config><shared>{shared_more}</shared><devices>\
                 <entry name='localhost.localdomain'><device-group><entry name='DG-A'>{a}\
                 </entry><entry name='DG-B'>{b}</entry></device-group></entry></devices>\
                 <readonly><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG-A'/><entry name='DG-B'/></device-group></entry></devices>\
                 </readonly></config>"
        ))
        .unwrap()
    }

    /// The dynamic address group `g-a` of DG-A names the tag `t-web`.
    /// The address `b1` of the sibling DG-B carries that tag, and no
    /// firewall of DG-A ever sees an address of DG-B, so `b1` is no
    /// member of `g-a`. The member warning of `--exclude` looks at the
    /// dynamic groups of every folder without asking whether the group
    /// can see the address, and says that `g-a` still names `b1`.
    #[test]
    fn rev2_bug_a_dynamic_group_of_a_sibling_folder_does_not_lose_an_excluded_address() {
        let root = siblings(
            "<tag><entry name='t-web'/></tag>",
            "<address-group><entry name='g-a'><dynamic><filter>'t-web'</filter></dynamic>\
                 </entry></address-group>",
            &format!("<address>{}</address>", addr("b1", "t-web")),
        );
        let c = convert(&root, &whole(&["DG-B/addresses/b1"])).unwrap();
        assert_eq!(c.report.excluded, ["DG-B/addresses/b1"]);
        let text = c.report.render(true);
        let wrong: Vec<&str> = text
            .lines()
            .filter(|l| l.starts_with("warning:") && l.contains("DG-A/address-groups/g-a"))
            .collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// The control: a group in the same folder does lose the member.
    #[test]
    fn rev2_bug_control_a_dynamic_group_of_the_same_folder_loses_the_excluded_address() {
        let root = siblings(
            "<tag><entry name='t-web'/></tag>",
            "",
            &format!(
                "<address>{}</address><address-group><entry name='g-b'><dynamic>\
                     <filter>'t-web'</filter></dynamic></entry></address-group>",
                addr("b1", "t-web")
            ),
        );
        let c = convert(&root, &whole(&["DG-B/addresses/b1"])).unwrap();
        let text = c.report.render(true);
        assert!(
            text.lines().any(|l| l.starts_with("warning:")
                && l.contains("DG-B/addresses/b1")
                && l.contains("DG-B/address-groups/g-b")),
            "{text}"
        );
    }

    /// A profile group names the anti-spyware profile `S`, whose DNS
    /// policies become the DNS security profile `S`, which
    /// `link_profiles` gives the group. With that DNS security profile
    /// excluded (the tenant has one), the warning says that the group
    /// still names it and that an import uses the tenant's object. But
    /// `link_profiles` runs later, finds no DNS security profile `S`
    /// in the conversion, and writes the group without `dns_security`,
    /// so an import creates a group with no DNS security at all. The
    /// warning and the converted group must agree.
    #[test]
    fn rev2_bug_the_warning_about_an_excluded_dns_profile_agrees_with_the_group() {
        let shared = "<profiles><spyware><entry name='S'><botnet-domains><sinkhole>\
                 <ipv4-address>pan-sinkhole-default-ip</ipv4-address></sinkhole>\
                 </botnet-domains></entry></spyware></profiles><profile-group>\
                 <entry name='G'><spyware><member>S</member></spyware></entry></profile-group>\
                 <pre-rulebase><security><rules><entry name='R'><from><member>any</member>\
                 </from><to><member>any</member></to><source><member>any</member></source>\
                 <destination><member>any</member></destination><application>\
                 <member>any</member></application><service><member>any</member></service>\
                 <action>allow</action><profile-setting><group><member>G</member></group>\
                 </profile-setting></entry></rules></security></pre-rulebase>";
        let root = xml::parse(&format!(
            "<config><shared>{shared}</shared><devices>\
                 <entry name='localhost.localdomain'><device-group/></entry></devices></config>"
        ))
        .unwrap();
        // Without the exclusion the group gets the DNS security profile.
        let plain = convert(&root, &whole(&[])).unwrap();
        let group_of = |c: &Converted| -> Value {
            c.files
                .iter()
                .filter(|(_, n, _)| *n == "profile-groups")
                .flat_map(|(_, _, items)| items)
                .find(|v| v["name"] == json!("G"))
                .expect("the group")
                .clone()
        };
        assert_eq!(group_of(&plain)["dns_security"], json!(["S"]));
        let c = convert(&root, &whole(&["dns-security-profiles/S"])).unwrap();
        let text = c.report.render(true);
        let says_still_named = text.lines().any(|l| {
            l.starts_with("warning:")
                && l.contains("All/dns-security-profiles/S")
                && l.contains("All/profile-groups/G still name(s)")
        });
        let names_it = group_of(&c)["dns_security"] == json!(["S"]);
        assert_eq!(
            says_still_named,
            names_it,
            "the warning says the group still names the DNS security profile and an import \
                 uses the tenant's, and the converted group is {}\n{text}",
            crate::json::to_string(&group_of(&c))
        );
    }

    /// The template gives DG the interface `ethernet1/1`, its
    /// subinterface `ethernet1/1.10`, and a zone on the subinterface.
    /// With the interface excluded, `place_dependents` (which runs
    /// after the warnings are written) does not convert the
    /// subinterface, because no folder holds its parent. The warning
    /// still names the subinterface as an object that names the
    /// interface and says an import creates it when the tenant has the
    /// interface, while the snapshot holds no such subinterface.
    #[test]
    fn rev2_bug_a_warning_names_no_object_that_is_not_converted_afterwards() {
        let root = xml::parse(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'><reference-templates><member>T</member></reference-templates>\
                 </entry></device-group><template><entry name='T'><config><devices>\
                 <entry name='localhost.localdomain'><network><interface><ethernet>\
                 <entry name='ethernet1/1'><layer3><units><entry name='ethernet1/1.10'>\
                 <tag>10</tag></entry></units></layer3></entry></ethernet></interface></network>\
                 <vsys><entry name='vsys1'><zone><entry name='z'><network><layer3>\
                 <member>ethernet1/1.10</member></layer3></network></entry></zone></entry>\
                 </vsys></entry></devices></config></entry></template></entry></devices>\
                 <readonly><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'/></device-group></entry></devices></readonly></config>",
        )
        .unwrap();
        let c = convert(&root, &whole(&["ethernet-interfaces/ethernet1/1"])).unwrap();
        assert_eq!(c.report.excluded, ["DG/ethernet-interfaces/ethernet1/1"]);
        let held = c
            .files
            .iter()
            .filter(|(_, n, _)| *n == "layer3-subinterfaces")
            .flat_map(|(_, _, items)| items)
            .count();
        assert_eq!(held, 0, "the subinterface is not converted");
        let text = c.report.render(true);
        let wrong: Vec<&str> = text
            .lines()
            .filter(|l| {
                l.starts_with("warning:")
                    && l.contains("DG/layer3-subinterfaces/ethernet1/1.10 still name(s)")
            })
            .collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// The same visibility question for the `unused:` report, which
    /// `note_unused` builds with `reach` and a tag index over every
    /// folder: the dynamic group `g-a` of DG-A, which a rule of DG-A
    /// matches on, names the tag `t-web`, and the address `b1` of the
    /// sibling DG-B carries it. Nothing that can see `b1` names it or
    /// its tag, so it is unused, and the report counts it as used.
    #[test]
    fn rev2_bug_an_address_tagged_for_a_dynamic_group_of_a_sibling_folder_is_unused() {
        let root = siblings(
            "<tag><entry name='t-web'/></tag>",
            &format!(
                "<address-group><entry name='g-a'><dynamic><filter>'t-web'</filter>\
                     </dynamic></entry></address-group>{}",
                rule("R", &["g-a"], "")
            ),
            &format!("<address>{}</address>", addr("b1", "t-web")),
        );
        let c = convert(&root, &whole(&[])).unwrap();
        let found = c.report.unused.get(&("DG-B".to_string(), "addresses"));
        let unused: Vec<String> = found.into_iter().flatten().cloned().collect();
        assert_eq!(unused, ["b1"], "{}", c.report.render(true));
    }
}

// Third bug review (2026-12-23). Goes into `mod needed33` of
// src/panorama.rs, right after `mod rev2_bugs`.
mod rev3_bugs {
    use super::*;

    fn ip(name: &str, value: &str) -> String {
        format!("<entry name='{name}'><ip-netmask>{value}</ip-netmask></entry>")
    }

    fn group(name: &str, member: &str) -> String {
        format!("<entry name='{name}'><static><member>{member}</member></static></entry>")
    }

    fn rule_on(name: &str, destination: &str) -> String {
        format!(
            "<pre-rulebase><security><rules><entry name='{name}'><from><member>any</member>\
                 </from><to><member>any</member></to><source><member>any</member></source>\
                 <destination><member>{destination}</member></destination><application>\
                 <member>any</member></application><service><member>any</member></service>\
                 <action>allow</action></entry></rules></security></pre-rulebase>"
        )
    }

    /// `shared` and one device group `DG` with the given content.
    fn two(shared: &str, dg: &str) -> Element {
        xml::parse(&format!(
            "<config><shared>{shared}</shared><devices><entry name='localhost.localdomain'>\
                 <device-group><entry name='DG'>{dg}</entry></device-group></entry></devices>\
                 <readonly><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'/></device-group></entry></devices></readonly></config>"
        ))
        .unwrap()
    }

    /// The shared group `G` holds the shared address `a`, and nothing
    /// names that group: the device group has its own group `G`, with
    /// the member `b`, and its rule uses that one. With `a` excluded
    /// and `--shared-needed`, the shared `G` is left out, so nothing
    /// converted names `a` any more and no warning is due. Since the
    /// fix pass `warn_still_named` looks for a referrer that left its
    /// folder in the folders below, by collection and name alone,
    /// finds the device group's own `G` there, and says that it still
    /// names `a`, which it never did.
    #[test]
    fn rev3_bug_an_object_below_with_the_name_of_a_dropped_referrer_is_not_named() {
        let root = two(
            &format!(
                "<address>{}{}</address><address-group>{}</address-group>",
                ip("a", "10.0.0.1/32"),
                ip("b", "10.0.0.2/32"),
                group("G", "a")
            ),
            &format!(
                "<address-group>{}</address-group>{}",
                group("G", "b"),
                rule_on("R", "G")
            ),
        );
        let opts = Options {
            shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
            only_groups: vec!["DG".to_string()],
            shared_needed: true,
            exclude: vec!["addresses/a".to_string()],
            ..Options::default()
        };
        let c = convert(&root, &opts).unwrap();
        assert_eq!(c.report.excluded, ["All/addresses/a"]);
        // The shared group is not converted, and the device group's
        // group holds `b` alone.
        assert!(own(&c, "All", "address-groups").is_empty());
        let text = c.report.render(true);
        let wrong: Vec<&str> = text
            .lines()
            .filter(|l| l.starts_with("warning:") && l.contains("DG/address-groups/G"))
            .collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// The same without `--shared-needed`: the shared group `G` holds
    /// the shared address `a` and the address `b`, which only the
    /// device groups DG1 and DG2 define, so `place_dependents` moves
    /// `G` down to them. DG2 has its own group `G`, with `b` alone,
    /// and keeps it. With `a` excluded, the group that names `a` is
    /// the copy in DG1. The warning also names the group of DG2,
    /// which never held `a`.
    #[test]
    fn rev3_bug_a_folder_that_kept_its_own_object_is_not_named_for_a_moved_referrer() {
        let shared = format!(
            "<address>{}</address><address-group><entry name='G'><static>\
                 <member>a</member><member>b</member></static></entry></address-group>",
            ip("a", "10.0.0.1/32")
        );
        let dg1 = format!("<address>{}</address>", ip("b", "10.0.0.2/32"));
        let dg2 = format!(
            "<address>{}</address><address-group>{}</address-group>",
            ip("b", "10.0.0.3/32"),
            group("G", "b")
        );
        let root = xml::parse(&format!(
            "<config><shared>{shared}</shared><devices><entry name='localhost.localdomain'>\
                 <device-group><entry name='DG1'>{dg1}</entry><entry name='DG2'>{dg2}</entry>\
                 </device-group></entry></devices><readonly><devices>\
                 <entry name='localhost.localdomain'><device-group><entry name='DG1'/>\
                 <entry name='DG2'/></device-group></entry></devices></readonly></config>"
        ))
        .unwrap();
        let opts = Options {
            shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
            exclude: vec!["addresses/a".to_string()],
            ..Options::default()
        };
        let c = convert(&root, &opts).unwrap();
        assert_eq!(c.report.excluded, ["All/addresses/a"]);
        let text = c.report.render(true);
        // The control: the moved copy is named.
        assert!(
            text.lines().any(|l| l.starts_with("warning:")
                && l.contains("All/addresses/a")
                && l.contains("DG1/address-groups/G")),
            "{text}"
        );
        let wrong: Vec<&str> = text
            .lines()
            .filter(|l| l.starts_with("warning:") && l.contains("DG2/address-groups/G"))
            .collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}

// Third security review (fix pass of item 46, 2026-12-23). Goes into
// `mod needed33` of src/panorama.rs, right before its `mod rev2_sec`.
mod rev3_sec {
    use super::*;

    fn whole(exclude: &[&str]) -> Options {
        Options {
            shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
            exclude: exclude.iter().map(|e| e.to_string()).collect(),
            ..Options::default()
        }
    }

    fn ip(name: &str, value: &str) -> String {
        format!("<entry name='{name}'><ip-netmask>{value}</ip-netmask></entry>")
    }

    /// `shared` with four addresses and a PBF rule, and one device group
    /// whose template holds a virtual router with a BGP peer, an IKE
    /// gateway, and a zone.
    fn config() -> Element {
        let addresses: String = ["A-PBF", "A-BGP", "A-IKE", "A-ZONE"]
            .iter()
            .map(|n| ip(n, "10.0.0.1/32"))
            .collect();
        let shared = format!(
            "<address>{addresses}</address><pre-rulebase><pbf><rules><entry name='P1'>\
                 <from><zone><member>z1</member></zone></from><source><member>any</member>\
                 </source><destination><member>any</member></destination><action><forward>\
                 <egress-interface>ethernet1/1</egress-interface><nexthop>\
                 <ip-address>A-PBF</ip-address></nexthop></forward></action></entry></rules>\
                 </pbf></pre-rulebase>"
        );
        let network = "<virtual-router><entry name='VR'><protocol><bgp><peer-group>\
                 <entry name='pg'><peer><entry name='p1'><peer-address><ip>A-BGP</ip>\
                 </peer-address></entry></peer></entry></peer-group></bgp></protocol></entry>\
                 </virtual-router><ike><gateway><entry name='GW'><peer-address><ip>A-IKE</ip>\
                 </peer-address></entry></gateway></ike>";
        let vsys = "<vsys><entry name='vsys1'><zone><entry name='Z'><network><layer3/>\
                 </network><user-acl><include-list><member>A-ZONE</member></include-list>\
                 </user-acl></entry></zone></entry></vsys>";
        xml::parse(&format!(
            "<config><shared>{shared}</shared><devices>\
                 <entry name='localhost.localdomain'><device-group><entry name='DG'>\
                 <reference-templates><member>T</member></reference-templates></entry>\
                 </device-group><template><entry name='T'><config>\
                 <devices><entry name='localhost.localdomain'><network>{network}</network>\
                 {vsys}</entry></devices></config></entry></template></entry></devices>\
                 <readonly><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'/></device-group></entry></devices></readonly></config>"
        ))
        .unwrap()
    }

    /// The names a converted object of `collection` holds, as text.
    fn text_of(c: &Converted, collection: &str) -> String {
        c.files
            .iter()
            .filter(|(_, n, _)| *n == collection)
            .flat_map(|(_, _, items)| items)
            .map(crate::json::to_string)
            .collect()
    }

    /// The second review added the destination and next hop of a static
    /// route to the fields the `unused:` list follows. Four more places
    /// where a converted object holds the name of an address object are
    /// still not followed, so an address that only one of them names is
    /// listed as unused, which invites `--exclude`, and leaving it out
    /// gets no warning: the next hop of a PBF rule, the peer address of
    /// a BGP peer and of an IKE gateway, and the include list of a
    /// zone's user identification ACL (whose members are addresses and
    /// address groups, not users). That PAN-OS takes an address object
    /// in these four places is from memory, as it is for the static
    /// route rows of the second review; what the test pins is that the
    /// converted objects hold these very names and the list calls the
    /// addresses unused.
    #[test]
    fn rev3_sec_an_address_that_a_converted_object_holds_by_name_is_not_unused() {
        let c = convert(&config(), &whole(&[])).unwrap();
        // The setup: each name is in the converted object.
        for (collection, name) in [
            ("pbf-rules", "A-PBF"),
            ("virtual-routers", "A-BGP"),
            ("ike-gateways", "A-IKE"),
            ("zones", "A-ZONE"),
        ] {
            let text = text_of(&c, collection);
            assert!(text.contains(name), "{collection} lacks {name}: {text}");
        }
        let found = c.report.unused.get(&("All".to_string(), "addresses"));
        let listed: Vec<String> = found.into_iter().flatten().cloned().collect();
        assert_eq!(listed, Vec::<String>::new(), "{}", c.report.render(true));
    }

    /// And leaving one of them out names what still holds its name.
    #[test]
    fn rev3_sec_excluding_an_address_that_a_converted_object_holds_by_name_warns() {
        for (value, by) in [
            ("addresses/A-PBF", "P1"),
            ("addresses/A-BGP", "VR"),
            ("addresses/A-IKE", "GW"),
            ("addresses/A-ZONE", "Z"),
        ] {
            let c = convert(&config(), &whole(&[value])).unwrap();
            let text = c.report.render(true);
            let warned = text
                .lines()
                .any(|l| l.starts_with("warning:") && l.contains(value) && l.contains(by));
            assert!(warned, "no warning for {value}:\n{text}");
        }
    }
}

#[test]
fn only_what_the_selection_and_the_kept_rules_name_is_kept_above() {
    let c = convert(&tree("'t-dyn' or t-none", ""), &needed(&["DG-A"])).unwrap();
    assert_eq!(
        own(&c, "All", "addresses"),
        ["a-chain", "a-dyn", "a-rule", "a-used"]
    );
    assert_eq!(own(&c, "All", "address-groups"), ["g-chain", "g-dyn"]);
    assert_eq!(own(&c, "All", "tags"), ["t-dyn", "t-used"]);
    assert_eq!(own(&c, "All", "security-rules"), ["SR"]);
    assert_eq!(own(&c, "DG-P", "addresses"), ["p-used"]);
    // Template config of a group above keeps today's behavior.
    assert_eq!(own(&c, "DG-P", "loopback-interfaces").len(), 1);
    assert_eq!(own(&c, "DG-A", "addresses"), ["own-a"]);
    assert_eq!(c.report.roles.get("All").copied(), Some(ROLE_NEEDED));
    assert_eq!(c.report.roles.get("DG-P").copied(), Some(ROLE_NEEDED));
    assert_eq!(c.report.roles.get("DG-A").copied(), Some(ROLE_SELECTED));
    let text = c.report.render(false);
    assert!(
        text.contains("All (from shared, above a selected device group, needed objects only)"),
        "{text}"
    );
    assert!(
        text.contains(
            "note: --shared-needed: folder `All` keeps 8 of its 12 objects, the ones the \
                 selected folders and the kept rules name, and leaves out 4"
        ),
        "{text}"
    );
    assert!(
        text.contains("note: --shared-needed: folder `DG-P` keeps 1 of its 2 objects"),
        "{text}"
    );
    assert!(
        text.contains("note: the dynamic address group(s) `g-dyn`"),
        "{text}"
    );
    assert!(!text.contains("left out: All/addresses"), "{text}");
    let verbose = c.report.render(true);
    assert!(
        verbose.contains("left out: All/addresses (--shared-needed): `a-other`, `a-unused`\n"),
        "{verbose}"
    );
    assert!(
        verbose.contains("left out: All/tags (--shared-needed): `t-other`, `t-unused`\n"),
        "{verbose}"
    );
}

#[test]
fn without_the_flag_the_folders_above_are_converted_in_full() {
    let opts = Options {
        shared_needed: false,
        ..needed(&["DG-A"])
    };
    let c = convert(&tree("'t-dyn'", ""), &opts).unwrap();
    assert_eq!(own(&c, "All", "addresses").len(), 6);
    assert_eq!(own(&c, "DG-P", "addresses").len(), 2);
    assert_eq!(c.report.roles.get("All").copied(), Some(ROLE_ABOVE));
}

#[test]
fn two_selected_groups_get_one_shared_object_once() {
    let c = convert(&tree("'t-dyn'", ""), &needed(&["DG-A", "DG-B"])).unwrap();
    assert_eq!(
        own(&c, "All", "addresses"),
        ["a-chain", "a-dyn", "a-rule", "a-used"]
    );
    let file = c
        .files
        .iter()
        .find(|(d, n, _)| d == "DG-B" && *n == "addresses")
        .unwrap();
    let copies = file
        .2
        .iter()
        .filter(|v| v["name"] == json!("a-used"))
        .count();
    assert_eq!(copies, 1);
}

#[test]
fn a_filter_that_cannot_be_read_gets_a_warning_and_keeps_nothing_more() {
    let c = convert(&tree("'t-dyn", ""), &needed(&["DG-A"])).unwrap();
    assert_eq!(own(&c, "All", "addresses"), ["a-chain", "a-rule", "a-used"]);
    let text = c.report.render(false);
    assert!(
        text.contains(
            "warning: --shared-needed cannot read the filter of the dynamic address group \
                 `g-dyn`"
        ),
        "{text}"
    );
}

#[test]
fn a_kept_dynamic_user_group_gets_a_note() {
    // Fix pass: the group sits in `shared`, its filter's tag is kept,
    // and the note counts the one kept object with an expression.
    let root = xml::parse(&format!(
        "<config><shared><tag><entry name='t-user'/><entry name='t-unused'/></tag>\
             <dynamic-user-group><entry name='dug'><filter>'t-user'</filter></entry>\
             </dynamic-user-group></shared><devices><entry name='localhost.localdomain'>\
             <device-group><entry name='DG-A'><address>{}</address><pre-rulebase><security>\
             <rules><entry name='R'><from><member>any</member></from><to><member>any</member>\
             </to><source><member>own-a</member></source><source-user><member>dug</member>\
             </source-user><destination><member>any</member></destination><application>\
             <member>any</member></application><service><member>any</member></service>\
             <action>allow</action></entry></rules></security></pre-rulebase></entry>\
             </device-group></entry></devices></config>",
        addr("own-a", "")
    ))
    .unwrap();
    let c = convert(&root, &needed(&["DG-A"])).unwrap();
    assert_eq!(own(&c, "All", "dynamic-user-groups"), ["dug"]);
    assert_eq!(own(&c, "All", "tags"), ["t-user"]);
    let text = c.report.render(false);
    assert!(
        text.contains(
            "note: --shared-needed follows the filters of dynamic user groups and the match \
                 expressions of HIP profiles only to the HIP objects and tags of the folders \
                 above, so what 1 kept object(s) name that way otherwise"
        ),
        "{text}"
    );
}

/// sec33: a custom threat signature of `shared` is named by nothing,
/// yet every anti-spyware profile whose rules cover its severity uses
/// it. `--shared-needed` leaves it out, so the selected firewalls stop
/// detecting and dropping that threat: the policy gets weaker and no
/// create fails. It must be kept (or the conversion must refuse).
#[test]
fn sec33_shared_needed_keeps_custom_threat_signatures() {
    let sig = "<threats><spyware><entry name='6900001'><threatname>c2-beacon</threatname>\
                   <severity>critical</severity><direction>both</direction><default-action>\
                   <drop/></default-action></entry></spyware><vulnerability><entry \
                   name='41999'><threatname>vuln-x</threatname><severity>high</severity>\
                   <direction>client2server</direction><affected-host><server>yes</server>\
                   </affected-host><default-action><reset-both/></default-action></entry>\
                   </vulnerability></threats>";
    let doc = format!(
        "<config><shared>{sig}</shared><devices><entry name='localhost.localdomain'>\
             <device-group><entry name='DG-A'><address>{}</address>{}</entry></device-group>\
             </entry></devices></config>",
        addr("own-a", ""),
        rule("R", &["own-a"], "")
    );
    let root = xml::parse(&doc).unwrap();
    // Fix pass: the signatures stay when a kept object uses a profile
    // of their kind, so the rule names a profile group with both kinds;
    // without one they are left out.
    let with_profiles = doc
        .replace(
            "</threats>",
            "</threats><profiles><spyware><entry name='AS'/></spyware><vulnerability>\
                 <entry name='VP'/></vulnerability></profiles><profile-group><entry name='PG'>\
                 <spyware><member>AS</member></spyware><vulnerability><member>VP</member>\
                 </vulnerability></entry></profile-group>",
        )
        .replace(
            "<action>allow</action>",
            "<action>allow</action><profile-setting><group><member>PG</member></group>\
                 </profile-setting>",
        );
    let bare = convert(&root, &needed(&["DG-A"])).unwrap();
    let root = xml::parse(&with_profiles).unwrap();
    let count = |c: &Converted, collection: &str| {
        c.files
            .iter()
            .filter(|(d, n, _)| d == "All" && *n == collection)
            .map(|(_, _, i)| i.len())
            .sum::<usize>()
    };
    let full = convert(
        &root,
        &Options {
            shared_needed: false,
            ..needed(&["DG-A"])
        },
    )
    .unwrap();
    assert_eq!(count(&full, "anti-spyware-signatures"), 1);
    assert_eq!(count(&full, "vulnerability-protection-signatures"), 1);
    assert_eq!(count(&bare, "anti-spyware-signatures"), 0);
    assert_eq!(count(&bare, "vulnerability-protection-signatures"), 0);
    let c = convert(&root, &needed(&["DG-A"])).unwrap();
    assert_eq!(
        count(&c, "anti-spyware-signatures"),
        1,
        "{}",
        c.report.render(true)
    );
    assert_eq!(
        count(&c, "vulnerability-protection-signatures"),
        1,
        "{}",
        c.report.render(true)
    );
}

/// sec33: each kept dynamic address group walks every address and
/// address group of the folders above, so a config with many dynamic
/// groups costs groups times addresses.
#[test]
fn sec33_shared_needed_with_many_dynamic_groups_converts_in_a_few_seconds() {
    let mut shared = String::from("<shared><address>");
    for i in 0..20_000 {
        shared.push_str(&format!(
            "<entry name='a{i}'><fqdn>h{i}.example.com</fqdn><tag><member>t{}</member>\
                 </tag></entry>",
            i % 100
        ));
    }
    shared.push_str("</address><address-group>");
    for j in 0..2_000 {
        shared.push_str(&format!(
            "<entry name='g{j}'><dynamic><filter>'t{}'</filter></dynamic></entry>",
            j % 100
        ));
    }
    shared.push_str("</address-group></shared>");
    let members: Vec<String> = (0..2_000).map(|j| format!("g{j}")).collect();
    let members: Vec<&str> = members.iter().map(String::as_str).collect();
    let doc = format!(
        "<config>{shared}<devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG-A'>{}</entry></device-group></entry></devices></config>",
        rule("R", &members, "")
    );
    let root = xml::parse(&doc).unwrap();
    let started = std::time::Instant::now();
    convert(&root, &needed(&["DG-A"])).unwrap();
    let took = started.elapsed();
    assert!(took < std::time::Duration::from_secs(20), "took {took:?}");
}

/// Mutation review: a profile group names the DNS security profile of
/// the name of its anti-spyware profile, and a `$` value names a
/// variable. (Until item 46 the anti-spyware profile itself named that
/// DNS security profile; the group does, because `link_profiles` gives
/// the profile to the group.)
#[test]
fn mut33_a_spyware_profile_names_its_dns_profile_and_a_dollar_value_a_variable() {
    let named = named_by("anti-spyware-profiles", &json!({"name": "AS"}));
    assert!(
        !named.iter().any(|(to, _)| *to == ["dns-security-profiles"]),
        "{named:?}"
    );
    let named = named_by("profile-groups", &json!({"name": "G", "spyware": ["AS"]}));
    assert!(
        named
            .iter()
            .any(|(to, n)| *to == ["dns-security-profiles"] && n == "AS"),
        "{named:?}"
    );
    let named = named_by("addresses", &json!({"name": "a", "fqdn": "$host"}));
    assert!(
        named
            .iter()
            .any(|(to, n)| *to == [VARIABLES] && n == "$host"),
        "{named:?}"
    );
}

/// Mutation review: a tag that only a kept dynamic group's filter names,
/// and that no kept address carries, is kept.
#[test]
fn mut33_a_tag_only_a_filter_names_is_kept() {
    let c = convert(&tree("'t-dyn' or 't-unused'", ""), &needed(&["DG-A"])).unwrap();
    assert_eq!(own(&c, "All", "tags"), ["t-dyn", "t-unused", "t-used"]);
}

/// Mutation review: a bare word in a filter is a tag.
#[test]
fn mut33_a_bare_word_in_a_filter_is_a_tag() {
    let c = convert(&tree("t-other or 't-dyn'", ""), &needed(&["DG-A"])).unwrap();
    let addresses = own(&c, "All", "addresses");
    assert!(addresses.contains(&"a-other".to_string()), "{addresses:?}");
    assert!(addresses.contains(&"a-dyn".to_string()), "{addresses:?}");
    assert!(own(&c, "All", "tags").contains(&"t-other".to_string()));
}

/// Mutation review: a filter with an open parenthesis cannot be read.
#[test]
fn mut33_a_filter_with_an_open_parenthesis_cannot_be_read() {
    let c = convert(&tree("('t-dyn'", ""), &needed(&["DG-A"])).unwrap();
    assert_eq!(own(&c, "All", "addresses"), ["a-chain", "a-rule", "a-used"]);
    assert!(c
        .report
        .render(false)
        .contains("warning: --shared-needed cannot read the filter"));
}

/// Mutation review: a name resolves in the nearest folder above, so of
/// two objects of one name only the nearer one is kept.
#[test]
fn mut33_a_name_keeps_the_nearest_object_of_that_name() {
    let root = xml::parse(&format!(
        "<config><shared><address>{}</address></shared><devices>\
             <entry name='localhost.localdomain'><device-group>\
             <entry name='DG-P'><address>{}</address></entry>\
             <entry name='DG-A'>{}</entry></device-group></entry></devices><readonly>\
             <devices><entry name='localhost.localdomain'><device-group><entry name='DG-P'/>\
             <entry name='DG-A'><parent-dg>DG-P</parent-dg></entry></device-group></entry>\
             </devices></readonly></config>",
        addr("dup", ""),
        addr("dup", ""),
        rule("R", &["dup"], "")
    ))
    .unwrap();
    let c = convert(&root, &needed(&["DG-A"])).unwrap();
    assert_eq!(own(&c, "DG-P", "addresses"), ["dup"]);
    assert!(own(&c, "All", "addresses").is_empty());
}

/// Mutation review: the note counts every kept object with an
/// expression the walk does not follow, HIP profiles included.
#[test]
fn mut33_the_expression_note_counts_hip_profiles_too() {
    let more = "<dynamic-user-group><entry name='dug'><filter>'x'</filter></entry>\
                    </dynamic-user-group><hip-profiles><entry name='hip'>\
                    <match>\"HIP-X\"</match></entry></hip-profiles>";
    let c = convert(&tree("'t-dyn'", more), &needed(&["DG-A"])).unwrap();
    let text = c.report.render(false);
    assert!(text.contains("so what 2 kept object(s) name"), "{text}");
}
