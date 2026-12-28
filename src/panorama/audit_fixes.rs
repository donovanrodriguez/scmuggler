use super::*;

fn opts() -> Options {
    Options {
        shared_folder: "ngfw-shared".to_string(),
        ..Options::default()
    }
}

fn security(extra: &str) -> Converted {
    let doc = format!(
        "<config><shared><pre-rulebase><security><rules><entry name='R'><from><member>any\
             </member></from><to><member>any</member></to><source><member>10.0.0.1</member>\
             </source><destination><member>any</member></destination><service><member>any\
             </member></service><application><member>any</member></application><action>allow\
             </action>{extra}</entry></rules></security></pre-rulebase></shared></config>"
    );
    convert(&xml::parse(&doc).unwrap(), &opts()).unwrap()
}

fn has_rule(c: &Converted) -> bool {
    c.files.iter().any(|(_, n, items)| {
        *n == "security-rules" && items.iter().any(|v| v["name"].as_str() == Some("R"))
    })
}

#[test]
fn a_rule_whose_unmapped_children_mean_nothing_is_still_converted() {
    for extra in [
        "<target><negate>no</negate></target>",
        "<target><devices/><tags/><negate>no</negate></target>",
        "<group-tag>web</group-tag>",
        "<saas-user-list><member>any</member></saas-user-list>",
        "<icmp-unreachable/>",
    ] {
        assert!(has_rule(&security(extra)), "{extra}");
    }
}

#[test]
fn a_rule_with_a_tag_target_or_an_unmapped_setting_is_not_converted() {
    for (extra, word) in [
        (
            "<target><tags><member>branch</member></tags></target>",
            "target",
        ),
        ("<target><devices/><negate>yes</negate></target>", "target"),
        (
            "<icmp-unreachable>yes</icmp-unreachable>",
            "icmp-unreachable",
        ),
        (
            "<source-imsi><member>001</member></source-imsi>",
            "source-imsi",
        ),
    ] {
        let c = security(extra);
        assert!(!has_rule(&c), "{extra}");
        assert!(
            c.report
                .not_converted
                .iter()
                .any(|l| l.starts_with("security-rules `R`") && l.contains(word)),
            "{:?}",
            c.report.not_converted
        );
        assert!(c
            .report
            .render(false)
            .contains("Panorama parts or fields were not converted"));
    }
}

#[test]
fn a_dos_rule_has_no_negation_field_and_converts_without_one() {
    let doc = "<config><shared><pre-rulebase><dos><rules><entry name='D'><from><zone>\
                   <member>untrust</member></zone></from><to><zone><member>trust</member></zone>\
                   </to><source><member>any</member></source><negate-source>no</negate-source>\
                   <destination><member>any</member></destination><service><member>any\
                   </member></service><action><protect/></action></entry></rules></dos>\
                   </pre-rulebase></shared></config>";
    let c = convert(&xml::parse(doc).unwrap(), &opts()).unwrap();
    let rule = c
        .files
        .iter()
        .filter(|(_, n, _)| *n == "dos-protection-rules")
        .flat_map(|(_, _, items)| items.iter())
        .find(|v| v["name"].as_str() == Some("D"))
        .expect("the rule is converted");
    assert_eq!(rule["negate_source"], Value::Null);
}

#[test]
fn a_credential_in_a_query_is_found_by_its_parameter_name_only() {
    for (url, found) in [
        ("https://h.example.com/l.txt?api_key=1", Some("api_key")),
        ("https://h.example.com/l.txt?a=1&Token=2#x", Some("Token")),
        ("https://h.example.com/l.txt?sig=3", Some("sig")),
        ("https://h.example.com/l.txt?format=plain", None),
        ("https://h.example.com/key/list.txt", None),
    ] {
        let name = credential_parameter(url).map(|p| match p {
            crate::scope::SecretParameter::Named(n) => n,
            crate::scope::SecretParameter::Nameless => String::new(),
        });
        assert_eq!(name.as_deref(), found, "{url}");
    }
    for url in [
        "https://h.example.com:8443/l.txt",
        "https://h.example.com/a@b.txt",
        "h.example.com/l.txt",
    ] {
        assert!(!url_has_userinfo(url), "{url}");
    }
}

#[test]
fn a_stack_override_replaces_the_ospf_area_type_and_the_peer_group_type() {
    let vr = |area: &str, group: &str| {
        format!(
            "<network><virtual-router><entry name='vr'><protocol><ospf><area>\
                 <entry name='0.0.0.1'><type>{area}</type></entry></area></ospf><bgp>\
                 <peer-group><entry name='pg'><type>{group}</type></entry></peer-group></bgp>\
                 </protocol></entry></virtual-router></network>"
        )
    };
    let devices = |inner: String| {
        format!(
            "<config><devices><entry name='localhost.localdomain'>{inner}</entry>\
                 </devices></config>"
        )
    };
    let doc = format!(
        "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG'><reference-templates><member>S</member></reference-templates>\
             </entry></device-group><template><entry name='T'>{}</entry></template>\
             <template-stack><entry name='S'><templates><member>T</member></templates>{}\
             </entry></template-stack></entry></devices></config>",
        devices(vr("<normal/>", "<ebgp/>")),
        devices(vr("<stub/>", "<ibgp/>"))
    );
    let c = convert(&xml::parse(&doc).unwrap(), &opts()).unwrap();
    let routers: Vec<&Value> = c
        .files
        .iter()
        .filter(|(d, n, _)| d == "DG" && *n == "virtual-routers")
        .flat_map(|(_, _, items)| items.iter())
        .collect();
    let vr = &routers[0]["protocol"];
    let area = vr["ospf"]["area"][0]["type"].as_object().unwrap();
    assert_eq!(area.keys().collect::<Vec<_>>(), ["stub"]);
    let group = vr["bgp"]["peer_group"][0]["type"].as_object().unwrap();
    assert_eq!(group.keys().collect::<Vec<_>>(), ["ibgp"]);
}
