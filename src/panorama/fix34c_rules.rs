use super::*;

fn conv(doc: &str) -> Converted {
    let opts = Options {
        shared_folder: "ngfw-shared".to_string(),
        ..Options::default()
    };
    convert(&xml::parse(doc).unwrap(), &opts).unwrap()
}

/// SCM refused `profile_setting: {}` (HTTP 400, "profile-setting is
/// missing 'profile-setting'", seen live on 2026-12-17), so an object
/// whose children all convert to nothing is no field.
#[test]
fn an_empty_profile_group_gives_no_profile_setting() {
    let doc = "<config><shared><pre-rulebase><security><rules><entry name='R'>\
            <from><member>any</member></from><to><member>any</member></to>\
            <source><member>any</member></source><destination><member>any</member>\
            </destination><service><member>any</member></service><application>\
            <member>any</member></application><action>allow</action>\
            <profile-setting><group/></profile-setting></entry></rules></security>\
            </pre-rulebase></shared></config>";
    let c = conv(doc);
    let rule = c
        .files
        .iter()
        .filter(|(_, n, _)| *n == "security-rules")
        .flat_map(|(_, _, items)| items)
        .find(|v| v["name"].as_str() == Some("R"))
        .expect("rule converted");
    assert!(rule.get("profile_setting").is_none(), "{rule:?}");
}

/// Panorama writes an empty `<group/>` under `profile-setting` for a
/// rule without a profile group (seen in two lab configs), which is no
/// match field, so the rule converts.
#[test]
fn an_empty_profile_group_does_not_refuse_a_rule() {
    let doc = "<config><shared><pre-rulebase><security><rules><entry name='R'>\
            <from><member>any</member></from><to><member>any</member></to>\
            <source><member>any</member></source><destination><member>any</member>\
            </destination><service><member>any</member></service><application>\
            <member>any</member></application><action>allow</action>\
            <profile-setting><group/></profile-setting></entry></rules></security>\
            </pre-rulebase></shared></config>";
    let c = conv(doc);
    let found = c
        .files
        .iter()
        .filter(|(_, n, _)| *n == "security-rules")
        .flat_map(|(_, _, items)| items)
        .any(|v| v["name"].as_str() == Some("R"));
    assert!(found, "{:?}", c.report.not_converted);
}

/// `<dscp-tos><any/></dscp-tos>` gives no `dscp_tos` key.
#[test]
fn a_dscp_tos_of_any_is_no_field() {
    let doc = "<config><shared><pre-rulebase><qos><rules><entry name='Q'>\
            <action><class>4</class></action><from><member>any</member></from>\
            <to><member>any</member></to><dscp-tos><any/></dscp-tos></entry></rules></qos>\
            </pre-rulebase></shared></config>";
    let c = conv(doc);
    let rule = c
        .files
        .iter()
        .filter(|(_, n, _)| *n == "qos-policy-rules")
        .flat_map(|(_, _, items)| items)
        .find(|v| v["name"].as_str() == Some("Q"))
        .cloned();
    let rule = rule.expect("the rule converts");
    assert!(rule.get("dscp_tos").is_none(), "{rule:?}");
}
