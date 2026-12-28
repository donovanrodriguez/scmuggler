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

/// Panorama writes `<option><disable-server-response-inspection>no
/// </disable-server-response-inspection></option>` into a security rule
/// whenever the option was ever touched in the UI; `no` is the default
/// and means what a rule without the element means. `rule_refusal`
/// counts only a direct `negate-*` child with `no` as harmless, so such
/// a rule is no longer converted. Measured on the lab config
/// `04995120_2026-12-17_pano-12-16-26.xml`: three security rules with
/// this element set to `no` converted at HEAD and are refused now.
#[test]
fn fix34_a_rule_with_server_response_inspection_left_on_is_still_converted() {
    let c = security(
        "<option><disable-server-response-inspection>no\
             </disable-server-response-inspection></option>",
    );
    assert!(
        has_rule(&c),
        "a rule with the default `disable-server-response-inspection no` was refused"
    );
}

/// `<icmp-unreachable>no</icmp-unreachable>` is the default of a
/// security rule. The fix notes say only `icmp-unreachable yes`
/// refuses a rule, but the code treats `no` as harmless only for a
/// child whose name starts with `negate`, so `no` refuses it too.
#[test]
fn fix34_a_rule_with_icmp_unreachable_no_is_still_converted() {
    let c = security("<icmp-unreachable>no</icmp-unreachable>");
    assert!(
        has_rule(&c),
        "a rule with the default `icmp-unreachable no` was refused"
    );
}
