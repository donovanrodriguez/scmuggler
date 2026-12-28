use super::*;

fn conv(extra: &str) -> Converted {
    let doc = format!(
        "<config><shared><pre-rulebase><security><rules><entry name='R'><from><member>any\
             </member></from><to><member>any</member></to><source><member>any</member>\
             </source><destination><member>any</member></destination><service><member>any\
             </member></service><application><member>any</member></application><action>allow\
             </action>{extra}</entry></rules></security></pre-rulebase></shared></config>"
    );
    let opts = Options {
        shared_folder: "ngfw-shared".to_string(),
        ..Options::default()
    };
    convert(&xml::parse(&doc).unwrap(), &opts).unwrap()
}

fn converted(c: &Converted) -> bool {
    c.files.iter().any(|(_, n, items)| {
        *n == "security-rules" && items.iter().any(|v| v["name"].as_str() == Some("R"))
    })
}

#[test]
fn a_rule_with_a_field_it_cannot_read_is_named_with_the_field() {
    let c = conv("<disabled>Yes</disabled>");
    assert!(!converted(&c));
    let line = c.report.not_converted.join("\n");
    assert!(
        line.contains("security-rules `R` in folder `ngfw-shared`: its `disabled` holds"),
        "{line}"
    );
}

#[test]
fn an_unmapped_child_that_holds_only_no_or_nothing_is_harmless_and_yes_is_not() {
    assert!(converted(&conv("<option><a>no</a><b/></option>")));
    assert!(!converted(&conv("<option><a>no</a><b>yes</b></option>")));
}

#[test]
fn a_target_with_text_in_its_devices_refuses_the_rule() {
    assert!(!converted(&conv("<target><devices>fw</devices></target>")));
    assert!(converted(&conv(
        "<target><devices/><negate>no</negate></target>"
    )));
}
