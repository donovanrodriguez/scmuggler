use super::*;

/// A DoS protection rule takes `protection: {}` (seen live in item 18,
/// where a create without `protection` was refused), so an empty
/// `<protection/>` stays an empty object and is not dropped with the
/// empty profile group.
#[test]
fn an_empty_protection_of_a_dos_rule_stays_an_empty_object() {
    let doc = "<config><shared><pre-rulebase><dos><rules><entry name='D'><from><zone>\
                   <member>untrust</member></zone></from><to><zone><member>trust</member>\
                   </zone></to><source><member>any</member></source><destination><member>\
                   any</member></destination><service><member>any</member></service>\
                   <action><protect/></action><protection/></entry></rules></dos>\
                   </pre-rulebase></shared></config>";
    let opts = Options {
        shared_folder: "ngfw-shared".to_string(),
        ..Options::default()
    };
    let c = convert(&xml::parse(doc).unwrap(), &opts).unwrap();
    let rule = c
        .files
        .iter()
        .filter(|(_, n, _)| *n == "dos-protection-rules")
        .flat_map(|(_, _, items)| items.iter())
        .find(|v| v["name"].as_str() == Some("D"))
        .expect("the rule is converted");
    assert_eq!(
        rule["protection"],
        Value::Object(json::Map::new()),
        "{rule:?}"
    );
}
