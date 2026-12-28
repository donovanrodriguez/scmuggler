use super::*;

fn conv(doc: &str) -> Converted {
    let opts = Options {
        shared_folder: "ngfw-shared".to_string(),
        ..Options::default()
    };
    convert(&xml::parse(doc).unwrap(), &opts).unwrap()
}

fn named<'c>(c: &'c Converted, collection: &str, name: &str) -> Vec<&'c Value> {
    c.files
        .iter()
        .filter(|(_, n, _)| *n == collection)
        .flat_map(|(_, _, items)| items.iter())
        .filter(|v| v["name"].as_str() == Some(name))
        .collect()
}

/// An empty member list in a rule is refused since this pass, because
/// the API may read it as `any`, and a missing security match field is
/// refused. A member list that holds one empty member
/// (`<destination><member/></destination>`, or a member with only an
/// attribute) still converts, to `destination: [""]`. Panorama never
/// writes an empty member; what the API does with an empty name is no
/// better known than what it does with an empty list, so the converter
/// decides the question in the direction it refuses for `[]`.
#[test]
fn fix34dsec_an_empty_member_in_a_match_field_refuses_the_rule() {
    let mut converted = Vec::new();
    for destination in [
        "<destination><member/></destination>",
        "<destination><member>  </member></destination>",
        "<destination><member name='any'/></destination>",
    ] {
        let doc = format!(
            "<config><shared><pre-rulebase><security><rules><entry name='R'>\
                 <from><member>trust</member></from><to><member>untrust</member></to>\
                 <source><member>10.0.0.1</member></source>{destination}\
                 <service><member>any</member></service><application><member>any</member>\
                 </application><action>allow</action></entry></rules></security>\
                 </pre-rulebase></shared></config>"
        );
        let c = conv(&doc);
        if let Some(rule) = named(&c, "security-rules", "R").first() {
            converted.push(format!("{destination} -> {}", rule["destination"]));
        }
    }
    assert!(
        converted.is_empty(),
        "a rule with an empty member in a match field was converted: {converted:?}"
    );
}
