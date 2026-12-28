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

fn rule(rulebase: &str, body: &str) -> String {
    format!(
        "<config><shared><pre-rulebase><{rulebase}><rules><entry name='R'>{body}</entry>\
             </rules></{rulebase}></pre-rulebase></shared></config>"
    )
}

/// The second pass refuses an empty member list directly under a rule
/// (`<destination/>`), but a match field that is missing altogether
/// converts to a rule without that key. Panorama never writes a
/// security rule without `destination`; the API may take a missing
/// field for `any` or refuse it, which was never seen. Either way the
/// converter should not be the one to decide that a missing match
/// field matches everything, since the empty form of the same field is
/// refused for that reason.
#[test]
fn fix34csec_a_security_rule_without_a_destination_is_not_converted() {
    let body = "<from><member>trust</member></from><to><member>untrust</member></to>\
            <source><member>10.0.0.1</member></source><service><member>any</member>\
            </service><application><member>any</member></application><action>allow</action>";
    let c = conv(&rule("security", body));
    let found = named(&c, "security-rules", "R");
    assert!(
        found.iter().all(|r| r
            .get("destination")
            .and_then(Value::as_array)
            .is_some_and(|d| !d.is_empty())),
        "a rule without <destination> was converted without a destination: {found:?}"
    );
}

/// The empty-list refusal covers member lists directly under a rule
/// only (`!path.contains('/')`), to let `profile-setting/group` through.
/// A PBF or DoS rule names its source zones one level down
/// (`from/zone`). `<from><zone/></from>` converts to `from: {zone: []}`,
/// which may mean every zone to the API (never seen), so a policy-based
/// forwarding rule would redirect traffic of every zone. Panorama never
/// writes an empty zone list.
#[test]
fn fix34csec_an_empty_zone_list_one_level_down_refuses_the_rule() {
    let pbf = "<from><zone/></from><source><member>any</member></source>\
            <destination><member>any</member></destination><service><member>any</member>\
            </service><application><member>any</member></application>\
            <action><forward><egress-interface>ethernet1/2</egress-interface></forward></action>";
    let dos = "<from><zone/></from><to><zone><member>untrust</member></zone></to>\
            <source><member>any</member></source><destination><member>any</member>\
            </destination><service><member>any</member></service><action><deny/></action>\
            <protection/>";
    let mut converted = Vec::new();
    for (rulebase, collection, body) in [
        ("pbf", "pbf-rules", pbf),
        ("dos", "dos-protection-rules", dos),
    ] {
        let c = conv(&rule(rulebase, body));
        let found = named(&c, collection, "R");
        if found
            .iter()
            .any(|r| r["from"]["zone"].as_array().is_some_and(|z| z.is_empty()))
        {
            converted.push(collection);
        }
    }
    assert!(
        converted.is_empty(),
        "a rule with <from><zone/></from> was converted with an empty zone list in {converted:?}"
    );
}
