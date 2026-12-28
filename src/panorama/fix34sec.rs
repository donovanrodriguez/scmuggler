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

/// One security rule in `shared` with `extra` added to an allow-any
/// rule whose `source` is `source`.
fn rule(name: &str, source: &str, extra: &str) -> String {
    format!(
        "<config><shared><pre-rulebase><security><rules><entry name='{name}'>\
             <from><member>any</member></from><to><member>any</member></to>\
             <source>{source}</source><destination><member>any</member></destination>\
             <service><member>any</member></service><application><member>any</member>\
             </application><action>allow</action>{extra}</entry></rules></security>\
             </pre-rulebase></shared></config>"
    )
}

/// `rule_refusal` skips every child that a field of the shape maps and
/// leaves its value to `Ctx::value`, which drops a value it cannot read
/// with a `bad value` count and converts the rule without the field.
/// A hostile config can therefore still get a broader or other rule
/// through: `disabled` spelled `Yes` turns a disabled allow rule into
/// an active one, `negate-source` spelled `Yes` turns "everything but
/// these sources" into "only these sources", and stray text in a member
/// list drops the whole list, so `destination` falls back to what the
/// API defaults a missing field to.
#[test]
fn fix34sec_a_disabled_rule_spelled_otherwise_is_not_converted_as_active() {
    let disabled = conv(&rule(
        "OFF",
        "<member>10.1.1.1</member>",
        "<disabled>Yes</disabled>",
    ));
    for r in named(&disabled, "security-rules", "OFF") {
        assert_eq!(
            r.get("disabled"),
            Some(&Value::Bool(true)),
            "a disabled rule was converted as an active one: {r:?}"
        );
    }
}

/// See above: `negate-source` spelled `Yes`.
#[test]
fn fix34sec_a_negated_source_spelled_otherwise_is_not_converted_as_plain() {
    let negated = conv(&rule(
        "ALL-BUT",
        "<member>10.1.1.1</member>",
        "<negate-source>Yes</negate-source>",
    ));
    for r in named(&negated, "security-rules", "ALL-BUT") {
        assert_eq!(
            r.get("negate_source"),
            Some(&Value::Bool(true)),
            "a negated source was converted as a plain one: {r:?}"
        );
    }
}

/// See above: stray text in a member list drops the whole list.
#[test]
fn fix34sec_a_destination_that_cannot_be_read_is_not_dropped_from_the_rule() {
    let doc = rule("DEST", "<member>any</member>", "").replace(
        "<destination><member>any</member></destination>",
        "<destination>x<member>10.9.9.9</member></destination>",
    );
    let stray = conv(&doc);
    for r in named(&stray, "security-rules", "DEST") {
        assert!(
            r.get("destination")
                .is_some_and(|d| d != &Value::Array(Vec::new())),
            "a rule whose destination could not be read was converted without one: {r:?}"
        );
    }
}

/// See above: a member with an element inside leaves an empty list.
#[test]
fn fix34sec_a_source_member_that_cannot_be_read_does_not_leave_an_empty_source() {
    let member = conv(&rule("SRC", "<member>10.1.1.1<x/></member>", ""));
    for r in named(&member, "security-rules", "SRC") {
        assert!(
            r.get("source")
                .is_some_and(|d| d != &Value::Array(Vec::new())),
            "a rule whose only source could not be read was converted with none: {r:?}"
        );
    }
}

/// A `target` refuses a rule only when its `devices` holds an `entry`
/// or its `tags` holds anything. A `devices` element with other
/// children (or text) names firewalls in a form the check does not
/// know, and the rule is converted for every firewall of its folder.
/// Fail closed: anything inside `devices` should refuse.
#[test]
fn fix34sec_a_target_with_any_device_content_refuses_the_rule() {
    let c = conv(&rule(
        "ONE-FW",
        "<member>any</member>",
        "<target><devices><member>007951000012345</member></devices></target>",
    ));
    assert!(
        named(&c, "security-rules", "ONE-FW").is_empty(),
        "a rule with device content in its target was converted for every firewall"
    );
}

/// `credential_parameter` compares the raw name, so a percent-encoded
/// parameter name (`%74oken` is `token`) passes and the feed credential
/// reaches the snapshot.
#[test]
fn fix34sec_an_edl_url_with_an_encoded_credential_parameter_is_not_kept() {
    let doc = "<config><shared><external-list><entry name='FEED'><type><ip><url>\
                   https://feeds.example.com/list.txt?%74oken=0123456789abcdef</url>\
                   <recurring><hourly/></recurring></ip></type></entry></external-list>\
                   </shared></config>";
    let c = conv(doc);
    let text: Vec<String> = c
        .files
        .iter()
        .flat_map(|(_, _, items)| items.iter())
        .map(json::to_string)
        .collect();
    assert!(
        !text.iter().any(|t| t.contains("0123456789abcdef")),
        "the feed token is in the snapshot: {text:?}"
    );
}

/// The refusal line names the parameter "and never its value". A query
/// that is the credential alone (`?<key>`, no `=`), whose text holds a
/// credential word, is taken for a name and printed whole.
#[test]
fn fix34sec_the_refusal_of_an_edl_never_prints_a_bare_query_credential() {
    let doc = "<config><shared><external-list><entry name='FEED'><type><ip><url>\
                   https://feeds.example.com/list.txt?apikeyZZ9f8e7d6c5b4a3210</url>\
                   <recurring><hourly/></recurring></ip></type></entry></external-list>\
                   </shared></config>";
    let c = conv(doc);
    let text = c.report.render(true);
    assert!(
        !text.contains("ZZ9f8e7d6c5b4a3210"),
        "the report prints the bare query credential: {text}"
    );
}
