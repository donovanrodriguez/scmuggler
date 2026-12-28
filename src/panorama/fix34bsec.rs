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

fn security(body: &str) -> String {
    format!(
        "<config><shared><pre-rulebase><security><rules><entry name='R'>{body}</entry>\
             </rules></security></pre-rulebase></shared></config>"
    )
}

const MATCH: &str = "<from><member>any</member></from><to><member>any</member></to>\
        <source><member>10.0.0.1</member></source><destination><member>any</member>\
        </destination><service><member>any</member></service><application><member>any\
        </member></application><action>allow</action>";

/// `only_no` takes any leaf whose text is `no` for a harmless default.
/// A member of a list is a leaf too, so an unmapped match field whose
/// one member is an object named `no` (an address, a user, an
/// application) is taken for "nothing here" and dropped. A QoS rule has
/// no match fields in SCM; with `<source><member>no</member></source>`
/// it is converted and then classifies every flow of its zones, where
/// a member of any other name refuses it.
#[test]
fn fix34bsec_a_member_named_no_in_an_unmapped_match_field_refuses_the_rule() {
    let doc = "<config><shared><pre-rulebase><qos><rules><entry name='Q'>\
            <from><member>any</member></from><to><member>any</member></to>\
            <source><member>no</member></source><destination><member>any</member>\
            </destination><service><member>any</member></service><application><member>any\
            </member></application><action><class>2</class></action></entry></rules></qos>\
            </pre-rulebase></shared></config>";
    let c = conv(doc);
    assert!(
        named(&c, "qos-policy-rules", "Q").is_empty(),
        "a QoS rule that matches only the source `no` was converted to one that matches \
             every source: {:?}",
        named(&c, "qos-policy-rules", "Q")
    );
    // A control: the same rule with another member name is refused.
    let other = conv(&doc.replace("<member>no</member>", "<member>n0</member>"));
    assert!(named(&other, "qos-policy-rules", "Q").is_empty());
}

/// `rule_refusal` reads the first `target` (`entry.child`) and skips
/// every other child named `target`. A second `target` that names a
/// firewall is never looked at, so the rule converts for every
/// firewall of its folder. Duplicates of a mapped field refuse a rule
/// since the fix pass (`Ctx::object`, `seen`); `target` is no mapped
/// field.
#[test]
fn fix34bsec_a_second_target_that_names_a_firewall_refuses_the_rule() {
    let c = conv(&security(&format!(
        "{MATCH}<target><negate>no</negate></target>\
             <target><devices><entry name='007951000123456'/></devices></target>"
    )));
    assert!(
        named(&c, "security-rules", "R").is_empty(),
        "a rule whose second target names one firewall was converted for every firewall"
    );
}

/// The fix of the previous review made any content of
/// `target/devices` refuse a rule, children or text. `target/tags` is
/// still judged by its children alone, so text in it (`<tags>branch
/// </tags>`) passes, and so does an unknown child of `target` that is
/// neither `devices`, `tags`, nor `negate`.
#[test]
fn fix34bsec_a_target_with_text_tags_or_an_unknown_child_refuses_the_rule() {
    let mut converted = Vec::new();
    for target in [
        "<target><tags>branch-firewalls</tags></target>",
        "<target><device-group><member>DG-1</member></device-group></target>",
    ] {
        let c = conv(&security(&format!("{MATCH}{target}")));
        if !named(&c, "security-rules", "R").is_empty() {
            converted.push(target);
        }
    }
    assert!(
        converted.is_empty(),
        "rules with these targets were converted for every firewall: {converted:?}"
    );
}

/// A member list that is present and empty converts to an empty array
/// (`Ty::Strings` with no children), so `<destination/>` gives
/// `destination: []`. The previous review counted a rule that loses
/// its `destination` as broader (finding 3), and its member fix covers
/// a list with a member that cannot be read, not a list with none.
/// Panorama never writes an empty member list in a rule, so this needs
/// a hand-edited or hostile XML.
#[test]
fn fix34bsec_an_empty_member_list_in_a_rule_does_not_convert_to_an_empty_field() {
    let body = MATCH.replace(
        "<destination><member>any</member></destination>",
        "<destination/>",
    );
    let c = conv(&security(&body));
    let found = named(&c, "security-rules", "R");
    assert!(
        found.iter().all(|r| r
            .get("destination")
            .and_then(Value::as_array)
            .is_some_and(|d| !d.is_empty())),
        "a rule with an empty <destination/> was converted with an empty or missing \
             destination: {found:?}"
    );
}
