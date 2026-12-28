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

const MATCH: &str = "<from><member>any</member></from><to><member>any</member></to>\
        <source><member>10.0.0.1</member></source><destination><member>any</member>\
        </destination><service><member>any</member></service><application><member>any\
        </member></application><action>allow</action>";

/// The empty-list refusal of the third pass (`empty_in_rule` in
/// `Ctx::value`) covers every member list directly under a rule. That
/// is right for a match field, where an empty list would match more,
/// but `tag` is no match field: an empty `<tag/>` means the rule has no
/// tags, which is what a missing `tag` means, so the rule is refused
/// for nothing. The same holds for the NAT, decryption, PBF, and the
/// other rulebases that map `tag:[s]`. A config written by the XML API
/// or a migration tool can hold `<tag/>`.
#[test]
fn fix34c_an_empty_tag_list_does_not_refuse_a_rule() {
    let doc = format!(
        "<config><shared><pre-rulebase><security><rules><entry name='R'>{MATCH}<tag/>\
             </entry></rules></security></pre-rulebase></shared></config>"
    );
    let c = conv(&doc);
    let found = named(&c, "security-rules", "R");
    assert_eq!(
        found.len(),
        1,
        "a rule with an empty <tag/> was not converted: {:?}",
        c.report.not_converted
    );
    let tags = found[0].get("tag").and_then(Value::as_array);
    assert!(tags.is_none_or(|t| t.is_empty()), "{:?}", found[0]);
}

/// `any:!` makes `<any>` of a QoS `dscp-tos` a checked field
/// (`Ty::Checked`), whose content is never read and never reported.
/// `drop_any_choices` removes `dscp_tos` only when `<any/>` is empty,
/// so `<dscp-tos><any>yes</any></dscp-tos>` or an `<any>` with an
/// element inside converts to a rule with `dscp_tos: {}` and no line
/// about the content that was not read. A rule item is meant to be
/// converted only when nothing inside a mapped field was left out or
/// could not be read (first review, findings 1 to 4).
#[test]
fn fix34c_an_any_choice_with_content_is_not_converted_silently() {
    let mut converted = Vec::new();
    for any in [
        "<any>yes</any>",
        "<any><codepoints><entry name='x'/></codepoints></any>",
    ] {
        let doc = format!(
            "<config><shared><pre-rulebase><qos><rules><entry name='Q'>\
                 <action><class>4</class></action><from><member>any</member></from>\
                 <to><member>any</member></to><dscp-tos>{any}</dscp-tos></entry></rules></qos>\
                 </pre-rulebase></shared></config>"
        );
        let c = conv(&doc);
        if let Some(rule) = named(&c, "qos-policy-rules", "Q").first() {
            converted.push(format!("{any} -> {rule:?}"));
        }
    }
    assert!(
        converted.is_empty(),
        "a dscp-tos whose any choice holds content was converted: {converted:?}"
    );
}
