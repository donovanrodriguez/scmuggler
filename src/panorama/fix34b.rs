use super::*;

fn conv(doc: &str) -> Converted {
    let opts = Options {
        shared_folder: "ngfw-shared".to_string(),
        ..Options::default()
    };
    convert(&xml::parse(doc).unwrap(), &opts).unwrap()
}

fn holds(c: &Converted, collection: &str, name: &str) -> bool {
    c.files.iter().any(|(_, n, items)| {
        *n == collection && items.iter().any(|v| v["name"].as_str() == Some(name))
    })
}

/// A QoS rule whose match is `any` everywhere and whose DSCP/TOS is
/// `any` (`<dscp-tos><any/></dscp-tos>`, how PAN-OS writes the default,
/// seen in the lab config of 2026-12-17) converted before the second
/// fix pass. `dscp_tos` is a mapped field whose shape knows only
/// `codepoints`, so `any` is left out inside it, `unread_rule_field`
/// counts that, and the rule is refused although `any` means what a
/// rule without `dscp_tos` means.
#[test]
fn fix34b_a_qos_rule_with_dscp_tos_any_is_converted() {
    let doc = "<config><shared><pre-rulebase><qos><rules><entry name='QOS-ALL'>\
                   <action><class>4</class></action><from><member>any</member></from>\
                   <to><member>any</member></to><source><member>any</member></source>\
                   <destination><member>any</member></destination>\
                   <dscp-tos><any/></dscp-tos></entry></rules></qos></pre-rulebase>\
                   </shared></config>";
    let c = conv(doc);
    assert!(
        holds(&c, "qos-policy-rules", "QOS-ALL"),
        "a QoS rule with dscp-tos any was refused: {:?}",
        c.report.not_converted
    );
}

/// The first fix pass matched credential words anywhere in a query
/// parameter name; the second matches whole parts only, so a name that
/// writes two words as one (`authtoken`, `apiToken`, `clientSecret`,
/// `authkey`) is no credential any more and the external dynamic list
/// is converted with the feed credential in its URL.
#[test]
fn fix34b_an_edl_url_with_a_one_word_credential_parameter_is_still_refused() {
    for param in ["authtoken", "apiToken", "clientSecret", "authkey"] {
        let doc = format!(
            "<config><shared><external-list><entry name='FEED'><type><ip><url>\
                 https://feeds.example.com/list.txt?{param}=0123456789abcdef</url>\
                 <recurring><hourly/></recurring></ip></type></entry></external-list>\
                 </shared></config>"
        );
        let c = conv(&doc);
        let text: Vec<String> = c
            .files
            .iter()
            .flat_map(|(_, _, items)| items.iter())
            .map(json::to_string)
            .collect();
        assert!(
            !text.iter().any(|t| t.contains("0123456789abcdef")),
            "{param}: the feed credential is in the snapshot: {text:?}"
        );
    }
}
