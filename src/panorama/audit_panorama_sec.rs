use super::*;

fn opts() -> Options {
    Options {
        shared_folder: "ngfw-shared".to_string(),
        ..Options::default()
    }
}

fn conv(doc: &str) -> Result<Converted> {
    convert(&xml::parse(doc).unwrap(), &opts())
}

/// The items of `collection` in every file of the conversion.
fn all<'c>(c: &'c Converted, collection: &str) -> Vec<&'c Value> {
    c.files
        .iter()
        .filter(|(_, n, _)| *n == collection)
        .flat_map(|(_, _, items)| items.iter())
        .collect()
}

fn named<'c>(c: &'c Converted, collection: &str, name: &str) -> Vec<&'c Value> {
    all(c, collection)
        .into_iter()
        .filter(|v| v["name"].as_str() == Some(name))
        .collect()
}

fn shared_rules(kind: &str, rules: &str) -> String {
    format!(
        "<config><shared><pre-rulebase><{kind}><rules>{rules}</rules></{kind}>\
             </pre-rulebase></shared></config>"
    )
}

/// A rule that Panorama pushes only to the firewalls its `target`
/// names (or to every firewall but those, with `negate`) is converted
/// as a rule for every firewall of the folder; the default output only
/// counts the left-out field. An allow rule or a destination NAT rule
/// meant for one firewall is then in force on all of them.
#[test]
fn audit_a_rule_targeted_at_some_firewalls_is_not_converted_for_every_firewall() {
    let target = "<target><devices><entry name='007951000012345'/></devices>\
                      <negate>no</negate></target>";
    let negated = "<target><devices><entry name='007951000012345'/></devices>\
                       <negate>yes</negate></target>";
    let doc = shared_rules(
        "security",
        &format!(
            "<entry name='ONLY-DMZ'><from><member>any</member></from><to><member>any\
                 </member></to><source><member>any</member></source><destination><member>\
                 any</member></destination><service><member>any</member></service>\
                 <application><member>any</member></application><action>allow</action>\
                 {target}</entry>\
                 <entry name='ALL-BUT-DMZ'><from><member>any</member></from><to><member>any\
                 </member></to><source><member>any</member></source><destination><member>\
                 any</member></destination><service><member>any</member></service>\
                 <application><member>any</member></application><action>allow</action>\
                 {negated}</entry>"
        ),
    );
    let c = conv(&doc).unwrap();
    assert!(
        named(&c, "security-rules", "ONLY-DMZ").is_empty(),
        "a rule for one firewall became a rule for all"
    );
    assert!(
        named(&c, "security-rules", "ALL-BUT-DMZ").is_empty(),
        "a rule for all firewalls but one became a rule for all"
    );
    let nat = shared_rules(
        "nat",
        &format!(
            "<entry name='DNAT-ONE'><from><member>untrust</member></from><to><member>\
                 untrust</member></to><source><member>any</member></source><destination>\
                 <member>192.0.2.10</member></destination><service>any</service>\
                 <destination-translation><translated-address>10.0.0.10</translated-address>\
                 </destination-translation>{target}</entry>"
        ),
    );
    let c = conv(&nat).unwrap();
    assert!(
        named(&c, "nat-rules", "DNAT-ONE").is_empty(),
        "a destination NAT rule for one firewall became one for all"
    );
}

/// A security rule with a match field the shape does not name (here
/// `hip-profiles`, the HIP match of PAN-OS before 10.0) is converted
/// without it, so it matches every host. Only `rule-type` and single
/// profiles are refused.
#[test]
fn audit_a_security_rule_with_a_match_field_scm_lacks_is_not_converted() {
    let doc = shared_rules(
        "security",
        "<entry name='CORP-ONLY'><from><member>any</member></from><to><member>any\
             </member></to><source><member>any</member></source><destination><member>any\
             </member></destination><service><member>any</member></service><application>\
             <member>any</member></application><hip-profiles><member>corp-managed</member>\
             </hip-profiles><action>allow</action></entry>",
    );
    let c = conv(&doc).unwrap();
    assert!(
        named(&c, "security-rules", "CORP-ONLY").is_empty(),
        "the rule lost its HIP match and allows every host"
    );
}

/// The SCM PBF rule has no `negate_source` or `negate_destination`
/// (spec, `pbf-rules` of `network-services.yaml`), and the PBF shape does
/// not name them, so a PBF rule that negates its source is converted to
/// match exactly the traffic it excluded.
#[test]
fn audit_a_pbf_rule_that_negates_its_source_is_not_converted_without_it() {
    let doc = shared_rules(
        "pbf",
        "<entry name='DISCARD-OTHERS'><from><zone><member>trust</member></zone></from>\
             <source><member>10.1.0.0/16</member></source><negate-source>yes</negate-source>\
             <destination><member>any</member></destination><negate-destination>no\
             </negate-destination><service><member>any</member></service><application>\
             <member>any</member></application><action><discard/></action></entry>",
    );
    let c = conv(&doc).unwrap();
    let rules = named(&c, "pbf-rules", "DISCARD-OTHERS");
    assert!(
        rules
            .iter()
            .all(|r| r["negate_source"] == Value::Bool(true)),
        "the PBF rule now discards the source it used to exempt: {rules:?}"
    );
}

/// The DoS shape names `negate_source` and `negate_destination`, which
/// the SCM DoS protection rule does not have (spec, `dos-protection-rules`
/// of `security-services.yaml`). The API drops a field its schema lacks
/// without an error (seen live for the match fields of a QoS rule, item
/// 18), so the import creates the rule without its negation.
#[test]
fn audit_a_dos_rule_that_negates_its_source_is_not_converted() {
    let doc = shared_rules(
        "dos",
        "<entry name='EXEMPT-OTHERS'><from><zone><member>untrust</member></zone></from>\
             <to><zone><member>trust</member></zone></to><source><member>198.51.100.0/24\
             </member></source><negate-source>yes</negate-source><destination><member>any\
             </member></destination><service><member>any</member></service><action><allow/>\
             </action></entry>",
    );
    let c = conv(&doc).unwrap();
    assert!(
        named(&c, "dos-protection-rules", "EXEMPT-OTHERS").is_empty(),
        "a DoS rule with a negation SCM does not store was converted"
    );
}

/// A QoS rule loses every match field (the shape names none, because
/// SCM stores none), so a rule that put one application into a class
/// becomes a rule with that class and no match.
#[test]
fn audit_a_qos_rule_with_match_fields_is_not_converted() {
    let doc = shared_rules(
        "qos",
        "<entry name='BULK-LOW'><from><member>trust</member></from><to><member>untrust\
             </member></to><source><member>any</member></source><destination><member>any\
             </member></destination><application><member>bittorrent</member></application>\
             <service><member>any</member></service><action><class>8</class></action>\
             </entry>",
    );
    let c = conv(&doc).unwrap();
    assert!(
        named(&c, "qos-policy-rules", "BULK-LOW").is_empty(),
        "the QoS rule lost its match and puts all traffic into class 8"
    );
}

/// The well-known folder check compares the folder name exactly
/// (letter case aside), and `is_folder_name` allows a space at either
/// end, so a device group named `All ` or ` Mobile Users` passes. If the
/// API trims a folder name (never checked), its config is written into
/// the tenant's root or the mobile users folder.
#[test]
fn audit_a_device_group_named_like_a_well_known_folder_with_a_space_is_refused() {
    for name in ["All ", " Mobile Users", "Prisma Access "] {
        let doc = format!(
            "<config><devices><entry name='p'><device-group><entry name='{name}'><address>\
                 <entry name='a'><fqdn>a.example.com</fqdn></entry></address></entry>\
                 </device-group></entry></devices></config>"
        );
        assert!(
            conv(&doc).is_err(),
            "device group `{name}` became a folder that differs from a well-known one only \
                 by a space"
        );
    }
}

/// `lineage` builds an index of every container and is called once per
/// container (several times), and the `lower` list scans every lineage
/// for each container, so a config with many device groups converts in
/// quadratic time.
#[test]
fn audit_many_device_groups_convert_in_a_few_seconds() {
    let mut doc = String::from("<config><devices><entry name='p'><device-group>");
    for g in 0..6_000 {
        doc.push_str(&format!(
            "<entry name='DG{g}'><address><entry name='a'><fqdn>a.example.com</fqdn>\
                 </entry></address></entry>"
        ));
    }
    doc.push_str("</device-group></entry></devices></config>");
    let root = xml::parse(&doc).unwrap();
    let started = std::time::Instant::now();
    convert(&root, &opts()).unwrap();
    let took = started.elapsed();
    assert!(took.as_secs() < 10, "6,000 device groups took {took:?}");
}

/// `depth` walks each device group up its `parent-dg` chain to the top
/// before the depth limit of 4 is checked, so a chain of N groups costs
/// N squared over 2 lookups before the conversion refuses it.
#[test]
fn audit_a_long_chain_of_device_groups_is_refused_quickly() {
    let n = 8_000;
    let mut doc = String::from("<config><devices><entry name='p'><device-group>");
    for g in 0..n {
        doc.push_str(&format!("<entry name='g{g}'/>"));
    }
    doc.push_str(
        "</device-group></entry></devices><readonly><devices><entry name='p'>\
                      <device-group>",
    );
    for g in 1..n {
        doc.push_str(&format!(
            "<entry name='g{g}'><parent-dg>g{}</parent-dg></entry>",
            g - 1
        ));
    }
    doc.push_str("</device-group></entry></devices></readonly></config>");
    let root = xml::parse(&doc).unwrap();
    let started = std::time::Instant::now();
    let refused = convert(&root, &opts()).is_err();
    let took = started.elapsed();
    assert!(refused);
    assert!(took.as_secs() < 2, "refusing the chain took {took:?}");
}

/// An external dynamic list whose URL carries user info is refused, but
/// one that carries the credential in its query (`?key=`, `?token=`,
/// the form many feed services use) goes into the snapshot as it is.
#[test]
fn audit_an_edl_url_with_a_token_in_its_query_is_not_kept() {
    let doc = "<config><shared><external-list><entry name='FEED'><type><ip><url>\
                   https://feeds.example.com/list.txt?api_key=0123456789abcdef</url>\
                   <recurring><hourly/></recurring></ip></type></entry></external-list>\
                   </shared></config>";
    let c = conv(doc).unwrap();
    let text: Vec<String> = all(&c, "external-dynamic-lists")
        .iter()
        .map(|v| json::to_string(v))
        .collect();
    assert!(
        !text.iter().any(|t| t.contains("0123456789abcdef")),
        "the feed key is in the snapshot: {text:?}"
    );
}

/// `url_has_userinfo` takes the authority from after `://` only, so a
/// URL written with one slash after the scheme, or without a scheme
/// (`//user:pw@host`), keeps its password in the snapshot.
#[test]
fn audit_userinfo_in_an_edl_url_is_found_in_every_spelling() {
    for url in [
        "https:/user:s3cret@feeds.example.com/list.txt",
        "//user:s3cret@feeds.example.com/list.txt",
    ] {
        assert!(url_has_userinfo(url), "{url}");
    }
}

/// Two `rules` lists in one rulebase are converted one by one, and
/// `merge_items` then merges the rules of one name field by field, so
/// two different Panorama rules become one rule that holds the action
/// of the first and the negation of the second.
#[test]
fn audit_two_rules_of_one_name_are_never_merged_into_one() {
    let doc = "<config><shared><pre-rulebase><security>\
                   <rules><entry name='R'><source><member>10.0.0.1</member></source>\
                   <destination><member>any</member></destination><action>allow</action>\
                   </entry></rules>\
                   <rules><entry name='R'><source><member>10.0.0.1</member></source>\
                   <negate-source>yes</negate-source><destination><member>any</member>\
                   </destination><action>deny</action></entry></rules>\
                   </security></pre-rulebase></shared></config>";
    let c = conv(doc).unwrap();
    let rules = named(&c, "security-rules", "R");
    assert!(
        !rules
            .iter()
            .any(|r| r["action"].as_str() == Some("allow")
                && r["negate_source"] == Value::Bool(true)),
        "an allow rule took the negation of another rule: {rules:?}"
    );
}

/// `place_dependents` moves a shared address whose value is a template
/// variable down to the device-group folders that define the variable,
/// and the shared rule that names the address stays in the shared
/// folder. Only `--verbose` prints a `placed:` line; no `needed:` line
/// names the rule. On import the rule names an address its folder does
/// not list, so it resolves to whatever object of that name the
/// tenant's folder line already holds, which may have other content, or
/// the API refuses it.
#[test]
fn audit_a_shared_rule_whose_address_moved_down_is_named_in_the_default_output() {
    let doc = "<config><shared><address><entry name='SRV'><ip-netmask>$SRV_IP</ip-netmask>\
                   </entry></address><pre-rulebase><security><rules><entry name='TO-SRV'><from>\
                   <member>any</member></from><to><member>any</member></to><source><member>any\
                   </member></source><destination><member>SRV</member></destination><service>\
                   <member>any</member></service><application><member>any</member></application>\
                   <action>allow</action></entry></rules></security></pre-rulebase></shared>\
                   <devices><entry name='p'><device-group><entry name='DG'><reference-templates>\
                   <member>T</member></reference-templates></entry></device-group><template>\
                   <entry name='T'><variable><entry name='$SRV_IP'><type><ip-netmask>10.0.0.5\
                   </ip-netmask></type></entry></variable></entry></template></entry></devices>\
                   </config>";
    let c = conv(doc).unwrap();
    let in_shared = c
        .files
        .iter()
        .filter(|(d, n, _)| d == "ngfw-shared" && *n == "addresses")
        .flat_map(|(_, _, items)| items.iter())
        .any(|v| v["name"].as_str() == Some("SRV"));
    let text = c.report.render(false);
    assert!(
        in_shared
            || text
                .lines()
                .any(|l| l.starts_with("needed:") && l.contains("SRV")),
        "the shared rule names an address only a folder below defines, and the default \
             output does not say so:\n{text}"
    );
}
