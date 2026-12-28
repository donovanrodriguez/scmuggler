use super::*;
use crate::json::json;

const ANY: &str = "<from><member>any</member></from><to><member>any</member></to>\
                       <destination><member>any</member></destination><application>\
                       <member>any</member></application><service><member>any</member>\
                       </service><action>allow</action>";

/// A config with `shared` holding `shared`, DG-P (a group above)
/// holding `p`, and DG-A (below DG-P, the selected one) holding `a`.
fn config(shared: &str, p: &str, a: &str) -> Element {
    xml::parse(&format!(
        "<config><shared>{shared}</shared><devices><entry name='localhost.localdomain'>\
             <device-group><entry name='DG-P'>{p}</entry><entry name='DG-A'>{a}</entry>\
             </device-group></entry></devices><readonly><devices>\
             <entry name='localhost.localdomain'><device-group><entry name='DG-P'/>\
             <entry name='DG-A'><parent-dg>DG-P</parent-dg></entry></device-group></entry>\
             </devices></readonly></config>"
    ))
    .unwrap()
}

fn rule_with(inner: &str) -> String {
    format!(
        "<pre-rulebase><security><rules><entry name='R'>{ANY}{inner}</entry></rules>\
             </security></pre-rulebase>"
    )
}

fn rule_source(source: &str) -> String {
    rule_with(&format!("<source><member>{source}</member></source>"))
}

fn rule_group(group: &str) -> String {
    rule_with(&format!(
        "<source><member>any</member></source><profile-setting><group><member>{group}\
             </member></group></profile-setting>"
    ))
}

fn needed() -> Options {
    Options {
        shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
        only_groups: vec!["DG-A".to_string()],
        shared_needed: true,
        ..Options::default()
    }
}

fn items<'c>(c: &'c Converted, dir: &str, collection: &str) -> Vec<&'c Value> {
    c.files
        .iter()
        .find(|(d, n, _)| d == dir && *n == collection)
        .map(|(_, _, i)| i.iter().filter(|v| v["folder"] == json!(dir)).collect())
        .unwrap_or_default()
}

fn names(c: &Converted, dir: &str, collection: &str) -> Vec<String> {
    let mut out: Vec<String> = items(c, dir, collection)
        .iter()
        .map(|v| item_key(v))
        .collect();
    out.sort();
    out
}

/// A profile group that names an antivirus profile under `virus` gets
/// it as `virus_and_wildfire_analysis` from `link_profiles`, which runs
/// after `keep_needed`; the profile must not be left out.
#[test]
fn rev33_needed_keeps_the_antivirus_profile_a_profile_group_names() {
    let shared = "<profiles><virus><entry name='AV'><decoder><entry name='http'>\
                      <action>reset-both</action></entry></decoder></entry></virus></profiles>\
                      <profile-group><entry name='PG'><virus><member>AV</member></virus>\
                      </entry></profile-group>";
    let c = convert(&config(shared, "", &rule_group("PG")), &needed()).unwrap();
    let pg = items(&c, "All", "profile-groups");
    assert_eq!(pg.len(), 1);
    assert_eq!(pg[0]["virus_and_wildfire_analysis"], json!(["AV"]));
    assert_eq!(names(&c, "All", "wildfire-anti-virus-profiles"), ["AV"]);
}

/// A data filtering profile names its data objects in `rules.data_object`,
/// which is no registry reference; a kept profile needs them.
#[test]
fn rev33_needed_keeps_the_data_object_a_data_filtering_profile_names() {
    let shared = "<profiles><data-objects><entry name='DO'><pattern-type><predefined>\
                      <pattern><entry name='credit-card-numbers'><file-type><member>any\
                      </member></file-type></entry></pattern></predefined></pattern-type>\
                      </entry></data-objects><data-filtering><entry name='DF'><rules>\
                      <entry name='r1'><data-object>DO</data-object><application><member>any\
                      </member></application><file-type><member>any</member></file-type>\
                      <direction>both</direction><alert-threshold>1</alert-threshold>\
                      <block-threshold>5</block-threshold><log-severity>high</log-severity>\
                      </entry></rules></entry></data-filtering></profiles><profile-group>\
                      <entry name='PG'><data-filtering><member>DF</member></data-filtering>\
                      </entry></profile-group>";
    let c = convert(&config(shared, "", &rule_group("PG")), &needed()).unwrap();
    assert_eq!(names(&c, "All", "data-filtering-profiles"), ["DF"]);
    assert_eq!(names(&c, "All", "data-objects"), ["DO"]);
}

/// A DNS security profile (from an anti-spyware profile's
/// `botnet-domains`) names external dynamic lists by its `lists` entry
/// names; a kept profile needs them.
#[test]
fn rev33_needed_keeps_the_list_a_dns_security_profile_names() {
    let shared = "<external-list><entry name='EDL-D'><type><domain><url>\
                      https://lists.example.com/d.txt</url><recurring><hourly/></recurring>\
                      </domain></type></entry></external-list><profiles><spyware>\
                      <entry name='AS'><botnet-domains><lists><entry name='EDL-D'><action>\
                      <block/></action><packet-capture>disable</packet-capture></entry></lists>\
                      </botnet-domains></entry></spyware></profiles><profile-group>\
                      <entry name='PG'><spyware><member>AS</member></spyware></entry>\
                      </profile-group>";
    let c = convert(&config(shared, "", &rule_group("PG")), &needed()).unwrap();
    let dns = items(&c, "All", "dns-security-profiles");
    assert_eq!(dns.len(), 1, "precondition: the DNS profile is kept");
    assert_eq!(
        dns[0]["botnet_domains"]["lists"][0]["name"],
        json!("EDL-D"),
        "precondition: the DNS profile lists the EDL"
    );
    assert_eq!(names(&c, "All", "external-dynamic-lists"), ["EDL-D"]);
}

/// A dynamic address group of `shared` matches, in the selected folder,
/// the tagged addresses of every folder above it, DG-P's too; only the
/// line of the group's own folder is searched.
#[test]
fn rev33_needed_keeps_tagged_addresses_of_a_group_between_shared_and_the_selection() {
    let shared = "<tag><entry name='t'/></tag><address-group><entry name='g-dyn'>\
                      <dynamic><filter>'t'</filter></dynamic></entry></address-group>";
    let p = "<address><entry name='p-dyn'><fqdn>p.example.com</fqdn><tag><member>t\
                 </member></tag></entry></address>";
    let c = convert(&config(shared, p, &rule_source("g-dyn")), &needed()).unwrap();
    assert_eq!(names(&c, "All", "address-groups"), ["g-dyn"]);
    assert_eq!(names(&c, "DG-P", "addresses"), ["p-dyn"]);
}

/// A log match list acts by itself, as a rule does: nothing names it,
/// so `--shared-needed` always leaves out the ones `shared` defines,
/// and with them the server profiles only they name.
#[test]
fn rev33_needed_keeps_the_log_match_lists_of_shared() {
    let shared = "<log-settings><syslog><entry name='SYS'><server><entry name='s1'>\
                      <server>192.0.2.80</server></entry></server></entry></syslog><system>\
                      <match-list><entry name='SYS-CRITICAL'><filter>(severity geq critical)\
                      </filter><send-syslog><member>SYS</member></send-syslog></entry>\
                      </match-list></system></log-settings>";
    let c = convert(&config(shared, "", &rule_source("any")), &needed()).unwrap();
    assert_eq!(names(&c, "All", "system-match-list"), ["SYS-CRITICAL"]);
    assert_eq!(names(&c, "All", "syslog-server-profiles"), ["SYS"]);
}

fn two_groups() -> Element {
    xml::parse(
        "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG-TOP'/><entry name='DG-CHILD'/></device-group></entry></devices>\
             <readonly><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG-TOP'/><entry name='DG-CHILD'><parent-dg>DG-TOP</parent-dg>\
             </entry></device-group></entry></devices></readonly></config>",
    )
    .unwrap()
}

fn mapped(to: &str, create: bool) -> Options {
    Options {
        shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
        device_groups: vec![("DG-TOP".to_string(), to.to_string())],
        create_parents: create,
        ..Options::default()
    }
}

/// Without `--create-parents`, a path element is not checked against
/// the folders the conversion makes. `DG-TOP=DG-CHILD/top` defines `top`
/// below `DG-CHILD` and `DG-CHILD` (below DG-TOP) below `top`: a loop.
#[test]
fn rev33_a_path_through_a_converted_folder_is_refused_without_create_parents() {
    match convert(&two_groups(), &mapped("DG-CHILD/top", false)) {
        Err(_) => {}
        Ok(c) => {
            let setup = c
                .files
                .iter()
                .find(|(d, _, _)| d == "tenant/setup")
                .unwrap();
            let defs: Vec<(String, String)> = setup
                .2
                .iter()
                .map(|v| {
                    (
                        v["name"].as_str().unwrap().to_string(),
                        v["parent"].as_str().unwrap().to_string(),
                    )
                })
                .collect();
            panic!("converted with the folder definitions {defs:?}");
        }
    }
}

/// With `--create-parents`, the check against converted folders is
/// exact: `dg-child` is defined next to the converted `DG-CHILD`.
#[test]
fn rev33_create_parents_refuses_an_element_that_differs_from_a_converted_folder_in_case() {
    assert!(
        convert(&two_groups(), &mapped("dg-child/top", true)).is_err(),
        "a parent `dg-child` next to the converted folder `DG-CHILD`"
    );
}
