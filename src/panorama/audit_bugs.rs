use super::*;
use crate::json::json;

fn opts() -> Options {
    Options {
        shared_folder: "ngfw-shared".to_string(),
        ..Options::default()
    }
}

fn tmpl(name: &str, devices: &str) -> String {
    format!(
        "<entry name='{name}'><config><devices><entry name='localhost.localdomain'>\
             {devices}</entry></devices></config></entry>"
    )
}

fn config(groups: &str, templates: &str, stacks: &str, parents: &str) -> Element {
    xml::parse(&format!(
        "<config><shared/><devices><entry name='localhost.localdomain'>\
             <device-group>{groups}</device-group><template>{templates}</template>\
             <template-stack>{stacks}</template-stack></entry></devices><readonly><devices>\
             <entry name='localhost.localdomain'><device-group>{parents}</device-group>\
             </entry></devices></readonly></config>"
    ))
    .unwrap()
}

fn items<'c>(c: &'c Converted, dir: &str, collection: &str) -> &'c [Value] {
    c.files
        .iter()
        .find(|(d, n, _)| d == dir && *n == collection)
        .map(|f| f.2.as_slice())
        .unwrap_or_default()
}

/// A stack's own config chooses the ECMP algorithm `ip-hash` for a
/// virtual router, and its template chooses `ip-modulo`. The algorithm
/// is a choice (one of four), so the stack's branch must replace the
/// template's; `merge_into` keeps both, because `CHOICES` has no entry
/// for it (the only `algorithm` choice there is the key algorithm of a
/// certificate). The same holds for the OSPF area type and the BGP peer
/// group type.
#[test]
fn audit_a_stack_override_of_the_ecmp_algorithm_replaces_the_template_branch() {
    let vr = |algorithm: &str| {
        format!(
            "<network><virtual-router><entry name='vr'><ecmp><enable>yes</enable>\
                 <algorithm>{algorithm}</algorithm></ecmp></entry></virtual-router></network>"
        )
    };
    let root = config(
        "<entry name='DG'><reference-templates><member>S</member>\
             </reference-templates></entry>",
        &tmpl("T", &vr("<ip-modulo/>")),
        &format!(
            "<entry name='S'><templates><member>T</member></templates><config><devices>\
                 <entry name='localhost.localdomain'>{}</entry></devices></config></entry>",
            vr("<ip-hash><use-port>yes</use-port></ip-hash>")
        ),
        "<entry name='DG'/>",
    );
    let c = convert(&root, &opts()).unwrap();
    let routers = items(&c, "DG", "virtual-routers");
    assert_eq!(routers.len(), 1, "{routers:?}");
    let algorithm = &routers[0]["ecmp"]["algorithm"];
    assert_eq!(
        algorithm,
        &json!({"ip_hash": {"use_port": true}}),
        "both branches of the ECMP algorithm were kept"
    );
}

/// The interface rename reaches only `INTERFACE_FIELDS` and the
/// registry references to interface collections. A virtual router's
/// static rendezvous point, a logical router's PIM interfaces, and the
/// interface of a VLAN interface's ARP entry name an interface too, and
/// keep the PAN-OS name, which no folder defines after the rename.
#[test]
fn audit_every_interface_field_of_a_converted_object_follows_the_dollar_name() {
    let devices = "<network><interface><ethernet><entry name='ethernet1/1'><layer3>\
             <dhcp-client/></layer3></entry><entry name='ethernet1/2'><layer2/></entry>\
             </ethernet><vlan><units><entry name='vlan.10'><arp><entry name='10.0.0.5'>\
             <hw-address>00:00:5e:00:53:01</hw-address><interface>ethernet1/2</interface>\
             </entry></arp></entry></units></vlan></interface><virtual-router>\
             <entry name='vr'><interface><member>ethernet1/1</member></interface>\
             <multicast><rp><local-rp><static-rp><interface>ethernet1/1</interface>\
             <address>10.0.0.1/24</address></static-rp></local-rp></rp></multicast></entry>\
             </virtual-router><logical-router><entry name='lr'><vrf><entry name='default'>\
             <interface><member>ethernet1/1</member></interface><multicast><pim>\
             <interface><entry name='ethernet1/1'><dr-priority>1</dr-priority></entry>\
             </interface></pim></multicast></entry></vrf></entry></logical-router></network>";
    let root = config(
        "<entry name='DG'><reference-templates><member>T</member>\
             </reference-templates></entry>",
        &tmpl("T", devices),
        "",
        "<entry name='DG'/>",
    );
    let c = convert(&root, &opts()).unwrap();
    let vr = &items(&c, "DG", "virtual-routers")[0];
    let lr = &items(&c, "DG", "logical-routers")[0];
    let vlan = &items(&c, "DG", "vlan-interfaces")[0];
    let found = [
        ("virtual router interface", vr["interface"][0].clone()),
        (
            "virtual router static RP",
            vr["multicast"]["rp"]["local_rp"]["static_rp"]["interface"].clone(),
        ),
        (
            "logical router interface",
            lr["vrf"][0]["interface"][0].clone(),
        ),
        (
            "logical router PIM interface",
            lr["vrf"][0]["multicast"]["pim"]["interface"][0]["name"].clone(),
        ),
        ("VLAN ARP interface", vlan["arp"][0]["interface"].clone()),
    ];
    let stale: Vec<String> = found
        .iter()
        .filter(|(_, v)| v.as_str().is_some_and(|s| !s.starts_with('$')))
        .map(|(what, v)| format!("{what}: {v:?}"))
        .collect();
    assert!(stale.is_empty(), "PAN-OS names left: {stale:?}");
}

/// The parent group's stack and both child stacks give `ethernet1/1`
/// alike, naming the interface management profile `M`, while the
/// children's stacks give `M` different content. The placement keeps
/// the interface in the parent's folder and moves `M` away from it, so
/// the parent's folder holds an interface that names a profile its
/// line does not define. `place_dependents` follows only
/// `REQUIREMENTS` and `INTERFACE_FIELDS`, not the registry reference
/// `layer3.interface_management_profile`, so nothing brings them back
/// together (the same goes for a zone's zone protection profile, an
/// IKE gateway's crypto profile, and a tunnel's IPsec crypto profile).
#[test]
fn audit_an_object_never_lands_where_its_line_lacks_a_profile_it_names() {
    let net = |ping: &str| {
        tmpl(
            "",
            &format!(
                "<network><interface><ethernet><entry name='ethernet1/1'><layer3>\
                     <dhcp-client/><interface-management-profile>M\
                     </interface-management-profile></layer3></entry></ethernet></interface>\
                     <profiles><interface-management-profile><entry name='M'><ping>{ping}\
                     </ping></entry></interface-management-profile></profiles></network>"
            ),
        )
    };
    let named =
        |name: &str, ping: &str| net(ping).replacen("name=''", &format!("name='{name}'"), 1);
    let root = config(
        "<entry name='DG-P'><reference-templates><member>T-P</member>\
             </reference-templates></entry><entry name='DG-A'><reference-templates>\
             <member>T-A</member></reference-templates></entry><entry name='DG-B'>\
             <reference-templates><member>T-B</member></reference-templates></entry>",
        &format!(
            "{}{}{}",
            named("T-P", "yes"),
            named("T-A", "yes"),
            named("T-B", "no")
        ),
        "",
        "<entry name='DG-P'/><entry name='DG-A'><parent-dg>DG-P</parent-dg></entry>\
             <entry name='DG-B'><parent-dg>DG-P</parent-dg></entry>",
    );
    let c = convert(&root, &opts()).unwrap();
    let mut problems = Vec::new();
    for (dir, _, list) in c
        .files
        .iter()
        .filter(|(_, n, _)| *n == "ethernet-interfaces")
    {
        let profiles = items(&c, dir, "interface-management-profiles");
        for iface in list {
            let wants = iface["layer3"]["interface_management_profile"].as_str();
            if let Some(wants) = wants {
                if !profiles.iter().any(|p| p["name"].as_str() == Some(wants)) {
                    problems.push(format!(
                        "folder {dir}: interface {} names profile {wants}, which the \
                             folder does not list",
                        iface["name"]
                    ));
                }
            }
        }
    }
    assert!(problems.is_empty(), "{problems:?}");
}

/// A template stack can give a firewall its own value of a variable
/// (`template-stack/entry/devices/entry/variable`). SCM has no folder
/// for one firewall, so the override cannot be converted, but nothing
/// reads or reports it: the conversion drops it without a line, and the
/// folder holds the stack's value as if every firewall used it.
#[test]
fn audit_a_per_firewall_variable_override_of_a_stack_gets_a_line() {
    let root = config(
        "<entry name='DG'><reference-templates><member>S</member>\
             </reference-templates></entry>",
        "",
        "<entry name='S'><variable><entry name='$gw'><type><ip-netmask>10.0.0.1\
             </ip-netmask></type></entry></variable><devices><entry name='0000000000001'>\
             <variable><entry name='$gw'><type><ip-netmask>10.9.9.9</ip-netmask></type>\
             </entry></variable></entry></devices></entry>",
        "<entry name='DG'/>",
    );
    let c = convert(&root, &opts()).unwrap();
    let vars = items(&c, "DG", "variables");
    assert_eq!(vars.len(), 1, "{vars:?}");
    let lines = [
        c.report.not_converted.clone(),
        c.report.notes.clone(),
        c.report.warnings.clone(),
    ]
    .concat();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("$gw") && !l.contains("0000000000001")),
        "the per-firewall value of `$gw` is dropped without a line: {lines:?}"
    );
}

/// Review of the registry reference from an IKE gateway to its local
/// certificate: the templates of a parent group and of its two child
/// groups define the same gateway, and the certificate it signs with
/// differs in one child, so the certificate leaves the parent's folder.
/// The gateway follows it, as an interface follows its management
/// profile: no folder holds a gateway whose certificate its line lacks,
/// every folder that had the certificate keeps a gateway, and the report
/// says where the gateway went.
#[test]
fn revike_a_gateway_never_lands_where_its_line_lacks_the_certificate_it_signs_with() {
    let t = |name: &str, cn: &str| {
        format!(
            "<entry name='{name}'><config><shared><certificate><entry name='vpn-cert'>\
                 <common-name>{cn}</common-name></entry></certificate></shared><devices>\
                 <entry name='localhost.localdomain'><network><ike><gateway>\
                 <entry name='GW'><authentication><certificate><local-certificate>\
                 <name>vpn-cert</name></local-certificate></certificate></authentication>\
                 <peer-address><ip>203.0.113.9</ip></peer-address></entry></gateway></ike>\
                 </network></entry></devices></config></entry>"
        )
    };
    let root = config(
        "<entry name='DG-P'><reference-templates><member>T-P</member>\
             </reference-templates></entry><entry name='DG-A'><reference-templates>\
             <member>T-A</member></reference-templates></entry><entry name='DG-B'>\
             <reference-templates><member>T-B</member></reference-templates></entry>",
        &format!("{}{}{}", t("T-P", "one"), t("T-A", "one"), t("T-B", "two")),
        "",
        "<entry name='DG-P'/><entry name='DG-A'><parent-dg>DG-P</parent-dg></entry>\
             <entry name='DG-B'><parent-dg>DG-P</parent-dg></entry>",
    );
    let c = convert(&root, &opts()).unwrap();
    let mut with_gateway = Vec::new();
    let mut problems = Vec::new();
    for (dir, _, list) in c.files.iter().filter(|(_, n, _)| *n == "ike-gateways") {
        let certs = items(&c, dir, "certificates");
        for gw in list {
            with_gateway.push(dir.clone());
            let wants = gw["authentication"]["certificate"]["local_certificate"]
                ["local_certificate_name"]
                .as_str()
                .expect("the gateway names its certificate at the registry path");
            if !certs.iter().any(|p| p["name"].as_str() == Some(wants)) {
                problems.push(format!(
                    "folder {dir}: the gateway names certificate {wants}, which the folder \
                         does not list"
                ));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "{problems:?}\n{}",
        c.report.render(true)
    );
    with_gateway.sort();
    with_gateway.dedup();
    let mut with_cert: Vec<String> = c
        .files
        .iter()
        .filter(|(_, n, list)| *n == "certificates" && !list.is_empty())
        .map(|(d, _, _)| d.clone())
        .collect();
    with_cert.sort();
    assert_eq!(with_gateway, with_cert, "{}", c.report.render(true));
    assert!(!with_gateway.is_empty());
}
