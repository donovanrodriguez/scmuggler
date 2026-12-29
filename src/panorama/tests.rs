use super::*;
use crate::diff::{self, Item, Snapshot};
use crate::export::Pulled;
use crate::import::{self, Consent, Limits, Mode, Op};
use crate::json::json;
use crate::scratch::Scratch;
use crate::sim::{Home, Sim};
use crate::snapshot::{IdMap, SnippetEntry, Snippets};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/panorama/panorama.xml"
);

fn fixture() -> Element {
    xml::parse_bytes(&std::fs::read(FIXTURE).unwrap()).unwrap()
}

/// The tree most tests convert into: `shared` in the firewall container
/// and the device groups below it, as `--shared-folder ngfw-shared`
/// gives. The default tree has its own tests in `item_29`.
fn options() -> Options {
    Options {
        shared_folder: "ngfw-shared".to_string(),
        ..Options::default()
    }
}

/// What `convert` does without a folder flag.
fn defaults() -> Options {
    Options {
        shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
        ..Options::default()
    }
}

fn converted() -> Converted {
    convert(&fixture(), &options()).unwrap()
}

/// The items of one file of a conversion.
fn file<'c>(c: &'c Converted, dir: &str, collection: &str) -> &'c [Value] {
    let found = c
        .files
        .iter()
        .find(|(d, n, _)| d == dir && *n == collection);
    &found
        .unwrap_or_else(|| panic!("no file {dir}/{collection}"))
        .2
}

fn named<'v>(items: &'v [Value], name: &str) -> &'v Value {
    let found = items.iter().find(|v| v["name"].as_str() == Some(name));
    found.unwrap_or_else(|| panic!("no item {name}"))
}

/// The collections a conversion fills that `import` never writes; it
/// gives each difference a `?` note. None since item 61.
const NEVER_WRITTEN: &[&str] = &[];

#[test]
fn every_mapping_has_a_shape_that_parses_and_a_folder_collection() {
    for m in MAPPINGS {
        assert!(!parse_fields(m.shape).is_empty(), "{}", m.collection);
        let (_, c) = client::collection_named(m.collection)
            .unwrap_or_else(|| panic!("{} is no registry collection", m.collection));
        assert!(c.list.bound_to.is_empty(), "{} is bound to folders", c.name);
        assert_eq!(
            c.write.writes == client::Writes::Allowed,
            !NEVER_WRITTEN.contains(&c.name),
            "{}",
            c.name
        );
        let single = c.shape.identity == client::Identity::Single;
        assert_eq!(matches!(m.kind, Kind::Single(_)), single, "{}", c.name);
        if m.path.contains(&"*") {
            assert!(m.parent.is_some(), "{} has a `*` and no parent key", c.name);
        }
    }
    let keys: BTreeSet<_> = MAPPINGS
        .iter()
        .map(|m| (m.path, m.collection, m.within))
        .collect();
    assert_eq!(
        keys.len(),
        MAPPINGS.len(),
        "two mappings share a path and a collection"
    );
    // The entry mappings of one path differ in `within`, and the
    // settings mappings of one path never name one element twice.
    for (i, a) in MAPPINGS.iter().enumerate() {
        for b in MAPPINGS.iter().skip(i + 1).filter(|b| b.path == a.path) {
            assert_eq!(
                a.kind == Kind::Entries,
                b.kind == Kind::Entries,
                "{:?}",
                a.path
            );
            if a.kind == Kind::Entries {
                assert_ne!(a.within, b.within, "{:?}", a.path);
                continue;
            }
            let xml = |m: &Mapping| -> BTreeSet<String> {
                parse_fields(m.shape).into_iter().map(|f| f.xml).collect()
            };
            let shared: Vec<String> = xml(a).intersection(&xml(b)).cloned().collect();
            assert!(shared.is_empty(), "{:?}: {shared:?}", a.path);
        }
    }
}

#[test]
fn a_shape_reads_an_enum_a_number_and_a_yes_no_text() {
    let fields = parse_fields("a:s<x|y z> b:n c:t");
    assert_eq!(
        fields[0].ty,
        Ty::Enum(vec!["x".to_string(), "y z".to_string()])
    );
    assert_eq!(fields[1].ty, Ty::Number);
    assert_eq!(fields[2].ty, Ty::BoolText);
    let m = m(&["tag"], "tags", "a:s<x|y z> b:n c:t d:s<x>");
    let list = xml::parse(
        "<tag><entry name='T'><a>y z</a><b>-1.5</b><c>yes</c><d></d></entry>\
             <entry name='U'><a>w</a><b>1e</b><c>maybe</c></entry></tag>",
    )
    .unwrap();
    let mut report = Report::default();
    let items = convert_entries(&list, &m, "f", None, &mut BTreeSet::new(), &mut report);
    assert_eq!(
        items[0],
        json!({"a": "y z", "b": (json::parse("-1.5").unwrap()), "c": "true",
                   "folder": "f", "name": "T"})
    );
    assert_eq!(items[1], json!({"folder": "f", "name": "U"}));
    let bad: Vec<&str> = report.bad_values.keys().map(|(_, p)| p.as_str()).collect();
    assert_eq!(
        bad,
        ["a", "b", "c"],
        "an empty enum element is no bad value"
    );
}

/// A device group's folder gets the network config of the template
/// stack it references: the stack's own config first, then its
/// templates in order, each leaf from the first that sets it.
#[test]
fn interfaces_and_zones_come_from_the_template_stack_of_the_device_group() {
    let c = converted();
    let f = |collection: &str, name: &str| named(file(&c, "DG-BRANCH", collection), name).clone();
    // TPL-BASE comes before TPL-NET, so its comment wins, and the link
    // speed only TPL-NET sets is kept.
    assert_eq!(
        f("ethernet-interfaces", "$ethernet1_1"),
        json!({"comment": "untrust", "folder": "DG-BRANCH", "link_speed": "1000",
                   "name": "$ethernet1_1", "default_value": "ethernet1/1",
                   "layer3": {"interface_management_profile": "MGMT-PING",
                              "ip": [{"name": "198.51.100.2/24"}]}})
    );
    assert_eq!(f("ethernet-interfaces", "$ethernet1_5")["tap"], json!({}));
    assert_eq!(
        f("ethernet-interfaces", "$ethernet1_4")["aggregate_group"],
        json!("$ae1")
    );
    assert_eq!(
        f("layer3-subinterfaces", "$ethernet1_2.10"),
        json!({"comment": "users", "folder": "DG-BRANCH", "ip": [{"name": "192.0.2.1/26"}],
                   "name": "$ethernet1_2.10", "parent_interface": "$ethernet1_2", "tag": 10})
    );
    assert_eq!(
        f("layer3-subinterfaces", "$ae1.5"),
        json!({"folder": "DG-BRANCH", "name": "$ae1.5", "parent_interface": "$ae1", "tag": 5})
    );
    assert_eq!(
        f("layer2-subinterfaces", "$ethernet1_3.20"),
        json!({"folder": "DG-BRANCH", "name": "$ethernet1_3.20",
                   "parent_interface": "$ethernet1_3", "vlan_tag": "20"})
    );
    assert_eq!(
        f("aggregate-interfaces", "$ae1")["default_value"],
        json!("ae1")
    );
    assert_eq!(
        f("aggregate-interfaces", "$ae1")["layer3"],
        json!({"ip": [{"name": "203.0.113.1/30"}], "lacp": {"enable": true, "mode": "active"}})
    );
    assert_eq!(
        f("zones", "TRUST"),
        json!({"enable_user_identification": true, "folder": "DG-BRANCH", "name": "TRUST",
                   "network": {"layer3": ["$ethernet1_2.10", "$vlan.30"],
                               "zone_protection_profile": "ZP-DEFAULT"}})
    );
    // DG-STORE references stacks that give the same config below
    // DG-BRANCH, so it lists only copies.
    for collection in ["zones", "ethernet-interfaces", "general-settings"] {
        assert_eq!(c.report.counts[&("DG-STORE".to_string(), collection)], 0);
    }
    assert!(!file(&c, "DG-STORE", "zones").is_empty());
}

/// Loopback, tunnel, and VLAN interfaces are named `$` and their PAN-OS
/// name, which they keep as `default_value`, and every value that names
/// one follows; a comment does not.
#[test]
fn variable_interfaces_get_dollar_names_and_their_references_follow() {
    let c = converted();
    let f = |collection: &str, name: &str| named(file(&c, "DG-BRANCH", collection), name).clone();
    assert_eq!(
        f("tunnel-interfaces", "$tunnel.1"),
        json!({"comment": "to hub", "default_value": "tunnel.1", "folder": "DG-BRANCH",
                   "name": "$tunnel.1"})
    );
    assert_eq!(
        f("loopback-interfaces", "$loopback.1")["default_value"],
        json!("loopback.1")
    );
    assert_eq!(
        f("vlan-interfaces", "$vlan.30")["default_value"],
        json!("vlan.30")
    );
    assert_eq!(f("zones", "VPN")["network"]["layer3"], json!(["$tunnel.1"]));
    assert_eq!(
        f("ipsec-tunnels", "IPSEC-HUB")["tunnel_interface"],
        json!("$tunnel.1")
    );
    assert_eq!(
        f("gre-tunnels", "GRE-1")["tunnel_interface"],
        json!("$tunnel.1")
    );
    assert_eq!(
        f("virtual-routers", "default")["interface"],
        json!(["$ethernet1_1", "$tunnel.1"])
    );
    let vrf = &f("logical-routers", "lr-1")["vrf"][0];
    assert_eq!(vrf["interface"], json!(["$loopback.1"]));
    assert_eq!(
        vrf["routing_table"]["ip"]["static_route"][0]["interface"],
        json!("$tunnel.1")
    );
}

/// The template's device settings become one settings object per
/// collection and folder; the stack's own timezone wins over the one of
/// its template, and the settings of one PAN-OS element are split by
/// collection.
#[test]
fn device_settings_become_one_settings_object_per_folder() {
    let c = converted();
    let one = |collection: &str| {
        let items = file(&c, "DG-BRANCH", collection);
        assert_eq!(items.len(), 1, "{collection}: {items:?}");
        items[0].clone()
    };
    assert_eq!(
        one("general-settings"),
        json!({"folder": "DG-BRANCH",
                   "general": {"domain": "example.com", "login_banner": "authorized use only",
                               "setting": {"management": {"auto_acquire_commit_lock": true}},
                               "timezone": "America/New_York"}})
    );
    assert_eq!(
        one("service-settings")["services"],
        json!({"dns_setting": {"servers": {"primary": "192.0.2.53",
                                               "secondary": "198.51.100.53"}},
                   "ntp_servers": {"primary_ntp_server": {
                       "authentication_type": {"symmetric_key": {"algorithm": {"sha1": {
                           "authentication_key": (snapshot::SECRET_PLACEHOLDER)}},
                           "key_id": 1}},
                       "ntp_server_address": "192.0.2.123"}}})
    );
    assert_eq!(
        one("session-settings")["session_settings"],
        json!({"config": {"rematch": true}, "packet_buffer_protection_enable": true})
    );
    assert_eq!(
        one("session-timeouts")["session_timeouts"],
        json!({"timeout_tcp": 1800})
    );
    assert_eq!(one("tcp-settings")["tcp"], json!({"urgent_data": "clear"}));
    assert_eq!(
        one("content-id-settings")["content_id"],
        json!({"strip_x_fwd_for": true})
    );
    assert_eq!(
        one("update-schedule")["update_schedule"],
        json!({"threats": {"recurring": {"daily": {"action": "download-and-install",
                                                        "at": "02:00"}}}})
    );
    assert_eq!(
        one("management-interface")["management_interface"],
        json!({"permitted_ip": [{"name": "192.0.2.0/24"}]})
    );
    assert_eq!(
        one("authentication-portals"),
        json!({"authentication_profile": "AUTH-RADIUS", "folder": "DG-BRANCH",
                   "idle_timer": 15, "timer": 60, "tls_service_profile": "TLS-MGMT"})
    );
    assert_eq!(
        one("motd-banner-settings")["motd_and_banner"],
        json!({"message": "maintenance window on sundays", "motd_enable": true})
    );
}

/// The template's shared objects: server profiles, certificates, and
/// identity objects, each secret as the placeholder and a private key
/// left out.
#[test]
fn template_objects_convert_with_their_secrets_hidden() {
    let c = converted();
    let f = |collection: &str, name: &str| named(file(&c, "DG-BRANCH", collection), name).clone();
    let hidden = json!(snapshot::SECRET_PLACEHOLDER);
    assert_eq!(
        f("radius-server-profiles", "RADIUS-1")["server"][0]["secret"],
        hidden
    );
    assert_eq!(
        f("radius-server-profiles", "RADIUS-1")["protocol"],
        json!({"PAP": {}})
    );
    assert_eq!(f("ldap-server-profiles", "LDAP-1")["bind_password"], hidden);
    assert_eq!(f("local-users", "localadmin")["password"], hidden);
    assert_eq!(f("bgp-auth-profiles", "BGP-AUTH")["secret"], hidden);
    assert_eq!(
        f("ike-gateways", "GW-HUB")["authentication"],
        json!({"pre_shared_key": {"key": (snapshot::SECRET_PLACEHOLDER)}})
    );
    assert_eq!(
        f("certificates", "CA-ROOT"),
        json!({"algorithm": "RSA", "ca": "true", "common_name": "Example Root CA",
                   "expiry_epoch": "1893456000", "folder": "DG-BRANCH",
                   "issuer": "/CN=Example Root CA", "name": "CA-ROOT",
                   "public_key": "-----BEGIN CERTIFICATE-----inventedcertificate-----END CERTIFICATE-----",
                   "subject": "/CN=Example Root CA"})
    );
    assert_eq!(
        f("certificate-profiles", "CERT-PROF"),
        json!({"ca_certificates": [{"default_ocsp_url": "http://ocsp.example.com",
                                        "name": "CA-ROOT"}],
                   "folder": "DG-BRANCH", "name": "CERT-PROF", "use_ocsp": true,
                   "username_field": {"subject": "common-name"}})
    );
    assert_eq!(
        f("authentication-profiles", "AUTH-RADIUS")["method"],
        json!({"radius": {"server_profile": "RADIUS-1"}})
    );
    assert_eq!(
        f("authentication-sequences", "AUTH-SEQ")["authentication_profiles"],
        json!(["AUTH-RADIUS"])
    );
    assert_eq!(
        f("local-user-groups", "local-group")["user"],
        json!(["localadmin"])
    );
    assert_eq!(
        file(&c, "DG-BRANCH", "ssl-decryption-settings"),
        [json!({"folder": "DG-BRANCH", "ssl_decrypt": {
                "forward_trust_certificate": {"rsa": "CA-ROOT"}}})]
    );
    // The exclusions are objects of their own in SCM.
    assert_eq!(
        file(&c, "DG-BRANCH", "decryption-exclusions"),
        [json!({"folder": "DG-BRANCH", "name": "*.example.com", "description": "pinned"})]
    );
    assert_eq!(
        f("config-match-list", "CFG-ALL")["send_syslog"],
        json!(["TPL-SYSLOG"])
    );
    assert_eq!(
        f("syslog-server-profiles", "TPL-SYSLOG")["server"],
        json!([{"facility": "LOG_USER", "format": "BSD", "name": "s1", "port": 514,
                    "server": "192.0.2.80", "transport": "UDP"}])
    );
    assert_eq!(
        f("tls-service-profiles", "TLS-MGMT")["protocol_settings"],
        json!({"min_version": "tls1-2"})
    );
}

/// Crypto, VPN, routing, and the other network profiles of the template.
#[test]
fn crypto_vpn_routing_and_network_profiles_convert() {
    let c = converted();
    let f = |collection: &str, name: &str| named(file(&c, "DG-BRANCH", collection), name).clone();
    assert_eq!(
        f("ike-crypto-profiles", "IKE-AES"),
        json!({"dh_group": ["group14"], "encryption": ["aes-256-cbc"], "folder": "DG-BRANCH",
                   "hash": ["sha256"], "lifetime": {"hours": 8}, "name": "IKE-AES"})
    );
    assert_eq!(
        f("ipsec-crypto-profiles", "IPSEC-AES"),
        json!({"dh_group": "group14", "esp": {"authentication": ["sha256"],
                                                  "encryption": ["aes-256-gcm"]},
                   "folder": "DG-BRANCH", "lifetime": {"hours": 1}, "name": "IPSEC-AES"})
    );
    assert_eq!(
        f("ipsec-tunnels", "IPSEC-HUB")["auto_key"],
        json!({"ike_gateway": [{"name": "GW-HUB"}], "ipsec_crypto_profile": "IPSEC-AES",
                   "proxy_id": [{"local": "192.0.2.0/26", "name": "p1",
                                 "remote": "198.51.100.0/24"}]})
    );
    assert_eq!(
        f("gre-tunnels", "GRE-1")["peer_address"],
        json!({"ip": "203.0.113.10"})
    );
    assert_eq!(
        f("virtual-routers", "default")["routing_table"],
        json!({"ip": {"static_route": [{"destination": "0.0.0.0/0",
                "interface": "$ethernet1_1", "metric": 10, "name": "default-route",
                "nexthop": {"ip_address": "198.51.100.1"}}]}})
    );
    assert_eq!(
        f("route-prefix-lists", "PL-DEFAULT")["type"],
        json!({"ipv4": {"ipv4_entry": [{"action": "permit", "name": 10,
                "prefix": {"entry": {"less_than_or_equal": 32, "network": "0.0.0.0/0"}}}]}})
    );
    assert_eq!(
        f("zone-protection-profiles", "ZP-DEFAULT"),
        json!({"flood": {"udp": {"enable": true, "red": {"activate_rate": 10000,
                       "alarm_rate": 10000, "maximal_rate": 40000}}},
                   "folder": "DG-BRANCH", "mptcp_option_strip": "global", "name": "ZP-DEFAULT",
                   "scan": [{"action": {"alert": {}}, "interval": 2, "name": "8001",
                             "threshold": 100}],
                   "spoofed_ip_discard": true, "tcp_timestamp_strip": true})
    );
    assert_eq!(
        f("interface-management-profiles", "MGMT-PING"),
        json!({"folder": "DG-BRANCH", "https": false, "name": "MGMT-PING",
                   "permitted_ip": [{"name": "192.0.2.0/24"}], "ping": true})
    );
    assert_eq!(
        f("dns-proxies", "DNS-PROXY"),
        json!({"default": {"primary": "192.0.2.53"}, "enabled": true, "folder": "DG-BRANCH",
                   "interface": ["$ethernet1_2.10"], "name": "DNS-PROXY"})
    );
    assert_eq!(
        f("qos-profiles", "QOS-1")["aggregate_bandwidth"],
        json!({"egress_max": 100})
    );
    assert_eq!(
        f("dhcp-interfaces", "$ethernet1_2.10")["server"],
        json!({"ip_pool": ["192.0.2.10-192.0.2.50"], "mode": "enabled",
                   "option": {"gateway": "192.0.2.1", "lease": {"timeout": 720}}})
    );
}

/// What phase 1 left out and SCM has a place for: antivirus profiles,
/// the DNS policy of anti-spyware profiles, the other rulebases, and
/// the objects phase 1 did not map.
#[test]
fn the_left_outs_of_phase_one_that_have_a_place_convert() {
    let c = converted();
    let shared = "ngfw-shared";
    let f =
        |dir: &str, collection: &str, name: &str| named(file(&c, dir, collection), name).clone();
    assert_eq!(
        f(shared, "wildfire-anti-virus-profiles", "Mail-AV"),
        json!({"description": "mail wildfire", "folder": shared,
                   "mlav_exception": [{"description": "false positive",
                                       "filename": "invented.exe", "name": "mlav-1"}],
                   "name": "Mail-AV", "packet_capture": true,
                   "rules": [{"analysis": "public-cloud", "application": ["smtp"],
                              "direction": "both", "name": "mail"}]})
    );
    assert_eq!(
        f(shared, "profile-groups", "AV-Only"),
        json!({"folder": shared, "name": "AV-Only", "virus_and_wildfire_analysis": ["Mail-AV"]})
    );
    assert_eq!(
        f(shared, "dns-security-profiles", "Outbound-AS")["folder"],
        json!(shared)
    );
    assert!(f(shared, "anti-spyware-profiles", "Outbound-AS")
        .get("botnet_domains")
        .is_none());
    assert_eq!(
        f(shared, "dos-protection-profiles", "DOS-CLASSIFIED"),
        json!({"description": "per source", "folder": shared, "name": "DOS-CLASSIFIED",
                   "type": "classified",
                   "flood": {"tcp_syn": {"enable": true, "syn_cookies": {"activate_rate": 10000,
                       "alarm_rate": 10000, "block": {"duration": 300}, "maximal_rate": 40000}}},
                   "resource": {"sessions": {"enabled": true, "max_concurrent_limit": 32768}}})
    );
    assert_eq!(
        f(shared, "data-filtering-profiles", "DF-1")["rules"][0]["data_object"],
        json!("DO-CARDS")
    );
    assert_eq!(
        f(shared, "data-objects", "DO-CARDS")["pattern_type"],
        json!({"predefined": {"pattern": [{"file_type": ["any"],
                                               "name": "credit-card-numbers"}]}})
    );
    assert_eq!(
        f(shared, "hip-profiles", "HIP-MANAGED")["match"],
        json!("\"HIP-ENCRYPTED\"")
    );
    assert_eq!(
        f(shared, "hip-objects", "HIP-ENCRYPTED")["disk_encryption"],
        json!({"criteria": {"is_installed": true}})
    );
    assert_eq!(
        f(shared, "dynamic-user-groups", "DUG-RISKY")["filter"],
        json!("'risky'")
    );
    assert_eq!(
        f(shared, "regions", "HQ")["geo_location"],
        json!({"latitude": (json::parse("37.42").unwrap()),
                   "longitude": (json::parse("-122.08").unwrap())})
    );
    let spyware = file(&c, shared, "anti-spyware-signatures");
    assert_eq!(spyware[0]["threat_id"], json!("15001"));
    assert!(spyware[0].get("name").is_none());
    assert_eq!(spyware[0]["default_action"], json!({"drop": {}}));
    let vulnerability = file(&c, shared, "vulnerability-protection-signatures");
    assert_eq!(vulnerability[0]["affected_host"], json!({"server": true}));
    assert_eq!(
        f(shared, "applications", "invented-app")["default"],
        json!({"port": ["tcp/7777"]})
    );
    assert_eq!(f(shared, "applications", "invented-app")["risk"], json!(2));
    assert_eq!(
        f(shared, "sdwan-traffic-distribution-profiles", "TD-BEST")["link_tags"],
        json!([{"name": "broadband", "weight": 100}])
    );
    let branch = "DG-BRANCH";
    assert_eq!(
        f(branch, "app-override-rules", "AO-DB"),
        json!({"application": "invented-app", "destination": ["H-192.0.2.10"],
                   "folder": branch, "from": ["TRUST"], "group_tag": "WEB", "name": "AO-DB",
                   "port": "7777", "protocol": "tcp", "source": ["any"], "to": ["VPN"]})
    );
    assert_eq!(
        f(branch, "app-override-rules-post", "AO-LATE")["protocol"],
        json!("udp")
    );
    assert_eq!(
        f(branch, "qos-policy-rules", "QOS-VOICE")["action"],
        json!({"class": "2"})
    );
    assert_eq!(
        f(branch, "sdwan-rules", "SDWAN-VOICE")["action"],
        json!({"traffic_distribution_profile": "TD-BEST"})
    );
    let dos = f(branch, "dos-protection-rules", "DOS-PROTECT");
    assert_eq!(dos["from"], json!({"zone": ["UNTRUST"]}));
    assert_eq!(dos["action"], json!({"protect": {}}));
    assert_eq!(
        dos["protection"],
        json!({"classified": {"classification-criteria": {"address": "source-ip-only"},
                                  "profile": "DOS-CLASSIFIED"}})
    );
    let auth = f(branch, "authentication-rules", "AUTH-WEB");
    assert_eq!(auth["group_tag"], json!("WEB"));
    assert_eq!(auth["timeout"], json!(60));
    assert_eq!(
        f(branch, "network_packet_broker_rules", "NPB-TLS")["traffic_type"],
        json!({"tls_decrypted": true})
    );
}

#[test]
fn a_shape_parses_renames_nested_objects_and_entries() {
    let fields = parse_fields("a_b:s c=d-e:[s] f:{g:b} h:[{i:i}] j:@color");
    let keys: Vec<(&str, &str)> = fields
        .iter()
        .map(|f| (f.key.as_str(), f.xml.as_str()))
        .collect();
    assert_eq!(
        keys,
        [
            ("a_b", "a-b"),
            ("c", "d-e"),
            ("f", "f"),
            ("h", "h"),
            ("j", "j")
        ]
    );
    assert_eq!(fields[0].ty, Ty::Str);
    assert_eq!(fields[1].ty, Ty::Strings);
    assert!(matches!(&fields[2].ty, Ty::Object(inner) if inner[0].ty == Ty::Bool));
    assert!(matches!(&fields[3].ty, Ty::Entries(inner, false) if inner[0].ty == Ty::Int));
    assert_eq!(fields[4].ty, Ty::Color);
}

#[test]
fn shared_and_each_device_group_become_folders_of_the_tree() {
    let c = converted();
    let folders: Vec<(&str, &str)> = c
        .report
        .folders
        .iter()
        .map(|(f, from)| (f.as_str(), from.as_str()))
        .collect();
    assert_eq!(
        folders,
        [
            ("ngfw-shared", "shared"),
            ("DG-BRANCH", "device group DG-BRANCH"),
            ("DG-STORE", "device group DG-STORE"),
        ]
    );
    let definitions = file(&c, "tenant/setup", "folders");
    assert_eq!(
        definitions,
        [
            json!({"description": "branch firewalls", "name": "DG-BRANCH",
                       "parent": "ngfw-shared", "type": "container"}),
            json!({"name": "DG-STORE", "parent": "DG-BRANCH", "type": "container"}),
        ]
    );
    let m = &c.manifest;
    assert_eq!(m.converted_from.as_deref(), Some("panorama"));
    assert_eq!(m.tsg_id, TSG_ID);
    assert_eq!(m.filter, ["ngfw-shared", "DG-BRANCH", "DG-STORE"]);
    assert!(m.snippets.is_none());
    let tenant = m.tenant.as_ref().unwrap();
    assert_eq!(tenant.len(), 1);
    assert_eq!(
        (tenant[0].api.as_str(), &tenant[0].collections[..]),
        ("setup", &["folders".to_string()][..])
    );
    assert!(m.collections.iter().any(|c| c == "variables"));
    assert!(m.ordered_collections.iter().all(|o| o.contains("rules")));
}

#[test]
fn the_shared_folder_is_defined_only_with_a_parent() {
    let opts = Options {
        shared_parent: Some("All".to_string()),
        ..options()
    };
    let c = convert(&fixture(), &opts).unwrap();
    let definitions = file(&c, "tenant/setup", "folders");
    assert!(
        definitions.contains(&json!({"name": "ngfw-shared", "parent": "All", "type": "container"}))
    );
}

#[test]
fn objects_get_the_shapes_of_the_scm_spec() {
    let c = converted();
    let shared = "ngfw-shared";
    assert_eq!(
        named(file(&c, shared, "addresses"), "H-192.0.2.10"),
        &json!({"description": "web server", "folder": "ngfw-shared",
                    "ip_netmask": "192.0.2.10", "name": "H-192.0.2.10", "tag": ["WEB"]})
    );
    assert_eq!(
        named(file(&c, shared, "tags"), "BLOCK"),
        &json!({"color": "Red", "comments": "blocked traffic", "folder": "ngfw-shared",
                    "name": "BLOCK"})
    );
    assert_eq!(
        named(file(&c, shared, "tags"), "ODD"),
        &json!({"folder": "ngfw-shared", "name": "ODD"})
    );
    assert_eq!(
        named(file(&c, shared, "services"), "TCP-8443"),
        &json!({"folder": "ngfw-shared", "name": "TCP-8443",
                    "protocol": {"tcp": {"port": "8443"}}, "tag": ["WEB"]})
    );
    assert_eq!(
        named(file(&c, shared, "services"), "UDP-5000")["protocol"],
        json!({"udp": {"override": {"timeout": 60}, "port": "5000"}})
    );
    assert_eq!(
        named(file(&c, shared, "address-groups"), "G-DYNAMIC"),
        &json!({"dynamic": {"filter": "'WEB'"}, "folder": "ngfw-shared",
                    "name": "G-DYNAMIC", "tag": ["WEB"]})
    );
    assert_eq!(
        named(file(&c, shared, "application-filters"), "AF-RISKY"),
        &json!({"category": ["networking"], "evasive": true, "folder": "ngfw-shared",
                    "name": "AF-RISKY", "risk": [4, 5]})
    );
    assert_eq!(
        named(file(&c, shared, "schedules"), "WORK-HOURS")["schedule_type"],
        json!({"recurring": {"weekly": {"monday": ["08:00-17:00"]}}})
    );
    assert_eq!(
        named(file(&c, shared, "profile-groups"), "Outbound"),
        &json!({"dns_security": ["Outbound-AS"], "file_blocking": ["Outbound-FB"],
                    "folder": "ngfw-shared", "name": "Outbound", "spyware": ["Outbound-AS"],
                    "url_filtering": ["Outbound-URL"],
                    "virus_and_wildfire_analysis": ["Outbound-WF"],
                    "vulnerability": ["Outbound-VP"]})
    );
    let spyware = named(file(&c, shared, "anti-spyware-profiles"), "Outbound-AS");
    assert_eq!(spyware["cloud_inline_analysis"], json!(true));
    assert_eq!(
        spyware["rules"],
        json!([
            {"action": {"reset_both": {}}, "category": "any", "name": "Block-Critical",
             "packet_capture": "single-packet", "severity": ["critical", "high"],
             "threat_name": "any"},
            {"category": "any", "name": "Default-Low",
             "packet_capture": "disable", "severity": ["low"], "threat_name": "any"}
        ])
    );
    assert_eq!(
        spyware["mica_engine_spyware_enabled"],
        json!([{"inline_policy_action": "alert", "name": "HTTP Command and Control detector"}])
    );
    assert_eq!(
        named(file(&c, shared, "url-access-profiles"), "Outbound-URL")["credential_enforcement"],
        json!({"block": ["malware"], "log_severity": "high", "mode": {"ip_user": {}}})
    );
    assert_eq!(
        named(file(&c, shared, "log-forwarding-profiles"), "default")["match_list"],
        json!([{"filter": "All Logs", "log_type": "traffic", "name": "traffic"}])
    );
    assert_eq!(
        named(file(&c, shared, "decryption-profiles"), "Decrypt-Default"),
        &json!({"folder": "ngfw-shared", "name": "Decrypt-Default",
                    "ssl_forward_proxy": {"block_expired_certificate": true},
                    "ssl_protocol_settings": {"enc_algo_rc4": false, "min_version": "tls1-2"}})
    );
}

#[test]
fn rules_get_the_shapes_of_the_scm_spec_and_keep_their_order() {
    let c = converted();
    let rules = file(&c, "DG-BRANCH", "security-rules");
    let names: Vec<&str> = rules.iter().map(|r| r["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["DENY-BAD", "ALLOW-WEB", "ALLOW-DNS"]);
    assert_eq!(
        rules[1],
        json!({"action": "allow", "application": ["AG-WEB"], "category": ["Allow"],
                   "destination": ["G-STATIC"], "folder": "DG-BRANCH", "from": ["TRUST"],
                   "name": "ALLOW-WEB", "negate_destination": true,
                   "profile_setting": {"group": ["Outbound"]}, "schedule": "WORK-HOURS",
                   "service": ["SG-WEB"], "source": ["N-BRANCH"], "source_user": ["any"],
                   "to": ["UNTRUST"]})
    );
    // `every_fixture_item_that_no_other_test_reads_converts_in_full` pins
    // `DENY-BAD` and `LOG-ALL` whole; here the post files hold exactly
    // the folder's own post rules.
    let post = |dir: &str| -> Vec<String> {
        let rules = file(&c, dir, "security-rules-post");
        rules
            .iter()
            .map(|r| r["name"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(post("ngfw-shared"), ["LOG-ALL"]);
    assert!(post("DG-BRANCH").is_empty() && post("DG-STORE").is_empty());
    let nat = file(&c, "DG-BRANCH", "nat-rules");
    assert_eq!(nat[0]["name"], json!("SNAT-OUT"));
    assert_eq!(
        nat[0]["source_translation"],
        json!({"dynamic_ip_and_port": {"interface_address": {"interface": "$ethernet1_1"}}})
    );
    assert_eq!(
        nat[1]["destination_translation"],
        json!({"translated_address": "H-192.0.2.10", "translated_port": 443})
    );
    assert_eq!(nat[1]["service"], json!("TCP-8443"));
    let decryption = &file(&c, "DG-BRANCH", "decryption-rules")[0];
    assert_eq!(decryption["type"], json!({"ssl_forward_proxy": {}}));
    assert_eq!(decryption["profile"], json!("Decrypt-Default"));
    assert_eq!(decryption["log_success"], json!(true));
    assert_eq!(decryption["log_fail"], json!(false));
    let pbf = &file(&c, "DG-BRANCH", "pbf-rules")[0];
    assert_eq!(pbf["from"], json!({"zone": ["TRUST"]}));
    assert_eq!(
        pbf["action"],
        json!({"forward": {"egress_interface": "$ethernet1_2",
                               "nexthop": {"ip_address": "192.0.2.1"}}})
    );
}

#[test]
fn a_folder_file_holds_the_copies_of_what_the_folders_above_define() {
    let c = converted();
    let addresses = file(&c, "DG-STORE", "addresses");
    let keys: Vec<(&str, &str)> = addresses
        .iter()
        .map(|a| (a["name"].as_str().unwrap(), a["folder"].as_str().unwrap()))
        .collect();
    assert_eq!(
        keys,
        [
            ("FQDN-EXAMPLE", "ngfw-shared"),
            ("H-192.0.2.10", "ngfw-shared"),
            ("N-BRANCH", "DG-BRANCH"),
            ("RANGE-DOC", "ngfw-shared"),
            ("WILDCARD-DOC", "ngfw-shared"),
        ]
    );
    let rules = file(&c, "DG-STORE", "security-rules");
    let order: Vec<&str> = rules.iter().map(|r| r["name"].as_str().unwrap()).collect();
    assert_eq!(order, ["DENY-BAD", "ALLOW-WEB", "ALLOW-DNS", "STORE-WEB"]);
    assert!(file(&c, "DG-BRANCH", "security-rules-post").is_empty());
    assert_eq!(c.report.counts[&("DG-STORE".to_string(), "addresses")], 0);
    assert_eq!(
        c.report.counts[&("DG-STORE".to_string(), "security-rules")],
        1
    );
}

#[test]
fn variables_go_to_the_folders_of_the_device_groups_that_reference_their_stack() {
    let c = converted();
    assert_eq!(
        file(&c, "DG-BRANCH", "variables"),
        [
            json!({"folder": "DG-BRANCH", "name": "$DNS", "type": "fqdn",
                       "value": "dns.example.com"}),
            json!({"folder": "DG-BRANCH", "name": "$GW", "type": "ip-netmask",
                       "value": "192.0.2.1"}),
        ]
    );
    // The two stacks of DG-STORE give the variables DG-BRANCH above it
    // defines, so the file holds only the copies of DG-BRANCH's.
    let own = file(&c, "DG-STORE", "variables")
        .iter()
        .filter(|v| v["folder"] == json!("DG-STORE"))
        .count();
    assert_eq!(own, 0);
    let lines = &c.report.not_converted;
    let has = |text: &str| lines.iter().any(|l| l.contains(text));
    assert!(has(
        "variable `$WAN-IF` of folder `DG-BRANCH`: its type `interface` is no SCM \
                     variable type"
    ));
    assert!(has(
        "template `TPL-UNUSED`: 1 variable(s), because no device group references \
                     a stack that holds it"
    ));
}

#[test]
fn what_is_not_converted_is_listed_with_verbose() {
    let c = converted();
    let text = c.report.render(true);
    for line in [
        "  ngfw-shared (from shared)\n",
        "  DG-STORE: decryption-rules-post 1, nat-rules-post 1, pbf-rules-post 1, \
             security-rules 1, tags 1\n",
        "left out: security-rules: field `saas-user-list` (1), because",
        "left out: nat-rules: field `group-tag` (1), because",
        "not converted: shared post-rulebase/default-security-rules: 1 item(s), because",
        "not converted: device group DG-BRANCH devices: 1 item(s), because device \
             assignments are not config of a folder\n",
        "not converted: device group DG-BRANCH reports: 1 item(s), because SCM has no reports",
        "not converted: template stack `STK-BRANCH` import: 1 item(s), because it assigns \
             interfaces and routers to a virtual system, and SCM has no virtual systems\n",
        "not converted: template stack `STK-BRANCH` mgt-config: 1 item(s), because \
             administrators and their password hashes are no SCM folder config\n",
        "not converted: template stack `STK-BRANCH` network/lldp: 1 item(s), scmuggler has \
             no conversion for this element\n",
        "not converted: template `TPL-UNUSED`: 2 entries, because no device group references \
             it, so its config has no folder\n",
        "not converted: mgt-config (Panorama administrators and their password hashes)\n",
        "left out: anti-spyware-profiles: field `rules/action/default` (1), because the API \
             takes the default action",
        "left out: certificates: field `private-key` (1), because the key is not under \
             Panorama's default master key",
        "left out: decryption-profiles: field `ssh-proxy` (2), because SCM has no field",
        "left out: profile-groups: field `virus` (1), because the group also names a WildFire",
        "left out: wildfire-anti-virus-profiles: field `decoder` (2), because SCM has no \
             antivirus decoder actions",
        "left out: service-settings: field `deviceconfig/system/hostname` (2), because the \
             host name belongs to one firewall\n",
        "left out: general-settings: field `deviceconfig/setting/management/idle-timeout` (2), \
             because SCM has no field for it\n",
        "left out: security-rules: field `group-tag` (1), because",
        "left out: security-rules: field `target` (1), because",
        "left out: nat-rules: field `target` (1), because",
        "left out: tags: field `color` (1), whose value has an unexpected form\n",
        "left out: motd-banner-settings: field \
             `deviceconfig/system/motd-and-banner/banner-header-text-color` (2), whose value has \
             an unexpected form\n",
        "left out: the XML attributes `uuid` (2)\n",
        "needed: security-rules name the zones `UNTRUST`, which the conversion does not \
             define in the folder of the rule or above it; the tenant must have them there\n",
        "needed: nat-rules name the zones `UNTRUST`, which",
    ] {
        assert!(text.contains(line), "missing {line:?} in\n{text}");
    }
    // The template defines `TRUST` and the interfaces the rules name.
    assert!(!text.contains("`TRUST`"), "{text}");
    assert!(!text.contains("name the interfaces"), "{text}");
    assert!(!text.contains("run with --verbose"), "{text}");
    // No device name reaches the report.
    assert!(!text.contains("device-placeholder-1"), "{text}");
}

/// Without `--verbose` the report has the folders, the counts, and the
/// `needed:` lines, and one line that counts what was not converted.
#[test]
fn what_is_not_converted_is_counted_in_one_line() {
    let c = converted();
    let text = c.report.render(false);
    let n = c.report.not_converted_count();
    assert!(n > 10, "{n}");
    assert!(
        text.ends_with(&format!(
            "{n} Panorama parts or fields were not converted, most of them because SCM has \
                 no equivalent; run with --verbose to list them\n"
        )),
        "{text}"
    );
    assert!(
        text.contains("  DG-STORE: decryption-rules-post 1"),
        "{text}"
    );
    assert!(
        text.contains("needed: security-rules name the zones `UNTRUST`"),
        "{text}"
    );
    for hidden in ["not converted:", "left out:"] {
        assert!(!text.contains(hidden), "{text}");
    }
    let verbose = c.report.render(true);
    let listed = verbose
        .lines()
        .filter(|l| l.starts_with("not converted:") || l.starts_with("left out:"))
        .count();
    assert_eq!(listed, n);
    let empty = Report::default().render(false);
    assert!(!empty.contains("--verbose"), "{empty}");
}

#[test]
fn report_names_are_escaped() {
    let report = Report {
        folders: vec![("bad\u{1b}[31m".to_string(), "shared".to_string())],
        not_converted: Vec::new(),
        ..Report::default()
    };
    assert!(!report.render(true).contains('\u{1b}'));
}

#[test]
fn no_secret_reaches_a_file() {
    let c = converted();
    let edl = named(
        file(&c, "ngfw-shared", "external-dynamic-lists"),
        "EDL-BLOCK",
    );
    assert_eq!(
        edl["type"]["ip"]["auth"],
        json!({"password": (snapshot::SECRET_PLACEHOLDER), "username": "edl-user"})
    );
    let all: String = c
        .files
        .iter()
        .map(|(_, _, items)| crate::yaml::emit(&Value::Array(items.clone())))
        .collect();
    for secret in [
        "inventedhashvalue",
        "inventedencryptedvalue",
        "-AQ==",
        "phash",
    ] {
        assert!(!all.contains(secret), "{secret}");
    }
}

#[test]
fn two_conversions_are_identical_and_object_order_does_not_matter() {
    let first = converted();
    let again = converted();
    assert_eq!(first.files, again.files);
    let mut root = fixture();
    let shared = root
        .children
        .iter_mut()
        .find(|c| c.name == "shared")
        .unwrap();
    for list in shared
        .children
        .iter_mut()
        .filter(|c| c.name != "pre-rulebase")
    {
        list.children.reverse();
    }
    let reordered = convert(&root, &options()).unwrap();
    assert_eq!(first.files, reordered.files);
    assert_eq!(first.report, reordered.report);
    // The order of the named entries inside the templates does not
    // matter either.
    fn reverse_entries(e: &mut Element) {
        if !e.children.is_empty() && e.children.iter().all(|c| c.name == "entry") {
            e.children.reverse();
        }
        e.children.iter_mut().for_each(reverse_entries);
    }
    let mut root = fixture();
    let device = root
        .children
        .iter_mut()
        .find(|c| c.name == "devices")
        .unwrap();
    for part in device.children[0]
        .children
        .iter_mut()
        .filter(|c| c.name == "template")
        .flat_map(|t| t.children.iter_mut())
    {
        part.children.iter_mut().for_each(reverse_entries);
    }
    let reordered = convert(&root, &options()).unwrap();
    assert_eq!(first.files, reordered.files);
}

#[test]
fn folder_names_are_checked_mapped_and_prefixed() {
    let opts = Options {
        device_groups: vec![("DG-BRANCH".to_string(), "Branch Folder".to_string())],
        prefix: "test-".to_string(),
        ..options()
    };
    let c = convert(&fixture(), &opts).unwrap();
    let names: Vec<&str> = c.manifest.folders.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["ngfw-shared", "Branch Folder", "test-DG-STORE"]);
    let store = named(file(&c, "tenant/setup", "folders"), "test-DG-STORE");
    assert_eq!(store["parent"], json!("Branch Folder"));
    let own = named(file(&c, "Branch Folder", "addresses"), "N-BRANCH");
    assert_eq!(own["folder"], json!("Branch Folder"));

    let bad = |opts: Options| match convert(&fixture(), &opts) {
        Ok(_) => panic!("the conversion must fail"),
        Err(e) => format!("{e:#}"),
    };
    // A `/` makes a folder path since item 33, so another character
    // stands for a name SCM refuses.
    let e = bad(Options {
        device_groups: vec![("DG-BRANCH".to_string(), "no:colon".to_string())],
        ..options()
    });
    assert!(
        e.contains("`no:colon` (from device group DG-BRANCH)"),
        "{e}"
    );
    let e = bad(Options {
        shared_folder: "x".repeat(65),
        ..options()
    });
    assert!(e.contains("longer than 64 characters"), "{e}");
    let e = bad(Options {
        device_groups: vec![("DG-STORE".to_string(), "ngfw-shared".to_string())],
        ..options()
    });
    assert!(
        e.contains("would both become the folder `ngfw-shared`"),
        "{e}"
    );
    let e = bad(Options {
        device_groups: vec![("NOPE".to_string(), "x".to_string())],
        ..options()
    });
    assert!(e.contains("`NOPE`, which is no device group"), "{e}");
    assert!(is_folder_name("a-b_c. d") && !is_folder_name("") && !is_folder_name("é"));
    assert!(parse_maps(&["a=b".to_string()]).unwrap() == [("a".into(), "b".into())]);
    assert!(parse_maps(&["a".to_string()]).is_err());
    assert!(parse_maps(&["a=b".to_string(), "a=c".to_string()]).is_err());
}

#[test]
fn a_config_that_is_no_panorama_config_is_refused() {
    let e = convert(&xml::parse("<x/>").unwrap(), &options())
        .err()
        .unwrap();
    assert!(e.to_string().contains("no PAN-OS config"));
    let e = convert(&xml::parse("<config/>").unwrap(), &options())
        .err()
        .unwrap();
    assert!(e.to_string().contains("no Panorama config"));
}

/// Writes the fixture's conversion to `dir` as `convert` does.
fn written(base: &Scratch, opts: &Options) -> std::path::PathBuf {
    let dir = base.join("converted");
    let c = convert(&fixture(), opts).unwrap();
    crate::export::write_built(&dir, &c.manifest, &c.files).unwrap();
    dir
}

#[test]
fn the_written_snapshot_opens_and_replaces_only_a_converted_snapshot() {
    let base = Scratch::new("convert-written");
    let dir = written(&base, &options());
    let snap = Snapshot::open(&dir).unwrap();
    assert_eq!(snap.manifest().converted_from.as_deref(), Some("panorama"));
    let rules = snap
        .listing("DG-BRANCH", "security-rules")
        .unwrap()
        .unwrap();
    assert_eq!(rules.len(), 3);
    // A second conversion replaces the first and keeps a foreign entry.
    std::fs::write(dir.join("notes.txt"), "mine").unwrap();
    written(&base, &options());
    assert!(dir.join("notes.txt").is_file());
    // A snapshot of a tenant is never replaced.
    let mut m = snapshot::read_manifest(&dir).unwrap();
    m.tsg_id = "1234".to_string();
    snapshot::write_manifest(&dir, &m).unwrap();
    let c = converted();
    let e = crate::export::write_built(&dir, &c.manifest, &c.files).unwrap_err();
    assert!(format!("{e:#}").contains("another tenant"), "{e:#}");
    // A snapshot with the `tsg_id` of a conversion and without its
    // marker is no conversion either.
    m.tsg_id = TSG_ID.to_string();
    m.converted_from = None;
    snapshot::write_manifest(&dir, &m).unwrap();
    let e = crate::export::write_built(&dir, &c.manifest, &c.files).unwrap_err();
    assert!(
        format!("{e:#}").contains("is not a converted snapshot"),
        "{e:#}"
    );
}

/// Two converted snapshots are compared in full: an object only one of
/// them holds is a difference again.
#[test]
fn two_conversions_are_compared_in_full() {
    let base = Scratch::new("convert-two");
    let first = Snapshot::open(&written(&base, &options())).unwrap();
    let mut root = fixture();
    let shared = root
        .children
        .iter_mut()
        .find(|c| c.name == "shared")
        .unwrap();
    let tags = shared
        .children
        .iter_mut()
        .find(|c| c.name == "tag")
        .unwrap();
    tags.children.retain(|t| t.attr("name") != Some("ODD"));
    let c = convert(&root, &options()).unwrap();
    let dir = base.join("second");
    crate::export::write_built(&dir, &c.manifest, &c.files).unwrap();
    let second = Snapshot::open(&dir).unwrap();
    let report = diff::compare(&first, &second, &[]).unwrap();
    let deleted: Vec<String> = report
        .items
        .iter()
        .filter_map(|i| match i {
            Item::Deleted { place, key, .. } => Some(format!(
                "{}/{}/{:?}",
                place.folder, place.collection, key.object.name
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        deleted,
        [
            "ngfw-shared/tags/Some(\"ODD\")",
            "DG-BRANCH/tags/Some(\"ODD\")",
            "DG-STORE/tags/Some(\"ODD\")"
        ]
    );
}

/// Only a converted snapshot makes a tenant side read the tenant level
/// next to a `filter`; a crafted manifest with `filter` and `tenant`
/// and without `converted_from` does not.
#[test]
fn only_a_converted_snapshot_gets_the_tenant_level_next_to_its_folders() {
    let base = Scratch::new("convert-limited");
    let dir = written(&base, &options());
    assert!(Snapshot::open(&dir).unwrap().limited_with_tenant());
    let c = converted();
    let mut m = c.manifest.clone();
    m.converted_from = None;
    m.tsg_id = "crafted".to_string();
    let other = base.join("crafted");
    crate::export::write_built(&other, &m, &c.files).unwrap();
    assert!(!Snapshot::open(&other).unwrap().limited_with_tenant());
}

/// A rulebase of the shared folder in the order of `names`.
fn rules_config(names: &[&str]) -> Element {
    let rule = |n: &str| {
        format!(
            "<entry name='{n}'><from><member>any</member></from><to><member>any</member></to>\
                 <source><member>any</member></source><destination><member>any</member>\
                 </destination><source-user><member>any</member></source-user><category>\
                 <member>any</member></category><application><member>any</member></application>\
                 <service><member>application-default</member></service><action>allow</action>\
                 </entry>"
        )
    };
    let rules: String = names.iter().map(|n| rule(n)).collect();
    xml::parse(&format!(
        "<config><shared><pre-rulebase><security><rules>{rules}</rules></security>\
             </pre-rulebase></shared></config>"
    ))
    .unwrap()
}

/// A converted import moves only the rules it creates. A rule the tenant
/// had before the plan stays where it is, and its place gets a note
/// (security review, `converted_import_moves_existing_tenant_rules`).
#[test]
fn a_converted_import_moves_no_rule_the_tenant_already_has() {
    let base = Scratch::new("convert-moves");
    let tenant = convert(&rules_config(&["R2", "R1", "R3"]), &options()).unwrap();
    let mut m = tenant.manifest.clone();
    m.converted_from = None;
    m.tsg_id = "lab".to_string();
    let live_dir = base.join("tenant");
    crate::export::write_built(&live_dir, &m, &tenant.files).unwrap();
    let live = Snapshot::open(&live_dir).unwrap();
    let rules = client::collection_named("security-rules").unwrap().1;
    let mut items = live.listing("ngfw-shared", rules.name).unwrap().unwrap();
    for (n, item) in items.iter_mut().enumerate() {
        if let Value::Object(fields) = item {
            fields.insert("id".into(), id(n as u32 + 1).as_str().into());
        }
    }
    let mut ids = IdMap::default();
    ids.record(rules.name, "ngfw-shared", &items);
    let c = convert(&rules_config(&["R1", "R4", "R2"]), &options()).unwrap();
    let snap_dir = base.join("converted");
    crate::export::write_built(&snap_dir, &c.manifest, &c.files).unwrap();
    let snap = Snapshot::open(&snap_dir).unwrap();
    let tree = folders::Tree::from_pairs(&[("ngfw-shared", "All")]);
    let plan = import::plan(&live, &snap, &ids, &tree).unwrap();
    let text = import::render(&plan);
    for op in &plan.ops {
        assert!(!matches!(op, Op::Move { id: Some(_), .. }), "{text}");
    }
    assert!(
        text.contains("move   ngfw-shared/security-rules/R4: after R1\n"),
        "{text}"
    );
    let notes: Vec<&str> = text.lines().filter(|l| l.contains("the order")).collect();
    assert_eq!(notes.len(), 1, "{text}");
    assert!(
        notes[0].starts_with("? ngfw-shared/security-rules: 1 rule(s) the tenant already has"),
        "{text}"
    );
}

/// A device group mapped onto a folder the tenant has outside the
/// shared folder: its objects could not see the shared folder's, so the
/// plan fails and nothing is sent (bug review, bug 1).
#[test]
fn a_device_group_on_a_tenant_folder_outside_the_shared_folder_fails_the_plan() {
    let base = Scratch::new("convert-outside");
    let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All"), ("Other", "All")]);
    let opts = Options {
        device_groups: vec![("DG-BRANCH".to_string(), "Other".to_string())],
        ..options()
    };
    let dir = written(&base, &opts);
    let (mut out, mut notices) = (Vec::new(), Vec::new());
    let limits = Limits {
        map_folders: &[],
        collections: &[],
        snippets: &[],
        with_predefined: false,
        override_inherited: false,
        use_inherited: false,
        brief: false,
        folders: &[],
        exact_folders: false,
    };
    let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
    let result = import::run_for(
        "lab",
        dir.to_str().unwrap(),
        &limits,
        Mode::Apply(Consent::Yes),
        &mut connect,
        &mut out,
        &mut notices,
    );
    let e = format!("{:#}", result.unwrap_err());
    assert!(
        e.contains("tenant setup/folders/Other: the tenant has this folder below `All`"),
        "{e}"
    );
    assert!(sim.written().is_empty());
}

/// Security review M3: the same holds when the conversion puts the
/// device group below a folder it does not define (`ngfw-shared` with
/// the default tree). A tenant folder of that name below another
/// parent is another folder, and the plan fails.
#[test]
fn a_device_group_on_a_tenant_folder_below_another_parent_fails_the_plan() {
    let base = Scratch::new("convert-other-parent");
    let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All"), ("Other", "All")]);
    let opts = Options {
        device_groups: vec![("DG-BRANCH".to_string(), "Other".to_string())],
        ..defaults()
    };
    let dir = written(&base, &opts);
    let (mut out, mut notices) = (Vec::new(), Vec::new());
    let limits = Limits {
        map_folders: &[],
        collections: &[],
        snippets: &[],
        with_predefined: false,
        override_inherited: false,
        use_inherited: false,
        brief: false,
        folders: &[],
        exact_folders: false,
    };
    let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
    let result = import::run_for(
        "lab",
        dir.to_str().unwrap(),
        &limits,
        Mode::Apply(Consent::Yes),
        &mut connect,
        &mut out,
        &mut notices,
    );
    let e = format!("{:#}", result.unwrap_err());
    assert!(
        e.contains("tenant setup/folders/Other: the tenant has this folder below `All`, and")
            && e.contains(
                "puts it below `ngfw-shared`, so it is another folder that only has this \
                     name; nothing is planned (give the device group another folder name with \
                     --map-device-group, or move the folder in SCM)"
            ),
        "{e}"
    );
    assert!(sim.written().is_empty());
}

/// Security review M3: a device group never becomes a folder every
/// tenant has by its own name, in any letter case. A name the user
/// maps there on purpose is taken with a warning, and the two flags
/// that name existing folders keep working.
#[test]
fn a_device_group_named_like_a_well_known_folder_is_refused_unless_mapped() {
    let root = |name: &str| {
        xml::parse(&format!(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='{name}'/></device-group></entry></devices></config>"
        ))
        .unwrap()
    };
    for name in [
        "Mobile Users",
        "remote networks",
        "ALL",
        "Shared",
        "Colo Connect",
    ] {
        let Err(e) = convert(&root(name), &defaults()) else {
            panic!("{name} was converted");
        };
        let e = e.to_string();
        assert!(
            e.starts_with(&format!(
                "device group `{name}` would become the folder `{name}`, and `"
            )) && e.contains("--map-device-group"),
            "{name}: {e}"
        );
    }
    // A prefix gives the folder another name.
    let prefixed = Options {
        prefix: "pan-".to_string(),
        ..defaults()
    };
    convert(&root("Mobile Users"), &prefixed).unwrap();
    // Mapped on purpose: taken, with a warning.
    let mapped = Options {
        device_groups: vec![("DG".to_string(), "Remote Networks".to_string())],
        ..defaults()
    };
    let c = convert(&root("DG"), &mapped).unwrap();
    assert_eq!(
        c.report.warnings,
        [
            "device group `DG` is mapped to `Remote Networks`, a folder every tenant has, so \
              its objects and rules go into that folder"
        ]
    );
    // The shared folder and the device-group parent may be such folders.
    let c = convert(&root("DG"), &defaults()).unwrap();
    assert!(c.report.warnings.is_empty(), "{:?}", c.report.warnings);
}

/// A security rule in `shared`, with `extra` inside its entry.
fn one_rule(extra: &str) -> Element {
    xml::parse(&format!(
        "<config><shared><pre-rulebase><security><rules><entry name='r1'><from><member>any\
             </member></from><to><member>any</member></to><source><member>any</member></source>\
             <destination><member>any</member></destination><category><member>any</member>\
             </category><application><member>any</member></application><service><member>any\
             </member></service>{extra}</entry></rules></security></pre-rulebase></shared>\
             </config>"
    ))
    .unwrap()
}

/// An intrazone or interzone rule would become a universal rule, which
/// matches more traffic; it is not converted (bug review, bug 3).
#[test]
fn an_intrazone_or_interzone_rule_is_not_converted() {
    for kind in ["intrazone", "interzone"] {
        let c = convert(
            &one_rule(&format!("<rule-type>{kind}</rule-type>")),
            &options(),
        )
        .unwrap();
        assert!(file(&c, "ngfw-shared", "security-rules").is_empty());
        let text = c.report.render(true);
        assert!(
            text.contains(&format!(
                "not converted: security-rules `r1` in folder `ngfw-shared`: its rule type is \
                     `{kind}`, and an SCM security rule has no rule type, so it would match as a \
                     universal rule\n"
            )),
            "{text}"
        );
    }
    let c = convert(&one_rule("<rule-type>universal</rule-type>"), &options()).unwrap();
    assert_eq!(file(&c, "ngfw-shared", "security-rules").len(), 1);
    assert!(
        !c.report.render(true).contains("rule-type"),
        "{}",
        c.report.render(true)
    );
}

/// SCM rules name a profile group only. A rule with single profiles
/// would lose its security profiles, so it is not converted.
#[test]
fn a_rule_with_single_security_profiles_is_not_converted() {
    let c = convert(
        &one_rule(
            "<profile-setting><profiles><virus><member>AV</member></virus></profiles>\
                 </profile-setting>",
        ),
        &options(),
    )
    .unwrap();
    assert!(file(&c, "ngfw-shared", "security-rules").is_empty());
    let text = c.report.render(true);
    assert!(
        text.contains(
            "not converted: security-rules `r1` in folder `ngfw-shared`: it names single \
                 security profiles, and an SCM rule names only a profile group, so it would lose \
                 its profiles (put them into a profile group in Panorama)\n"
        ),
        "{text}"
    );
}

/// `drop` and the `reset-*` actions are in the SCM enum for security
/// rules of the Security policy type, so they convert as they are.
#[test]
fn drop_and_reset_actions_convert() {
    for action in ["drop", "reset-client", "reset-server", "reset-both"] {
        let c = convert(&one_rule(&format!("<action>{action}</action>")), &options()).unwrap();
        assert_eq!(
            file(&c, "ngfw-shared", "security-rules")[0]["action"],
            json!(action)
        );
    }
}

/// The bug reviewer's config: a template with `config/shared` and
/// `config/mgt-config`, a device group with an intrazone rule and a
/// child that references the same stack, and an unknown element.
const REVIEW_DOC: &str = r#"<config version="11.2.0">
  <shared><address><entry name="a"><ip-netmask>10.0.0.1</ip-netmask></entry></address></shared>
  <devices><entry name="localhost.localdomain">
    <device-group><entry name="DG">
      <reference-templates><member>STK</member></reference-templates>
    </entry>
    <entry name="CHILD"><reference-templates><member>STK</member></reference-templates></entry>
    </device-group>
    <template><entry name="T">
      <config>
        <devices><entry name="localhost.localdomain"><vsys><entry name="vsys1"/></vsys></entry></devices>
        <shared><log-settings><syslog><entry name="SYSLOG-1"/></syslog></log-settings>
          <certificate><entry name="CERT-1"><private-key>-AQ==secret</private-key></entry></certificate></shared>
        <mgt-config><users><entry name="admin2"><phash>xyz</phash></entry></users></mgt-config>
      </config>
    </entry></template>
    <template-stack><entry name="STK"><templates><member>T</member></templates>
      <variable><entry name="$gw"><type><ip-netmask>10.1.1.1</ip-netmask></type></entry></variable>
    </entry></template-stack>
    <wildfire-appliance><entry name="w1"/></wildfire-appliance>
  </entry></devices>
  <readonly><devices><entry name="localhost.localdomain"><device-group>
    <entry name="DG"><id>1</id></entry>
    <entry name="CHILD"><id>2</id><parent-dg>DG</parent-dg></entry>
  </device-group></entry></devices></readonly>
</config>"#;

#[test]
fn every_part_of_a_template_and_of_the_panorama_device_is_converted_or_reported() {
    let c = convert(&xml::parse(REVIEW_DOC).unwrap(), &options()).unwrap();
    assert_eq!(
        file(&c, "DG", "syslog-server-profiles"),
        [json!({"folder": "DG", "name": "SYSLOG-1"})]
    );
    assert_eq!(
        file(&c, "DG", "certificates"),
        [json!({"folder": "DG", "name": "CERT-1"})]
    );
    // CHILD lists the copies of what DG above it gets from the same stack.
    assert_eq!(c.report.counts[&("CHILD".to_string(), "certificates")], 0);
    let text = c.report.render(true);
    for line in [
        "not converted: template stack `STK` mgt-config: 1 item(s), because administrators \
             and their password hashes are no SCM folder config\n",
        "left out: certificates: field `private-key` (1), because the key is not under \
             Panorama's default master key",
        "not converted: devices/entry/wildfire-appliance (1 entries); scmuggler has no \
             conversion for it\n",
    ] {
        assert!(text.contains(line), "missing {line:?} in\n{text}");
    }
    assert!(!text.contains("-AQ==") && !text.contains("xyz"), "{text}");
    let all: String = c
        .files
        .iter()
        .map(|(_, _, i)| crate::yaml::emit(&Value::Array(i.clone())))
        .collect();
    assert!(!all.contains("-AQ==") && !all.contains("xyz"), "{all}");
}

/// A child device group that references the stack of its parent gets
/// the parent's variables as copies and does not define them again; one
/// with another value is kept and reported (bug review).
#[test]
fn a_variable_a_folder_above_defines_is_not_defined_again() {
    let c = convert(&xml::parse(REVIEW_DOC).unwrap(), &options()).unwrap();
    let vars = file(&c, "CHILD", "variables");
    assert_eq!(
        vars,
        [json!({"folder": "DG", "name": "$gw", "type": "ip-netmask", "value": "10.1.1.1"})]
    );
    assert_eq!(c.report.counts[&("CHILD".to_string(), "variables")], 0);
    let changed = REVIEW_DOC.replace(
            "<entry name=\"CHILD\"><reference-templates><member>STK</member></reference-templates></entry>",
            "<entry name=\"CHILD\"><reference-templates><member>STK2</member></reference-templates></entry>",
        )
        .replace(
            "</template-stack>",
            "<entry name=\"STK2\"><variable><entry name=\"$gw\"><type><ip-netmask>10.9.9.9\
             </ip-netmask></type></entry></variable></entry></template-stack>",
        );
    let c = convert(&xml::parse(&changed).unwrap(), &options()).unwrap();
    let own: Vec<&Value> = file(&c, "CHILD", "variables")
        .iter()
        .filter(|v| v["folder"] == json!("CHILD"))
        .collect();
    assert_eq!(own.len(), 1);
    assert_eq!(own[0]["value"], json!("10.9.9.9"));
    // DG's own `$gw` would reach CHILD, which holds template config of
    // its own, so it is not placed in DG (item 25 review, A1).
    assert!(file(&c, "DG", "variables").is_empty());
    // No folder below DG is free of template config, so DG's own
    // firewalls get a folder of their own that holds it.
    assert_eq!(
        file(&c, "DG-firewalls", "variables"),
        [
            json!({"folder": "DG-firewalls", "name": "$gw", "type": "ip-netmask",
                    "value": "10.1.1.1"})
        ]
    );
    assert!(
        c.report
            .render(true)
            .contains("placed: 3 template object(s) of folder `DG` are not placed in it"),
        "{}",
        c.report.render(true)
    );
}

/// The tenant side of a converted snapshot reads the tenant level next
/// to its folders; it still reads only the snippets of those folders,
/// not every custom snippet of the tenant (bug review).
#[test]
fn a_folder_limited_pull_with_the_tenant_level_reads_no_other_snippet() {
    use crate::export::{self, Purpose, Wanted};
    let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All"), ("Other", "All")]);
    sim.add_snippet("lonely");
    sim.attach("Other", "lonely");
    sim.seed("tags", Home::snippet("lonely"), &json!({"name": "T"}));
    let wanted = Wanted {
        collections: client::select_collections(&["tags".to_string()]).unwrap(),
        tenant_level: true,
        snippets: None,
        tenant_with_folders: true,
        only_snippets: Vec::new(),
        parents: std::collections::BTreeMap::new(),
        exact_folders: false,
        predefined: true,
    };
    let only = vec!["ngfw-shared".to_string()];
    let pulled = export::pull(&mut sim.client(), "t", &only, &wanted, Purpose::Diff).unwrap();
    assert!(pulled.manifest.tenant.is_some());
    let read: Vec<String> = pulled
        .manifest
        .snippets
        .iter()
        .flat_map(|s| s.exported.iter().map(|e| e.name.clone()))
        .collect();
    assert!(
        read.is_empty(),
        "read snippets outside the folders: {read:?}"
    );
}

/// `log-success` and `log-fail` are the decryption rule elements in
/// pan-os-codegen; the longer names one third-party fixture uses are
/// read as the same fields (unverified).
#[test]
fn the_long_names_of_decryption_rule_logging_are_read_too() {
    let doc = "<config><shared><pre-rulebase><decryption><rules><entry name='d'>\
                   <action>decrypt</action><log-successful-tls-handshakes>yes\
                   </log-successful-tls-handshakes><log-failed-tls-handshakes>no\
                   </log-failed-tls-handshakes></entry></rules></decryption></pre-rulebase>\
                   </shared></config>";
    let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
    let rule = &file(&c, "ngfw-shared", "decryption-rules")[0];
    assert_eq!(rule["log_success"], json!(true));
    assert_eq!(rule["log_fail"], json!(false));
    assert!(
        !c.report.render(true).contains("tls-handshakes"),
        "{}",
        c.report.render(true)
    );
}

#[test]
fn the_shared_parent_is_checked() {
    let bad = |parent: &str| {
        let opts = Options {
            shared_parent: Some(parent.to_string()),
            ..options()
        };
        match convert(&fixture(), &opts) {
            Ok(_) => panic!("{parent} must be refused"),
            Err(e) => format!("{e:#}"),
        }
    };
    assert!(bad("no/slash").contains("--shared-parent `no/slash` does not match"));
    assert!(bad("ngfw-shared").contains("is the shared folder itself"));
    assert!(bad("DG-STORE").contains("is a folder this conversion defines"));
}

#[test]
fn the_fallback_interface_of_a_nat_rule_is_listed_as_needed() {
    let doc = "<config><shared><pre-rulebase><nat><rules><entry name='n'><from><member>any\
                   </member></from><to><member>any</member></to><source><member>any</member>\
                   </source><destination><member>any</member></destination><service>any\
                   </service><source-translation><dynamic-ip><translated-address><member>p\
                   </member></translated-address><fallback><interface-address><interface>\
                   ethernet1/7</interface></interface-address></fallback></dynamic-ip>\
                   </source-translation></entry></rules></nat></pre-rulebase></shared></config>";
    let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
    let text = c.report.render(true);
    assert!(
        text.contains("needed: nat-rules name the interfaces `ethernet1/7`"),
        "{text}"
    );
}

/// A config whose device groups form a chain of `n` levels.
fn chain(n: usize) -> Element {
    let groups: String = (0..n).map(|i| format!("<entry name='G{i}'/>")).collect();
    let parents: String = (1..n)
        .map(|i| {
            format!(
                "<entry name='G{i}'><parent-dg>G{}</parent-dg></entry>",
                i - 1
            )
        })
        .collect();
    xml::parse(&format!(
        "<config><devices><entry name='p'><device-group>{groups}</device-group></entry>\
             </devices><readonly><devices><entry name='p'><device-group>{parents}\
             </device-group></entry></devices></readonly></config>"
    ))
    .unwrap()
}

/// Panorama allows four levels of device groups below Shared; a deeper
/// tree is refused before anything is written.
#[test]
fn a_device_group_tree_deeper_than_panorama_allows_is_refused() {
    assert!(convert(&chain(MAX_DEVICE_GROUP_LEVELS), &options()).is_ok());
    let e = convert(&chain(MAX_DEVICE_GROUP_LEVELS + 1), &options())
        .err()
        .unwrap();
    assert!(
        e.to_string()
            .contains("more than 4 levels of device groups"),
        "{e}"
    );
}

/// A list whose URL carries a user name and password would put them
/// into the snapshot, so it is not converted.
#[test]
fn a_list_whose_url_holds_credentials_is_not_converted() {
    let doc = "<config><shared><external-list><entry name='E'><type><url>\
                   <url>https://user:pw@lists.example.com/x.txt</url><recurring><hourly/>\
                   </recurring></url></type></entry><entry name='F'><type><ip><url>\
                   https://lists.example.com/a@b.txt</url></ip></type></entry></external-list>\
                   </shared></config>";
    let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
    let lists = file(&c, "ngfw-shared", "external-dynamic-lists");
    let names: Vec<&str> = lists.iter().map(|l| l["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["F"]);
    let text = c.report.render(true);
    assert!(
        text.contains(
            "not converted: external-dynamic-lists `E` in folder `ngfw-shared`: its URL holds \
                 a user name or password, which a snapshot never holds (give them in the list's \
                 authentication)\n"
        ),
        "{text}"
    );
    let all: String = c
        .files
        .iter()
        .map(|(_, _, i)| crate::yaml::emit(&Value::Array(i.clone())))
        .collect();
    assert!(!all.contains("user:pw"));
}

#[test]
fn a_file_larger_than_the_cap_is_refused() {
    let base = Scratch::new("convert-cap");
    let path = base.join("big.xml");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "<config>".repeat(10)).unwrap();
    assert!(read_capped(&path, 80).is_ok());
    let e = read_capped(&path, 79).unwrap_err();
    assert!(format!("{e:#}").contains("larger than 79 bytes"), "{e:#}");
}

/// Runs `import` of the snapshot in `dir` against `sim` and returns
/// the printed plan (and the apply output for `Mode::Apply`).
fn import_into(sim: &Sim, dir: &std::path::Path, mode: Mode) -> String {
    let (mut out, mut notices) = (Vec::new(), Vec::new());
    let limits = Limits {
        map_folders: &[],
        collections: &[],
        snippets: &[],
        with_predefined: false,
        override_inherited: false,
        use_inherited: false,
        brief: false,
        folders: &[],
        exact_folders: false,
    };
    let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
    let result = import::run_for(
        "lab",
        dir.to_str().unwrap(),
        &limits,
        mode,
        &mut connect,
        &mut out,
        &mut notices,
    );
    let out = String::from_utf8(out).unwrap();
    result.unwrap_or_else(|e| panic!("{e:?}\n{out}"));
    out
}

fn branch_into_existing() -> Options {
    Options {
        device_groups: vec![("DG-BRANCH".to_string(), "Existing".to_string())],
        ..options()
    }
}

/// GAP 1, inverted by the decision of the fix pass (T1). A target
/// folder that already holds an object under a converted name, with
/// other content: a converted import only creates, so the tenant's
/// object gets a note and stays as it is, also its `description`.
#[test]
fn a_tenant_object_under_a_converted_name_is_noted_and_left_as_it_is() {
    let base = Scratch::new("convert-collision");
    let sim = Sim::new(&[
        ("All", ""),
        ("ngfw-shared", "All"),
        ("Existing", "ngfw-shared"),
    ]);
    sim.seed(
        "addresses",
        Home::folder("Existing"),
        &json!({"name": "N-BRANCH", "ip_netmask": "198.51.100.0/24",
                    "description": "set in the tenant"}),
    );
    let dir = written(&base, &branch_into_existing());
    let plan = import_into(&sim, &dir, Mode::DryRun);
    assert!(!plan.contains("update "), "{plan}");
    assert!(!plan.contains("\ndelete "), "{plan}");
    let notes: Vec<&str> = plan
        .lines()
        .filter(|l| l.starts_with("? ") && l.contains("N-BRANCH"))
        .collect();
    assert_eq!(notes.len(), 1, "{plan}");
    assert!(
        notes[0].starts_with(
            "? Existing/addresses/N-BRANCH: the tenant has this object with other content \
                 than"
        ),
        "{plan}"
    );
    import_into(&sim, &dir, Mode::Apply(Consent::Yes));
    for w in sim.written() {
        assert!(
            !matches!(
                w.method,
                crate::http::Method::Put | crate::http::Method::Delete
            ),
            "{}",
            w.url
        );
    }
    let after = sim.objects();
    let kept = after.iter().find(|o| o.name() == "N-BRANCH").unwrap();
    assert_eq!(kept.value["description"], json!("set in the tenant"));
    assert_eq!(kept.value["ip_netmask"], json!("198.51.100.0/24"));
}

/// GAP 2, inverted (T1 and S2). Rules the tenant already holds under
/// converted names, in another order: none of them is updated or moved;
/// each gets a note, and only the rules the plan creates are moved.
#[test]
fn tenant_rules_under_converted_names_are_neither_updated_nor_moved() {
    let base = Scratch::new("convert-rule-order");
    let sim = Sim::new(&[
        ("All", ""),
        ("ngfw-shared", "All"),
        ("Existing", "ngfw-shared"),
    ]);
    let rule = |name: &str| {
        json!({"name": name, "action": "allow", "from": ["any"], "to": ["any"],
                   "source": ["any"], "destination": ["any"], "application": ["any"],
                   "category": ["any"], "service": ["any"], "source_user": ["any"]})
    };
    for name in ["ALLOW-DNS", "TENANT-ONLY", "ALLOW-WEB"] {
        sim.seed("security-rules", Home::folder("Existing"), &rule(name));
    }
    let before = sim.order("security-rules", &Home::folder("Existing"));
    let dir = written(&base, &branch_into_existing());
    let plan = import_into(&sim, &dir, Mode::DryRun);
    assert!(!plan.contains("update "), "{plan}");
    for name in ["ALLOW-DNS", "ALLOW-WEB", "TENANT-ONLY"] {
        assert!(
            !plan.contains(&format!("move   Existing/security-rules/{name}")),
            "{plan}"
        );
    }
    assert!(
        plan.contains("? Existing/security-rules/ALLOW-WEB: the tenant has this object"),
        "{plan}"
    );
    assert!(!plan.contains("\ndelete "), "{plan}");
    import_into(&sim, &dir, Mode::Apply(Consent::Yes));
    let after = sim.order("security-rules", &Home::folder("Existing"));
    let kept: Vec<&String> = after.iter().filter(|n| before.contains(n)).collect();
    let was: Vec<&String> = before.iter().collect();
    assert_eq!(kept, was, "{after:?}");
    for w in sim.written() {
        assert!(
            !matches!(
                w.method,
                crate::http::Method::Put | crate::http::Method::Delete
            ),
            "{}",
            w.url
        );
    }
}

/// GAP 3. `diff <converted> <tenant>` puts the converted side on the
/// left, so the guard must drop `Added` items (the right side's extra
/// objects). The other tests put the conversion on the right
/// (`import::plan`) or check only `A` lines through `run_in`. This one
/// checks the `?` lines with their counts on both sides, the tenant
/// level included (`tenant setup/folders`), and that the counts do not
/// depend on the side.
/// Passes against the current code.
#[test]
fn a_comparison_with_a_conversion_on_either_side_turns_tenant_only_objects_into_counts() {
    let base = Scratch::new("convert-sides");
    let conv = Snapshot::open(&written(&base, &branch_into_existing())).unwrap();
    let (live, _) = tenant();
    let left = diff::compare(&conv, &live, &[]).unwrap();
    let right = diff::compare(&live, &conv, &[]).unwrap();
    for item in &left.items {
        assert!(!matches!(item, Item::Added { .. }), "{item:?}");
    }
    for item in &right.items {
        assert!(!matches!(item, Item::Deleted { .. }), "{item:?}");
    }
    let left_text = diff::render(&left);
    let right_text = diff::render(&right);
    for line in [
        "? ngfw-shared/addresses: 1 object(s) that tenant:lab holds and",
        "? ngfw-shared/security-rules: 2 object(s) that tenant:lab holds and",
        "? Existing/addresses: 2 object(s) that tenant:lab holds and",
        "? tenant setup/folders: 2 object(s) that tenant:lab holds and",
    ] {
        assert!(left_text.contains(line), "missing {line:?} in\n{left_text}");
        assert!(
            right_text.contains(line),
            "missing {line:?} in\n{right_text}"
        );
    }
}

/// GAP 4. The variables shape: the description of a template variable
/// is carried, a stack variable without a description does not take
/// the description of a template variable it overrides, and a template
/// that a device group references directly (not through a stack) gives
/// its variables. The fixture has no direct template reference and no
/// description on a converted variable.
/// Passes against the current code.
#[test]
fn variables_keep_their_description_and_a_direct_template_reference_counts() {
    let mut root = fixture();
    let groups = root
        .children
        .iter_mut()
        .find(|c| c.name == "devices")
        .and_then(|d| d.children.first_mut())
        .and_then(|e| e.children.iter_mut().find(|c| c.name == "device-group"))
        .unwrap();
    let store = groups
        .children
        .iter_mut()
        .find(|g| g.attr("name") == Some("DG-STORE"))
        .unwrap();
    let refs = store
        .children
        .iter_mut()
        .find(|c| c.name == "reference-templates")
        .unwrap();
    refs.children = vec![xml::Element {
        name: "member".to_string(),
        text: "TPL-BASE".to_string(),
        ..xml::Element::default()
    }];
    let c = convert(&root, &options()).unwrap();
    let own: Vec<&Value> = file(&c, "DG-STORE", "variables")
        .iter()
        .filter(|v| v["folder"] == json!("DG-STORE"))
        .collect();
    // `$DNS` is the one DG-BRANCH above defines, so DG-STORE lists a
    // copy of it (B2); its `$GW` differs and is its own.
    assert_eq!(
        own,
        [
            &json!({"description": "default gateway", "folder": "DG-STORE",
                     "name": "$GW", "type": "ip-netmask", "value": "192.0.2.254"})
        ]
    );
    // DG-BRANCH's `$GW` differs from DG-STORE's below it, so it is not
    // placed in DG-BRANCH (item 25 review, A1); `$DNS` is the same in
    // both and stays.
    let branch: Vec<&str> = file(&c, "DG-BRANCH", "variables")
        .iter()
        .map(|v| v["name"].as_str().unwrap())
        .collect();
    assert_eq!(branch, ["$DNS"]);
}

/// GAP 5. Device groups whose tree order differs from their name order,
/// and a parent that is no device group. The fixture's only child
/// (DG-STORE below DG-BRANCH) sorts after its parent by name as well,
/// so the depth sort is never tested, and the unknown-parent branch is
/// never reached.
/// Passes against the current code.
#[test]
fn a_child_device_group_that_sorts_first_by_name_still_comes_after_its_parent() {
    let doc = "<config><shared/><devices><entry name=\"localhost.localdomain\">\
                   <device-group><entry name=\"A-CHILD\"/><entry name=\"Z-PARENT\"/>\
                   <entry name=\"M-ORPHAN\"/></device-group></entry></devices>\
                   <readonly><devices><entry name=\"localhost.localdomain\"><device-group>\
                   <entry name=\"A-CHILD\"><parent-dg>Z-PARENT</parent-dg></entry>\
                   <entry name=\"Z-PARENT\"><parent-dg></parent-dg></entry>\
                   <entry name=\"M-ORPHAN\"><parent-dg>GONE</parent-dg></entry>\
                   </device-group></entry></devices></readonly></config>";
    let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
    let names: Vec<&str> = c.manifest.folders.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["ngfw-shared", "M-ORPHAN", "Z-PARENT", "A-CHILD"]);
    let defs = file(&c, "tenant/setup", "folders");
    assert_eq!(named(defs, "A-CHILD")["parent"], json!("Z-PARENT"));
    assert_eq!(named(defs, "Z-PARENT")["parent"], json!("ngfw-shared"));
    assert_eq!(named(defs, "M-ORPHAN")["parent"], json!("ngfw-shared"));
    assert!(
        c.report
            .not_converted
            .iter()
            .any(|l| l.contains("the parent `GONE` of device group `M-ORPHAN`")),
        "{:#?}",
        c.report.not_converted
    );
    assert!(
        !c.report
            .not_converted
            .iter()
            .any(|l| l.contains("Z-PARENT")),
        "an empty parent-dg is no parent: {:#?}",
        c.report.not_converted
    );
    let loop_doc = doc.replace("<parent-dg></parent-dg>", "<parent-dg>A-CHILD</parent-dg>");
    let e = convert(&xml::parse(&loop_doc).unwrap(), &options())
        .err()
        .unwrap();
    assert!(e.to_string().contains("form a loop"), "{e}");
}

/// GAP 6. Shape overrides the fixture never exercises: an address
/// wildcard, a service source port and a full timeout override, a
/// static NAT, a dynamic IP NAT with fallback, a destination NAT
/// without a port, `negate-source`, a post NAT rule, a daily and a
/// non-recurring schedule, a URL category of type Category Match, a
/// profile group with data filtering and DNS security, an application
/// tag, and a threat exception with `default`.
/// Passes against the current code.
#[test]
fn shapes_the_fixture_does_not_hold_convert_as_the_spec_names_them() {
    let doc = r#"<config><shared>
<address><entry name="W"><ip-wildcard>10.0.0.0/0.0.255.0</ip-wildcard></entry></address>
<service><entry name="S"><protocol><tcp><port>80</port><source-port>1024-65535</source-port>
<override><yes><timeout>10</timeout><halfclose-timeout>20</halfclose-timeout>
<timewait-timeout>30</timewait-timeout></yes></override></tcp></protocol>
<description>d</description></entry></service>
<schedule><entry name="D"><schedule-type><recurring><daily><member>01:00-02:00</member>
</daily></recurring></schedule-type></entry>
<entry name="N"><schedule-type><non-recurring><member>2026/01/01@00:00-2026/01/02@00:00</member>
</non-recurring></schedule-type></entry></schedule>
<profiles><custom-url-category><entry name="C"><list><member>news</member></list>
<type>Category Match</type></entry></custom-url-category>
<spyware><entry name="AS"><threat-exception><entry name="10001"><action><default/></action>
<packet-capture>disable</packet-capture></entry></threat-exception></entry></spyware>
</profiles>
<profile-group><entry name="G"><data-filtering><member>DF</member></data-filtering>
<dns-security><member>DNS</member></dns-security></entry></profile-group>
<application-tag><entry name="ssl"><tag><member>T</member></tag></entry></application-tag>
<pre-rulebase><nat><rules>
<entry name="STATIC"><source-translation><static-ip><translated-address>192.0.2.5</translated-address>
<bi-directional>yes</bi-directional></static-ip></source-translation>
<from><member>A</member></from><to><member>B</member></to><source><member>any</member></source>
<destination><member>any</member></destination><service>any</service><nat-type>ipv4</nat-type></entry>
<entry name="DIP"><source-translation><dynamic-ip><translated-address><member>P1</member>
</translated-address><fallback><translated-address><member>P2</member></translated-address>
</fallback></dynamic-ip></source-translation><service>any</service></entry>
<entry name="DNAT"><destination-translation><translated-address>H</translated-address>
</destination-translation><service>any</service></entry>
</rules></nat>
<security><rules><entry name="R"><negate-source>yes</negate-source><action>deny</action>
<from><member>any</member></from><to><member>any</member></to><source><member>any</member>
</source><destination><member>any</member></destination><service><member>any</member>
</service><application><member>any</member></application>
<description>x</description><log-setting>default</log-setting></entry></rules></security>
</pre-rulebase>
<post-rulebase><nat><rules><entry name="POST-NAT"><service>any</service>
<disabled>yes</disabled></entry></rules></nat></post-rulebase>
</shared></config>"#;
    let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
    let f = |collection: &str, name: &str| named(file(&c, "ngfw-shared", collection), name).clone();
    assert_eq!(
        f("addresses", "W")["ip_wildcard"],
        json!("10.0.0.0/0.0.255.0")
    );
    assert_eq!(
        f("services", "S"),
        json!({"description": "d", "folder": "ngfw-shared", "name": "S",
                   "protocol": {"tcp": {"port": "80", "source_port": "1024-65535",
                   "override": {"timeout": 10, "halfclose_timeout": 20,
                                "timewait_timeout": 30}}}})
    );
    assert_eq!(
        f("schedules", "D")["schedule_type"],
        json!({"recurring": {"daily": ["01:00-02:00"]}})
    );
    assert_eq!(
        f("schedules", "N")["schedule_type"],
        json!({"non_recurring": ["2026/01/01@00:00-2026/01/02@00:00"]})
    );
    assert_eq!(f("url-categories", "C")["type"], json!("Category Match"));
    assert_eq!(f("url-categories", "C")["list"], json!(["news"]));
    assert_eq!(
        f("anti-spyware-profiles", "AS")["threat_exception"],
        json!([{"action": {"default": {}}, "name": "10001", "packet_capture": "disable"}])
    );
    let g = f("profile-groups", "G");
    assert_eq!(g["data_filtering"], json!(["DF"]));
    assert_eq!(g["dns_security"], json!(["DNS"]));
    assert_eq!(f("application-tags", "ssl")["tags"], json!(["T"]));
    assert_eq!(
        f("nat-rules", "STATIC")["source_translation"],
        json!({"static_ip": {"translated_address": "192.0.2.5", "bi_directional": "yes"}})
    );
    assert_eq!(f("nat-rules", "STATIC")["nat_type"], json!("ipv4"));
    assert_eq!(
        f("nat-rules", "DIP")["source_translation"],
        json!({"dynamic_ip": {"translated_address": ["P1"],
                   "fallback": {"translated_address": ["P2"]}}})
    );
    assert_eq!(
        f("nat-rules", "DNAT")["destination_translation"],
        json!({"translated_address": "H"})
    );
    let r = f("security-rules", "R");
    assert_eq!(r["negate_source"], json!(true));
    assert_eq!(r["description"], json!("x"));
    assert_eq!(r["log_setting"], json!("default"));
    assert_eq!(f("nat-rules-post", "POST-NAT")["disabled"], json!(true));
    assert!(c.report.left_out.is_empty(), "{:#?}", c.report.left_out);
    assert!(c.report.bad_values.is_empty(), "{:#?}", c.report.bad_values);
}

/// GAP 7. A value of an unexpected form is left out and counted, never
/// written: a boolean that is not yes or no, an integer that is no
/// number, a member list with text, a color with no SCM name, and an
/// override with two choices.
/// Passes against the current code.
#[test]
fn a_value_of_an_unexpected_form_is_counted_and_not_written() {
    let doc = r#"<config><shared>
<tag><entry name="T"><color>color99</color></entry></tag>
<service><entry name="S"><protocol><udp><port>53</port>
<override><yes/><no/></override></udp></protocol></entry></service>
<application-filter><entry name="F"><evasive>maybe</evasive>
<risk><member>high</member></risk></entry></application-filter>
<address-group><entry name="G"><static>loose text<member>a</member></static></entry></address-group>
</shared></config>"#;
    let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
    let f = |collection: &str, name: &str| named(file(&c, "ngfw-shared", collection), name).clone();
    assert!(f("tags", "T").get("color").is_none());
    assert_eq!(
        f("services", "S")["protocol"],
        json!({"udp": {"port": "53"}})
    );
    assert!(f("application-filters", "F").get("evasive").is_none());
    assert_eq!(f("application-filters", "F")["risk"], json!([]));
    assert!(f("address-groups", "G").get("static").is_none());
    let bad: Vec<String> = c
        .report
        .bad_values
        .keys()
        .map(|(c, p)| format!("{c} {p}"))
        .collect();
    for expected in [
        "tags color",
        "services protocol/udp/override",
        "application-filters evasive",
        "application-filters risk/member",
        "address-groups static",
    ] {
        assert!(bad.contains(&expected.to_string()), "{expected}: {bad:#?}");
    }
}

/// GAP 8 (kills the surviving mutant `tenant_with_folders: false` in
/// `diff::run_in`). `diff <converted> tenant:<name>` must read the
/// tenant's folder definitions although the converted snapshot is
/// limited to its folders, so a folder definition that differs is
/// shown. Without the flag the tenant side has no `tenant` key and the
/// line becomes `? tenant setup: not exported to tenant:lab`.
/// Passes against the current code; fails with the mutant.
#[test]
fn a_diff_of_a_conversion_against_a_tenant_compares_the_folder_definitions() {
    let base = Scratch::new("convert-diff-defs");
    let sim = Sim::new(&[
        ("All", ""),
        ("ngfw-shared", "All"),
        ("Existing", "ngfw-shared"),
    ]);
    let dir = written(&base, &branch_into_existing());
    let mut out = Vec::new();
    let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
    diff::run_in(
        dir.to_str().unwrap(),
        "tenant:lab",
        &[],
        &[],
        &[],
        &mut connect,
        &mut out,
    )
    .unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("M tenant setup/folders/Existing"), "{out}");
    assert!(out.contains("D tenant setup/folders/DG-STORE"), "{out}");
    assert!(!out.contains("? tenant setup: not exported"), "{out}");
}

/// GAP 9 (kills `if false && !names.insert(..)`). Two entries of one
/// name in one container: the second is reported and not written, so
/// the file never holds two objects with one key (which makes `diff`
/// and `import` fail later).
/// Passes against the current code.
#[test]
fn a_second_entry_of_a_name_is_reported_and_not_written() {
    let doc = "<config><shared><address>\
                   <entry name=\"A\"><fqdn>one.example.com</fqdn></entry>\
                   <entry name=\"A\"><fqdn>two.example.com</fqdn></entry>\
                   </address></shared></config>";
    let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
    let items = file(&c, "ngfw-shared", "addresses");
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!(items[0]["fqdn"], json!("one.example.com"));
    assert!(c
        .report
        .not_converted
        .iter()
        .any(|l| l == "addresses `A` in folder `ngfw-shared`: a second entry of this name"));
}

/// GAP 10 (kills `Ty::Secret => Some(Value::from(text))`). The `p`
/// type is a guard of its own: today every `p` field is also a registry
/// secret path, so `snapshot::canonicalize` hides it a second time and
/// no fixture test can see the first guard go. This drives a shape
/// whose `p` field is no registry secret path.
/// Passes against the current code.
#[test]
fn a_field_typed_as_a_secret_is_the_placeholder_whatever_the_registry_says() {
    let m = m(&["tag"], "tags", "comments:p");
    let list = xml::parse(
        "<tag><entry name=\"T\"><comments>-AQ==inventedencrypted</comments></entry></tag>",
    )
    .unwrap();
    let mut report = Report::default();
    let items = convert_entries(
        &list,
        &m,
        "ngfw-shared",
        None,
        &mut BTreeSet::new(),
        &mut report,
    );
    // The walker writes its marker for a value it could not read, and
    // `carry_keys` counts it and puts the placeholder in its place.
    assert_eq!(items[0]["comments"], json!(UNREAD_SECRET));
    let mut own = vec![BTreeMap::from([("tags", items)])];
    carry_keys(&mut own, &mut report);
    assert_eq!(
        own[0]["tags"][0]["comments"],
        json!(snapshot::SECRET_PLACEHOLDER)
    );
    assert_eq!(report.secrets_unread, 1);
}

/// GAP 11 (kills dropping `!n.starts_with('$')`). A rule that names a
/// zone or an interface through a variable gets no `needed:` line for
/// it; the variable is converted, the zone behind it is not named.
/// Passes against the current code.
#[test]
fn a_variable_is_no_zone_or_interface_a_template_must_define() {
    let doc = "<config><shared><pre-rulebase><nat><rules><entry name=\"N\">\
                   <from><member>$ZONE</member></from><to><member>Z</member></to>\
                   <to-interface>$IF</to-interface><service>any</service>\
                   </entry></rules></nat></pre-rulebase></shared></config>";
    let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
    let text = c.report.render(true);
    assert!(
        text.contains("needed: nat-rules name the zones `Z`, which"),
        "{text}"
    );
    assert!(!text.contains("$ZONE") && !text.contains("$IF"), "{text}");
    assert!(!text.contains("name the interfaces"), "{text}");
}

/// GAP 12 (kills `("color24", ...)`, `("color42", ...)` and every other
/// entry of the table). The table follows pan-os-python; every code the
/// fixture does not hold is pinned here, and `color18` has no name.
/// Passes against the current code.
#[test]
fn every_tag_color_code_has_its_scm_name() {
    let expected = [
        "Red",
        "Green",
        "Blue",
        "Yellow",
        "Copper",
        "Orange",
        "Purple",
        "Gray",
        "Light Green",
        "Cyan",
        "Light Gray",
        "Blue Gray",
        "Lime",
        "Black",
        "Gold",
        "Brown",
        "Olive",
        "",
        "Maroon",
        "Red-Orange",
        "Yellow-Orange",
        "Forest Green",
        "Turquoise Blue",
        "Azure Blue",
        "Cerulean Blue",
        "Midnight Blue",
        "Medium Blue",
        "Cobalt Blue",
        "Violet Blue",
        "Blue Violet",
        "Medium Violet",
        "Medium Rose",
        "Lavender",
        "Orchid",
        "Thistle",
        "Peach",
        "Salmon",
        "Magenta",
        "Red Violet",
        "Mahogany",
        "Burnt Sienna",
        "Chestnut",
    ];
    let mut doc = String::from("<config><shared><tag>");
    for n in 1..=expected.len() {
        doc.push_str(&format!(
            "<entry name=\"T{n:02}\"><color>color{n}</color></entry>"
        ));
    }
    doc.push_str("</tag></shared></config>");
    let c = convert(&xml::parse(&doc).unwrap(), &options()).unwrap();
    let tags = file(&c, "ngfw-shared", "tags");
    for (i, name) in expected.iter().enumerate() {
        let tag = named(tags, &format!("T{:02}", i + 1));
        match *name {
            "" => assert!(tag.get("color").is_none(), "{tag:?}"),
            _ => assert_eq!(tag["color"], json!(*name), "color{}", i + 1),
        }
    }
}

/// GAP 13. Items the fixture holds whose fields no test reads (they
/// let the mutants of `ip_range`, `fqdn`, `log_setting`,
/// `destination_hip`, `list`, and the `color24` entry survive): whole
/// items, so a renamed or retyped field fails.
/// Passes against the current code.
#[test]
fn every_fixture_item_that_no_other_test_reads_converts_in_full() {
    let c = converted();
    let shared = "ngfw-shared";
    assert_eq!(
        named(file(&c, shared, "addresses"), "RANGE-DOC"),
        &json!({"folder": shared, "ip_range": "198.51.100.1-198.51.100.20",
                    "name": "RANGE-DOC"})
    );
    assert_eq!(
        named(file(&c, shared, "addresses"), "FQDN-EXAMPLE"),
        &json!({"folder": shared, "fqdn": "www.example.com", "name": "FQDN-EXAMPLE"})
    );
    assert_eq!(
        named(file(&c, "DG-STORE", "tags"), "STORE"),
        &json!({"color": "Azure Blue", "folder": "DG-STORE", "name": "STORE"})
    );
    assert_eq!(
        named(file(&c, shared, "url-categories"), "Allow"),
        &json!({"folder": shared, "list": ["www.example.com"], "name": "Allow",
                    "type": "URL List"})
    );
    assert_eq!(
        named(file(&c, shared, "service-groups"), "SG-WEB"),
        &json!({"folder": shared, "members": ["TCP-8443", "UDP-5000"], "name": "SG-WEB"})
    );
    assert_eq!(
        file(&c, shared, "security-rules")[0],
        json!({"action": "deny", "application": ["any"], "category": ["any"],
                   "destination": ["any"], "destination_hip": ["any"], "disabled": false,
                   "folder": shared, "from": ["any"], "log_end": true, "log_start": false,
                   "name": "DENY-BAD", "service": ["any"], "source": ["EDL-BLOCK"],
                   "source_hip": ["any"], "source_user": ["any"], "tag": ["BLOCK"],
                   "to": ["any"]})
    );
    assert_eq!(
        file(&c, shared, "security-rules-post")[0],
        json!({"action": "allow", "application": ["any"], "category": ["any"],
                   "destination": ["any"], "folder": shared, "from": ["any"],
                   "log_setting": "default", "name": "LOG-ALL",
                   "service": ["application-default"], "source": ["any"],
                   "source_user": ["any"], "to": ["any"]})
    );
}

/// GAP 14 (kills `definitions` without `setup.canonicalize`). The
/// folder definitions are sorted by name, so their order does not
/// follow the device-group tree; the fixture's tree order equals its
/// name order, so no fixture test sees the sort go.
/// Passes against the current code.
#[test]
fn folder_definitions_are_sorted_by_name_and_not_by_the_tree() {
    let doc = "<config><shared/><devices><entry name=\"localhost.localdomain\">\
                   <device-group><entry name=\"B-CHILD\"/><entry name=\"Y-PARENT\"/>\
                   </device-group></entry></devices><readonly><devices>\
                   <entry name=\"localhost.localdomain\"><device-group>\
                   <entry name=\"B-CHILD\"><parent-dg>Y-PARENT</parent-dg></entry>\
                   </device-group></entry></devices></readonly></config>";
    let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
    let names: Vec<&str> = file(&c, "tenant/setup", "folders")
        .iter()
        .map(|d| d["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["B-CHILD", "Y-PARENT"]);
}

/// T4 of the test review: every mapped element the two lab configs use
/// and every mapped path no other file exercises is in the fixture, and
/// each converted field is read here.
#[test]
fn every_mapped_element_of_the_fixture_reaches_its_field() {
    let c = converted();
    let shared = "ngfw-shared";
    let f =
        |dir: &str, collection: &str, name: &str| named(file(&c, dir, collection), name).clone();
    assert_eq!(
        f(shared, "addresses", "WILDCARD-DOC")["ip_wildcard"],
        json!("10.0.0.0/0.0.255.0")
    );
    assert_eq!(
        f(shared, "services", "TCP-SSH-ALT"),
        json!({"description": "alternate ssh", "folder": shared, "name": "TCP-SSH-ALT",
                   "protocol": {"tcp": {"port": "2222", "source_port": "1024-65535",
                   "override": {"timeout": 600, "halfclose_timeout": 30,
                                "timewait_timeout": 10}}}})
    );
    assert_eq!(
        f(shared, "service-groups", "SG-TAGGED"),
        json!({"folder": shared, "members": ["TCP-SSH-ALT"], "name": "SG-TAGGED",
                   "tag": ["WEB"]})
    );
    assert_eq!(
        f(shared, "schedules", "NIGHTLY")["schedule_type"],
        json!({"recurring": {"daily": ["01:00-03:00"]}})
    );
    assert_eq!(
        f(shared, "schedules", "ONCE")["schedule_type"],
        json!({"non_recurring": ["2026/01/01@00:00-2026/01/02@00:00"]})
    );
    assert_eq!(
        f(shared, "anti-spyware-profiles", "Outbound-AS")["threat_exception"],
        json!([{"action": {"default": {}}, "name": "10001", "packet_capture": "disable"}])
    );
    assert_eq!(
        f(shared, "anti-spyware-profiles", "Alert-Only-AS")["rules"][0]["action"],
        json!({"alert": {}})
    );
    let vp = f(shared, "vulnerability-protection-profiles", "Mixed-VP");
    assert_eq!(vp["rules"][0]["action"], json!({"alert": {}}));
    assert_eq!(vp["rules"][0]["host"], json!("client"));
    // The default action is a rule without `action` (seen live).
    assert!(vp["rules"][1].get("action").is_none());
    assert_eq!(
        vp["threat_exception"],
        json!([{"action": {"alert": {}}, "exempt_ip": [{"name": "192.0.2.50"}],
                    "name": "30001", "packet_capture": "disable"}])
    );
    assert_eq!(
        f(shared, "url-access-profiles", "Inline-URL"),
        json!({"alert": ["news"], "cloud_inline_cat": true, "folder": shared,
                   "credential_enforcement": {"alert": ["news"], "log_severity": "medium",
                                              "mode": {"disabled": {}}},
                   "local_inline_cat": true, "log_http_hdr_referer": true,
                   "log_http_hdr_user_agent": true, "name": "Inline-URL"})
    );
    assert_eq!(
        f(shared, "decryption-profiles", "Decrypt-Full"),
        json!({"folder": shared, "name": "Decrypt-Full",
                   "ssl_forward_proxy": {"block_expired_certificate": true,
                       "block_timeout_cert": true, "block_unknown_cert": true,
                       "block_unsupported_cipher": true, "block_unsupported_version": true,
                       "block_untrusted_issuer": true},
                   "ssl_inbound_proxy": {"block_unsupported_cipher": false,
                       "block_unsupported_version": false},
                   "ssl_no_proxy": {"block_expired_certificate": true,
                       "block_untrusted_issuer": true},
                   "ssl_protocol_settings": {"auth_algo_sha1": false, "enc_algo_3des": false,
                       "keyxchg_algo_rsa": false, "max_version": "max",
                       "min_version": "tls1-2"}})
    );
    assert_eq!(
        f(shared, "profile-groups", "Data-And-DNS"),
        json!({"data_filtering": ["DF-1"], "dns_security": ["DNS-1"], "folder": shared,
                   "name": "Data-And-DNS"})
    );
    let branch = "DG-BRANCH";
    assert_eq!(
        f(branch, "application-tags", "web-browsing"),
        json!({"folder": branch, "name": "web-browsing", "tags": ["WEB"]})
    );
    let dns = f(branch, "security-rules", "ALLOW-DNS");
    assert_eq!(dns["log_setting"], json!("default"));
    assert_eq!(dns["negate_source"], json!(true));
    assert_eq!(dns["description"], json!("dns out"));
    assert!(dns.get("saas_user_list").is_none() && dns.get("saas_tenant_list").is_none());
    let stat = f(branch, "nat-rules", "STATIC-NAT");
    assert_eq!(
        stat["source_translation"],
        json!({"static_ip": {"translated_address": "H-192.0.2.10", "bi_directional": "yes"}})
    );
    assert_eq!(stat["description"], json!("one to one"));
    assert_eq!(stat["disabled"], json!(true));
    assert_eq!(stat["tag"], json!(["WEB"]));
    assert!(stat.get("group_tag").is_none());
    assert_eq!(
        f(branch, "nat-rules", "POOL-NAT")["source_translation"],
        json!({"dynamic_ip": {"translated_address": ["RANGE-DOC"],
                   "fallback": {"translated_address": ["FQDN-EXAMPLE"]}}})
    );
    assert_eq!(
        f(branch, "nat-rules", "DIPP-ADDR")["source_translation"],
        json!({"dynamic_ip_and_port": {"translated_address": ["RANGE-DOC"]}})
    );
    assert_eq!(
        f(branch, "decryption-rules", "INBOUND-INSPECT")["type"],
        json!({"ssl_inbound_inspection": {"certificates": ["web-cert"]}})
    );
    assert_eq!(
        f(branch, "pbf-rules", "PBF-DROP")["action"],
        json!({"discard": {}})
    );
    let store = "DG-STORE";
    assert_eq!(
        f(store, "nat-rules-post", "POST-NAT")["service"],
        json!("any")
    );
    assert_eq!(
        f(store, "decryption-rules-post", "POST-DECRYPT")["action"],
        json!("no-decrypt")
    );
    assert_eq!(
        f(store, "pbf-rules-post", "POST-PBF")["action"],
        json!({"no_pbf": {}})
    );
    // A post rulebase holds no copies from above.
    assert_eq!(file(&c, store, "nat-rules-post").len(), 1);
}

/// T5 of the test review: an applied conversion into an existing folder
/// that has a description, a label, and an attached snippet changes none
/// of them, and the label stays defined. (The model tenant does not
/// serve the AI Security API; the in-memory planning test above covers
/// an AI Security topic.)
#[test]
fn an_applied_conversion_keeps_the_label_snippet_and_description_of_a_target_folder() {
    let base = Scratch::new("convert-definitions");
    let sim = Sim::new(&[
        ("All", ""),
        ("ngfw-shared", "All"),
        ("Existing", "ngfw-shared"),
    ]);
    sim.add_label("L1");
    sim.add_snippet("custom-snip");
    sim.attach("Existing", "custom-snip");
    sim.describe("Existing", "keep me", "L1");
    sim.seed(
        "tags",
        Home::snippet("custom-snip"),
        &json!({"name": "SNIP-TAG"}),
    );
    let before = (sim.definition("Existing"), sim.labels(), sim.objects());
    let dir = written(&base, &branch_into_existing());
    let out = import_into(&sim, &dir, Mode::Apply(Consent::Yes));
    assert!(out.contains("applied all"), "{out}");
    for w in sim.written() {
        assert!(
            !matches!(
                w.method,
                crate::http::Method::Put | crate::http::Method::Delete
            ),
            "{} {}",
            w.method.as_str(),
            w.url
        );
    }
    assert_eq!(sim.definition("Existing"), before.0);
    assert_eq!(sim.labels(), before.1);
    let after = sim.objects();
    for old in &before.2 {
        let kept = after.iter().find(|o| o.id == old.id);
        assert_eq!(kept.map(|o| &o.value), Some(&old.value), "{old:?}");
    }
}

const UUID: &str = "00000000-0000-4000-8000-0000000000";

fn id(n: u32) -> String {
    format!("{UUID}{n:02}")
}

/// A tenant held in memory: the folders `All`, `ngfw-shared`, and
/// `Existing` (which has a description, a label, and a snippet), objects
/// and rules of its own in `ngfw-shared`, a custom snippet with a rule,
/// a label, and an AI Security topic.
fn tenant() -> (Snapshot, IdMap) {
    let folders = ["All", "ngfw-shared", "Existing"];
    let held: Vec<&'static Collection> = client::default_collections().collect();
    let names = |ordered: bool| -> Vec<String> {
        let held = held.iter().filter(|c| c.is_ordered() || !ordered);
        held.map(|c| c.name.to_string()).collect()
    };
    let own: Vec<(&str, &str, Value)> = vec![
        (
            "ngfw-shared",
            "addresses",
            json!({"id": (id(1)), "name": "LIVE-ONLY",
                "folder": "ngfw-shared", "ip_netmask": "192.0.2.200"}),
        ),
        (
            "ngfw-shared",
            "tags",
            json!({"id": (id(2)), "name": "LIVE-TAG",
                "folder": "ngfw-shared"}),
        ),
        (
            "ngfw-shared",
            "security-rules",
            json!({"id": (id(3)), "name": "LIVE-RULE",
                "folder": "ngfw-shared", "action": "allow", "from": ["any"], "to": ["any"],
                "source": ["LIVE-ONLY"], "destination": ["any"], "application": ["any"],
                "category": ["any"], "service": ["any"], "source_user": ["any"]}),
        ),
        (
            "ngfw-shared",
            "security-rules",
            json!({"id": (id(4)), "name": "custom-snip",
                "folder": "ngfw-shared"}),
        ),
        (
            "Existing",
            "addresses",
            json!({"id": (id(5)), "name": "EXISTING-ADDR",
                "folder": "Existing", "fqdn": "a.example.com"}),
        ),
    ];
    let mut ids = IdMap::default();
    let mut files: Vec<(String, &'static str, Vec<Value>)> = Vec::new();
    let lineage: BTreeMap<&str, Vec<&str>> = BTreeMap::from([
        ("All", vec!["All"]),
        ("ngfw-shared", vec!["All", "ngfw-shared"]),
        ("Existing", vec!["All", "ngfw-shared", "Existing"]),
    ]);
    for folder in folders {
        for c in held.iter().filter(|c| c.serves(folder)) {
            let items: Vec<Value> = own
                .iter()
                .filter(|(f, n, _)| lineage[folder].contains(f) && *n == c.name)
                .map(|(_, _, v)| v.clone())
                .collect();
            ids.record(c.name, folder, &items);
            files.push((folder.to_string(), c.name, snapshot::canonicalize(items, c)));
        }
    }
    let snippet_rule = json!({"id": (id(6)), "name": "SNIP-RULE", "snippet": "custom-snip",
            "action": "allow"});
    let rules = client::collection_named("security-rules").unwrap().1;
    ids.record(rules.name, "", std::slice::from_ref(&snippet_rule));
    files.push((
        snapshot::snippet_dir("custom-snip"),
        rules.name,
        snapshot::canonicalize(vec![snippet_rule], rules),
    ));
    let tenant_files: Vec<(&scope::TenantApi, &str, Vec<Value>)> = vec![
        (
            &scope::AIRS,
            "topics",
            vec![json!({"topic_id": (id(7)), "topic_name": "TOPIC",
                "revision": 1, "description": "d", "examples": ["e"]})],
        ),
        (&scope::AIRS, "profiles", Vec::new()),
        (
            &scope::SETUP,
            "labels",
            vec![json!({"id": (id(8)), "name": "L1"})],
        ),
        (
            &scope::SETUP,
            "snippets",
            vec![json!({"id": (id(9)), "name": "custom-snip"})],
        ),
        (
            &scope::SETUP,
            "folders",
            vec![
                json!({"id": (id(10)), "name": "All", "parent": "", "type": "container"}),
                json!({"id": (id(11)), "name": "ngfw-shared", "parent": "All",
                       "type": "container"}),
                json!({"id": (id(12)), "name": "Existing", "parent": "ngfw-shared",
                       "type": "container", "description": "keep me", "labels": ["L1"],
                       "snippets": ["custom-snip"]}),
            ],
        ),
    ];
    let mut entries: Vec<TenantEntry> = Vec::new();
    for (api, name, items) in tenant_files {
        let c = api.collection(name).unwrap();
        for item in &items {
            ids.record_tenant(api.name, c.name, c.listed(item).unwrap());
        }
        files.push((
            snapshot::tenant_dir(api.name),
            c.name,
            c.canonicalize(items),
        ));
        match entries.iter_mut().find(|e| e.api == api.name) {
            Some(e) => e.collections.push(name.to_string()),
            None => entries.push(TenantEntry {
                api: api.name.to_string(),
                collections: vec![name.to_string()],
                unavailable: Vec::new(),
            }),
        }
    }
    let manifest = Manifest {
        tsg_id: "tsg-lab".to_string(),
        exported_at: "2026-12-14T00:00:00Z".to_string(),
        tool_version: "0.1.0".to_string(),
        folders: folders.iter().map(|f| FolderEntry::plain(f)).collect(),
        skipped_folders: Vec::new(),
        filter: Vec::new(),
        ordered_collections: names(true),
        collections: names(false),
        before_discovery: false,
        snippets: Some(Snippets {
            attached: BTreeMap::from([(
                "ngfw-shared".to_string(),
                vec!["custom-snip".to_string()],
            )]),
            exported: vec![SnippetEntry {
                name: "custom-snip".to_string(),
                dir: "custom-snip".to_string(),
            }],
            ..Snippets::default()
        }),
        tenant: Some(entries),
        converted_from: None,
        snippet_filter: Vec::new(),
        without_predefined: None,
        secrets_kept: false,
        tenant_secrets: false,
        files: None,
    };
    let pulled = Pulled {
        device_scoped: Vec::new(),
        manifest,
        files,
        ids: IdMap::default(),
        tree: folders::Tree::default(),
        warnings: Vec::new(),
        tenant_warnings: Vec::new(),
        refused_parents: Vec::new(),
        unread: Default::default(),
        unserved: Default::default(),
        left_out: Default::default(),
    };
    (Snapshot::pulled("tenant:lab", pulled), ids)
}

/// The safety property of a converted import: against a tenant that
/// holds more than the conversion (objects, rules, folders, a snippet,
/// a label, an AI Security topic), the plan holds creates of converted
/// objects, folder creates, and moves of created rules, and nothing else.
#[test]
fn an_import_of_a_conversion_never_deletes_or_updates_what_it_did_not_convert() {
    let base = Scratch::new("convert-safety");
    let opts = Options {
        device_groups: vec![("DG-BRANCH".to_string(), "Existing".to_string())],
        ..options()
    };
    let dir = written(&base, &opts);
    let snap = Snapshot::open(&dir).unwrap();
    let (live, ids) = tenant();
    let report = diff::compare(&live, &snap, &[]).unwrap();
    for item in &report.items {
        assert!(!matches!(item, Item::Deleted { .. }), "{item:?}");
    }
    let tree = folders::Tree::from_pairs(&[("ngfw-shared", "All"), ("Existing", "ngfw-shared")]);
    let plan = import::plan(&live, &snap, &ids, &tree).unwrap();
    let mut creates = Vec::new();
    for op in &plan.ops {
        match op {
            Op::Create { at, .. } => {
                if let Some(t) = &at.tenant {
                    assert_eq!((t.api, at.collection), ("setup", "folders"), "{op:?}");
                }
                creates.push(format!("{}/{}/{}", at.folder, at.collection, at.name));
            }
            Op::Move { id: None, .. } => {}
            other => panic!("an operation on what the tenant holds: {other:?}"),
        }
    }
    assert!(
        creates.contains(&"/folders/DG-STORE".to_string()),
        "{creates:#?}"
    );
    assert!(creates.contains(&"Existing/nat-rules/SNAT-OUT".to_string()));
    assert!(creates.contains(&"ngfw-shared/addresses/H-192.0.2.10".to_string()));
    let text = import::render(&plan);
    assert!(
        text.contains("? tenant setup/folders/Existing: differs from"),
        "{text}"
    );
    assert!(text.contains("? ngfw-shared/addresses: 1 object(s) that tenant:lab holds"));
    assert!(text.contains("? tenant airs: not exported to"));
    assert!(text.contains("? tenant setup/labels: not exported to"));
    assert!(
        !text.contains("\ndelete ") && !text.contains("\nupdate "),
        "{text}"
    );
}

/// Seen in a live dry run on 2026-12-16: with the shared folder of the
/// conversion defined below a tenant folder (`--shared-parent`), the
/// import read none of the tenant's folders, because none of the
/// converted ones exists yet. The port check then had no listing of
/// the folder above the new ones, and every interface on a port that
/// folder holds was planned. The pull reads the first tenant folder
/// above the folders the snapshot is limited to, so the interfaces two
/// new folders down are left out, with what names them (three and four
/// down: `review25::a_port_taken_above_is_seen_three_and_four_new_folders_down`).
#[test]
fn a_port_taken_above_a_new_shared_folder_holds_back_the_interfaces_far_below() {
    let base = Scratch::new("convert-port-deep");
    let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All")]);
    sim.seed(
        "ethernet-interfaces",
        Home::folder("ngfw-shared"),
        &json!({"name": "$eth-internet", "default_value": "ethernet1/1", "layer3": {}}),
    );
    let opts = Options {
        shared_folder: "T-shared".to_string(),
        shared_parent: Some("ngfw-shared".to_string()),
        ..Options::default()
    };
    let dir = written(&base, &opts);
    let (mut out, mut notices) = (Vec::new(), Vec::new());
    let limits = Limits {
        map_folders: &[],
        collections: &[],
        snippets: &[],
        with_predefined: false,
        override_inherited: false,
        use_inherited: false,
        brief: false,
        folders: &[],
        exact_folders: false,
    };
    let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
    let result = import::run_for(
        "lab",
        dir.to_str().unwrap(),
        &limits,
        Mode::DryRun,
        &mut connect,
        &mut out,
        &mut notices,
    );
    let out = String::from_utf8(out).unwrap();
    result.unwrap_or_else(|e| panic!("{e:?}\n{out}"));
    assert!(
        out.contains("create tenant setup/folders/T-shared\n"),
        "{out}"
    );
    // Of the fixture only `DG-BRANCH` defines interfaces; `DG-STORE`
    // lists copies of them.
    {
        let folder = "DG-BRANCH";
        let on_port = format!("create {folder}/ethernet-interfaces/$ethernet1_1\n");
        assert!(!out.contains(&on_port), "{out}");
        let free = format!("create {folder}/ethernet-interfaces/$ethernet1_2\n");
        assert!(out.contains(&free), "{out}");
        let note = format!(
            "? {folder}/ethernet-interfaces/$ethernet1_1: the tenant's \
                 ethernet-interfaces/$eth-internet (folder ngfw-shared) holds the \
                 `default_value` `ethernet1/1`"
        );
        assert!(out.contains(&note), "{out}");
    }
    // What names the interface that is not created is left out too.
    assert!(
        out.lines().any(|l| l.starts_with("? ")
            && l.contains("names `$ethernet1_1`, which this plan does not create")),
        "{out}"
    );
    assert!(sim.written().is_empty());
}

/// The same, end to end: `import --apply --yes` of a conversion into a
/// model tenant sends no PUT and no DELETE, leaves every object the
/// tenant had as it was, and a later `diff` finds every converted object.
#[test]
fn an_applied_conversion_leaves_the_tenant_objects_as_they_were() {
    let base = Scratch::new("convert-apply");
    let sim = Sim::new(&[
        ("All", ""),
        ("ngfw-shared", "All"),
        ("Existing", "ngfw-shared"),
    ]);
    sim.add_snippet("custom-snip");
    sim.attach("ngfw-shared", "custom-snip");
    sim.seed(
        "addresses",
        Home::folder("ngfw-shared"),
        &json!({"name": "LIVE-ONLY", "ip_netmask": "192.0.2.200"}),
    );
    sim.seed(
        "security-rules",
        Home::folder("ngfw-shared"),
        &json!({"name": "LIVE-RULE", "action": "allow", "from": ["any"], "to": ["any"],
                    "source": ["any"], "destination": ["any"], "application": ["any"],
                    "category": ["any"], "service": ["any"], "source_user": ["any"]}),
    );
    sim.seed(
        "tags",
        Home::snippet("custom-snip"),
        &json!({"name": "SNIP-TAG"}),
    );
    let before = sim.objects();
    let opts = Options {
        device_groups: vec![("DG-BRANCH".to_string(), "Existing".to_string())],
        ..options()
    };
    let dir = written(&base, &opts);
    let (mut out, mut notices) = (Vec::new(), Vec::new());
    let limits = Limits {
        map_folders: &[],
        collections: &[],
        snippets: &[],
        with_predefined: false,
        override_inherited: false,
        use_inherited: false,
        brief: false,
        folders: &[],
        exact_folders: false,
    };
    let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
    let result = import::run_for(
        "lab",
        dir.to_str().unwrap(),
        &limits,
        Mode::Apply(Consent::Yes),
        &mut connect,
        &mut out,
        &mut notices,
    );
    let out = String::from_utf8(out).unwrap();
    result.unwrap_or_else(|e| panic!("{e:?}\n{out}"));
    for w in sim.written() {
        assert!(
            !matches!(
                w.method,
                crate::http::Method::Put | crate::http::Method::Delete
            ),
            "{} {}\n{out}",
            w.method.as_str(),
            w.url
        );
    }
    let after = sim.objects();
    for old in &before {
        let kept = after.iter().find(|o| o.id == old.id);
        assert_eq!(kept.map(|o| &o.value), Some(&old.value), "{old:?}");
    }
    assert!(
        out.contains("create tenant setup/folders/DG-STORE\n"),
        "{out}"
    );
    assert!(out.contains("applied all"), "{out}");
    // Every converted object is now in the tenant.
    let mut diffed = Vec::new();
    let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
    diff::run_in(
        dir.to_str().unwrap(),
        "tenant:lab",
        &[],
        &[],
        &[],
        &mut connect,
        &mut diffed,
    )
    .unwrap();
    let diffed = String::from_utf8(diffed).unwrap();
    let changes: Vec<&str> = diffed
        .lines()
        .filter(|l| l.starts_with("A ") || l.starts_with("D ") || l.starts_with("M "))
        .collect();
    // The converted side is the left one: `D` is an object the import
    // did not create (one with a secret, which an import never sends,
    // or one of a collection it never writes), and `A` an object only
    // the tenant holds, which a comparison with a conversion does not
    // show.
    let c = convert(&fixture(), &opts).unwrap();
    let missing: Vec<&&str> = changes.iter().filter(|l| l.starts_with("D ")).collect();
    assert!(missing
        .iter()
        .any(|l| l.contains("/external-dynamic-lists/EDL-BLOCK")));
    for line in missing {
        // A deleted rule's line ends with its place in the rulebase.
        let subject = line[2..].split(" [was position ").next().unwrap();
        let mut parts = subject.split(" (folder ").next().unwrap().splitn(3, '/');
        let (folder, collection, name) = (
            parts.next().unwrap(),
            parts.next().unwrap(),
            parts.next().unwrap(),
        );
        let (_, registry) = client::collection_named(collection).unwrap();
        let home = c.files.iter().find(|(_, n, items)| {
            *n == collection
                && items
                    .iter()
                    .any(|v| item_key(v) == name || name == "settings")
        });
        let item = home
            .and_then(|(_, _, items)| {
                items
                    .iter()
                    .find(|v| item_key(v) == name || (name == "settings" && item_key(v).is_empty()))
            })
            .unwrap_or_else(|| panic!("{folder}/{collection}/{name}"));
        // Or one that names such an object, which the plan holds
        // back with a note of its own.
        // A copy a lower folder lists names its defining folder.
        let home = subject
            .split_once(" (folder ")
            .map_or(folder, |(_, home)| home.trim_end_matches(')'));
        let held_back = out.lines().any(|l| {
            l.starts_with(&format!("? {home}/{collection}/{name}: its `"))
                && l.ends_with("is not planned either")
        });
        assert!(
            registry.write.writes != client::Writes::Allowed
                || snapshot::has_secret_field(item, registry.secret.paths)
                || held_back,
            "{line}\n{diffed}"
        );
    }
    assert!(out.contains("EDL-BLOCK"), "{out}");
    assert!(changes.iter().all(|l| !l.starts_with("A ")), "{diffed}");
}

/// Test review of item 25: the whole conversion of the fixture is
/// pinned, so a mapping that goes, a shape that loses a field the
/// fixture holds, or a merge rule that changes an item fails here. 36
/// mappings and 187 shape fields that the fixture converts were read by
/// no other test. To accept an intended change, run this test with
/// `PANORAMA_GOLDEN=write` and review the change of the golden file.
#[test]
fn the_fixture_converts_to_the_pinned_snapshot() {
    let c = convert(&fixture(), &defaults()).unwrap();
    pinned(&c, "converted.txt");
}

/// The AWS-shaped case ("Item 29 facts"): a parent group and two child
/// groups whose templates differ in the ethernet interface and share
/// its subinterface, the zone, and the routers. The subinterface and
/// what names it sit in the three folders that define the ethernet
/// interface, and the rule of the parent group stays and is reported.
#[test]
fn the_subinterface_fixture_converts_to_the_pinned_snapshot() {
    const FROM: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/panorama/subinterfaces.xml"
    );
    let root = xml::parse(&std::fs::read_to_string(FROM).unwrap()).unwrap();
    let c = convert(&root, &defaults()).unwrap();
    pinned(&c, "converted-subinterfaces.txt");
    let text = c.report.render(true);
    for line in [
        "needed: security-rules of folder `DG-EDGE` name the zones `users`, which the \
             conversion defines only in folders below that folder, so the folder of the rule \
             does not list them; a lab tenant took rules that name a zone their folder does \
             not list\n",
        "placed: 4 object(s) of folder `DG-EDGE` name an interface or another object that \
             only folders below it define (layer3-subinterfaces `ethernet1/1.102`, \
             virtual-routers `VR-HUB`, virtual-routers `VR-USERS`, zones `users`); each goes \
             to the folders below that define what it names (`DG-EDGE-firewalls`, `DG-EAST`, \
             `DG-WEST`)\n",
    ] {
        assert!(text.contains(line), "missing {line:?} in\n{text}");
    }
}

/// Compares every file of `c` that holds an item with the golden file
/// `name`, which `PANORAMA_GOLDEN=write` rewrites.
fn pinned(c: &Converted, name: &str) {
    let golden_path = format!(
        "{}/tests/fixtures/panorama/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut text = String::new();
    for (dir, collection, items) in c.files.iter().filter(|(_, _, i)| !i.is_empty()) {
        text.push_str(&format!("# {dir}/{collection}\n"));
        text.push_str(&crate::yaml::emit(&Value::Array(items.clone())));
    }
    if std::env::var_os("PANORAMA_GOLDEN").is_some_and(|v| v == "write") {
        std::fs::write(&golden_path, &text).unwrap();
    }
    let golden = std::fs::read_to_string(&golden_path).unwrap();
    let first = text
        .lines()
        .zip(golden.lines())
        .position(|(a, b)| a != b)
        .unwrap_or(text.lines().count().min(golden.lines().count()));
    assert!(
        text == golden,
        "the conversion differs from {golden_path} at line {}: {:?}",
        first + 1,
        text.lines().nth(first)
    );
}

/// A config with one device group `DG` that references the template
/// stacks and templates named in `refs`.
fn templated(refs: &[&str], dg: &str, templates: &str, stacks: &str) -> Element {
    let refs: String = refs
        .iter()
        .map(|r| format!("<member>{r}</member>"))
        .collect();
    let doc = format!(
        "<config><shared/><devices><entry name=\"localhost.localdomain\">\
             <device-group><entry name=\"DG\"><reference-templates>{refs}\
             </reference-templates>{dg}</entry></device-group>\
             <template>{templates}</template><template-stack>{stacks}</template-stack>\
             </entry></devices></config>"
    );
    xml::parse(&doc).unwrap()
}

/// A template entry whose first virtual system holds `vsys`.
fn vsys_template(name: &str, vsys: &str) -> String {
    format!(
        "<entry name=\"{name}\"><config><devices><entry name=\"localhost.localdomain\">\
             <vsys><entry name=\"vsys1\">{vsys}</entry></vsys></entry></devices></config>\
             </entry>"
    )
}

/// A member list comes whole from the first template that has it,
/// while a leaf only a later template sets is still added. (Dropping the
/// `member` check of `merge_into` gives the same result, because every
/// `member` of a later list matches the first one of the earlier list.)
#[test]
fn a_member_list_comes_whole_from_the_first_template_of_the_stack() {
    let first = vsys_template(
        "T1",
        "<zone><entry name=\"Z\"><network><layer3><member>ethernet1/1</member>\
             </layer3></network></entry></zone>",
    );
    let second = vsys_template(
        "T2",
        "<zone><entry name=\"Z\"><network><layer3><member>ethernet1/2</member>\
             </layer3></network><enable-user-identification>yes</enable-user-identification>\
             </entry></zone>",
    );
    let stack = "<entry name=\"STK\"><templates><member>T1</member><member>T2</member>\
                     </templates></entry>";
    let root = templated(&["STK"], "", &format!("{first}{second}"), stack);
    let c = convert(&root, &options()).unwrap();
    assert_eq!(
        named(file(&c, "DG", "zones"), "Z"),
        &json!({"enable_user_identification": true, "folder": "DG", "name": "Z",
                    "network": {"layer3": ["ethernet1/1"]}})
    );
}

/// Kills the loss of the report line for a reference that names no
/// template or stack.
#[test]
fn a_reference_to_no_template_is_reported() {
    let root = templated(&["NO-SUCH"], "", "", "");
    let c = convert(&root, &options()).unwrap();
    assert!(
        c.report.not_converted.contains(
            &"device group DG references `NO-SUCH`, which is no template or template stack \
                  of this config"
                .to_string()
        ),
        "{:#?}",
        c.report.not_converted
    );
}

/// Kills the template winning over the device group: an object both
/// define keeps the device group's content, and the conflict is reported.
#[test]
fn the_device_group_wins_an_object_its_template_also_defines() {
    let syslog = |server: &str| {
        format!(
            "<log-settings><syslog><entry name=\"S\"><server><entry name=\"s1\">\
                 <server>{server}</server></entry></server></entry></syslog></log-settings>"
        )
    };
    let template = format!(
        "<entry name=\"T\"><config><shared>{}</shared></config></entry>",
        syslog("192.0.2.2")
    );
    let root = templated(&["T"], &syslog("192.0.2.1"), &template, "");
    let c = convert(&root, &options()).unwrap();
    let items = file(&c, "DG", "syslog-server-profiles");
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!(
        items[0]["server"],
        json!([{"name": "s1", "server": "192.0.2.1"}])
    );
    assert!(c.report.not_converted.iter().any(|l| l.starts_with(
        "syslog-server-profiles `S` of folder `DG`: the device group and its template both \
             define it"
    )));
}

/// Kills renaming in a comment or a description and renaming an item's
/// own name: only values that name an interface follow `$tunnel.1`.
#[test]
fn the_interface_rename_skips_comments_descriptions_and_item_names() {
    let template = vsys_template(
        "T",
        "<zone><entry name=\"tunnel.1\"><network><layer3><member>tunnel.1</member>\
             </layer3></network></entry></zone>",
    )
    .replace(
        "<vsys>",
        "<network><interface><tunnel><units><entry name=\"tunnel.1\">\
             <comment>tunnel.1</comment></entry></units></tunnel></interface>\
             <profiles><zone-protection-profile><entry name=\"ZP\">\
             <description>tunnel.1</description></entry></zone-protection-profile>\
             </profiles></network><vsys>",
    );
    let root = templated(&["T"], "", &template, "");
    let c = convert(&root, &options()).unwrap();
    assert_eq!(
        named(file(&c, "DG", "tunnel-interfaces"), "$tunnel.1")["comment"],
        json!("tunnel.1")
    );
    assert_eq!(
        named(file(&c, "DG", "zones"), "tunnel.1")["network"]["layer3"],
        json!(["$tunnel.1"])
    );
    assert_eq!(
        named(file(&c, "DG", "zone-protection-profiles"), "ZP")["description"],
        json!("tunnel.1")
    );
}

/// Kills three mutants of `link_profiles`: a group gets the DNS
/// security profile of its anti-spyware profile only when one of that
/// name exists in its folder or above, also from the shared folder, and
/// a DNS security member it already has stays.
#[test]
fn a_profile_group_gets_a_dns_security_profile_only_when_one_exists() {
    let doc = "<config><shared><profiles><spyware>\
                   <entry name=\"AS-DNS\"><botnet-domains><lists><entry name=\"l\"><action>\
                   <sinkhole/></action></entry></lists></botnet-domains></entry>\
                   <entry name=\"AS-PLAIN\"><description>no dns</description></entry>\
                   </spyware></profiles><profile-group>\
                   <entry name=\"G-LINKED\"><spyware><member>AS-DNS</member></spyware></entry>\
                   <entry name=\"G-PLAIN\"><spyware><member>AS-PLAIN</member></spyware></entry>\
                   <entry name=\"G-OWN\"><spyware><member>AS-DNS</member></spyware>\
                   <dns-security><member>DNS-X</member></dns-security></entry>\
                   </profile-group></shared><devices><entry name=\"localhost.localdomain\">\
                   <device-group><entry name=\"DG\"><profile-group><entry name=\"G-BELOW\">\
                   <spyware><member>AS-DNS</member></spyware></entry></profile-group>\
                   </entry></device-group></entry></devices></config>";
    let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
    let shared = file(&c, "ngfw-shared", "profile-groups");
    assert_eq!(named(shared, "G-LINKED")["dns_security"], json!(["AS-DNS"]));
    assert!(named(shared, "G-PLAIN").get("dns_security").is_none());
    assert_eq!(named(shared, "G-OWN")["dns_security"], json!(["DNS-X"]));
    assert_eq!(
        named(file(&c, "DG", "profile-groups"), "G-BELOW")["dns_security"],
        json!(["AS-DNS"])
    );
}

/// Kills the loss of the antivirus merge (`add_item`): an antivirus and
/// a WildFire analysis profile of one name become one WildFire and
/// antivirus profile with the fields of both, the element that comes
/// first in the XML winning a field both set.
#[test]
fn an_antivirus_and_a_wildfire_profile_of_one_name_become_one_profile() {
    let doc = "<config><shared><profiles>\
                   <virus><entry name=\"AV\"><description>from antivirus</description>\
                   <packet-capture>yes</packet-capture></entry></virus>\
                   <wildfire-analysis><entry name=\"AV\"><description>from wildfire\
                   </description><rules><entry name=\"r1\"><analysis>public-cloud</analysis>\
                   <direction>both</direction></entry></rules></entry></wildfire-analysis>\
                   </profiles></shared></config>";
    // The WildFire analysis profile wins a field both set, whatever
    // the order of the two elements.
    let swapped = doc
        .replace("<virus>", "<x-virus>")
        .replace("</virus>", "</x-virus>");
    let (head, tail) = swapped.split_once("<wildfire-analysis>").unwrap();
    let (wf, rest) = tail.split_once("</wildfire-analysis>").unwrap();
    let swapped = format!("{head}{rest}")
        .replace(
            "<profiles>",
            &format!("<profiles><wildfire-analysis>{wf}</wildfire-analysis>"),
        )
        .replace("<x-virus>", "<virus>")
        .replace("</x-virus>", "</virus>");
    let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
    let again = convert(&xml::parse(&swapped).unwrap(), &options()).unwrap();
    assert_eq!(c.files, again.files);
    assert_eq!(
        file(&c, "ngfw-shared", "wildfire-anti-virus-profiles"),
        [
            json!({"description": "from wildfire", "folder": "ngfw-shared", "name": "AV",
                    "packet_capture": true,
                    "rules": [{"analysis": "public-cloud", "direction": "both",
                               "name": "r1"}]})
        ]
    );
}

/// Kills the loss of the duplicate check of a settings element: a
/// second `timezone` is a value of an unexpected form, and the first
/// one is kept.
#[test]
fn a_settings_element_given_twice_is_counted_and_the_first_kept() {
    let template = "<entry name=\"T\"><config><devices>\
                        <entry name=\"localhost.localdomain\"><deviceconfig><system>\
                        <timezone>UTC</timezone><timezone>Europe/Berlin</timezone>\
                        </system></deviceconfig></entry></devices></config></entry>";
    let c = convert(&templated(&["T"], "", template, ""), &options()).unwrap();
    assert_eq!(
        file(&c, "DG", "general-settings")[0]["general"]["timezone"],
        json!("UTC")
    );
    assert_eq!(
        c.report.bad_values.get(&(
            "general-settings",
            "deviceconfig/system/timezone".to_string()
        )),
        Some(&1)
    );
}

/// Kills a settings object without its `folder`: one the shared folder
/// defines itself (not through a template) names that folder.
#[test]
fn a_settings_object_of_the_shared_folder_names_its_folder() {
    let doc = "<config><shared><ssl-decrypt><root-ca-exclude-list><member>CA-X</member>\
                   </root-ca-exclude-list></ssl-decrypt></shared></config>";
    let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
    assert_eq!(
        file(&c, "ngfw-shared", "ssl-decryption-settings"),
        [json!({"folder": "ngfw-shared",
                    "ssl_decrypt": {"root_ca_exclude_list": ["CA-X"]}})]
    );
}

/// Second review of item 76. A Panorama `ssl-decrypt` that holds only
/// exclusions has no decryption settings left once the exclusions are
/// objects of their own: no settings object is written for the folder
/// (an empty one would override the settings the folder inherits), and
/// an exclusion that is switched off is not converted, with a line.
#[test]
fn rev76b_ok_exclusions_alone_give_no_settings_object() {
    let doc = "<config><shared><ssl-decrypt><ssl-exclude-cert>\
                   <entry name='*.a.example'><exclude>yes</exclude></entry>\
                   <entry name='*.b.example'><exclude>no</exclude></entry>\
                   </ssl-exclude-cert></ssl-decrypt></shared></config>";
    let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
    assert_eq!(
        file(&c, "ngfw-shared", "decryption-exclusions"),
        [json!({"folder": "ngfw-shared", "name": "*.a.example"})]
    );
    let settings: Vec<_> = c
        .files
        .iter()
        .filter(|(_, collection, items)| {
            *collection == "ssl-decryption-settings" && !items.is_empty()
        })
        .collect();
    assert!(settings.is_empty(), "{settings:?}");
    let report = c.report.render(true);
    assert!(report.contains("*.b.example"), "{report}");
}

/// Kills the removal of each `TEMPLATE_REFS` entry item 25 added: a
/// zone or an interface that a rule of one of the new rulebases names
/// and that no template defines gets a `needed:` line.
#[test]
fn every_new_rulebase_lists_the_zones_and_interfaces_it_needs() {
    let plain = "<from><member>ZF</member></from><to><member>ZT</member></to>";
    let mut rules = String::new();
    for (base, element) in [
        ("pre-rulebase", "application-override"),
        ("post-rulebase", "application-override"),
        ("pre-rulebase", "authentication"),
        ("post-rulebase", "authentication"),
        ("pre-rulebase", "sdwan"),
        ("post-rulebase", "sdwan"),
        ("pre-rulebase", "network-packet-broker"),
        ("post-rulebase", "network-packet-broker"),
    ] {
        rules.push_str(&format!(
            "<{base}><{element}><rules><entry name=\"R\">{plain}</entry></rules>\
                 </{element}></{base}>"
        ));
    }
    for base in ["pre-rulebase", "post-rulebase"] {
        rules.push_str(&format!(
            "<{base}><dos><rules>\
                 <entry name=\"BY-ZONE\"><from><zone><member>ZF</member></zone></from>\
                 <to><zone><member>ZT</member></zone></to></entry>\
                 <entry name=\"BY-IF\"><from><interface><member>ethernet1/8</member>\
                 </interface></from><to><interface><member>ethernet1/9</member></interface>\
                 </to></entry></rules></dos></{base}>"
        ));
    }
    let doc = format!("<config><shared>{rules}</shared></config>");
    let c = convert(&xml::parse(&doc).unwrap(), &options()).unwrap();
    let names = |collection: &str, kind: &str| -> Vec<String> {
        let found = c
            .report
            .template_names
            .iter()
            .find(|((c, k), _)| *c == collection && *k == kind);
        found
            .map(|(_, n)| n.iter().cloned().collect())
            .unwrap_or_default()
    };
    for collection in [
        "app-override-rules",
        "app-override-rules-post",
        "authentication-rules",
        "authentication-rules-post",
        "sdwan-rules",
        "sdwan-rules-post",
        "network_packet_broker_rules",
        "network_packet_broker_rules-post",
        "dos-protection-rules",
        "dos-protection-rules-post",
    ] {
        assert_eq!(names(collection, "zones"), ["ZF", "ZT"], "{collection}");
    }
    for collection in ["dos-protection-rules", "dos-protection-rules-post"] {
        assert_eq!(
            names(collection, "interfaces"),
            ["ethernet1/8", "ethernet1/9"],
            "{collection}"
        );
    }
}

/// Kills reporting in a quiet walk: below an entry that another mapping
/// converts (an ethernet interface, for its subinterfaces), the fields
/// the entry's own shape reads are not reported again.
#[test]
fn fields_below_a_converted_entry_are_not_reported_as_not_converted() {
    let c = converted();
    let below: Vec<&String> = c
        .report
        .not_converted
        .iter()
        .filter(|l| l.contains("/*/"))
        .collect();
    assert!(below.is_empty(), "{below:#?}");
}

/// The config of `every_mapping_the_fixture_lacks_converts`: one entry
/// for each of the 29 mappings the fixture holds nothing for, with
/// invented values.
const LACKED: &str = "<config><shared/><devices><entry name=\"localhost.localdomain\">\
        <device-group><entry name=\"DG\"><reference-templates><member>T</member>\
        </reference-templates><profiles>\
        <sdwan-saas-quality><entry name=\"SAAS\"><monitor-mode><adaptive/></monitor-mode>\
        </entry></sdwan-saas-quality><sdwan-error-correction><entry name=\"FEC\">\
        <activation-threshold>2</activation-threshold></entry></sdwan-error-correction>\
        </profiles><post-rulebase><qos><rules><entry name=\"QP\"><action><class>4</class>\
        </action></entry></rules></qos></post-rulebase></entry></device-group>\
        <template><entry name=\"T\"><config><shared><log-settings>\
        <userid><match-list><entry name=\"M-UID\"><filter>All Logs</filter></entry>\
        </match-list></userid><hipmatch><match-list><entry name=\"M-HIP\">\
        <filter>All Logs</filter></entry></match-list></hipmatch><globalprotect><match-list>\
        <entry name=\"M-GP\"><filter>All Logs</filter></entry></match-list></globalprotect>\
        <iptag><match-list><entry name=\"M-IPT\"><filter>All Logs</filter></entry>\
        </match-list></iptag></log-settings><server-profile>\
        <tacplus><entry name=\"TAC\"><protocol>PAP</protocol><timeout>5</timeout></entry>\
        </tacplus><kerberos><entry name=\"KRB\"><server><entry name=\"k1\">\
        <host>kdc.example.com</host><port>88</port></entry></server></entry></kerberos>\
        <saml-idp><entry name=\"SAML\"><entity-id>https://idp.example.com</entity-id>\
        <max-clock-skew>60</max-clock-skew></entry></saml-idp><mfa-server-profile>\
        <entry name=\"MFA\"><mfa-cert-profile>CP</mfa-cert-profile></entry>\
        </mfa-server-profile></server-profile><scep><entry name=\"SCEP\"><scep-challenge>\
        <none/></scep-challenge></entry></scep><ocsp-responder><entry name=\"OCSP\">\
        <host-name>ocsp.example.com</host-name></entry></ocsp-responder></shared>\
        <devices><entry name=\"localhost.localdomain\"><network><interface>\
        <aggregate-ethernet><entry name=\"ae2\"><layer2><units><entry name=\"ae2.7\">\
        <tag>7</tag></entry></units></layer2></entry></aggregate-ethernet></interface>\
        <profiles><lldp-profile><entry name=\"LLDP\"><mode>transmit-receive</mode></entry>\
        </lldp-profile></profiles><routing-profile><bgp><address-family-profile>\
        <entry name=\"AF\"><ipv4><unicast><enable>yes</enable></unicast></ipv4></entry>\
        </address-family-profile><filtering-profile><entry name=\"FP\">\
        <description>filter</description></entry></filtering-profile>\
        <redistribution-profile><entry name=\"RP\"><ipv4><unicast><static>\
        <enable>yes</enable></static></unicast></ipv4></entry></redistribution-profile>\
        </bgp><ospf><auth-profile><entry name=\"OSPF-AUTH\">\
        <password>-AQ==inventedencryptedvalue</password></entry></auth-profile></ospf>\
        <filters><route-maps><bgp><entry name=\"RM\"><description>map</description></entry>\
        </bgp><redistribution><entry name=\"RMR\"><bgp><ospf><route-map><entry name=\"10\">\
        <action>permit</action></entry></route-map></ospf></bgp></entry></redistribution>\
        </route-maps><access-list><entry name=\"AL\"><description>acl</description></entry>\
        </access-list><community-list><entry name=\"CL\"><description>comm</description>\
        </entry></community-list><as-path-access-list><entry name=\"ASP\"><aspath-entry>\
        <entry name=\"5\"><action>deny</action><aspath-regex>^65000_</aspath-regex></entry>\
        </aspath-entry></entry></as-path-access-list></filters></routing-profile></network>\
        <deviceconfig><system><authentication-profile>AUTH</authentication-profile><route>\
        <service><entry name=\"dns\"><source><interface>ethernet1/1</interface></source>\
        </entry></service></route></system><setting><jumbo-frame><mtu>9192</mtu>\
        </jumbo-frame><application><bypass-exceed-queue>yes</bypass-exceed-queue>\
        </application></setting><plugins><vm_series><azure-advanced-metrics>\
        <enable>yes</enable><instrumentation-key>-AQ==inventedencryptedvalue\
        </instrumentation-key></azure-advanced-metrics></vm_series></plugins></deviceconfig>\
        </entry></devices></config></entry></template></entry></devices></config>";

/// Test review of item 25: 29 mappings had no element in the fixture,
/// so removing any of them failed no test. Each converts here, with
/// nothing reported.
#[test]
fn every_mapping_the_fixture_lacks_converts() {
    let c = convert(&xml::parse(LACKED).unwrap(), &options()).unwrap();
    let hidden = snapshot::SECRET_PLACEHOLDER;
    for (collection, item) in [
        (
            "globalprotect-match-list",
            json!({"filter": "All Logs", "name": "M-GP"}),
        ),
        (
            "hipmatch-match-list",
            json!({"filter": "All Logs", "name": "M-HIP"}),
        ),
        (
            "iptag-match-list",
            json!({"filter": "All Logs", "name": "M-IPT"}),
        ),
        (
            "userid-match-list",
            json!({"filter": "All Logs", "name": "M-UID"}),
        ),
        (
            "ocsp-responders",
            json!({"host_name": "ocsp.example.com", "name": "OCSP"}),
        ),
        (
            "scep-profiles",
            json!({"name": "SCEP", "scep_challenge": {"none": {}}}),
        ),
        (
            "kerberos-server-profiles",
            json!({"name": "KRB", "server": [{"host": "kdc.example.com", "name": "k1",
                                                  "port": 88}]}),
        ),
        (
            "saml-server-profiles",
            json!({"entity_id": "https://idp.example.com", "max_clock_skew": 60,
                       "name": "SAML"}),
        ),
        (
            "tacacs-server-profiles",
            json!({"name": "TAC", "protocol": "PAP", "timeout": 5}),
        ),
        (
            "mfa-servers",
            json!({"mfa_cert_profile": "CP", "name": "MFA"}),
        ),
        (
            "lldp-profiles",
            json!({"mode": "transmit-receive", "name": "LLDP"}),
        ),
        (
            "layer2-subinterfaces",
            json!({"name": "$ae2.7", "parent_interface": "$ae2", "vlan_tag": "7"}),
        ),
        (
            "bgp-address-family-profiles",
            json!({"ipv4": {"unicast": {"enable": true}}, "name": "AF"}),
        ),
        (
            "bgp-filtering-profiles",
            json!({"description": "filter", "name": "FP"}),
        ),
        (
            "bgp-redistribution-profiles",
            json!({"ipv4": {"unicast": {"static": {"enable": true}}}, "name": "RP"}),
        ),
        (
            "ospf-auth-profiles",
            json!({"name": "OSPF-AUTH", "password": hidden}),
        ),
        (
            "bgp-route-maps",
            json!({"description": "map", "name": "RM"}),
        ),
        (
            "bgp-route-map-redistributions",
            json!({"bgp": {"ospf": {"route_map": [{"action": "permit", "name": 10}]}},
                       "name": "RMR"}),
        ),
        (
            "route-access-lists",
            json!({"description": "acl", "name": "AL"}),
        ),
        (
            "route-community-lists",
            json!({"description": "comm", "name": "CL"}),
        ),
        (
            "route-path-access-lists",
            json!({"aspath_entry": [{"action": "deny", "aspath_regex": "^65000_",
                                         "name": 5}], "name": "ASP"}),
        ),
        (
            "sdwan-saas-quality-profiles",
            json!({"monitor_mode": {"adaptive": {}}, "name": "SAAS"}),
        ),
        (
            "sdwan-error-correction-profiles",
            json!({"activation_threshold": 2, "name": "FEC"}),
        ),
        (
            "qos-policy-rules-post",
            json!({"action": {"class": "4"}, "name": "QP"}),
        ),
        (
            "authentication-settings",
            json!({"authentication": {"authentication_profile": "AUTH"}}),
        ),
        (
            "autoscale",
            json!({"azure_advanced_metrics": {"enable": true, "instrumentation_key": hidden}}),
        ),
        (
            "content-id-settings",
            json!({"content_id": {"application": {"bypass_exceed_queue": true}}}),
        ),
        (
            "service-route",
            json!({"route": {"service": [{"name": "dns",
                                              "source": {"interface": "ethernet1/1"}}]}}),
        ),
        (
            "session-settings",
            json!({"session_settings": {"jumbo_frame": {"mtu": 9192}}}),
        ),
    ] {
        let mut want = item;
        if let Value::Object(m) = &mut want {
            m.insert("folder".into(), "DG".into());
        }
        assert_eq!(file(&c, "DG", collection), [want], "{collection}");
    }
    assert!(
        c.report.not_converted.is_empty(),
        "{:#?}",
        c.report.not_converted
    );
    assert!(c.report.left_out.is_empty(), "{:#?}", c.report.left_out);
    assert!(c.report.bad_values.is_empty(), "{:#?}", c.report.bad_values);
}

// Security review of item 25.

fn paths(fields: &[Field], prefix: &str, out: &mut Vec<(String, String, bool)>) {
    for f in fields {
        let p = if prefix.is_empty() {
            f.key.clone()
        } else {
            format!("{prefix}.{}", f.key)
        };
        match &f.ty {
            Ty::Object(sub) | Ty::Entries(sub, _) => paths(sub, &p, out),
            Ty::Secret => out.push((p, f.key.clone(), true)),
            _ => out.push((p, f.key.clone(), false)),
        }
    }
}

fn value_at(path: &str) -> Value {
    let mut v = Value::from("x");
    for part in path.split('.').rev() {
        let mut m = json::Map::new();
        m.insert(part.to_string(), v);
        v = Value::Object(m);
    }
    v
}

#[test]
fn every_secret_like_field_is_a_registry_secret() {
    let re = |k: &str| {
        let k = k.to_ascii_lowercase();
        [
            "secret",
            "password",
            "passwd",
            "passphrase",
            "psk",
            "token",
            "keytab",
        ]
        .iter()
        .any(|w| k.contains(w))
            || k == "key"
            || k.ends_with("_key")
            || k == "fixed"
    };
    let mut problems = Vec::new();
    for m in MAPPINGS {
        let (_, c) = client::collection_named(m.collection).unwrap();
        let mut out = Vec::new();
        let prefix = match m.kind {
            Kind::Single(into) => into.to_string(),
            Kind::Entries => String::new(),
        };
        paths(&parse_fields(m.shape), &prefix, &mut out);
        for (p, key, secret) in out {
            let covered = snapshot::has_secret_field(&value_at(&p), c.secret.paths);
            // A certificate's public key and an LDAP password's expiry
            // days are no secrets.
            let allowed = matches!(
                (m.collection, p.as_str()),
                ("certificates", "public_key")
                    | ("authentication-profiles", "method.ldap.passwd_exp_days")
            );
            if (secret || re(&key)) && !covered && !allowed {
                problems.push(format!("{} {p} p={secret}", m.collection));
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// Item 29: `shared` goes to the root folder, the top device groups go
/// below All Firewalls, and ethernet interfaces get variable names.
mod item_29 {
    use super::*;

    fn definitions(c: &Converted) -> Vec<(String, String)> {
        file(c, "tenant/setup", "folders")
            .iter()
            .map(|d| {
                let text = |key: &str| d[key].as_str().unwrap().to_string();
                (text("name"), text("parent"))
            })
            .collect()
    }

    /// Seen live on 2026-12-15: a variable that two stacks of one
    /// device group define differently was left out, and the router
    /// that named it was refused. The folder keeps the first stack's
    /// value, with a line and a warning.
    #[test]
    fn a_variable_two_stacks_define_differently_keeps_the_first_value() {
        let stack = |name: &str, value: &str| {
            format!(
                "<entry name='{name}'><variable><entry name='$GW'><type><ip-netmask>{value}\
                     </ip-netmask></type></entry></variable></entry>"
            )
        };
        let root = xml::parse(&format!(
            "<config><shared/><devices><entry name='localhost.localdomain'><template-stack>\
                 {}{}</template-stack><device-group><entry name='DG-A'><reference-templates>\
                 <member>S1</member><member>S2</member></reference-templates></entry>\
                 </device-group></entry></devices></config>",
            stack("S1", "192.0.2.1"),
            stack("S2", "192.0.2.2")
        ))
        .unwrap();
        let c = convert(&root, &options()).unwrap();
        let vars = file(&c, "DG-A", "variables");
        assert_eq!(vars.len(), 1, "{vars:?}");
        assert_eq!(vars[0]["name"], "$GW");
        assert_eq!(vars[0]["value"], "192.0.2.1");
        let lines = &c.report.not_converted;
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.contains("variable `$GW`"))
                .count(),
            1,
            "{lines:?}"
        );
        assert_eq!(c.report.warnings.len(), 1, "{:?}", c.report.warnings);
        assert!(c.report.warnings[0].starts_with("1 variable(s) of folder `DG-A`"));
    }

    /// Seen live on 2026-12-15: a profile group that names a PAN-OS
    /// predefined profile is refused, so the member becomes the SCM
    /// predefined profile, unless the config converts one of that name.
    #[test]
    fn a_group_that_names_a_panos_predefined_profile_names_best_practice() {
        let config = |own: &str| {
            xml::parse(&format!(
                "<config><shared><profiles>{own}</profiles><profile-group>\
                     <entry name='G'><url-filtering><member>default</member></url-filtering>\
                     <spyware><member>strict</member></spyware>\
                     <vulnerability><member>Mine</member></vulnerability>\
                     <file-blocking><member>basic file blocking</member></file-blocking>\
                     </entry></profile-group></shared></config>"
            ))
            .unwrap()
        };
        let c = convert(&config(""), &options()).unwrap();
        let group = file(&c, "ngfw-shared", "profile-groups")[0].clone();
        assert_eq!(group["url_filtering"], json!(["best-practice"]));
        assert_eq!(group["spyware"], json!(["best-practice"]));
        assert_eq!(group["dns_security"], json!(["best-practice"]));
        assert_eq!(group["file_blocking"], json!(["best-practice"]));
        assert_eq!(group["vulnerability"], json!(["Mine"]));
        let lines = &c.report.not_converted;
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.contains("predefined profile"))
                .count(),
            3
        );
        assert!(
            lines.iter().all(|l| !l.contains("gives no converted DNS")),
            "{lines:?}"
        );
        let notes: Vec<&String> = c
            .report
            .notes
            .iter()
            .filter(|n| n.starts_with("3 profile"))
            .collect();
        assert_eq!(
            notes,
            [
                "3 profile group member(s) named a predefined PAN-OS profile (`default`, \
                     `strict`, a predefined file blocking profile), which SCM does not have; \
                     each names the SCM predefined profile `best-practice` now, which can block \
                     more than the PAN-OS profile did (--verbose lists them)"
            ]
        );
        assert!(
            lines.iter().any(|l| l
                == "profile-groups `G` of folder `ngfw-shared`: `spyware` named the PAN-OS \
                        predefined profile `strict`, which SCM does not have; it names the SCM \
                        predefined profile `best-practice` now"),
            "{lines:?}"
        );
        let all = c.report.notes.iter().chain(lines);
        assert!(
            all.clone().all(|l| !l.contains("  ")),
            "{:?}",
            all.collect::<Vec<_>>()
        );

        // A profile of that name that the config defines is kept.
        let own = "<url-filtering><entry name='default'><alert><member>games</member>\
                       </alert></entry></url-filtering>";
        let c = convert(&config(own), &options()).unwrap();
        let group = file(&c, "ngfw-shared", "profile-groups")[0].clone();
        assert_eq!(group["url_filtering"], json!(["default"]));
        assert_eq!(group["spyware"], json!(["best-practice"]));
    }

    /// Seen live on 2026-12-15: a DNS security profile that sinkholes
    /// needs both sinkhole addresses, in the values SCM takes.
    #[test]
    fn a_sinkholing_dns_profile_gets_the_sinkhole_scm_takes() {
        let profile = |sinkhole: &str| {
            let root = xml::parse(&format!(
                "<config><shared><profiles><spyware><entry name='AS'><botnet-domains>\
                     {sinkhole}<lists><entry name='default-paloalto-dns'><action><sinkhole/>\
                     </action></entry></lists></botnet-domains></entry></spyware></profiles>\
                     </shared></config>"
            ))
            .unwrap();
            let c = convert(&root, &options()).unwrap();
            let dns = file(&c, "ngfw-shared", "dns-security-profiles")[0].clone();
            (
                dns["botnet_domains"]["sinkhole"].clone(),
                c.report.not_converted,
            )
        };
        let default = json!({"ipv4_address": "pan-sinkhole-default-ip", "ipv6_address": "::1"});
        let (sinkhole, lines) = profile("");
        assert_eq!(sinkhole, default);
        assert!(lines.iter().all(|l| !l.contains("sinkhole")), "{lines:?}");
        let (sinkhole, lines) = profile(
            "<sinkhole><ipv4-address>sinkhole.paloaltonetworks.com</ipv4-address>\
                 <ipv6-address>2600:5200::1</ipv6-address></sinkhole>",
        );
        assert_eq!(sinkhole, default);
        assert!(lines.iter().all(|l| !l.contains("sinkhole")), "{lines:?}");
        let (sinkhole, _) = profile("<sinkhole><ipv4-address>127.0.0.1</ipv4-address></sinkhole>");
        assert_eq!(sinkhole["ipv4_address"], "127.0.0.1");
        assert_eq!(sinkhole["ipv6_address"], "::1");
        let (sinkhole, lines) = profile(
            "<sinkhole><ipv4-address>192.0.2.9</ipv4-address>\
                 <ipv6-address>2001:db8::9</ipv6-address></sinkhole>",
        );
        assert_eq!(sinkhole, default);
        assert_eq!(lines.iter().filter(|l| l.contains("192.0.2.9")).count(), 1);
        assert_eq!(
            lines.iter().filter(|l| l.contains("2001:db8::9")).count(),
            1
        );
    }

    /// Seen live on 2026-12-15: the default action of a profile rule is
    /// a rule without `action`; an empty `action` is refused.
    #[test]
    fn a_rule_with_the_default_action_has_no_action_key() {
        let c = converted();
        let mut rules = 0;
        let mut without = 0;
        for name in DEFAULT_ACTION_PROFILES {
            for (_, collection, items) in &c.files {
                if collection != name {
                    continue;
                }
                for rule in items.iter().filter_map(|p| p["rules"].as_array()).flatten() {
                    rules += 1;
                    match rule.get("action") {
                        None => without += 1,
                        Some(a) => assert!(
                            a.as_object().is_some_and(|a| !a.is_empty()),
                            "{name}: {rule:?}"
                        ),
                    }
                }
            }
        }
        assert!(
            rules > 0 && without > 0,
            "{rules} rules, {without} without an action"
        );
    }

    /// Seen live on 2026-12-15: an import reads every collection the
    /// manifest lists for every folder, and the application catalog is
    /// twelve slow pages per folder. A conversion holds an on-request
    /// collection only when it converted an object of it.
    #[test]
    fn a_catalog_collection_is_held_only_when_it_has_an_object() {
        let on_request = ["applications", "vulnerability-protection-signatures"];
        let empty = convert(&chain(&["DG-A"]), &options()).unwrap();
        for name in on_request {
            assert!(
                !empty.manifest.collections.iter().any(|c| c == name),
                "{name}"
            );
            assert!(empty.files.iter().all(|(_, c, _)| *c != name), "{name}");
        }
        assert!(empty.manifest.collections.iter().any(|c| c == "addresses"));
        // The fixture has a custom application and a custom signature.
        let full = converted();
        for name in on_request {
            assert!(
                full.manifest.collections.iter().any(|c| c == name),
                "{name}"
            );
        }
    }

    /// A chain of device groups, each below the one before it.
    fn chain(names: &[&str]) -> Element {
        let groups: String = names
            .iter()
            .map(|n| format!("<entry name='{n}'/>"))
            .collect();
        let parents: String = names
            .windows(2)
            .map(|w| {
                format!(
                    "<entry name='{}'><parent-dg>{}</parent-dg></entry>",
                    w[1], w[0]
                )
            })
            .collect();
        xml::parse(&format!(
            "<config><shared/><devices><entry name='localhost.localdomain'>\
                 <device-group>{groups}</device-group></entry></devices><readonly><devices>\
                 <entry name='localhost.localdomain'><device-group>{parents}</device-group>\
                 </entry></devices></readonly></config>"
        ))
        .unwrap()
    }

    fn failure(root: &Element, opts: Options) -> String {
        match convert(root, &opts) {
            Ok(_) => panic!("the conversion must fail"),
            Err(e) => format!("{e:#}"),
        }
    }

    /// Without a folder flag `shared` is the root folder `All`, a top
    /// device group is defined below `ngfw-shared`, a child group below
    /// its parent group, and neither `All` nor `ngfw-shared` is defined
    /// or held.
    #[test]
    fn shared_goes_to_the_root_and_the_device_groups_below_all_firewalls() {
        assert_eq!(DEFAULT_SHARED_FOLDER, "All");
        assert_eq!(DEFAULT_DEVICE_GROUP_PARENT, "ngfw-shared");
        let c = convert(&fixture(), &defaults()).unwrap();
        let names: Vec<&str> = c.manifest.folders.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["All", "DG-BRANCH", "DG-STORE"]);
        assert_eq!(c.manifest.filter, ["All", "DG-BRANCH", "DG-STORE"]);
        assert_eq!(
            definitions(&c),
            [
                ("DG-BRANCH".to_string(), "ngfw-shared".to_string()),
                ("DG-STORE".to_string(), "DG-BRANCH".to_string()),
            ]
        );
        let shared = named(file(&c, "All", "addresses"), "WILDCARD-DOC");
        assert_eq!(shared["folder"], json!("All"));
        assert!(c.files.iter().all(|(dir, _, _)| dir != "ngfw-shared"));
        for (_, _, items) in &c.files {
            for item in items {
                assert_ne!(item["folder"], json!("ngfw-shared"), "{item}");
            }
        }
        assert_eq!(
            c.report.folders[0],
            ("All".to_string(), "shared".to_string())
        );
    }

    /// A device-group folder lists what the shared folder defines, as a
    /// tenant listing of a folder below `All` does, although the folder
    /// between them is no part of the conversion: copies with the
    /// shared folder's name, and the shared pre rules first.
    #[test]
    fn a_device_group_folder_sees_the_root_across_the_folder_between() {
        let c = convert(&fixture(), &defaults()).unwrap();
        let old = converted();
        for (dir, collection) in [
            ("DG-STORE", "addresses"),
            ("DG-STORE", "security-rules"),
            ("DG-BRANCH", "security-rules"),
            ("DG-BRANCH", "tags"),
            ("DG-BRANCH", "variables"),
        ] {
            let keys = |c: &Converted| -> Vec<(String, String)> {
                file(c, dir, collection)
                    .iter()
                    .map(|v| {
                        let folder = v["folder"].as_str().unwrap();
                        let folder = folder.replace("ngfw-shared", "All");
                        (v["name"].as_str().unwrap().to_string(), folder)
                    })
                    .collect()
            };
            assert!(!keys(&c).is_empty(), "{dir}/{collection}");
            assert_eq!(keys(&c), keys(&old), "{dir}/{collection}");
        }
        let addresses = file(&c, "DG-STORE", "addresses");
        assert_eq!(named(addresses, "FQDN-EXAMPLE")["folder"], json!("All"));
        let rules = file(&c, "DG-STORE", "security-rules");
        let order: Vec<&str> = rules.iter().map(|r| r["name"].as_str().unwrap()).collect();
        assert_eq!(order, ["DENY-BAD", "ALLOW-WEB", "ALLOW-DNS", "STORE-WEB"]);
        assert_eq!(rules[0]["folder"], json!("All"));
        assert!(file(&c, "DG-BRANCH", "security-rules-post").is_empty());
        // What the report counts, needs, and leaves out is the same in
        // both trees: the shared folder is above the device groups.
        assert_eq!(c.report.template_names, old.report.template_names);
        assert_eq!(c.report.not_converted, old.report.not_converted);
        assert_eq!(c.report.placed, old.report.placed);
        let counts = |c: &Converted, shared: &str| -> Vec<usize> {
            let shared = shared.to_string();
            let of = |f: &str| match f {
                "shared" => shared.clone(),
                other => other.to_string(),
            };
            ["shared", "DG-BRANCH", "DG-STORE"]
                .iter()
                .flat_map(|f| {
                    ["addresses", "variables", "zones", "security-rules"]
                        .map(|n| c.report.counts[&(of(f), n)])
                })
                .collect()
        };
        assert_eq!(counts(&c, "All"), counts(&old, "ngfw-shared"));
    }

    /// The folder the top device groups go below: the flag, or
    /// `ngfw-shared` when `shared` is the root, or the shared folder.
    #[test]
    fn the_device_group_parent_follows_the_flags() {
        let with = |shared: &str, parent: Option<&str>, group: Option<&str>| Options {
            shared_folder: shared.to_string(),
            shared_parent: parent.map(str::to_string),
            device_group_parent: group.map(str::to_string),
            ..Options::default()
        };
        let top = |opts: &Options| -> Vec<(String, String)> {
            definitions(&convert(&fixture(), opts).unwrap())
        };
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        let store = pair("DG-STORE", "DG-BRANCH");
        assert_eq!(
            top(&with("All", None, None)),
            [pair("DG-BRANCH", "ngfw-shared"), store.clone()]
        );
        assert_eq!(
            top(&with("All", None, Some("Branch Firewalls"))),
            [pair("DG-BRANCH", "Branch Firewalls"), store.clone()]
        );
        // A shared folder of its own keeps the device groups below it,
        // and with a parent the snapshot defines one tree.
        assert_eq!(
            top(&with("ngfw-shared", None, None)),
            [pair("DG-BRANCH", "ngfw-shared"), store.clone()]
        );
        assert_eq!(
            top(&with("Panorama", Some("ngfw-shared"), None)),
            [
                pair("DG-BRANCH", "Panorama"),
                store.clone(),
                pair("Panorama", "ngfw-shared")
            ]
        );
        let apart = with("Panorama", Some("ngfw-shared"), Some("Sites"));
        assert_eq!(
            top(&apart),
            [
                pair("DG-BRANCH", "Sites"),
                store.clone(),
                pair("Panorama", "ngfw-shared")
            ]
        );
        // The files are the same wherever the groups are defined.
        let c = convert(&fixture(), &apart).unwrap();
        let rules = file(&c, "DG-BRANCH", "security-rules");
        assert_eq!(rules[0]["folder"], json!("Panorama"));
        assert_eq!(
            c.report.notes,
            [
                "the device groups are placed below `Sites`, which in the tenant must be \
                  `Panorama` or a folder below it; otherwise their folders do not see the \
                  shared objects"
            ]
        );
        assert!(convert(&fixture(), &with("Panorama", None, None))
            .unwrap()
            .report
            .notes
            .is_empty());
        assert_eq!(with("X", None, None).group_parent(), "X");
        assert_eq!(with("All", None, None).group_parent(), "ngfw-shared");
        assert_eq!(with("All", None, Some("Y")).group_parent(), "Y");
    }

    #[test]
    fn folder_flags_that_cannot_work_are_refused() {
        let with = |shared: &str, parent: Option<&str>, group: Option<&str>| Options {
            shared_folder: shared.to_string(),
            shared_parent: parent.map(str::to_string),
            device_group_parent: group.map(str::to_string),
            ..Options::default()
        };
        let root = fixture();
        let e = failure(&root, with("All", Some("ngfw-shared"), None));
        assert!(
            e.contains(
                "--shared-parent cannot be used when the shared folder is `All`: that is \
                     the root of the tenant's folders and has no parent"
            ),
            "{e}"
        );
        let e = failure(&root, with("All", None, Some("no/slash")));
        assert!(
            e.contains("--device-group-parent `no/slash` does not match the SCM pattern"),
            "{e}"
        );
        let e = failure(&root, with("All", None, Some(&"x".repeat(65))));
        assert!(e.contains("longer than 64 characters"), "{e}");
        let e = failure(&root, with("All", None, Some("DG-STORE")));
        assert!(
            e.contains(
                "device group DG-STORE would become the folder `DG-STORE`, which is the \
                     folder the device groups go below"
            ),
            "{e}"
        );
        let named_like_parent = Options {
            device_groups: vec![("DG-BRANCH".to_string(), "ngfw-shared".to_string())],
            ..defaults()
        };
        let e = failure(&root, named_like_parent);
        assert!(e.contains("would form a loop"), "{e}");
        let e = failure(&root, with("Panorama", Some("Sites"), Some("Sites")));
        assert!(
            e.contains(
                "--shared-parent and --device-group-parent both name `Sites`, which would \
                     put the device groups next to the shared folder"
            ),
            "{e}"
        );
        // The checks of the shared parent still hold for another folder.
        let e = failure(&root, with("Panorama", Some("Panorama"), None));
        assert!(e.contains("is the shared folder itself"), "{e}");
    }

    /// Shared rules in the root also apply to Prisma Access, which the
    /// default output says once; without shared rules, and with another
    /// shared folder, it does not.
    #[test]
    fn shared_rules_in_the_root_get_one_line_about_prisma_access() {
        let c = convert(&fixture(), &defaults()).unwrap();
        let line = "note: the 2 rule(s) of Panorama's shared rulebases are in the folder `All` \
                        (Global), where they also apply to Prisma Access, which a Panorama for \
                        firewalls never covered; `--shared-folder ngfw-shared` keeps them on \
                        firewalls only\n";
        for verbose in [false, true] {
            let text = c.report.render(verbose);
            assert_eq!(text.matches(line).count(), 1, "{text}");
            assert_eq!(text.matches("Prisma Access").count(), 1, "{text}");
        }
        let own: usize = ["security-rules", "security-rules-post"]
            .iter()
            .map(|n| c.report.counts[&("All".to_string(), *n)])
            .sum();
        assert!(own >= 2, "the fixture has shared pre and post rules");
        let old = converted().report.render(false);
        assert!(!old.contains("Prisma Access"), "{old}");
        let none = convert(&chain(&["A", "B"]), &defaults()).unwrap();
        assert!(none.report.notes.is_empty(), "{:?}", none.report.notes);
    }

    /// SCM was seen to refuse a fifth folder level below All Firewalls.
    /// Four levels of device groups fit there by default; a deeper place
    /// gets a warning in the default output and still converts.
    #[test]
    fn a_folder_below_the_fourth_level_gets_a_warning() {
        let four = chain(&["L1", "L2", "L3", "L4"]);
        let fits = convert(&four, &defaults()).unwrap();
        assert!(
            fits.report.warnings.is_empty(),
            "{:?}",
            fits.report.warnings
        );
        // Below another folder the groups start one level down at least.
        let below = Options {
            device_group_parent: Some("Sites".to_string()),
            ..defaults()
        };
        let c = convert(&four, &below).unwrap();
        assert_eq!(
            c.report.warnings,
            [
                "folder `L4` is at level 5 below `ngfw-shared` (All Firewalls) (counting \
                  `Sites` as level 1, which is the least it can be below All Firewalls), and \
                  SCM was seen to refuse a fifth folder level there, so an import may fail to \
                  create it; give the device groups a flatter place with --map-device-group or \
                  --device-group-parent"
            ]
        );
        assert!(c
            .report
            .render(false)
            .contains("warning: folder `L4` is at level 5"));
        assert_eq!(definitions(&c).len(), 4, "the conversion goes on");
        // A shared folder that the snapshot defines below All Firewalls
        // is level 1, and below any other folder level 2 at least.
        let tree = |parent: &str| Options {
            shared_folder: "Panorama".to_string(),
            shared_parent: Some(parent.to_string()),
            ..Options::default()
        };
        let three = chain(&["L1", "L2", "L3"]);
        assert!(convert(&three, &tree("ngfw-shared"))
            .unwrap()
            .report
            .warnings
            .is_empty());
        let deep = convert(&three, &tree("context-collectors")).unwrap();
        assert_eq!(deep.report.warnings.len(), 1);
        assert!(
            deep.report.warnings[0].starts_with(
                "folder `L3` is at level 5 below `ngfw-shared` (All Firewalls) (counting \
                     `Panorama` as level 2"
            ),
            "{:?}",
            deep.report.warnings
        );
        assert_eq!(
            convert(&four, &tree("ngfw-shared"))
                .unwrap()
                .report
                .warnings
                .len(),
            1
        );
    }

    /// A converted import into the root only creates: an object `All`
    /// already holds under a converted name with other content gets the
    /// note and no write, nothing the tenant had is changed or deleted,
    /// in `All` or in a Prisma Access folder next to the firewalls, and
    /// the device-group folders are created below `ngfw-shared`.
    #[test]
    fn an_import_into_the_root_only_creates() {
        let base = Scratch::new("convert-into-root");
        let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All"), ("Mobile Users", "All")]);
        sim.seed(
            "addresses",
            Home::folder("All"),
            &json!({"name": "WILDCARD-DOC", "ip_netmask": "203.0.113.7/32",
                        "description": "set in the tenant"}),
        );
        sim.seed(
            "addresses",
            Home::folder("All"),
            &json!({"name": "LIVE-ONLY", "ip_netmask": "192.0.2.200"}),
        );
        sim.seed(
            "security-rules",
            Home::folder("All"),
            &json!({"name": "LIVE-RULE", "action": "allow", "from": ["any"], "to": ["any"],
                        "source": ["any"], "destination": ["any"], "application": ["any"],
                        "category": ["any"], "service": ["any"], "source_user": ["any"]}),
        );
        sim.seed(
            "addresses",
            Home::folder("Mobile Users"),
            &json!({"name": "MOBILE-ONLY", "ip_netmask": "192.0.2.201"}),
        );
        sim.seed(
            "tags",
            Home::folder("ngfw-shared"),
            &json!({"name": "FIREWALLS-ONLY"}),
        );
        let before = sim.objects();
        let dir = written(&base, &defaults());
        let plan = import_into(&sim, &dir, Mode::DryRun);
        assert!(!plan.contains("update "), "{plan}");
        assert!(!plan.contains("\ndelete "), "{plan}");
        assert!(
            !plan.contains("\nmove   All/security-rules/LIVE-RULE"),
            "{plan}"
        );
        let notes: Vec<&str> = plan
            .lines()
            .filter(|l| l.starts_with("? ") && l.contains("WILDCARD-DOC"))
            .collect();
        assert_eq!(notes.len(), 1, "{plan}");
        assert!(
            notes[0].starts_with(
                "? All/addresses/WILDCARD-DOC: the tenant has this object with other \
                     content than"
            ),
            "{plan}"
        );
        assert!(
            plan.contains("create tenant setup/folders/DG-BRANCH\n")
                && plan.contains("  +parent: ngfw-shared\n"),
            "{plan}"
        );
        for folder in ["All", "ngfw-shared"] {
            let line = format!("tenant setup/folders/{folder}\n");
            assert!(!plan.contains(&line), "{folder} is never defined: {plan}");
        }
        assert!(
            plan.contains("create All/addresses/FQDN-EXAMPLE\n"),
            "{plan}"
        );

        let out = import_into(&sim, &dir, Mode::Apply(Consent::Yes));
        assert!(out.contains("applied all"), "{out}");
        for w in sim.written() {
            assert!(
                !matches!(
                    w.method,
                    crate::http::Method::Put | crate::http::Method::Delete
                ),
                "{} {}",
                w.method.as_str(),
                w.url
            );
        }
        let after = sim.objects();
        for old in &before {
            let kept = after.iter().find(|o| o.id == old.id);
            assert_eq!(kept.map(|o| &o.value), Some(&old.value), "{old:?}");
        }
        assert!(after.len() > before.len() + 50);
        // A second run finds nothing left to create but what waits for
        // the private key of the fixture's CA, which the conversion could
        // not read: the first run holds those two back, in a new folder
        // as in one the tenant has, and the model does not say that the
        // certificate it now holds has no key.
        let again = import_into(&sim, &dir, Mode::DryRun);
        let left: Vec<&str> = again.lines().filter(|l| l.starts_with("create ")).collect();
        assert_eq!(
            left,
            [
                "create DG-BRANCH/tls-service-profiles/TLS-MGMT",
                "create DG-BRANCH/ssl-decryption-settings/settings",
            ],
            "{again}"
        );
    }

    /// An ethernet or aggregate interface is a variable in an SCM
    /// folder: `$` and its PAN-OS name with `_` where the name has a
    /// character a variable name cannot hold, and the PAN-OS name as
    /// `default_value`. A subinterface follows its parent, and every
    /// value that names one of them follows too.
    #[test]
    fn ethernet_and_aggregate_interfaces_get_variable_names() {
        assert_eq!(variable_name("ethernet1/1"), "$ethernet1_1");
        assert_eq!(variable_name("ae1"), "$ae1");
        assert_eq!(variable_name("loopback.1"), "$loopback.1");
        assert_eq!(variable_name("a b-c_d.e"), "$a b-c_d.e");
        assert_eq!(variable_name("x:y/z é"), "$x_y_z _");
        let c = convert(&fixture(), &defaults()).unwrap();
        let f =
            |collection: &str, name: &str| named(file(&c, "DG-BRANCH", collection), name).clone();
        let one = f("ethernet-interfaces", "$ethernet1_1");
        assert_eq!(one["default_value"], json!("ethernet1/1"));
        assert!(one.get("slot").is_none());
        assert_eq!(
            f("ethernet-interfaces", "$ethernet1_4")["aggregate_group"],
            json!("$ae1")
        );
        assert_eq!(
            f("aggregate-interfaces", "$ae1")["default_value"],
            json!("ae1")
        );
        let sub = f("layer3-subinterfaces", "$ethernet1_2.10");
        assert_eq!(sub["parent_interface"], json!("$ethernet1_2"));
        assert!(sub.get("default_value").is_none());
        assert_eq!(
            f("layer2-subinterfaces", "$ethernet1_3.20")["parent_interface"],
            json!("$ethernet1_3")
        );
        assert_eq!(
            f("zones", "TRUST")["network"]["layer3"],
            json!(["$ethernet1_2.10", "$vlan.30"])
        );
        assert_eq!(
            f("virtual-routers", "default")["interface"],
            json!(["$ethernet1_1", "$tunnel.1"])
        );
        assert_eq!(
            f("dhcp-interfaces", "$ethernet1_2.10")["name"],
            json!("$ethernet1_2.10")
        );
        let nat = file(&c, "DG-BRANCH", "nat-rules");
        assert_eq!(
            nat[0]["source_translation"]["dynamic_ip_and_port"]["interface_address"]["interface"],
            json!("$ethernet1_1")
        );
        // No PAN-OS name of an interface is left as a name or a
        // reference in a folder that sees the interface; it stays as a
        // `default_value`, and in comments.
        for (dir, collection, items) in &c.files {
            if !collection.ends_with("interfaces") {
                continue;
            }
            for item in items.iter().filter(|i| i["folder"] != json!("All")) {
                let name = item["name"].as_str().unwrap_or("$");
                assert!(name.starts_with('$'), "{dir}/{collection}: {name}");
            }
        }
        // The rules of a folder that sees the interfaces need none of
        // them from the tenant.
        let needed: Vec<&String> = c
            .report
            .template_names
            .iter()
            .filter(|((_, kind), _)| *kind == "interfaces")
            .flat_map(|(_, names)| names.iter())
            .collect();
        assert!(
            needed.iter().all(|n| !n.starts_with("$ethernet")),
            "{needed:?}"
        );
    }

    /// Two interfaces whose PAN-OS names give one variable name are
    /// kept apart, with a line, and each reference follows its own.
    #[test]
    fn two_interfaces_never_get_one_variable_name() {
        let ethernet = "<network><interface><ethernet>\
                <entry name='ethernet1/1'><comment>a</comment></entry>\
                <entry name='ethernet1_1'><comment>b</comment></entry>\
                </ethernet></interface><virtual-router><entry name='vr'><interface>\
                <member>ethernet1_1</member><member>ethernet1/1</member></interface></entry>\
                </virtual-router></network>";
        let doc = format!(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'><reference-templates><member>T</member></reference-templates>\
                 </entry></device-group><template><entry name='T'><config><devices>\
                 <entry name='localhost.localdomain'>{ethernet}</entry></devices></config>\
                 </entry></template></entry></devices></config>"
        );
        let c = convert(&xml::parse(&doc).unwrap(), &defaults()).unwrap();
        let interfaces = file(&c, "DG", "ethernet-interfaces");
        let pairs: Vec<(&str, &str)> = interfaces
            .iter()
            .map(|i| {
                (
                    i["name"].as_str().unwrap(),
                    i["default_value"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            pairs,
            [
                ("$ethernet1_1", "ethernet1/1"),
                ("$ethernet1_1-2", "ethernet1_1")
            ]
        );
        assert_eq!(
            named(file(&c, "DG", "virtual-routers"), "vr")["interface"],
            json!(["$ethernet1_1-2", "$ethernet1_1"])
        );
        assert_eq!(
            c.report.notes,
            [
                "interface `ethernet1_1` of folder `DG` is named `$ethernet1_1-2`, because \
                  `$ethernet1_1` is the name of another interface there"
            ]
        );
        assert!(c
            .report
            .render(false)
            .contains("note: interface `ethernet1_1`"));
    }
}
