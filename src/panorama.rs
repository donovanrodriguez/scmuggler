//! `convert`: turns a Panorama running or candidate config (XML) into an
//! ordinary snapshot directory that `diff` and `import` read like an export.
//! It never talks to a tenant.
//!
//! `shared` becomes one folder (`--shared-folder`), and each device group a
//! folder of its own name (or the name `--map-device-group` gives it) under
//! the folder of its parent device group, or under the shared folder when it
//! has none. The objects, profiles, and rules of each container are
//! translated by `MAPPINGS`: one entry per Panorama element, naming the
//! registry collection it becomes and the shape of its items (see `Field`).
//! A device group's folder also gets the config of the template stacks (and
//! templates) its `reference-templates` names, merged as Panorama merges a
//! stack (`template_root`) and read with the same table: interfaces, zones,
//! routers, VPN, server profiles, and the device settings, which become one
//! settings object per collection (`Kind::Single`). Template and
//! template-stack variables become `variables`. An element without an
//! entry, a field the shape does not name, and an attribute are left out
//! and counted in the `Report`, never dropped without a line; `--verbose`
//! prints those lines.
//!
//! The manifest records `converted_from: panorama`. `diff` and `import`
//! then do not compare what only the tenant holds (`diff::compare_scoped`),
//! and `import` plans no update of a tenant-level object, so an import
//! creates the converted objects and never deletes anything.

use crate::client::{self, Collection};
use crate::error::{bail, Context, Result};
use crate::folders;
use crate::json::{self, Value};
use crate::scope;
use crate::snapshot::{self, FolderEntry, Manifest, TenantEntry};
use crate::text::printable;
use crate::xml::{self, Element};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

/// What `converted_from` says in a converted snapshot's manifest.
pub const SOURCE: &str = "panorama";

/// The `tsg_id` of a converted snapshot. An export refuses to replace a
/// snapshot of another `tsg_id`, so a converted snapshot and an export never
/// overwrite each other.
pub const TSG_ID: &str = "panorama";

/// The folder `shared` goes to unless `--shared-folder` names another: the
/// root of every tenant's folder tree, which the SCM UI calls Global.
/// Panorama's shared objects are seen by every device group, and the root is
/// the one folder every firewall folder sees.
pub const DEFAULT_SHARED_FOLDER: &str = ROOT_FOLDER;

/// The root folder of a tenant. It has no parent, and `convert` never
/// defines it.
pub const ROOT_FOLDER: &str = "All";

/// The folder the top device groups go below when `shared` goes to the
/// root: the container the SCM UI calls All Firewalls, where firewall
/// folders belong. Every tenant has it, and `convert` never defines it.
pub const DEFAULT_DEVICE_GROUP_PARENT: &str = "ngfw-shared";

/// The deepest folder level below All Firewalls that an import can count
/// on. The lab tenant refused the create of a folder at the fifth level
/// on 2026-12-15 (HTTP 500 `DC_0001`, "No more containers can be added as
/// children"); seen on that one tenant only.
const MAX_FOLDER_LEVELS: usize = 4;

/// The longest container name the SCM specs allow (`folder`, `maxLength`).
const MAX_FOLDER_NAME: usize = 64;

/// Panorama allows four levels of device groups below Shared (Panorama
/// admin guide, "Device Group Hierarchy"); a deeper tree is refused.
const MAX_DEVICE_GROUP_LEVELS: usize = 4;

/// The largest config file `convert` reads, in bytes (128 MiB). The parser
/// holds four bytes per character.
pub const MAX_FILE_BYTES: u64 = 128 * 1024 * 1024;

/// One Panorama element that becomes a registry collection: its path below
/// a container (`shared`, a device group entry, or the merged config of a
/// template stack, see `template_root`) and the shape of what it holds,
/// written as described at `parse_fields`. A `*` in the path stands for any
/// named entry.
struct Mapping {
    path: &'static [&'static str],
    collection: &'static str,
    shape: &'static str,
    kind: Kind,
    /// The key that gets the name of the entry the last `*` of the path
    /// matched (the parent interface of a subinterface).
    parent: Option<&'static str>,
    /// Read this child of each entry instead of the entry itself; an entry
    /// without it gives no item.
    within: Option<&'static str>,
    /// The key the entry's name goes to.
    name_key: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    /// Each named `entry` child is an item.
    Entries,
    /// The element's children are fields of the one settings object of the
    /// collection, at this dotted key path ("" is the top level). Several
    /// mappings can share a path and split its children.
    Single(&'static str),
}

const fn m(
    path: &'static [&'static str],
    collection: &'static str,
    shape: &'static str,
) -> Mapping {
    Mapping {
        path,
        collection,
        shape,
        kind: Kind::Entries,
        parent: None,
        within: None,
        name_key: "name",
    }
}

const fn single(
    path: &'static [&'static str],
    collection: &'static str,
    into: &'static str,
    shape: &'static str,
) -> Mapping {
    Mapping {
        kind: Kind::Single(into),
        ..m(path, collection, shape)
    }
}

impl Mapping {
    const fn parent(self, key: &'static str) -> Mapping {
        Mapping {
            parent: Some(key),
            ..self
        }
    }

    const fn within(self, child: &'static str) -> Mapping {
        Mapping {
            within: Some(child),
            ..self
        }
    }

    const fn named(self, key: &'static str) -> Mapping {
        Mapping {
            name_key: key,
            ..self
        }
    }
}

macro_rules! threat_action {
    () => {
        "allow:e alert:e drop:e reset_client:e reset_server:e reset_both:e \
         block_ip:{track_by:s duration:i}"
    };
}

macro_rules! edl_source {
    () => {
        "exception_list:[s] description:s url:s certificate_profile:s \
         auth:{username:s password:p} recurring:{five_minute:e hourly:e daily:{at:s} \
         weekly:{day_of_week:s at:s} monthly:{day_of_month:i at:s}}"
    };
}

macro_rules! rule_match {
    () => {
        "from:[s] to:[s] source:[s] destination:[s] source_user:[s] service:[s] \
         negate_source:b negate_destination:b description:s tag:[s] disabled:b"
    };
}

macro_rules! nat_rule {
    () => {
        "description:s tag:[s] disabled:b nat_type:s from:[s] to:[s] source:[s] \
         destination:[s] service:s to_interface:s active_active_device_binding:s \
         source_translation:{dynamic_ip_and_port:{translated_address:[s] \
         interface_address:{interface:s ip:s floating_ip:s}} \
         dynamic_ip:{translated_address:[s] fallback:{translated_address:[s] \
         interface_address:{interface:s ip:s floating_ip:s}}} \
         static_ip:{translated_address:s bi_directional:s}} \
         destination_translation:{translated_address:s translated_port:i \
         dns_rewrite:{direction:s}} \
         dynamic_destination_translation:{translated_address:s translated_port:i distribution:s}"
    };
}

macro_rules! security_rule {
    () => {
        concat!(
            rule_match!(),
            " category:[s] application:[s] source_hip:[s] destination_hip:[s] action:s rule_type:! \
             schedule:s log_setting:s log_start:b log_end:b profile_setting:{group:[s]}"
        )
    };
}

macro_rules! decryption_rule {
    () => {
        concat!(
            rule_match!(),
            " category:[s] source_hip:[s] destination_hip:[s] action:s profile:s \
             log_setting:s log_fail:b log_success:b \
             log_fail=log-failed-tls-handshakes:b log_success=log-successful-tls-handshakes:b \
             type:{ssl_forward_proxy:e ssl_inbound_inspection:{certificates:[s]}}"
        )
    };
}

macro_rules! pbf_rule {
    () => {
        "description:s tag:[s] disabled:b schedule:s from:{zone:[s] interface:[s]} \
         source:[s] source_user:[s] destination:[s] service:[s] application:[s] \
         action:{forward:{egress_interface:s nexthop:{ip_address:s fqdn:s} \
         monitor:{profile:s disable_if_unreachable:b ip_address:s}} discard:e no_pbf:e} \
         enforce_symmetric_return:{enabled:b nexthop_address_list:[{}]}"
    };
}

/// Shapes follow the request schemas of the SCM specs under
/// `openapi-specs/scm/config/ngfw/` and the listings in
/// `tests/fixtures/api/`; "Item 24 facts" in CLAUDE.md has the table.
const MAPPINGS: &[Mapping] = &[
    m(
        &["tag"],
        "tags",
        "color:@color comments:s",
    ),
    m(
        &["address"],
        "addresses",
        "ip_netmask:s ip_range:s ip_wildcard:s fqdn:s description:s tag:[s]",
    ),
    m(
        &["address-group"],
        "address-groups",
        "static:[s] dynamic:{filter:s} description:s tag:[s]",
    ),
    m(
        &["service"],
        "services",
        "description:s tag:[s] protocol:{tcp:{port:s source_port:s override:@override} \
                udp:{port:s source_port:s override:@override}}",
    ),
    m(
        &["service-group"],
        "service-groups",
        "members:[s] tag:[s]",
    ),
    m(
        &["schedule"],
        "schedules",
        "schedule_type:{recurring:{weekly:{sunday:[s] monday:[s] tuesday:[s] \
                wednesday:[s] thursday:[s] friday:[s] saturday:[s]} daily:[s]} \
                non_recurring:[s]}",
    ),
    m(
        &["application-filter"],
        "application-filters",
        "category:[s] subcategory:[s] technology:[s] evasive:b \
                excessive_bandwidth_use:b used_by_malware:b transfers_files:b \
                has_known_vulnerabilities:b tunnels_other_apps:b prone_to_misuse:b \
                pervasive:b is_saas:b new_appid:b risk:[i] saas_certifications:[s] \
                saas_risk:[s] tagging:{no_tag:b tag:[s]} exclude:[s]",
    ),
    m(
        &["application-group"],
        "application-groups",
        "members:[s]",
    ),
    m(
        &["external-list"],
        "external-dynamic-lists",
        concat!(
            "type:{predefined_ip:{exception_list:[s] description:s url:s} \
             predefined_url:{exception_list:[s] description:s url:s} ip:{",
            edl_source!(),
            "} domain:{",
            edl_source!(),
            " expand_domain:b} url:{",
            edl_source!(),
            "} imsi:{",
            edl_source!(),
            "} imei:{",
            edl_source!(),
            "}}"
        ),
    ),
    m(
        &["profiles", "custom-url-category"],
        "url-categories",
        "description:s list:[s] type:s",
    ),
    m(
        &["profiles", "spyware"],
        "anti-spyware-profiles",
        concat!(
            "description:s botnet_domains:! cloud_inline_analysis:b inline_exception_edl_url:[s] \
             inline_exception_ip_address:[s] mica_engine_spyware_enabled:[{inline_policy_action:s}] \
             rules:[{action:{",
            threat_action!(),
            "} packet_capture:s severity:[s] category:s threat_name:s}] \
             threat_exception:[{action:{default:e ",
            threat_action!(),
            "} packet_capture:s exempt_ip:[{}] notes:s}]"
        ),
    ),
    m(
        &["profiles", "vulnerability"],
        "vulnerability-protection-profiles",
        concat!(
            "description:s rules:[{action:{",
            threat_action!(),
            "} packet_capture:s severity:[s] category:s cve:[s] host:s vendor_id:[s] \
             threat_name:s}] threat_exception:[{action:{default:e ",
            threat_action!(),
            "} packet_capture:s exempt_ip:[{}] time_attribute:{interval:i threshold:i \
             track_by:s} notes:s}]"
        ),
    ),
    m(
        &["profiles", "file-blocking"],
        "file-blocking-profiles",
        "description:s rules:[{action:s application:[s] direction:s file_type:[s]}]",
    ),
    m(
        &["profiles", "wildfire-analysis"],
        "wildfire-anti-virus-profiles",
        "description:s packet_capture:b rules:[{analysis:s application:[s] \
                direction:s file_type:[s]}] mlav_exception:[{description:s filename:s}] \
                threat_exception:[{notes:s}]",
    ),
    m(
        &["profiles", "url-filtering"],
        "url-access-profiles",
        "description:s alert:[s] allow:[s] block:[s] continue:[s] redirect:[s] \
                cloud_inline_cat:b local_inline_cat:b log_container_page_only:b \
                log_http_hdr_referer:b log_http_hdr_user_agent:b log_http_hdr_xff:b \
                safe_search_enforcement:b mlav_category_exception:[s] \
                credential_enforcement:{alert:[s] allow:[s] block:[s] continue:[s] \
                log_severity:s mode:{disabled:e domain_credentials:e ip_user:e group_mapping:s}}",
    ),
    m(
        &["profiles", "decryption"],
        "decryption-profiles",
        "ssl_forward_proxy:{auto_include_altname:b block_client_cert:b \
                block_expired_certificate:b block_timeout_cert:b \
                block_tls13_downgrade_no_resource:b block_unknown_cert:b \
                block_unsupported_cipher:b block_unsupported_version:b \
                block_untrusted_issuer:b restrict_cert_exts:b strip_alpn:b} \
                ssl_inbound_proxy:{block_if_hsm_unavailable:b block_if_no_resource:b \
                block_unsupported_cipher:b block_unsupported_version:b} \
                ssl_no_proxy:{block_expired_certificate:b block_untrusted_issuer:b} \
                ssl_protocol_settings:{auth_algo_md5:b auth_algo_sha1:b auth_algo_sha256:b \
                auth_algo_sha384:b enc_algo_3des:b enc_algo_aes_128_cbc:b \
                enc_algo_aes_128_gcm:b enc_algo_aes_256_cbc:b enc_algo_aes_256_gcm:b \
                enc_algo_chacha20_poly1305:b enc_algo_rc4:b keyxchg_algo_dhe:b \
                keyxchg_algo_ecdhe:b keyxchg_algo_rsa:b max_version:s min_version:s}",
    ),
    m(
        &["profile-group"],
        "profile-groups",
        "spyware:[s] vulnerability:[s] url_filtering:[s] file_blocking:[s] \
                virus_and_wildfire_analysis=wildfire-analysis:[s] data_filtering:[s] \
                dns_security:[s] virus:[s]",
    ),
    m(
        &["log-settings", "profiles"],
        "log-forwarding-profiles",
        "description:s match_list:[{action_desc:s log_type:s filter:s send_http:[s] \
                send_syslog:[s] send_snmptrap:[s] send_email:[s]}]",
    ),
    m(
        &["application-tag"],
        "application-tags",
        "tags=tag:[s]",
    ),
    m(
        &["pre-rulebase", "security", "rules"],
        "security-rules",
        security_rule!(),
    ),
    m(
        &["post-rulebase", "security", "rules"],
        "security-rules-post",
        security_rule!(),
    ),
    m(
        &["pre-rulebase", "nat", "rules"],
        "nat-rules",
        nat_rule!(),
    ),
    m(
        &["post-rulebase", "nat", "rules"],
        "nat-rules-post",
        nat_rule!(),
    ),
    m(
        &["pre-rulebase", "decryption", "rules"],
        "decryption-rules",
        decryption_rule!(),
    ),
    m(
        &["post-rulebase", "decryption", "rules"],
        "decryption-rules-post",
        decryption_rule!(),
    ),
    m(
        &["pre-rulebase", "pbf", "rules"],
        "pbf-rules",
        pbf_rule!(),
    ),
    m(
        &["post-rulebase", "pbf", "rules"],
        "pbf-rules-post",
        pbf_rule!(),
    ),
    m(
        &["network", "interface", "ethernet"],
        "ethernet-interfaces",
        "aggregate_group:s tap:{netflow_profile:s} layer2:{units:! netflow_profile:s \
                vlan_tag:s vlan_object:s lldp:{enable:b}} layer3:{units:! ip:[{}] \
                dhcp_client:{enable:b create_default_route:b send_hostname:{enable:b \
                hostname:s} default_route_metric:i} pppoe:{enable:b username:s password:p \
                authentication:s<CHAP|PAP|auto> static_address:{ip:s} default_route_metric:i \
                access_concentrator:s service:s passive:{enable:b}} netflow_profile:s \
                interface_management_profile:s mtu:i arp:[{hw_address:s}] \
                ddns_config:{ddns_enabled:b ddns_vendor:s ddns_update_interval:i \
                ddns_cert_profile:s ddns_hostname:s ddns_ip:s ddns_vendor_config:s}} comment:s \
                link_speed:s<auto|10|100|1000|10000|40000|100000> \
                link_duplex:s<auto|half|full> link_state:s<auto|up|down> poe:{poe_enabled:b \
                poe_rsvd_pwr:i}",
    ),
    m(
        &["network", "interface", "aggregate-ethernet"],
        "aggregate-interfaces",
        "layer2:{units:! vlan_tag:s vlan_object:s lacp:{enable:b fast_failover:b \
                mode:s<passive|active> transmission_rate:s<fast|slow> system_priority:i \
                max_ports:i} netflow_profile:s} layer3:{units:! ip:[{}] dhcp_client:{enable:b \
                create_default_route:b send_hostname:{enable:b hostname:s} \
                default_route_metric:i} mtu:i arp:[{hw_address:s}] ddns_config:{ddns_enabled:b \
                ddns_vendor:s ddns_update_interval:i ddns_cert_profile:s ddns_hostname:s \
                ddns_ip:s ddns_vendor_config:s} interface_management_profile:s \
                netflow_profile:s lacp:{enable:b fast_failover:b mode:s<passive|active> \
                transmission_rate:s<fast|slow> system_priority:i max_ports:i}} comment:s",
    ),
    m(
        &["network", "interface", "ethernet", "*", "layer3", "units"],
        "layer3-subinterfaces",
        "ip:[{}] dhcp_client:{enable:b create_default_route:b send_hostname:{enable:b \
                hostname:s} default_route_metric:i} tag:i comment:s mtu:i \
                ddns_config:{ddns_enabled:b ddns_vendor:s ddns_update_interval:i \
                ddns_cert_profile:s ddns_hostname:s ddns_ip:s ddns_vendor_config:s} \
                arp:[{hw_address:s}] interface_management_profile:s netflow_profile:s",
    )
    .parent("parent_interface"),
    m(
        &["network", "interface", "ethernet", "*", "layer2", "units"],
        "layer2-subinterfaces",
        "comment:s vlan_tag=tag:s vlan_object:s",
    )
    .parent("parent_interface"),
    m(
        &["network", "interface", "aggregate-ethernet", "*", "layer3", "units"],
        "layer3-subinterfaces",
        "ip:[{}] dhcp_client:{enable:b create_default_route:b send_hostname:{enable:b \
                hostname:s} default_route_metric:i} tag:i comment:s mtu:i \
                ddns_config:{ddns_enabled:b ddns_vendor:s ddns_update_interval:i \
                ddns_cert_profile:s ddns_hostname:s ddns_ip:s ddns_vendor_config:s} \
                arp:[{hw_address:s}] interface_management_profile:s netflow_profile:s",
    )
    .parent("parent_interface"),
    m(
        &["network", "interface", "aggregate-ethernet", "*", "layer2", "units"],
        "layer2-subinterfaces",
        "comment:s vlan_tag=tag:s vlan_object:s",
    )
    .parent("parent_interface"),
    m(
        &["network", "interface", "vlan", "units"],
        "vlan-interfaces",
        "ip:[{}] dhcp_client:{enable:b create_default_route:b send_hostname:{enable:b \
                hostname:s} default_route_metric:i} comment:s vlan_tag:s vlan_object:s mtu:i \
                ddns_config:{ddns_enabled:b ddns_vendor:s ddns_update_interval:i \
                ddns_cert_profile:s ddns_hostname:s ddns_ip:s ddns_vendor_config:s} \
                arp:[{hw_address:s interface:s}] interface_management_profile:s \
                netflow_profile:s",
    ),
    m(
        &["network", "interface", "loopback", "units"],
        "loopback-interfaces",
        "comment:s mtu:i interface_management_profile:s netflow_profile:s ip:[{}] \
                ipv6:{address:[{enable_on_interface:b anycast:e prefix:e}] enabled:b \
                interface_id:s}",
    ),
    m(
        &["network", "interface", "tunnel", "units"],
        "tunnel-interfaces",
        "comment:s mtu:i interface_management_profile:s netflow_profile:s ip:[{}] \
                ipv6:{address:[{enable_on_interface:b anycast:e prefix:e}] enabled:b \
                interface_id:s}",
    ),
    m(
        &["network", "dhcp", "interface"],
        "dhcp-interfaces",
        "server:{probe_ip:b mode:s<auto|enabled|disabled> option:{lease:{unlimited:e \
                timeout:i} inheritance:{source:s} gateway:s subnet_mask:s dns:{primary:s \
                secondary:s} wins:{primary:s secondary:s} nis:{primary:s secondary:s} \
                ntp:{primary:s secondary:s} pop3_server:s smtp_server:s dns_suffix:s \
                user_defined:[{ip:[s] ascii:[s] hex:[s] code:i inherited:b}]} ip_pool:[s] \
                reserved:[{mac:s description:s}]} relay:{ip:{enabled:b server:[s]}}",
    ),
    m(
        &["zone"],
        "zones",
        "enable_user_identification:b enable_device_identification:b network:{tap:[s] \
                virtual_wire:[s] layer2:[s] layer3:[s] tunnel:e external:[s] \
                zone_protection_profile:s enable_packet_buffer_protection:b log_setting:s} \
                user_acl:{include_list:[s] exclude_list:[s]} device_acl:{include_list:[s] \
                exclude_list:[s]}",
    ),
    m(
        &["network", "profiles", "interface-management-profile"],
        "interface-management-profiles",
        "http:b https:b telnet:b ssh:b ping:b http_ocsp:b response_pages:b \
                userid_service:b userid_syslog_listener_ssl:b userid_syslog_listener_udp:b \
                permitted_ip:[{}]",
    ),
    m(
        &["network", "profiles", "zone-protection-profile"],
        "zone-protection-profiles",
        "description:s flood:{tcp_syn:{enable:b red:{alarm_rate:i activate_rate:i \
                maximal_rate:i} syn_cookies:{alarm_rate:i activate_rate:i maximal_rate:i}} \
                udp:{enable:b red:{alarm_rate:i activate_rate:i maximal_rate:i}} \
                sctp_init:{enable:b red:{alarm_rate:i activate_rate:i maximal_rate:i}} \
                icmp:{enable:b red:{alarm_rate:i activate_rate:i maximal_rate:i}} \
                icmpv6:{enable:b red:{alarm_rate:i activate_rate:i maximal_rate:i}} \
                other_ip:{enable:b red:{alarm_rate:i activate_rate:i maximal_rate:i}}} \
                scan:[{action:{allow:e alert:e block:e block_ip:{track_by:s duration:i}} \
                interval:i threshold:i}] scan_white_list:[{ipv4:s ipv6:s}] \
                spoofed_ip_discard=discard-ip-spoof:b strict_ip_check:b \
                fragmented_traffic_discard=discard-ip-frag:b \
                strict_source_routing_discard=discard-strict-source-routing:b \
                loose_source_routing_discard=discard-loose-source-routing:b \
                timestamp_discard=discard-timestamp:b \
                record_route_discard=discard-record-route:b \
                security_discard=discard-security:b stream_id_discard=discard-stream-id:b \
                unknown_option_discard=discard-unknown-option:b \
                malformed_option_discard=discard-malformed-option:b \
                mismatched_overlapping_tcp_segment_discard=discard-overlapping-tcp-segment-mismatch:b \
                tcp_handshake_discard=discard-tcp-split-handshake:b \
                tcp_syn_with_data_discard=discard-tcp-syn-with-data:b \
                tcp_synack_with_data_discard=discard-tcp-synack-with-data:b \
                reject_non_syn_tcp=tcp-reject-non-syn:s asymmetric_path:s \
                tcp_timestamp_strip=remove-tcp-timestamp:b \
                tcp_fast_open_and_data_strip=strip-tcp-fast-open-and-data:b \
                mptcp_option_strip=strip-mptcp-option:s \
                icmp_ping_zero_id_discard=discard-icmp-ping-zero-id:b \
                icmp_frag_discard=discard-icmp-frag:b \
                icmp_large_packet_discard=discard-icmp-large-packet:b \
                discard_icmp_embedded_error=discard-icmp-error:b suppress_icmp_timeexceeded:b \
                suppress_icmp_needfrag:b ipv6:{routing_header_0:b routing_header_1:b \
                routing_header_3:b routing_header_4_252:b routing_header_253:b \
                routing_header_254:b routing_header_255:b ipv4_compatible_address:b \
                filter_ext_hdr:{hop_by_hop_hdr:b routing_hdr:b dest_option_hdr:b} \
                options_invalid_ipv6_discard:b reserved_field_set_discard:b anycast_source:b \
                needless_fragment_hdr:b icmpv6_too_big_small_mtu_discard:b \
                ignore_inv_pkt:{dest_unreach:b pkt_too_big:b time_exceeded:b param_problem:b \
                redirect:b}} non_ip_protocol:{list_type:s<exclude|include> \
                protocol:[{ether_type:s enable:b}]} l2_sec_group_tag_protection:{tags:[{tag:s \
                enable:b}]}",
    ),
    m(
        &["network", "profiles", "lldp-profile"],
        "lldp-profiles",
        "mode:s snmp_syslog_notification:b option_tlvs:{port_description:b \
                system_name:b system_description:b system_capabilities:b \
                management_address:{enabled:b iplist:[{interface:s ipv4:s ipv6:s}]}}",
    ),
    m(
        &["network", "qos", "profile"],
        "qos-profiles",
        "aggregate_bandwidth:{egress_max:i egress_guaranteed:i} \
                class_bandwidth_type:{mbps:{class:[{priority:s<real-time|high|medium|low> \
                class_bandwidth:{egress_max:i egress_guaranteed:i}}]} \
                percentage:{class:[{priority:s<real-time|high|medium|low> \
                class_bandwidth:{egress_max:i egress_guaranteed:i}}]}}",
    ),
    m(
        &["network", "dns-proxy"],
        "dns-proxies",
        "enabled:b default:{inheritance:{source:s} primary:s secondary:s} interface:[s] \
                domain_servers:[{cacheable:b domain_name:[s] primary:s secondary:s}] \
                static_entries:[{domain:s address:[s]}] tcp_queries:{enabled:b \
                max_pending_requests:i} udp_queries:{retries:{interval:i attempts:i}} \
                cache:{enabled:b cache_edns:b max_ttl:{enabled:b time_to_live:i}}",
    ),
    m(
        &["network", "ike", "crypto-profiles", "ike-crypto-profiles"],
        "ike-crypto-profiles",
        "hash:[s] encryption:[s] dh_group:[s] lifetime:{seconds:i minutes:i hours:i \
                days:i} authentication_multiple:i ake:{enabled:b ake_1:[s] ake_2:[s] ake_3:[s] \
                ake_4:[s] ake_5:[s] ake_6:[s] ake_7:[s]}",
    ),
    m(
        &["network", "ike", "crypto-profiles", "ipsec-crypto-profiles"],
        "ipsec-crypto-profiles",
        "esp:{encryption:[s] authentication:[s]} ah:{authentication:[s]} \
                dh_group:s<no-pfs|group1|group2|group5|group14|group19|group20> \
                lifetime:{seconds:i minutes:i hours:i days:i} lifesize:{kb:i mb:i gb:i tb:i} \
                ake:{ake_1:s ake_2:s ake_3:s ake_4:s ake_5:s ake_6:s ake_7:s}",
    ),
    m(
        &["network", "ike", "gateway"],
        "ike-gateways",
        "local_address:{interface:s ip:s} authentication:{pre_shared_key:{key:p} \
                certificate:{allow_id_payload_mismatch:b certificate_profile:s \
                local_certificate:{local_certificate_name=name:s} \
                strict_validation_revocation:b use_management_as_source:b}} \
                peer_id:{type:s<ipaddr|keyid|fqdn|ufqdn> id:s} local_id:{type:s id:s} \
                protocol:{ikev1:{ike_crypto_profile:s dpd:{enable:b}} \
                ikev2:{ike_crypto_profile:s dpd:{enable:b} pq_ppk:{enabled:b \
                negotiation_mode:s<preferred|mandatory> keys:[{key:s enabled:b}]} \
                pq_kem:{enable:b block_vulnerable_cipher:b}} \
                version:s<ikev2-preferred|ikev1|ikev2>} \
                protocol_common:{nat_traversal:{enable:b} passive_mode:b \
                fragmentation:{enable:b}} peer_address:{ip:s fqdn:s dynamic:e}",
    ),
    m(
        &["network", "tunnel", "ipsec"],
        "ipsec-tunnels",
        "tunnel_interface:s auto_key:{ike_gateway:[{}] ipsec_crypto_profile:s \
                proxy_id:[{local:s remote:s protocol:{number:i tcp:{local_port:i \
                remote_port:i} udp:{local_port:i remote_port:i}}}] proxy_id_v6:[{local:s \
                remote:s protocol:{number:i tcp:{local_port:i remote_port:i} udp:{local_port:i \
                remote_port:i}}}]} anti_replay:b copy_tos:b enable_gre_encapsulation:b \
                tunnel_monitor:{enable:b destination_ip:s proxy_id:s}",
    ),
    m(
        &["network", "tunnel", "gre"],
        "gre-tunnels",
        "disabled:b copy_tos:b erspan:b ttl:i tunnel_interface:s \
                local_address:{interface:s ip:s floating_ip:s} peer_address:{ip:s \
                fqdn:{fqdn_name:s}} keep_alive:{enable:b interval:i retry:i hold_timer:i}",
    ),
    m(
        &["network", "virtual-router"],
        "virtual-routers",
        "description:s interface:[s] admin_dists:{static:i static_ipv6:i ospf_int:i \
                ospf_ext:i ospfv3_int:i ospfv3_ext:i ibgp:i ebgp:i rip:i} ecmp:{enable:b \
                max_path:i symmetric_return:b strict_source_path:b algorithm:{ip_modulo:e \
                ip_hash:{src_only:b use_port:b hash_seed:i} \
                weighted_round_robin:{interface:[{weight:i}]} balanced_round_robin:e}} \
                multicast:{enable:b route_ageout_time:i spt_threshold:[{threshold:s}] \
                ssm_address_space:[{group_address:s included:b}] \
                rp:{local_rp:{static_rp:{interface:s address:s override:b group_addresses:[s]} \
                candidate_rp:{interface:s address:s priority:i advertisement_interval:i \
                group_addresses:[s]}} external_rp:[{group_addresses:[s] override:b}]} \
                interface_group:[{description:s interface:[s] \
                group_permission:{any_source_multicast:[{group_address:s included:b}] \
                source_specific_multicast:[{group_address:s source_address:s included:b}]} \
                igmp:{enable:b version:s<v1|v2|v3> mode:s max_query_response_time:i \
                query_interval:i last_member_query_interval:i immediate_leave:b robustness:s \
                max_groups:s max_sources:s router_alert_policing:b} pim:{enable:b \
                assert_interval:i hello_interval:i join_prune_interval:i dr_priority:i \
                bsr_border:b allowed_neighbors:[{}]}}]} protocol:{bgp:{enable:b router_id:s \
                local_as:s install_route:b enforce_first_as:b graceful_shutdown:b \
                ecmp_multi_as:b allow_redist_default_route:b reject_default_route:b \
                global_bfd:{profile:s} routing_options:{confederation_member_as:s \
                default_local_preference:i as_format:s<2-byte|4-byte> reflector_cluster_id:s \
                aggregate:{aggregate_med:b} med:{always_compare_med:b \
                deterministic_med_comparison:b} graceful_restart:{enable:b stale_route_time:i \
                max_peer_restart_time:i local_restart_time:i}} dampening_profile:[{enable:b \
                cutoff:i reuse:i max_hold_time:i decay_half_life_reachable:i \
                decay_half_life_unreachable:i}] auth_profile:[{secret:p}] \
                peer_group:[{enable:b aggregated_confed_as_path:b \
                soft_reset_with_stored_info:b type:{ibgp:{import_nexthop:s<original|use-self> \
                export_nexthop:s<resolve|use-self> remove_private_as:b} \
                ebgp_confed:{import_nexthop:s<original|use-self> \
                export_nexthop:s<resolve|use-self> remove_private_as:b} \
                ibgp_confed:{import_nexthop:s<original|use-self> \
                export_nexthop:s<resolve|use-self> remove_private_as:b} \
                ebgp:{import_nexthop:s<original|use-self> export_nexthop:s<resolve|use-self> \
                remove_private_as:b}} peer:[{enable:b peer_as:s \
                peering_type:s<unspecified|bilateral> \
                reflector_client:s<non-client|client|meshed-client> \
                address_family_identifier:s subsequent_address_family_identifier:{unicast:b \
                multicast:b} enable_sender_side_loop_detection:b enable_mp_bgp:b \
                local_address:{interface:s ip:s} peer_address:{ip:s fqdn:s} max_prefixes:s \
                max_orf_entries:i connection_options:{keep_alive_interval:i hold_time:i \
                idle_hold_time:i min_route_adv_interval:i multihop:s open_delay_time:i \
                incoming_bgp_connection:{remote_port:i allow:b} \
                outgoing_bgp_connection:{local_port:i allow:b} max_prefixes:s \
                authentication:s} bfd:{profile:s}}]}] \
                redist_rules:[{address_family_identifier:s route_table:s enable:b \
                set_origin:s<igp|egp|incomplete> set_med:i set_local_preference:i \
                set_as_path_limit:i set_community:[s] set_extended_community:[s] metric:i}] \
                policy:{import:{rules:[{enable:b used_by:[s] match:{route_table:s \
                address_prefix:[{exact:b}] nexthop:[s] from_peer:[s] med:i as_path:{regex:s} \
                community:{regex:s} extended_community:{regex:s}} action:{deny:e \
                allow:{dampening:s update:{local_preference:i med:i weight:i nexthop:s \
                origin:s as_path_limit:i as_path:{none:e remove:e prepend:i \
                remove_and_prepend:i} community:{none:e remove_all:e remove_regex:s append:[s] \
                overwrite:[s]} extended_community:{none:e remove_all:e remove_regex:s \
                append:[s] overwrite:[s]}}}}}]} export:{rules:[{enable:b used_by:[s] \
                match:{route_table:s address_prefix:[{exact:b}] nexthop:[s] from_peer:[s] \
                med:i as_path:{regex:s} community:{regex:s} extended_community:{regex:s}} \
                action:{deny:e allow:{update:{local_preference:i med:i weight:i nexthop:s \
                origin:s as_path_limit:i as_path:{none:e remove:e prepend:i \
                remove_and_prepend:i} community:{none:e remove_all:e remove_regex:s append:[s] \
                overwrite:[s]} extended_community:{none:e remove_all:e remove_regex:s \
                append:[s] overwrite:[s]}}}}}]} conditional_advertisement:{policy:[{enable:b \
                used_by:[s] non_exist_filters:[{enable:b match:{route_table:s \
                address_prefix:[{exact:b}] nexthop:[s] from_peer:[s] med:i as_path:{regex:s} \
                community:{regex:s} extended_community:{regex:s}}}] \
                advertise_filters:[{enable:b match:{route_table:s address_prefix:[{exact:b}] \
                nexthop:[s] from_peer:[s] med:i as_path:{regex:s} community:{regex:s} \
                extended_community:{regex:s}}}]}]} aggregation:{address:[{prefix:s enable:b \
                summary:b as_set:b aggregate_route_attributes:{local_preference:i med:i \
                weight:i nexthop:s origin:s as_path_limit:i as_path:{none:e remove:e prepend:i \
                remove_and_prepend:i} community:{none:e remove_all:e remove_regex:s append:[s] \
                overwrite:[s]} extended_community:{none:e remove_all:e remove_regex:s \
                append:[s] overwrite:[s]}} suppress_filters:[{enable:b match:{route_table:s \
                address_prefix:[{exact:b}] nexthop:[s] from_peer:[s] med:i as_path:{regex:s} \
                community:{regex:s} extended_community:{regex:s}}}] \
                advertise_filters:[{enable:b match:{route_table:s address_prefix:[{exact:b}] \
                nexthop:[s] from_peer:[s] med:i as_path:{regex:s} community:{regex:s} \
                extended_community:{regex:s}}}]}]}}} ospf:{router_id:s global_bfd:{profile:s} \
                enable:b rfc1583:b reject_default_route:b allow_redist_default_route:b \
                timers:{lsa_interval:i spf_calculation_delay:i} auth_profile:[{password:p \
                md5:[#{key:p preferred:b}]}] area:[{type:{normal:e stub:{accept_summary:b \
                default_route:{advertise:{metric:i type:s<ext-1|ext-2>}}} \
                nssa:{accept_summary:b default_route:{advertise:{metric:i \
                type:s<ext-1|ext-2>}} nssa_ext_range:[{advertise:e suppress:e}]}} \
                range:[{advertise:e suppress:e}] interface:[{enable:b passive:b priority:i \
                metric:i authentication:s link_type:{broadcast:e p2p:e \
                p2mp:{neighbor:[{priority:i}]}} hello_interval:i dead_counts:i \
                retransmit_interval:i transit_delay:i gr_delay:i bfd:{profile:s} \
                neighbor:[{}]}] virtual_link:[{neighbor_id:s transit_area_id:s enable:b \
                hello_interval:i dead_counts:i retransmit_interval:i transit_delay:i \
                authentication:s bfd:{profile:s}}]}] \
                export_rules:[{new_path_type:s<ext-1|ext-2> new_tag:s metric:i}] \
                graceful_restart:{enable:b grace_period:i helper_enable:b \
                strict_LSA_checking:b max_neighbor_restart_time:i}} ospfv3:{enable:b \
                reject_default_route:b allow_redist_default_route:b router_id:s \
                global_bfd:{profile:s} disable_transit_traffic:b timers:{lsa_interval:i \
                spf_calculation_delay:i} auth_profile:[{spi:s \
                esp:{authentication:{sha1:{key:p} sha256:{key:p} sha384:{key:p} sha512:{key:p} \
                md5:{key:p} none:e} \
                encryption:{algorithm:s<des|3des|aes-128-cbc|aes-192-cbc|aes-256-cbc|null> \
                key:p}} ah:{sha1:{key:p} sha256:{key:p} sha384:{key:p} sha512:{key:p} \
                md5:{key:p}}}] area:[{authentication:s type:{normal:e stub:{accept_summary:b \
                default_route:{advertise:{metric:i type:s<ext-1|ext-2>}}} \
                nssa:{accept_summary:b default_route:{advertise:{metric:i \
                type:s<ext-1|ext-2>}} nssa_ext_range:[{advertise:e suppress:e}]}} \
                range:[{advertise:e suppress:e}] interface:[{enable:b passive:b priority:i \
                metric:i instance_id:i authentication:s link_type:{broadcast:e p2p:e \
                p2mp:{neighbor:[{priority:i}]}} hello_interval:i dead_counts:i \
                retransmit_interval:i transit_delay:i gr_delay:i bfd:{profile:s} \
                neighbor:[{}]}] virtual_link:[{neighbor_id:s transit_area_id:s enable:b \
                instance_id:i hello_interval:i dead_counts:i retransmit_interval:i \
                transit_delay:i authentication:s bfd:{profile:s}}]}] \
                export_rules:[{new_path_type:s<ext-1|ext-2> new_tag:s metric:i}] \
                graceful_restart:{enable:b grace_period:i helper_enable:b \
                strict_LSA_checking:b max_neighbor_restart_time:i}} rip:{enable:b \
                allow_redist_default_route:b reject_default_route:b global_bfd:{profile:s} \
                timers:{delete_intervals:i expire_intervals:i interval_seconds:i \
                update_intervals:i} auth_profile:[{password:p md5:[#{key:p preferred:b}]}] \
                interface:[{enable:b mode:s<normal|passive|send-only> authentication:s \
                bfd:{profile:s} default_route:{disable:e advertise:{metric:i}}}] \
                export_rules:[{metric:i}]} redist_profile:[{priority:i filter:{type:[s] \
                interface:[s] destination:[s] nexthop:[s] ospf:{area:[s] path_type:[s] \
                tag:[s]} ospfv3:{area:[s] path_type:[s] tag:[s]} bgp:{community:[s] \
                extended_community:[s]}} action:{no_redist:e redist:e}}] \
                redist_profile_ipv6:[{priority:i filter:{type:[s] interface:[s] \
                destination:[s] nexthop:[s] ospf:{area:[s] path_type:[s] tag:[s]} \
                ospfv3:{area:[s] path_type:[s] tag:[s]} bgp:{community:[s] \
                extended_community:[s]}} action:{no_redist:e redist:e}}]} \
                routing_table:{ip:{static_route:[{destination:s interface:s nexthop:{discard:e \
                ip_address:s fqdn:s next_vr:s} admin_dist:i metric:i option:{passive:e} \
                route_table:{unicast:e multicast:e both:e no_install:e} bfd:{profile:s} \
                path_monitor:{enable:b failure_condition:s hold_time:i \
                monitor_destinations:[{enable:b source:s source_override:s destination:s \
                destination_fqdn:s interval:i count:i}]} allow_loopback_src:b}]} \
                ipv6:{static_route:[{destination:s interface:s nexthop:{discard:e \
                ipv6_address:s next_vr:s} admin_dist:i metric:i route_table:{unicast:e \
                no_install:e} bfd:{profile:s} path_monitor:{enable:b \
                failure_condition:s<any|all> hold_time:i monitor_destinations:[{enable:b \
                source:s destination:s interval:i count:i}]} allow_loopback_src:b}]}}",
    ),
    m(
        &["network", "logical-router"],
        "logical-routers",
        "description:s vrf:[{interface:[s] global_vrid:i zone_name:s sdwan_type:s \
                failure_condition:s ping_count:i ping_interval:i admin_dists:{static:i \
                static_ipv6:i ospf_inter:i ospf_intra:i ospf_ext:i ospfv3_inter:i \
                ospfv3_intra:i ospfv3_ext:i bgp_internal:i bgp_external:i bgp_local:i rip:i} \
                vr_admin_dists:{static:i static_ipv6:i ospf_int:i ospf_ext:i ospfv3_int:i \
                ospfv3_ext:i ibgp:i ebgp:i rip:i} rib_filter:{ipv4:{static:{route_map:s} \
                bgp:{route_map:s} ospf:{route_map:s} rip:{route_map:s}} \
                ipv6:{static:{route_map:s} bgp:{route_map:s} ospf:{route_map:s} \
                rip:{route_map:s}}} bgp:{enable:b router_id:s local_as:s \
                confederation_member_as:s install_route:b enforce_first_as:b \
                fast_external_failover:b ecmp_multi_as:b default_local_preference:i \
                graceful_shutdown:b always_advertise_network_route:b reject_default_route:b \
                allow_redist_default_route:b as_format:s med:{always_compare_med:b \
                deterministic_med_comparison:b} aggregate:{aggregate_med:b} \
                graceful_restart:{enable:b stale_route_time:i max_peer_restart_time:i \
                local_restart_time:i} global_bfd:{profile:s} peer_group:[{enable:b \
                aggregated_confed_as_path:b soft_reset_with_stored_info:b \
                type:{ibgp:{import_nexthop:s export_nexthop:s remove_private_as:b} \
                ebgp:{import_nexthop:s export_nexthop:s remove_private_as:b} \
                ibgp_confed:{import_nexthop:s export_nexthop:s} ebgp_confed:{import_nexthop:s \
                export_nexthop:s}} address_family:{ipv4:s ipv6:s} filtering_profile:{ipv4:s \
                ipv6:s} connection_options:{timers:s multihop:i authentication:s dampening:s \
                local_as:s mode:s} peer:[{enable:b passive:b peer_as:s peering_type:s \
                reflector_client:s subsequent_address_family_identifier:{unicast:b \
                multicast:b} enable_sender_side_loop_detection:b enable_mp_bgp:b \
                inherit:{yes:e no:{address_family:{ipv4:s ipv6:s} filtering_profile:{ipv4:s \
                ipv6:s}}} local_address:{interface:s ip:s} peer_address:{ip:s fqdn:s} \
                max_prefixes:s connection_options:{keep_alive_interval:i hold_time:i \
                idle_hold_time:i min_route_adv_interval:i multihop:s open_delay_time:i \
                incoming_bgp_connection:{remote_port:i allow:b} \
                outgoing_bgp_connection:{local_port:i allow:b} max_prefixes:s timers:s \
                authentication:s dampening:s local_as:s mode:s} bfd:{profile:s \
                multihop:{min_received_ttl:i}}}]}] aggregate_routes:[{description:s enable:b \
                summary_only:b as_set:b same_med:b type:{ipv4:{summary_prefix:s suppress_map:s \
                attribute_map:s} ipv6:{summary_prefix:s suppress_map:s attribute_map:s}}}] \
                redistribution_profile:{ipv4:{unicast:s} ipv6:{unicast:s}} \
                advertise_network:{ipv4:{network:[{unicast:b multicast:b backdoor:b}]} \
                ipv6:{network:[{unicast:b multicast:b backdoor:b}]}} \
                policy:{import:{rules:[{enable:b used_by:[s] match:{afi:s safi:s route_table:s \
                address_prefix:[{exact:b}] nexthop:[s] from_peer:[s] med:i as_path:{regex:s} \
                community:{regex:s} extended_community:{regex:s}} action:{deny:e \
                allow:{dampening:s update:{local_preference:i med:i weight:i nexthop:s \
                origin:s as_path_limit:i as_path:{none:e remove:e prepend:i \
                remove_and_prepend:i} community:{none:e remove_all:e remove_regex:s append:[s] \
                overwrite:[s]} extended_community:{none:e remove_all:e remove_regex:s \
                append:[s] overwrite:[s]}}}}}]} export:{rules:[{enable:b used_by:[s] \
                match:{afi:s safi:s route_table:s address_prefix:[{exact:b}] nexthop:[s] \
                from_peer:[s] med:i as_path:{regex:s} community:{regex:s} \
                extended_community:{regex:s}} action:{deny:e allow:{update:{local_preference:i \
                med:i nexthop:s origin:s as_path_limit:i as_path:{none:e remove:e prepend:i \
                remove_and_prepend:i} community:{none:e remove_all:e remove_regex:s append:[s] \
                overwrite:[s]} extended_community:{none:e remove_all:e remove_regex:s \
                append:[s] overwrite:[s]}}}}}]} conditional_advertisement:{policy:[{enable:b \
                used_by:[s] non_exist_filters:[{enable:b match:{afi:s safi:s route_table:s \
                address_prefix:[{exact:b}] nexthop:[s] from_peer:[s] med:i as_path:{regex:s} \
                community:{regex:s} extended_community:{regex:s}}}] \
                advertise_filters:[{enable:b match:{afi:s safi:s route_table:s \
                address_prefix:[{exact:b}] nexthop:[s] from_peer:[s] med:i as_path:{regex:s} \
                community:{regex:s} extended_community:{regex:s}}}]}]} \
                aggregation:{address:[{prefix:s enable:b summary:b as_set:b \
                aggregate_route_attributes:{local_preference:i med:i weight:i nexthop:s \
                origin:s as_path_limit:i as_path:{none:e remove:e prepend:i \
                remove_and_prepend:i} community:{none:e remove_all:e remove_regex:s append:[s] \
                overwrite:[s]} extended_community:{none:e remove_all:e remove_regex:s \
                append:[s] overwrite:[s]}} suppress_filters:[{enable:b match:{afi:s safi:s \
                route_table:s address_prefix:[{exact:b}] nexthop:[s] from_peer:[s] med:i \
                as_path:{regex:s} community:{regex:s} extended_community:{regex:s}}}] \
                advertise_filters:[{enable:b match:{afi:s safi:s route_table:s \
                address_prefix:[{exact:b}] nexthop:[s] from_peer:[s] med:i as_path:{regex:s} \
                community:{regex:s} extended_community:{regex:s}}}]}]}} \
                redist_rules:[{address_family_identifier:s route_table:s enable:b set_origin:s \
                set_med:i set_local_preference:i set_as_path_limit:i set_community:[s] \
                set_extended_community:[s] metric:i}]} \
                routing_table:{ip:{static_route:[{destination:s interface:s nexthop:{receive:e \
                discard:e ip_address:s ipv6_address:s fqdn:s next_lr:s next_vr:s tunnel:s} \
                admin_dist:i metric:i option:{passive:e} route_table:{unicast:e multicast:e \
                both:e no_install:e} bfd:{profile:s} path_monitor:{enable:b \
                failure_condition:s hold_time:i monitor_destinations:[{enable:b source:s \
                source_override:s destination:s destination_fqdn:s interval:i count:i}]} tag:i \
                allow_loopback_src:b}]} ipv6:{static_route:[{destination:s interface:s \
                nexthop:{receive:e discard:e ip_address:s ipv6_address:s fqdn:s next_lr:s \
                next_vr:s tunnel:s} admin_dist:i metric:i option:{passive:e} \
                route_table:{unicast:e multicast:e both:e no_install:e} bfd:{profile:s} \
                path_monitor:{enable:b failure_condition:s hold_time:i \
                monitor_destinations:[{enable:b source:s source_override:s destination:s \
                destination_fqdn:s interval:i count:i}]} tag:i allow_loopback_src:b}]}} \
                ospf:{router_id:s enable:b rfc1583:b reject_default_route:b \
                allow_redist_default_route:b flood_prevention:{hello:{enable:b max_packet:i} \
                lsa:{enable:b max_packet:i}} spf_timer:s global_if_timer:s \
                vr_timers:{spf_calculation_delay:i lsa_interval:i} global_bfd:{profile:s} \
                auth_profile:[{password:s md5:[#{key:s preferred:b}]}] \
                redistribution_profile:s area:[{authentication:s \
                type:{normal:{abr:{import_list:s export_list:s inbound_filter_list:s \
                outbound_filter_list:s}} stub:{no_summary:b accept_summary:b \
                default_route_metric:i default_route:{disable:e advertise:{metric:i type:s}} \
                abr:{import_list:s export_list:s inbound_filter_list:s \
                outbound_filter_list:s}} nssa:{no_summary:b accept_summary:b \
                default_information_originate:{metric:i metric_type:s} \
                nssa_ext_range:[{advertise:e suppress:e}] abr:{import_list:s export_list:s \
                inbound_filter_list:s outbound_filter_list:s}}} range:[{substitute:s \
                advertise:b}] vr_range:[{advertise:e suppress:e}] interface:[{enable:b \
                mtu_ignore:b passive:b priority:i link_type:{broadcast:e p2p:e \
                p2mp:{neighbor:[{priority:i}]}} metric:i authentication:s bfd:{profile:s} \
                timing:s vr_timing:{hello_interval:i dead_counts:i retransmit_interval:i \
                transit_delay:i gr_delay:i}}] virtual_link:[{neighbor_id:s transit_area_id:s \
                enable:b instance_id:i timing:s vr_timing:{hello_interval:i dead_counts:i \
                retransmit_interval:i transit_delay:i} authentication:s bfd:{profile:s}}]}] \
                export_rules:[{new_path_type:s new_tag:s metric:i}] graceful_restart:{enable:b \
                grace_period:i helper_enable:b strict_LSA_checking:b \
                max_neighbor_restart_time:i}} ospfv3:{enable:b reject_default_route:b \
                allow_redist_default_route:b router_id:s global_bfd:{profile:s} \
                disable_transit_traffic:b vr_timers:{spf_calculation_delay:i lsa_interval:i} \
                auth_profile:[{spi:s esp:{authentication:{sha1:{key:s} sha256:{key:s} \
                sha384:{key:s} sha512:{key:s} md5:{key:s} none:e} encryption:{algorithm:s \
                key:s}} ah:e}] spf_timer:s global_if_timer:s redistribution_profile:s \
                area:[{}] export_rules:[{new_path_type:s new_tag:s metric:i}] \
                graceful_restart:{enable:b grace_period:i helper_enable:b \
                strict_LSA_checking:b max_neighbor_restart_time:i}} ecmp:{enable:b max_path:i \
                symmetric_return:b strict_source_path:b algorithm:{ip_modulo:e \
                ip_hash:{src_only:b use_port:b hash_seed:i} \
                weighted_round_robin:{interface:[{weight:i}]} balanced_round_robin:e}} \
                multicast:{enable:b enable_v6:b mode:s route_ageout_time:i \
                static_route:[{destination:s interface:s nexthop:{ip_address:s} preference:i}] \
                static_route6:[{destination:s interface:s nexthop:{ip_address:s} \
                preference:i}] pim:{enable:b rpf_lookup_mode:s route_ageout_time:i \
                if_timer_global:s group_permission:s ssm_address_space:{group_list:s} \
                spt_threshold:[{threshold:s}] interface:[{description:s dr_priority:i \
                send_bsm:b if_timer:s neighbor_filter:s}] rp:{local_rp:{static_rp:{interface:s \
                address:s override:b group_list:s} candidate_rp:{interface:s address:s \
                priority:i advertisement_interval:i group_list:s}} external_rp:[{group_list:s \
                override:b}]}} pim6:{enable:b enable_embedded_rp:b rpf_lookup_mode:s \
                if_timer_global:s group_permission:s route6_ageout_time:i \
                ssm_address_space:{group_list:s} spt_threshold:[{threshold:s}] \
                interface:[{description:s dr_priority:i send_bsm:b if_timer:s \
                neighbor_filter:s}] rp:e} igmp:{enable:b dynamic:{interface:[{version:s \
                robustness:s group_filter:s max_groups:s max_sources:s query_profile:s \
                router_alert_policing:b}]} static:[{interface:s group_address:s \
                source_address:s}]} mld:{enable:b dynamic:{interface:[{version:s robustness:s \
                group_filter:s max_groups:s max_sources:s query_profile:s \
                router_alert_policing:b}]} static:[{interface:s group_address:s \
                source_address:s}]} msdp:{enable:b global_timer:s global_authentication:s \
                originator_id:{interface:s ip:s} peer:[{enable:b local_address:{interface:s \
                ip:s} peer_as:s peer_address:{ip:s fqdn:s} authentication:s max_sa:i \
                inbound_sa_filter:s outbound_sa_filter:s}]} interface_group:[{description:s \
                interface:[s] group_permission:{any_source_multicast:[{group_address:s \
                included:b}] source_specific_multicast:[{group_address:s source_address:s \
                included:b}]} igmp:{enable:b version:s mode:s max_query_response_time:i \
                query_interval:i last_member_query_interval:i immediate_leave:b robustness:s \
                max_groups:s max_sources:s router_alert_policing:b} pim:{enable:b \
                assert_interval:i hello_interval:i join_prune_interval:i dr_priority:i \
                bsr_border:b allowed_neighbors:[{}]}}] ssm_address_space:[{group_address:s \
                included:b}] spt_threshold:[{threshold:s}] \
                rp:{local_rp:{static_rp:{interface:s address:s override:b group_addresses:[s]} \
                candidate_rp:{interface:s address:s priority:i advertisement_interval:i \
                group_addresses:[s]}} external_rp:[{group_addresses:[s] override:b}]}} \
                rip:{enable:b default_information_originate:b global_timer:s auth_profile:s \
                redistribution_profile:s global_bfd:{profile:s} \
                global_inbound_distribute_list:{access_list:s} \
                global_outbound_distribute_list:{access_list:s} interface:[{enable:b mode:s \
                split_horizon:s authentication:s bfd:{profile:s} \
                interface_inbound_distribute_list:{access_list:s metric:i} \
                interface_outbound_distribute_list:{access_list:s metric:i}}]} \
                destination_ip_group:[{destination_ip:[s] enabled:b failure_condition:s}]}]",
    ),
    m(
        &["network", "routing-profile", "bgp", "auth-profile"],
        "bgp-auth-profiles",
        "secret:p",
    ),
    m(
        &["network", "routing-profile", "bgp", "address-family-profile"],
        "bgp-address-family-profiles",
        "ipv4:{unicast:{enable:b soft_reconfig_with_stored_info:b \
                add_path:{tx_all_paths:b tx_bestpath_per_AS:b} as_override:b \
                route_reflector_client:b default_originate:b default_originate_map:s \
                allowas_in:{origin:e occurrence:i} maximum_prefix:{num_prefixes:i threshold:i \
                action:{warning_only:e restart:{interval:i}}} next_hop:{self:e self_force:e} \
                remove_private_AS:{all:e replace_AS:e} send_community:{all:e both:e extended:e \
                large:e standard:e} orf:{orf_prefix_list:s<none|both|receive|send>}} \
                multicast:{enable:b soft_reconfig_with_stored_info:b add_path:{tx_all_paths:b \
                tx_bestpath_per_AS:b} as_override:b route_reflector_client:b \
                default_originate:b default_originate_map:s allowas_in:{origin:e occurrence:i} \
                maximum_prefix:{num_prefixes:i threshold:i action:{warning_only:e \
                restart:{interval:i}}} next_hop:{self:e self_force:e} remove_private_AS:{all:e \
                replace_AS:e} send_community:{all:e both:e extended:e large:e standard:e} \
                orf:{orf_prefix_list:s<none|both|receive|send>}}}",
    ),
    m(
        &["network", "routing-profile", "bgp", "filtering-profile"],
        "bgp-filtering-profiles",
        "description:s ipv4:{unicast:{filter_list:{inbound:s outbound:s} \
                inbound_network_filters:{distribute_list:s prefix_list:s} \
                outbound_network_filters:{distribute_list:s prefix_list:s} \
                route_maps:{inbound:s outbound:s} \
                conditional_advertisement:{exist:{advertise_map:s exist_map:s} \
                non_exist:{advertise_map:s non_exist_map:s}} unsuppress_map:s} \
                multicast:{inherit:b filter_list:{inbound:s outbound:s} \
                inbound_network_filters:{distribute_list:s prefix_list:s} \
                outbound_network_filters:{distribute_list:s prefix_list:s} \
                route_maps:{inbound:s outbound:s} \
                conditional_advertisement:{exist:{advertise_map:s exist_map:s} \
                non_exist:{advertise_map:s non_exist_map:s}} unsuppress_map:s}}",
    ),
    m(
        &["network", "routing-profile", "bgp", "redistribution-profile"],
        "bgp-redistribution-profiles",
        "ipv4:{unicast:{static:{enable:b metric:i route_map:s} ospf:{enable:b metric:i \
                route_map:s} connected:{enable:b metric:i route_map:s}}}",
    ),
    m(
        &["network", "routing-profile", "ospf", "auth-profile"],
        "ospf-auth-profiles",
        "password:p md5:[#{key:p preferred:b}]",
    ),
    m(
        &["network", "routing-profile", "filters", "route-maps", "bgp"],
        "bgp-route-maps",
        "description:s route_map:[#{description:s action:s<permit|deny> \
                match:{as_path_access_list:s interface:s regular_community:s origin:s \
                large_community:s tag:i extended_community:s local_preference:i metric:i \
                peer:s<local|none> ipv4:{address:{access_list:s prefix_list:s} \
                next_hop:{access_list:s prefix_list:s} route_source:{access_list:s \
                prefix_list:s}}} set:{atomic_aggregate:b local_preference:i tag:i \
                metric:{action:s<set|add|substract> value:i} weight:i \
                origin:s<none|egp|igp|incomplete> remove_regular_community:s \
                remove_large_community:s originator_id:s aggregator:{as:i router_id:s} \
                ipv4:{source_address:s next_hop:s} aspath_exclude:[i] aspath_prepend:[i] \
                regular_community:[s] overwrite_regular_community:b large_community:[s] \
                overwrite_large_community:b}}]",
    ),
    m(
        &["network", "routing-profile", "filters", "route-maps", "redistribution"],
        "bgp-route-map-redistributions",
        "bgp:{ospf:{route_map:[#{action:s<permit|deny> description:s \
                match:{as_path_access_list:s regular_community:s large_community:s \
                extended_community:s interface:s origin:s metric:i tag:i local_preference:i \
                peer:s<local|none> ipv4:{address:{access_list:s prefix_list:s} \
                next_hop:{access_list:s prefix_list:s} route_source:{access_list:s \
                prefix_list:s}}} set:{metric:{value:i action:s<set|add|subtract>} \
                metric_type:s<type-1|type-2> tag:i}}]} rib:{route_map:[#{action:s<permit|deny> \
                description:s match:{as_path_access_list:s regular_community:s \
                large_community:s extended_community:s interface:s origin:s metric:i tag:i \
                local_preference:i peer:s<local|none> ipv4:{address:{access_list:s \
                prefix_list:s} next_hop:{access_list:s prefix_list:s} \
                route_source:{access_list:s prefix_list:s}}} set:{source_address:s}}]}} \
                ospf:{bgp:{route_map:[#{action:s<permit|deny> description:s match:{interface:s \
                metric:i tag:i address:{access_list:s prefix_list:s} next_hop:{access_list:s \
                prefix_list:s}} set:{atomic_aggregate:b local_preference:i tag:i \
                metric:{action:s<set|add|substract> value:i} weight:i \
                origin:s<none|egp|igp|incomplete> originator_id:s aggregator:{as:i \
                router_id:s} ipv4:{source_address:s next_hop:s} aspath_prepend:[i] \
                regular_community:[s] large_community:[s]}}]} \
                rib:{route_map:[#{action:s<permit|deny> description:s match:{interface:s \
                metric:i tag:i address:{access_list:s prefix_list:s} next_hop:{access_list:s \
                prefix_list:s}} set:{source_address:s}}]}} \
                connected_static:{bgp:{route_map:[#{action:s<permit|deny> description:s \
                match:{interface:s metric:i ipv4:{address:{access_list:s prefix_list:s} \
                next_hop:{access_list:s prefix_list:s}}} set:{atomic_aggregate:b \
                local_preference:i tag:i metric:{action:s<set|add|substract> value:i} weight:i \
                origin:s<none|egp|igp|incomplete> originator_id:s aggregator:{as:i \
                router_id:s} ipv4:{source_address:s next_hop:s} aspath_prepend:[i] \
                regular_community:[s] large_community:[s]}}]} \
                ospf:{route_map:[#{action:s<permit|deny> description:s match:{interface:s \
                metric:i ipv4:{address:{access_list:s prefix_list:s} next_hop:{access_list:s \
                prefix_list:s}}} set:{metric:{action:s<set|add|substract> value:i} \
                metric_type:s<type-1|type-2> tag:i}}]} rib:{route_map:[#{action:s<permit|deny> \
                description:s match:{interface:s metric:i ipv4:{address:{access_list:s \
                prefix_list:s} next_hop:{access_list:s prefix_list:s}}} \
                set:{source_address:s}}]}} description:s",
    ),
    m(
        &["network", "routing-profile", "filters", "access-list"],
        "route-access-lists",
        "description:s type:{ipv4:{ipv4_entry:[#{action:s<deny|permit> \
                source_address:{address:s wildcard:s} destination_address:{address:s \
                wildcard:s}}]}}",
    ),
    m(
        &["network", "routing-profile", "filters", "prefix-list"],
        "route-prefix-lists",
        "description:s type:{ipv4:{ipv4_entry:[#{action:s<deny|permit> \
                prefix:{network:s<any> entry:{network:s greater_than_or_equal:i \
                less_than_or_equal:i}}}]}}",
    ),
    m(
        &["network", "routing-profile", "filters", "community-list"],
        "route-community-lists",
        "description:s type:{regular:{regular_entry:[#{action:s<deny|permit> \
                community:[s]}]} large:{large_entry:[#{action:s<deny|permit> lc_regex:[s]}]} \
                extended:{extended_entry:[#{action:s<deny|permit> lc_regex:[s]}]}}",
    ),
    m(
        &["network", "routing-profile", "filters", "as-path-access-list"],
        "route-path-access-lists",
        "description:s aspath_entry:[#{action:s<deny|permit> aspath_regex:s}]",
    ),
    m(
        &["profiles", "sdwan-path-quality"],
        "sdwan-path-quality-profiles",
        "metric:{latency:{threshold:i sensitivity:s<low|medium|high>} \
                pkt_loss:{threshold:i sensitivity:s<low|medium|high>} jitter:{threshold:i \
                sensitivity:s<low|medium|high>}}",
    ),
    m(
        &["profiles", "sdwan-saas-quality"],
        "sdwan-saas-quality-profiles",
        "monitor_mode:{adaptive:e static_ip:{ip_address:[{probe_interval:i}] \
                fqdn:{fqdn_name:s probe_interval:i}} http_https:{monitored_url:s \
                probe_interval:i}}",
    ),
    m(
        &["profiles", "sdwan-error-correction"],
        "sdwan-error-correction-profiles",
        "activation_threshold:i mode:{forward_error_correction:{ratio:s \
                recovery_duration:i} packet_duplication:{recovery_duration_pd:i}}",
    ),
    m(
        &["profiles", "sdwan-traffic-distribution"],
        "sdwan-traffic-distribution-profiles",
        "traffic_distribution:s<Best Available Path|Top Down Priority|Weighted Session Distribution> \
                link_tags:[{weight:i}]",
    ),
    m(
        &["log-settings", "syslog"],
        "syslog-server-profiles",
        "format:{escaping:{escape_character:s escaped_characters:s} traffic:s threat:s \
                wildfire:s url:s data:s gtp:s sctp:s tunnel:s auth:s userid:s iptag:s \
                decryption:s config:s system:s globalprotect:s hip_match:s correlation:s} \
                server:[{server:s transport:s<UDP|TCP> port:i format:s<BSD|IETF> \
                facility:s<LOG_USER|LOG_LOCAL0|LOG_LOCAL1|LOG_LOCAL2|LOG_LOCAL3|LOG_LOCAL4|LOG_LOCAL5|LOG_LOCAL6|LOG_LOCAL7>}]",
    ),
    m(
        &["log-settings", "http"],
        "http-server-profiles",
        "server:[{address:s protocol:s<HTTP|HTTPS> port:i \
                tls_version:s<1.0|1.1|1.2|1.3> certificate_profile:s \
                http_method:s<GET|POST|PUT|DELETE>}] tag_registration:b format:{config:{name:s \
                url_format:s headers:[{value:s}] params:[{value:s}] payload:s} system:{name:s \
                url_format:s headers:[{value:s}] params:[{value:s}] payload:s} traffic:{name:s \
                url_format:s headers:[{value:s}] params:[{value:s}] payload:s} threat:{name:s \
                url_format:s headers:[{value:s}] params:[{value:s}] payload:s} \
                wildfire:{name:s url_format:s headers:[{value:s}] params:[{value:s}] \
                payload:s} url:{name:s url_format:s headers:[{value:s}] params:[{value:s}] \
                payload:s} data:{name:s url_format:s headers:[{value:s}] params:[{value:s}] \
                payload:s} gtp:{name:s url_format:s headers:[{value:s}] params:[{value:s}] \
                payload:s} sctp:{name:s url_format:s headers:[{value:s}] params:[{value:s}] \
                payload:s} tunnel:{name:s url_format:s headers:[{value:s}] params:[{value:s}] \
                payload:s} auth:{name:s url_format:s headers:[{value:s}] params:[{value:s}] \
                payload:s} userid:{name:s url_format:s headers:[{value:s}] params:[{value:s}] \
                payload:s} iptag:{name:s url_format:s headers:[{value:s}] params:[{value:s}] \
                payload:s} decryption:{name:s url_format:s headers:[{value:s}] \
                params:[{value:s}] payload:s} globalprotect:{name:s url_format:s \
                headers:[{value:s}] params:[{value:s}] payload:s} hip_match:{name:s \
                url_format:s headers:[{value:s}] params:[{value:s}] payload:s} \
                correlation:{name:s url_format:s headers:[{value:s}] params:[{value:s}] \
                payload:s}}",
    ),
    m(
        &["log-settings", "system", "match-list"],
        "system-match-list",
        "description:s filter:s send_to_panorama:b send_email:[s] send_http:[s] \
                send_snmptrap:[s] send_syslog:[s]",
    ),
    m(
        &["log-settings", "config", "match-list"],
        "config-match-list",
        "description:s filter:s send_to_panorama:b send_email:[s] send_http:[s] \
                send_snmptrap:[s] send_syslog:[s]",
    ),
    m(
        &["log-settings", "userid", "match-list"],
        "userid-match-list",
        "description:s filter:s quarantine:b send_to_panorama:b send_email:[s] \
                send_http:[s] send_snmptrap:[s] send_syslog:[s]",
    ),
    m(
        &["log-settings", "hipmatch", "match-list"],
        "hipmatch-match-list",
        "description:s filter:s quarantine:b send_to_panorama:b send_email:[s] \
                send_http:[s] send_snmptrap:[s] send_syslog:[s]",
    ),
    m(
        &["log-settings", "globalprotect", "match-list"],
        "globalprotect-match-list",
        "description:s filter:s quarantine:b send_to_panorama:b send_email:[s] \
                send_http:[s] send_snmptrap:[s] send_syslog:[s]",
    ),
    m(
        &["log-settings", "iptag", "match-list"],
        "iptag-match-list",
        "description:s filter:s quarantine:b send_to_panorama:b send_email:[s] \
                send_http:[s] send_snmptrap:[s] send_syslog:[s]",
    ),
    m(
        &["server-profile", "radius"],
        "radius-server-profiles",
        "protocol:{CHAP:e EAP_TTLS_with_PAP:{anon_outer_id:b radius_cert_profile:s} \
                PAP:e PEAP_MSCHAPv2:{anon_outer_id:b radius_cert_profile:s allow_pwd_change:b} \
                PEAP_with_GTC:{anon_outer_id:b radius_cert_profile:s}} server:[{ip_address:s \
                port:i secret:p}] retries:i timeout:i",
    ),
    m(
        &["server-profile", "ldap"],
        "ldap-server-profiles",
        "base:s bind_dn:s bind_password:p bind_timelimit:s \
                ldap_type:s<active-directory|e-directory|sun|other> retry_interval:i \
                server:[{port:i address:s}] ssl:b verify_server_certificate:b timelimit:i",
    ),
    m(
        &["server-profile", "tacplus"],
        "tacacs-server-profiles",
        "protocol:s<CHAP|PAP> server:[{address:s port:i secret:p}] timeout:i \
                use_single_connection:b",
    ),
    m(
        &["server-profile", "kerberos"],
        "kerberos-server-profiles",
        "server:[{host:s port:i}]",
    ),
    m(
        &["server-profile", "saml-idp"],
        "saml-server-profiles",
        "certificate:s entity_id:s max_clock_skew:i slo_bindings:s<post|redirect> \
                sso_bindings:s<post|redirect> slo_url:s sso_url:s validate_idp_certificate:b \
                want_auth_requests_signed:b",
    ),
    m(
        &["server-profile", "mfa-server-profile"],
        "mfa-servers",
        "mfa_cert_profile:s",
    ),
    m(
        &["scep"],
        "scep-profiles",
        "scep_challenge:{none:e fixed:p dynamic:{username:s password:p \
                otp_server_url:s}} \
                scep_ca_cert:s<Authentication Cookie CA|Forward-Trust-CA|Forward-Trust-CA-ECDSA|Forward-UnTrust-CA|Forward-UnTrust-CA-ECDSA|Global Authentication Cookie CA|GlobalSign-Root-CA|Root CA> \
                scep_client_cert:s<Authentication Cookie CA|Forward-Trust-CA|Forward-Trust-CA-ECDSA|Forward-UnTrust-CA|Forward-UnTrust-CA-ECDSA|Global Authentication Cookie CA|GlobalSign-Root-CA|Root CA> \
                ca_identity_name:s subject:s algorithm:{rsa:{rsa_nbits:s<1024|2048|3072>}} \
                digest:s<sha1|sha256|sha384|sha512> fingerprint:s \
                certificate_attributes:{rfc822name:s dnsname:s uniform_resource_identifier:s} \
                use_as_digital_signature:b use_for_key_encipherment:b scep_url:s",
    ),
    m(
        &["certificate-profile"],
        "certificate-profiles",
        "username_field:{subject:s<common-name> subject_alt:s<email>} domain:s \
                ca_certificates=CA:[{default_ocsp_url:s ocsp_verify_cert:s template_name:s}] \
                crl_receive_timeout:s ocsp_receive_timeout:s cert_status_timeout:s use_crl:b \
                use_ocsp:b block_unknown_cert:b block_timeout_cert:b \
                block_unauthenticated_cert:b block_expired_cert:b",
    ),
    m(
        &["certificate"],
        "certificates",
        "algorithm:s ca:t common_name:s expiry_epoch:s issuer:s public_key:s subject:s",
    ),
    m(
        &["ocsp-responder"],
        "ocsp-responders",
        "host_name:s",
    ),
    m(
        &["ssl-tls-service-profile"],
        "tls-service-profiles",
        "certificate:s protocol_settings:{min_version:s<tls1-0|tls1-1|tls1-2|tls1-3> \
                max_version:s<tls1-0|tls1-1|tls1-2|tls1-3> keyxchg_algo_rsa:b \
                keyxchg_algo_dhe:b keyxchg_algo_ecdhe:b enc_algo_3des:b enc_algo_rc4:b \
                enc_algo_aes_128_cbc:b enc_algo_aes_256_cbc:b enc_algo_aes_128_gcm:b \
                enc_algo_aes_256_gcm:b auth_algo_sha1:b auth_algo_sha256:b auth_algo_sha384:b}",
    ),
    m(
        &["authentication-profile"],
        "authentication-profiles",
        "allow_list:[s] lockout:{failed_attempts:i lockout_time:i} \
                method:{local_database:e saml_idp:{attribute_name_usergroup:s \
                attribute_name_username:s certificate_profile:s enable_single_logout:b \
                request_signing_certificate:s server_profile:s} ldap:{login_attribute:s \
                passwd_exp_days:i server_profile:s} radius:{checkgroup:b server_profile:s} \
                tacplus:{checkgroup:b server_profile:s} kerberos:{realm:s server_profile:s} \
                cloud:{profile_name:s}} multi_factor_auth:{factors:[s] mfa_enable:b} \
                single_sign_on:{kerberos_keytab:p realm:s} user_domain:s \
                username_modifier:s<%USERINPUT%|%USERINPUT%@%USERDOMAIN%|%USERDOMAIN%\\%USERINPUT%>",
    ),
    m(
        &["authentication-sequence"],
        "authentication-sequences",
        "authentication_profiles:[s] use_domain_find_profile:b",
    ),
    m(
        &["local-user-database", "user"],
        "local-users",
        "password=phash:p disabled:b",
    ),
    m(
        &["local-user-database", "user-group"],
        "local-user-groups",
        "user:[s]",
    ),
    single(
        &["ssl-decrypt"],
        "ssl-decryption-settings",
        "ssl_decrypt",
        "forward_trust_certificate:{rsa:s ecdsa:s} forward_untrust_certificate:{rsa:s \
                ecdsa:s} ssl_exclude_cert:[{description:s exclude:b}] root_ca_exclude_list:[s] \
                trusted_root_CA:[s] disabled_ssl_exclude_cert_from_predefined:[s]",
    ),
    m(
        &["profiles", "virus"],
        "wildfire-anti-virus-profiles",
        "description:s packet_capture:b mlav_exception:[{description:s filename:s}] \
                threat_exception:[{notes:s}]",
    ),
    m(
        &["profiles", "spyware"],
        "dns-security-profiles",
        "botnet_domains:{dns_security_categories:[{action:s<default|allow|block|sinkhole> \
                log_level:s<default|none|low|informational|medium|high|critical> \
                packet_capture:s<disable|single-packet|extended-capture>}] \
                lists:[{action:{alert:e allow:e block:e sinkhole:e} \
                packet_capture:s<disable|single-packet|extended-capture>}] \
                sinkhole:{ipv4_address:s ipv6_address:s} whitelist:[{description:s}]}",
    )
    .within("botnet-domains"),
    m(
        &["profiles", "dos-protection"],
        "dos-protection-profiles",
        "type:s<aggregate|classified> description:s flood:{tcp_syn:{red:{alarm_rate:i \
                activate_rate:i maximal_rate:i block:{duration:i}} syn_cookies:{alarm_rate:i \
                activate_rate:i maximal_rate:i block:{duration:i}} enable:b} udp:{enable:b \
                red:{alarm_rate:i activate_rate:i maximal_rate:i block:{duration:i}}} \
                icmp:{enable:b red:{alarm_rate:i activate_rate:i maximal_rate:i \
                block:{duration:i}}} icmpv6:{enable:b red:{alarm_rate:i activate_rate:i \
                maximal_rate:i block:{duration:i}}} other_ip:{enable:b red:{alarm_rate:i \
                activate_rate:i maximal_rate:i block:{duration:i}}}} \
                resource:{sessions:{enabled:b max_concurrent_limit:i}}",
    ),
    m(
        &["profiles", "data-objects"],
        "data-objects",
        "description:s disable_override:s pattern_type:{regex:{pattern:[{regex:s \
                file_type:[s]}]} file_properties:{pattern:[{file_property:s file_type:s \
                property_value:s}]} predefined:{pattern:[{file_type:[s]}]}}",
    ),
    m(
        &["profiles", "data-filtering"],
        "data-filtering-profiles",
        "description:s disable_override:s rules:[{alert_threshold:i application:[s] \
                block_threshold:i data_object:s direction:s file_type:[s] log_severity:s}] \
                data_capture:b",
    ),
    m(
        &["hip-objects"],
        "hip-objects",
        "description:s host_info:{criteria:{domain:{contains:s is:s is_not:s} \
                os:{contains:{Microsoft:s Apple:s Google:s Linux:s Other:s}} \
                client_version:{contains:s is:s is_not:s} host_name:{contains:s is:s is_not:s} \
                host_id:{contains:s is:s is_not:s} managed:b serial_number:{contains:s is:s \
                is_not:s}}} network_info:{criteria:{network:{is:{wifi:{ssid:s} \
                mobile:{carrier:s} unknown:e} is_not:{wifi:{ssid:s} mobile:{carrier:s} \
                ethernet:e unknown:e}}}} patch_management:{criteria:{is_installed:b \
                is_enabled:s<no|yes|not-available> missing_patches:{severity:{greater_equal:i \
                greater_than:i is:i is_not:i less_equal:i less_than:i} patches:[s] \
                check:s<has-any|has-none|has-all>}} vendor:[{product:[s]}] exclude_vendor:b} \
                data_loss_prevention:{criteria:{is_installed:b \
                is_enabled:s<no|yes|not-available>} vendor:[{product:[s]}] exclude_vendor:b} \
                firewall:{criteria:{is_installed:b is_enabled:s<no|yes|not-available>} \
                vendor:[{product:[s]}] exclude_vendor:b} \
                anti_malware:{criteria:{virdef_version:{within:{days:i versions:i} \
                not_within:{days:i versions:i}} product_version:{greater_equal:s \
                greater_than:s is:s is_not:s less_equal:s less_than:s contains:s \
                within:{versions:i} not_within:{versions:i}} is_installed:b \
                real_time_protection:s<no|yes|not-available> last_scan_time:{not_available:e \
                within:{days:i hours:i} not_within:{days:i hours:i}}} vendor:[{product:[s]}] \
                exclude_vendor:b} disk_backup:{criteria:{is_installed:b \
                last_backup_time:{not_available:e within:{days:i hours:i} not_within:{days:i \
                hours:i}}} vendor:[{product:[s]}] exclude_vendor:b} \
                disk_encryption:{criteria:{is_installed:b \
                encrypted_locations:[{encryption_state:{is:s<encrypted|unencrypted|partial|unknown> \
                is_not:s<encrypted|unencrypted|partial|unknown>}}]} vendor:[{product:[s]}] \
                exclude_vendor:b} custom_checks:{criteria:{process_list:[{running:b}] \
                registry_key:[{default_value_data:s negate:b registry_value:[{value_data:s \
                negate:b}]}] plist:[{negate:b key:[{value:s negate:b}]}]}} \
                mobile_device:{criteria:{jailbroken:b disk_encrypted:b passcode_set:b \
                last_checkin_time:{within:{days:i} not_within:{days:i}} imei:{contains:s is:s \
                is_not:s} model:{contains:s is:s is_not:s} phone_number:{contains:s is:s \
                is_not:s} tag:{contains:s is:s is_not:s} applications:{has_malware:{no:e \
                yes:{excludes:[{package:s hash:s}]}} has_unmanaged_app:b includes:[{package:s \
                hash:s}]}}} certificate:{criteria:{certificate_profile:s \
                certificate_attributes:[{value:s}]}}",
    ),
    m(
        &["hip-profiles"],
        "hip-profiles",
        "description:s match:s",
    ),
    m(
        &["dynamic-user-group"],
        "dynamic-user-groups",
        "description:s filter:s tag:[s]",
    ),
    m(
        &["region"],
        "regions",
        "geo_location:{latitude:n longitude:n} address:[s]",
    ),
    m(
        &["threats", "spyware"],
        "anti-spyware-signatures",
        "bugtraq:[s] comment:s cve:[s] default_action:{allow:e alert:e drop:e \
                reset_client:e reset_server:e reset_both:e \
                block_ip:{track_by:s<source-and-destination|source> duration:i}} \
                direction:s<client2server|server2client|both> reference:[s] \
                severity:s<critical|low|high|medium|informational> \
                signature:{combination:{and_condition:[{or_condition:[{threat_id:s}]}] \
                order_free:b time_attribute:{interval:i threshold:i \
                track_by:s<source-and-destination|source|destination>}} \
                standard:[{and_condition:[{or_condition:[{operator:{equal_to:{context:s \
                negate:b qualifier:[{value:s}] value:i} greater_than:{context:s \
                qualifier:[{value:s}] value:i} less_than:{context:s qualifier:[{value:s}] \
                value:i} pattern_match:{context:s negate:b pattern:s \
                qualifier:[{value:s}]}}}]}] comment:s order_free:b \
                scope:s<protocol-data-unit|session>}]} threatname:s vendor:[s]",
    )
    .named("threat_id"),
    m(
        &["threats", "vulnerability"],
        "vulnerability-protection-signatures",
        "affected_host:{client:b server:b} bugtraq:[s] comment:s cve:[s] \
                default_action:{allow:e alert:e drop:e reset_client:e reset_server:e \
                reset_both:e block_ip:{track_by:s<source-and-destination|source> duration:i}} \
                direction:s<client2server|server2client|both> reference:[s] \
                severity:s<critical|low|high|medium|informational> \
                signature:{combination:{and_condition:[{or_condition:[{threat_id:s}]}] \
                order_free:b time_attribute:{interval:i threshold:i \
                track_by:s<source-and-destination|source|destination>}} \
                standard:[{and_condition:[{or_condition:[{operator:{equal_to:{context:s \
                negate:b qualifier:[{value:s}] value:i} greater_than:{context:s \
                qualifier:[{value:s}] value:i} less_than:{context:s qualifier:[{value:s}] \
                value:i} pattern_match:{context:s negate:b pattern:s \
                qualifier:[{value:s}]}}}]}] comment:s order_free:b \
                scope:s<protocol-data-unit|session>}]} threatname:s vendor:[s]",
    )
    .named("threat_id"),
    m(
        &["application"],
        "applications",
        "default:{port:[s] ident_by_ip_protocol:s ident_by_icmp_type:{type:s code:s} \
                ident_by_icmp6_type:{type:s code:s}} category:s subcategory:s technology:s \
                description:s timeout:i tcp_timeout:i udp_timeout:i tcp_half_closed_timeout:i \
                tcp_time_wait_timeout:i risk:i evasive_behavior:b consume_big_bandwidth:b \
                used_by_malware:b able_to_transfer_file:b has_known_vulnerability:b \
                tunnel_other_application:b tunnel_applications:b prone_to_misuse:b \
                pervasive_use:b file_type_ident:b virus_ident:b data_ident:b \
                no_appid_caching:b alg_disable_capability:s parent_app:s signature:[{comment:s \
                scope:s<protocol-data-unit|session> order_free:b \
                and_condition:[{or_condition:[{operator:{pattern_match:{context:s pattern:s \
                qualifier:[{value:s}]} greater_than:{context:s value:i qualifier:[{value:s}]} \
                less_than:{context:s value:i qualifier:[{value:s}]} equal_to:{context:s \
                position:s mask:s value:s}}}]}]}]",
    ),
    m(
        &["pre-rulebase", "application-override", "rules"],
        "app-override-rules",
        "application:s description:s destination:[s] disabled:b from:[s] group_tag:s \
                negate_destination:b negate_source:b port:s protocol:s source:[s] tag:[s] \
                to:[s]",
    ),
    m(
        &["post-rulebase", "application-override", "rules"],
        "app-override-rules-post",
        "application:s description:s destination:[s] disabled:b from:[s] group_tag:s \
                negate_destination:b negate_source:b port:s protocol:s source:[s] tag:[s] \
                to:[s]",
    ),
    m(
        &["pre-rulebase", "qos", "rules"],
        "qos-policy-rules",
        "action:{class:s} description:s disabled:b schedule:s \
                dscp_tos:{any:! codepoints:[{type:{ef:e af:{codepoint:s} cs:{codepoint:s} \
                tos:{codepoint:s} custom:{codepoint:{binary_value:s codepoint_name:s}}}}]}",
    ),
    m(
        &["post-rulebase", "qos", "rules"],
        "qos-policy-rules-post",
        "action:{class:s} description:s disabled:b schedule:s \
                dscp_tos:{any:! codepoints:[{type:{ef:e af:{codepoint:s} cs:{codepoint:s} \
                tos:{codepoint:s} custom:{codepoint:{binary_value:s codepoint_name:s}}}}]}",
    ),
    m(
        &["pre-rulebase", "sdwan", "rules"],
        "sdwan-rules",
        "description:s disabled:b tag:[s] from:[s] to:[s] source:[s] negate_source:b \
                source_user:[s] destination:[s] negate_destination:b application:[s] \
                service:[s] path_quality_profile:s saas_quality_profile:s \
                error_correction_profile:s action:{traffic_distribution_profile:s}",
    ),
    m(
        &["post-rulebase", "sdwan", "rules"],
        "sdwan-rules-post",
        "description:s disabled:b tag:[s] from:[s] to:[s] source:[s] negate_source:b \
                source_user:[s] destination:[s] negate_destination:b application:[s] \
                service:[s] path_quality_profile:s saas_quality_profile:s \
                error_correction_profile:s action:{traffic_distribution_profile:s}",
    ),
    m(
        &["pre-rulebase", "dos", "rules"],
        "dos-protection-rules",
        "description:s disabled:b schedule:s tag:[s] from:{zone:[s] interface:[s]} \
                to:{zone:[s] interface:[s]} source:[s] \
                source_user:[s] destination:[s] service:[s] action:{deny:e allow:e protect:e} \
                protection:{aggregate:{profile:s} \
                classified:{classification-criteria:{address:s<source-ip-only|destination-ip-only|src-dest-ip-both>} \
                profile:s}} log_setting:s",
    ),
    m(
        &["post-rulebase", "dos", "rules"],
        "dos-protection-rules-post",
        "description:s disabled:b schedule:s tag:[s] from:{zone:[s] interface:[s]} \
                to:{zone:[s] interface:[s]} source:[s] \
                source_user:[s] destination:[s] service:[s] action:{deny:e allow:e protect:e} \
                protection:{aggregate:{profile:s} \
                classified:{classification-criteria:{address:s<source-ip-only|destination-ip-only|src-dest-ip-both>} \
                profile:s}} log_setting:s",
    ),
    m(
        &["pre-rulebase", "authentication", "rules"],
        "authentication-rules",
        "authentication_enforcement:s category:[s] description:s destination:[s] \
                destination_hip:[s] disabled:b from:[s] group_tag:s hip_profiles:[s] \
                log_authentication_timeout:b log_setting:s negate_destination:b \
                negate_source:b service:[s] source:[s] source_hip:[s] source_user:[s] tag:[s] \
                timeout:i to:[s]",
    ),
    m(
        &["post-rulebase", "authentication", "rules"],
        "authentication-rules-post",
        "authentication_enforcement:s category:[s] description:s destination:[s] \
                destination_hip:[s] disabled:b from:[s] group_tag:s hip_profiles:[s] \
                log_authentication_timeout:b log_setting:s negate_destination:b \
                negate_source:b service:[s] source:[s] source_hip:[s] source_user:[s] tag:[s] \
                timeout:i to:[s]",
    ),
    m(
        &["pre-rulebase", "network-packet-broker", "rules"],
        "network_packet_broker_rules",
        "description:s group_tag:s from:[s] to:[s] source:[s] destination:[s] \
                application:[s] service:[s] source_user:[s] source_hip:[s] destination_hip:[s] \
                tag:[s] negate_source:b negate_destination:b disabled:b \
                action:{packet_broker_profile:s} traffic_type:{non_tls:b tls_encrypted:b \
                tls_decrypted:b}",
    ),
    m(
        &["post-rulebase", "network-packet-broker", "rules"],
        "network_packet_broker_rules-post",
        "description:s group_tag:s from:[s] to:[s] source:[s] destination:[s] \
                application:[s] service:[s] source_user:[s] source_hip:[s] destination_hip:[s] \
                tag:[s] negate_source:b negate_destination:b disabled:b \
                action:{packet_broker_profile:s} traffic_type:{non_tls:b tls_encrypted:b \
                tls_decrypted:b}",
    ),
    single(
        &["deviceconfig", "system"],
        "service-settings",
        "services",
        "dns_setting:{servers:{primary:s secondary:s} dns_proxy_object:s} \
                fqdn_refresh_time:i fqdn_stale_entry_timeout:i \
                ntp_servers:{primary_ntp_server:{ntp_server_address:s \
                authentication_type:{none:e symmetric_key:{key_id:i \
                algorithm:{md5:{authentication_key:p} sha1:{authentication_key:p}}} \
                autokey:e}} secondary_ntp_server:{ntp_server_address:s \
                authentication_type:{none:e symmetric_key:{key_id:i \
                algorithm:{md5:{authentication_key:p} sha1:{authentication_key:p}}} \
                autokey:e}}} update_server:s server_verification:b secure_proxy_server:s \
                secure_proxy_port:i secure_proxy_user:s secure_proxy_password:p \
                lcaas_use_proxy:b inline_cloud_proxy:b",
    ),
    single(
        &["deviceconfig", "system"],
        "general-settings",
        "general",
        "domain:s login_banner:s ack_login_banner:b ssl_tls_service_profile:s locale:s \
                geo_location:{latitude:s longitude:s} timezone:s",
    ),
    single(
        &["deviceconfig", "system"],
        "management-interface",
        "management_interface",
        "speed_duplex:s mtu:i ip_address:s netmask:s default_gateway:s \
                mgmt_type=type:{static:e dhcp_client:{send_hostname:b send_client_id:b \
                accept_dhcp_hostname:b accept_dhcp_domain:b}} service:{disable_http:b \
                disable_https:b disable_telnet:b disable_ssh:b disable_icmp:b disable_snmp:b \
                disable_userid_service:b disable_userid_syslog_listener_ssl:b \
                disable_userid_syslog_listener_udp:b disable_http_ocsp:b} \
                permitted_ip:[{description:s}]",
    ),
    single(
        &["deviceconfig", "system"],
        "authentication-settings",
        "authentication",
        "authentication_profile:s certificate_profile:s accounting_server_profile:s",
    ),
    single(
        &["deviceconfig", "system", "motd-and-banner"],
        "motd-banner-settings",
        "motd_and_banner",
        "motd_enable:b message:s motd_do_not_display_again:b motd_title:s \
                motd_color:s<color1|color2|color3|color4|color5|color6|color7|color8|color9|color10|color11|color12|color13|color14|color15|color16|color17> \
                severity:s<warning|question|error|info> banner_header:s \
                banner_header_color:s<color1|color2|color3|color4|color5|color6|color7|color8|color9|color10|color11|color12|color13|color14|color15|color16|color17> \
                banner_header_text_color:s<color1|color2|color3|color4|color5|color6|color7|color8|color9|color10|color11|color12|color13|color14|color15|color16|color17> \
                banner_header_footer_match:b banner_footer:s \
                banner_footer_color:s<color1|color2|color3|color4|color5|color6|color7|color8|color9|color10|color11|color12|color13|color14|color15|color16|color17> \
                banner_footer_text_color:s<color1|color2|color3|color4|color5|color6|color7|color8|color9|color10|color11|color12|color13|color14|color15|color16|color17>",
    ),
    single(
        &["deviceconfig", "system", "update-schedule"],
        "update-schedule",
        "update_schedule",
        "threats:{recurring:{none:e every_30_mins:{at:i \
                action:s<download-only|download-and-install> disable_new_content:b} \
                hourly:{at:i action:s<download-only|download-and-install> \
                disable_new_content:b} daily:{at:s \
                action:s<download-only|download-and-install> disable_new_content:b} \
                weekly:{day_of_week:s<sunday|monday|tuesday|wednesday|thursday|friday|saturday> \
                at:s action:s<download-only|download-and-install> disable_new_content:b} \
                threshold:i new_app_threshold:i sync_to_peer:b}} anti_virus:{recurring:{none:e \
                hourly:{at:i action:s<download-only|download-and-install>} daily:{at:s \
                action:s<download-only|download-and-install>} \
                weekly:{day_of_week:s<sunday|monday|tuesday|wednesday|thursday|friday|saturday> \
                at:s action:s<download-only|download-and-install>} threshold:i \
                sync_to_peer:b}} wildfire:{recurring:{none:e real_time:e \
                every_min:{action:s<download-only|download-and-install> sync_to_peer:b} \
                every_15_mins:{at:i action:s<download-only|download-and-install> \
                sync_to_peer:b} every_30_mins:{at:i \
                action:s<download-only|download-and-install> sync_to_peer:b} every_hour:{at:i \
                action:s<download-only|download-and-install> sync_to_peer:b}}}",
    ),
    single(
        &["deviceconfig", "system", "route"],
        "service-route",
        "route",
        "service:[{source:{interface:s address:s} source_v6:{interface:s address:s}}] \
                destination:[{source:{interface:s address:s}}]",
    ),
    single(
        &["deviceconfig", "setting"],
        "general-settings",
        "general.setting",
        "management:{auto_acquire_commit_lock:b enable_certificate_expiration_check:b} \
                auto_mac_detect:b tunnel_acceleration:b fail_open:b",
    ),
    single(
        &["deviceconfig", "setting", "session"],
        "session-settings",
        "session_settings",
        "icmpv6_rate_limit:{bucket_size:i packet_rate:i} ipv6_firewalling:b erspan:b \
                dhcp_bcast_session_on:b nat64:{ipv6_min_network_mtu:i} \
                nat:{dipp_oversub:s<1x|2x|4x|8x>} icmp_unreachable_rate:i \
                accelerated_aging_enable:b accelerated_aging_threshold:i \
                accelerated_aging_scaling_factor:i packet_buffer_protection_enable:b \
                packet_buffer_protection_monitor_only:b packet_buffer_protection_alert:i \
                packet_buffer_protection_activate:i packet_buffer_protection_block_countdown:i \
                packet_buffer_protection_block_hold_time:i \
                packet_buffer_protection_block_duration_time:i \
                packet_buffer_protection_use_latency:b \
                packet_buffer_protection_latency_alert:i \
                packet_buffer_protection_latency_activate:i \
                packet_buffer_protection_latency_max_tolerate:i \
                packet_buffer_protection_latency_block_countdown:i \
                multicast_route_setup_buffering:b max_pending_mcast_pkts_per_session:i",
    ),
    single(
        &["deviceconfig", "setting", "session"],
        "session-timeouts",
        "session_timeouts",
        "timeout_default:i timeout_discard_default:i timeout_discard_tcp:i \
                timeout_discard_udp:i timeout_icmp:i timeout_scan:i timeout_tcp:i \
                timeout_tcphandshake:i timeout_tcpinit:i timeout_tcp_half_closed:i \
                timeout_tcp_time_wait:i timeout_tcp_unverified_rst:i timeout_udp:i \
                timeout_captive_portal:i",
    ),
    single(
        &["deviceconfig", "setting", "config"],
        "session-settings",
        "session_settings.config",
        "rematch:b",
    ),
    single(
        &["deviceconfig", "setting", "jumbo-frame"],
        "session-settings",
        "session_settings.jumbo_frame",
        "mtu:i",
    ),
    single(
        &["deviceconfig", "setting", "tcp"],
        "tcp-settings",
        "tcp",
        "bypass_exceed_oo_queue:b allow_challenge_ack:b check_timestamp_option:b \
                asymmetric_path:s<drop|bypass> urgent_data:s<clear|oobinline> drop_zero_flag:b \
                strip_mptcp_option:b siptcp_cleartext_proxy:s<0|2|3> tcp_retransmit_scan:b",
    ),
    single(
        &["deviceconfig", "setting", "ctd"],
        "content-id-settings",
        "content_id",
        "tcp_bypass_exceed_queue:b udp_bypass_exceed_queue:b x_forwarded_for:s \
                strip_x_fwd_for:b extended_capture_segment:i allow_http_range:b \
                allow_forward_decrypted_content:b",
    ),
    single(
        &["deviceconfig", "setting", "application"],
        "content-id-settings",
        "content_id.application",
        "bypass_exceed_queue:b",
    ),
    single(
        &["deviceconfig", "plugins", "vm_series"],
        "autoscale",
        "",
        "azure_advanced_metrics:{enable:b instrumentation_key:p update_interval:i} \
                aws_cloudwatch:{enabled:b name:s timeout:i} gcp_cloudwatch:{enabled:b \
                update_interval:i}",
    ),
    single(
        &["captive-portal"],
        "authentication-portals",
        "",
        "authentication_profile:s certificate_profile:s gp_udp_port:i idle_timer:i \
                tls_service_profile=ssl-tls-service-profile:s timer:i",
    ),
];

/// Elements of a container that are read for the folder itself and are no
/// collection: they are not reported as left out.
const FOLDER_ELEMENTS: &[&str] = &["description", "reference-templates"];

/// Elements that are known and not converted, with the reason the report
/// gives.
const NOT_CONVERTED: &[(&[&str], &str)] = &[
    (&["reports"], "SCM has no reports in folder config"),
    (
        &["report-group"],
        "SCM has no report groups in folder config",
    ),
    (
        &["email-scheduler"],
        "SCM has no email schedules in folder config",
    ),
    (
        &["pdf-summary"],
        "SCM has no PDF summary reports in folder config",
    ),
    (
        &["import"],
        "it assigns interfaces and routers to a virtual system, and SCM has no virtual systems",
    ),
    (
        &["mgt-config"],
        "administrators and their password hashes are no SCM folder config",
    ),
    (
        &["pre-rulebase", "default-security-rules"],
        "SCM has no collection for the default intrazone and interzone rules",
    ),
    (
        &["post-rulebase", "default-security-rules"],
        "SCM has no collection for the default intrazone and interzone rules",
    ),
    (
        &["devices"],
        "device assignments are not config of a folder",
    ),
    (
        &["authorization-code"],
        "a license authorization code is not folder config",
    ),
];

/// Why a field is left out, for the fields where "SCM has no field for it"
/// says too little.
const LEFT_OUT_REASONS: &[(&str, &str)] = &[
    (
        "rules/action/default",
        "the API takes the default action of a rule as a rule without `action` (seen \
         live), so the rule is written without one",
    ),
    (
        "virus",
        "the group also names a WildFire analysis profile, and SCM names one WildFire and \
         antivirus profile per group",
    ),
    (
        "decoder",
        "SCM has no antivirus decoder actions; the profile's other fields are converted",
    ),
    ("private-key", "a private key never goes into a snapshot"),
    (
        "deviceconfig/system/panorama",
        "SCM manages the firewalls itself",
    ),
    (
        "deviceconfig/system/hostname",
        "the host name belongs to one firewall",
    ),
    (
        "target",
        "it names no firewall, so the rule applies to every firewall of its folder as it did \
         in Panorama",
    ),
    (
        "group-tag",
        "SCM security, NAT, decryption, PBF, QoS, SD-WAN, and DoS rules have no group tag",
    ),
    (
        "match-list/send-to-panorama",
        "SCM has no Panorama to forward to",
    ),
];

/// Fields of converted rules that name a zone or an interface, which a
/// template defines: the collection, the kind, and the path of the field.
const TEMPLATE_REFS: &[(&str, &str, &str)] = &[
    ("security-rules", "zones", "from"),
    ("security-rules", "zones", "to"),
    ("security-rules-post", "zones", "from"),
    ("security-rules-post", "zones", "to"),
    ("decryption-rules", "zones", "from"),
    ("decryption-rules", "zones", "to"),
    ("decryption-rules-post", "zones", "from"),
    ("decryption-rules-post", "zones", "to"),
    ("nat-rules", "zones", "from"),
    ("nat-rules", "zones", "to"),
    ("nat-rules-post", "zones", "from"),
    ("nat-rules-post", "zones", "to"),
    ("nat-rules", "interfaces", "to_interface"),
    ("nat-rules-post", "interfaces", "to_interface"),
    (
        "nat-rules",
        "interfaces",
        "source_translation.dynamic_ip_and_port.interface_address.interface",
    ),
    (
        "nat-rules-post",
        "interfaces",
        "source_translation.dynamic_ip_and_port.interface_address.interface",
    ),
    (
        "nat-rules",
        "interfaces",
        "source_translation.dynamic_ip.fallback.interface_address.interface",
    ),
    (
        "nat-rules-post",
        "interfaces",
        "source_translation.dynamic_ip.fallback.interface_address.interface",
    ),
    ("app-override-rules", "zones", "from"),
    ("app-override-rules", "zones", "to"),
    ("app-override-rules-post", "zones", "from"),
    ("app-override-rules-post", "zones", "to"),
    ("authentication-rules", "zones", "from"),
    ("authentication-rules", "zones", "to"),
    ("authentication-rules-post", "zones", "from"),
    ("authentication-rules-post", "zones", "to"),
    ("dos-protection-rules", "zones", "from.zone"),
    ("dos-protection-rules", "zones", "to.zone"),
    ("dos-protection-rules-post", "zones", "from.zone"),
    ("dos-protection-rules-post", "zones", "to.zone"),
    ("dos-protection-rules", "interfaces", "from.interface"),
    ("dos-protection-rules", "interfaces", "to.interface"),
    ("dos-protection-rules-post", "interfaces", "from.interface"),
    ("dos-protection-rules-post", "interfaces", "to.interface"),
    ("sdwan-rules", "zones", "from"),
    ("sdwan-rules", "zones", "to"),
    ("sdwan-rules-post", "zones", "from"),
    ("sdwan-rules-post", "zones", "to"),
    ("network_packet_broker_rules", "zones", "from"),
    ("network_packet_broker_rules", "zones", "to"),
    ("network_packet_broker_rules-post", "zones", "from"),
    ("network_packet_broker_rules-post", "zones", "to"),
    ("pbf-rules", "zones", "from.zone"),
    ("pbf-rules-post", "zones", "from.zone"),
    ("pbf-rules", "interfaces", "from.interface"),
    ("pbf-rules-post", "interfaces", "from.interface"),
    ("pbf-rules", "interfaces", "action.forward.egress_interface"),
    (
        "pbf-rules-post",
        "interfaces",
        "action.forward.egress_interface",
    ),
];

/// Records the zones and interfaces that `items` of `collection` name and
/// that the folder and the folders above it do not define (`defined`).
/// `any` names no zone, and a value that starts with `$` is a variable.
fn note_template_names(
    collection: &'static str,
    items: &[Value],
    defined: &BTreeMap<&'static str, BTreeSet<String>>,
    below: (&str, &BTreeMap<&'static str, BTreeSet<String>>),
    report: &mut Report,
) {
    let (folder, below) = below;
    for (c, kind, path) in TEMPLATE_REFS.iter().filter(|(c, _, _)| *c == collection) {
        for item in items {
            let mut at = item;
            for part in path.split('.') {
                at = &at[part];
            }
            let names: Vec<&str> = match at {
                Value::String(n) => vec![n.as_str()],
                Value::Array(list) => list.iter().filter_map(Value::as_str).collect(),
                _ => Vec::new(),
            };
            let known = defined.get(kind);
            for name in names.into_iter().filter(|n| {
                *n != "any" && !n.starts_with('$') && !known.is_some_and(|k| k.contains(*n))
            }) {
                // A name that folders below define is no name the
                // conversion lacks: it is only not listed here.
                if below.get(kind).is_some_and(|b| b.contains(name)) {
                    report
                        .template_names_below
                        .entry((c, kind, folder.to_string()))
                        .or_default()
                        .insert(name.to_string());
                    continue;
                }
                report
                    .template_names
                    .entry((c, kind))
                    .or_default()
                    .insert(name.to_string());
            }
        }
    }
}

/// The variable types of the SCM spec (`variables`, `type`).
const VARIABLE_TYPES: &[&str] = &[
    "percent",
    "count",
    "ip-netmask",
    "zone",
    "ip-range",
    "ip-wildcard",
    "device-priority",
    "device-id",
    "egress-max",
    "as-number",
    "fqdn",
    "port",
    "link-tag",
    "group-id",
    "rate",
    "router-id",
    "qos-profile",
    "timer",
];

/// PAN-OS tag colors by code. There is no `color18` (pan-os-python's
/// `Tag.color_code`), and the names are the `color` enum of the SCM spec.
const COLORS: &[(&str, &str)] = &[
    ("color1", "Red"),
    ("color2", "Green"),
    ("color3", "Blue"),
    ("color4", "Yellow"),
    ("color5", "Copper"),
    ("color6", "Orange"),
    ("color7", "Purple"),
    ("color8", "Gray"),
    ("color9", "Light Green"),
    ("color10", "Cyan"),
    ("color11", "Light Gray"),
    ("color12", "Blue Gray"),
    ("color13", "Lime"),
    ("color14", "Black"),
    ("color15", "Gold"),
    ("color16", "Brown"),
    ("color17", "Olive"),
    ("color19", "Maroon"),
    ("color20", "Red-Orange"),
    ("color21", "Yellow-Orange"),
    ("color22", "Forest Green"),
    ("color23", "Turquoise Blue"),
    ("color24", "Azure Blue"),
    ("color25", "Cerulean Blue"),
    ("color26", "Midnight Blue"),
    ("color27", "Medium Blue"),
    ("color28", "Cobalt Blue"),
    ("color29", "Violet Blue"),
    ("color30", "Blue Violet"),
    ("color31", "Medium Violet"),
    ("color32", "Medium Rose"),
    ("color33", "Lavender"),
    ("color34", "Orchid"),
    ("color35", "Thistle"),
    ("color36", "Peach"),
    ("color37", "Salmon"),
    ("color38", "Magenta"),
    ("color39", "Red Violet"),
    ("color40", "Mahogany"),
    ("color41", "Burnt Sienna"),
    ("color42", "Chestnut"),
];

/// The type of one field of a shape.
#[derive(Debug, Clone, PartialEq)]
enum Ty {
    /// `s`: the element's text.
    Str,
    /// `s<a|b>`: the element's text when it is one of these values (the
    /// enum of the spec). An empty element is left out without a line.
    Enum(Vec<String>),
    /// `p`: a secret; the snapshot holds `snapshot::SECRET_PLACEHOLDER`.
    Secret,
    /// `b`: `yes` or `no`, as a boolean.
    Bool,
    /// `i`: a non-negative integer.
    Int,
    /// `n`: a decimal number, kept as written.
    Number,
    /// `t`: `yes` or `no`, as the text `true` or `false`.
    BoolText,
    /// `e`: the element's presence, as an empty object (`<allow/>`).
    Empty,
    /// `[s]`: the text of each `member` child.
    Strings,
    /// `[i]`: each `member` child as an integer.
    Ints,
    /// `{...}`: an object with these fields.
    Object(Vec<Field>),
    /// `[{...}]`: each `entry` child as an object with its `name`; with
    /// `[#{...}]` the name is an integer (a sequence number).
    Entries(Vec<Field>, bool),
    /// `@color`: a tag color code (`color13`) as its SCM name (`Lime`).
    Color,
    /// `@override`: a service timeout override; `no` leaves the field out.
    Override,
    /// `!`: an element `refusal` checks or another mapping converts; it is
    /// not written and not reported.
    Checked,
}

#[derive(Debug, Clone, PartialEq)]
struct Field {
    /// The SCM key.
    key: String,
    /// The Panorama element name.
    xml: String,
    ty: Ty,
}

/// Parses a shape: fields separated by whitespace, each `key:type` or
/// `key=xml-name:type`. Without `=xml-name` the element name is the key with
/// `_` written as `-`. Types are `s`, `s<a|b>`, `p`, `b`, `i`, `n`, `t`,
/// `e`, `[s]`, `[i]`, `{fields}`, `[{fields}]`, `[#{fields}]`, `@color`,
/// `@override`, and `!` (see `Ty`). Panics
/// on a malformed shape; a test parses every one of `MAPPINGS`.
fn parse_fields(shape: &str) -> Vec<Field> {
    let chars: Vec<char> = shape.chars().collect();
    let mut at = 0;
    let fields = fields_at(&chars, &mut at);
    assert!(at == chars.len(), "unbalanced `}}` in a shape at {at}");
    fields
}

fn fields_at(chars: &[char], at: &mut usize) -> Vec<Field> {
    let mut fields = Vec::new();
    loop {
        while chars.get(*at).is_some_and(|c| c.is_whitespace()) {
            *at += 1;
        }
        match chars.get(*at) {
            None | Some('}') => return fields,
            _ => {}
        }
        let start = *at;
        while chars.get(*at).is_some_and(|c| *c != ':') {
            *at += 1;
        }
        let name: String = chars[start..*at].iter().collect();
        *at += 1;
        let (key, xml) = match name.split_once('=') {
            Some((key, xml)) => (key.to_string(), xml.to_string()),
            None => (name.clone(), name.replace('_', "-")),
        };
        let ty = ty_at(chars, at);
        assert!(
            !fields.iter().any(|f: &Field| f.xml == xml),
            "element {xml} twice in one shape"
        );
        fields.push(Field { key, xml, ty });
    }
}

fn ty_at(chars: &[char], at: &mut usize) -> Ty {
    let rest: String = chars[*at..].iter().take(9).collect();
    let simple = [
        ("[s]", Ty::Strings),
        ("[i]", Ty::Ints),
        ("@color", Ty::Color),
        ("@override", Ty::Override),
        ("s", Ty::Str),
        ("p", Ty::Secret),
        ("b", Ty::Bool),
        ("i", Ty::Int),
        ("n", Ty::Number),
        ("t", Ty::BoolText),
        ("e", Ty::Empty),
        ("!", Ty::Checked),
    ];
    if rest.starts_with("s<") {
        *at += 2;
        let start = *at;
        while chars.get(*at).is_some_and(|c| *c != '>') {
            *at += 1;
        }
        assert!(chars.get(*at) == Some(&'>'), "unclosed `<` in a shape");
        let values: String = chars[start..*at].iter().collect();
        *at += 1;
        return Ty::Enum(values.split('|').map(str::to_string).collect());
    }
    for (token, ty) in simple {
        if rest.starts_with(token) {
            *at += token.chars().count();
            return ty;
        }
    }
    let (open, entries, numbered) = match () {
        _ if rest.starts_with("[#{") => (3, true, true),
        _ if rest.starts_with("[{") => (2, true, false),
        _ if rest.starts_with('{') => (1, false, false),
        _ => panic!("unknown type in a shape at {}", *at),
    };
    *at += open;
    let fields = fields_at(chars, at);
    assert!(chars.get(*at) == Some(&'}'), "unclosed `{{` in a shape");
    *at += 1;
    if entries {
        assert!(chars.get(*at) == Some(&']'), "`[{{` closed without `]`");
        *at += 1;
        Ty::Entries(fields, numbered)
    } else {
        Ty::Object(fields)
    }
}

/// How `convert` names the folders.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// The folder `shared` goes to.
    pub shared_folder: String,
    /// When set, the snapshot also defines the shared folder below this
    /// one, so an import creates it when the tenant lacks it.
    pub shared_parent: Option<String>,
    /// Device group name to folder name.
    pub device_groups: Vec<(String, String)>,
    /// Put in front of the folder name of every device group that
    /// `device_groups` does not name.
    pub prefix: String,
    /// The tenant folder the top device groups are defined below. `None`
    /// means `DEFAULT_DEVICE_GROUP_PARENT` when `shared` goes to the root,
    /// and the shared folder otherwise.
    pub device_group_parent: Option<String>,
    /// `--device-group`: the Panorama names of the device groups to
    /// convert. Empty means every device group. A named group brings the
    /// groups below it, and `shared` and the groups above it come along,
    /// because the selected ones inherit from them.
    pub only_groups: Vec<String>,
    /// `--device-group-only`: `shared` and the groups above the selected
    /// ones keep their folders and lose their content.
    pub selected_only: bool,
    /// `--shared-needed`: `shared` and the groups above the selected ones
    /// keep their rules and, of the objects they define themselves, only
    /// the ones something kept names.
    pub shared_needed: bool,
    /// `--create-parents`: define every element of a `device_groups` folder
    /// path but the first one when that one is the root, the shared folder,
    /// or the device-group parent.
    pub create_parents: bool,
    /// Objects to leave out of the conversion (`--exclude`):
    /// `<collection>/<name>` for every folder, or
    /// `<folder>/<collection>/<name>` for one converted folder.
    pub exclude: Vec<String>,
}

impl Options {
    /// The folder the top device groups are defined below.
    pub fn group_parent(&self) -> &str {
        match &self.device_group_parent {
            Some(parent) => parent,
            None if self.shared_folder == ROOT_FOLDER => DEFAULT_DEVICE_GROUP_PARENT,
            None => &self.shared_folder,
        }
    }
}

/// What a conversion found that is worth a line, besides the snapshot.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Report {
    /// The converted folders, parents first, with the container each came
    /// from.
    pub folders: Vec<(String, String)>,
    /// Items per folder and collection.
    pub counts: BTreeMap<(String, &'static str), usize>,
    /// Fields left out, by collection and Panorama path, with a count.
    pub left_out: BTreeMap<(&'static str, String), usize>,
    /// Values the shape could not read (a `b` that is not `yes` or `no`),
    /// by collection and path.
    pub bad_values: BTreeMap<(&'static str, String), usize>,
    /// Attribute names left out, with a count.
    pub attributes: BTreeMap<String, usize>,
    /// One line per element, entry, or template area not converted.
    pub not_converted: Vec<String>,
    /// One line per device group whose template objects are converted into
    /// other folders than its own (`template_items`).
    pub placed: Vec<String>,
    /// Lines of the default output about where the conversion put things
    /// and what that means in the tenant.
    pub notes: Vec<String>,
    /// Lines of the default output about something an import may fail on.
    pub warnings: Vec<String>,
    /// Names of zones and interfaces that converted rules name and that the
    /// conversion does not define in the rule's folder or above it, by
    /// collection and kind.
    pub template_names: BTreeMap<(&'static str, &'static str), BTreeSet<String>>,
    /// The zones and interfaces that the rules of a folder name and that
    /// the conversion defines only in folders below that folder (a zone
    /// that followed its interface down, `place_dependents`), by rule
    /// collection, kind, and the folder of the rules.
    pub template_names_below: BTreeMap<(&'static str, &'static str, String), BTreeSet<String>>,
    /// The objects that the rules of a folder name and that
    /// `place_dependents` moved to folders below that folder's line, by rule
    /// collection, the collection of the object, and the folder of the
    /// rules.
    pub moved_names: BTreeMap<(&'static str, &'static str, String), BTreeSet<String>>,
    /// With `--device-group`: what each folder is in the selection
    /// (`ROLE_SELECTED`, `ROLE_ABOVE`, or `ROLE_FOLDER_ONLY`). Empty
    /// without the flag.
    pub roles: BTreeMap<String, &'static str>,
    /// With `--device-group`: the number of device groups left out.
    pub left_out_groups: usize,
    /// The template stacks and templates that only left-out device groups
    /// (or, with `--device-group-only`, groups that keep only their folder)
    /// reference. They are left out by the user's choice, so they get no
    /// line about a stack no device group references.
    pub left_templates: BTreeSet<String>,
    /// With `--device-group-only`: the objects that converted objects name
    /// through a registry reference and that only `shared` or a device
    /// group whose content was left out defines, by the collection of the
    /// object that names them and the collection they are in.
    pub left_out_names: BTreeMap<(&'static str, &'static str), BTreeSet<String>>,
    /// With `--shared-needed`: the objects of a folder above a selected one
    /// that nothing kept names, by folder and collection.
    pub needed_left_out: BTreeMap<(String, &'static str), BTreeSet<String>>,
    /// The objects of `REFERENCED_KINDS` that no converted rule or object
    /// names through a field the conversion follows, by folder and
    /// collection (certificates apart, in `certificates`).
    pub unused: BTreeMap<(String, &'static str), BTreeSet<String>>,
    /// The converted certificates by folder, each with whether a converted
    /// object names it.
    pub certificates: BTreeMap<String, Vec<(String, bool)>>,
    /// What `--exclude` left out, as `<folder>/<collection>/<name>`.
    pub excluded: Vec<String>,
}

impl Report {
    /// The number of lines `render` with `verbose` gives about what was not
    /// converted.
    pub fn not_converted_count(&self) -> usize {
        self.not_converted.len()
            + self.left_out.len()
            + self.bad_values.len()
            + usize::from(!self.attributes.is_empty())
    }

    /// The text `convert` prints to stderr: the folders, the counts, the
    /// zones and interfaces the tenant must have, and one line that counts
    /// what was not converted, or with `verbose` a line for each of those.
    /// Every name goes through `printable`.
    pub fn render(&self, verbose: bool) -> String {
        let mut out = String::new();
        out.push_str("folders:\n");
        for (folder, from) in &self.folders {
            let role = match self.roles.get(folder) {
                Some(role) => format!(", {role}"),
                None => String::new(),
            };
            out.push_str(&format!(
                "  {} (from {}{role})\n",
                printable(folder),
                printable(from)
            ));
        }
        if self.left_out_groups > 0 {
            out.push_str(&format!(
                "  left out: {} device group(s) that --device-group does not cover\n",
                self.left_out_groups
            ));
        }
        out.push_str("converted:\n");
        let mut by_folder: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for ((folder, collection), n) in self.counts.iter().filter(|(_, n)| **n > 0) {
            by_folder
                .entry(folder)
                .or_default()
                .push(format!("{collection} {n}"));
        }
        for (folder, _) in &self.folders {
            let line = match by_folder.get(folder.as_str()) {
                Some(parts) => parts.join(", "),
                None => "nothing".to_string(),
            };
            out.push_str(&format!("  {}: {line}\n", printable(folder)));
        }
        for ((collection, kind), names) in &self.template_names {
            let names: Vec<String> = names
                .iter()
                .map(|n| format!("`{}`", printable(n)))
                .collect();
            out.push_str(&format!(
                "needed: {collection} name the {kind} {}, which the conversion does not define \
                 in the folder of the rule or above it; the tenant must have them there\n",
                names.join(", ")
            ));
        }
        for ((collection, target), names) in &self.left_out_names {
            let names: Vec<String> = names
                .iter()
                .map(|n| format!("`{}`", printable(n)))
                .collect();
            out.push_str(&format!(
                "needed: {collection} name the {target} {}, which `shared` or a device group \
                 above defines and --device-group-only left out; the tenant must have them in \
                 the folder of the object that names them or above it\n",
                names.join(", ")
            ));
        }
        for ((collection, kind, folder), names) in &self.template_names_below {
            let names: Vec<String> = names
                .iter()
                .map(|n| format!("`{}`", printable(n)))
                .collect();
            out.push_str(&format!(
                "needed: {collection} of folder `{}` name the {kind} {}, which the conversion \
                 defines only in folders below that folder, so the folder of the rule does not \
                 list them; a lab tenant took rules that name a zone their folder does not list\n",
                printable(folder),
                names.join(", ")
            ));
        }
        for ((collection, target, folder), names) in &self.moved_names {
            let names: Vec<String> = names
                .iter()
                .map(|n| format!("`{}`", printable(n)))
                .collect();
            out.push_str(&format!(
                "needed: {collection} of folder `{}` name the {target} {}, which went to the \
                 folders below that define what they name, so the folder of the rule does not \
                 list them; the tenant must have them in that folder or above it, or the rule \
                 names whatever the tenant holds under that name\n",
                printable(folder),
                names.join(", ")
            ));
        }
        if !self.excluded.is_empty() {
            let names: Vec<String> = self.excluded.iter().map(|n| printable(n)).collect();
            out.push_str(&format!(
                "excluded: {} object(s) left out with --exclude: {}\n",
                names.len(),
                names.join(", ")
            ));
        }
        for (folder, certs) in &self.certificates {
            let list = |named: bool| -> String {
                let names: Vec<String> = certs
                    .iter()
                    .filter(|(_, n)| *n == named)
                    .map(|(name, _)| format!("`{}`", printable(name)))
                    .collect();
                match names.is_empty() {
                    true => "none".to_string(),
                    false => names.join(", "),
                }
            };
            out.push_str(&format!(
                "certificates: folder `{}` holds {} certificate(s), converted without their \
                 private keys, and an import never writes a certificate, so the tenant must \
                 have the ones that are used. Named by converted objects: {}. Not named \
                 through a field the conversion follows: {}\n",
                printable(folder),
                certs.len(),
                list(true),
                list(false)
            ));
        }
        let unused: usize = self.unused.values().map(BTreeSet::len).sum();
        if unused > 0 && !verbose {
            out.push_str(&format!(
                "unused: {unused} object(s) that nothing in use names through a field the \
                 conversion follows (--verbose lists them; check one before you leave it out \
                 with --exclude)\n"
            ));
        }
        if verbose {
            for ((folder, collection), names) in &self.unused {
                let names: Vec<String> = names
                    .iter()
                    .map(|n| format!("`{}`", printable(n)))
                    .collect();
                out.push_str(&format!(
                    "unused: {}/{collection}: nothing in use names {} through a field the \
                     conversion follows. In use is a converted rule, other config, and what \
                     they name; an object only unused objects name is unused too. A few \
                     fields and expressions are not followed, and a rule that was not \
                     converted names nothing, so check before you leave one out\n",
                    printable(folder),
                    names.join(", ")
                ));
            }
        }
        for line in &self.notes {
            out.push_str(&format!("note: {line}\n"));
        }
        for line in &self.warnings {
            out.push_str(&format!("warning: {line}\n"));
        }
        if !verbose {
            let n = self.not_converted_count();
            if n > 0 {
                out.push_str(&format!(
                    "{n} Panorama parts or fields were not converted, most of them because SCM \
                     has no equivalent; run with --verbose to list them\n"
                ));
            }
            return out;
        }
        for line in &self.placed {
            out.push_str(&format!("placed: {line}\n"));
        }
        for line in &self.not_converted {
            out.push_str(&format!("not converted: {line}\n"));
        }
        for ((folder, collection), names) in &self.needed_left_out {
            let names: Vec<String> = names
                .iter()
                .map(|n| format!("`{}`", printable(n)))
                .collect();
            out.push_str(&format!(
                "left out: {}/{collection} (--shared-needed): {}\n",
                printable(folder),
                names.join(", ")
            ));
        }
        for ((collection, path), n) in &self.left_out {
            let why = LEFT_OUT_REASONS
                .iter()
                .find(|(p, _)| p == path)
                .map_or("SCM has no field for it", |(_, why)| why);
            out.push_str(&format!(
                "left out: {collection}: field `{}` ({n}), because {why}\n",
                printable(path)
            ));
        }
        for ((collection, path), n) in &self.bad_values {
            out.push_str(&format!(
                "left out: {collection}: field `{}` ({n}), whose value has an unexpected form\n",
                printable(path)
            ));
        }
        if !self.attributes.is_empty() {
            let parts: Vec<String> = self
                .attributes
                .iter()
                .map(|(name, n)| format!("`{}` ({n})", printable(name)))
                .collect();
            out.push_str(&format!(
                "left out: the XML attributes {}\n",
                parts.join(", ")
            ));
        }
        out
    }
}

/// A converted config: the snapshot as `export` would hold it in memory,
/// and the report.
pub struct Converted {
    pub manifest: Manifest,
    pub files: Vec<(String, &'static str, Vec<Value>)>,
    pub report: Report,
}

/// What `Report::roles` says of a folder a `--device-group` names or that
/// is below a named one.
pub const ROLE_SELECTED: &str = "selected";
/// Of a folder that is converted in full because a selected one is below
/// it.
pub const ROLE_ABOVE: &str = "above a selected device group";
/// Of a folder that `--device-group-only` keeps without its content.
pub const ROLE_FOLDER_ONLY: &str = "above a selected device group, folder only";
/// Of a folder that `--shared-needed` keeps with its rules and the objects
/// something kept names.
pub const ROLE_NEEDED: &str = "above a selected device group, needed objects only";

/// One container of the config and the folder it becomes.
struct Container<'a> {
    element: Option<&'a Element>,
    /// `shared` or `device group <name>`.
    from: String,
    folder: String,
    /// The converted folder above this one, whose objects it sees. For a
    /// top device group that is the shared folder, also when the tenant
    /// has a folder between the two that the conversion does not hold.
    parent: Option<String>,
    /// The tenant folder this one is defined below, when the snapshot
    /// defines it at all.
    below: Option<String>,
    description: Option<String>,
}

/// The collections a converted snapshot holds, in rank order: every target
/// of `MAPPINGS` and `variables`.
fn held_collections() -> Vec<&'static Collection> {
    let mut names: BTreeSet<&str> = MAPPINGS.iter().map(|m| m.collection).collect();
    names.insert("variables");
    client::all_collections()
        .filter(|c| names.contains(c.name))
        .collect()
}

/// True when `name` is usable as an SCM container name: the pattern
/// `^[a-zA-Z\d\-_\. ]+$` and at most 64 characters (the objects spec).
pub fn is_folder_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= MAX_FOLDER_NAME
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '))
}

/// Converts the parsed config.
pub fn convert(root: &Element, opts: &Options) -> Result<Converted> {
    if root.name != "config" {
        bail!("the root element is not `config`, so this is no PAN-OS config");
    }
    if root.at(&["devices", "entry", "device-group"]).is_none() && root.child("shared").is_none() {
        bail!("the config has neither `shared` nor device groups, so this is no Panorama config");
    }
    let mut report = Report::default();
    let (mut containers, omitted, parents_defined) = containers(root, opts, &mut report)?;
    let held = held_collections();
    let mut files: Vec<(String, &'static str, Vec<Value>)> = Vec::new();
    let variables = variables(root, &containers, &mut report);
    let TemplateItems {
        items: templates,
        folders: added,
    } = template_items(root, &containers, variables, &mut report);
    // A folder for the own firewalls of a device group goes right after the
    // group, so parents still come first.
    for (group, name) in added.into_iter().rev() {
        let parent = containers[group].folder.clone();
        let from = format!(
            "the template config Panorama pushed to the firewalls assigned directly to {}",
            containers[group].from
        );
        let folder = Container {
            element: None,
            description: Some(format!(
                "scmuggler convert: {from}, which the folders below cannot see"
            )),
            from,
            folder: name,
            below: Some(parent.clone()),
            parent: Some(parent),
        };
        if let Some(role) = report.roles.get(&containers[group].folder).copied() {
            report.roles.insert(folder.folder.clone(), role);
        }
        containers.insert(group + 1, folder);
    }
    if let Some(parent) = &opts.shared_parent {
        if containers.iter().any(|c| c.folder == *parent) {
            bail!(
                "--shared-parent `{}` is a folder this conversion defines below the shared \
                 folder, so the folders would form a loop",
                printable(parent)
            );
        }
    }
    // The folders for a group's own firewalls are known only now.
    if let Some(parent) = &opts.device_group_parent {
        let defined = containers
            .iter()
            .skip(1)
            .any(|c| c.folder.eq_ignore_ascii_case(parent));
        if defined {
            bail!(
                "--device-group-parent `{}` is a folder this conversion defines below a device \
                 group, so the folders would form a loop",
                printable(parent)
            );
        }
    }
    refuse_converted_in_paths(&containers, opts)?;
    let dirs = folders::dir_names(containers.iter().map(|c| c.folder.as_str()))?;
    // Each folder's own items, by collection.
    let mut own: Vec<BTreeMap<&'static str, Vec<Value>>> = Vec::new();
    // How many items of each collection a container's own Panorama element
    // gave, which come before the template items in `own`.
    let mut walked: Vec<BTreeMap<&'static str, usize>> = Vec::new();
    for container in &containers {
        let mut walker = Walker::new(&container.folder, &container.from);
        if let Some(element) = container.element {
            walker.walk(element, &[], None, false, &mut report);
        }
        let mut items = walker.finish();
        walked.push(items.iter().map(|(c, list)| (*c, list.len())).collect());
        for (collection, list) in templates.get(&container.folder).into_iter().flatten() {
            let mine = items.entry(collection).or_default();
            let taken: HashSet<String> = mine.iter().map(item_key).collect();
            for item in list {
                if taken.contains(&item_key(item)) {
                    report.not_converted.push(format!(
                        "{collection} `{}` of folder `{}`: the device group and its template both \
                         define it; the device group's is kept",
                        printable(shown_key(&item_key(item))),
                        printable(&container.folder)
                    ));
                    continue;
                }
                mine.push(item.clone());
            }
        }
        own.push(items);
    }
    let still_named = exclude_objects(
        &containers,
        &mut own,
        &mut walked,
        &opts.exclude,
        &mut report,
    )?;
    keep_needed(&containers, &mut own, &walked, &mut report);
    warn_still_named(&containers, &own, still_named, &mut report);
    note_unused(&containers, &own, &mut report);
    place_dependents(&containers, &mut own, &mut report);
    rename_interfaces(&containers, &mut own, &mut report);
    link_profiles(&containers, &mut own, &mut report);
    substitute_predefined_profiles(&containers, &mut own, &mut report);
    drop_default_actions(&mut own);
    normalize_sinkholes(&mut own, &mut report);
    let lines: Vec<Vec<usize>> = lineages(&containers);
    let mut lowers: Vec<Vec<usize>> = vec![Vec::new(); containers.len()];
    for (d, line) in lines.iter().enumerate() {
        for &a in line.iter().filter(|&&a| a != d) {
            lowers[a].push(d);
        }
    }
    for (at, container) in containers.iter().enumerate() {
        let defined = names_in(&own, &lines[at]);
        let below = names_in(&own, &lowers[at]);
        for c in &held {
            let found = own[at].get(c.name).map(Vec::as_slice).unwrap_or_default();
            report
                .counts
                .insert((container.folder.clone(), c.name), found.len());
            let below = (container.folder.as_str(), &below);
            note_template_names(c.name, found, &defined, below, &mut report);
        }
    }
    note_left_out_names(&containers, &own, &omitted, &lines, &mut report);
    // As in a tenant's listing, a folder's file also holds the copies of
    // what the folders above it define, the folder nearest the root first
    // and before the folder's own rules. A post rulebase gets no copies,
    // because the order of a post listing with inherited rules was never
    // seen.
    for (at, dir) in dirs.iter().enumerate() {
        let line = &lines[at];
        for c in &held {
            let inherits = c.rulebase() != Some(client::Rulebase::Post);
            let mut raw: Vec<Value> = Vec::new();
            for &i in line.iter().filter(|&&i| inherits || i == at) {
                raw.extend(own[i].get(c.name).into_iter().flatten().cloned());
            }
            files.push((dir.clone(), c.name, snapshot::canonicalize(raw, c)));
        }
    }
    // A collection that an export reads only on request (the application
    // and threat catalogs, pages of predefined entries per folder) is held
    // only when the conversion has an object of it: an import reads every
    // collection the manifest lists for every folder, which took over an
    // hour for a snapshot that named `applications` and held none (seen
    // live on 2026-12-15).
    let held: Vec<&'static Collection> = held
        .into_iter()
        .filter(|c| {
            !client::ON_REQUEST_PATHS.iter().any(|o| o.name == c.name)
                || files
                    .iter()
                    .any(|(_, name, items)| *name == c.name && !items.is_empty())
        })
        .collect();
    files.retain(|(_, name, _)| held.iter().any(|c| c.name == *name));
    note_placement(&containers, &own, opts, &mut report);
    let definitions = folder_definitions(&containers, &parents_defined);
    let setup = scope::SETUP
        .collection(scope::SETUP_FOLDERS)
        .expect("the setup API has folders");
    files.push((
        snapshot::tenant_dir(scope::SETUP.name),
        setup.name,
        setup.canonicalize(definitions),
    ));
    report.folders = containers
        .iter()
        .map(|c| (c.folder.clone(), c.from.clone()))
        .collect();
    let names = |ordered: bool| -> Vec<String> {
        let held = held.iter().filter(|c| c.ordered || !ordered);
        held.map(|c| c.name.to_string()).collect()
    };
    let manifest = Manifest {
        tsg_id: TSG_ID.to_string(),
        exported_at: crate::export::now_rfc3339(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        folders: containers
            .iter()
            .zip(&dirs)
            .map(|(c, dir)| FolderEntry {
                name: c.folder.clone(),
                dir: dir.clone(),
                listed_as: None,
                unavailable: Vec::new(),
            })
            .collect(),
        skipped_folders: Vec::new(),
        filter: containers.iter().map(|c| c.folder.clone()).collect(),
        ordered_collections: names(true),
        collections: names(false),
        before_discovery: false,
        snippets: None,
        tenant: Some(vec![TenantEntry {
            api: scope::SETUP.name.to_string(),
            collections: vec![setup.name.to_string()],
            unavailable: Vec::new(),
        }]),
        converted_from: Some(SOURCE.to_string()),
        snippet_filter: Vec::new(),
        without_predefined: None,
        files: None,
    };
    not_converted_outside(root, &mut report);
    Ok(Converted {
        manifest,
        files,
        report,
    })
}

/// The key items of one collection merge by: the name, or the threat id,
/// or "" for a settings object.
fn item_key(v: &Value) -> String {
    ["name", "threat_id"]
        .iter()
        .find_map(|k| v[*k].as_str())
        .unwrap_or_default()
        .to_string()
}

/// How report lines name an item: its key, or `settings` for a settings
/// object.
fn shown_key(key: &str) -> &str {
    match key {
        "" => client::SINGLE_NAME,
        k => k,
    }
}

/// An item without its `folder`, for comparing the copies two folders hold.
fn without_folder(v: &Value) -> Value {
    let mut v = v.clone();
    if let Value::Object(m) = &mut v {
        m.remove("folder");
    }
    v
}

/// The content of an item without its `folder`, as text that compares and
/// hashes cheaply.
fn content_of(v: &Value) -> String {
    json::to_string(&without_folder(v))
}

/// The `oneOf` choices of the mapped shapes, by the PAN-OS element that
/// holds them (for a named entry, the list it sits in): each choice is a
/// list of branches, and each branch the elements it consists of. Derived
/// from the `oneOf` groups of the spec's request schemas, plus the static
/// route next hops and the interface modes the spec leaves out.
const CHOICES: &[(&str, &[&[&str]])] = &[
    (
        "action",
        &[
            &["allow"],
            &["alert"],
            &["drop"],
            &["reset-client"],
            &["reset-server"],
            &["reset-both"],
            &["block-ip"],
        ],
    ),
    (
        "action",
        &[
            &["default"],
            &["allow"],
            &["alert"],
            &["drop"],
            &["reset-client"],
            &["reset-server"],
            &["reset-both"],
            &["block-ip"],
        ],
    ),
    ("action", &[&["forward"], &["discard"], &["no-pbf"]]),
    (
        "action",
        &[
            &["allow"],
            &["alert"],
            &["block"],
            &["duration", "track-by"],
        ],
    ),
    ("action", &[&["warning-only"], &["restart"]]),
    (
        "action",
        &[&["alert"], &["allow"], &["block"], &["sinkhole"]],
    ),
    ("action", &[&["deny"], &["allow"], &["protect"]]),
    (
        "address",
        &[&["ip-netmask"], &["ip-range"], &["ip-wildcard"], &["fqdn"]],
    ),
    ("address", &[&["address-type"], &["container-type"]]),
    ("address-group", &[&["static"], &["dynamic"]]),
    ("address-group", &[&["group-type"], &["container-type"]]),
    ("affected-host", &[&["client"], &["server"]]),
    (
        "aggregate-ethernet",
        &[
            &["layer2"],
            &["layer3"],
            &["virtual-wire"],
            &["ha"],
            &["tap"],
            &["decrypt-mirror"],
        ],
    ),
    (
        "algorithm",
        &[&["rsa-number-of-bits"], &["ecdsa-number-of-bits"]],
    ),
    (
        "algorithm",
        &[
            &["ip-modulo"],
            &["ip-hash"],
            &["weighted-round-robin"],
            &["balanced-round-robin"],
        ],
    ),
    ("allowas-in", &[&["origin"], &["occurrence"]]),
    ("auth-profile", &[&["password"], &["md5"]]),
    ("authentication", &[&["pre-shared-key"], &["certificate"]]),
    (
        "authentication-type",
        &[&["none"], &["symmetric-key"], &["autokey"]],
    ),
    ("bgp", &[&["ospf"], &["rib"]]),
    (
        "certificate-attributes",
        &[
            &["rfc822name"],
            &["dnsname"],
            &["uniform-resource-identifier"],
        ],
    ),
    ("class-bandwidth-type", &[&["mbps"], &["percentage"]]),
    ("client-version", &[&["contains"], &["is"], &["is-not"]]),
    ("connected-static", &[&["bgp"], &["ospf"], &["rib"]]),
    (
        "contains",
        &[
            &["Microsoft"],
            &["Apple"],
            &["Google"],
            &["Linux"],
            &["Other"],
        ],
    ),
    (
        "default",
        &[
            &["port"],
            &["ident-by-ip-protocol"],
            &["ident-by-icmp-type"],
            &["ident-by-icmp6-type"],
        ],
    ),
    (
        "default-action",
        &[
            &["allow"],
            &["alert"],
            &["drop"],
            &["reset-client"],
            &["reset-server"],
            &["reset-both"],
            &["block-ip"],
        ],
    ),
    ("dns-setting", &[&["servers"], &["dns-proxy-object"]]),
    ("domain", &[&["contains"], &["is"], &["is-not"]]),
    ("encryption-state", &[&["is"], &["is-not"]]),
    (
        "ethernet",
        &[
            &["aggregate-group"],
            &["tap"],
            &["layer2"],
            &["layer3"],
            &["virtual-wire"],
            &["ha"],
            &["decrypt-mirror"],
            &["log-card"],
        ],
    ),
    ("fallback", &[&["translated-address"], &["interface"]]),
    ("fallback", &[&["ip"], &["floating-ip"]]),
    ("from", &[&["zone"], &["interface"]]),
    ("has-malware", &[&["no"], &["yes"]]),
    ("host-id", &[&["contains"], &["is"], &["is-not"]]),
    ("host-name", &[&["contains"], &["is"], &["is-not"]]),
    ("imei", &[&["contains"], &["is"], &["is-not"]]),
    ("interface", &[&["server"], &["relay"]]),
    ("ipsec-crypto-profiles", &[&["esp"], &["ah"]]),
    ("is", &[&["wifi"], &["mobile"], &["unknown"]]),
    (
        "is-not",
        &[&["wifi"], &["mobile"], &["ethernet"], &["unknown"]],
    ),
    (
        "last-backup-time",
        &[&["not-available"], &["within"], &["not-within"]],
    ),
    ("last-checkin-time", &[&["within"], &["not-within"]]),
    (
        "last-scan-time",
        &[&["not-available"], &["within"], &["not-within"]],
    ),
    ("layer3", &[&["ip"], &["dhcp-client"], &["pppoe"]]),
    ("layer3", &[&["ip"], &["dhcp-client"]]),
    ("lease", &[&["unlimited"], &["timeout"]]),
    ("link-type", &[&["broadcast"], &["p2p"], &["p2mp"]]),
    ("local-rp", &[&["static-rp"], &["candidate-rp"]]),
    ("lifesize", &[&["kb"], &["mb"], &["gb"], &["tb"]]),
    (
        "lifetime",
        &[&["seconds"], &["minutes"], &["hours"], &["days"]],
    ),
    (
        "method",
        &[
            &["local-database"],
            &["saml-idp"],
            &["ldap"],
            &["radius"],
            &["tacplus"],
            &["kerberos"],
            &["cloud"],
        ],
    ),
    (
        "mfa-vendor-type",
        &[
            &["okta-adaptive-v1"],
            &["ping-identity-v1"],
            &["rsa-securid-access-v1"],
            &["duo-security-v2"],
        ],
    ),
    ("mgmt-type", &[&["static"], &["dhcp-client"]]),
    (
        "mode",
        &[&["forward-error-correction"], &["packet-duplication"]],
    ),
    ("model", &[&["contains"], &["is"], &["is-not"]]),
    (
        "monitor-mode",
        &[&["adaptive"], &["static-ip"], &["http-https"]],
    ),
    (
        "network",
        &[
            &["tap"],
            &["virtual-wire"],
            &["layer2"],
            &["layer3"],
            &["tunnel"],
            &["external"],
        ],
    ),
    ("network", &[&["is"], &["is-not"]]),
    ("next-hop", &[&["self"], &["self-force"]]),
    (
        "nexthop",
        &[
            &["ip-address"],
            &["ipv6-address"],
            &["fqdn"],
            &["next-vr"],
            &["next-lr"],
            &["discard"],
            &["receive"],
            &["tunnel"],
        ],
    ),
    ("not-within", &[&["days"], &["versions"]]),
    ("not-within", &[&["days"], &["hours"]]),
    (
        "operator",
        &[
            &["pattern-match"],
            &["greater-than"],
            &["less-than"],
            &["equal-to"],
        ],
    ),
    ("ospf", &[&["bgp"], &["rib"]]),
    ("peer-address", &[&["ip"], &["fqdn"], &["dynamic"]]),
    ("phone-number", &[&["contains"], &["is"], &["is-not"]]),
    ("prefix", &[&["network"], &["entry"]]),
    (
        "product-version",
        &[
            &["greater-equal"],
            &["greater-than"],
            &["is"],
            &["is-not"],
            &["less-equal"],
            &["less-than"],
            &["contains"],
            &["within"],
            &["not-within"],
        ],
    ),
    ("protection", &[&["aggregate"], &["classified"]]),
    ("protocol", &[&["tcp"], &["udp"]]),
    ("protocol", &[&["number"], &["tcp"], &["udp"]]),
    (
        "protocol",
        &[
            &["CHAP"],
            &["EAP-TTLS-with-PAP"],
            &["PAP"],
            &["PEAP-MSCHAPv2"],
            &["PEAP-with-GTC"],
        ],
    ),
    ("recurring", &[&["weekly"], &["daily"]]),
    (
        "recurring",
        &[
            &["five-minute"],
            &["hourly"],
            &["daily"],
            &["weekly"],
            &["monthly"],
        ],
    ),
    (
        "recurring",
        &[
            &["none"],
            &["every-30-mins"],
            &["hourly"],
            &["daily"],
            &["weekly"],
        ],
    ),
    (
        "recurring",
        &[&["none"], &["hourly"], &["daily"], &["weekly"]],
    ),
    (
        "recurring",
        &[
            &["none"],
            &["real-time"],
            &["every-min"],
            &["every-15-mins"],
            &["every-30-mins"],
            &["every-hour"],
        ],
    ),
    (
        "redistribution",
        &[&["bgp"], &["ospf"], &["connected-static"]],
    ),
    ("remove-private-AS", &[&["all"], &["replace-AS"]]),
    ("scan-white-list", &[&["ipv4"], &["ipv6"]]),
    ("scep-challenge", &[&["none"], &["fixed"], &["dynamic"]]),
    ("schedule-type", &[&["recurring"], &["non-recurring"]]),
    (
        "send-community",
        &[
            &["all"],
            &["both"],
            &["extended"],
            &["large"],
            &["standard"],
        ],
    ),
    ("serial-number", &[&["contains"], &["is"], &["is-not"]]),
    ("service", &[&["source"], &["source-v6"]]),
    (
        "severity",
        &[
            &["greater-equal"],
            &["greater-than"],
            &["is"],
            &["is-not"],
            &["less-equal"],
            &["less-than"],
        ],
    ),
    ("signature", &[&["combination"], &["standard"]]),
    (
        "source-translation",
        &[&["translated-address"], &["interface"]],
    ),
    ("source-translation", &[&["ip"], &["floating-ip"]]),
    ("static-ip", &[&["ip-address"], &["fqdn"]]),
    ("tag", &[&["contains"], &["is"], &["is-not"]]),
    ("tagging", &[&["no-tag"], &["tag"]]),
    ("tcp-syn", &[&["red"], &["syn-cookies"]]),
    (
        "type",
        &[
            &["predefined-ip"],
            &["predefined-url"],
            &["ip"],
            &["domain"],
            &["url"],
            &["imsi"],
            &["imei"],
        ],
    ),
    (
        "type",
        &[&["ssl-forward-proxy"], &["ssl-inbound-inspection"]],
    ),
    ("type", &[&["regular"], &["large"], &["extended"]]),
    ("type", &[&["normal"], &["stub"], &["nssa"]]),
    (
        "type",
        &[&["ibgp"], &["ebgp"], &["ibgp-confed"], &["ebgp-confed"]],
    ),
    ("type", &[&["ef"], &["af"], &["cs"], &["tos"], &["custom"]]),
    ("units", &[&["ip"], &["dhcp-client"]]),
    ("user-defined", &[&["ip"], &["ascii"], &["hex"]]),
    ("virdef-version", &[&["within"], &["not-within"]]),
    ("within", &[&["days"], &["versions"]]),
    ("within", &[&["days"], &["hours"]]),
];

/// The (choice, branch) pairs an element named `name` belongs to below an
/// element of context `ctx`.
fn choices_of<'c>(ctx: &'c str, name: &'c str) -> impl Iterator<Item = (usize, usize)> + 'c {
    CHOICES
        .iter()
        .enumerate()
        .filter(move |(_, (c, _))| *c == ctx)
        .flat_map(move |(i, (_, branches))| {
            branches
                .iter()
                .position(|b| b.contains(&name))
                .map(|b| (i, b))
        })
}

/// The key a merge finds a child by: its element name and `name` attribute.
fn child_key(e: &Element) -> (String, Option<String>) {
    (e.name.clone(), e.attr("name").map(str::to_string))
}

/// True when a merge descends into `e` instead of keeping it whole: it holds
/// children and is no member list.
fn is_branch(e: &Element) -> bool {
    !e.children.is_empty() && e.children.iter().all(|c| c.name != "member")
}

/// Merges the children of `other` into `base`, whose context (`CHOICES`)
/// is `ctx`: a child `base` lacks is added, and one both have (same name and
/// same `name` attribute) is merged when both hold named children, so `base`
/// wins on every leaf and on every member list. A child of a choice whose
/// other branch `base` holds is left out, so a choice is never mixed. This
/// is how a template stack overrides its templates and an earlier template
/// overrides a later one.
fn merge_into(base: &mut Element, other: &Element, ctx: &str) {
    let mut index: HashMap<(String, Option<String>), usize> = base
        .children
        .iter()
        .enumerate()
        .map(|(i, c)| (child_key(c), i))
        .collect();
    let held: Vec<(usize, usize)> = match CHOICES.iter().any(|(c, _)| *c == ctx) {
        true => base
            .children
            .iter()
            .flat_map(|c| choices_of(ctx, &c.name).collect::<Vec<_>>())
            .collect(),
        false => Vec::new(),
    };
    for oc in &other.children {
        let lost = choices_of(ctx, &oc.name)
            .any(|(choice, branch)| held.iter().any(|(c, b)| *c == choice && *b != branch));
        if lost {
            continue;
        }
        let key = child_key(oc);
        match index.get(&key) {
            Some(&i) => {
                let inner = match oc.name.as_str() {
                    "entry" => base.name.clone(),
                    name => name.to_string(),
                };
                let bc = &mut base.children[i];
                if is_branch(bc) && is_branch(oc) {
                    merge_into(bc, oc, &inner);
                }
            }
            None => {
                index.insert(key, base.children.len());
                base.children.push(oc.clone());
            }
        }
    }
}

/// Records `scope` as the owner of every named entry in `e` (the first
/// entry level of each branch), at its path below `path`.
fn record_owners(e: &Element, path: &str, scope: &str, owners: &mut HashMap<String, String>) {
    if e.name == "entry" {
        owners.insert(path.to_string(), scope.to_string());
        return;
    }
    for c in &e.children {
        let part = match c.name.as_str() {
            "entry" => c.attr("name").unwrap_or_default(),
            name => name,
        };
        record_owners(c, &join(path, part), scope, owners);
    }
}

/// Merges one scope of a template (a virtual system, or the template's
/// shared area) into `base`. Containers merge, but a named entry is a whole
/// object: one `base` already has is kept, and one of another content is a
/// line in `conflicts` that names both scopes.
fn merge_scopes(
    base: &mut Element,
    other: &Element,
    path: &str,
    scope: &str,
    owners: &mut HashMap<String, String>,
    conflicts: &mut Vec<String>,
) {
    let mut index: HashMap<(String, Option<String>), usize> = base
        .children
        .iter()
        .enumerate()
        .map(|(i, c)| (child_key(c), i))
        .collect();
    for oc in &other.children {
        let part = match oc.name.as_str() {
            "entry" => oc.attr("name").unwrap_or_default(),
            name => name,
        };
        let at = join(path, part);
        match index.get(&child_key(oc)) {
            None => {
                index.insert(child_key(oc), base.children.len());
                base.children.push(oc.clone());
                record_owners(oc, &at, scope, owners);
            }
            Some(&i) if oc.name == "entry" => {
                if base.children[i] != *oc {
                    let owner = owners.get(&at).map_or("an earlier scope", String::as_str);
                    conflicts.push(format!(
                        "`{}` of {scope} differs from the one of {owner}, which is kept",
                        printable(&at)
                    ));
                }
            }
            Some(&i) => {
                if is_branch(&base.children[i]) && is_branch(oc) {
                    merge_scopes(&mut base.children[i], oc, &at, scope, owners, conflicts);
                }
            }
        }
    }
}

/// One template's config as one element that `MAPPINGS` reads: the
/// children of every virtual system, of `config/shared`, the other areas of
/// `config/devices/entry` (`network`, `deviceconfig`), and every other
/// child of `config`. Objects of one name in two scopes are not mixed: a
/// virtual system's wins (PAN-OS resolves a name to it), the first virtual
/// system wins over a later one, and each conflict is returned as a line.
fn flatten_template(t: &Element) -> (Element, Vec<String>) {
    let mut out = Element {
        name: "config".to_string(),
        ..Element::default()
    };
    let mut owners: HashMap<String, String> = HashMap::new();
    let mut conflicts: Vec<String> = Vec::new();
    let Some(config) = t.child("config") else {
        return (out, conflicts);
    };
    let wrap = |e: &Element| Element {
        children: vec![e.clone()],
        ..Element::default()
    };
    let devices = config.children.iter().filter(|p| p.name == "devices");
    let device_entries: Vec<&Element> = devices
        .flat_map(|d| d.children.iter().filter(|e| e.name == "entry"))
        .collect();
    for device in &device_entries {
        for vsys in device
            .children
            .iter()
            .filter(|a| a.name == "vsys")
            .flat_map(|a| a.children.iter().filter(|e| e.name == "entry"))
        {
            let scope = format!(
                "virtual system `{}`",
                printable(vsys.attr("name").unwrap_or_default())
            );
            merge_scopes(&mut out, vsys, "", &scope, &mut owners, &mut conflicts);
        }
    }
    for part in &config.children {
        match part.name.as_str() {
            "devices" => {}
            "shared" => merge_scopes(
                &mut out,
                part,
                "",
                "the template's shared area",
                &mut owners,
                &mut conflicts,
            ),
            _ => merge_scopes(
                &mut out,
                &wrap(part),
                "",
                "the template",
                &mut owners,
                &mut conflicts,
            ),
        }
    }
    for device in &device_entries {
        for area in device.children.iter().filter(|a| a.name != "vsys") {
            merge_scopes(
                &mut out,
                &wrap(area),
                "",
                "the template",
                &mut owners,
                &mut conflicts,
            );
        }
    }
    (out, conflicts)
}

/// The stacks and templates of a config, each template flattened once.
struct Templates<'a> {
    stacks: HashMap<&'a str, &'a Element>,
    templates: HashMap<&'a str, &'a Element>,
    flat: HashMap<String, Element>,
    /// The names of the stacks and templates read.
    used: BTreeSet<String>,
}

impl<'a> Templates<'a> {
    fn of(root: &'a Element) -> Templates<'a> {
        let index = |list: &str| -> HashMap<&'a str, &'a Element> {
            let mut out = HashMap::new();
            for e in root.entries(&["devices", "entry", list]) {
                if let Some(name) = e.attr("name") {
                    out.entry(name).or_insert(e);
                }
            }
            out
        };
        Templates {
            stacks: index("template-stack"),
            templates: index("template"),
            flat: HashMap::new(),
            used: BTreeSet::new(),
        }
    }

    /// The flattened config of a stack's own config (`stack` true) or of a
    /// template, flattened on first use, with its scope conflicts reported.
    fn flat(&mut self, name: &str, stack: bool, report: &mut Report) -> Option<&Element> {
        let key = format!("{}{name}", if stack { "s:" } else { "t:" });
        if !self.flat.contains_key(&key) {
            let source = match stack {
                true => self.stacks.get(name)?,
                false => self.templates.get(name)?,
            };
            let (element, conflicts) = flatten_template(source);
            let kind = if stack { "template stack" } else { "template" };
            for line in conflicts {
                report
                    .not_converted
                    .push(format!("{kind} `{}`: {line}", printable(name)));
            }
            self.used.insert(name.to_string());
            self.flat.insert(key.clone(), element);
        }
        self.flat.get(&key)
    }

    /// The merged config a device group gets through one reference: a
    /// template stack's own config, then its templates in stack order, or
    /// one template, with a label for report lines.
    fn root(&mut self, reference: &str, report: &mut Report) -> Option<(Element, String)> {
        if let Some(stack) = self.stacks.get(reference).copied() {
            let mut merged = self.flat(reference, true, report)?.clone();
            for t in stack
                .child("templates")
                .map(Element::members)
                .unwrap_or_default()
            {
                if let Some(template) = self.flat(t, false, report) {
                    merge_into(&mut merged, template, "config");
                }
            }
            return Some((merged, format!("template stack `{}`", printable(reference))));
        }
        let template = self.flat(reference, false, report)?.clone();
        Some((template, format!("template `{}`", printable(reference))))
    }
}

/// The items each device group folder gets from its templates, and its
/// variables (`vars`).
///
/// A folder gets the config of the template stacks (and templates) its
/// `reference-templates` names, each reference converted once, the first
/// reference winning an object; another one with other content is a line.
/// In Panorama a firewall gets only its own stack, while in SCM a folder
/// lists everything the folders above it define, so the config is placed so
/// that no folder sees template config of a folder above it while it holds
/// template config of its own: an object of a folder stays there only when
/// every folder below it that holds template config holds the same object
/// with the same content. Every other object goes, as copies, to the
/// topmost folders below it that neither hold template config nor have a
/// folder below them that does, and one line counts them for the folder
/// (whose own firewalls do not get them). When there is no such folder they
/// go to a new folder for the group's own firewalls, unless the group is
/// converted only because a selected one is below it (`ROLE_ABOVE`): then
/// they are left out with a note. Then an object a folder above
/// already holds with the same content is dropped, because the folder lists
/// it as a copy. A stack or template no device group references is
/// reported.
fn template_items(
    root: &Element,
    containers: &[Container],
    mut vars: BTreeMap<String, Vec<Value>>,
    report: &mut Report,
) -> TemplateItems {
    let mut templates = Templates::of(root);
    let mut cache: HashMap<String, Option<BTreeMap<&'static str, Vec<Value>>>> = HashMap::new();
    let n = containers.len();
    let mut orig: Vec<BTreeMap<&'static str, Vec<Value>>> = vec![BTreeMap::new(); n];
    for (at, c) in containers.iter().enumerate() {
        let Some(element) = c.element.filter(|_| c.parent.is_some()) else {
            continue;
        };
        let refs = element.child("reference-templates").map(Element::members);
        let mut combined: BTreeMap<&'static str, Vec<Value>> = BTreeMap::new();
        let mut first: HashMap<(&'static str, String), (String, String)> = HashMap::new();
        for reference in refs.unwrap_or_default() {
            if !cache.contains_key(reference) {
                let converted = templates.root(reference, report).map(|(merged, label)| {
                    let mut walker = Walker::new("", &label);
                    walker.walk(&merged, &[], None, false, report);
                    walker.finish()
                });
                cache.insert(reference.to_string(), converted);
            }
            let Some(items) = cache[reference].as_ref() else {
                report.not_converted.push(format!(
                    "{} references `{}`, which is no template or template stack of this config",
                    printable(&c.from),
                    printable(reference)
                ));
                continue;
            };
            for (collection, list) in items {
                let mine = combined.entry(collection).or_default();
                for item in list {
                    let key = item_key(item);
                    let content = content_of(item);
                    match first.get(&(*collection, key.clone())) {
                        None => {
                            first.insert((collection, key), (reference.to_string(), content));
                            mine.push(item.clone());
                        }
                        Some((_, kept)) if *kept == content => {}
                        Some((from, _)) => report.not_converted.push(format!(
                            "{collection} `{}` of folder `{}`: the template stacks of {} give it \
                             different content; the one from `{}` is kept",
                            printable(shown_key(&key)),
                            printable(&c.folder),
                            printable(&c.from),
                            printable(from)
                        )),
                    }
                }
            }
        }
        if let Some(found) = vars.remove(&c.folder) {
            combined.insert("variables", found);
        }
        for list in combined.values_mut() {
            for item in list.iter_mut() {
                if let Value::Object(m) = item {
                    m.insert("folder".into(), c.folder.as_str().into());
                }
            }
        }
        orig[at] = combined;
    }
    let lines: Vec<Vec<usize>> = lineages(containers);
    let holds: Vec<bool> = orig
        .iter()
        .map(|m| m.values().any(|l| !l.is_empty()))
        .collect();
    let below = |d: usize, f: usize| d != f && lines[d].contains(&f);
    let content: Vec<HashMap<(&'static str, String), String>> = orig
        .iter()
        .map(|m| {
            m.iter()
                .flat_map(|(c, list)| list.iter().map(move |v| ((*c, item_key(v)), content_of(v))))
                .collect()
        })
        .collect();
    let mut placed: Vec<BTreeMap<&'static str, Vec<Value>>> = vec![BTreeMap::new(); n];
    let mut taken: BTreeSet<String> = containers.iter().map(|c| c.folder.clone()).collect();
    let mut extra: Vec<(usize, String, ByCollection)> = Vec::new();
    for f in (0..n).filter(|&f| holds[f]) {
        let holders: Vec<usize> = (0..n).filter(|&d| holds[d] && below(d, f)).collect();
        let free = |e: usize| {
            !holds[e]
                && below(e, f)
                && !lines[e].iter().any(|&a| a != e && holds[a] && below(a, f))
                && !(0..n).any(|d| holds[d] && below(d, e))
        };
        let candidates: Vec<usize> = (0..n).filter(|&e| free(e)).collect();
        let targets: Vec<usize> = candidates
            .iter()
            .copied()
            .filter(|&e| !lines[e].iter().any(|a| *a != e && candidates.contains(a)))
            .collect();
        let mut moved = 0;
        let mut own_firewalls: BTreeMap<&'static str, Vec<Value>> = BTreeMap::new();
        for (collection, list) in &orig[f] {
            for item in list {
                let key = (*collection, item_key(item));
                let stays = holders
                    .iter()
                    .all(|&d| content[d].get(&key) == content[f].get(&key));
                if stays {
                    placed[f].entry(collection).or_default().push(item.clone());
                    continue;
                }
                moved += 1;
                if targets.is_empty() {
                    own_firewalls
                        .entry(collection)
                        .or_default()
                        .push(item.clone());
                }
                for &e in &targets {
                    let mut copy = item.clone();
                    if let Value::Object(m) = &mut copy {
                        m.insert("folder".into(), containers[e].folder.as_str().into());
                    }
                    placed[e].entry(collection).or_default().push(copy);
                }
            }
        }
        if moved == 0 {
            continue;
        }
        // A group that is converted only because a selected one is below it
        // (`--device-group`) gets no folder for its own firewalls: they are
        // not selected, and no selected folder sees that folder.
        let role = report.roles.get(&containers[f].folder).copied();
        let above_only = role == Some(ROLE_ABOVE) || role == Some(ROLE_NEEDED);
        let whereto = match (targets.is_empty(), above_only) {
            (true, true) => {
                let group = printable(&containers[f].folder);
                report.notes.push(format!(
                    "{moved} template object(s) of folder `{group}` are left out: only the \
                     firewalls assigned directly to that device group get them, and the device \
                     group is converted only because a selected one is below it \
                     (--device-group); name it with --device-group to get them in the folder \
                     `{}`",
                    printable(&firewalls_folder(&containers[f].folder, &taken))
                ));
                "no folder below it is free of template config, and the device group's own \
                 firewalls are not selected, so they are left out (--device-group)"
                    .to_string()
            }
            (true, false) => {
                let name = firewalls_folder(&containers[f].folder, &taken);
                taken.insert(name.clone());
                for list in own_firewalls.values_mut() {
                    for item in list.iter_mut() {
                        if let Value::Object(m) = item {
                            m.insert("folder".into(), name.as_str().into());
                        }
                    }
                }
                let line = format!(
                    "they go to the new folder `{}` below it, for the device group's own \
                     firewalls, because no folder below it is free of template config",
                    printable(&name)
                );
                extra.push((f, name, own_firewalls));
                line
            }
            (false, _) => {
                let names: Vec<String> = targets
                    .iter()
                    .map(|&e| format!("`{}`", printable(&containers[e].folder)))
                    .collect();
                format!(
                    "the folders below it that get no template config of their own get them \
                     instead ({}), and the device group's own firewalls get them from no folder",
                    names.join(", ")
                )
            }
        };
        report.placed.push(format!(
            "{moved} template object(s) of folder `{}` are not placed in it, because device \
             groups below it get other template config and a firewall gets only its own \
             stack; {whereto}",
            printable(&containers[f].folder)
        ));
    }
    let mut out: BTreeMap<String, BTreeMap<&'static str, Vec<Value>>> = BTreeMap::new();
    for at in 0..n {
        let above: HashSet<(&'static str, String)> = lines[at][..lines[at].len() - 1]
            .iter()
            .flat_map(|&i| {
                placed[i]
                    .iter()
                    .flat_map(|(c, list)| list.iter().map(move |v| (*c, content_of(v))))
            })
            .collect();
        let mut mine = std::mem::take(&mut placed[at]);
        for (collection, list) in mine.iter_mut() {
            list.retain(|v| !above.contains(&(*collection, content_of(v))));
        }
        mine.retain(|_, list| !list.is_empty());
        if !mine.is_empty() {
            out.insert(containers[at].folder.clone(), mine);
        }
        placed[at] = out.get(&containers[at].folder).cloned().unwrap_or_default();
    }
    let mut folders: Vec<(usize, String)> = Vec::new();
    for (f, name, mut mine) in extra {
        let above: HashSet<(&'static str, String)> = lines[f]
            .iter()
            .flat_map(|&i| {
                placed[i]
                    .iter()
                    .flat_map(|(c, list)| list.iter().map(move |v| (*c, content_of(v))))
            })
            .collect();
        for (collection, list) in mine.iter_mut() {
            list.retain(|v| !above.contains(&(*collection, content_of(v))));
        }
        mine.retain(|_, list| !list.is_empty());
        out.insert(name.clone(), mine);
        folders.push((f, name));
    }
    for (kind, list) in [
        ("template stack", "template-stack"),
        ("template", "template"),
    ] {
        for t in root.entries(&["devices", "entry", list]) {
            let name = t.attr("name").unwrap_or_default();
            let held = t.child("config").map_or(0, entries_below);
            let left = report.left_templates.contains(name);
            if held > 0 && !templates.used.contains(name) && !left {
                report.not_converted.push(format!(
                    "{kind} `{}`: {held} entries, because no device group references it, so its \
                     config has no folder",
                    printable(name)
                ));
            }
        }
    }
    TemplateItems {
        items: out,
        folders,
    }
}

/// Items by collection.
type ByCollection = BTreeMap<&'static str, Vec<Value>>;

/// What `template_items` gives: the template items of each folder, and the
/// folders it adds for the own firewalls of a device group (the index of
/// the group's container and the new folder's name).
struct TemplateItems {
    items: BTreeMap<String, BTreeMap<&'static str, Vec<Value>>>,
    folders: Vec<(usize, String)>,
}

/// The name of the folder for the own firewalls of the device group whose
/// folder is `group`: `<group>-firewalls`, the group's name shortened so the
/// whole fits the 64 characters of a folder name, and `-firewalls-2`,
/// `-firewalls-3`, and so on when the name (in any letter case) is taken.
fn firewalls_folder(group: &str, taken: &BTreeSet<String>) -> String {
    let taken: BTreeSet<String> = taken.iter().map(|t| t.to_lowercase()).collect();
    for n in 1.. {
        let suffix = match n {
            1 => "-firewalls".to_string(),
            n => format!("-firewalls-{n}"),
        };
        let keep = MAX_FOLDER_NAME.saturating_sub(suffix.chars().count());
        let base: String = group.chars().take(keep).collect();
        let name = format!("{}{suffix}", base.trim_end());
        if is_folder_name(&name) && !taken.contains(&name.to_lowercase()) {
            return name;
        }
    }
    unreachable!("some number gives a free name")
}

/// Folders a tenant has without anyone creating them (the lab tenant's
/// listing, "SCM API facts"). A device group never becomes one of them by
/// its own name.
pub const WELL_KNOWN_FOLDERS: &[&str] = &[
    "All",
    "Shared",
    "Prisma Access",
    "Mobile Users Container",
    "Mobile Users",
    "Mobile Users Explicit Proxy",
    "Remote Networks",
    "Service Connections",
    "Colo Connect",
    "ngfw-shared",
];

/// The collections whose items are interfaces that an SCM folder names
/// through a variable: the name is `$` and the PAN-OS name (`variable_name`),
/// which the item keeps as its `default_value`. Seen on the lab tenant for
/// tunnel interfaces ("Item 22 API facts") and for ethernet interfaces,
/// whose create under the PAN-OS name is refused ("Item 29 facts"); the
/// spec's patterns say it for loopback and VLAN interfaces, and aggregate
/// interfaces are taken to follow the ethernet ones.
const VARIABLE_INTERFACES: &[&str] = &[
    "ethernet-interfaces",
    "aggregate-interfaces",
    "loopback-interfaces",
    "tunnel-interfaces",
    "vlan-interfaces",
];

/// The subinterface collections. A subinterface has no `default_value`;
/// its name is the name of its parent interface and what follows it in the
/// PAN-OS name (`ethernet1/1.100` below `$ethernet1_1` is
/// `$ethernet1_1.100`), which is the form the spec's example gives
/// (`parent-interface.vlan-tag`). No tenant showed one.
const SUBINTERFACES: &[&str] = &["layer3-subinterfaces", "layer2-subinterfaces"];

/// The `$` name of the interface PAN-OS calls `name`: `$` and the name,
/// with `_` for every character outside the pattern the spec gives a
/// loopback interface name (`^\$[a-zA-Z\d\-_\. ]+$`), so `ethernet1/1` is
/// `$ethernet1_1`.
fn variable_name(name: &str) -> String {
    let kept = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' ');
    let body: String = name
        .chars()
        .map(|c| if kept(c) { c } else { '_' })
        .collect();
    format!("${body}")
}

/// The fields of the template collections whose values name an interface,
/// written like a registry `refs` path (object keys joined with `.`, an
/// array adds no part). A collection whose top-level `name` is an interface
/// lists `name`. The rule collections name interfaces through their
/// registry `refs`.
const INTERFACE_FIELDS: &[(&str, &str)] = &[
    ("zones", "network.layer3"),
    ("zones", "network.layer2"),
    ("zones", "network.virtual_wire"),
    ("zones", "network.tap"),
    ("zones", "network.external"),
    ("ethernet-interfaces", "aggregate_group"),
    ("layer3-subinterfaces", "parent_interface"),
    ("layer2-subinterfaces", "parent_interface"),
    ("dhcp-interfaces", "name"),
    ("dns-proxies", "interface"),
    ("ipsec-tunnels", "tunnel_interface"),
    ("gre-tunnels", "tunnel_interface"),
    ("gre-tunnels", "local_address.interface"),
    ("ike-gateways", "local_address.interface"),
    (
        "lldp-profiles",
        "option_tlvs.management_address.iplist.interface",
    ),
    ("virtual-routers", "interface"),
    ("virtual-routers", "routing_table.ip.static_route.interface"),
    (
        "virtual-routers",
        "routing_table.ipv6.static_route.interface",
    ),
    ("virtual-routers", "protocol.ospf.area.interface.name"),
    ("virtual-routers", "protocol.ospfv3.area.interface.name"),
    ("virtual-routers", "protocol.rip.interface.name"),
    (
        "virtual-routers",
        "protocol.bgp.peer_group.peer.local_address.interface",
    ),
    (
        "virtual-routers",
        "ecmp.algorithm.weighted_round_robin.interface.name",
    ),
    ("virtual-routers", "multicast.interface_group.interface"),
    (
        "virtual-routers",
        "multicast.rp.local_rp.static_rp.interface",
    ),
    (
        "virtual-routers",
        "multicast.rp.local_rp.candidate_rp.interface",
    ),
    ("vlan-interfaces", "arp.interface"),
    ("logical-routers", "vrf.interface"),
    (
        "logical-routers",
        "vrf.routing_table.ip.static_route.interface",
    ),
    (
        "logical-routers",
        "vrf.routing_table.ipv6.static_route.interface",
    ),
    ("logical-routers", "vrf.ospf.area.interface.name"),
    ("logical-routers", "vrf.ospfv3.area.interface.name"),
    ("logical-routers", "vrf.rip.interface.name"),
    (
        "logical-routers",
        "vrf.bgp.peer_group.peer.local_address.interface",
    ),
    (
        "logical-routers",
        "vrf.ecmp.algorithm.weighted_round_robin.interface.name",
    ),
    ("logical-routers", "vrf.multicast.static_route.interface"),
    ("logical-routers", "vrf.multicast.static_route6.interface"),
    ("logical-routers", "vrf.multicast.pim.interface.name"),
    (
        "logical-routers",
        "vrf.multicast.pim.rp.local_rp.static_rp.interface",
    ),
    (
        "logical-routers",
        "vrf.multicast.pim.rp.local_rp.candidate_rp.interface",
    ),
    ("logical-routers", "vrf.multicast.pim6.interface.name"),
    (
        "logical-routers",
        "vrf.multicast.igmp.dynamic.interface.name",
    ),
    ("logical-routers", "vrf.multicast.igmp.static.interface"),
    (
        "logical-routers",
        "vrf.multicast.mld.dynamic.interface.name",
    ),
    ("logical-routers", "vrf.multicast.mld.static.interface"),
    (
        "logical-routers",
        "vrf.multicast.msdp.originator_id.interface",
    ),
    (
        "logical-routers",
        "vrf.multicast.msdp.peer.local_address.interface",
    ),
    ("logical-routers", "vrf.multicast.interface_group.interface"),
    (
        "logical-routers",
        "vrf.multicast.rp.local_rp.static_rp.interface",
    ),
    (
        "logical-routers",
        "vrf.multicast.rp.local_rp.candidate_rp.interface",
    ),
    ("service-route", "route.service.source.interface"),
    ("service-route", "route.service.source_v6.interface"),
    ("service-route", "route.destination.source.interface"),
];

/// Rewrites the strings at `parts` below `v` that `renamed` names.
fn rename_at(v: &mut Value, parts: &[&str], renamed: &HashMap<String, String>) {
    match v {
        Value::Array(list) => list.iter_mut().for_each(|v| rename_at(v, parts, renamed)),
        Value::String(s) if parts.is_empty() => {
            if let Some(new) = renamed.get(s.as_str()) {
                *s = new.clone();
            }
        }
        Value::Object(m) => {
            if let Some((first, rest)) = parts.split_first() {
                if let Some(child) = m.get_mut(*first) {
                    rename_at(child, rest, renamed);
                }
            }
        }
        _ => {}
    }
}

/// Gives the interfaces of `VARIABLE_INTERFACES` and `SUBINTERFACES` their
/// `$` names and makes the values that name one of them use the new name:
/// the fields of `INTERFACE_FIELDS` and the registry references to an
/// interface collection, in the folder that defines the interface and the
/// folders below it. An interface of a name that a folder above defines
/// gets the name it has there. Two interfaces with different PAN-OS names
/// never get one `$` name: the later one gets a number behind it, with a
/// line.
fn rename_interfaces(
    containers: &[Container],
    own: &mut [BTreeMap<&'static str, Vec<Value>>],
    report: &mut Report,
) {
    // The PAN-OS name and the `$` name of each interface a folder defines.
    let mut defined: Vec<Vec<(String, String)>> = vec![Vec::new(); own.len()];
    let lines = lineages(containers);
    for at in 0..own.len() {
        // What this folder sees from the folders above it.
        let mut seen: HashMap<String, String> = lines[at]
            .iter()
            .copied()
            .filter(|i| *i != at)
            .flat_map(|i| defined[i].iter().cloned())
            .collect();
        let mut taken: HashSet<String> = seen.values().cloned().collect();
        // An interface whose PAN-OS name already starts with `$` keeps it,
        // so no other interface of the folder may get that name.
        for collection in VARIABLE_INTERFACES.iter().chain(SUBINTERFACES) {
            for item in own[at].get(collection).into_iter().flatten() {
                if let Some(name) = item["name"].as_str().filter(|n| n.starts_with('$')) {
                    taken.insert(name.to_string());
                }
            }
        }
        // The next number to try behind a wanted name that is taken, so
        // many interfaces of one wanted name are numbered in one pass.
        let mut next_number: HashMap<String, usize> = HashMap::new();
        let folder = containers[at].folder.clone();
        let mut assign = |old: &str, wanted: String, report: &mut Report| -> String {
            if let Some(known) = seen.get(old) {
                return known.clone();
            }
            let mut name = wanted.clone();
            if taken.contains(&name) {
                let n = next_number.entry(wanted.clone()).or_insert(2);
                loop {
                    name = format!("{wanted}-{n}");
                    *n += 1;
                    if !taken.contains(&name) {
                        break;
                    }
                }
            }
            if name != wanted {
                report.notes.push(format!(
                    "interface `{}` of folder `{}` is named `{}`, because `{}` is the name of \
                     another interface there",
                    printable(old),
                    printable(&folder),
                    printable(&name),
                    printable(&wanted)
                ));
            }
            taken.insert(name.clone());
            seen.insert(old.to_string(), name.clone());
            name
        };
        let mut mine: Vec<(String, String)> = Vec::new();
        // The interfaces of this folder by their PAN-OS name, so a
        // subinterface finds its parent without a search.
        let mut by_old: HashMap<String, String> = HashMap::new();
        for collection in VARIABLE_INTERFACES {
            for item in own[at].get_mut(collection).into_iter().flatten() {
                let Value::Object(m) = item else { continue };
                let Some(old) = m.get("name").and_then(Value::as_str).map(str::to_string) else {
                    continue;
                };
                if old.starts_with('$') {
                    continue;
                }
                let new = assign(&old, variable_name(&old), report);
                m.entry("default_value".to_string())
                    .or_insert_with(|| old.as_str().into());
                m.insert("name".into(), new.as_str().into());
                by_old.insert(old.clone(), new.clone());
                mine.push((old, new));
            }
        }
        for collection in SUBINTERFACES {
            for item in own[at].get_mut(collection).into_iter().flatten() {
                let Value::Object(m) = item else { continue };
                let Some(old) = m.get("name").and_then(Value::as_str).map(str::to_string) else {
                    continue;
                };
                if old.starts_with('$') {
                    continue;
                }
                // The parent still has its PAN-OS name here; the fields
                // that name an interface are rewritten below.
                // The API takes a subinterface only under the name
                // `<variable name of the parent>.<tag>` (seen live for layer
                // 3). PAN-OS lets the number behind the dot differ from the
                // tag, so the name is built from the tag where there is
                // one, which no tenant was shown; without a tag it is what
                // follows the parent in the PAN-OS name.
                let parent = m.get("parent_interface").and_then(Value::as_str);
                let tag = ["tag", "vlan_tag"]
                    .iter()
                    .find_map(|key| match m.get(*key) {
                        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
                        Some(Value::Number(n)) => Some(n.to_string()),
                        _ => None,
                    });
                let below = parent.and_then(|p| {
                    let rest = old.strip_prefix(p)?;
                    let renamed = by_old.get(p);
                    let renamed = renamed.or_else(|| seen_name(&defined, &lines[at], at, p))?;
                    Some(match &tag {
                        Some(tag) => {
                            format!("{renamed}{}", &variable_name(&format!(".{tag}"))[1..])
                        }
                        None => format!("{renamed}{}", &variable_name(rest)[1..]),
                    })
                });
                let wanted = below.unwrap_or_else(|| variable_name(&old));
                let new = assign(&old, wanted, report);
                m.insert("name".into(), new.as_str().into());
                mine.push((old, new));
            }
        }
        defined[at] = mine;
    }
    for (at, items) in own.iter_mut().enumerate() {
        let renamed: HashMap<String, String> = lines[at]
            .iter()
            .copied()
            .flat_map(|i| defined[i].iter().cloned())
            .collect();
        if renamed.is_empty() {
            continue;
        }
        for (collection, list) in items.iter_mut() {
            let mut paths: Vec<&str> = INTERFACE_FIELDS
                .iter()
                .filter(|(c, _)| c == collection)
                .map(|(_, p)| *p)
                .collect();
            if let Some((_, c)) = client::collection_named(collection) {
                paths.extend(
                    c.refs
                        .iter()
                        .filter(|r| r.to.iter().any(|t| t.ends_with("interfaces")))
                        .map(|r| r.field),
                );
            }
            paths.sort_unstable();
            paths.dedup();
            for path in paths {
                let parts: Vec<&str> = path.split('.').collect();
                list.iter_mut().for_each(|v| rename_at(v, &parts, &renamed));
            }
        }
    }
}

/// A field through which an object needs another object of the conversion:
/// the object `field` names, in one of the collections `of`, must be
/// defined in the object's folder or in a folder above it.
struct Requirement {
    collection: &'static str,
    field: &'static str,
    of: &'static [&'static str],
    /// True when the object cannot exist anywhere without the named one (a
    /// subinterface and its parent interface, seen live). Such an object is
    /// not converted when no folder that could hold it defines the named
    /// one. Any other object stays where it is then, because the name may
    /// be one the tenant defines.
    must: bool,
}

/// The interfaces a subinterface can sit below.
const PARENT_INTERFACES: &[&str] = &["ethernet-interfaces", "aggregate-interfaces"];

/// Every collection that holds interfaces.
const INTERFACE_COLLECTIONS: &[&str] = &[
    "ethernet-interfaces",
    "aggregate-interfaces",
    "loopback-interfaces",
    "tunnel-interfaces",
    "vlan-interfaces",
    "layer3-subinterfaces",
    "layer2-subinterfaces",
];

/// What an object needs besides the interfaces `INTERFACE_FIELDS` lists.
/// The lab tenant refused a layer 3 subinterface in a folder that does not
/// list its parent interface ("Item 29 facts"); the layer 2 row follows the
/// spec's field of the same name. A router needs the routers its static
/// routes name (seen live for virtual routers, "Reference loops and
/// ports"), and an IPsec tunnel its IKE gateway.
const REQUIREMENTS: &[Requirement] = &[
    Requirement {
        collection: "layer3-subinterfaces",
        field: "parent_interface",
        of: PARENT_INTERFACES,
        must: true,
    },
    Requirement {
        collection: "layer2-subinterfaces",
        field: "parent_interface",
        of: PARENT_INTERFACES,
        must: true,
    },
    Requirement {
        collection: "virtual-routers",
        field: "routing_table.ip.static_route.nexthop.next_vr",
        of: &["virtual-routers"],
        must: false,
    },
    Requirement {
        collection: "virtual-routers",
        field: "routing_table.ipv6.static_route.nexthop.next_vr",
        of: &["virtual-routers"],
        must: false,
    },
    Requirement {
        collection: "logical-routers",
        field: "vrf.routing_table.ip.static_route.nexthop.next_lr",
        of: &["logical-routers"],
        must: false,
    },
    Requirement {
        collection: "logical-routers",
        field: "vrf.routing_table.ipv6.static_route.nexthop.next_lr",
        of: &["logical-routers"],
        must: false,
    },
    Requirement {
        collection: "ipsec-tunnels",
        field: "auto_key.ike_gateway.name",
        of: &["ike-gateways"],
        must: false,
    },
];

/// What every object but a rule and a variable needs: the variables its
/// values name. A string value that starts with `$` and is the name of a
/// variable of the conversion names that variable, wherever it sits in the
/// object (the spec does not say which fields take one), and a write that
/// names a variable its folder does not list is refused (seen live, item
/// 20).
static NAMED_VARIABLE: Requirement = Requirement {
    collection: "",
    field: "",
    of: &[VARIABLES],
    must: false,
};

/// The collection of the variables.
const VARIABLES: &str = "variables";

/// The strings below `v` that start with `$`.
fn dollar_strings<'v>(v: &'v Value, found: &mut Vec<&'v str>) {
    match v {
        Value::String(s) if s.starts_with('$') => found.push(s),
        Value::Array(list) => list.iter().for_each(|v| dollar_strings(v, found)),
        Value::Object(m) => m.values().for_each(|v| dollar_strings(v, found)),
        _ => {}
    }
}

/// The requirements of `collection`: its rows of `REQUIREMENTS`, one for
/// each of its `INTERFACE_FIELDS`, which name an interface of any kind, and
/// one for each registry reference of a collection that is no rulebase
/// (an interface names its management profile, a zone its protection
/// profile and log setting, a tunnel its crypto profile). Rules never move.
fn requirements_of(collection: &str) -> Vec<&'static Requirement> {
    static FROM_FIELDS: std::sync::OnceLock<Vec<Requirement>> = std::sync::OnceLock::new();
    let from_fields = FROM_FIELDS.get_or_init(|| {
        let mut rows: Vec<Requirement> = Vec::new();
        let taken = |rows: &[Requirement], c: &str, f: &str| {
            REQUIREMENTS
                .iter()
                .chain(rows.iter())
                .any(|r| r.collection == c && r.field == f)
        };
        for (collection, field) in INTERFACE_FIELDS {
            if !taken(&rows, collection, field) {
                rows.push(Requirement {
                    collection,
                    field,
                    of: INTERFACE_COLLECTIONS,
                    must: false,
                });
            }
        }
        for c in client::all_collections().filter(|c| c.rulebase().is_none()) {
            for r in c.refs {
                if !taken(&rows, c.name, r.field) {
                    rows.push(Requirement {
                        collection: c.name,
                        field: r.field,
                        of: r.to,
                        must: false,
                    });
                }
            }
        }
        rows
    });
    REQUIREMENTS
        .iter()
        .chain(from_fields)
        .filter(|r| r.collection == collection)
        .collect()
}

/// The strings at `parts` below `v`, as `rename_at` finds them.
fn strings_below<'v>(v: &'v Value, parts: &[&str], found: &mut Vec<&'v str>) {
    match v {
        Value::Array(list) => list.iter().for_each(|v| strings_below(v, parts, found)),
        Value::String(s) if parts.is_empty() => found.push(s),
        Value::Object(m) => {
            if let Some((first, rest)) = parts.split_first() {
                if let Some(child) = m.get(*first) {
                    strings_below(child, rest, found);
                }
            }
        }
        _ => {}
    }
}

/// Puts every object that needs another object of the conversion
/// (`REQUIREMENTS`, `INTERFACE_FIELDS`) into folders that define that
/// object. The template placement can part the two: it keeps a
/// subinterface that every folder below gets alike in the folder of the
/// parent device group, and moves the ethernet interface, which differs,
/// down. An object whose folder and the folders above it do not define
/// what it names, while folders below do, goes as copies to the topmost
/// folders below that define everything it lacks, and leaves its folder;
/// what names it follows the same way, round after round. A subinterface
/// that no folder can hold with its parent is not converted. Runs before
/// the interfaces get their `$` names, so the names here are the PAN-OS
/// ones and the rename then works in the folder an object ends up in.
fn place_dependents(
    containers: &[Container],
    own: &mut [BTreeMap<&'static str, Vec<Value>>],
    report: &mut Report,
) {
    let n = own.len();
    let lines: Vec<Vec<usize>> = lineages(containers);
    let mut lowers: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (d, line) in lines.iter().enumerate() {
        for &a in line.iter().filter(|&&a| a != d) {
            lowers[a].push(d);
        }
    }
    // The names of the variables of the conversion. Every object but a
    // rule and a variable follows the ones it names.
    let variables: HashSet<&str> = own
        .iter()
        .flat_map(|m| m.get(VARIABLES).into_iter().flatten())
        .filter_map(|v| v["name"].as_str())
        .collect();
    let variables: HashSet<String> = variables.into_iter().map(str::to_string).collect();
    let is_rulebase =
        |c: &str| client::collection_named(c).is_some_and(|(_, c)| c.rulebase().is_some());
    let names_variables = |c: &str| !variables.is_empty() && c != VARIABLES && !is_rulebase(c);
    let dependents: Vec<&'static str> = own
        .iter()
        .flat_map(|m| m.keys().copied())
        .filter(|c| !requirements_of(c).is_empty() || names_variables(c))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if dependents.is_empty() {
        return;
    }
    // The named objects each folder defines, by collection and key.
    let needed: BTreeSet<&'static str> = dependents
        .iter()
        .flat_map(|c| requirements_of(c))
        .flat_map(|r| r.of.iter().copied())
        .chain((!variables.is_empty()).then_some(VARIABLES))
        .collect();
    let mut defined: Vec<HashSet<(&'static str, String)>> = own
        .iter()
        .map(|m| {
            m.iter()
                .filter(|(c, _)| needed.contains(*c))
                .flat_map(|(c, list)| list.iter().map(move |v| (*c, item_key(v))))
                .collect()
        })
        .collect();
    let in_line = |defined: &[HashSet<(&'static str, String)>],
                   at: usize,
                   of: &[&'static str],
                   name: &str| {
        lines[at].iter().any(|&i| {
            of.iter()
                .any(|c| defined[i].contains(&(*c, name.to_string())))
        })
    };
    // Per folder: the objects that left it and the folders they went to.
    let mut moved: Vec<(BTreeSet<String>, BTreeSet<usize>)> =
        vec![(BTreeSet::new(), BTreeSet::new()); n];
    let mut gone: Vec<HashSet<(&'static str, String)>> = vec![HashSet::new(); n];
    let mut settled: HashSet<(usize, &'static str, String)> = HashSet::new();
    loop {
        let mut changed = false;
        for at in 0..n {
            for &collection in &dependents {
                let Some(list) = own[at].get(collection) else {
                    continue;
                };
                let rows: Vec<&'static Requirement> = requirements_of(collection);
                let mut leaving: Vec<(usize, Vec<usize>, Option<String>)> = Vec::new();
                for (index, item) in list.iter().enumerate() {
                    let key = item_key(item);
                    if settled.contains(&(at, collection, key.clone())) {
                        continue;
                    }
                    // What the folder's line lacks: (collections, name).
                    let mut lacking: Vec<(&'static Requirement, &str)> = Vec::new();
                    let mut named: Vec<(&'static Requirement, &str)> = Vec::new();
                    for row in &rows {
                        let parts: Vec<&str> = row.field.split('.').collect();
                        let mut names = Vec::new();
                        strings_below(item, &parts, &mut names);
                        named.extend(names.into_iter().map(|name| (*row, name)));
                    }
                    if names_variables(collection) {
                        let mut names = Vec::new();
                        dollar_strings(item, &mut names);
                        names.retain(|name| variables.contains(*name));
                        names.sort_unstable();
                        names.dedup();
                        named.extend(names.into_iter().map(|name| (&NAMED_VARIABLE, name)));
                    }
                    {
                        for (row, name) in named {
                            if in_line(&defined, at, row.of, name) {
                                continue;
                            }
                            let below = lowers[at].iter().any(|&d| {
                                row.of
                                    .iter()
                                    .any(|c| defined[d].contains(&(*c, name.to_string())))
                            });
                            if below || row.must {
                                lacking.push((row, name));
                            }
                        }
                    }
                    if lacking.is_empty() {
                        continue;
                    }
                    let fits = |d: usize| {
                        lacking
                            .iter()
                            .all(|(row, name)| in_line(&defined, d, row.of, name))
                    };
                    let candidates: Vec<usize> =
                        lowers[at].iter().copied().filter(|&d| fits(d)).collect();
                    let targets: Vec<usize> = candidates
                        .iter()
                        .copied()
                        .filter(|&d| !lines[d].iter().any(|a| *a != d && candidates.contains(a)))
                        .collect();
                    let must = lacking.iter().find(|(row, _)| row.must);
                    match (targets.is_empty(), must) {
                        (false, _) => leaving.push((index, targets, None)),
                        (true, Some((row, name))) => {
                            let line = format!(
                                "{collection} `{}` of folder `{}`: its `{}` `{}` is an interface \
                                 that neither this folder, a folder above it, nor a folder below \
                                 it defines, and the API takes a subinterface only where its \
                                 parent interface is",
                                printable(shown_key(&key)),
                                printable(&containers[at].folder),
                                row.field,
                                printable(name)
                            );
                            leaving.push((index, Vec::new(), Some(line)));
                        }
                        (true, None) => {
                            let names: Vec<String> = lacking
                                .iter()
                                .map(|(_, name)| format!("`{}`", printable(name)))
                                .collect();
                            report.not_converted.push(format!(
                                "{collection} `{}` of folder `{}` names {}, which only folders \
                                 below it define, and no single folder below defines all of \
                                 them; it stays in `{}`, where the tenant will refuse it",
                                printable(shown_key(&key)),
                                printable(&containers[at].folder),
                                names.join(", "),
                                printable(&containers[at].folder)
                            ));
                            settled.insert((at, collection, key));
                        }
                    }
                }
                if leaving.is_empty() {
                    continue;
                }
                changed = true;
                for (index, targets, dropped) in leaving.into_iter().rev() {
                    let list = own[at].get_mut(collection).expect("the list was read");
                    let item = list.remove(index);
                    let key = item_key(&item);
                    defined[at].remove(&(collection, key.clone()));
                    if let Some(line) = dropped {
                        report.not_converted.push(line);
                        continue;
                    }
                    gone[at].insert((collection, key.clone()));
                    moved[at]
                        .0
                        .insert(format!("{collection} `{}`", printable(shown_key(&key))));
                    moved[at].1.extend(targets.iter().copied());
                    for d in targets {
                        let there = own[d].entry(collection).or_default();
                        // An object of that key which the folder already
                        // defines is the folder's own and wins.
                        if there.iter().any(|v| item_key(v) == key) {
                            continue;
                        }
                        let mut copy = item.clone();
                        if let Value::Object(m) = &mut copy {
                            m.insert("folder".into(), containers[d].folder.as_str().into());
                        }
                        there.push(copy);
                        if needed.contains(collection) {
                            defined[d].insert((collection, key.clone()));
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    for (at, (objects, targets)) in moved.iter().enumerate() {
        if objects.is_empty() {
            continue;
        }
        let names: Vec<&str> = objects.iter().map(String::as_str).collect();
        let folders: Vec<String> = targets
            .iter()
            .map(|&d| format!("`{}`", printable(&containers[d].folder)))
            .collect();
        report.placed.push(format!(
            "{} object(s) of folder `{}` name an interface or another object that only folders \
             below it define ({}); each goes to the folders below that define what it names ({})",
            objects.len(),
            printable(&containers[at].folder),
            names.join(", "),
            folders.join(", ")
        ));
    }
    note_moved_names(own, &lines, &gone, report);
}

/// Records, for the rules of each folder, the names they hold at a registry
/// reference that name an object `place_dependents` moved out of the
/// folder's line (`gone`) and that the line no longer defines. Rules never
/// move, so such a rule names an object its folder does not list. The zone
/// and interface fields of `TEMPLATE_REFS` have their own line.
fn note_moved_names(
    own: &[BTreeMap<&'static str, Vec<Value>>],
    lines: &[Vec<usize>],
    gone: &[HashSet<(&'static str, String)>],
    report: &mut Report,
) {
    if gone.iter().all(HashSet::is_empty) {
        return;
    }
    for (at, folder) in own.iter().enumerate() {
        let line = &lines[at];
        for (&collection, items) in folder {
            let Some((_, c)) = client::collection_named(collection) else {
                continue;
            };
            if c.rulebase().is_none() {
                continue;
            }
            for r in c.refs {
                let template = TEMPLATE_REFS
                    .iter()
                    .any(|(tc, _, path)| *tc == collection && *path == r.field);
                if template {
                    continue;
                }
                let parts: Vec<&str> = r.field.split('.').collect();
                for item in items {
                    let mut names = Vec::new();
                    strings_below(item, &parts, &mut names);
                    for name in names {
                        let target = r.to.iter().find(|t| {
                            line.iter()
                                .any(|&i| gone[i].contains(&(**t, name.to_string())))
                        });
                        let Some(target) = target else { continue };
                        let listed = line.iter().any(|&i| {
                            r.to.iter().any(|t| {
                                own[i]
                                    .get(t)
                                    .is_some_and(|list| list.iter().any(|v| item_key(v) == name))
                            })
                        });
                        if listed {
                            continue;
                        }
                        report
                            .moved_names
                            .entry((collection, target, own_folder(item)))
                            .or_default()
                            .insert(name.to_string());
                    }
                }
            }
        }
    }
}

/// The `folder` of a converted item.
fn own_folder(item: &Value) -> String {
    item["folder"].as_str().unwrap_or_default().to_string()
}

/// The `$` name a folder above the one at `at` gave the interface `old`.
fn seen_name<'d>(
    defined: &'d [Vec<(String, String)>],
    line: &[usize],
    at: usize,
    old: &str,
) -> Option<&'d String> {
    let above = line.iter().copied().filter(|i| *i != at);
    above
        .flat_map(|i| defined[i].iter())
        .find(|(from, _)| from == old)
        .map(|(_, to)| to)
}

/// The sinkhole of SCM that stands for the Palo Alto Networks sinkhole.
const DEFAULT_SINKHOLE_V4: &str = "pan-sinkhole-default-ip";
/// The only IPv6 sinkhole SCM takes.
const SINKHOLE_V6: &str = "::1";

/// Gives the DNS policies of a DNS security profile the sinkhole SCM
/// requires. Seen live on 2026-12-15: a profile whose list or category
/// action is `sinkhole` is refused without both addresses (`sinkhole
/// constraints failed`), `ipv4_address` must be `127.0.0.1` or
/// `pan-sinkhole-default-ip`, and `ipv6_address` must be `::1`. PAN-OS
/// names its own sinkhole `sinkhole.paloaltonetworks.com` and
/// `2600:5200::1`, which become the two SCM values; any other address has
/// no SCM value and gets a line.
fn normalize_sinkholes(own: &mut [BTreeMap<&'static str, Vec<Value>>], report: &mut Report) {
    for folder in own.iter_mut() {
        for profile in folder
            .get_mut("dns-security-profiles")
            .into_iter()
            .flatten()
        {
            let name = profile["name"].as_str().unwrap_or_default().to_string();
            let Some(Value::Object(domains)) = profile
                .as_object_mut()
                .and_then(|p| p.get_mut("botnet_domains"))
            else {
                continue;
            };
            let listed = |key: &str, hit: &dyn Fn(&Value) -> bool| {
                domains
                    .get(key)
                    .and_then(Value::as_array)
                    .is_some_and(|l| l.iter().any(|e| hit(&e["action"])))
            };
            let sinks = listed("lists", &|a| a.get("sinkhole").is_some())
                || listed("dns_security_categories", &|a| {
                    a.as_str() == Some("sinkhole")
                })
                || domains.contains_key("sinkhole");
            if !sinks {
                continue;
            }
            let given = |key: &str| {
                domains
                    .get("sinkhole")
                    .and_then(|s| s.get(key))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            };
            let v4 = match given("ipv4_address").as_deref() {
                Some("127.0.0.1") => "127.0.0.1",
                None | Some("sinkhole.paloaltonetworks.com") | Some(DEFAULT_SINKHOLE_V4) => {
                    DEFAULT_SINKHOLE_V4
                }
                Some(other) => {
                    report.not_converted.push(format!(
                        "dns-security-profiles `{}`: the sinkhole address `{}`, because SCM takes \
                         only 127.0.0.1 or the Palo Alto Networks sinkhole; the profile uses the \
                         Palo Alto Networks sinkhole",
                        printable(&name),
                        printable(other)
                    ));
                    DEFAULT_SINKHOLE_V4
                }
            };
            if let Some(other) =
                given("ipv6_address").filter(|v| v != SINKHOLE_V6 && v != "2600:5200::1")
            {
                report.not_converted.push(format!(
                    "dns-security-profiles `{}`: the IPv6 sinkhole address `{}`, because SCM \
                     takes only ::1",
                    printable(&name),
                    printable(&other)
                ));
            }
            let mut sinkhole = json::Map::new();
            sinkhole.insert("ipv4_address".to_string(), Value::from(v4));
            sinkhole.insert("ipv6_address".to_string(), Value::from(SINKHOLE_V6));
            domains.insert("sinkhole".to_string(), Value::Object(sinkhole));
        }
    }
}

/// The collections whose rules take the default action as a missing
/// `action` key.
const DEFAULT_ACTION_PROFILES: &[&str] =
    &["anti-spyware-profiles", "vulnerability-protection-profiles"];

/// Removes the empty `action` that a Panorama rule action `default` leaves
/// behind. Seen live on 2026-12-15 for both profile kinds: a create with
/// `action: {}` or `action: {default: {}}` in a rule answers HTTP 400
/// (`is missing 'action'`), and a create of the rule without `action` is
/// stored and means the default action.
fn drop_default_actions(own: &mut [BTreeMap<&'static str, Vec<Value>>]) {
    for folder in own.iter_mut() {
        for name in DEFAULT_ACTION_PROFILES {
            for profile in folder.get_mut(name).into_iter().flatten() {
                let Some(Value::Array(rules)) =
                    profile.as_object_mut().and_then(|p| p.get_mut("rules"))
                else {
                    continue;
                };
                for rule in rules.iter_mut() {
                    let Some(fields) = rule.as_object_mut() else {
                        continue;
                    };
                    if fields
                        .get("action")
                        .and_then(Value::as_object)
                        .is_some_and(|a| a.is_empty())
                    {
                        fields.remove("action");
                    }
                }
            }
        }
    }
}

/// Links profiles the way an SCM profile group names them. A group's
/// antivirus member takes the place of its WildFire member when it has
/// none (the antivirus profile is converted into a WildFire and antivirus
/// profile of its name); with both, the WildFire member is kept and the
/// antivirus member left out. A group without a DNS security member gets
/// the DNS security profile converted from its anti-spyware profile, when
/// the folder or one above it holds one of that name; a group whose
/// anti-spyware profile gives none (a predefined profile, or one without
/// DNS policies) gets a line.
fn link_profiles(
    containers: &[Container],
    own: &mut [BTreeMap<&'static str, Vec<Value>>],
    report: &mut Report,
) {
    let lines = lineages(containers);
    for (at, line) in lines.iter().enumerate() {
        let dns: BTreeSet<String> = line
            .iter()
            .flat_map(|&i| own[i].get("dns-security-profiles").into_iter().flatten())
            .map(item_key)
            .collect();
        let spy: BTreeSet<String> = line
            .iter()
            .flat_map(|&i| own[i].get("anti-spyware-profiles").into_iter().flatten())
            .map(item_key)
            .collect();
        for group in own[at].get_mut("profile-groups").into_iter().flatten() {
            let Value::Object(m) = group else { continue };
            if let Some(virus) = m.remove("virus") {
                if m.contains_key("virus_and_wildfire_analysis") {
                    *report
                        .left_out
                        .entry(("profile-groups", "virus".to_string()))
                        .or_default() += 1;
                } else {
                    m.insert("virus_and_wildfire_analysis".into(), virus);
                }
            }
            if m.contains_key("dns_security") {
                continue;
            }
            let spyware = m
                .get("spyware")
                .and_then(|s| s[0].as_str())
                .map(str::to_string);
            let Some(name) = spyware else { continue };
            // `substitute_predefined_profiles` gives such a group the
            // predefined DNS security profile of SCM.
            if is_panos_predefined("spyware", &name) && !spy.contains(&name) {
                continue;
            }
            if dns.contains(&name) {
                m.insert(
                    "dns_security".into(),
                    Value::Array(vec![name.as_str().into()]),
                );
                continue;
            }
            report.not_converted.push(format!(
                "profile-groups `{}` of folder `{}`: its anti-spyware profile `{}` gives no \
                 converted DNS security profile (it is predefined or has no DNS policies), so \
                 the group names none",
                printable(m.get("name").and_then(Value::as_str).unwrap_or_default()),
                printable(&containers[at].folder),
                printable(&name)
            ));
        }
    }
}

/// The security profiles PAN-OS ships with, by the member of a profile
/// group that names them and the collection a converted profile of that
/// kind is in. SCM has none of them; its predefined profile of every kind
/// is `best-practice` (seen in the lab tenant's listings).
const PANOS_PREDEFINED: &[(&str, &str, &[&str])] = &[
    ("spyware", "anti-spyware-profiles", &["default", "strict"]),
    (
        "vulnerability",
        "vulnerability-protection-profiles",
        &["default", "strict"],
    ),
    (
        "virus_and_wildfire_analysis",
        "wildfire-anti-virus-profiles",
        &["default"],
    ),
    ("url_filtering", "url-access-profiles", &["default"]),
    (
        "file_blocking",
        "file-blocking-profiles",
        &["basic file blocking", "strict file blocking"],
    ),
];

/// The predefined profile of SCM that stands in for a PAN-OS one.
const SCM_PREDEFINED: &str = "best-practice";

fn is_panos_predefined(member: &str, name: &str) -> bool {
    PANOS_PREDEFINED
        .iter()
        .any(|(m, _, names)| *m == member && names.contains(&name))
}

/// Replaces a profile group member that names a profile PAN-OS ships with
/// (`default`, `strict`, the two file blocking profiles) by `best-practice`,
/// the predefined profile of SCM, unless the folder or one above it
/// converted a profile of that name. Seen live on 2026-12-15: the create of
/// a group that names the URL filtering profile `default` is refused,
/// `'default' is not a valid reference`. A group whose anti-spyware profile
/// is replaced and that names no DNS security profile gets `best-practice`
/// there too. Each replacement is a line, and the default output counts
/// them, because `best-practice` can block what the PAN-OS profile allowed.
fn substitute_predefined_profiles(
    containers: &[Container],
    own: &mut [BTreeMap<&'static str, Vec<Value>>],
    report: &mut Report,
) {
    let mut replaced = 0usize;
    let lines = lineages(containers);
    for (at, line) in lines.iter().enumerate() {
        let converted: Vec<BTreeSet<String>> = PANOS_PREDEFINED
            .iter()
            .map(|(_, collection, _)| {
                line.iter()
                    .flat_map(|&i| own[i].get(collection).into_iter().flatten())
                    .map(item_key)
                    .collect()
            })
            .collect();
        for group in own[at].get_mut("profile-groups").into_iter().flatten() {
            let Value::Object(m) = group else { continue };
            let group_name = m
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let mut spyware_replaced = false;
            for ((member, _, _), have) in PANOS_PREDEFINED.iter().zip(&converted) {
                let Some(Value::Array(names)) = m.get_mut(*member) else {
                    continue;
                };
                for value in names.iter_mut() {
                    let Some(name) = value.as_str().map(str::to_string) else {
                        continue;
                    };
                    if !is_panos_predefined(member, &name) || have.contains(&name) {
                        continue;
                    }
                    *value = Value::from(SCM_PREDEFINED);
                    replaced += 1;
                    spyware_replaced |= *member == "spyware";
                    report.not_converted.push(format!(
                        "profile-groups `{}` of folder `{}`: `{member}` named the PAN-OS \
                         predefined profile `{}`, which SCM does not have; it names the SCM \
                         predefined profile `{SCM_PREDEFINED}` now",
                        printable(&group_name),
                        printable(&containers[at].folder),
                        printable(&name)
                    ));
                }
            }
            if spyware_replaced && !m.contains_key("dns_security") {
                m.insert(
                    "dns_security".into(),
                    Value::Array(vec![SCM_PREDEFINED.into()]),
                );
            }
        }
    }
    if replaced > 0 {
        report.notes.push(format!(
            "{replaced} profile group member(s) named a predefined PAN-OS profile (`default`, \
             `strict`, a predefined file blocking profile), which SCM does not have; each names \
             the SCM predefined profile `{SCM_PREDEFINED}` now, which can block more than the \
             PAN-OS profile did (--verbose lists them)"
        ));
    }
}

/// What an item names, as the collections the name can be in and the name:
/// its registry reference fields, `tag`, and `$` variable names. A profile
/// group also names the DNS security profile of the name of each of its
/// anti-spyware profiles, which `link_profiles` gives it later.
fn named_by(collection: &str, item: &Value) -> Vec<(&'static [&'static str], String)> {
    const TAGS: &[&str] = &["tags"];
    const DNS: &[&str] = &["dns-security-profiles"];
    let refs = client::collection_named(collection).map_or(&[][..], |(_, c)| c.refs);
    let fields = refs.iter().map(|r| (r.field, r.to)).chain([("tag", TAGS)]);
    let mut out = Vec::new();
    for (field, to) in fields {
        let parts: Vec<&str> = field.split('.').collect();
        let mut names = Vec::new();
        strings_below(item, &parts, &mut names);
        out.extend(names.into_iter().map(|n| (to, n.to_string())));
    }
    let mut dollars = Vec::new();
    dollar_strings(item, &mut dollars);
    out.extend(
        dollars
            .into_iter()
            .map(|n| (VARIABLE_TARGETS, n.to_string())),
    );
    // `link_profiles` later gives a profile group the DNS security profile
    // of each anti-spyware profile it names.
    if collection == "profile-groups" {
        let mut spyware = Vec::new();
        strings_below(item, &["spyware"], &mut spyware);
        out.extend(spyware.into_iter().map(|n| (DNS, n.to_string())));
    }
    for (c, field, to) in EXTRA_NAMES {
        if *c == collection {
            let parts: Vec<&str> = field.split('.').collect();
            let mut names = Vec::new();
            strings_below(item, &parts, &mut names);
            out.extend(names.into_iter().map(|n| (*to, n.to_string())));
        }
    }
    out
}

/// Names that no registry reference covers and that `--shared-needed`
/// follows: the antivirus profile of a profile group's `virus` member
/// (`link_profiles` runs later), the data objects of a data filtering
/// profile, the lists of a DNS security profile and the exception list of
/// an anti-spyware profile, and the categories of a URL category of type
/// Category Match (a list of URLs names nothing a folder holds).
const EXTRA_NAMES: &[(&str, &str, &[&str])] = &[
    ("profile-groups", "virus", &["wildfire-anti-virus-profiles"]),
    (
        "data-filtering-profiles",
        "rules.data_object",
        &["data-objects"],
    ),
    (
        "dns-security-profiles",
        "botnet_domains.lists.name",
        &["external-dynamic-lists"],
    ),
    (
        "anti-spyware-profiles",
        "inline_exception_edl_url",
        &["external-dynamic-lists"],
    ),
    ("url-categories", "list", &["url-categories"]),
    // The management profile and the address objects of an interface, and
    // the certificate of an IKE gateway: the registry follows the profile
    // only for an ethernet interface and none of the others.
    (
        "aggregate-interfaces",
        "layer3.interface_management_profile",
        MANAGEMENT_PROFILES,
    ),
    (
        "layer3-subinterfaces",
        "interface_management_profile",
        MANAGEMENT_PROFILES,
    ),
    (
        "vlan-interfaces",
        "interface_management_profile",
        MANAGEMENT_PROFILES,
    ),
    (
        "loopback-interfaces",
        "interface_management_profile",
        MANAGEMENT_PROFILES,
    ),
    (
        "tunnel-interfaces",
        "interface_management_profile",
        MANAGEMENT_PROFILES,
    ),
    ("ethernet-interfaces", "layer3.ip.name", ADDRESSES),
    ("aggregate-interfaces", "layer3.ip.name", ADDRESSES),
    ("layer3-subinterfaces", "ip.name", ADDRESSES),
    ("vlan-interfaces", "ip.name", ADDRESSES),
    ("loopback-interfaces", "ip.name", ADDRESSES),
    ("tunnel-interfaces", "ip.name", ADDRESSES),
    (
        "ike-gateways",
        "authentication.certificate.local_certificate.local_certificate_name",
        CERTIFICATES,
    ),
    // Certificates and certificate profiles that the registry does not
    // follow, each read in the shape of its mapping.
    (
        "certificate-profiles",
        "ca_certificates.ocsp_verify_cert",
        CERTIFICATES,
    ),
    (
        "authentication-profiles",
        "method.saml_idp.request_signing_certificate",
        CERTIFICATES,
    ),
    (
        "ssl-decryption-settings",
        "ssl_decrypt.root_ca_exclude_list",
        CERTIFICATES,
    ),
    (
        "hip-objects",
        "certificate.criteria.certificate_profile",
        CERTIFICATE_PROFILES,
    ),
    (
        "radius-server-profiles",
        "protocol.EAP_TTLS_with_PAP.radius_cert_profile",
        CERTIFICATE_PROFILES,
    ),
    (
        "radius-server-profiles",
        "protocol.PEAP_MSCHAPv2.radius_cert_profile",
        CERTIFICATE_PROFILES,
    ),
    (
        "radius-server-profiles",
        "protocol.PEAP_with_GTC.radius_cert_profile",
        CERTIFICATE_PROFILES,
    ),
    (
        "ethernet-interfaces",
        "layer3.ddns_config.ddns_cert_profile",
        CERTIFICATE_PROFILES,
    ),
    (
        "aggregate-interfaces",
        "layer3.ddns_config.ddns_cert_profile",
        CERTIFICATE_PROFILES,
    ),
    (
        "layer3-subinterfaces",
        "ddns_config.ddns_cert_profile",
        CERTIFICATE_PROFILES,
    ),
    (
        "vlan-interfaces",
        "ddns_config.ddns_cert_profile",
        CERTIFICATE_PROFILES,
    ),
    (
        "url-access-profiles",
        "mlav_category_exception",
        &["url-categories", "external-dynamic-lists"],
    ),
];

const CERTIFICATES: &[&str] = &["certificates"];
const CERTIFICATE_PROFILES: &[&str] = &["certificate-profiles"];

const MANAGEMENT_PROFILES: &[&str] = &["interface-management-profiles"];
const ADDRESSES: &[&str] = &["addresses"];

/// The custom signatures each kind of security profile uses by severity
/// and not by name, with the profile-group field that names that kind.
const SIGNATURES: &[(&str, &str, &str)] = &[
    (
        "anti-spyware-signatures",
        "anti-spyware-profiles",
        "spyware",
    ),
    (
        "vulnerability-protection-signatures",
        "vulnerability-protection-profiles",
        "vulnerability",
    ),
];

const VARIABLE_TARGETS: &[&str] = &[VARIABLES];

/// The tags a dynamic address group's filter names: quoted (`'a'` or
/// `"a"`) or bare words between `and`, `or`, `not`, and parentheses.
/// `None` when the filter cannot be read (an open quote, unbalanced
/// parentheses, or no tag at all).
fn filter_tags(filter: &str) -> Option<Vec<String>> {
    let chars: Vec<char> = filter.chars().collect();
    let (mut at, mut depth, mut tags) = (0, 0i32, Vec::new());
    while at < chars.len() {
        match chars[at] {
            c if c.is_whitespace() => at += 1,
            '(' => (depth, at) = (depth + 1, at + 1),
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
                at += 1;
            }
            quote @ ('\'' | '"') => {
                let end = chars[at + 1..].iter().position(|c| *c == quote)? + at + 1;
                tags.push(chars[at + 1..end].iter().collect());
                at = end + 1;
            }
            _ => {
                let start = at;
                while at < chars.len()
                    && !chars[at].is_whitespace()
                    && !matches!(chars[at], '(' | ')' | '\'' | '"')
                {
                    at += 1;
                }
                let word: String = chars[start..at].iter().collect();
                if !["and", "or", "not"].contains(&word.to_ascii_lowercase().as_str()) {
                    tags.push(word);
                }
            }
        }
    }
    (depth == 0 && !tags.is_empty()).then_some(tags)
}

/// The collections whose objects do something only when another object
/// or a rule names them: objects, profiles, and server profiles. An object
/// of another collection (a rule, an interface, a zone, a router, a
/// settings object) is config by itself.
const REFERENCED_KINDS: &[&str] = &[
    "addresses",
    "address-groups",
    "services",
    "service-groups",
    "tags",
    "regions",
    "schedules",
    "certificates",
    "certificate-profiles",
    "application-filters",
    "application-groups",
    "applications",
    "external-dynamic-lists",
    "url-categories",
    "hip-objects",
    "hip-profiles",
    "dynamic-user-groups",
    "syslog-server-profiles",
    "http-server-profiles",
    "log-forwarding-profiles",
    "kerberos-server-profiles",
    "ldap-server-profiles",
    "radius-server-profiles",
    "saml-server-profiles",
    "tacacs-server-profiles",
    "authentication-profiles",
    "authentication-sequences",
    "interface-management-profiles",
    "zone-protection-profiles",
    "ike-crypto-profiles",
    "ipsec-crypto-profiles",
    "qos-profiles",
    "anti-spyware-profiles",
    "vulnerability-protection-profiles",
    "wildfire-anti-virus-profiles",
    "dns-security-profiles",
    "file-blocking-profiles",
    "url-access-profiles",
    "data-objects",
    "data-filtering-profiles",
    "decryption-profiles",
    "dos-protection-profiles",
    "profile-groups",
];

/// One `--exclude` value: the folder it is limited to, the collection, and
/// the name of the object.
fn exclusion(value: &str) -> Result<(Option<&str>, &'static str, &str)> {
    let known = |name: &str| client::collection_named(name).map(|(_, c)| c.name);
    let (first, rest) = value.split_once('/').unwrap_or((value, ""));
    if let Some(collection) = known(first) {
        if !rest.is_empty() {
            return Ok((None, collection, rest));
        }
    }
    let (second, name) = rest.split_once('/').unwrap_or((rest, ""));
    match (known(second), name.is_empty()) {
        (Some(collection), false) => Ok((Some(first), collection, name)),
        _ => bail!(
            "--exclude `{}` is not <collection>/<name> or <folder>/<collection>/<name> with a \
             collection scmuggler knows",
            printable(value)
        ),
    }
}

/// Takes the objects `--exclude` names out of the conversion, before
/// anything is derived from them. A value that matches no object is an
/// error, so a typing mistake does not go unseen. Each object that is left
/// out is listed, and a warning names the converted objects that name it:
/// an import creates those only when the tenant has an object of that name.
fn exclude_objects(
    containers: &[Container],
    own: &mut [BTreeMap<&'static str, Vec<Value>>],
    walked: &mut [BTreeMap<&'static str, usize>],
    values: &[String],
    report: &mut Report,
) -> Result<StillNamed> {
    if values.is_empty() {
        return Ok(StillNamed::default());
    }
    let mut gone: HashSet<(usize, &'static str, usize)> = HashSet::new();
    for value in values {
        // A value is read as `<collection>/<name>` first. When that names
        // nothing and the value also reads as `<folder>/<collection>/<name>`
        // (a folder named like a collection), that reading is tried.
        let mut readings = vec![exclusion(value)?];
        if let (None, _, rest) = readings[0] {
            let first = value.split('/').next().unwrap_or_default();
            let known = |n: &str| client::collection_named(n).map(|(_, c)| c.name);
            if let Some((second, name)) = rest.split_once('/') {
                if let (Some(collection), false) = (known(second), name.is_empty()) {
                    readings.push((Some(first), collection, name));
                }
            }
        }
        let mut found = false;
        for (folder, collection, name) in &readings {
            if folder.is_some_and(|f| !containers.iter().any(|c| c.folder == f)) {
                continue;
            }
            for (i, container) in containers.iter().enumerate() {
                if folder.is_some_and(|f| f != container.folder) {
                    continue;
                }
                let Some((collection, list)) = own[i].get_key_value(collection) else {
                    continue;
                };
                for (idx, item) in list.iter().enumerate() {
                    if shown_key(&item_key(item)) == *name {
                        found = true;
                        gone.insert((i, *collection, idx));
                    }
                }
            }
            if found {
                break;
            }
        }
        if found {
            continue;
        }
        if let [(Some(folder), ..)] = readings.as_slice() {
            if !containers.iter().any(|c| c.folder == *folder) {
                bail!(
                    "--exclude `{}`: the conversion has no folder `{}`",
                    printable(value),
                    printable(folder)
                );
            }
        }
        bail!(
            "--exclude `{}` matches no converted object; names are case-sensitive and are \
             the names of the Panorama config",
            printable(value)
        );
    }
    // What names an object that goes. A name resolves as an import
    // resolves it, in the folder of what names it and then the folders
    // above, and when no folder of that line defines it, in the folders
    // below, where `place_dependents` later moves what names it.
    let lines: Vec<Vec<usize>> = lineages(containers);
    let lowers = lowers_of(&lines);
    let mut by_name: HashMap<(usize, &str, String), usize> = HashMap::new();
    for (i, map) in own.iter().enumerate() {
        for (c, list) in map {
            for (idx, item) in list.iter().enumerate() {
                by_name.entry((i, c, item_key(item))).or_insert(idx);
            }
        }
    }
    let label = |i: usize, c: &str, item: &Value| {
        format!(
            "{}/{c}/{}",
            containers[i].folder,
            shown_key(&item_key(item))
        )
    };
    let without_folder = |v: &Value| {
        let mut v = v.clone();
        if let Some(fields) = v.as_object_mut() {
            fields.remove("folder");
        }
        v
    };
    let mut named = StillNamed::default();
    for (i, map) in own.iter().enumerate() {
        for (c, list) in map {
            for (idx, item) in list.iter().enumerate() {
                if gone.contains(&(i, *c, idx)) {
                    continue;
                }
                let by = (i, *c, item_key(item));
                let mut wanted = named_by(c, item);
                wanted.extend(named_in_expressions(c, item));
                for (targets, name) in wanted {
                    let hits_in = |folders: &[usize]| -> Vec<(usize, &'static str, usize)> {
                        let mut hits = Vec::new();
                        for &j in folders {
                            for t in targets {
                                let at = by_name.get(&(j, *t, name.clone()));
                                if let (Some(at), Some((t, _))) = (at, own[j].get_key_value(t)) {
                                    hits.push((j, *t, *at));
                                }
                            }
                        }
                        hits
                    };
                    let nearest_first: Vec<usize> = lines[i].iter().rev().copied().collect();
                    let above = hits_in(&nearest_first);
                    let Some(&(j, t, at)) = above.first() else {
                        // Defined only below: each object of that name that
                        // goes is one the mover of this item would need.
                        for (j, t, at) in hits_in(&lowers[i]) {
                            if gone.contains(&(j, t, at)) {
                                let target = label(j, t, &own[j][t][at]);
                                named.gone.entry(target).or_default().insert(by.clone());
                            }
                        }
                        continue;
                    };
                    if !gone.contains(&(j, t, at)) {
                        continue;
                    }
                    let target = label(j, t, &own[j][t][at]);
                    match above.iter().find(|hit| !gone.contains(hit)) {
                        // The name now resolves to an object above.
                        Some(&(k, u, next)) => {
                            let now = &own[k][u][next];
                            if without_folder(now) != without_folder(&own[j][t][at]) {
                                named
                                    .uncovered
                                    .entry((target, label(k, u, now)))
                                    .or_default()
                                    .insert(by.clone());
                            }
                        }
                        None => {
                            named.gone.entry(target).or_default().insert(by.clone());
                        }
                    }
                }
            }
        }
    }
    // A dynamic address group loses the members that go: an address or an
    // address group that carries a tag its filter names.
    for (j, t, at) in &gone {
        if !["addresses", "address-groups"].contains(t) {
            continue;
        }
        let member = &own[*j][*t][*at];
        let mut carried = Vec::new();
        strings_below(member, &["tag"], &mut carried);
        for (i, map) in own.iter().enumerate() {
            let groups = map.get_key_value("address-groups");
            for (idx, group) in groups.iter().flat_map(|(_, l)| l.iter().enumerate()) {
                let (c, _) = groups.expect("some, or no group");
                if gone.contains(&(i, *c, idx)) {
                    continue;
                }
                let filter = group["dynamic"]["filter"].as_str();
                let tags = filter.and_then(filter_tags).unwrap_or_default();
                if tags.iter().any(|tag| carried.contains(&tag.as_str())) {
                    named.gone.entry(label(*j, t, member)).or_default().insert((
                        i,
                        *c,
                        item_key(group),
                    ));
                }
            }
        }
    }
    // A rule that goes changes the policy by itself, whatever names it.
    let mut rules: Vec<String> = Vec::new();
    for (j, t, at) in &gone {
        let is_rule = client::collection_named(t).is_some_and(|(_, c)| c.rulebase().is_some());
        if !is_rule {
            continue;
        }
        let rule = &own[*j][*t][*at];
        let action = match rule["action"].as_str() {
            Some(action) => format!(" (action {})", printable(action)),
            None => String::new(),
        };
        rules.push(format!(
            "--exclude left out the rule {}{action}, so it is not in the converted policy, and \
             what it matched falls to the rules below it",
            printable(&label(*j, t, rule))
        ));
    }
    rules.sort();
    report.warnings.extend(rules);
    let mut excluded: Vec<String> = Vec::new();
    for (i, map) in own.iter_mut().enumerate() {
        for (c, list) in map.iter_mut() {
            let mut at = 0;
            let own_items = walked[i].get(c).copied().unwrap_or(0);
            let mut own_gone = 0;
            list.retain(|item| {
                let idx = at;
                at += 1;
                if !gone.contains(&(i, *c, idx)) {
                    return true;
                }
                if idx < own_items {
                    own_gone += 1;
                }
                excluded.push(format!(
                    "{}/{c}/{}",
                    containers[i].folder,
                    shown_key(&item_key(item))
                ));
                false
            });
            if let Some(count) = walked[i].get_mut(c) {
                *count -= own_gone;
            }
        }
    }
    excluded.sort();
    report.excluded = excluded;
    Ok(named)
}

/// What names an object: its container, collection, and key.
type Referrers = BTreeSet<(usize, &'static str, String)>;

/// The objects `--exclude` left out that a converted object still names.
#[derive(Default)]
struct StillNamed {
    /// By the label of the excluded object: what names it, when no object
    /// of that name is left for it in the conversion.
    gone: BTreeMap<String, Referrers>,
    /// By the labels of the excluded object and of the object of that name
    /// in a folder above, which has other content and which the name now
    /// resolves to.
    uncovered: BTreeMap<(String, String), Referrers>,
}

/// One warning for each excluded object that an object still in the
/// conversion names (`--shared-needed` may have left a referrer out since).
fn warn_still_named(
    containers: &[Container],
    own: &[BTreeMap<&'static str, Vec<Value>>],
    named: StillNamed,
    report: &mut Report,
) {
    let shown = |by: &Referrers| -> Option<String> {
        let by: Vec<String> = by
            .iter()
            .filter(|(i, c, key)| {
                let list = own[*i].get(c).map(Vec::as_slice).unwrap_or_default();
                list.iter().any(|v| item_key(v) == *key)
            })
            .map(|(i, c, key)| {
                printable(&format!("{}/{c}/{}", containers[*i].folder, shown_key(key)))
            })
            .collect();
        (!by.is_empty()).then(|| by.join(", "))
    };
    for (target, by) in &named.gone {
        let Some(by) = shown(by) else { continue };
        report.warnings.push(format!(
            "--exclude left out {}, which {by} still name(s); an import creates what names it \
             only when the tenant has an object of that name in that folder or above it, and \
             what names it then uses the tenant's object, whatever that holds",
            printable(target)
        ));
    }
    for ((target, now), by) in &named.uncovered {
        let Some(by) = shown(by) else { continue };
        report.warnings.push(format!(
            "--exclude left out {}, which {by} still name(s); the name now resolves to {}, \
             which has other content, so what names it uses that object",
            printable(target),
            printable(now)
        ));
    }
}

/// Records the objects of `REFERENCED_KINDS` that nothing converted names:
/// everything else is a root, and a name is followed as `reach` follows
/// it. A certificate is recorded apart, named or not, because an import
/// never writes one.
fn note_unused(
    containers: &[Container],
    own: &[BTreeMap<&'static str, Vec<Value>>],
    report: &mut Report,
) {
    let lines: Vec<Vec<usize>> = lineages(containers);
    let lowers = lowers_of(&lines);
    let found = reach(
        own,
        &lines,
        |_, c, _| !REFERENCED_KINDS.contains(&c),
        |_| true,
        Some(&lowers),
    );
    for (i, container) in containers.iter().enumerate() {
        for (c, list) in &own[i] {
            if !REFERENCED_KINDS.contains(c) {
                continue;
            }
            for (idx, item) in list.iter().enumerate() {
                let used = found.kept.contains(&(i, *c, idx));
                let name = shown_key(&item_key(item)).to_string();
                if *c == "certificates" {
                    report
                        .certificates
                        .entry(container.folder.clone())
                        .or_default()
                        .push((name, used));
                } else if !used {
                    report
                        .unused
                        .entry((container.folder.clone(), *c))
                        .or_default()
                        .insert(name);
                }
            }
        }
    }
}

/// For each container, the containers below it, from their lineages.
fn lowers_of(lines: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let mut lowers: Vec<Vec<usize>> = vec![Vec::new(); lines.len()];
    for (d, line) in lines.iter().enumerate() {
        for &a in line.iter().filter(|&&a| a != d) {
            lowers[a].push(d);
        }
    }
    lowers
}

/// What an item names through an expression, next to `named_by`: the tags
/// of a dynamic address group's filter, and the HIP objects and tags in
/// the filter of a dynamic user group or the match of a HIP profile, as
/// `reach` follows them. Nothing for an expression that cannot be read.
fn named_in_expressions(collection: &str, item: &Value) -> Vec<(&'static [&'static str], String)> {
    const TAGS: &[&str] = &["tags"];
    const WORDS: &[&str] = &["hip-objects", "tags"];
    let (text, targets) = match collection {
        "address-groups" => (item["dynamic"]["filter"].as_str(), TAGS),
        "dynamic-user-groups" => (item["filter"].as_str(), WORDS),
        "hip-profiles" => (item["match"].as_str(), WORDS),
        _ => (None, TAGS),
    };
    let words = text.and_then(filter_tags).unwrap_or_default();
    words.into_iter().map(|w| (targets, w)).collect()
}

/// What `reach` found.
struct Reach {
    /// The items that are roots or that a kept item names, transitively,
    /// as (container, collection, index).
    kept: HashSet<(usize, &'static str, usize)>,
    /// The dynamic address groups whose filter was read.
    dynamic: BTreeSet<String>,
    /// The dynamic address groups whose filter could not be read.
    unreadable: BTreeSet<String>,
    /// The dynamic user groups and HIP profiles whose expression could not
    /// be read.
    unreadable_expressions: BTreeSet<String>,
}

/// The items that `root` names and everything they name, transitively,
/// through `named_by`, the tags of a dynamic address group's filter (which
/// also keep the addresses and address groups that carry one, in the
/// containers `tagged_in` accepts), and the HIP objects and tags in the
/// expressions of dynamic user groups and HIP profiles. A name resolves in
/// the container of the item that names it or the nearest one above.
fn reach(
    own: &[BTreeMap<&'static str, Vec<Value>>],
    lines: &[Vec<usize>],
    root: impl Fn(usize, &str, usize) -> bool,
    tagged_in: impl Fn(usize) -> bool,
    below: Option<&[Vec<usize>]>,
) -> Reach {
    let mut by_name: HashMap<(usize, &str, String), usize> = HashMap::new();
    let mut kept: HashSet<(usize, &'static str, usize)> = HashSet::new();
    let mut queue: Vec<(usize, &'static str, usize)> = Vec::new();
    for (i, map) in own.iter().enumerate() {
        for (c, list) in map {
            for (idx, item) in list.iter().enumerate() {
                by_name.entry((i, c, item_key(item))).or_insert(idx);
                if root(i, c, idx) {
                    kept.insert((i, c, idx));
                    queue.push((i, c, idx));
                }
            }
        }
    }
    // The addresses and address groups of the needed folders by the tags
    // they carry, for the filters of dynamic address groups.
    let mut tagged: HashMap<String, Vec<(usize, &'static str, usize)>> = HashMap::new();
    for (j, map) in own.iter().enumerate().filter(|(j, _)| tagged_in(*j)) {
        for (coll, list) in map
            .iter()
            .filter(|(c, _)| ["addresses", "address-groups"].contains(c))
        {
            for (at, v) in list.iter().enumerate() {
                let mut carried = Vec::new();
                strings_below(v, &["tag"], &mut carried);
                for t in carried {
                    tagged.entry(t.to_string()).or_default().push((j, coll, at));
                }
            }
        }
    }
    let mut dynamic: BTreeSet<String> = BTreeSet::new();
    let mut unreadable: BTreeSet<String> = BTreeSet::new();
    let mut unreadable_expressions: BTreeSet<String> = BTreeSet::new();
    let mut keep = |at: (usize, &'static str, usize), queue: &mut Vec<_>| {
        if kept.insert(at) {
            queue.push(at);
        }
    };
    while let Some((i, c, idx)) = queue.pop() {
        let item = &own[i][c][idx];
        let mut wanted = named_by(c, item);
        if c == "address-groups" {
            if let Some(filter) = item["dynamic"]["filter"].as_str() {
                match filter_tags(filter) {
                    Some(tags) => {
                        dynamic.insert(item_key(item));
                        for tag in &tags {
                            wanted.push((&["tags"], tag.clone()));
                        }
                        for tag in &tags {
                            for &at in tagged.get(tag).into_iter().flatten() {
                                keep(at, &mut queue);
                            }
                        }
                    }
                    None => {
                        unreadable.insert(item_key(item));
                    }
                }
            }
        }
        // The names in a dynamic user group's filter or a HIP profile's
        // match that are HIP objects or tags of the folders above.
        let expression = match c {
            "dynamic-user-groups" => item["filter"].as_str(),
            "hip-profiles" => item["match"].as_str(),
            _ => None,
        };
        if let Some(expression) = expression {
            match filter_tags(expression) {
                Some(words) => {
                    for word in words {
                        wanted.push((&["hip-objects", "tags"], word));
                    }
                }
                None => {
                    unreadable_expressions.insert(format!("{c} `{}`", printable(&item_key(item))));
                }
            }
        }
        for (targets, name) in wanted {
            let found = lines[i].iter().rev().find_map(|&j| {
                targets.iter().find_map(|t| {
                    let at = by_name.get(&(j, *t, name.clone()))?;
                    let (t, _) = own[j].get_key_value(t)?;
                    Some((j, *t, *at))
                })
            });
            if let Some(at) = found {
                keep(at, &mut queue);
                continue;
            }
            // A name no container of the line defines: with `below`, every
            // object of that name in a container below counts, because
            // `place_dependents` later moves what names it down to them.
            for &j in below.map_or(&[][..], |b| &b[i]) {
                for t in targets {
                    let at = by_name.get(&(j, *t, name.clone()));
                    if let (Some(at), Some((t, _))) = (at, own[j].get_key_value(t)) {
                        keep((j, *t, *at), &mut queue);
                    }
                }
            }
        }
    }
    Reach {
        kept,
        dynamic,
        unreadable,
        unreadable_expressions,
    }
}

/// With `--shared-needed`: of the objects the `ROLE_NEEDED` folders define
/// in their own Panorama element (the first `walked` items of each
/// collection), keeps the ones that a kept item names, transitively, and
/// drops the rest. Rules, settings objects, and template items are kept
/// and are roots, as is everything of the other folders. A name resolves
/// in the folder of the item that names it or the nearest folder above. A
/// kept dynamic address group keeps the tags its filter names and every
/// address and address group of a needed folder in its line that carries
/// one of them.
fn keep_needed(
    containers: &[Container],
    own: &mut [BTreeMap<&'static str, Vec<Value>>],
    walked: &[BTreeMap<&'static str, usize>],
    report: &mut Report,
) {
    let needed: Vec<bool> = containers
        .iter()
        .map(|c| report.roles.get(&c.folder).copied() == Some(ROLE_NEEDED))
        .collect();
    if !needed.contains(&true) {
        return;
    }
    // Rules, settings objects, and log match lists act by themselves.
    let kept_whole = |c: &str| {
        c.ends_with("-match-list")
            || client::collection_named(c).is_none_or(|(_, c)| {
                c.rulebase().is_some() || c.identity == client::Identity::Single
            })
    };
    let candidate = |i: usize, c: &str, idx: usize| {
        needed[i] && idx < walked[i].get(c).copied().unwrap_or(0) && !kept_whole(c)
    };
    let lines: Vec<Vec<usize>> = lineages(containers);
    let Reach {
        mut kept,
        dynamic,
        unreadable,
        unreadable_expressions,
    } = reach(
        own,
        &lines,
        |i, c, idx| !candidate(i, c, idx),
        |j| needed[j],
        None,
    );
    // A custom signature is used by every profile of its kind whose rules
    // cover its severity, so the signatures of the needed folders stay
    // whole when a kept object uses a profile of that kind.
    let mut signatures = 0;
    for (sigs, profiles, field) in SIGNATURES {
        let used = kept.iter().any(|(i, c, idx)| {
            *c == *profiles
                || (*c == "profile-groups"
                    && own[*i][*c][*idx][*field]
                        .as_array()
                        .is_some_and(|a| !a.is_empty()))
        });
        if !used {
            continue;
        }
        for (i, map) in own.iter().enumerate() {
            let Some((sigs, list)) = map.get_key_value(sigs) else {
                continue;
            };
            for idx in 0..list.len() {
                if candidate(i, sigs, idx) && kept.insert((i, sigs, idx)) {
                    signatures += 1;
                }
            }
        }
    }
    if signatures > 0 {
        report.notes.push(format!(
            "--shared-needed keeps the {signatures} custom threat signature(s) of the folders \
             above, because the kept security profiles use them by severity and not by name"
        ));
    }
    let expressions = kept
        .iter()
        .filter(|(i, c, idx)| {
            let v = &own[*i][*c][*idx];
            (*c == "dynamic-user-groups" && v.get("filter").is_some())
                || (*c == "hip-profiles" && v.get("match").is_some())
        })
        .count();
    for (i, container) in containers.iter().enumerate() {
        if !needed[i] {
            continue;
        }
        let (mut total, mut left) = (0, 0);
        for (c, list) in own[i].iter_mut() {
            let mut at = 0;
            list.retain(|v| {
                let (idx, drop) = (at, candidate(i, c, at) && !kept.contains(&(i, *c, at)));
                at += 1;
                if candidate(i, c, idx) {
                    total += 1;
                }
                if drop {
                    left += 1;
                    report
                        .needed_left_out
                        .entry((container.folder.clone(), *c))
                        .or_default()
                        .insert(item_key(v));
                }
                !drop
            });
        }
        if total > 0 {
            report.notes.push(format!(
                "--shared-needed: folder `{}` keeps {} of its {total} objects, the ones the \
                 selected folders and the kept rules name, and leaves out {left} (--verbose \
                 lists them); its rules are kept",
                printable(&container.folder),
                total - left
            ));
        }
    }
    if !dynamic.is_empty() {
        let names: Vec<String> = dynamic
            .iter()
            .map(|n| format!("`{}`", printable(n)))
            .collect();
        report.notes.push(format!(
            "the dynamic address group(s) {} name their members by tag, so --shared-needed keeps \
             the tags their filters name and every address and address group of the folders \
             above that carries one of them",
            names.join(", ")
        ));
    }
    for name in &unreadable {
        report.warnings.push(format!(
            "--shared-needed cannot read the filter of the dynamic address group `{}`, so the \
             addresses and groups it matches in the folders above may be missing",
            printable(name)
        ));
    }
    if expressions > 0 {
        report.notes.push(format!(
            "--shared-needed follows the filters of dynamic user groups and the match \
             expressions of HIP profiles only to the HIP objects and tags of the folders above, \
             so what {expressions} kept object(s) name that way otherwise (users, user groups, \
             other attributes) may be missing"
        ));
    }
    for name in &unreadable_expressions {
        report.warnings.push(format!(
            "--shared-needed cannot read the expression of {name}, so the HIP objects and tags \
             it names in the folders above may be missing"
        ));
    }
}

/// With `--device-group-only`: records under `Report::left_out_names` every
/// object that a converted object names through a registry reference (or
/// as a tag) and that only `omitted` defines, the containers whose content
/// was left out. A name that the folder of the object or a folder above it
/// defines in one of the reference's collections is not one of them.
fn note_left_out_names(
    containers: &[Container],
    own: &[BTreeMap<&'static str, Vec<Value>>],
    omitted: &[&Element],
    lines: &[Vec<usize>],
    report: &mut Report,
) {
    if omitted.is_empty() {
        return;
    }
    // What the omitted containers define. Their own report is dropped: the
    // user left them out.
    let mut gone: HashSet<(&'static str, String)> = HashSet::new();
    for element in omitted {
        let mut walker = Walker::new("", "");
        walker.walk(element, &[], None, false, &mut Report::default());
        for (collection, items) in walker.finish() {
            gone.extend(items.iter().map(|v| (collection, item_key(v))));
        }
    }
    let defined: Vec<HashSet<(&'static str, String)>> = own
        .iter()
        .map(|m| {
            m.iter()
                .flat_map(|(c, list)| list.iter().map(move |v| (*c, item_key(v))))
                .collect()
        })
        .collect();
    const TAGS: &[&str] = &["tags"];
    for (at, _) in containers.iter().enumerate() {
        for (collection, items) in &own[at] {
            let refs = client::collection_named(collection).map_or(&[][..], |(_, c)| c.refs);
            let fields = refs.iter().map(|r| (r.field, r.to)).chain([("tag", TAGS)]);
            for (field, to) in fields {
                let parts: Vec<&str> = field.split('.').collect();
                for item in items {
                    let mut names = Vec::new();
                    strings_below(item, &parts, &mut names);
                    for name in names {
                        let here = |t: &&'static str| {
                            lines[at]
                                .iter()
                                .any(|&i| defined[i].contains(&(*t, name.to_string())))
                        };
                        if to.iter().any(here) {
                            continue;
                        }
                        let left = to.iter().find(|t| gone.contains(&(**t, name.to_string())));
                        if let Some(target) = left {
                            report
                                .left_out_names
                                .entry((collection, target))
                                .or_default()
                                .insert(name.to_string());
                        }
                    }
                }
            }
        }
    }
}

/// The zones and the interfaces (names and `default_value`s) the folders
/// at `indexes` define.
fn names_in(
    own: &[BTreeMap<&'static str, Vec<Value>>],
    indexes: &[usize],
) -> BTreeMap<&'static str, BTreeSet<String>> {
    let mut out: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    for &i in indexes {
        for (collection, items) in &own[i] {
            let kind = match *collection {
                "zones" => "zones",
                c if c.ends_with("interfaces") => "interfaces",
                _ => continue,
            };
            for item in items {
                for key in ["name", "default_value"] {
                    if let Some(n) = item[key].as_str() {
                        out.entry(kind).or_default().insert(n.to_string());
                    }
                }
            }
        }
    }
    out
}

/// For each container, its index and the indexes of the converted folders
/// above it, the one nearest the root first. The folder index is built once.
fn lineages(containers: &[Container]) -> Vec<Vec<usize>> {
    let index = folder_index(containers);
    (0..containers.len())
        .map(|at| lineage_in(containers, &index, at))
        .collect()
}

fn folder_index<'c>(containers: &'c [Container]) -> HashMap<&'c str, usize> {
    let mut index = HashMap::with_capacity(containers.len());
    for (i, c) in containers.iter().enumerate() {
        index.insert(c.folder.as_str(), i);
    }
    index
}

fn lineage_in(containers: &[Container], index: &HashMap<&str, usize>, at: usize) -> Vec<usize> {
    let mut line = vec![at];
    let mut current = at;
    while let Some(parent) = containers[current].parent.as_deref() {
        match index.get(parent).copied() {
            Some(i) if !line.contains(&i) => {
                line.push(i);
                current = i;
            }
            _ => break,
        }
    }
    line.reverse();
    line
}

/// What the default output says about where the folders are in the tenant:
/// that shared rules in the root also apply to Prisma Access, that the
/// device groups must be able to see the shared folder, and that a folder
/// may sit deeper than SCM was seen to allow.
fn note_placement(
    containers: &[Container],
    own: &[BTreeMap<&'static str, Vec<Value>>],
    opts: &Options,
    report: &mut Report,
) {
    let shared = &opts.shared_folder;
    let group_parent = opts.group_parent();
    let rules: usize = client::all_collections()
        .filter(|c| c.rulebase().is_some())
        .filter_map(|c| own.first()?.get(c.name))
        .map(Vec::len)
        .sum();
    if *shared == ROOT_FOLDER && rules > 0 {
        report.notes.push(format!(
            "the {rules} rule(s) of Panorama's shared rulebases are in the folder `{ROOT_FOLDER}` \
             (Global), where they also apply to Prisma Access, which a Panorama for firewalls \
             never covered; `--shared-folder {DEFAULT_DEVICE_GROUP_PARENT}` keeps them on \
             firewalls only"
        ));
    }
    if *shared != ROOT_FOLDER && group_parent != shared && containers.len() > 1 {
        report.notes.push(format!(
            "the device groups are placed below `{}`, which in the tenant must be `{}` or a \
             folder below it; otherwise their folders do not see the shared objects",
            printable(group_parent),
            printable(shared)
        ));
    }
    // The level of each folder below All Firewalls, as far as it is known
    // without the tenant: a parent other than that folder is at least one
    // level down, and two when the conversion defines it below another.
    let base = match (group_parent, opts.shared_parent.as_deref()) {
        (DEFAULT_DEVICE_GROUP_PARENT, _) => 0,
        (parent, Some(above)) if parent == shared && above != DEFAULT_DEVICE_GROUP_PARENT => 2,
        _ => 1,
    };
    // A device group with a folder path (`--map-device-group FROM=A/B/C`):
    // the path counts, from the level its first element has at least.
    let path_of = |c: &Container| -> Option<Vec<&str>> {
        let name = c.from.strip_prefix("device group ")?;
        let (_, to) = opts.device_groups.iter().find(|(from, _)| from == name)?;
        let path: Vec<&str> = to.split('/').collect();
        (path.len() > 1 && c.parent.as_deref() == Some(shared.as_str())).then_some(path)
    };
    for c in containers.iter().skip(1) {
        let Some(path) = path_of(c) else {
            continue;
        };
        let first = path[0];
        if *shared != ROOT_FOLDER && !path.contains(&shared.as_str()) {
            report.notes.push(format!(
                "device group `{}` goes to `{}`, so in the tenant `{}` must be `{}` or a folder \
                 below it; otherwise its folder does not see the shared objects",
                printable(c.from.strip_prefix("device group ").unwrap_or(&c.from)),
                printable(&path.join("/")),
                printable(first),
                printable(shared)
            ));
        }
    }
    let mut level: BTreeMap<&str, usize> = BTreeMap::new();
    let mut deepest: Option<(usize, &str)> = None;
    for c in containers.iter().skip(1) {
        let above = c.below.as_deref().and_then(|p| level.get(p)).copied();
        let mine = match path_of(c) {
            Some(path) => {
                let first = match path[0] {
                    DEFAULT_DEVICE_GROUP_PARENT | ROOT_FOLDER => 0,
                    p if p == group_parent => base,
                    _ => base.max(1),
                };
                first + path.len() - 1
            }
            None => above.unwrap_or(base) + 1,
        };
        level.insert(&c.folder, mine);
        if deepest.is_none_or(|(most, _)| mine > most) {
            deepest = Some((mine, &c.folder));
        }
    }
    if let Some((mine, folder)) = deepest.filter(|(mine, _)| *mine > MAX_FOLDER_LEVELS) {
        let counted = match base {
            0 => String::new(),
            _ => format!(
                " (counting `{}` as level {base}, which is the least it can be below All \
                 Firewalls)",
                printable(group_parent)
            ),
        };
        report.warnings.push(format!(
            "folder `{}` is at level {mine} below `{DEFAULT_DEVICE_GROUP_PARENT}` (All \
             Firewalls){counted}, and SCM was seen to refuse a fifth folder level there, so an \
             import may fail to create it; give the device groups a flatter place with \
             --map-device-group or --device-group-parent",
            printable(folder)
        ));
    }
}

/// The definitions in `tenant/setup/folders.yaml`: every device group
/// folder below the tenant folder it belongs under, and the shared folder
/// when `--shared-parent` names its parent.
fn folder_definitions(containers: &[Container], parents: &[(String, String)]) -> Vec<Value> {
    let mut out = Vec::new();
    for (name, parent) in parents {
        let mut m = json::Map::new();
        m.insert("name".into(), name.as_str().into());
        m.insert("parent".into(), parent.as_str().into());
        m.insert("type".into(), "container".into());
        out.push(Value::Object(m));
    }
    for c in containers {
        let Some(parent) = c.below.as_deref() else {
            continue;
        };
        let mut m = json::Map::new();
        m.insert("name".into(), c.folder.as_str().into());
        m.insert("parent".into(), parent.into());
        m.insert("type".into(), "container".into());
        if let Some(d) = &c.description {
            m.insert("description".into(), d.as_str().into());
        }
        out.push(Value::Object(m));
    }
    out
}

type Placed<'a> = (Vec<Container<'a>>, Vec<&'a Element>, Vec<(String, String)>);

/// The shared folder and one folder per device group, parents first, the
/// elements whose content `--device-group-only` leaves out, and the
/// folders `--create-parents` defines with their parents.
fn containers<'a>(root: &'a Element, opts: &Options, report: &mut Report) -> Result<Placed<'a>> {
    let groups = root.entries(&["devices", "entry", "device-group"]);
    let parents: BTreeMap<&str, &str> = root
        .entries(&["readonly", "devices", "entry", "device-group"])
        .into_iter()
        .filter_map(|e| {
            let parent = e.child("parent-dg")?.text.trim();
            Some((e.attr("name")?, parent))
        })
        .filter(|(_, p)| !p.is_empty())
        .collect();
    let known: BTreeSet<&str> = groups.iter().filter_map(|g| g.attr("name")).collect();
    for (from, _) in &opts.device_groups {
        if !known.contains(from.as_str()) {
            bail!(
                "--map-device-group names `{}`, which is no device group of this config",
                printable(from)
            );
        }
    }
    let group_parent = opts.group_parent().to_string();
    let paths = folder_paths(opts, &group_parent)?;
    let folder_of = |dg: &str| -> String {
        match opts.device_groups.iter().find(|(from, _)| from == dg) {
            Some((_, to)) => to.rsplit('/').next().unwrap_or(to).to_string(),
            None => format!("{}{dg}", opts.prefix),
        }
    };
    let mut out = vec![Container {
        element: root.child("shared"),
        from: "shared".to_string(),
        folder: opts.shared_folder.clone(),
        parent: None,
        below: opts.shared_parent.clone(),
        description: None,
    }];
    // Parents first: a device group comes after the one above it.
    // The walk stops one level past the limit, so a long chain costs no
    // more than that per group. A loop is looked for once, in one pass over
    // the parents, and only when some group passes the limit.
    let parent = |at: &str| parents.get(at).copied().filter(|p| known.contains(p));
    let depth = |dg: &str| -> usize {
        let (mut at, mut depth) = (dg, 0);
        while let Some(p) = parent(at) {
            at = p;
            depth += 1;
            if depth > MAX_DEVICE_GROUP_LEVELS {
                break;
            }
        }
        depth
    };
    let mut ordered: Vec<(usize, &str, &Element)> = Vec::new();
    for g in &groups {
        let Some(name) = g.attr("name") else {
            report
                .not_converted
                .push("a device group without a name".to_string());
            continue;
        };
        ordered.push((depth(name), name, g));
    }
    if ordered.iter().any(|(d, _, _)| *d > MAX_DEVICE_GROUP_LEVELS) {
        let mut done: HashSet<&str> = HashSet::new();
        for start in &known {
            let mut path: HashSet<&str> = HashSet::new();
            let mut at = *start;
            while !done.contains(at) {
                if !path.insert(at) {
                    bail!("the device groups' parents form a loop");
                }
                match parent(at) {
                    Some(p) => at = p,
                    None => break,
                }
            }
            done.extend(path);
        }
    }
    if let Some((_, name, _)) = ordered
        .iter()
        .find(|(d, _, _)| *d >= MAX_DEVICE_GROUP_LEVELS)
    {
        bail!(
            "device group `{}` sits below more than {MAX_DEVICE_GROUP_LEVELS} levels of device \
             groups, and Panorama allows {MAX_DEVICE_GROUP_LEVELS}, so this is no Panorama config",
            printable(name)
        );
    }
    ordered.sort_by_key(|(depth, name, _)| (*depth, *name));
    // --device-group: the named groups and the groups below them are
    // selected, and the groups above a selected one come along.
    let selecting = !opts.only_groups.is_empty();
    if let Some(unknown) = opts
        .only_groups
        .iter()
        .find(|name| !known.contains(name.as_str()))
    {
        let names: Vec<String> = known
            .iter()
            .map(|n| format!("`{}`", printable(n)))
            .collect();
        bail!(
            "--device-group names `{}`, which is no device group of this config; the device \
             groups are {}",
            printable(unknown),
            names.join(", ")
        );
    }
    let above = |dg: &str| -> Vec<&str> {
        let mut line = Vec::new();
        let mut at = dg;
        while let Some(p) = parents.get(at).filter(|p| known.contains(**p)) {
            line.push(*p);
            at = p;
        }
        line
    };
    let named = |dg: &str| opts.only_groups.iter().any(|n| n == dg);
    let selected: BTreeSet<&str> = known
        .iter()
        .copied()
        .filter(|dg| !selecting || named(dg) || above(dg).iter().any(|a| named(a)))
        .collect();
    let came_along: BTreeSet<&str> = selected
        .iter()
        .flat_map(|dg| above(dg))
        .filter(|a| !selected.contains(a))
        .collect();
    let mut omitted: Vec<&'a Element> = Vec::new();
    let mut dropped: Vec<&'a Element> = Vec::new();
    if selecting {
        let role = match (opts.selected_only, opts.shared_needed) {
            (true, _) => ROLE_FOLDER_ONLY,
            (false, true) => ROLE_NEEDED,
            (false, false) => ROLE_ABOVE,
        };
        report.roles.insert(opts.shared_folder.clone(), role);
        if opts.selected_only {
            omitted.extend(out[0].element.take());
        }
    }
    for (_, name, g) in ordered {
        if !selected.contains(name) && !came_along.contains(name) {
            dropped.push(g);
            report.left_out_groups += 1;
            continue;
        }
        // A group above a selected one keeps its folder; with
        // --device-group-only it loses its content.
        let folder_only = opts.selected_only && came_along.contains(name);
        if selecting {
            let role = match (selected.contains(name), folder_only) {
                (true, _) => ROLE_SELECTED,
                (false, true) => ROLE_FOLDER_ONLY,
                (false, false) if opts.shared_needed => ROLE_NEEDED,
                (false, false) => ROLE_ABOVE,
            };
            report.roles.insert(folder_of(name), role);
        }
        if folder_only {
            omitted.push(g);
        }
        // A top device group sees the shared folder and is defined below
        // the device-group parent, which may be another folder.
        // A folder path puts a folder below its next-to-last element.
        let path = paths.get(name);
        let top = match path {
            Some(path) => (opts.shared_folder.clone(), path[path.len() - 2].to_string()),
            None => (opts.shared_folder.clone(), group_parent.clone()),
        };
        let (parent, below) = match parents.get(name) {
            Some(p) if known.contains(*p) => {
                let above = folder_of(p);
                if let Some(path) = path.filter(|path| path[path.len() - 2] != above) {
                    bail!(
                        "device group `{}` is below device group `{}`, whose folder is `{}`, so \
                         the folder path --map-device-group gives it must end in `{}/<folder>`, \
                         and `{}` does not",
                        printable(name),
                        printable(p),
                        printable(&above),
                        printable(&above),
                        printable(&path.join("/"))
                    );
                }
                (above.clone(), above)
            }
            Some(p) => {
                report.not_converted.push(format!(
                    "the parent `{}` of device group `{}` is no device group of this config, \
                     so its folder is placed with the top device groups",
                    printable(p),
                    printable(name)
                ));
                top
            }
            None => top,
        };
        let description = g
            .child("description")
            .map(|d| d.text.clone())
            .filter(|d| !d.is_empty());
        out.push(Container {
            element: (!folder_only).then_some(g),
            from: format!("device group {name}"),
            folder: folder_of(name),
            parent: Some(parent),
            below: Some(below),
            description,
        });
    }
    // A device group named like a folder every tenant has would be imported
    // into that folder: its rules would land in `Mobile Users` or `All`.
    // Only a name the user gave with --map-device-group may be one. A space
    // at either end is refused, so no name differs from one only by it.
    for (name, c) in out.iter().skip(1).filter_map(|c| {
        let name = c.from.strip_prefix("device group ")?;
        Some((name, c))
    }) {
        if c.folder.trim() != c.folder {
            bail!(
                "device group `{}` would become the folder `{}`, which starts or ends with a \
                 space; give it another folder name with --map-device-group",
                printable(name),
                printable(&c.folder)
            );
        }
    }
    for (name, c) in out.iter().skip(1).filter_map(|c| {
        let name = c.from.strip_prefix("device group ")?;
        Some((name, c))
    }) {
        let Some(known) = WELL_KNOWN_FOLDERS
            .iter()
            .find(|k| k.eq_ignore_ascii_case(c.folder.trim()))
        else {
            continue;
        };
        if opts.device_groups.iter().any(|(from, _)| from == name) {
            report.warnings.push(format!(
                "device group `{}` is mapped to `{}`, a folder every tenant has, so its objects \
                 and rules go into that folder",
                printable(name),
                printable(&c.folder)
            ));
            continue;
        }
        bail!(
            "device group `{}` would become the folder `{}`, and `{known}` is a folder a tenant \
             already has, so an import would write the device group's config into it; give the \
             device group another folder name with --map-device-group or --device-group-prefix \
             (or map it to that folder on purpose with --map-device-group)",
            printable(name),
            printable(&c.folder)
        );
    }
    let bad: Vec<String> = out
        .iter()
        .filter(|c| !is_folder_name(&c.folder))
        .map(|c| format!("`{}` (from {})", printable(&c.folder), printable(&c.from)))
        .collect();
    if !bad.is_empty() {
        bail!(
            "these folder names do not match the SCM pattern ^[a-zA-Z\\d\\-_\\. ]+$ or are longer \
             than {MAX_FOLDER_NAME} characters: {}; give each another name with \
             --map-device-group or --shared-folder",
            bad.join(", ")
        );
    }
    if let Some(parent) = &opts.device_group_parent {
        if !is_folder_name(parent) {
            bail!(
                "--device-group-parent `{}` does not match the SCM pattern ^[a-zA-Z\\d\\-_\\. ]+$ \
                 or is longer than {MAX_FOLDER_NAME} characters",
                printable(parent)
            );
        }
    }
    if let Some(parent) = &opts.shared_parent {
        if opts.shared_folder == ROOT_FOLDER {
            bail!(
                "--shared-parent cannot be used when the shared folder is `{ROOT_FOLDER}`: that \
                 is the root of the tenant's folders and has no parent; name another folder \
                 with --shared-folder, or leave --shared-parent out"
            );
        }
        if *parent == group_parent && group_parent != opts.shared_folder {
            bail!(
                "--shared-parent and --device-group-parent both name `{}`, which would put \
                 the device groups next to the shared folder, where they cannot see its \
                 objects",
                printable(parent)
            );
        }
        if !is_folder_name(parent) {
            bail!(
                "--shared-parent `{}` does not match the SCM pattern ^[a-zA-Z\\d\\-_\\. ]+$ or is \
                 longer than {MAX_FOLDER_NAME} characters",
                printable(parent)
            );
        }
        if *parent == opts.shared_folder {
            bail!(
                "--shared-parent `{}` is the shared folder itself",
                printable(parent)
            );
        }
        if out.iter().any(|c| c.folder == *parent) {
            bail!(
                "--shared-parent `{}` is a folder this conversion defines below the shared \
                 folder, so the folders would form a loop",
                printable(parent)
            );
        }
    }
    let mut seen: BTreeMap<&str, &str> = BTreeMap::new();
    for c in &out {
        if let Some(other) = seen.insert(&c.folder, &c.from) {
            bail!(
                "{} and {} would both become the folder `{}`; give one another name with \
                 --map-device-group",
                printable(other),
                printable(&c.from),
                printable(&c.folder)
            );
        }
    }
    // The folders --create-parents defines above the device groups' own.
    let mut defined: Vec<(String, String)> = Vec::new();
    if opts.create_parents {
        for (name, path) in &paths {
            let top = out.iter().any(|c| {
                c.from == format!("device group {name}")
                    && c.parent.as_deref() == Some(&opts.shared_folder)
            });
            if !top {
                continue;
            }
            for (k, element) in path[..path.len() - 1].iter().enumerate() {
                let parent = match k {
                    0 if is_given_folder(element, opts, &group_parent) => continue,
                    0 => group_parent.clone(),
                    _ => path[k - 1].to_string(),
                };
                if out.iter().any(|c| c.folder.eq_ignore_ascii_case(element)) {
                    bail!(
                        "`{}` of the folder path `{}` is also a folder this conversion makes of \
                         `shared` or a device group",
                        printable(element),
                        printable(&path.join("/"))
                    );
                }
                match defined
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(element))
                {
                    Some((n, _)) if n != element => bail!(
                        "the folder paths of --map-device-group name `{}` and `{}`, which differ \
                         only in letter case",
                        printable(n),
                        printable(element)
                    ),
                    Some((_, other)) if *other != parent => bail!(
                        "the folder paths of --map-device-group put `{}` below both `{}` and \
                         `{}`",
                        printable(element),
                        printable(other),
                        printable(&parent)
                    ),
                    Some(_) => {}
                    None => defined.push((element.to_string(), parent)),
                }
            }
        }
    }
    if let Some(group) = out.iter().skip(1).find(|c| c.folder == group_parent) {
        bail!(
            "{} would become the folder `{}`, which is the folder the device groups go below, \
             so the folders would form a loop; give the device group another folder with \
             --map-device-group, or name another folder with --device-group-parent",
            printable(&group.from),
            printable(&group_parent)
        );
    }
    if selecting {
        // The stacks and templates that only groups without converted
        // content reference are left out with them.
        let stacks = root.entries(&["devices", "entry", "template-stack"]);
        let referenced = |groups: &mut dyn Iterator<Item = &'a Element>| -> BTreeSet<String> {
            let mut names = BTreeSet::new();
            for group in groups {
                let refs = group.child("reference-templates").map(Element::members);
                for name in refs.unwrap_or_default() {
                    names.insert(name.to_string());
                    let stack = stacks.iter().find(|s| s.attr("name") == Some(name));
                    let members = stack
                        .and_then(|s| s.child("templates"))
                        .map(Element::members);
                    names.extend(members.unwrap_or_default().into_iter().map(str::to_string));
                }
            }
            names
        };
        let kept = referenced(&mut out.iter().skip(1).filter_map(|c| c.element));
        let left = referenced(&mut dropped.iter().chain(&omitted).copied());
        report.left_templates = left.difference(&kept).cloned().collect();
        let folders = |role: &str| -> Vec<String> {
            let mut names: Vec<String> = out
                .iter()
                .filter(|c| report.roles.get(&c.folder).copied() == Some(role))
                .map(|c| format!("`{}`", printable(&c.folder)))
                .collect();
            names.dedup();
            names
        };
        let along = folders(ROLE_ABOVE);
        if !along.is_empty() {
            report.notes.push(format!(
                "{} folder(s) are converted only because a selected device group is below \
                 them ({}); an import creates their objects and rules too \
                 (--device-group-only leaves their content out)",
                along.len(),
                along.join(", ")
            ));
        }
        let bare = folders(ROLE_FOLDER_ONLY);
        if !bare.is_empty() {
            report.notes.push(format!(
                "--device-group-only: the content of {} folder(s) above the selected device \
                 groups is left out ({}); the folders are kept so the selected ones have a \
                 place, and what the selected objects name there is listed under `needed:`",
                bare.len(),
                bare.join(", ")
            ));
        }
        if report.left_out_groups > 0 || !report.left_templates.is_empty() {
            report.notes.push(format!(
                "{} device group(s) and {} template stack(s) or template(s) that only \
                 left-out device groups reference are left out (--device-group)",
                report.left_out_groups,
                report.left_templates.len()
            ));
        }
    }
    Ok((out, omitted, defined))
}

/// Refuses a folder path element above the last that is a folder the
/// conversion makes (a `-firewalls` folder included), in any letter case:
/// the device group's folder would be placed below another group's folder
/// and see its config. The one exception is the next-to-last element of a
/// child group's path, which must be the folder of its parent group.
fn refuse_converted_in_paths(containers: &[Container], opts: &Options) -> Result<()> {
    for c in containers.iter().skip(1) {
        let Some(name) = c.from.strip_prefix("device group ") else {
            continue;
        };
        let Some((_, to)) = opts.device_groups.iter().find(|(from, _)| from == name) else {
            continue;
        };
        let path: Vec<&str> = to.split('/').collect();
        let child = c.parent.as_deref() != Some(opts.shared_folder.as_str());
        let group_parent = opts.group_parent();
        for (k, element) in path[..path.len() - 1].iter().enumerate() {
            if k == 0 && is_given_folder(element, opts, group_parent) {
                continue;
            }
            let parent_folder =
                child && k == path.len() - 2 && c.parent.as_deref() == Some(*element);
            if parent_folder {
                continue;
            }
            if containers
                .iter()
                .any(|o| o.folder.eq_ignore_ascii_case(element))
            {
                bail!(
                    "`{}` of the folder path `{}` is also a folder this conversion makes of \
                     `shared` or a device group (letter case aside), so device group `{}` would \
                     be placed below it and see its config",
                    printable(element),
                    printable(to),
                    printable(name)
                );
            }
        }
    }
    Ok(())
}

/// The root, the shared folder, and the device-group parent: the folders a
/// conversion places things in without defining them.
fn is_given_folder(name: &str, opts: &Options, group_parent: &str) -> bool {
    name == ROOT_FOLDER || name == opts.shared_folder || name == group_parent
}

/// The folder paths `--map-device-group` gives (`A/B/C`), by device group,
/// each checked: every element is a folder name, none is empty or named
/// twice, the path has at most `MAX_FOLDER_LEVELS` elements, and only the
/// first may be the root, the shared folder, or the device-group parent,
/// while no element above the last is another folder every tenant has.
/// `--create-parents` needs a path.
fn folder_paths<'o>(
    opts: &'o Options,
    group_parent: &str,
) -> Result<BTreeMap<&'o str, Vec<&'o str>>> {
    let mut paths = BTreeMap::new();
    for (from, to) in opts.device_groups.iter().filter(|(_, to)| to.contains('/')) {
        let elements: Vec<&str> = to.split('/').collect();
        let shown = || format!("{}={}", printable(from), printable(to));
        if elements.iter().any(|e| e.is_empty()) {
            bail!(
                "--map-device-group `{}` has an empty element in its folder path; write a path as \
                 A/B/C",
                shown()
            );
        }
        if elements.len() > MAX_FOLDER_LEVELS {
            bail!(
                "the folder path of --map-device-group `{}` has {} elements, and SCM was seen to \
                 take at most {MAX_FOLDER_LEVELS} folder levels below All Firewalls",
                shown(),
                elements.len()
            );
        }
        if let Some(bad) = elements.iter().find(|e| !is_folder_name(e)) {
            bail!(
                "`{}` of the folder path of --map-device-group `{}` does not match the SCM pattern \
                 ^[a-zA-Z\\d\\-_\\. ]+$ or is longer than {MAX_FOLDER_NAME} characters",
                printable(bad),
                shown()
            );
        }
        for (k, e) in elements.iter().enumerate() {
            if elements[..k].contains(e) {
                bail!(
                    "the folder path of --map-device-group `{}` names `{}` twice",
                    shown(),
                    printable(e)
                );
            }
        }
        for (k, e) in elements[..elements.len() - 1].iter().enumerate() {
            let given = is_given_folder(e, opts, group_parent);
            if k > 0 && given {
                bail!(
                    "`{}` in the folder path of --map-device-group `{}` is the root, the shared \
                     folder, or the device-group parent, which only the first element of a path \
                     may be",
                    printable(e),
                    shown()
                );
            }
            let known = WELL_KNOWN_FOLDERS
                .iter()
                .find(|w| w.eq_ignore_ascii_case(e.trim()));
            if let (Some(known), false) = (known, given) {
                bail!(
                    "`{known}` is a folder every tenant has, so it cannot hold the folder path of \
                     --map-device-group `{}`",
                    shown()
                );
            }
        }
        paths.insert(from.as_str(), elements);
    }
    if opts.create_parents && paths.is_empty() {
        bail!(
            "--create-parents defines the folders of a --map-device-group folder path (A/B/C), \
             and no --map-device-group value has one"
        );
    }
    Ok(paths)
}

/// Converts the elements below one container (or one template root) into
/// items by collection. `folder` is what each item's `folder` says, and
/// `from` names the container in report lines.
struct Walker<'a> {
    folder: &'a str,
    from: &'a str,
    /// Items by collection, each with the index in `MAPPINGS` of the
    /// mapping that gave it.
    items: BTreeMap<&'static str, Vec<(usize, Value)>>,
    singles: BTreeMap<&'static str, json::Map>,
    /// The names of the rules converted so far, by collection, over every
    /// `rules` list of a rulebase.
    rule_names: BTreeMap<&'static str, BTreeSet<String>>,
}

impl<'a> Walker<'a> {
    fn new(folder: &'a str, from: &'a str) -> Walker<'a> {
        Walker {
            folder,
            from,
            items: BTreeMap::new(),
            singles: BTreeMap::new(),
            rule_names: BTreeMap::new(),
        }
    }

    /// The items, with the settings objects of `Kind::Single` mappings.
    /// Items of one collection and key are merged (`merge_items`).
    fn finish(mut self) -> BTreeMap<&'static str, Vec<Value>> {
        for (collection, mut object) in std::mem::take(&mut self.singles) {
            object.insert("folder".into(), self.folder.into());
            let list = self.items.entry(collection).or_default();
            list.push((usize::MAX, Value::Object(object)));
        }
        let items = std::mem::take(&mut self.items);
        items
            .into_iter()
            .map(|(collection, list)| (collection, merge_items(list)))
            .collect()
    }

    /// Walks the children of `element`, which sits at `path`. `parent` is
    /// the name of the entry the last `*` of the path matched. In a `quiet`
    /// walk (below an entry another mapping converted) an element that no
    /// mapping names is skipped instead of reported.
    fn walk(
        &mut self,
        element: &Element,
        path: &[&str],
        parent: Option<&str>,
        quiet: bool,
        report: &mut Report,
    ) {
        for child in &element.children {
            let mut at: Vec<&str> = path.to_vec();
            at.push(child.name.as_str());
            self.visit(child, &at, parent, quiet, report);
        }
    }

    fn visit(
        &mut self,
        child: &Element,
        at: &[&str],
        parent: Option<&str>,
        quiet: bool,
        report: &mut Report,
    ) {
        if !quiet {
            count_attributes(child, report);
        }
        let group: Vec<(usize, &Mapping)> = MAPPINGS
            .iter()
            .enumerate()
            .filter(|(_, m)| m.path == at)
            .collect();
        if let Some((_, first)) = group.first() {
            match first.kind {
                Kind::Entries => {
                    for (i, m) in &group {
                        let rule = crate::client::collection_named(m.collection)
                            .is_some_and(|(_, c)| c.rulebase().is_some());
                        let mut fresh = BTreeSet::new();
                        let names = match rule {
                            true => self.rule_names.entry(m.collection).or_default(),
                            false => &mut fresh,
                        };
                        let converted =
                            convert_entries(child, m, self.folder, parent, names, report);
                        let list = self.items.entry(m.collection).or_default();
                        list.extend(converted.into_iter().map(|v| (*i, v)));
                    }
                    let mut below: Vec<&str> = at.to_vec();
                    below.push("*");
                    if MAPPINGS.iter().any(|m| m.path.starts_with(&below)) {
                        for entry in child.children.iter().filter(|e| e.name == "entry") {
                            let name = entry.attr("name");
                            self.walk(entry, &below, name, true, report);
                        }
                    }
                }
                Kind::Single(_) => {
                    let group: Vec<&Mapping> = group.iter().map(|(_, m)| *m).collect();
                    self.single(child, at, &group, parent, report)
                }
            }
            return;
        }
        if at.len() == 1 && FOLDER_ELEMENTS.contains(&at[0]) {
            return;
        }
        if MAPPINGS.iter().any(|m| m.path.starts_with(at)) {
            self.walk(child, at, parent, quiet, report);
            return;
        }
        if quiet {
            return;
        }
        // An empty element holds nothing that could be lost.
        let held = match (child.children.len(), child.text.trim().is_empty()) {
            (0, true) => return,
            (0, false) => "a value".to_string(),
            (n, _) => format!("{n} item(s)"),
        };
        let why = match NOT_CONVERTED.iter().find(|(p, _)| *p == at) {
            Some((_, why)) => format!("because {why}"),
            None => "scmuggler has no conversion for this element".to_string(),
        };
        report.not_converted.push(format!(
            "{} {}: {held}, {why}",
            printable(self.from),
            printable(&at.join("/"))
        ));
    }

    /// The children of `e` become fields of the settings objects of the
    /// mappings in `group`; a child that another mapping's path goes through
    /// is visited instead, and one no shape names is left out.
    fn single(
        &mut self,
        e: &Element,
        at: &[&str],
        group: &[&Mapping],
        parent: Option<&str>,
        report: &mut Report,
    ) {
        let parsed: Vec<(&Mapping, Vec<Field>)> =
            group.iter().map(|m| (*m, parse_fields(m.shape))).collect();
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for child in &e.children {
            let mut sub: Vec<&str> = at.to_vec();
            sub.push(child.name.as_str());
            if MAPPINGS.iter().any(|m| m.path.starts_with(&sub)) {
                self.visit(child, &sub, parent, true, report);
                continue;
            }
            count_attributes(child, report);
            let path = sub.join("/");
            let found = parsed.iter().find_map(|(m, fields)| {
                let field = fields.iter().find(|f| f.xml == child.name)?;
                Some((*m, field))
            });
            let mut ctx = Ctx {
                trouble: Vec::new(),
                collection: group[0].collection,
                report,
            };
            let Some((m, field)) = found else {
                ctx.left_out(path);
                continue;
            };
            ctx.collection = m.collection;
            if !seen.insert(&child.name) {
                ctx.bad(path);
                continue;
            }
            let Some(v) = ctx.value(child, &field.ty, &path) else {
                continue;
            };
            let Kind::Single(into) = m.kind else {
                continue;
            };
            let mut object = self.singles.entry(m.collection).or_default();
            for part in into.split('.').filter(|p| !p.is_empty()) {
                let slot = object
                    .entry(part.to_string())
                    .or_insert_with(|| Value::Object(json::Map::new()));
                let Value::Object(inner) = slot else {
                    unreachable!("a settings path holds only objects")
                };
                object = inner;
            }
            object.entry(field.key.clone()).or_insert(v);
        }
    }
}

/// Merges the items of one collection that share a key (`item_key`: the
/// name, the threat id, or none for a settings object) into one, in the
/// order of their mappings in `MAPPINGS` and then of the document, the
/// earlier value winning a field both set. A WildFire analysis profile's
/// mapping comes before the antivirus profile's, so the WildFire profile
/// wins a field both profiles set.
fn merge_items(mut list: Vec<(usize, Value)>) -> Vec<Value> {
    list.sort_by_key(|(i, _)| *i);
    let mut out: Vec<Value> = Vec::with_capacity(list.len());
    let mut index: HashMap<String, usize> = HashMap::new();
    for (_, item) in list {
        match index.entry(item_key(&item)) {
            std::collections::hash_map::Entry::Occupied(at) => {
                deep_merge(&mut out[*at.get()], &item)
            }
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(out.len());
                out.push(item);
            }
        }
    }
    out
}

/// Adds what `other` has and `base` lacks, at every depth of nested objects.
fn deep_merge(base: &mut Value, other: &Value) {
    let (Value::Object(base), Value::Object(other)) = (base, other) else {
        return;
    };
    for (k, v) in other {
        match base.get_mut(k) {
            Some(b) => deep_merge(b, v),
            None => {
                base.insert(k.clone(), v.clone());
            }
        }
    }
}

fn count_attributes(e: &Element, report: &mut Report) {
    for (name, _) in &e.attrs {
        if !(e.name == "entry" && name == "name") {
            *report.attributes.entry(name.clone()).or_default() += 1;
        }
    }
}

/// The items of one mapped element: one per `entry` with a name (with
/// `within`, one per entry that has that child).
fn convert_entries(
    list: &Element,
    m: &Mapping,
    folder: &str,
    parent: Option<&str>,
    names: &mut BTreeSet<String>,
    report: &mut Report,
) -> Vec<Value> {
    let fields = parse_fields(m.shape);
    let mut out: Vec<Value> = Vec::new();
    let primary = m.within.is_none();
    for entry in &list.children {
        if primary {
            count_attributes(entry, report);
        }
        let name = entry.attr("name").filter(|n| !n.is_empty());
        let Some(name) = name.filter(|_| entry.name == "entry") else {
            if primary {
                *report
                    .left_out
                    .entry((m.collection, format!("{} (not a named entry)", entry.name)))
                    .or_default() += 1;
            }
            continue;
        };
        // With `within`, the item is read from an element that holds only
        // that child, so the entry's other children are not left out twice.
        let only;
        let source = match m.within {
            Some(child) => match entry.child(child) {
                Some(c) => {
                    only = Element {
                        children: vec![c.clone()],
                        ..Element::default()
                    };
                    &only
                }
                None => continue,
            },
            None => entry,
        };
        if !names.insert(name.to_string()) {
            if primary {
                report.not_converted.push(format!(
                    "{} `{}` in folder `{}`: a second entry of this name",
                    m.collection,
                    printable(name),
                    printable(folder)
                ));
            }
            continue;
        }
        if primary {
            if let Some(why) = refusal(m.collection, entry, &fields) {
                report.not_converted.push(format!(
                    "{} `{}` in folder `{}`: {why}",
                    m.collection,
                    printable(name),
                    printable(folder)
                ));
                continue;
            }
        }
        let mut ctx = Ctx {
            collection: m.collection,
            report,
            trouble: Vec::new(),
        };
        let mut object = ctx.object(source, &fields, "");
        let trouble = ctx.trouble;
        if primary && is_rule_collection(m.collection) {
            if let Some(path) = unread_rule_field(&trouble, &fields) {
                report.not_converted.push(format!(
                    "{} `{}` in folder `{}`: its `{}` holds something scmuggler cannot read, and \
                     without it the rule would match other traffic or act otherwise",
                    m.collection,
                    printable(name),
                    printable(folder),
                    printable(&path)
                ));
                continue;
            }
        }
        drop_any_choices(&mut object, source, &fields);
        object.insert(m.name_key.into(), name.into());
        if let (Some(key), Some(p)) = (m.parent, parent) {
            object.insert(key.into(), p.into());
        }
        object.insert("folder".into(), folder.into());
        out.push(Value::Object(object));
    }
    out
}

/// Why an entry is not converted at all, when converting it would give a
/// rule that matches more traffic or enforces less than the Panorama rule.
fn refusal(collection: &str, entry: &Element, fields: &[Field]) -> Option<String> {
    if collection == "external-dynamic-lists" {
        let kinds = entry.child("type").map(|t| t.children.as_slice());
        let urls: Vec<&Element> = kinds
            .unwrap_or_default()
            .iter()
            .filter_map(|k| k.child("url"))
            .collect();
        if urls.iter().any(|u| url_has_userinfo(&u.text)) {
            return Some(
                "its URL holds a user name or password, which a snapshot never holds (give \
                 them in the list's authentication)"
                    .to_string(),
            );
        }
        if let Some(param) = urls.iter().find_map(|u| credential_parameter(&u.text)) {
            let which = match param {
                crate::scope::SecretParameter::Named(name) => {
                    format!("the query parameter `{}`", printable(&name))
                }
                crate::scope::SecretParameter::Nameless => {
                    "a query parameter without a name".to_string()
                }
            };
            return Some(format!(
                "its URL has {which}, which looks like a credential, and a snapshot never \
                 holds one"
            ));
        }
        return None;
    }
    if !is_rule_collection(collection) {
        return None;
    }
    if let Some(why) = rule_refusal(entry, fields) {
        return Some(why);
    }
    let security = matches!(collection, "security-rules" | "security-rules-post");
    if !security {
        return None;
    }
    if let Some(missing) = SECURITY_MATCH_FIELDS
        .iter()
        .find(|f| entry.child(f).is_none())
    {
        return Some(format!(
            "it has no `{missing}`, which every Panorama security rule holds, and without it \
             the rule would match other traffic"
        ));
    }
    if let Some(kind) = entry.child("rule-type").map(|t| t.text.trim()) {
        if kind != "universal" {
            return Some(format!(
                "its rule type is `{}`, and an SCM security rule has no rule type, so it would \
                 match as a universal rule",
                printable(kind)
            ));
        }
    }
    if entry.at(&["profile-setting", "profiles"]).is_some() {
        return Some(
            "it names single security profiles, and an SCM rule names only a profile group, so \
             it would lose its profiles (put them into a profile group in Panorama)"
                .to_string(),
        );
    }
    None
}

/// True when a URL has user info (`user:password@`) in its authority,
/// also when it is written with one slash after the scheme or without a
/// scheme (`//user@host`).
fn url_has_userinfo(url: &str) -> bool {
    let url = url.trim();
    let scheme = url
        .find(':')
        .filter(|&at| {
            at > 0
                && url[..at]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        })
        .map_or(0, |at| at + 1);
    let rest = url[scheme..].trim_start_matches(['/', '\\']);
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or_default();
    authority.contains('@')
}

/// The first query or fragment parameter of `url` named like a credential
/// (`scope::secret_parameter`).
fn credential_parameter(url: &str) -> Option<crate::scope::SecretParameter> {
    crate::scope::secret_parameter(url.trim())
}

/// Children of a rule that no shape maps and that change neither what the
/// rule matches nor what it does: `group-tag` only groups rules in a view,
/// and `description` is text.
const HARMLESS_RULE_CHILDREN: &[&str] = &["group-tag", "description"];

/// Member lists of a rule that may be empty: they name no traffic.
const EMPTY_RULE_LISTS: &[&str] = &["tag", "profile-setting/group"];

/// The match fields every Panorama security rule holds; PAN-OS commits no
/// rule without one, and a missing one must not become `any`.
const SECURITY_MATCH_FIELDS: &[&str] = &[
    "from",
    "to",
    "source",
    "destination",
    "service",
    "application",
];

/// Why a rule is not converted because a child the shape does not map
/// would change what it matches or does. A device `target` that names a
/// firewall or a tag, a negation set to `yes`, and any other child that
/// holds more than `any` members count; an empty child, a negation set to
/// `no`, and a member list of `any` alone mean what a rule without them
/// means.
fn is_rule_collection(collection: &str) -> bool {
    crate::client::collection_named(collection).is_some_and(|(_, c)| c.rulebase().is_some())
}

/// Leaves out a field whose element holds only an empty `any` choice
/// (`<dscp-tos><any/></dscp-tos>`), which means what a missing field means.
fn drop_any_choices(object: &mut json::Map, source: &Element, fields: &[Field]) {
    for field in fields {
        let any_only = source.child(&field.xml).is_some_and(|e| {
            !e.children.is_empty()
                && e.children
                    .iter()
                    .all(|c| c.name == "any" && c.children.is_empty() && c.text.trim().is_empty())
        });
        if any_only && matches!(object.get(&field.key), Some(Value::Object(o)) if o.is_empty()) {
            object.remove(&field.key);
        }
    }
}

/// The first path a rule item left out or could not read inside a field
/// its shape maps. A child no field maps was judged by `rule_refusal`, so
/// what it left out is no reason to refuse the rule.
fn unread_rule_field(trouble: &[String], fields: &[Field]) -> Option<String> {
    trouble
        .iter()
        .find(|path| {
            let top = path.split('/').next().unwrap_or_default();
            fields.iter().any(|f| f.xml == top)
        })
        .cloned()
}

/// True for an element whose every leaf holds `no` or nothing. A `member`
/// is a name and never such a leaf, also when the name is `no`.
fn only_no(e: &Element) -> bool {
    let text = e.text.trim();
    if e.name == "member" {
        return false;
    }
    match e.children.is_empty() {
        true => text.is_empty() || text == "no",
        false => text.is_empty() && e.children.iter().all(only_no),
    }
}

/// True for a `target` that names no firewall: nothing but an empty
/// `devices`, an empty `tags`, and `negate` set to `no`.
fn targets_every_firewall(target: &Element) -> bool {
    let empty = |e: &Element| e.children.is_empty() && e.text.trim().is_empty();
    target.text.trim().is_empty()
        && target.children.iter().all(|c| match c.name.as_str() {
            "devices" | "tags" => empty(c),
            "negate" => c.children.is_empty() && c.text.trim() == "no",
            _ => false,
        })
}

fn rule_refusal(entry: &Element, fields: &[Field]) -> Option<String> {
    let targets: Vec<&Element> = entry
        .children
        .iter()
        .filter(|c| c.name == "target")
        .collect();
    if targets.len() > 1 || targets.iter().any(|t| !targets_every_firewall(t)) {
        return Some(
            "its target limits it to some firewalls (or to every firewall but some), and \
             scmuggler writes no rule for named firewalls, so it would apply to every \
             firewall of its folder"
                .to_string(),
        );
    }
    for child in &entry.children {
        let name = child.name.as_str();
        if name == "target"
            || HARMLESS_RULE_CHILDREN.contains(&name)
            || fields.iter().any(|f| f.xml == name)
        {
            continue;
        }
        let any = !child.children.is_empty()
            && child.text.trim().is_empty()
            && child
                .children
                .iter()
                .all(|m| m.name == "member" && m.children.is_empty() && m.text.trim() == "any");
        if only_no(child) || any {
            continue;
        }
        return Some(format!(
            "it has `{}`, which the SCM rule has no field for, and without it the rule would \
             match other traffic or act otherwise",
            printable(name)
        ));
    }
    None
}

struct Ctx<'r> {
    collection: &'static str,
    report: &'r mut Report,
    /// Every path this item left out or could not read.
    trouble: Vec<String>,
}

impl Ctx<'_> {
    fn left_out(&mut self, path: String) {
        self.trouble.push(path.clone());
        *self
            .report
            .left_out
            .entry((self.collection, path))
            .or_default() += 1;
    }

    fn bad(&mut self, path: String) {
        self.trouble.push(path.clone());
        *self
            .report
            .bad_values
            .entry((self.collection, path))
            .or_default() += 1;
    }

    fn object(&mut self, e: &Element, fields: &[Field], path: &str) -> json::Map {
        let mut out = json::Map::new();
        if !e.text.trim().is_empty() {
            self.left_out(join(path, "(text)"));
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for child in &e.children {
            count_attributes(child, self.report);
            let at = join(path, &child.name);
            let Some(field) = fields.iter().find(|f| f.xml == child.name) else {
                self.left_out(at);
                continue;
            };
            if !seen.insert(&child.name) {
                self.bad(at);
                continue;
            }
            if let Some(v) = self.value(child, &field.ty, &at) {
                out.insert(field.key.clone(), v);
            }
        }
        out
    }

    fn value(&mut self, e: &Element, ty: &Ty, path: &str) -> Option<Value> {
        let text = e.text.as_str();
        let plain = e.children.is_empty();
        let v = match ty {
            Ty::Checked => {
                if e.name == "any" && !(plain && text.trim().is_empty()) {
                    self.bad(path.to_string());
                }
                return None;
            }
            Ty::Str if plain => Some(Value::from(text)),
            Ty::Enum(_) if plain && text.trim().is_empty() => return None,
            Ty::Enum(values) if plain => values
                .iter()
                .find(|v| *v == text.trim())
                .map(|v| Value::from(v.as_str())),
            Ty::Secret if plain => Some(Value::from(snapshot::SECRET_PLACEHOLDER)),
            Ty::Bool if plain => match text.trim() {
                "yes" => Some(Value::Bool(true)),
                "no" => Some(Value::Bool(false)),
                _ => None,
            },
            Ty::Int if plain => integer(text),
            Ty::Number if plain => match json::parse(text.trim()) {
                Ok(v @ Value::Number(_)) => Some(v),
                _ => None,
            },
            Ty::BoolText if plain => match text.trim() {
                "yes" => Some(Value::from("true")),
                "no" => Some(Value::from("false")),
                _ => None,
            },
            Ty::Color if plain => COLORS
                .iter()
                .find(|(code, _)| *code == text.trim())
                .map(|(_, name)| Value::from(*name)),
            Ty::Empty => {
                for child in &e.children {
                    self.left_out(join(path, &child.name));
                }
                Some(Value::Object(json::Map::new()))
            }
            Ty::Strings | Ty::Ints => {
                // An empty member list in a rule (`<destination/>`,
                // `<from><zone/></from>`) may match more. `tag` matches
                // nothing, and Panorama writes `profile-setting/group` empty
                // for a rule without a profile group.
                let in_rule = e.children.is_empty() && is_rule_collection(self.collection);
                if in_rule && EMPTY_RULE_LISTS.contains(&path) && text.trim().is_empty() {
                    return None;
                }
                if !text.trim().is_empty() || in_rule {
                    self.bad(path.to_string());
                    return None;
                }
                let mut list = Vec::new();
                for m in &e.children {
                    count_attributes(m, self.report);
                    let item = match (m.name.as_str(), ty) {
                        ("member", Ty::Strings)
                            if m.children.is_empty() && !m.text.trim().is_empty() =>
                        {
                            Some(Value::from(m.text.as_str()))
                        }
                        ("member", Ty::Ints) if m.children.is_empty() => integer(&m.text),
                        _ => None,
                    };
                    match item {
                        Some(v) => list.push(v),
                        None => self.bad(join(path, &m.name)),
                    }
                }
                Some(Value::Array(list))
            }
            Ty::Object(fields) => {
                // Panorama's `<profile-setting><group/></profile-setting>`
                // would be an empty object, which SCM refuses. A rule field
                // whose children are only the empty lists skipped above is
                // no field. An empty interface mode (`layer3: {}`) stays.
                let object = self.object(e, fields, path);
                let only_skipped = is_rule_collection(self.collection)
                    && !e.children.is_empty()
                    && e.children.iter().all(|c| {
                        c.children.is_empty()
                            && c.text.trim().is_empty()
                            && EMPTY_RULE_LISTS.contains(&join(path, &c.name).as_str())
                    });
                // A bare `<profile-setting/>` is the same empty object. An
                // empty DoS `<protection/>` stays `{}`, which SCM takes.
                let bare_list_parent = is_rule_collection(self.collection)
                    && e.children.is_empty()
                    && e.text.trim().is_empty()
                    && EMPTY_RULE_LISTS
                        .iter()
                        .any(|l| l.strip_prefix(path).is_some_and(|r| r.starts_with('/')));
                if object.is_empty() && (only_skipped || bare_list_parent) {
                    return None;
                }
                Some(Value::Object(object))
            }
            Ty::Entries(fields, numbered) => {
                let mut list = Vec::new();
                for entry in &e.children {
                    count_attributes(entry, self.report);
                    let name = entry.attr("name").filter(|_| entry.name == "entry");
                    let name = match (name, numbered) {
                        (Some(n), true) => integer(n),
                        (Some(n), false) => Some(Value::from(n)),
                        (None, _) => None,
                    };
                    match name {
                        Some(name) => {
                            let mut o = self.object(entry, fields, path);
                            o.insert("name".into(), name);
                            list.push(Value::Object(o));
                        }
                        None => self.bad(join(path, &entry.name)),
                    }
                }
                Some(Value::Array(list))
            }
            Ty::Override => {
                let choice: Vec<&Element> = e.children.iter().collect();
                match choice.as_slice() {
                    [one] if one.name == "no" && one.children.is_empty() => return None,
                    [one] if one.name == "yes" => {
                        let fields =
                            parse_fields("timeout:i halfclose_timeout:i timewait_timeout:i");
                        Some(Value::Object(self.object(one, &fields, path)))
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        if v.is_none() {
            self.bad(path.to_string());
        }
        v
    }
}

fn integer(text: &str) -> Option<Value> {
    text.trim().parse::<u64>().ok().map(Value::from)
}

fn join(path: &str, name: &str) -> String {
    match path.is_empty() {
        true => name.to_string(),
        false => format!("{path}/{name}"),
    }
}

/// The variables of each folder: those of the template stacks (and
/// templates) its device group references, the stack's own first, then
/// those of its templates in stack order, the first definition of a name
/// winning as in Panorama. A name that two references of one device group
/// define differently is reported and left out, and so is every variable
/// of a stack or template no converted device group references, or of a
/// type SCM does not have.
fn variables(
    root: &Element,
    containers: &[Container],
    report: &mut Report,
) -> BTreeMap<String, Vec<Value>> {
    let stacks = root.entries(&["devices", "entry", "template-stack"]);
    let templates = root.entries(&["devices", "entry", "template"]);
    let named = |list: &[&'_ Element], name: &str| -> Option<usize> {
        list.iter().position(|e| e.attr("name") == Some(name))
    };
    // Each variable is (name, type, value, description).
    let vars_of = |e: &Element| -> Vec<(String, String, String, Option<String>)> {
        e.entries(&["variable"])
            .into_iter()
            .filter_map(|v| {
                let ty = v.child("type")?.children.first()?;
                let description = v.child("description").map(|d| d.text.clone());
                Some((
                    v.attr("name")?.to_string(),
                    ty.name.clone(),
                    ty.text.clone(),
                    description,
                ))
            })
            .collect()
    };
    let mut used_stacks: BTreeSet<usize> = BTreeSet::new();
    let mut used_templates: BTreeSet<usize> = BTreeSet::new();
    let mut out: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for c in containers {
        let Some(element) = c.element.filter(|_| c.parent.is_some()) else {
            continue;
        };
        let refs = element.child("reference-templates").map(Element::members);
        let mut found: BTreeMap<String, (String, String, Option<String>)> = BTreeMap::new();
        let mut conflicts: BTreeSet<String> = BTreeSet::new();
        for reference in refs.unwrap_or_default() {
            let mut chain: Vec<(String, String, String, Option<String>)> = Vec::new();
            let mut defined: BTreeSet<String> = BTreeSet::new();
            let mut add = |vars: Vec<(String, String, String, Option<String>)>| {
                for v in vars {
                    if defined.insert(v.0.clone()) {
                        chain.push(v);
                    }
                }
            };
            if let Some(i) = named(&stacks, reference) {
                used_stacks.insert(i);
                add(vars_of(stacks[i]));
                for t in stacks[i]
                    .child("templates")
                    .map(Element::members)
                    .unwrap_or_default()
                {
                    if let Some(j) = named(&templates, t) {
                        used_templates.insert(j);
                        add(vars_of(templates[j]));
                    }
                }
            } else if let Some(j) = named(&templates, reference) {
                used_templates.insert(j);
                add(vars_of(templates[j]));
            }
            for (name, ty, value, description) in chain {
                match found.get(&name) {
                    Some(prev) if (prev.0 != ty || prev.1 != value) => {
                        conflicts.insert(name);
                    }
                    Some(_) => {}
                    None => {
                        found.insert(name, (ty, value, description));
                    }
                }
            }
        }
        // A folder holds one value per variable. The first stack's value
        // stays (the first reference wins every object), because leaving
        // the variable out makes every object that names it a write the
        // API refuses (seen live on 2026-12-15 for a logical router whose
        // next hop named such a variable).
        for name in &conflicts {
            report.not_converted.push(format!(
                "variable `{}` of folder `{}`: the template stacks of {} give it different \
                 values; the folder gets the value of the first stack, and the firewalls of \
                 the other stacks need their own value for it in SCM",
                printable(name),
                printable(&c.folder),
                printable(&c.from)
            ));
        }
        if !conflicts.is_empty() {
            report.warnings.push(format!(
                "{} variable(s) of folder `{}` have different values in the template stacks \
                 of {}; the folder holds the value of the first stack, so set the value per \
                 firewall in SCM for the others (--verbose lists them)",
                conflicts.len(),
                printable(&c.folder),
                printable(&c.from)
            ));
        }
        let mut items = Vec::new();
        for (name, (ty, value, description)) in found {
            if !VARIABLE_TYPES.contains(&ty.as_str()) {
                report.not_converted.push(format!(
                    "variable `{}` of folder `{}`: its type `{}` is no SCM variable type",
                    printable(&name),
                    printable(&c.folder),
                    printable(&ty)
                ));
                continue;
            }
            let mut m = json::Map::new();
            m.insert("name".into(), name.as_str().into());
            m.insert("type".into(), ty.as_str().into());
            m.insert("value".into(), value.as_str().into());
            if let Some(d) = description {
                m.insert("description".into(), d.as_str().into());
            }
            m.insert("folder".into(), c.folder.as_str().into());
            items.push(Value::Object(m));
        }
        if !items.is_empty() {
            out.insert(c.folder.clone(), items);
        }
    }
    for (i, s) in stacks.iter().enumerate() {
        let n = vars_of(s).len();
        let left = |e: &Element| {
            report
                .left_templates
                .contains(e.attr("name").unwrap_or_default())
        };
        if n > 0 && !used_stacks.contains(&i) && !left(s) {
            report.not_converted.push(format!(
                "template stack `{}`: {n} variable(s), because no device group references it",
                printable(s.attr("name").unwrap_or_default())
            ));
        }
        // A firewall's own values: the line counts them and names the
        // variables, never the firewalls, whose names are serial numbers.
        let own: Vec<&str> = s
            .entries(&["devices"])
            .into_iter()
            .flat_map(|d| d.entries(&["variable"]))
            .filter_map(|v| v.attr("name"))
            .collect();
        if !own.is_empty() && !left(s) {
            let names: BTreeSet<&str> = own.iter().copied().collect();
            let shown: Vec<String> = names
                .iter()
                .take(5)
                .map(|n| format!("`{}`", printable(n)))
                .collect();
            let more = match names.len() > 5 {
                true => format!(" and {} more", names.len() - 5),
                false => String::new(),
            };
            report.not_converted.push(format!(
                "template stack `{}`: {} per-firewall variable value(s) of {}{more}, because \
                 SCM has no folder for one firewall; each folder holds the stack's value, so set \
                 the firewall's own value in SCM",
                printable(s.attr("name").unwrap_or_default()),
                own.len(),
                shown.join(", ")
            ));
        }
    }
    for (j, t) in templates.iter().enumerate() {
        let n = vars_of(t).len();
        let left = report
            .left_templates
            .contains(t.attr("name").unwrap_or_default());
        if n > 0 && !used_templates.contains(&j) && !left {
            report.not_converted.push(format!(
                "template `{}`: {n} variable(s), because no device group references a stack \
                 that holds it",
                printable(t.attr("name").unwrap_or_default())
            ));
        }
    }
    out
}

/// The number of `entry` elements below `e`.
fn entries_below(e: &Element) -> usize {
    fn count(e: &Element) -> usize {
        usize::from(e.name == "entry") + e.children.iter().map(count).sum::<usize>()
    }
    e.children.iter().map(count).sum()
}

/// What an element holds, for a report line.
fn held(e: &Element) -> String {
    match entries_below(e) {
        0 => "settings".to_string(),
        n => format!("{n} entries"),
    }
}

/// The children of a Panorama's `devices/entry` that are read or reported
/// elsewhere, and the ones that are known and not converted.
const DEVICE_PARTS: &[(&str, Option<&str>)] = &[
    ("device-group", None),
    ("template", None),
    ("template-stack", None),
    ("deviceconfig", Some("Panorama's device settings")),
    ("log-collector", Some("log collectors")),
    ("log-collector-group", Some("log collector groups")),
    ("plugins", Some("Panorama plugins")),
];

/// The children of `config` that are read or reported elsewhere, and the
/// ones that are known and not converted.
const ROOT_PARTS: &[(&str, Option<&str>)] = &[
    ("shared", None),
    ("devices", None),
    ("readonly", None),
    (
        "mgt-config",
        Some("Panorama administrators and their password hashes"),
    ),
    ("panorama", Some("Panorama's own settings")),
];

/// One line for each part of the config outside `shared`, the device
/// groups, and the templates that holds something: every other child of
/// `devices/entry` and of the root. Names go through `printable`.
fn not_converted_outside(root: &Element, report: &mut Report) {
    let device = root.at(&["devices", "entry"]);
    let parts = [
        (device, "devices/entry/", DEVICE_PARTS),
        (Some(root), "", ROOT_PARTS),
    ];
    for (element, prefix, known) in parts {
        let Some(element) = element else { continue };
        for child in &element.children {
            if child.children.is_empty() && child.text.trim().is_empty() {
                continue;
            }
            let path = format!("{prefix}{}", printable(&child.name));
            match known.iter().find(|(n, _)| *n == child.name) {
                Some((_, None)) => {}
                Some((_, Some(what))) => report.not_converted.push(format!("{path} ({what})")),
                None => report.not_converted.push(format!(
                    "{path} ({}); scmuggler has no conversion for it",
                    held(child)
                )),
            }
        }
    }
}

/// The `convert` command.
pub fn run(from: &str, out: &str, opts: &Options, verbose: bool) -> Result<()> {
    let bytes = read_capped(Path::new(from), MAX_FILE_BYTES)?;
    let root = xml::parse_bytes(&bytes).with_context(|| format!("parse {}", printable(from)))?;
    let converted = convert(&root, opts)?;
    crate::export::write_built(Path::new(out), &converted.manifest, &converted.files)?;
    let version = root.attr("detail-version").or(root.attr("version"));
    eprintln!(
        "converted {} (PAN-OS {}) into {}",
        printable(from),
        printable(version.unwrap_or("unknown")),
        printable(out)
    );
    eprint!("{}", converted.report.render(verbose));
    Ok(())
}

/// Reads a file of at most `cap` bytes; a larger one is refused without
/// being read to the end.
fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let shown = || printable(&path.to_string_lossy());
    let file = std::fs::File::open(path).with_context(|| format!("read {}", shown()))?;
    let mut bytes = Vec::new();
    file.take(cap + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {}", shown()))?;
    if bytes.len() as u64 > cap {
        bail!(
            "{} is larger than {cap} bytes, which convert does not read",
            shown()
        );
    }
    Ok(bytes)
}

/// Parses `FROM=TO` values of `--map-device-group`.
pub fn parse_maps(values: &[String]) -> Result<Vec<(String, String)>> {
    let mut out: Vec<(String, String)> = Vec::new();
    for v in values {
        let Some((from, to)) = v
            .split_once('=')
            .filter(|(f, t)| !f.is_empty() && !t.is_empty())
        else {
            bail!(
                "--map-device-group takes FROM=TO with two names, not `{}`",
                printable(v)
            );
        };
        if out.iter().any(|(f, _)| f == from) {
            bail!("--map-device-group names `{}` twice", printable(from));
        }
        out.push((from.to_string(), to.to_string()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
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
    /// gives each difference a `?` note.
    const NEVER_WRITTEN: &[&str] = &["certificates", "ssl-decryption-settings", "autoscale"];

    #[test]
    fn every_mapping_has_a_shape_that_parses_and_a_folder_collection() {
        for m in MAPPINGS {
            assert!(!parse_fields(m.shape).is_empty(), "{}", m.collection);
            let (_, c) = client::collection_named(m.collection)
                .unwrap_or_else(|| panic!("{} is no registry collection", m.collection));
            assert!(c.bound_to.is_empty(), "{} is bound to folders", c.name);
            assert_eq!(
                c.writes == client::Writes::Allowed,
                !NEVER_WRITTEN.contains(&c.name),
                "{}",
                c.name
            );
            let single = c.identity == client::Identity::Single;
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
        let f =
            |collection: &str, name: &str| named(file(&c, "DG-BRANCH", collection), name).clone();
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
        let f =
            |collection: &str, name: &str| named(file(&c, "DG-BRANCH", collection), name).clone();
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
        let f =
            |collection: &str, name: &str| named(file(&c, "DG-BRANCH", collection), name).clone();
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
                "forward_trust_certificate": {"rsa": "CA-ROOT"},
                "ssl_exclude_cert": [{"description": "pinned", "exclude": true,
                                      "name": "*.example.com"}]}})]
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
        let f =
            |collection: &str, name: &str| named(file(&c, "DG-BRANCH", collection), name).clone();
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
        let f = |dir: &str, collection: &str, name: &str| {
            named(file(&c, dir, collection), name).clone()
        };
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
        assert!(definitions
            .contains(&json!({"name": "ngfw-shared", "parent": "All", "type": "container"})));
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
            named(file(&c, shared, "url-access-profiles"), "Outbound-URL")
                ["credential_enforcement"],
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
            "left out: certificates: field `private-key` (2), because a private key never goes \
             into a snapshot\n",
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
            "left out: certificates: field `private-key` (1), because a private key never goes \
             into a snapshot\n",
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
        let f =
            |collection: &str, name: &str| named(file(&c, "ngfw-shared", collection), name).clone();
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
        let f =
            |collection: &str, name: &str| named(file(&c, "ngfw-shared", collection), name).clone();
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
        assert_eq!(items[0]["comments"], json!(snapshot::SECRET_PLACEHOLDER));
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
        let f = |dir: &str, collection: &str, name: &str| {
            named(file(&c, dir, collection), name).clone()
        };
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
            let held = held.iter().filter(|c| c.ordered || !ordered);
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
        let tree =
            folders::Tree::from_pairs(&[("ngfw-shared", "All"), ("Existing", "ngfw-shared")]);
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
            let mut parts = line[2..].split(" (folder ").next().unwrap().splitn(3, '/');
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
                    items.iter().find(|v| {
                        item_key(v) == name || (name == "settings" && item_key(v).is_empty())
                    })
                })
                .unwrap_or_else(|| panic!("{folder}/{collection}/{name}"));
            assert!(
                registry.writes != client::Writes::Allowed
                    || snapshot::has_secret_field(item, registry.secrets),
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
                let covered = snapshot::has_secret_field(&value_at(&p), c.secrets);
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
            let (sinkhole, _) =
                profile("<sinkhole><ipv4-address>127.0.0.1</ipv4-address></sinkhole>");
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
            let line =
                "note: the 2 rule(s) of Panorama's shared rulebases are in the folder `All` \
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
            // A second run finds nothing left to create.
            let again = import_into(&sim, &dir, Mode::DryRun);
            assert!(!again.contains("\ncreate "), "{again}");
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
            let f = |collection: &str, name: &str| {
                named(file(&c, "DG-BRANCH", collection), name).clone()
            };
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
                nat[0]["source_translation"]["dynamic_ip_and_port"]["interface_address"]
                    ["interface"],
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
}

#[cfg(test)]
mod review25 {
    use super::*;
    use crate::json::json;

    fn opts() -> Options {
        Options {
            shared_folder: "ngfw-shared".to_string(),
            ..Options::default()
        }
    }

    fn tmpl(name: &str, devices: &str, extra: &str) -> String {
        format!(
            "<entry name='{name}'><config>{extra}<devices><entry name='localhost.localdomain'>\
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
        &c.files
            .iter()
            .find(|(d, n, _)| d == dir && *n == collection)
            .unwrap()
            .2
    }

    fn vr(name: &str, ifaces: &[&str]) -> String {
        let m: String = ifaces
            .iter()
            .map(|i| format!("<member>{i}</member>"))
            .collect();
        format!("<entry name='{name}'><interface>{m}</interface></entry>")
    }

    /// A child device group's firewalls get only their own stack in
    /// Panorama, but the folder of the parent group passes its template's
    /// routers and zones down to the child folder.
    #[test]
    fn review_template_config_of_a_parent_group_does_not_reach_a_child_folder() {
        let net = |v: &str| {
            format!(
                "<network><interface><ethernet><entry name='ethernet1/1'><layer3>\
                 <dhcp-client/></layer3></entry></ethernet></interface>\
                 <virtual-router>{v}</virtual-router></network>"
            )
        };
        let root = config(
            "<entry name='DG-A'><reference-templates><member>T-A</member>\
             </reference-templates></entry><entry name='DG-B'><reference-templates>\
             <member>T-B</member></reference-templates></entry>",
            &format!(
                "{}{}",
                tmpl("T-A", &net(&vr("vr-a", &["ethernet1/1"])), ""),
                tmpl("T-B", &net(&vr("vr-b", &["ethernet1/1"])), "")
            ),
            "",
            "<entry name='DG-A'/><entry name='DG-B'><parent-dg>DG-A</parent-dg></entry>",
        );
        let c = convert(&root, &opts()).unwrap();
        let routers = items(&c, "DG-B", "virtual-routers");
        let holding: Vec<&Value> = routers
            .iter()
            .filter(|r| {
                r["interface"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("$ethernet1_1"))
            })
            .collect();
        assert_eq!(
            holding.len(),
            1,
            "ethernet1/1 in several routers: {holding:?}"
        );
    }

    /// The chain of the live dry run of 2026-12-16: the tenant folder
    /// `ngfw-shared` holds interfaces on two ports, and the conversion
    /// defines its shared folder below it and three levels of device
    /// groups below that. The interfaces on those ports sit three and four
    /// new folders down, and each is left out with the router that names
    /// it; nothing is sent.
    #[test]
    fn a_port_taken_above_is_seen_three_and_four_new_folders_down() {
        use crate::import::{self, Limits, Mode};
        use crate::sim::{Home, Sim};
        let net = |ports: &[&str], v: &str| {
            let entries: String = ports
                .iter()
                .map(|p| format!("<entry name='{p}'><layer3><dhcp-client/></layer3></entry>"))
                .collect();
            format!(
                "<network><interface><ethernet>{entries}</ethernet></interface>\
                 <virtual-router>{v}</virtual-router></network>"
            )
        };
        let group = |name: &str, template: &str| {
            format!(
                "<entry name='{name}'><reference-templates><member>{template}</member>\
                 </reference-templates></entry>"
            )
        };
        let root = config(
            &format!(
                "<entry name='DG-A'/>{}{}",
                group("DG-B", "T-B"),
                group("DG-C", "T-C")
            ),
            &format!(
                "{}{}",
                tmpl(
                    "T-B",
                    &net(&["ethernet1/1"], &vr("vr-b", &["ethernet1/1"])),
                    ""
                ),
                tmpl(
                    "T-C",
                    &net(
                        &["ethernet1/1", "ethernet1/2", "ethernet1/3"],
                        &format!(
                            "{}{}",
                            vr("vr-c", &["ethernet1/2"]),
                            vr("vr-free", &["ethernet1/3"])
                        )
                    ),
                    ""
                )
            ),
            "",
            "<entry name='DG-A'/><entry name='DG-B'><parent-dg>DG-A</parent-dg></entry>\
             <entry name='DG-C'><parent-dg>DG-B</parent-dg></entry>",
        );
        let opts = Options {
            shared_folder: "T-shared".to_string(),
            shared_parent: Some("ngfw-shared".to_string()),
            ..Options::default()
        };
        let c = convert(&root, &opts).unwrap();
        let base = crate::scratch::Scratch::new("convert-port-chain");
        let dir = base.join("converted");
        crate::export::write_built(&dir, &c.manifest, &c.files).unwrap();

        let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All")]);
        for (name, port) in [
            ("$eth-internet", "ethernet1/1"),
            ("$eth-local", "ethernet1/2"),
        ] {
            sim.seed(
                "ethernet-interfaces",
                Home::folder("ngfw-shared"),
                &json!({"name": name, "default_value": port, "layer3": {}}),
            );
        }
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let limits = Limits {
            map_folders: &[],
            collections: &[],
            snippets: &[],
            with_predefined: false,
            override_inherited: false,
            use_inherited: false,
            brief: false,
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
        let about: Vec<&str> = out
            .lines()
            .filter(|l| {
                l.contains("ethernet-interfaces/$ethernet") || l.contains("virtual-routers/")
            })
            .map(|l| l.split(": ").next().unwrap())
            .collect();
        assert_eq!(
            about,
            [
                "create DG-C/ethernet-interfaces/$ethernet1_3",
                "create DG-C/virtual-routers/vr-free",
                "? DG-B/ethernet-interfaces/$ethernet1_1",
                "? DG-B-firewalls/virtual-routers/vr-b",
                "? DG-C/ethernet-interfaces/$ethernet1_2",
                "? DG-C/virtual-routers/vr-c",
            ],
            "{out}"
        );
        assert!(sim.written().is_empty());
    }

    /// A stack that overrides an interface's address choice must replace
    /// the template's choice, not add to it.
    #[test]
    fn review_a_stack_override_of_a_choice_replaces_the_template_choice() {
        let eth = |l3: &str| {
            format!(
                "<network><interface><ethernet><entry name='ethernet1/1'><layer3>{l3}</layer3>\
                 </entry></ethernet></interface></network>"
            )
        };
        let root = config(
            "<entry name='DG-A'><reference-templates><member>S</member>\
             </reference-templates></entry>",
            &tmpl("T", &eth("<ip><entry name='192.0.2.1/24'/></ip>"), ""),
            &format!(
                "<entry name='S'><templates><member>T</member></templates><config><devices>\
                 <entry name='localhost.localdomain'>{}</entry></devices></config></entry>",
                eth("<dhcp-client/>")
            ),
            "<entry name='DG-A'/>",
        );
        let c = convert(&root, &opts()).unwrap();
        let eth = &items(&c, "DG-A", "ethernet-interfaces")[0]["layer3"];
        assert!(
            eth.get("ip").is_none() || eth.get("dhcp_client").is_none(),
            "both choices: {eth:?}"
        );
    }

    /// Two virtual systems with a zone of one name: one is dropped (or the
    /// two mixed) without a line.
    #[test]
    fn review_two_vsys_with_one_zone_name_are_reported() {
        let zone = |i: &str| {
            format!(
                "<zone><entry name='Z'><network><layer3><member>{i}</member></layer3>\
                 </network></entry></zone>"
            )
        };
        let root = config(
            "<entry name='DG-A'><reference-templates><member>T</member>\
             </reference-templates></entry>",
            &tmpl(
                "T",
                &format!(
                    "<vsys><entry name='vsys1'>{}</entry><entry name='vsys2'>{}</entry></vsys>",
                    zone("ethernet1/1"),
                    zone("ethernet1/2")
                ),
                "",
            ),
            "",
            "<entry name='DG-A'/>",
        );
        let c = convert(&root, &opts()).unwrap();
        let z = items(&c, "DG-A", "zones");
        let lines = c.report.render(true);
        assert!(
            z.len() == 2 || lines.contains("vsys2"),
            "zones {z:?}, report:\n{lines}"
        );
    }

    /// A RADIUS profile of one name in a template's shared area and in its
    /// virtual system is mixed field by field without a line.
    #[test]
    fn review_shared_and_vsys_objects_of_one_name_are_not_mixed() {
        let radius = |t: &str, extra: &str| {
            format!(
                "<server-profile><radius><entry name='R'><timeout>{t}</timeout>{extra}\
                 </entry></radius></server-profile>"
            )
        };
        let root = config(
            "<entry name='DG-A'><reference-templates><member>T</member>\
             </reference-templates></entry>",
            &tmpl(
                "T",
                &format!(
                    "<vsys><entry name='vsys1'>{}</entry></vsys>",
                    radius("9", "<retries>4</retries>")
                ),
                &format!("<shared>{}</shared>", radius("3", "")),
            ),
            "",
            "<entry name='DG-A'/>",
        );
        let c = convert(&root, &opts()).unwrap();
        let r = &items(&c, "DG-A", "radius-server-profiles")[0];
        let lines = c.report.render(true);
        let mixed = r["timeout"] == json!(3) && r["retries"] == json!(4);
        assert!(!mixed || lines.contains("vsys1"), "{r:?}\n{lines}");
    }

    /// A DHCP server on a VLAN interface is named by that interface, and
    /// the top-level `name` is never renamed, so it names `vlan.30` while
    /// the interface is `$vlan.30`.
    #[test]
    fn review_a_dhcp_server_follows_the_dollar_name_of_its_interface() {
        let root = config(
            "<entry name='DG-A'><reference-templates><member>T</member>\
             </reference-templates></entry>",
            &tmpl(
                "T",
                "<network><interface><vlan><units><entry name='vlan.30'/></units></vlan>\
                 </interface><dhcp><interface><entry name='vlan.30'><server><mode>enabled\
                 </mode></server></entry></interface></dhcp></network>",
                "",
            ),
            "",
            "<entry name='DG-A'/>",
        );
        let c = convert(&root, &opts()).unwrap();
        let vlan = &items(&c, "DG-A", "vlan-interfaces")[0];
        let dhcp = &items(&c, "DG-A", "dhcp-interfaces")[0];
        assert_eq!(dhcp["name"], vlan["name"], "{dhcp:?} {vlan:?}");
    }

    /// Item 25 review, A6: the rename of an interface reaches only the
    /// interface fields of the folders that see the interface, so a sibling
    /// folder's rule and an address whose value happens to be the name keep
    /// the PAN-OS name.
    #[test]
    fn review_the_interface_rename_stays_in_interface_fields_of_the_folders_that_see_it() {
        let root = config(
            "<entry name='DG-A'><reference-templates><member>T</member>\
             </reference-templates><address><entry name='odd'><fqdn>tunnel.1</fqdn></entry>\
             </address></entry><entry name='DG-B'><pre-rulebase><nat><rules>\
             <entry name='n'><to-interface>tunnel.1</to-interface><service>any</service>\
             </entry></rules></nat></pre-rulebase></entry>",
            &tmpl(
                "T",
                "<network><interface><tunnel><units><entry name='tunnel.1'/></units></tunnel>\
                 </interface><tunnel><gre><entry name='g'><tunnel-interface>tunnel.1\
                 </tunnel-interface></entry></gre></tunnel></network>",
                "",
            ),
            "",
            "<entry name='DG-A'/><entry name='DG-B'/>",
        );
        let c = convert(&root, &opts()).unwrap();
        assert_eq!(
            items(&c, "DG-A", "gre-tunnels")[0]["tunnel_interface"],
            json!("$tunnel.1")
        );
        assert_eq!(items(&c, "DG-A", "addresses")[0]["fqdn"], json!("tunnel.1"));
        assert_eq!(
            items(&c, "DG-B", "nat-rules")[0]["to_interface"],
            json!("tunnel.1")
        );
    }

    /// Item 25 review, A6: a profile group whose anti-spyware profile gives
    /// no DNS security profile gets a line. Since item 29 a PAN-OS
    /// predefined profile (`strict`) is replaced by the SCM predefined one
    /// with its DNS security profile, so the line is for a profile the
    /// config names and does not convert.
    #[test]
    fn review_a_group_with_a_predefined_spyware_profile_gets_a_line() {
        let group = |member: &str| {
            xml::parse(&format!(
                "<config><shared><profile-group><entry name='G'><spyware><member>{member}\
                 </member></spyware></entry></profile-group></shared></config>"
            ))
            .unwrap()
        };
        let c = convert(&group("Elsewhere-AS"), &opts()).unwrap();
        assert!(items(&c, "ngfw-shared", "profile-groups")[0]
            .get("dns_security")
            .is_none());
        let lines = c.report.render(true);
        assert!(
            lines.contains(
                "profile-groups `G` of folder `ngfw-shared`: its anti-spyware profile \
                 `Elsewhere-AS` gives no converted DNS security profile"
            ),
            "{lines}"
        );
        let c = convert(&group("strict"), &opts()).unwrap();
        let g = &items(&c, "ngfw-shared", "profile-groups")[0];
        assert_eq!(g["spyware"], json!(["best-practice"]));
        assert_eq!(g["dns_security"], json!(["best-practice"]));
        assert!(!c.report.render(true).contains("gives no converted DNS"));
    }

    /// Item 25 review, A1: what a parent group's template gives and a child
    /// group's does not is placed in the folder below the parent that holds
    /// no template config, not in the parent's folder; what both give the
    /// same stays in the parent.
    #[test]
    fn review_a_parent_groups_template_config_moves_to_a_child_folder_without_a_stack() {
        let net = |v: &str| {
            format!(
                "<network><interface><loopback><units><entry name='loopback.1'/></units>\
                 </loopback></interface><virtual-router>{v}</virtual-router></network>"
            )
        };
        let root = config(
            "<entry name='DG-A'><reference-templates><member>T-A</member>\
             </reference-templates></entry><entry name='DG-B'><reference-templates>\
             <member>T-B</member></reference-templates></entry><entry name='DG-C'/>",
            &format!(
                "{}{}",
                tmpl("T-A", &net(&vr("vr-a", &["ethernet1/1"])), ""),
                tmpl("T-B", &net(&vr("vr-b", &["ethernet1/1"])), "")
            ),
            "",
            "<entry name='DG-A'/><entry name='DG-B'><parent-dg>DG-A</parent-dg></entry>\
             <entry name='DG-C'><parent-dg>DG-A</parent-dg></entry>",
        );
        let c = convert(&root, &opts()).unwrap();
        let names = |dir: &str| -> Vec<(String, String)> {
            items(&c, dir, "virtual-routers")
                .iter()
                .map(|r| {
                    (
                        r["name"].as_str().unwrap().into(),
                        r["folder"].as_str().unwrap().into(),
                    )
                })
                .collect()
        };
        assert!(names("DG-A").is_empty(), "{:?}", names("DG-A"));
        assert_eq!(names("DG-B"), [("vr-b".to_string(), "DG-B".to_string())]);
        assert_eq!(names("DG-C"), [("vr-a".to_string(), "DG-C".to_string())]);
        // The loopback both templates give stays in DG-A.
        assert_eq!(items(&c, "DG-A", "loopback-interfaces").len(), 1);
        assert_eq!(
            c.report.counts[&("DG-B".to_string(), "loopback-interfaces")],
            0
        );
        let lines = c.report.render(true);
        assert!(
            lines.contains(
                "1 template object(s) of folder `DG-A` are not placed in it, because device \
                 groups below it get other template config and a firewall gets only its own \
                 stack; the folders below it that get no template config of their own get them \
                 instead (`DG-C`)"
            ),
            "{lines}"
        );
    }

    /// Item 25 review, A2: the interface mode and a static route's next hop
    /// are choices too.
    #[test]
    fn review_a_stack_override_replaces_the_mode_and_the_next_hop() {
        let net = |mode: &str, hop: &str| {
            format!(
                "<network><interface><ethernet><entry name='ethernet1/1'>{mode}</entry>\
                 </ethernet></interface><virtual-router><entry name='vr'><routing-table><ip>\
                 <static-route><entry name='r'><nexthop>{hop}</nexthop></entry></static-route>\
                 </ip></routing-table></entry></virtual-router></network>"
            )
        };
        let root = config(
            "<entry name='DG-A'><reference-templates><member>S</member>\
             </reference-templates></entry>",
            &tmpl(
                "T",
                &net("<layer2/>", "<ip-address>192.0.2.1</ip-address>"),
                "",
            ),
            &format!(
                "<entry name='S'><templates><member>T</member></templates><config><devices>\
                 <entry name='localhost.localdomain'>{}</entry></devices></config></entry>",
                net("<layer3><dhcp-client/></layer3>", "<discard/>")
            ),
            "<entry name='DG-A'/>",
        );
        let c = convert(&root, &opts()).unwrap();
        let eth = &items(&c, "DG-A", "ethernet-interfaces")[0];
        assert!(eth.get("layer2").is_none(), "{eth:?}");
        assert_eq!(eth["layer3"], json!({"dhcp_client": {}}));
        let route =
            &items(&c, "DG-A", "virtual-routers")[0]["routing_table"]["ip"]["static_route"][0];
        assert_eq!(route["nexthop"], json!({"discard": {}}), "{route:?}");
    }

    /// Item 25 review, A1: when no folder below a group is free of template
    /// config, the template objects that cannot stay in the group's folder
    /// go to a new folder below it for the group's own firewalls.
    #[test]
    fn review_a_groups_own_firewalls_get_a_folder_for_the_template_config_that_cannot_stay() {
        let net = |v: &str| {
            format!(
                "<network><interface><loopback><units><entry name='loopback.1'/></units>\
                 </loopback></interface><virtual-router>{v}</virtual-router></network>"
            )
        };
        let root = config(
            "<entry name='DG-A'><reference-templates><member>T-A</member>\
             </reference-templates></entry><entry name='DG-B'><reference-templates>\
             <member>T-B</member></reference-templates></entry>",
            &format!(
                "{}{}",
                tmpl("T-A", &net(&vr("vr-a", &["ethernet1/1"])), ""),
                tmpl("T-B", &net(&vr("vr-b", &["ethernet1/1"])), "")
            ),
            "",
            "<entry name='DG-A'/><entry name='DG-B'><parent-dg>DG-A</parent-dg></entry>",
        );
        let c = convert(&root, &opts()).unwrap();
        let routers: Vec<&str> = items(&c, "DG-A-firewalls", "virtual-routers")
            .iter()
            .map(|r| r["name"].as_str().unwrap())
            .collect();
        assert_eq!(routers, ["vr-a"]);
        assert!(items(&c, "DG-A", "virtual-routers").is_empty());
        let defs = items(&c, "tenant/setup", "folders");
        let def = defs
            .iter()
            .find(|d| d["name"] == json!("DG-A-firewalls"))
            .unwrap();
        assert_eq!(def["parent"], json!("DG-A"));
        assert!(
            def["description"]
                .as_str()
                .unwrap()
                .contains("firewalls assigned directly to device group DG-A"),
            "{def:?}"
        );
        let text = c.report.render(false);
        assert!(
            text.contains(
                "  DG-A-firewalls (from the template config Panorama pushed to the \
                           firewalls assigned directly to device group DG-A)\n"
            ),
            "{text}"
        );
        let verbose = c.report.render(true);
        assert!(!verbose.contains("not converted, and"), "{verbose}");
        assert!(
            verbose.contains("they go to the new folder `DG-A-firewalls` below it"),
            "{verbose}"
        );
    }

    /// The name of such a folder fits the SCM limits and never takes the
    /// name of a converted folder.
    #[test]
    fn review_a_firewalls_folder_name_is_shortened_and_numbered() {
        let taken: BTreeSet<String> = ["G-firewalls".to_string()].into();
        assert_eq!(firewalls_folder("G", &taken), "G-firewalls-2");
        let long = "x".repeat(64);
        let name = firewalls_folder(&long, &BTreeSet::new());
        assert_eq!(name.chars().count(), 64);
        assert!(
            name.ends_with("-firewalls") && is_folder_name(&name),
            "{name}"
        );
    }
}

#[cfg(test)]
/// Objects that cannot exist without another object of the conversion are
/// placed with it ("Live apply of the AWS lab config" under "Item 29
/// facts").
mod dependents29 {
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

    fn config(groups: &str, templates: &str, parents: &str) -> Element {
        xml::parse(&format!(
            "<config><shared/><devices><entry name='localhost.localdomain'>\
             <device-group>{groups}</device-group><template>{templates}</template>\
             </entry></devices><readonly><devices>\
             <entry name='localhost.localdomain'><device-group>{parents}</device-group>\
             </entry></devices></readonly></config>"
        ))
        .unwrap()
    }

    fn group(name: &str, template: &str) -> String {
        format!(
            "<entry name='{name}'><reference-templates><member>{template}</member>\
             </reference-templates></entry>"
        )
    }

    fn items<'c>(c: &'c Converted, dir: &str, collection: &str) -> &'c [Value] {
        &c.files
            .iter()
            .find(|(d, n, _)| d == dir && *n == collection)
            .unwrap_or_else(|| panic!("no file {dir}/{collection}"))
            .2
    }

    /// The names of the items of `collection` that `dir` itself defines.
    fn own(c: &Converted, dir: &str, collection: &str) -> Vec<String> {
        items(c, dir, collection)
            .iter()
            .filter(|v| v["folder"] == json!(dir))
            .map(|v| v["name"].as_str().unwrap_or_default().to_string())
            .collect()
    }

    /// A template whose ethernet interface has `comment`, with a layer 3
    /// subinterface, a zone that lists it, a router that holds it, and
    /// whatever `more` adds to the network.
    fn network(kind: &str, port: &str, comment: &str, more: &str) -> String {
        let unit = format!("{port}.102");
        format!(
            "<network><interface><{kind}><entry name='{port}'><comment>{comment}</comment>\
             <layer3><units><entry name='{unit}'><tag>102</tag></entry></units></layer3>\
             </entry></{kind}></interface><virtual-router><entry name='vr'><interface>\
             <member>{unit}</member></interface></entry>{more}</virtual-router></network>\
             <vsys><entry name='vsys1'><zone><entry name='inside'><network><layer3>\
             <member>{unit}</member></layer3></network></entry></zone></entry></vsys>"
        )
    }

    /// The shape of the AWS lab config: a parent group and two child
    /// groups, each with its own template. The ethernet interface differs
    /// between the templates, and the subinterface, the zone, and the
    /// router do not.
    fn aws_shaped(kind: &str, port: &str, more: &str) -> Converted {
        let templates: String = [("T-P", "parent"), ("T-A", "a"), ("T-B", "b")]
            .iter()
            .map(|(t, comment)| tmpl(t, &network(kind, port, comment, more)))
            .collect();
        let root = config(
            &format!(
                "{}{}{}",
                group("DG-P", "T-P"),
                group("DG-A", "T-A"),
                group("DG-B", "T-B")
            ),
            &templates,
            "<entry name='DG-P'/><entry name='DG-A'><parent-dg>DG-P</parent-dg></entry>\
             <entry name='DG-B'><parent-dg>DG-P</parent-dg></entry>",
        );
        convert(&root, &opts()).unwrap()
    }

    const BELOW: [&str; 3] = ["DG-P-firewalls", "DG-A", "DG-B"];

    /// Seen live: a layer 3 subinterface is refused in a folder that does
    /// not list its parent interface, and its name and `parent_interface`
    /// must use the parent's variable name.
    #[test]
    fn a_subinterface_goes_to_the_folders_that_define_its_parent() {
        let c = aws_shaped("ethernet", "ethernet1/1", "");
        assert!(own(&c, "DG-P", "layer3-subinterfaces").is_empty());
        assert!(own(&c, "DG-P", "ethernet-interfaces").is_empty());
        for dir in BELOW {
            assert_eq!(
                own(&c, dir, "ethernet-interfaces"),
                ["$ethernet1_1"],
                "{dir}"
            );
            assert_eq!(
                own(&c, dir, "layer3-subinterfaces"),
                ["$ethernet1_1.102"],
                "{dir}"
            );
            let sub = &items(&c, dir, "layer3-subinterfaces")[0];
            assert_eq!(sub["parent_interface"], json!("$ethernet1_1"), "{dir}");
            assert_eq!(sub["tag"], json!(102), "{dir}");
            assert!(sub.get("default_value").is_none(), "{dir}: {sub:?}");
        }
    }

    /// What names the moved subinterface moves with it, under the name the
    /// subinterface has in the new folder.
    #[test]
    fn a_zone_and_a_router_follow_the_interface_they_name() {
        let c = aws_shaped("ethernet", "ethernet1/1", "");
        assert!(own(&c, "DG-P", "zones").is_empty());
        assert!(own(&c, "DG-P", "virtual-routers").is_empty());
        for dir in BELOW {
            assert_eq!(own(&c, dir, "zones"), ["inside"], "{dir}");
            assert_eq!(own(&c, dir, "virtual-routers"), ["vr"], "{dir}");
            let zone = &items(&c, dir, "zones")[0];
            assert_eq!(zone["network"]["layer3"], json!(["$ethernet1_1.102"]));
            let router = &items(&c, dir, "virtual-routers")[0];
            assert_eq!(router["interface"], json!(["$ethernet1_1.102"]));
        }
        // Every folder's counts are the items it holds, and a line says
        // where the objects went.
        for ((folder, collection), count) in &c.report.counts {
            let dir = folder.as_str();
            let held = c.files.iter().find(|(d, n, _)| d == dir && n == collection);
            let mine = held.map_or(0, |(_, _, list)| {
                list.iter().filter(|v| v["folder"] == json!(dir)).count()
            });
            assert_eq!(*count, mine, "{folder}/{collection}");
        }
        let lines: Vec<&String> = c
            .report
            .placed
            .iter()
            .filter(|l| l.contains("only folders below it define"))
            .collect();
        assert_eq!(
            lines,
            [
                "3 object(s) of folder `DG-P` name an interface or another object that only \
              folders below it define (layer3-subinterfaces `ethernet1/1.102`, virtual-routers \
              `vr`, zones `inside`); each goes to the folders below that define what it names \
              (`DG-P-firewalls`, `DG-A`, `DG-B`)"
            ]
        );
    }

    /// A router that names a moved router through a next hop moves too.
    #[test]
    fn a_router_follows_the_router_its_static_route_names() {
        let hub = "<entry name='hub'><routing-table><ip><static-route><entry name='r'>\
                   <destination>10.0.0.0/8</destination><nexthop><next-vr>vr</next-vr>\
                   </nexthop></entry></static-route></ip></routing-table></entry>";
        let c = aws_shaped("ethernet", "ethernet1/1", hub);
        assert!(own(&c, "DG-P", "virtual-routers").is_empty());
        for dir in BELOW {
            assert_eq!(own(&c, dir, "virtual-routers"), ["hub", "vr"], "{dir}");
        }
    }

    /// The same holds below an aggregate interface (spec only).
    #[test]
    fn a_subinterface_of_an_aggregate_interface_follows_it() {
        let c = aws_shaped("aggregate-ethernet", "ae1", "");
        assert!(own(&c, "DG-P", "layer3-subinterfaces").is_empty());
        for dir in BELOW {
            assert_eq!(own(&c, dir, "aggregate-interfaces"), ["$ae1"], "{dir}");
            let sub = &items(&c, dir, "layer3-subinterfaces")[0];
            assert_eq!(sub["name"], json!("$ae1.102"), "{dir}");
            assert_eq!(sub["parent_interface"], json!("$ae1"), "{dir}");
        }
    }

    /// A layer 2 subinterface is named and placed the same way (spec
    /// only; its tag is `vlan_tag`).
    #[test]
    fn a_layer_2_subinterface_follows_its_parent() {
        let net = |comment: &str| {
            format!(
                "<network><interface><ethernet><entry name='ethernet1/3'>\
                 <comment>{comment}</comment><layer2><units><entry name='ethernet1/3.7'>\
                 <tag>7</tag></entry></units></layer2></entry></ethernet></interface></network>"
            )
        };
        let root = config(
            &format!("{}{}", group("DG-P", "T-P"), group("DG-A", "T-A")),
            &format!("{}{}", tmpl("T-P", &net("p")), tmpl("T-A", &net("a"))),
            "<entry name='DG-P'/><entry name='DG-A'><parent-dg>DG-P</parent-dg></entry>",
        );
        let c = convert(&root, &opts()).unwrap();
        assert!(own(&c, "DG-P", "layer2-subinterfaces").is_empty());
        for dir in ["DG-P-firewalls", "DG-A"] {
            let sub = &items(&c, dir, "layer2-subinterfaces")[0];
            assert_eq!(sub["name"], json!("$ethernet1_3.7"), "{dir}");
            assert_eq!(sub["parent_interface"], json!("$ethernet1_3"), "{dir}");
            assert_eq!(sub["vlan_tag"], json!("7"), "{dir}");
        }
    }

    /// PAN-OS lets the number behind the dot of a subinterface differ from
    /// its tag. The lab tenant took a layer 3 subinterface only under the
    /// name `<variable name of the parent>.<tag>`, so the name is built
    /// from the tag; this case itself was sent to no tenant.
    #[test]
    fn a_subinterface_is_named_by_its_tag_and_not_by_its_panos_suffix() {
        let net = "<network><interface><ethernet><entry name='ethernet1/1'><layer3><units>\
                   <entry name='ethernet1/1.5'><tag>102</tag></entry>\
                   <entry name='ethernet1/1.7'/></units></layer3></entry></ethernet></interface>\
                   </network><vsys><entry name='vsys1'><zone><entry name='z'><network><layer3>\
                   <member>ethernet1/1.5</member></layer3></network></entry></zone></entry></vsys>";
        let root = config(&group("DG", "T"), &tmpl("T", net), "<entry name='DG'/>");
        let c = convert(&root, &opts()).unwrap();
        assert_eq!(
            own(&c, "DG", "layer3-subinterfaces"),
            ["$ethernet1_1.102", "$ethernet1_1.7"]
        );
        let sub = &items(&c, "DG", "layer3-subinterfaces")[0];
        assert_eq!(sub["tag"], json!(102));
        assert_eq!(sub["parent_interface"], json!("$ethernet1_1"));
        // What names the subinterface follows the new name.
        let zone = &items(&c, "DG", "zones")[0];
        assert_eq!(zone["network"]["layer3"], json!(["$ethernet1_1.102"]));
    }

    /// Where every folder gets the same ethernet interface nothing moves.
    #[test]
    fn a_subinterface_whose_parent_is_in_its_folder_stays() {
        let root = config(
            &format!("{}{}", group("DG-P", "T"), group("DG-A", "T")),
            &tmpl("T", &network("ethernet", "ethernet1/1", "same", "")),
            "<entry name='DG-P'/><entry name='DG-A'><parent-dg>DG-P</parent-dg></entry>",
        );
        let c = convert(&root, &opts()).unwrap();
        assert_eq!(
            own(&c, "DG-P", "layer3-subinterfaces"),
            ["$ethernet1_1.102"]
        );
        assert_eq!(own(&c, "DG-P", "zones"), ["inside"]);
        assert!(own(&c, "DG-A", "layer3-subinterfaces").is_empty());
        assert!(c.report.placed.is_empty(), "{:?}", c.report.placed);
    }

    /// A subinterface whose parent no folder defines cannot be created
    /// anywhere, so it is not converted and a line names it and the parent.
    #[test]
    fn a_subinterface_without_a_parent_in_the_conversion_is_not_converted() {
        // The units of a parent whose own entry holds nothing but them
        // still give the parent; a layer 3 unit under a hand-written
        // item list without it does not exist in XML, so the parent is
        // taken away by a device group that defines an interface of that
        // name: the test builds the items directly.
        let containers = [Container {
            element: None,
            description: None,
            from: "device group `DG`".to_string(),
            folder: "DG".to_string(),
            below: None,
            parent: None,
        }];
        let mut items: BTreeMap<&'static str, Vec<Value>> = BTreeMap::new();
        items.insert(
            "layer3-subinterfaces",
            vec![json!({"name": "ethernet1/9.5", "folder": "DG",
                        "parent_interface": "ethernet1/9", "tag": 5})],
        );
        items.insert(
            "zones",
            vec![json!({"name": "z", "folder": "DG",
                        "network": {"layer3": ["ethernet1/9.5"]}})],
        );
        let mut own = vec![items];
        let mut report = Report::default();
        place_dependents(&containers, &mut own, &mut report);
        assert!(own[0]["layer3-subinterfaces"].is_empty());
        // The zone names an interface no folder defines; it stays, as a
        // zone that names an interface outside the conversion does.
        assert_eq!(own[0]["zones"].len(), 1);
        assert_eq!(
            report.not_converted,
            [
                "layer3-subinterfaces `ethernet1/9.5` of folder `DG`: its `parent_interface` \
              `ethernet1/9` is an interface that neither this folder, a folder above it, nor a \
              folder below it defines, and the API takes a subinterface only where its parent \
              interface is"
            ]
        );
    }

    /// Review: a variable is what template stacks most often differ in.
    /// The placement rule moves the parent group's value to its
    /// `-firewalls` folder, while the interface that names the variable is
    /// the same in every stack and stays in the parent group's folder,
    /// where no folder in its line defines the variable (seen live: a
    /// write that names a variable the folder does not list is refused).
    #[test]
    fn review_an_object_follows_the_variable_it_names() {
        let t = "<entry name='T'><config><devices><entry name='localhost.localdomain'>\
                 <network><interface><ethernet><entry name='ethernet1/1'><layer3><ip>\
                 <entry name='$ip'/></ip></layer3></entry></ethernet></interface></network>\
                 </entry></devices></config></entry>";
        let stack = |name: &str, value: &str| {
            format!(
                "<entry name='{name}'><templates><member>T</member></templates><variable>\
                 <entry name='$ip'><type><ip-netmask>{value}</ip-netmask></type></entry>\
                 </variable></entry>"
            )
        };
        let doc = format!(
            "<config><shared/><devices><entry name='localhost.localdomain'>\
             <device-group>{}{}</device-group><template>{t}</template>\
             <template-stack>{}{}</template-stack></entry></devices><readonly><devices>\
             <entry name='localhost.localdomain'><device-group><entry name='DG-P'/>\
             <entry name='DG-A'><parent-dg>DG-P</parent-dg></entry></device-group></entry>\
             </devices></readonly></config>",
            group("DG-P", "S-P"),
            group("DG-A", "S-A"),
            stack("S-P", "10.0.0.1/24"),
            stack("S-A", "10.0.1.1/24"),
        );
        let c = convert(&xml::parse(&doc).unwrap(), &opts()).unwrap();
        // Every folder that defines the interface lists the variable its
        // address names (a folder's file holds what the folders above
        // define), or a line says that it does not.
        let mut defining = 0;
        for (dir, name, list) in &c.files {
            if *name != "ethernet-interfaces" {
                continue;
            }
            for interface in list.iter().filter(|v| v["folder"] == json!(dir.as_str())) {
                defining += 1;
                assert_eq!(interface["layer3"]["ip"][0]["name"], json!("$ip"));
                let listed = items(&c, dir, "variables")
                    .iter()
                    .any(|v| v["name"] == json!("$ip"));
                let said = c
                    .report
                    .not_converted
                    .iter()
                    .chain(&c.report.warnings)
                    .chain(&c.report.notes)
                    .any(|l| l.contains("$ip"));
                assert!(
                    listed || said,
                    "folder `{dir}` defines an interface that names `$ip`, and neither it nor \
                     a folder above it defines that variable; placed: {:?}",
                    c.report.placed
                );
            }
        }
        assert!(defining > 0);
    }

    /// Review: a zone that follows its subinterface into the folders below
    /// leaves the device group's own rules behind. The rules stay in the
    /// group's folder and name a zone that only folders below it define.
    /// The reviewer took that for a refused create; the lab tenant took
    /// such rules (the AWS apply of 2026-12-15), so the rule stays and the
    /// assertion was changed from "the zone is in the rule's line" to the
    /// `needed:` line that says where the zone is.
    #[test]
    fn review_a_rule_keeps_the_zone_it_names_in_its_line() {
        let templates: String = [("T-P", "parent"), ("T-A", "a"), ("T-B", "b")]
            .iter()
            .map(|(t, comment)| tmpl(t, &network("ethernet", "ethernet1/1", comment, "")))
            .collect();
        let rule = "<pre-rulebase><security><rules><entry name='R'><from><member>inside</member>\
                    </from><to><member>any</member></to><source><member>any</member></source>\
                    <destination><member>any</member></destination><application>\
                    <member>any</member></application><service><member>any</member></service>\
                    <action>allow</action></entry></rules></security></pre-rulebase>";
        let parent = format!(
            "<entry name='DG-P'><reference-templates><member>T-P</member>\
             </reference-templates>{rule}</entry>"
        );
        let root = config(
            &format!("{parent}{}{}", group("DG-A", "T-A"), group("DG-B", "T-B")),
            &templates,
            "<entry name='DG-P'/><entry name='DG-A'><parent-dg>DG-P</parent-dg></entry>\
             <entry name='DG-B'><parent-dg>DG-P</parent-dg></entry>",
        );
        let c = convert(&root, &opts()).unwrap();
        // The rule is not moved: the lab tenant took security and NAT
        // rules in a folder whose line does not define the zones they name
        // (seen live on 2026-12-15). The output says where the zone is.
        let text = c.report.render(false);
        assert!(
            text.contains(
                "needed: security-rules of folder `DG-P` name the zones `inside`, which the \
                 conversion defines only in folders below that folder, so the folder of the \
                 rule does not list them; a lab tenant took rules that name a zone their \
                 folder does not list\n"
            ),
            "{text}"
        );
        assert!(
            !text.contains("which the conversion does not define"),
            "{text}"
        );
        let mut rules = 0;
        for (dir, name, list) in &c.files {
            if *name != "security-rules" {
                continue;
            }
            for rule in list.iter().filter(|v| v["folder"] == json!(dir.as_str())) {
                rules += 1;
                assert_eq!(dir, "DG-P");
                assert_eq!(rule["from"], json!(["inside"]));
            }
        }
        assert_eq!(rules, 1);
    }
}

/// `--device-group` and `--device-group-only` (roadmap item 29).
#[cfg(test)]
mod selection29 {
    use super::*;
    use crate::json::json;

    fn defaults() -> Options {
        Options {
            shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
            ..Options::default()
        }
    }

    fn only(names: &[&str]) -> Options {
        Options {
            only_groups: names.iter().map(|n| n.to_string()).collect(),
            ..defaults()
        }
    }

    fn folder_only(names: &[&str]) -> Options {
        Options {
            selected_only: true,
            ..only(names)
        }
    }

    fn address(name: &str) -> String {
        format!("<address><entry name='{name}'><fqdn>{name}.example.com</fqdn></entry></address>")
    }

    fn template(name: &str) -> String {
        format!(
            "<entry name='{name}'><config><devices><entry name='localhost.localdomain'>\
             <network><interface><loopback><units><entry name='loopback.1'><comment>{name}\
             </comment></entry></units></loopback></interface></network></entry></devices>\
             </config><variable><entry name='$v-{name}'><type><fqdn>v.example.com</fqdn></type>\
             </entry></variable></entry>"
        )
    }

    fn group(name: &str, template: &str, more: &str) -> String {
        let refs = match template {
            "" => String::new(),
            t => format!("<reference-templates><member>{t}</member></reference-templates>"),
        };
        format!(
            "<entry name='{name}'>{refs}{}{more}</entry>",
            address(&format!("addr-{name}"))
        )
    }

    /// `shared`, and this tree of device groups: DG-P above DG-A and DG-B,
    /// DG-A above DG-A1, and DG-X alone. DG-P, DG-A1, and DG-B reference a
    /// template of their own and DG-X a stack; DG-A references none.
    /// DG-A has a rule that names an address of `shared`, one of DG-P, and
    /// one of its own, and a tag of `shared`.
    fn tree() -> Element {
        let rule = "<pre-rulebase><security><rules><entry name='R'><from><member>any</member>\
                    </from><to><member>any</member></to><source><member>addr-shared</member>\
                    <member>addr-DG-P</member><member>addr-DG-A</member></source><destination>\
                    <member>any</member></destination><application><member>any</member>\
                    </application><service><member>any</member></service><action>allow</action>\
                    <tag><member>t-shared</member></tag></entry></rules></security>\
                    </pre-rulebase>";
        let groups: String = [
            group("DG-P", "T-P", ""),
            group("DG-A", "", rule),
            group("DG-A1", "T-A1", ""),
            group("DG-B", "T-B", ""),
            group("DG-X", "S-X", ""),
        ]
        .concat();
        let templates: String = ["T-P", "T-A1", "T-B", "T-X"]
            .iter()
            .map(|t| template(t))
            .collect();
        xml::parse(&format!(
            "<config><shared>{}<tag><entry name='t-shared'/></tag></shared><devices>\
             <entry name='localhost.localdomain'><device-group>{groups}</device-group>\
             <template>{templates}</template><template-stack><entry name='S-X'><templates>\
             <member>T-X</member></templates></entry></template-stack></entry></devices>\
             <readonly><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG-P'/><entry name='DG-X'/>\
             <entry name='DG-A'><parent-dg>DG-P</parent-dg></entry>\
             <entry name='DG-B'><parent-dg>DG-P</parent-dg></entry>\
             <entry name='DG-A1'><parent-dg>DG-A</parent-dg></entry>\
             </device-group></entry></devices></readonly></config>",
            address("addr-shared")
        ))
        .unwrap()
    }

    fn folders(c: &Converted) -> Vec<(&str, Option<&str>)> {
        let roles = &c.report.roles;
        let named = c.report.folders.iter();
        named
            .map(|(f, _)| (f.as_str(), roles.get(f).copied()))
            .collect()
    }

    fn own(c: &Converted, dir: &str, collection: &str) -> Vec<String> {
        let file = c
            .files
            .iter()
            .find(|(d, n, _)| d == dir && *n == collection);
        let items = file
            .map(|(_, _, items)| items.as_slice())
            .unwrap_or_default();
        items
            .iter()
            .filter(|v| v["folder"] == json!(dir))
            .map(|v| v["name"].as_str().unwrap_or_default().to_string())
            .collect()
    }

    fn defined(c: &Converted) -> Vec<String> {
        let setup = c
            .files
            .iter()
            .find(|(d, _, _)| d == "tenant/setup")
            .unwrap();
        setup
            .2
            .iter()
            .map(|v| v["name"].as_str().unwrap().to_string())
            .collect()
    }

    /// Without the flag every device group is converted and the output
    /// says nothing of a selection.
    #[test]
    fn without_the_flag_everything_is_converted_as_before() {
        let c = convert(&tree(), &defaults()).unwrap();
        let names: Vec<&str> = folders(&c).iter().map(|(f, _)| *f).collect();
        assert_eq!(
            names,
            [
                "All",
                "DG-P",
                "DG-P-firewalls",
                "DG-X",
                "DG-A",
                "DG-B",
                "DG-A1"
            ]
        );
        assert!(c.report.roles.is_empty() && c.report.left_out_groups == 0);
        assert!(c.report.left_templates.is_empty());
        let text = c.report.render(true);
        assert!(
            !text.contains("selected") && !text.contains("left out: "),
            "{text}"
        );
        assert!(c.report.notes.iter().all(|n| !n.contains("--device-group")));
    }

    #[test]
    fn a_leaf_brings_the_groups_above_it_and_shared() {
        let c = convert(&tree(), &only(&["DG-A1"])).unwrap();
        assert_eq!(
            folders(&c),
            [
                ("All", Some(ROLE_ABOVE)),
                ("DG-P", Some(ROLE_ABOVE)),
                ("DG-A", Some(ROLE_ABOVE)),
                ("DG-A1", Some(ROLE_SELECTED)),
            ]
        );
        assert_eq!(c.report.left_out_groups, 2);
        assert_eq!(c.manifest.filter, ["All", "DG-P", "DG-A", "DG-A1"]);
        assert_eq!(defined(&c), ["DG-A", "DG-A1", "DG-P"]);
        // The groups above are converted in full, with their templates.
        assert_eq!(own(&c, "All", "addresses"), ["addr-shared"]);
        assert_eq!(own(&c, "DG-P", "addresses"), ["addr-DG-P"]);
        assert_eq!(own(&c, "DG-A", "security-rules"), ["R"]);
        assert_eq!(own(&c, "DG-A1", "variables"), ["$v-T-A1"]);
        // Nothing of the groups left out, and no line that calls their
        // templates unreferenced.
        let all = c.files.iter().flat_map(|(_, _, items)| items.iter());
        let text: String = all.map(Value::to_string).collect();
        assert!(!text.contains("DG-B") && !text.contains("DG-X"), "{text}");
        assert!(!text.contains("T-B") && !text.contains("T-X"), "{text}");
        let lines = &c.report.not_converted;
        assert!(
            lines
                .iter()
                .all(|l| !l.contains("no device group references")),
            "{lines:?}"
        );
        assert_eq!(
            c.report.notes,
            [
                "3 folder(s) are converted only because a selected device group is below them \
                 (`All`, `DG-P`, `DG-A`); an import creates their objects and rules too \
                 (--device-group-only leaves their content out)",
                "2 device group(s) and 3 template stack(s) or template(s) that only left-out \
                 device groups reference are left out (--device-group)",
                "2 template object(s) of folder `DG-P` are left out: only the firewalls \
                 assigned directly to that device group get them, and the device group is \
                 converted only because a selected one is below it (--device-group); name it \
                 with --device-group to get them in the folder `DG-P-firewalls`",
            ]
        );
    }

    /// The template objects that cannot stay in the folder of DG-P belong
    /// to the firewalls assigned directly to DG-P. When DG-P is converted
    /// only because a selected group is below it, those firewalls are not
    /// selected: the objects get no folder and are counted in a note.
    #[test]
    fn a_group_that_is_only_above_a_selected_one_gets_no_firewalls_folder() {
        let whole = convert(&tree(), &defaults()).unwrap();
        let lost = own(&whole, "DG-P-firewalls", "variables");
        assert_eq!(lost, ["$v-T-P"]);
        for names in [&["DG-A1"][..], &["DG-A"][..], &["DG-B", "DG-X"][..]] {
            let c = convert(&tree(), &only(names)).unwrap();
            let listed: Vec<&str> = folders(&c).iter().map(|(f, _)| *f).collect();
            assert!(!listed.contains(&"DG-P-firewalls"), "{names:?}: {listed:?}");
            assert!(!c.manifest.filter.iter().any(|f| f.contains("firewalls")));
            assert!(!defined(&c).iter().any(|f| f.contains("firewalls")));
            let all = c.files.iter().flat_map(|(_, _, items)| items.iter());
            let text: String = all.map(Value::to_string).collect();
            assert!(
                !text.contains("firewalls") && !text.contains("$v-T-P"),
                "{text}"
            );
            let note = "2 template object(s) of folder `DG-P` are left out: only the firewalls \
                        assigned directly to that device group get them, and the device group \
                        is converted only because a selected one is below it (--device-group); \
                        name it with --device-group to get them in the folder `DG-P-firewalls`";
            assert!(
                c.report.notes.iter().any(|n| n == note),
                "{names:?}: {:#?}",
                c.report.notes
            );
            let shown = c.report.render(false);
            assert!(shown.contains(&format!("note: {note}\n")), "{shown}");
            let placed = &c.report.placed;
            assert_eq!(placed.len(), 1, "{placed:#?}");
            assert!(
                placed[0].starts_with("2 template object(s) of folder `DG-P` are not placed in it")
                    && placed[0].ends_with("so they are left out (--device-group)"),
                "{placed:#?}"
            );
        }
        // What stays in the folder of the group above is still converted,
        // and the selected folder keeps its own template config.
        let c = convert(&tree(), &only(&["DG-A1"])).unwrap();
        assert_eq!(own(&c, "DG-P", "addresses"), ["addr-DG-P"]);
        assert_eq!(own(&c, "DG-A1", "variables"), ["$v-T-A1"]);
        // A selected group keeps the folder for its own firewalls.
        let c = convert(&tree(), &only(&["DG-P"])).unwrap();
        assert_eq!(own(&c, "DG-P-firewalls", "variables"), ["$v-T-P"]);
        assert!(c
            .report
            .notes
            .iter()
            .all(|n| !n.contains("are left out: only")));
    }

    /// A selected rule that names a zone which only the firewalls of a
    /// group above would get is told so, with or without that folder.
    #[test]
    fn a_selected_rule_that_names_a_zone_of_the_left_out_firewalls_gets_a_needed_line() {
        let zone = "<vsys><entry name='vsys1'><zone><entry name='Z-P'><network><layer3/>\
                    </network></entry></zone></entry></vsys>";
        let with_zone = template("T-P").replace(
            "<network><interface>",
            &format!("{zone}<network><interface>"),
        );
        let rule = "<pre-rulebase><security><rules><entry name='R1'><from><member>Z-P</member>\
                    </from><to><member>any</member></to><source><member>any</member></source>\
                    <destination><member>any</member></destination><application>\
                    <member>any</member></application><service><member>any</member></service>\
                    <action>allow</action></entry></rules></security></pre-rulebase>";
        let groups: String = [group("DG-P", "T-P", ""), group("DG-A1", "T-A1", rule)].concat();
        let root = xml::parse(&format!(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
             {groups}</device-group><template>{with_zone}{}</template></entry></devices>\
             <readonly><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG-P'/><entry name='DG-A1'><parent-dg>DG-P</parent-dg></entry>\
             </device-group></entry></devices></readonly></config>",
            template("T-A1")
        ))
        .unwrap();
        let whole = convert(&root, &defaults()).unwrap();
        assert_eq!(own(&whole, "DG-P-firewalls", "zones"), ["Z-P"]);
        let c = convert(&root, &only(&["DG-A1"])).unwrap();
        let all = c.files.iter().flat_map(|(_, _, items)| items.iter());
        assert!(all.filter(|v| v["name"] == json!("Z-P")).count() == 0);
        let text = c.report.render(false);
        assert!(
            text.contains(
                "needed: security-rules name the zones `Z-P`, which the conversion \
                           does not define"
            ),
            "{text}"
        );
    }

    #[test]
    fn a_middle_group_brings_its_subtree_and_what_is_above_it() {
        let c = convert(&tree(), &only(&["DG-A"])).unwrap();
        assert_eq!(
            folders(&c),
            [
                ("All", Some(ROLE_ABOVE)),
                ("DG-P", Some(ROLE_ABOVE)),
                ("DG-A", Some(ROLE_SELECTED)),
                ("DG-A1", Some(ROLE_SELECTED)),
            ]
        );
        assert_eq!(c.report.left_out_groups, 2);
    }

    #[test]
    fn two_names_select_two_branches() {
        let c = convert(&tree(), &only(&["DG-B", "DG-X"])).unwrap();
        assert_eq!(
            folders(&c),
            [
                ("All", Some(ROLE_ABOVE)),
                ("DG-P", Some(ROLE_ABOVE)),
                ("DG-X", Some(ROLE_SELECTED)),
                ("DG-B", Some(ROLE_SELECTED)),
            ]
        );
        assert_eq!(c.report.left_out_groups, 2);
        // The stack of DG-X and its template are converted.
        assert_eq!(own(&c, "DG-X", "variables"), ["$v-T-X"]);
        let left: Vec<&str> = c.report.left_templates.iter().map(String::as_str).collect();
        assert_eq!(left, ["T-A1"]);
    }

    /// A named group above another named one covers it: the whole subtree
    /// of the upper one is selected.
    #[test]
    fn a_name_above_another_name_selects_the_whole_subtree() {
        let c = convert(&tree(), &only(&["DG-A1", "DG-P"])).unwrap();
        assert_eq!(
            folders(&c),
            [
                ("All", Some(ROLE_ABOVE)),
                ("DG-P", Some(ROLE_SELECTED)),
                ("DG-P-firewalls", Some(ROLE_SELECTED)),
                ("DG-A", Some(ROLE_SELECTED)),
                ("DG-B", Some(ROLE_SELECTED)),
                ("DG-A1", Some(ROLE_SELECTED)),
            ]
        );
        assert_eq!(c.report.left_out_groups, 1);
        assert_eq!(
            c.report.notes,
            [
                "1 folder(s) are converted only because a selected device group is below them \
                 (`All`); an import creates their objects and rules too (--device-group-only \
                 leaves their content out)",
                "1 device group(s) and 2 template stack(s) or template(s) that only left-out \
                 device groups reference are left out (--device-group)",
            ]
        );
    }

    /// The names are Panorama names, also when the folders get other names.
    #[test]
    fn the_names_are_panorama_names_before_mapping_and_prefix() {
        let opts = Options {
            prefix: "pan-".to_string(),
            device_groups: vec![("DG-A1".to_string(), "Leaf".to_string())],
            ..only(&["DG-A1"])
        };
        let c = convert(&tree(), &opts).unwrap();
        assert_eq!(
            folders(&c),
            [
                ("All", Some(ROLE_ABOVE)),
                ("pan-DG-P", Some(ROLE_ABOVE)),
                ("pan-DG-A", Some(ROLE_ABOVE)),
                ("Leaf", Some(ROLE_SELECTED)),
            ]
        );
        let Err(e) = convert(&tree(), &only(&["pan-DG-A"])) else {
            panic!("a folder name was taken for a device group");
        };
        assert!(e.to_string().starts_with("--device-group names `pan-DG-A`"));
    }

    #[test]
    fn a_name_that_is_no_device_group_is_an_error_that_lists_the_groups() {
        let Err(e) = convert(&tree(), &only(&["DG-A", "DG\u{202e}Z"])) else {
            panic!("converted");
        };
        assert_eq!(
            e.to_string(),
            "--device-group names `DG\\u{202e}Z`, which is no device group of this config; the \
             device groups are `DG-A`, `DG-A1`, `DG-B`, `DG-P`, `DG-X`"
        );
    }

    /// A group left out is not checked for a folder name every tenant has.
    #[test]
    fn a_group_left_out_is_not_checked_for_its_folder_name() {
        let doc = "<config><shared/><devices><entry name='p'><device-group>\
                   <entry name='Mobile Users'/><entry name='DG'/></device-group></entry>\
                   </devices></config>";
        let root = xml::parse(doc).unwrap();
        assert!(convert(&root, &defaults()).is_err());
        let c = convert(&root, &only(&["DG"])).unwrap();
        assert_eq!(c.report.left_out_groups, 1);
        assert!(convert(&root, &only(&["Mobile Users"])).is_err());
    }

    /// `--device-group-only`: the folders above keep their place and lose
    /// their content, the selected group keeps its template config, and
    /// what its objects name in the content that was left out is listed.
    #[test]
    fn folder_only_leaves_out_the_content_above_and_lists_what_is_needed() {
        let c = convert(&tree(), &folder_only(&["DG-A"])).unwrap();
        assert_eq!(
            folders(&c),
            [
                ("All", Some(ROLE_FOLDER_ONLY)),
                ("DG-P", Some(ROLE_FOLDER_ONLY)),
                ("DG-A", Some(ROLE_SELECTED)),
                ("DG-A1", Some(ROLE_SELECTED)),
            ]
        );
        // The chain of folders is still defined.
        assert_eq!(defined(&c), ["DG-A", "DG-A1", "DG-P"]);
        for dir in ["All", "DG-P"] {
            let held: usize = c
                .files
                .iter()
                .filter(|(d, _, _)| d == dir)
                .map(|(_, _, items)| items.len())
                .sum();
            assert_eq!(held, 0, "{dir}");
        }
        // The selected folder lists no copy of what was left out.
        let listed = &c
            .files
            .iter()
            .find(|(d, n, _)| d == "DG-A" && *n == "addresses")
            .unwrap()
            .2;
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(own(&c, "DG-A", "addresses"), ["addr-DG-A"]);
        // The template config of a selected group stays, and the one of
        // a group that keeps only its folder is left out with it.
        assert_eq!(own(&c, "DG-A1", "variables"), ["$v-T-A1"]);
        assert_eq!(own(&c, "DG-A1", "loopback-interfaces"), ["$loopback.1"]);
        assert!(c.report.folders.iter().all(|(f, _)| f != "DG-P-firewalls"));

        // A selected group that references a stack keeps it.
        let x = convert(&tree(), &folder_only(&["DG-X"])).unwrap();
        assert_eq!(
            folders(&x),
            [
                ("All", Some(ROLE_FOLDER_ONLY)),
                ("DG-X", Some(ROLE_SELECTED))
            ]
        );
        assert_eq!(own(&x, "DG-X", "variables"), ["$v-T-X"]);
        assert_eq!(x.report.left_out_groups, 4);
        let text = c.report.render(true);
        for line in [
            "  All (from shared, above a selected device group, folder only)\n",
            "  DG-A (from device group DG-A, selected)\n",
            "  left out: 2 device group(s) that --device-group does not cover\n",
            "needed: security-rules name the addresses `addr-DG-P`, `addr-shared`, which \
             `shared` or a device group above defines and --device-group-only left out; the \
             tenant must have them in the folder of the object that names them or above it\n",
            "needed: security-rules name the tags `t-shared`, which `shared` or a device group \
             above defines and --device-group-only left out; the tenant must have them in the \
             folder of the object that names them or above it\n",
            "note: --device-group-only: the content of 2 folder(s) above the selected device \
             groups is left out (`All`, `DG-P`); the folders are kept so the selected ones \
             have a place, and what the selected objects name there is listed under \
             `needed:`\n",
            "note: 2 device group(s) and 4 template stack(s) or template(s) that only left-out \
             device groups reference are left out (--device-group)\n",
        ] {
            assert!(text.contains(line), "missing {line:?} in\n{text}");
        }
        assert!(!text.contains("addr-DG-A`"), "{text}");
        assert!(!text.contains("no device group references"), "{text}");
    }

    /// Without `--device-group-only` nothing is listed as needed: what the
    /// rule names is converted above it.
    #[test]
    fn a_selection_with_its_ancestors_needs_nothing() {
        let c = convert(&tree(), &only(&["DG-A"])).unwrap();
        assert!(c.report.left_out_names.is_empty());
        let listed = &c
            .files
            .iter()
            .find(|(d, n, _)| d == "DG-A" && *n == "addresses")
            .unwrap()
            .2;
        assert_eq!(listed.len(), 3, "{listed:?}");
    }

    /// Mutation review of item 33: a group that `--shared-needed` keeps
    /// only because a selected one is below it gets no folder for its own
    /// firewalls either.
    #[test]
    fn mut33_a_needed_group_gets_no_firewalls_folder() {
        let opts = Options {
            shared_needed: true,
            ..only(&["DG-A1"])
        };
        let c = convert(&tree(), &opts).unwrap();
        assert_eq!(c.report.roles.get("DG-P").copied(), Some(ROLE_NEEDED));
        let listed: Vec<&str> = folders(&c).iter().map(|(f, _)| *f).collect();
        assert!(!listed.contains(&"DG-P-firewalls"), "{listed:?}");
        assert!(!defined(&c).iter().any(|f| f.contains("firewalls")));
    }
}

#[cfg(test)]
mod scale25 {
    use super::*;

    /// A generated config of the size the security review measured: 20,000
    /// addresses in `shared`, and 50 device groups whose 50 stacks list the
    /// same 10 templates of 200 addresses each. Each step keys its lookups
    /// once, so the conversion stays well below the bound even in a debug
    /// build on a slow machine (item 25 review, B1).
    #[test]
    fn a_large_config_converts_in_a_few_seconds() {
        let mut doc = String::from("<config><shared><address>");
        for i in 0..20_000 {
            doc.push_str(&format!(
                "<entry name='a{i}'><ip-netmask>10.{}.{}.{}</ip-netmask></entry>",
                i / 65_536 % 256,
                i / 256 % 256,
                i % 256
            ));
        }
        doc.push_str("</address></shared><devices><entry name='p'><device-group>");
        for g in 0..50 {
            doc.push_str(&format!(
                "<entry name='DG{g}'><reference-templates><member>S{g}</member>\
                 </reference-templates></entry>"
            ));
        }
        doc.push_str("</device-group><template>");
        for t in 0..10 {
            doc.push_str(&format!("<entry name='T{t}'><config><shared><address>"));
            for i in 0..200 {
                doc.push_str(&format!(
                    "<entry name='t{t}a{i}'><fqdn>h{i}.example.com</fqdn></entry>"
                ));
            }
            doc.push_str("</address></shared></config></entry>");
        }
        doc.push_str("</template><template-stack>");
        for s in 0..50 {
            doc.push_str(&format!("<entry name='S{s}'><templates>"));
            for t in 0..10 {
                doc.push_str(&format!("<member>T{t}</member>"));
            }
            doc.push_str("</templates></entry>");
        }
        doc.push_str("</template-stack></entry></devices></config>");
        let root = xml::parse(&doc).unwrap();
        let opts = Options {
            shared_folder: "ngfw-shared".to_string(),
            ..Options::default()
        };
        let start = std::time::Instant::now();
        let c = convert(&root, &opts).unwrap();
        let took = start.elapsed();
        assert_eq!(
            c.report.counts[&("ngfw-shared".to_string(), "addresses")],
            20_000
        );
        assert_eq!(c.report.counts[&("DG7".to_string(), "addresses")], 2_000);
        assert!(took.as_secs() < 20, "took {took:?}");
    }
}

/// Tests of the security review of 2026-12-15 (area 4, the converter).
/// Each fails as long as the finding it names stands.
#[cfg(test)]
mod sec_review_1215 {
    use super::*;
    use crate::import::{self, Limits, Mode};
    use crate::json::json;
    use crate::scratch::Scratch;
    use crate::sim::{Home, Sim};

    fn defaults() -> Options {
        Options {
            shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
            ..Options::default()
        }
    }

    fn doc(groups: &str, templates: &str, parents: &str) -> Element {
        xml::parse(&format!(
            "<config><shared/><devices><entry name='localhost.localdomain'>\
             <device-group>{groups}</device-group><template>{templates}</template>\
             </entry></devices><readonly><devices><entry name='localhost.localdomain'>\
             <device-group>{parents}</device-group></entry></devices></readonly></config>"
        ))
        .unwrap()
    }

    fn tmpl(name: &str, devices: &str) -> String {
        format!(
            "<entry name='{name}'><config><devices><entry name='localhost.localdomain'>\
             {devices}</entry></devices></config></entry>"
        )
    }

    fn dry_run(sim: &Sim, dir: &std::path::Path) -> std::result::Result<String, String> {
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let limits = Limits {
            map_folders: &[],
            collections: &[],
            snippets: &[],
            with_predefined: false,
            override_inherited: false,
            use_inherited: false,
            brief: false,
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
        match result {
            Ok(()) => Ok(out),
            Err(e) => Err(format!("{e:#}")),
        }
    }

    /// With the default tree a top device group is defined below
    /// `ngfw-shared`, which the conversion does not hold, so the planner's
    /// check for a tenant folder below another parent does not apply. A
    /// device group named like a folder the tenant has elsewhere (the model
    /// tenant's `Mobile Users` below `All`) is
    /// then imported into that folder, and its rule is created there.
    #[test]
    fn sec_review_a_device_group_named_like_a_tenant_folder_elsewhere_is_not_imported_into_it() {
        let rule = "<pre-rulebase><security><rules><entry name='allow-all'>\
            <from><member>any</member></from><to><member>any</member></to>\
            <source><member>any</member></source><destination><member>any</member></destination>\
            <source-user><member>any</member></source-user><category><member>any</member>\
            </category><application><member>any</member></application>\
            <service><member>any</member></service><action>allow</action></entry></rules>\
            </security></pre-rulebase>";
        let root = doc(
            &format!("<entry name='Mobile Users'>{rule}</entry>"),
            "",
            "",
        );
        let converted = match convert(&root, &defaults()) {
            // A refusal by `convert` is one way to close this.
            Err(_) => return,
            Ok(c) => c,
        };
        let base = Scratch::new("sec-review-dg-name");
        let dir = base.join("converted");
        crate::export::write_built(&dir, &converted.manifest, &converted.files).unwrap();
        let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All"), ("Mobile Users", "All")]);
        sim.seed(
            "security-rules",
            Home::folder("Mobile Users"),
            &json!({"name": "deny-all", "action": "deny", "from": ["any"], "to": ["any"],
                "source": ["any"], "destination": ["any"], "application": ["any"],
                "category": ["any"], "service": ["any"], "source_user": ["any"]}),
        );
        // A plan that fails is the other way to close it.
        let Ok(plan) = dry_run(&sim, &dir) else {
            return;
        };
        assert!(
            !plan.contains("create Mobile Users/security-rules/allow-all"),
            "the converted snapshot puts `Mobile Users` below ngfw-shared, the tenant has it \
             below All, and the plan writes into it all the same:\n{plan}"
        );
    }

    /// `containers` refuses a device group whose folder is the device-group
    /// parent, but the folder that is added for a group's own firewalls is
    /// not checked, so the definitions can form a loop.
    #[test]
    fn sec_review_a_firewalls_folder_never_is_the_device_group_parent() {
        let net = |v: &str| {
            format!(
                "<network><interface><loopback><units><entry name='loopback.1'/></units>\
                 </loopback></interface><virtual-router><entry name='{v}'><interface>\
                 <member>ethernet1/1</member></interface></entry></virtual-router></network>"
            )
        };
        let root = doc(
            "<entry name='DG-A'><reference-templates><member>T-A</member>\
             </reference-templates></entry><entry name='DG-B'><reference-templates>\
             <member>T-B</member></reference-templates></entry>",
            &format!("{}{}", tmpl("T-A", &net("vr-a")), tmpl("T-B", &net("vr-b"))),
            "<entry name='DG-A'/><entry name='DG-B'><parent-dg>DG-A</parent-dg></entry>",
        );
        let opts = Options {
            device_group_parent: Some("DG-A-firewalls".to_string()),
            ..defaults()
        };
        let Ok(c) = convert(&root, &opts) else { return };
        let defs = &c
            .files
            .iter()
            .find(|(d, n, _)| d == "tenant/setup" && *n == "folders")
            .unwrap()
            .2;
        let parent_of = |name: &str| {
            defs.iter()
                .find(|d| d["name"].as_str() == Some(name))
                .and_then(|d| d["parent"].as_str())
        };
        assert!(
            !(parent_of("DG-A") == Some("DG-A-firewalls")
                && parent_of("DG-A-firewalls") == Some("DG-A")),
            "the folder definitions form a loop: {defs:?}"
        );
    }

    /// An interface whose PAN-OS name starts with `$` keeps its name
    /// unchecked and is not counted among the names that are taken, so
    /// another interface gets the same `$` name.
    #[test]
    fn sec_review_an_interface_named_with_a_dollar_does_not_share_its_name() {
        let ethernet = "<network><interface><ethernet>\
            <entry name='$ethernet1_1'><comment>a</comment></entry>\
            <entry name='ethernet1/1'><comment>b</comment></entry>\
            </ethernet></interface></network>";
        let root = doc(
            "<entry name='DG'><reference-templates><member>T</member></reference-templates>\
             </entry>",
            &tmpl("T", ethernet),
            "",
        );
        let c = convert(&root, &defaults()).unwrap();
        let names: Vec<&str> = c
            .files
            .iter()
            .filter(|(d, n, _)| d == "DG" && *n == "ethernet-interfaces")
            .flat_map(|(_, _, items)| items.iter())
            .filter_map(|i| i["name"].as_str())
            .collect();
        let distinct: BTreeSet<&str> = names.iter().copied().collect();
        assert_eq!(names.len(), distinct.len(), "{names:?}");
    }

    /// Interfaces whose PAN-OS names give one `$` name are numbered by
    /// counting up from 2 for each of them, which is quadratic.
    #[test]
    fn sec_review_many_interfaces_of_one_variable_name_convert_in_seconds() {
        let n = 20_000;
        let marks = ['/', ':', '!', '+', '=', ',', ';', '@'];
        // `a<mark><digits>` with the mark at another place gives the same
        // `$` name for many different PAN-OS names.
        let mut entries = String::new();
        for i in 0..n {
            let mut name: Vec<char> = "x".repeat(16).chars().collect();
            let mut bits = i;
            for slot in name.iter_mut() {
                *slot = marks[bits % marks.len()];
                bits /= marks.len();
            }
            let name: String = name.into_iter().collect();
            entries.push_str(&format!("<entry name='{name}'/>"));
        }
        let root = doc(
            "<entry name='DG'><reference-templates><member>T</member></reference-templates>\
             </entry>",
            &tmpl(
                "T",
                &format!(
                    "<network><interface><ethernet>{entries}</ethernet></interface></network>"
                ),
            ),
            "",
        );
        // The same number of interfaces with names that give different
        // `$` names, for comparison.
        let plain: String = (0..n).map(|i| format!("<entry name='e{i}'/>")).collect();
        let control = doc(
            "<entry name='DG'><reference-templates><member>T</member></reference-templates>\
             </entry>",
            &tmpl(
                "T",
                &format!("<network><interface><ethernet>{plain}</ethernet></interface></network>"),
            ),
            "",
        );
        let started = std::time::Instant::now();
        convert(&control, &defaults()).unwrap();
        let control_took = started.elapsed();
        let started = std::time::Instant::now();
        let c = convert(&root, &defaults()).unwrap();
        let took = started.elapsed();
        assert_eq!(
            c.report.counts[&("DG".to_string(), "ethernet-interfaces")],
            n
        );
        assert!(
            took.as_secs() < 20,
            "{n} interfaces of one `$` name took {took:?}; {n} of different names took \
             {control_took:?}"
        );
    }

    /// Every name of the two fixtures with a bidi override behind it: the
    /// whole report, with `--verbose`, must come out escaped.
    #[test]
    fn sec_review_no_name_of_a_hostile_config_reaches_the_report_unescaped() {
        for file in ["panorama.xml", "subinterfaces.xml"] {
            let path = format!(
                "{}/tests/fixtures/panorama/{file}",
                env!("CARGO_MANIFEST_DIR")
            );
            let text = std::fs::read_to_string(path).unwrap();
            let root = xml::parse(&text).unwrap();
            let mut keep: BTreeSet<String> =
                ["localhost.localdomain".to_string()].into_iter().collect();
            for area in ["device-group", "template", "template-stack"] {
                for from in [
                    vec!["devices", "entry", area],
                    vec!["readonly", "devices", "entry", area],
                ] {
                    if let Some(e) = root.at(&from) {
                        for entry in e.entries(&[]) {
                            keep.extend(entry.attr("name").map(str::to_string));
                        }
                    }
                }
            }
            let mut hostile = String::new();
            let mut rest = text.as_str();
            let mut changed = 0;
            loop {
                let next = ["entry name=\"", "<member>"]
                    .iter()
                    .filter_map(|m| rest.find(m).map(|at| (at, m.len())))
                    .min();
                let Some((at, len)) = next else { break };
                let (head, tail) = rest.split_at(at + len);
                hostile.push_str(head);
                let end = tail.find(['"', '<']).unwrap();
                let name = &tail[..end];
                hostile.push_str(name);
                if !keep.contains(name) && !name.starts_with("vsys") && !name.is_empty() {
                    hostile.push_str("&#x202E;");
                    changed += 1;
                }
                rest = &tail[end..];
            }
            hostile.push_str(rest);
            assert!(changed > 20, "{file}: {changed}");
            let root = xml::parse(&hostile).unwrap();
            let c = match convert(&root, &defaults()) {
                Ok(c) => c,
                Err(e) => panic!("{file}: {}", printable(&format!("{e:#}"))),
            };
            let report = c.report.render(true);
            assert!(
                report.contains("\\u{202e}"),
                "{file}: no escaped name in the report"
            );
            let lines: Vec<&str> = report.lines().filter(|l| l.contains('\u{202e}')).collect();
            assert!(
                lines.is_empty(),
                "{file}: {} raw lines, first: {:?}",
                lines.len(),
                lines.first()
            );
            for folder in &c.manifest.folders {
                assert!(!folder.name.contains('\u{202e}') && !folder.dir.contains('\u{202e}'));
            }
        }
    }
}

#[cfg(test)]
/// Tests of the test review of 2026-12-15 (mutation testing of the
/// interface names, the placement of dependents, the sinkholes, and the
/// predefined profiles). The steps are called with hand-made folders where
/// a Panorama config cannot give the case.
mod mutation_review29 {
    use super::*;
    use crate::json::json;

    type Own = Vec<BTreeMap<&'static str, Vec<Value>>>;

    /// Folders by name and converted parent, parents first.
    fn folders(pairs: &[(&str, Option<&str>)]) -> Vec<Container<'static>> {
        pairs
            .iter()
            .map(|(folder, parent)| Container {
                element: None,
                description: None,
                from: format!("device group {folder}"),
                folder: folder.to_string(),
                below: None,
                parent: parent.map(str::to_string),
            })
            .collect()
    }

    fn own_of(files: &[&[(&'static str, Vec<Value>)]]) -> Own {
        files
            .iter()
            .map(|folder| folder.iter().cloned().collect())
            .collect()
    }

    fn names(own: &Own, at: usize, collection: &str) -> Vec<String> {
        own[at]
            .get(collection)
            .into_iter()
            .flatten()
            .map(|v| v["name"].as_str().unwrap_or_default().to_string())
            .collect()
    }

    fn ethernet(name: &str, folder: &str, comment: &str) -> Value {
        json!({"name": name, "folder": folder, "comment": comment, "layer3": {}})
    }

    /// A subinterface whose tag is the number behind the dot of its name.
    /// (The reviewer's helper gave every unit the tag 7; since the review
    /// the name is built from the tag, so a unit `.8` with tag 7 would be
    /// named `.7`.)
    fn sub(name: &str, folder: &str, parent: &str) -> Value {
        let tag: u32 = name
            .rsplit('.')
            .next()
            .and_then(|n| n.parse().ok())
            .unwrap();
        json!({"name": name, "folder": folder, "parent_interface": parent, "tag": tag})
    }

    fn zone(name: &str, folder: &str, members: &[&str]) -> Value {
        let members: Vec<Value> = members.iter().map(|m| Value::from(*m)).collect();
        json!({"name": name, "folder": folder, "network": {"layer3": members}})
    }

    /// An interface that a folder above also defines gets the variable
    /// name it has there, without a line: the two are one name in the
    /// tenant, and a number behind it would make them two ports of one
    /// PAN-OS name.
    #[test]
    fn an_interface_a_folder_above_defines_keeps_the_name_it_has_there() {
        let containers = folders(&[("Top", None), ("Low", Some("Top"))]);
        let mut own = own_of(&[
            &[(
                "ethernet-interfaces",
                vec![ethernet("ethernet1/1", "Top", "top")],
            )],
            &[
                (
                    "ethernet-interfaces",
                    vec![ethernet("ethernet1/1", "Low", "low")],
                ),
                ("zones", vec![zone("z", "Low", &["ethernet1/1"])]),
            ],
        ]);
        let mut report = Report::default();
        rename_interfaces(&containers, &mut own, &mut report);
        assert_eq!(names(&own, 0, "ethernet-interfaces"), ["$ethernet1_1"]);
        assert_eq!(names(&own, 1, "ethernet-interfaces"), ["$ethernet1_1"]);
        assert_eq!(
            own[1]["zones"][0]["network"]["layer3"],
            json!(["$ethernet1_1"])
        );
        assert!(report.notes.is_empty(), "{:?}", report.notes);
    }

    /// A `default_value` an item already has is kept, and an interface
    /// that already has a variable name is left as it is: no second `$`,
    /// no `default_value` made of the variable name.
    #[test]
    fn a_default_value_and_a_variable_name_that_are_there_are_kept() {
        let containers = folders(&[("F", None)]);
        let mut held = ethernet("ethernet1/3", "F", "c");
        if let Value::Object(m) = &mut held {
            m.insert("default_value".into(), "ethernet1/13".into());
        }
        let mut own = own_of(&[&[
            (
                "ethernet-interfaces",
                vec![held, ethernet("$uplink", "F", "named")],
            ),
            (
                "layer3-subinterfaces",
                vec![sub("$uplink.7", "F", "$uplink")],
            ),
        ]]);
        let mut report = Report::default();
        rename_interfaces(&containers, &mut own, &mut report);
        let interfaces = &own[0]["ethernet-interfaces"];
        assert_eq!(interfaces[0]["name"], json!("$ethernet1_3"));
        assert_eq!(interfaces[0]["default_value"], json!("ethernet1/13"));
        assert_eq!(interfaces[1]["name"], json!("$uplink"));
        assert!(interfaces[1].get("default_value").is_none());
        let unit = &own[0]["layer3-subinterfaces"][0];
        assert_eq!(unit["name"], json!("$uplink.7"));
        assert_eq!(unit["parent_interface"], json!("$uplink"));
    }

    /// Seen live: a subinterface must be named `<variable name of the
    /// parent>.<tag>`. When the parent got a number behind its name,
    /// because another interface has the plain one, the subinterface is
    /// named after the name the parent really has; and below a parent that
    /// a folder above defines, after the name it has there.
    #[test]
    fn a_subinterface_is_named_after_the_name_its_parent_really_got() {
        let containers = folders(&[("Top", None), ("Low", Some("Top"))]);
        let mut own = own_of(&[
            &[
                (
                    "ethernet-interfaces",
                    vec![
                        ethernet("ethernet1/1", "Top", "slash"),
                        ethernet("ethernet1_1", "Top", "underscore"),
                    ],
                ),
                (
                    "layer3-subinterfaces",
                    vec![sub("ethernet1_1.7", "Top", "ethernet1_1")],
                ),
            ],
            &[(
                "layer3-subinterfaces",
                vec![sub("ethernet1_1.8", "Low", "ethernet1_1")],
            )],
        ]);
        let mut report = Report::default();
        rename_interfaces(&containers, &mut own, &mut report);
        assert_eq!(
            names(&own, 0, "ethernet-interfaces"),
            ["$ethernet1_1", "$ethernet1_1-2"]
        );
        let unit = &own[0]["layer3-subinterfaces"][0];
        assert_eq!(unit["name"], json!("$ethernet1_1-2.7"));
        assert_eq!(unit["parent_interface"], json!("$ethernet1_1-2"));
        let below = &own[1]["layer3-subinterfaces"][0];
        assert_eq!(below["name"], json!("$ethernet1_1-2.8"));
        assert_eq!(below["parent_interface"], json!("$ethernet1_1-2"));
        assert_eq!(report.notes.len(), 1, "{:?}", report.notes);
    }

    /// An object goes to the topmost folders below that define what it
    /// lacks, and to no folder below one of those: a folder further down
    /// lists the copy of the folder above it.
    #[test]
    fn a_dependent_goes_to_the_topmost_folders_that_define_what_it_names_only() {
        let containers = folders(&[
            ("P", None),
            ("A", Some("P")),
            ("A1", Some("A")),
            ("B", Some("P")),
        ]);
        let mut own = own_of(&[
            &[(
                "layer3-subinterfaces",
                vec![sub("ethernet1/1.7", "P", "ethernet1/1")],
            )],
            &[(
                "ethernet-interfaces",
                vec![ethernet("ethernet1/1", "A", "a")],
            )],
            &[("addresses", vec![json!({"name": "x", "folder": "A1"})])],
            &[(
                "ethernet-interfaces",
                vec![ethernet("ethernet1/1", "B", "b")],
            )],
        ]);
        let mut report = Report::default();
        place_dependents(&containers, &mut own, &mut report);
        assert!(names(&own, 0, "layer3-subinterfaces").is_empty());
        assert_eq!(names(&own, 1, "layer3-subinterfaces"), ["ethernet1/1.7"]);
        assert!(names(&own, 2, "layer3-subinterfaces").is_empty());
        assert_eq!(names(&own, 3, "layer3-subinterfaces"), ["ethernet1/1.7"]);
        assert_eq!(own[1]["layer3-subinterfaces"][0]["folder"], json!("A"));
        assert_eq!(own[3]["layer3-subinterfaces"][0]["folder"], json!("B"));
        assert_eq!(report.placed.len(), 1, "{:?}", report.placed);
        assert!(
            report.placed[0].ends_with("(`A`, `B`)"),
            "{:?}",
            report.placed
        );
        assert!(report.not_converted.is_empty());
    }

    /// What names a moved object follows it, round after round: an IKE
    /// gateway goes where its interface is, and the IPsec tunnel that names
    /// the gateway goes after it; a logical router goes where the
    /// interface of its `vrf` is, and the router whose static route names
    /// it goes after it.
    #[test]
    fn a_tunnel_follows_its_gateway_and_a_logical_router_the_router_it_names() {
        let containers = folders(&[("P", None), ("A", Some("P")), ("B", Some("P"))]);
        let gateway = json!({"name": "gw", "folder": "P",
            "local_address": {"interface": "ethernet1/1"}});
        let tunnel = json!({"name": "vpn", "folder": "P",
            "auto_key": {"ike_gateway": [{"name": "gw"}]}});
        let edge = json!({"name": "edge", "folder": "P",
            "vrf": [{"name": "default", "interface": ["ethernet1/1"]}]});
        let hub = json!({"name": "hub", "folder": "P", "vrf": [{"name": "default",
            "routing_table": {"ip": {"static_route": [
                {"name": "r", "destination": "10.0.0.0/8", "nexthop": {"next_lr": "edge"}}]}}}]});
        let mut own = own_of(&[
            &[
                ("ike-gateways", vec![gateway]),
                ("ipsec-tunnels", vec![tunnel]),
                ("logical-routers", vec![edge, hub]),
            ],
            &[(
                "ethernet-interfaces",
                vec![ethernet("ethernet1/1", "A", "a")],
            )],
            &[(
                "ethernet-interfaces",
                vec![ethernet("ethernet1/1", "B", "b")],
            )],
        ]);
        let mut report = Report::default();
        place_dependents(&containers, &mut own, &mut report);
        for collection in ["ike-gateways", "ipsec-tunnels", "logical-routers"] {
            assert!(names(&own, 0, collection).is_empty(), "{collection}");
        }
        for at in [1, 2] {
            assert_eq!(names(&own, at, "ike-gateways"), ["gw"]);
            assert_eq!(names(&own, at, "ipsec-tunnels"), ["vpn"]);
            assert_eq!(names(&own, at, "logical-routers"), ["edge", "hub"]);
        }
        assert!(
            report.not_converted.is_empty(),
            "{:?}",
            report.not_converted
        );
        assert_eq!(report.placed.len(), 1, "{:?}", report.placed);
        assert!(report.placed[0].starts_with("4 object(s) of folder `P`"));
    }

    /// A layer 2 subinterface cannot exist without its parent either
    /// (spec only): with no folder that defines the parent it is not
    /// converted, and a line says so.
    #[test]
    fn a_layer_2_subinterface_without_a_parent_is_not_converted() {
        let containers = folders(&[("P", None)]);
        let mut own = own_of(&[&[(
            "layer2-subinterfaces",
            vec![json!({"name": "ethernet1/9.5", "folder": "P",
                "parent_interface": "ethernet1/9", "vlan_tag": "5"})],
        )]]);
        let mut report = Report::default();
        place_dependents(&containers, &mut own, &mut report);
        assert!(names(&own, 0, "layer2-subinterfaces").is_empty());
        assert_eq!(report.not_converted.len(), 1);
        assert!(
            report.not_converted[0]
                .starts_with("layer2-subinterfaces `ethernet1/9.5` of folder `P`: its"),
            "{:?}",
            report.not_converted
        );
    }

    /// The object a folder below defines under the same name is that
    /// folder's own and wins over the copy that comes down.
    #[test]
    fn a_folders_own_object_wins_over_a_dependent_that_comes_down() {
        let containers = folders(&[("P", None), ("A", Some("P"))]);
        let mut own = own_of(&[
            &[("zones", vec![zone("inside", "P", &["ethernet1/1"])])],
            &[
                (
                    "ethernet-interfaces",
                    vec![ethernet("ethernet1/1", "A", "a")],
                ),
                (
                    "zones",
                    vec![zone("inside", "A", &["ethernet1/1", "ethernet1/2"])],
                ),
            ],
        ]);
        let mut report = Report::default();
        place_dependents(&containers, &mut own, &mut report);
        assert!(names(&own, 0, "zones").is_empty());
        assert_eq!(
            own[1]["zones"],
            [zone("inside", "A", &["ethernet1/1", "ethernet1/2"])]
        );
    }

    /// An object that names two interfaces which no single folder below
    /// defines together stays where it is, with a line: a copy in a folder
    /// that defines only one of them would be refused there as well.
    #[test]
    fn a_dependent_whose_names_no_single_folder_defines_stays_with_a_line() {
        let containers = folders(&[("P", None), ("A", Some("P")), ("B", Some("P"))]);
        let mut own = own_of(&[
            &[(
                "zones",
                vec![zone("both", "P", &["ethernet1/1", "ethernet1/2"])],
            )],
            &[(
                "ethernet-interfaces",
                vec![ethernet("ethernet1/1", "A", "a")],
            )],
            &[(
                "ethernet-interfaces",
                vec![ethernet("ethernet1/2", "B", "b")],
            )],
        ]);
        let mut report = Report::default();
        place_dependents(&containers, &mut own, &mut report);
        assert_eq!(names(&own, 0, "zones"), ["both"]);
        assert!(names(&own, 1, "zones").is_empty());
        assert!(names(&own, 2, "zones").is_empty());
        assert!(report.placed.is_empty(), "{:?}", report.placed);
        assert_eq!(
            report.not_converted,
            [
                "zones `both` of folder `P` names `ethernet1/1`, `ethernet1/2`, which only \
              folders below it define, and no single folder below defines all of them; it stays \
              in `P`, where the tenant will refuse it"
            ]
        );
    }

    fn dns_profile(domains: Value) -> Own {
        own_of(&[&[(
            "dns-security-profiles",
            vec![json!({"name": "AS", "folder": "F", "botnet_domains": domains})],
        )]])
    }

    /// Seen live: a profile whose list or category action is `sinkhole`
    /// is refused without both addresses. A profile that sinkholes only
    /// through a category gets them, and one that sinkholes nothing gets
    /// no sinkhole at all.
    #[test]
    fn a_category_that_sinkholes_gets_the_sinkhole_and_a_profile_without_one_gets_none() {
        let wanted = json!({"ipv4_address": "pan-sinkhole-default-ip", "ipv6_address": "::1"});
        let mut by_category = dns_profile(json!({"dns_security_categories": [
            {"name": "pan-dns-sec-malware", "action": "sinkhole"},
            {"name": "pan-dns-sec-grayware", "action": "block"}]}));
        let mut report = Report::default();
        normalize_sinkholes(&mut by_category, &mut report);
        let profile = &by_category[0]["dns-security-profiles"][0];
        assert_eq!(profile["botnet_domains"]["sinkhole"], wanted);

        let quiet = json!({"dns_security_categories": [
            {"name": "pan-dns-sec-malware", "action": "block"}],
            "lists": [{"name": "default-paloalto-dns", "action": {"alert": {}}}]});
        let mut none = dns_profile(quiet.clone());
        normalize_sinkholes(&mut none, &mut report);
        assert_eq!(none[0]["dns-security-profiles"][0]["botnet_domains"], quiet);
        assert!(
            report.not_converted.is_empty(),
            "{:?}",
            report.not_converted
        );

        // An address Panorama gave is taken to mean that the profile
        // sinkholes, and a custom one has no SCM value: a line says so.
        let mut custom = dns_profile(json!({"sinkhole": {"ipv4_address": "192.0.2.9"}}));
        normalize_sinkholes(&mut custom, &mut report);
        assert_eq!(
            custom[0]["dns-security-profiles"][0]["botnet_domains"]["sinkhole"],
            wanted
        );
        assert_eq!(
            report.not_converted,
            [
                "dns-security-profiles `AS`: the sinkhole address `192.0.2.9`, because SCM takes \
              only 127.0.0.1 or the Palo Alto Networks sinkhole; the profile uses the Palo Alto \
              Networks sinkhole"
            ]
        );
    }

    /// The PAN-OS antivirus and WildFire analysis profiles `default` are
    /// predefined too: a group's antivirus member takes the place of a
    /// missing WildFire member first, and then names `best-practice`, as
    /// `strict file blocking` does. A name PAN-OS does not ship is kept.
    #[test]
    fn a_predefined_antivirus_or_wildfire_member_names_best_practice() {
        let group = |members: &str| {
            let root = xml::parse(&format!(
                "<config><shared><profile-group><entry name='G'>{members}</entry>\
                 </profile-group></shared></config>"
            ))
            .unwrap();
            let opts = Options {
                shared_folder: "ngfw-shared".to_string(),
                ..Options::default()
            };
            let c = convert(&root, &opts).unwrap();
            let groups = &c
                .files
                .iter()
                .find(|(dir, name, _)| dir == "ngfw-shared" && *name == "profile-groups")
                .expect("the profile groups")
                .2;
            groups[0].clone()
        };
        let av = group(
            "<virus><member>default</member></virus>\
             <file-blocking><member>strict file blocking</member></file-blocking>",
        );
        assert_eq!(av["virus_and_wildfire_analysis"], json!(["best-practice"]));
        assert_eq!(av["file_blocking"], json!(["best-practice"]));
        assert!(av.get("virus").is_none(), "{av:?}");
        // Without a replaced anti-spyware member the group gets no DNS
        // security profile.
        assert!(av.get("dns_security").is_none(), "{av:?}");
        let wildfire = group("<wildfire-analysis><member>default</member></wildfire-analysis>");
        assert_eq!(
            wildfire["virus_and_wildfire_analysis"],
            json!(["best-practice"])
        );
        let own = group(
            "<virus><member>strict</member></virus>\
             <url-filtering><member>strict</member></url-filtering>",
        );
        assert_eq!(own["virus_and_wildfire_analysis"], json!(["strict"]));
        assert_eq!(own["url_filtering"], json!(["strict"]));
    }

    /// A group that names its own DNS security profile keeps it when its
    /// anti-spyware member is replaced by `best-practice`.
    #[test]
    fn a_group_keeps_the_dns_security_profile_it_names_when_its_spyware_is_replaced() {
        let containers = folders(&[("F", None)]);
        let mut own = own_of(&[&[(
            "profile-groups",
            vec![json!({"name": "G", "folder": "F", "spyware": ["strict"],
                        "dns_security": ["Mine"], "url_filtering": ["Kept"]})],
        )]]);
        let mut report = Report::default();
        substitute_predefined_profiles(&containers, &mut own, &mut report);
        let group = &own[0]["profile-groups"][0];
        assert_eq!(group["spyware"], json!(["best-practice"]));
        assert_eq!(group["dns_security"], json!(["Mine"]));
        assert_eq!(group["url_filtering"], json!(["Kept"]));
        assert_eq!(report.not_converted.len(), 1, "{:?}", report.not_converted);
    }
}

/// Item 33: a converted object that the tenant already lists in its folder,
/// defined in a folder above (or a snippet), is not created again.
#[cfg(test)]
mod inherited33 {
    use super::*;
    use crate::diff;
    use crate::import::{self, Consent, Limits, Mode};
    use crate::json::json;
    use crate::scratch::Scratch;
    use crate::sim::{Home, Sim};

    const RULE: &str = "<pre-rulebase><security><rules><entry name='R'><from><member>any\
                        </member></from><to><member>any</member></to><source><member>any\
                        </member></source><destination><member>any</member></destination>\
                        <application><member>any</member></application><service><member>any\
                        </member></service><action>allow</action></entry></rules></security>\
                        </pre-rulebase>";

    /// One device group with the addresses `X` (as the tenant has it in
    /// `All`), `Y` (other content than the tenant's), `P` (an address group
    /// of the tenant has that name), and `Z` (new), a group that names `X`
    /// and `Z`, and the rule `R`, which the tenant also has in `All`.
    fn config(addresses: &[&str], more: &str) -> Element {
        let entries: String = addresses
            .iter()
            .map(|n| {
                format!(
                    "<entry name='{n}'><fqdn>{}.example.com</fqdn></entry>",
                    n.to_lowercase()
                )
            })
            .collect();
        xml::parse(&format!(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG'><address>{entries}</address>{more}</entry></device-group>\
             </entry></devices></config>"
        ))
        .unwrap()
    }

    fn full() -> Element {
        config(
            &["X", "Y", "Z", "P"],
            &format!(
                "<address-group><entry name='G'><static><member>X</member><member>Z</member>\
                 </static></entry></address-group>{RULE}"
            ),
        )
    }

    fn opts(folder: Option<&str>) -> Options {
        Options {
            shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
            device_groups: folder
                .map(|f| vec![("DG".to_string(), f.to_string())])
                .unwrap_or_default(),
            ..Options::default()
        }
    }

    fn tenant(existing: bool) -> Sim {
        let mut folders = vec![("All", ""), ("ngfw-shared", "All")];
        if existing {
            folders.push(("Existing", "ngfw-shared"));
        }
        let sim = Sim::new(&folders);
        let all = || Home::folder("All");
        sim.seed(
            "addresses",
            all(),
            &json!({"name": "X", "fqdn": "x.example.com"}),
        );
        sim.seed(
            "addresses",
            all(),
            &json!({"name": "Y", "fqdn": "other.example.com"}),
        );
        sim.seed(
            "address-groups",
            all(),
            &json!({"name": "P", "static": ["X"]}),
        );
        sim.seed(
            "security-rules",
            all(),
            &json!({"name": "R", "action": "allow", "from": ["any"], "to": ["any"],
                    "source": ["any"], "destination": ["any"], "application": ["any"],
                    "service": ["any"]}),
        );
        sim.know(["X", "Y", "Z", "P", "G"].map(str::to_string));
        sim
    }

    fn written(base: &Scratch, root: &Element, opts: &Options) -> std::path::PathBuf {
        let dir = base.join("converted");
        let c = convert(root, opts).unwrap();
        crate::export::write_built(&dir, &c.manifest, &c.files).unwrap();
        dir
    }

    fn diff_of(sim: &Sim, dir: &std::path::Path) -> (bool, String) {
        diff_in(sim, dir, &[])
    }

    fn diff_in(sim: &Sim, dir: &std::path::Path, only: &[String]) -> (bool, String) {
        let mut out = Vec::new();
        let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
        let same = diff::run_in(
            dir.to_str().unwrap(),
            "tenant:lab",
            only,
            &[],
            &[],
            &mut connect,
            &mut out,
        )
        .unwrap();
        (same, String::from_utf8(out).unwrap())
    }

    fn import_of(sim: &Sim, dir: &std::path::Path, mode: Mode, limits: &Limits) -> String {
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
        let result = import::run_for(
            "lab",
            dir.to_str().unwrap(),
            limits,
            mode,
            &mut connect,
            &mut out,
            &mut notices,
        );
        let out = String::from_utf8(out).unwrap();
        result.unwrap_or_else(|e| panic!("{e:?}\n{out}"));
        out
    }

    fn plain() -> Limits<'static> {
        Limits {
            map_folders: &[],
            collections: &[],
            snippets: &[],
            with_predefined: false,
            override_inherited: false,
            use_inherited: false,
            brief: false,
        }
    }

    #[test]
    fn diff_says_which_converted_objects_a_folder_above_provides() {
        let base = Scratch::new("inherited33-diff");
        let sim = tenant(true);
        let dir = written(&base, &full(), &opts(Some("Existing")));
        let (same, text) = diff_of(&sim, &dir);
        assert!(!same, "{text}");
        assert!(
            text.contains(
                "= Existing/addresses/X: already provided by folder `All` with the same content\n"
            ),
            "{text}"
        );
        assert!(!text.contains("D Existing/addresses/X\n"), "{text}");
        assert!(
            text.contains(
                "~ Existing/addresses/Y: folder `All` has this object with other content, and \
                 creating it here would override it\n"
            ),
            "{text}"
        );
        // The converted side is the left one.
        assert!(text.contains("-fqdn: y.example.com"), "{text}");
        assert!(text.contains("+fqdn: other.example.com"), "{text}");
        assert!(
            text.contains(
                "~ Existing/addresses/P: folder `All` has an object of this name in \
                 address-groups"
            ),
            "{text}"
        );
        assert!(text.contains("D Existing/addresses/Z\n"), "{text}");
        // Since item 47 a pre rule that a folder above holds with the same
        // content, with no rule of the folder above it, is provided too.
        assert!(
            text.contains(
                "= Existing/security-rules/R: already provided by folder `All` with the same \
                 content\n"
            ),
            "{text}"
        );
        assert!(!text.contains("D Existing/security-rules/R"), "{text}");
    }

    #[test]
    fn an_object_a_folder_above_provides_alone_is_no_difference() {
        let base = Scratch::new("inherited33-clean");
        let sim = bare_tenant();
        sim.seed(
            "addresses",
            Home::folder("All"),
            &json!({"name": "X", "fqdn": "x.example.com"}),
        );
        let dir = written(&base, &config(&["X"], ""), &opts(Some("Existing")));
        // The model tenant's folder definition has an empty description the
        // conversion lacks, so the comparison is limited to the folder.
        let (same, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
        assert!(same, "{text}");
        assert!(
            text.ends_with(
                "= Existing/addresses/X: already provided by folder `All` with the same content\n\
                 no differences in what was compared; 1 provided by a folder above\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn a_new_folder_is_compared_with_the_folder_above_it_that_the_tenant_has() {
        let base = Scratch::new("inherited33-new");
        let sim = tenant(false);
        let dir = written(&base, &full(), &opts(None));
        let (_, text) = diff_of(&sim, &dir);
        assert!(
            text.contains(
                "= DG/addresses/X: already provided by folder `All` with the same content\n"
            ),
            "{text}"
        );
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        assert!(!plan.contains("create DG/addresses/X\n"), "{plan}");
        assert!(plan.contains("create DG/addresses/Z\n"), "{plan}");
        // The new folder's group names `X`, which the model tenant resolves
        // in `All`, so every write is taken.
        import_of(&sim, &dir, Mode::Apply(Consent::Yes), &plain());
        assert!(sim.written().iter().all(|w| w.status < 300));
        assert_eq!(sim.objects().iter().filter(|o| o.name() == "X").count(), 1);
    }

    #[test]
    fn an_object_a_snippet_provides_is_named_after_the_snippet() {
        let base = Scratch::new("inherited33-snippet");
        let sim = tenant(true);
        sim.add_snippet("custom");
        sim.attach("ngfw-shared", "custom");
        sim.seed(
            "addresses",
            Home::snippet("custom"),
            &json!({"name": "S", "fqdn": "s.example.com"}),
        );
        let dir = written(&base, &config(&["S"], ""), &opts(Some("Existing")));
        let (_, text) = diff_of(&sim, &dir);
        assert!(
            text.contains(
                "= Existing/addresses/S: already provided by snippet `custom` with the same \
                 content\n"
            ),
            "{text}"
        );
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        assert!(!plan.contains("create Existing/addresses/S\n"), "{plan}");
    }

    #[test]
    fn an_import_creates_nothing_a_folder_above_provides() {
        let base = Scratch::new("inherited33-import");
        let sim = tenant(true);
        let dir = written(&base, &full(), &opts(Some("Existing")));
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        for name in ["X", "Y", "P"] {
            assert!(
                !plan.contains(&format!("create Existing/addresses/{name}\n")),
                "{plan}"
            );
        }
        assert!(plan.contains("create Existing/addresses/Z\n"), "{plan}");
        assert!(
            plan.contains("create Existing/address-groups/G\n"),
            "{plan}"
        );
        // Since item 47 the rule `All` already holds is not created again.
        assert!(
            !plan.contains("create Existing/security-rules/R\n"),
            "{plan}"
        );
        assert!(
            plan.contains(
                "? Existing/security-rules: 1 object(s) (`R`) that a folder above already holds \
                 with the same content"
            ),
            "{plan}"
        );
        assert!(
            plan.contains(
                "? Existing/addresses: 1 object(s) (`X`) that the tenant already has in this \
                 folder, defined in a folder above or in a snippet, with the same content; not \
                 created\n"
            ),
            "{plan}"
        );
        assert!(
            plan.contains(
                "? Existing/addresses: 1 object(s) (`Y`) that the tenant has in this folder \
                 from a folder above or a snippet with other content; creating them here would \
                 override those, so they are not created (--override-inherited creates them, \
                 --use-inherited plans what names them with the tenant's object), and what \
                 names them is held back\n"
            ),
            "{plan}"
        );
        assert!(
            plan.contains("? Existing/addresses: 1 object(s) (`P`) whose name"),
            "{plan}"
        );
        // `G` names `X`, which the tenant lists: no note about a missing
        // reference.
        assert!(!plan.contains("names `X`"), "{plan}");
        import_of(&sim, &dir, Mode::Apply(Consent::Yes), &plain());
        for w in sim.written() {
            let name = w
                .body
                .as_ref()
                .and_then(|b| b["name"].as_str())
                .unwrap_or("");
            assert!(
                !(w.method == crate::http::Method::Post && ["X", "Y", "P"].contains(&name)),
                "{} {}",
                w.url,
                name
            );
            assert!(w.status < 300, "{} {} {}", w.url, name, w.status);
        }
        let objects = sim.objects();
        let copies = objects.iter().filter(|o| o.name() == "X").count();
        assert_eq!(copies, 1);
    }

    #[test]
    fn override_inherited_creates_only_what_differs_from_the_folder_above() {
        let base = Scratch::new("inherited33-override");
        let sim = tenant(true);
        let dir = written(&base, &full(), &opts(Some("Existing")));
        let limits = Limits {
            override_inherited: true,
            use_inherited: false,
            brief: false,
            ..plain()
        };
        let plan = import_of(&sim, &dir, Mode::DryRun, &limits);
        assert!(plan.contains("create Existing/addresses/Y\n"), "{plan}");
        assert!(!plan.contains("create Existing/addresses/X\n"), "{plan}");
        assert!(!plan.contains("create Existing/addresses/P\n"), "{plan}");
        assert!(!plan.contains("(`Y`)"), "{plan}");
    }

    /// sec33: a converted deny rule names `Y` (the tenant's `All` has `Y`
    /// with other content) and `P` (an address group of the tenant). Neither
    /// object is created, while the rule is, so in the tenant the rule
    /// matches the tenant's objects, not the converted ones: what the
    /// Panorama rule denied and the tenant's objects lack is no longer
    /// denied. The plan must say that for the rule, not only for `Y`/`P`.
    #[test]
    fn sec33_a_created_rule_that_uses_the_tenants_other_object_is_named_in_a_note() {
        let base = Scratch::new("sec33-rule-meaning");
        let sim = tenant(true);
        let rule = "<pre-rulebase><security><rules><entry name='deny-db'><from><member>any\
                    </member></from><to><member>any</member></to><source><member>any\
                    </member></source><destination><member>Y</member><member>P</member>\
                    </destination><application><member>any</member></application><service>\
                    <member>any</member></service><action>deny</action></entry></rules>\
                    </security></pre-rulebase>";
        let dir = written(&base, &config(&["Y", "P"], rule), &opts(Some("Existing")));
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        // Fix pass (decision 1): a rule that names such an object is held
        // back with it, where this test first wanted it created.
        assert!(
            !plan.contains("create Existing/security-rules/deny-db\n"),
            "{plan}"
        );
        assert!(
            plan.contains(
                "? Existing/security-rules/deny-db: its `destination` names `P`, which a folder \
                 above holds as an object of address-groups; creating this would make it use \
                 the tenant's object, so this create is not planned either\n"
            ),
            "{plan}"
        );
        assert!(!plan.contains("create Existing/addresses/Y\n"), "{plan}");
        let named = plan
            .lines()
            .filter(|l| l.starts_with("? "))
            .any(|l| l.contains("deny-db"));
        assert!(
            named,
            "the rule deny-db is created and will match the tenant's Y and P, which differ \
             from the converted ones, and no note says so:\n{plan}"
        );
    }

    /// sec33: both sides hold the secret placeholder, so an object with a
    /// secret compares equal whatever the tenant's secret is. A `=` line
    /// then says "with the same content" for two lists that may log in with
    /// other credentials; such an object must not be called the same.
    #[test]
    fn sec33_an_object_with_a_secret_is_never_called_the_same_content() {
        let base = Scratch::new("sec33-secret");
        let sim = tenant(true);
        sim.seed(
            "external-dynamic-lists",
            Home::folder("All"),
            &json!({"name": "E", "type": {"ip": {"url": "https://e.example.com/l",
                    "auth": {"username": "u", "password": "tenant-secret"}}}}),
        );
        let edl = "<external-list><entry name='E'><type><ip><url>https://e.example.com/l\
                   </url><auth><username>u</username><password>-AQ==converted</password>\
                   </auth></ip></type></entry></external-list>";
        let dir = written(&base, &config(&["Z"], edl), &opts(Some("Existing")));
        let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
        assert!(
            text.contains("Existing/external-dynamic-lists/E"),
            "the list is not compared at all:\n{text}"
        );
        assert!(
            !text.contains("= Existing/external-dynamic-lists/E"),
            "an object whose secret neither side shows is called the same content:\n{text}"
        );
    }

    /// sec33: the provider search reads both listings of the place for every
    /// object only the converted side holds, and a snapshot directory reads
    /// its file from disk each time, so a converted folder of a few thousand
    /// objects costs a few thousand parses of that file.
    #[test]
    fn sec33_a_large_converted_folder_is_compared_in_a_few_seconds() {
        let base = Scratch::new("sec33-scale");
        let sim = tenant(true);
        let names: Vec<String> = (0..3000).map(|i| format!("n{i}")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let dir = written(&base, &config(&refs, ""), &opts(Some("Existing")));
        let started = std::time::Instant::now();
        let _ = diff_in(&sim, &dir, &["Existing".to_string()]);
        let took = started.elapsed();
        assert!(
            took < std::time::Duration::from_secs(20),
            "diff of 3,000 converted objects took {took:?}"
        );
    }

    /// A model tenant with the folders `All`, `ngfw-shared`, and `Existing`
    /// and nothing else (mutation review of item 33).
    fn bare_tenant() -> Sim {
        Sim::new(&[
            ("All", ""),
            ("ngfw-shared", "All"),
            ("Existing", "ngfw-shared"),
        ])
    }

    /// Mutation review: `override_loc` and `override_type` are no part of
    /// what a write sends, so a provider that carries them has the same
    /// content.
    #[test]
    fn mut33_a_provider_with_override_keys_has_the_same_content() {
        let base = Scratch::new("mut33-override-keys");
        let sim = bare_tenant();
        sim.seed(
            "addresses",
            Home::folder("All"),
            &json!({"name": "X", "fqdn": "x.example.com",
                    "override_loc": "predefined-snippet", "override_type": "snippet"}),
        );
        let dir = written(&base, &config(&["X"], ""), &opts(Some("Existing")));
        let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
        assert!(
            text.contains(
                "= Existing/addresses/X: already provided by folder `All` with the same content\n"
            ),
            "{text}"
        );
    }

    /// Mutation review: an address group of the tenant that the folder
    /// itself defines is no object a folder above provides; the comparison
    /// shows the address as it did before item 33.
    #[test]
    fn mut33_a_partner_defined_in_the_folder_itself_is_no_provider() {
        let base = Scratch::new("mut33-partner-here");
        let sim = bare_tenant();
        sim.seed(
            "address-groups",
            Home::folder("Existing"),
            &json!({"name": "P", "static": ["p.example.com"]}),
        );
        let dir = written(&base, &config(&["P"], ""), &opts(Some("Existing")));
        let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
        assert!(!text.contains("~ Existing/addresses/P"), "{text}");
        assert!(text.contains("D Existing/addresses/P\n"), "{text}");
    }

    /// Mutation review: a device group that defines an object `shared` also
    /// defines overrides it on purpose, so it is created although the tenant
    /// lists an object of that name from `All`.
    #[test]
    fn mut33_an_object_the_device_group_overrides_on_purpose_is_created() {
        let base = Scratch::new("mut33-own-override");
        let sim = tenant(true);
        let root = xml::parse(
            "<config><shared><address><entry name='X'><fqdn>x.example.com</fqdn></entry>\
             </address></shared><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG'><address><entry name='X'><fqdn>dg.example.com</fqdn></entry>\
             </address></entry></device-group></entry></devices></config>",
        )
        .unwrap();
        let dir = written(&base, &root, &opts(Some("Existing")));
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        assert!(plan.contains("create Existing/addresses/X\n"), "{plan}");
        assert!(!plan.contains("(`X`)"), "{plan}");
    }

    /// Mutation review: with the tenant on the left the unified diff of a
    /// `~` line runs from the tenant's object to the converted one.
    #[test]
    fn mut33_the_other_diff_direction_shows_the_tenant_first() {
        let base = Scratch::new("mut33-direction");
        let sim = tenant(true);
        let dir = written(&base, &config(&["Y"], ""), &opts(Some("Existing")));
        let mut out = Vec::new();
        let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
        diff::run_in(
            "tenant:lab",
            dir.to_str().unwrap(),
            &["Existing".to_string()],
            &[],
            &[],
            &mut connect,
            &mut out,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("~ Existing/addresses/Y: folder `All` has this object"),
            "{text}"
        );
        assert!(text.contains("-fqdn: other.example.com"), "{text}");
        assert!(text.contains("+fqdn: y.example.com"), "{text}");
    }

    /// Mutation review: the copy a lower folder lists of a provided object
    /// gets no note of its own.
    #[test]
    fn mut33_a_copy_in_a_lower_folder_gets_no_note() {
        let base = Scratch::new("mut33-copy-note");
        let sim = tenant(true);
        let root = xml::parse(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG'><address><entry name='X'><fqdn>x.example.com</fqdn></entry>\
             </address></entry><entry name='DG-C'/></device-group></entry></devices>\
             <readonly><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG'/><entry name='DG-C'><parent-dg>DG</parent-dg></entry>\
             </device-group></entry></devices></readonly></config>",
        )
        .unwrap();
        let dir = written(&base, &root, &opts(Some("Existing")));
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        assert!(
            plan.contains("? Existing/addresses: 1 object(s) (`X`) that the tenant already"),
            "{plan}"
        );
        assert!(!plan.contains("? DG-C/addresses:"), "{plan}");
    }

    /// Mutation review: a note names three objects and counts the rest.
    #[test]
    fn mut33_a_note_names_three_objects_and_counts_the_rest() {
        let base = Scratch::new("mut33-note-names");
        let sim = bare_tenant();
        for n in ["A1", "A2", "A3", "A4"] {
            let fqdn = format!("{}.example.com", n.to_lowercase());
            sim.seed(
                "addresses",
                Home::folder("All"),
                &json!({"name": n, "fqdn": fqdn}),
            );
        }
        let dir = written(
            &base,
            &config(&["A1", "A2", "A3", "A4"], ""),
            &opts(Some("Existing")),
        );
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        assert!(
            plan.contains("? Existing/addresses: 4 object(s) (`A1`, `A2`, `A3`, and 1 more) that"),
            "{plan}"
        );
    }

    fn groups(list: &[(&str, &[&str])]) -> String {
        let entries: String = list
            .iter()
            .map(|(name, members)| {
                let members: String = members
                    .iter()
                    .map(|m| format!("<member>{m}</member>"))
                    .collect();
                format!("<entry name='{name}'><static>{members}</static></entry>")
            })
            .collect();
        format!("<address-group>{entries}</address-group>")
    }

    /// Fix pass (decision 1): what names an object a folder above holds
    /// with other content, or in the partner collection, is held back with
    /// it, and so is what names that write. `--override-inherited` creates
    /// the object of other content and its referrers, not the partner clash.
    #[test]
    fn what_names_an_object_a_folder_above_holds_otherwise_is_held_back() {
        let base = Scratch::new("inherited33-held");
        let sim = tenant(true);
        let more = groups(&[
            ("G1", &["Y"]),
            ("G2", &["G1"]),
            ("G3", &["P"]),
            ("G4", &["Z"]),
        ]);
        let dir = written(
            &base,
            &config(&["Y", "P", "Z"], &more),
            &opts(Some("Existing")),
        );
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        for name in ["G1", "G2", "G3"] {
            assert!(
                !plan.contains(&format!("create Existing/address-groups/{name}\n")),
                "{plan}"
            );
        }
        assert!(
            plan.contains("create Existing/address-groups/G4\n"),
            "{plan}"
        );
        for line in [
            "? Existing/address-groups/G1: its `static` names `Y`, which a folder above holds \
             with other content; creating this would make it use the tenant's object, so this \
             create is not planned either\n",
            "? Existing/address-groups/G3: its `static` names `P`, which a folder above holds \
             as an object of address-groups; creating this would make it use the tenant's \
             object, so this create is not planned either\n",
        ] {
            assert!(plan.contains(line), "missing {line:?} in\n{plan}");
        }
        assert!(
            plan.lines().any(|l| l.starts_with(
                "? Existing/address-groups/G2: its `static` \
                names `G1`, which this plan does not create"
            )),
            "{plan}"
        );
        let limits = Limits {
            override_inherited: true,
            use_inherited: false,
            brief: false,
            ..plain()
        };
        let plan = import_of(&sim, &dir, Mode::DryRun, &limits);
        for name in ["G1", "G2"] {
            assert!(
                plan.contains(&format!("create Existing/address-groups/{name}\n")),
                "{plan}"
            );
        }
        assert!(plan.contains("create Existing/addresses/Y\n"), "{plan}");
        assert!(
            !plan.contains("create Existing/address-groups/G3\n"),
            "{plan}"
        );
        // `diff` lists what names the object before an import.
        let (_, text) = diff_of(&sim, &dir);
        assert!(
            text.contains(
                "  named by `Existing/address-groups/G1`, which an import holds back too unless \
                 --use-inherited is given\n"
            ),
            "{text}"
        );
    }

    /// Item 42: a settings object the tenant already lists in the folder,
    /// defined in a folder above or in a snippet, is provided like a named
    /// object.
    mod settings42 {
        use super::*;

        /// One device group whose template gives a login banner setting.
        fn banner(message: &str) -> Element {
            xml::parse(&format!(
                "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'><reference-templates><member>T</member>\
                 </reference-templates></entry></device-group><template><entry name='T'>\
                 <config><devices><entry name='localhost.localdomain'><deviceconfig><system>\
                 <motd-and-banner><motd-enable>yes</motd-enable><message>{message}</message>\
                 </motd-and-banner></system></deviceconfig></entry></devices></config>\
                 </entry></template></entry></devices></config>"
            ))
            .unwrap()
        }

        fn seed(sim: &Sim, folder: &str, message: &str) {
            sim.seed(
                "motd-banner-settings",
                Home::folder(folder),
                &json!({"motd_and_banner": {"message": message, "motd_enable": true}}),
            );
        }

        fn posts(sim: &Sim) -> usize {
            let written = sim.written();
            written
                .iter()
                .filter(|w| format!("{w:?}").contains("motd-banner-settings"))
                .count()
        }

        #[test]
        fn a_settings_object_a_folder_above_provides_is_not_created() {
            let base = Scratch::new("settings42-same");
            let sim = bare_tenant();
            seed(&sim, "ngfw-shared", "hello");
            let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
            let (_, text) = diff_of(&sim, &dir);
            assert!(
                text.contains(
                    "= Existing/motd-banner-settings/settings: already provided by folder \
                     `ngfw-shared` with the same content\n"
                ),
                "{text}"
            );
            assert!(!text.contains("D Existing/motd-banner-settings"), "{text}");
            let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
            assert!(
                !plan.contains("create Existing/motd-banner-settings"),
                "{plan}"
            );
            import_of(&sim, &dir, Mode::Apply(Consent::Yes), &plain());
            assert_eq!(posts(&sim), 0);
        }

        #[test]
        fn a_settings_object_of_other_content_is_created_only_with_the_override_flag() {
            let base = Scratch::new("settings42-other");
            let sim = bare_tenant();
            seed(&sim, "ngfw-shared", "other");
            let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
            let (same, text) = diff_of(&sim, &dir);
            assert!(!same, "{text}");
            assert!(
                text.contains(
                    "~ Existing/motd-banner-settings/settings: folder `ngfw-shared` has this \
                     object with other content"
                ),
                "{text}"
            );
            assert!(text.contains("-  message: hello"), "{text}");
            assert!(text.contains("+  message: other"), "{text}");
            let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
            assert!(
                !plan.contains("create Existing/motd-banner-settings"),
                "{plan}"
            );
            assert!(plan.contains("Existing/motd-banner-settings"), "{plan}");
            let used = Limits {
                use_inherited: true,
                brief: false,
                ..plain()
            };
            let plan = import_of(&sim, &dir, Mode::DryRun, &used);
            assert!(
                !plan.contains("create Existing/motd-banner-settings"),
                "{plan}"
            );
            let over = Limits {
                override_inherited: true,
                ..plain()
            };
            let plan = import_of(&sim, &dir, Mode::DryRun, &over);
            assert!(
                plan.contains("create Existing/motd-banner-settings"),
                "{plan}"
            );
            import_of(&sim, &dir, Mode::Apply(Consent::Yes), &over);
            assert_eq!(posts(&sim), 1);
        }

        /// Two folders above give a settings object and only one has the
        /// converted content: which one is in effect was never seen, so the
        /// converted object is not called the same.
        #[test]
        fn two_settings_objects_above_of_which_one_differs_are_other_content() {
            let base = Scratch::new("settings42-two");
            let sim = bare_tenant();
            seed(&sim, "All", "hello");
            seed(&sim, "ngfw-shared", "other");
            let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
            let (_, text) = diff_of(&sim, &dir);
            assert!(!text.contains("= Existing/motd-banner-settings"), "{text}");
            assert!(
                text.contains("~ Existing/motd-banner-settings/settings"),
                "{text}"
            );
            assert!(text.contains("+  message: other"), "{text}");
            let sim = bare_tenant();
            seed(&sim, "All", "other");
            seed(&sim, "ngfw-shared", "hello");
            let (_, text) = diff_of(&sim, &dir);
            assert!(!text.contains("= Existing/motd-banner-settings"), "{text}");
            assert!(text.contains("+  message: other"), "{text}");
        }

        #[test]
        fn a_folder_without_a_settings_object_above_still_gets_the_create() {
            let base = Scratch::new("settings42-none");
            let sim = bare_tenant();
            let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
            let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
            assert!(
                plan.contains("create Existing/motd-banner-settings"),
                "{plan}"
            );
        }
    }

    mod rev42_bugs {
        use super::*;

        fn banner_in(groups: &str, message: &str) -> Element {
            xml::parse(&format!(
                "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 {groups}</device-group><template><entry name='T'>\
                 <config><devices><entry name='localhost.localdomain'><deviceconfig><system>\
                 <motd-and-banner><motd-enable>yes</motd-enable><message>{message}</message>\
                 </motd-and-banner></system></deviceconfig></entry></devices></config>\
                 </entry></template></entry></devices></config>"
            ))
            .unwrap()
        }

        fn banner(message: &str) -> Element {
            banner_in(
                "<entry name='DG'><reference-templates><member>T</member>\
                 </reference-templates></entry>",
                message,
            )
        }

        fn seed(sim: &Sim, home: Home, message: &str) {
            sim.seed(
                "motd-banner-settings",
                home,
                &json!({"motd_and_banner": {"message": message, "motd_enable": true}}),
            );
        }

        /// Two folders above give the same settings object as the converted
        /// one. The `=` line accounts for both, so the comparison is clean,
        /// as it is for a named object a folder above provides alone.
        #[test]
        fn rev42_bug_two_equal_settings_objects_above_are_no_difference() {
            let base = Scratch::new("rev42-bug-two-equal");
            let sim = bare_tenant();
            seed(&sim, Home::folder("All"), "hello");
            seed(&sim, Home::folder("ngfw-shared"), "hello");
            let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
            let (same, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
            assert!(
                text.contains("= Existing/motd-banner-settings/settings: already provided"),
                "{text}"
            );
            assert!(
                !text.contains("? Existing/motd-banner-settings"),
                "a provider is counted again as an object only the tenant holds:\n{text}"
            );
            assert!(same, "{text}");
        }

        /// A settings collection that scmuggler never writes: the note must
        /// not say that `--override-inherited` creates the object, because
        /// with that flag the plan only says that it is never written.
        #[test]
        fn rev42_bug_a_never_written_settings_object_is_not_promised_a_create() {
            let base = Scratch::new("rev42-bug-never-written");
            let sim = bare_tenant();
            sim.seed(
                "ssl-decryption-settings",
                Home::folder("ngfw-shared"),
                &json!({"ssl_decrypt": {"root_ca_exclude_list": ["CA-Y"]}}),
            );
            let root = xml::parse(
                "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'><ssl-decrypt><root-ca-exclude-list><member>CA-X</member>\
                 </root-ca-exclude-list></ssl-decrypt></entry></device-group>\
                 </entry></devices></config>",
            )
            .unwrap();
            let dir = written(&base, &root, &opts(Some("Existing")));
            let over = Limits {
                override_inherited: true,
                ..plain()
            };
            let with_flag = import_of(&sim, &dir, Mode::DryRun, &over);
            assert!(
                !with_flag.contains("create Existing/ssl-decryption-settings"),
                "{with_flag}"
            );
            assert!(
                with_flag.contains("scmuggler never writes ssl-decryption-settings"),
                "{with_flag}"
            );
            let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
            let line = plan
                .lines()
                .find(|l| l.starts_with("? Existing/ssl-decryption-settings"))
                .unwrap_or_else(|| panic!("no note:\n{plan}"));
            assert!(
                !line.contains("--override-inherited creates"),
                "the note promises a create that the flag never plans:\n{line}"
            );
        }

        /// Two equal providers, a folder's first and a predefined snippet's
        /// second: the content of the snippet's can change with content
        /// updates, and the note and the `=` line must say so whichever is
        /// listed first.
        #[test]
        fn rev42_bug_a_predefined_provider_listed_second_is_still_marked() {
            let base = Scratch::new("rev42-bug-locked-second");
            let sim = bare_tenant();
            sim.add_predefined_snippet("default");
            sim.attach("ngfw-shared", "default");
            seed(&sim, Home::folder("All"), "hello");
            seed(&sim, Home::snippet("default"), "hello");
            let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
            let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
            let line = plan
                .lines()
                .find(|l| l.starts_with("? Existing/motd-banner-settings:"))
                .unwrap_or_else(|| panic!("no note:\n{plan}"));
            assert!(
                line.contains("(predefined; it can change with content updates)"),
                "{line}"
            );
        }
    }

    mod rev42_sec {
        use super::*;

        fn banner(message: &str) -> Element {
            xml::parse(&format!(
                "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'><reference-templates><member>T</member>\
                 </reference-templates></entry></device-group><template><entry name='T'>\
                 <config><devices><entry name='localhost.localdomain'><deviceconfig><system>\
                 <motd-and-banner><motd-enable>yes</motd-enable><message>{message}</message>\
                 </motd-and-banner></system></deviceconfig></entry></devices></config>\
                 </entry></template></entry></devices></config>"
            ))
            .unwrap()
        }

        fn seed(sim: &Sim, home: Home, message: &str) {
            sim.seed(
                "motd-banner-settings",
                home,
                &json!({"motd_and_banner": {"message": message, "motd_enable": true}}),
            );
        }

        /// Nothing names a settings object, so no write of the plan carries
        /// the per-write note of `--use-inherited` that shows the tenant's
        /// content. The plan of a `~` settings object must itself say where
        /// the tenant's object comes from and what differs: before item 42
        /// the converted settings were created, and now the folder keeps
        /// the tenant's (another DNS or NTP server, another banner) and the
        /// plan that is confirmed shows neither the provider nor a value.
        #[test]
        fn rev42_sec_the_plan_shows_the_inherited_settings_that_stay_in_effect() {
            let base = Scratch::new("rev42-sec-plan-diff");
            let sim = bare_tenant();
            seed(&sim, Home::folder("ngfw-shared"), "other");
            let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
            for limits in [
                plain(),
                Limits {
                    use_inherited: true,
                    brief: false,
                    ..plain()
                },
            ] {
                let plan = import_of(&sim, &dir, Mode::DryRun, &limits);
                assert!(
                    !plan.contains("create Existing/motd-banner-settings"),
                    "{plan}"
                );
                assert!(
                    plan.lines()
                        .any(|l| l.contains("motd-banner-settings") && l.contains("`ngfw-shared`")),
                    "the plan does not say which folder or snippet the settings come from\n{plan}"
                );
                assert!(
                    plan.contains("message: other"),
                    "the plan does not show the settings that stay in effect\n{plan}"
                );
            }
        }

        /// Two settings objects are listed from above with the converted
        /// content, one from a folder and one from a predefined snippet.
        /// Which is in effect was never seen, and the predefined one can
        /// change with content updates, so the `=` line and the plan note
        /// must say so whichever of the two the listing gives first.
        #[test]
        fn rev42_sec_a_predefined_snippet_among_the_same_settings_is_said() {
            for (n, snippet_at, folder_at) in [(0, "ngfw-shared", "All"), (1, "All", "ngfw-shared")]
            {
                let base = Scratch::new(&format!("rev42-sec-locked-{n}"));
                let sim = bare_tenant();
                sim.add_predefined_snippet("pre");
                sim.attach(snippet_at, "pre");
                seed(&sim, Home::snippet("pre"), "hello");
                seed(&sim, Home::folder(folder_at), "hello");
                let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
                let (_, text) = diff_of(&sim, &dir);
                let line = text
                    .lines()
                    .find(|l| l.starts_with("= Existing/motd-banner-settings/settings"))
                    .unwrap_or_else(|| panic!("case {n}: no = line\n{text}"));
                assert!(
                    line.contains("content updates"),
                    "case {n}: the = line hides the predefined snippet\n{text}"
                );
                let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
                assert!(
                    !plan.contains("create Existing/motd-banner-settings"),
                    "case {n}\n{plan}"
                );
                assert!(
                    plan.contains("content updates"),
                    "case {n}: the plan hides the predefined snippet\n{plan}"
                );
            }
        }

        /// The same with other content in both: the line and the note name
        /// only the first provider that differs, so a predefined snippet
        /// behind a folder's object is not mentioned.
        #[test]
        fn rev42_sec_a_predefined_snippet_among_the_other_settings_is_said() {
            for (n, snippet_at, folder_at) in [(0, "ngfw-shared", "All"), (1, "All", "ngfw-shared")]
            {
                let base = Scratch::new(&format!("rev42-sec-locked-other-{n}"));
                let sim = bare_tenant();
                sim.add_predefined_snippet("pre");
                sim.attach(snippet_at, "pre");
                seed(&sim, Home::snippet("pre"), "shipped");
                seed(&sim, Home::folder(folder_at), "other");
                let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
                let (_, text) = diff_of(&sim, &dir);
                assert!(
                    text.contains("~ Existing/motd-banner-settings/settings"),
                    "case {n}\n{text}"
                );
                assert!(
                    text.contains("content updates"),
                    "case {n}: the ~ line hides the predefined snippet\n{text}"
                );
                let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
                assert!(
                    plan.contains("content updates"),
                    "case {n}: the plan hides the predefined snippet\n{plan}"
                );
            }
        }
    }

    /// Mutation review of item 42 (settings objects a folder above or a
    /// snippet provides).
    mod rev42_mut {
        use super::*;

        /// One device group whose template gives `system` settings.
        fn system(inner: &str) -> Element {
            xml::parse(&format!(
                "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'><reference-templates><member>T</member>\
                 </reference-templates></entry></device-group><template><entry name='T'>\
                 <config><devices><entry name='localhost.localdomain'><deviceconfig><system>\
                 {inner}</system></deviceconfig></entry></devices></config>\
                 </entry></template></entry></devices></config>"
            ))
            .unwrap()
        }

        fn banner(message: &str) -> Element {
            system(&format!(
                "<motd-and-banner><motd-enable>yes</motd-enable><message>{message}</message>\
                 </motd-and-banner>"
            ))
        }

        fn update_server() -> Element {
            system("<update-server>updates.example.com</update-server>")
        }

        fn seed_banner(sim: &Sim, home: Home, message: &str) {
            sim.seed(
                "motd-banner-settings",
                home,
                &json!({"motd_and_banner": {"message": message, "motd_enable": true}}),
            );
        }

        /// Service settings as the converted config has them, with a proxy
        /// password when `secret` is set.
        fn seed_services(sim: &Sim, folder: &str, secret: bool) {
            let mut services = json!({"update_server": "updates.example.com"});
            if secret {
                services.as_object_mut().unwrap().insert(
                    "secure_proxy_password".to_string(),
                    json!("example-secret-value"),
                );
            }
            sim.seed(
                "service-settings",
                Home::folder(folder),
                &json!({"services": (services)}),
            );
        }

        /// Neither a `=` nor a `~` line, and the create stays planned.
        fn assert_not_provided(sim: &Sim, dir: &std::path::Path) {
            let (_, text) = diff_of(sim, dir);
            assert!(!text.contains("= Existing/service-settings"), "{text}");
            assert!(!text.contains("~ Existing/service-settings"), "{text}");
            assert!(!text.contains("example-secret-value"), "{text}");
            let plan = import_of(sim, dir, Mode::DryRun, &plain());
            assert!(plan.contains("create Existing/service-settings"), "{plan}");
        }

        /// The control of the three secret tests: without a secret the
        /// settings object above provides the converted one.
        #[test]
        fn rev42_mut_service_settings_without_a_secret_above_are_provided() {
            let base = Scratch::new("rev42-mut-services-plain");
            let sim = bare_tenant();
            seed_services(&sim, "ngfw-shared", false);
            let dir = written(&base, &update_server(), &opts(Some("Existing")));
            let (_, text) = diff_of(&sim, &dir);
            assert!(
                text.contains(
                    "= Existing/service-settings/settings: already provided by folder \
                     `ngfw-shared` with the same content\n"
                ),
                "{text}"
            );
            let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
            assert!(!plan.contains("create Existing/service-settings"), "{plan}");
        }

        /// A settings object above that holds a secret provides nothing: a
        /// snapshot cannot say what its content is.
        #[test]
        fn rev42_mut_a_settings_object_above_with_a_secret_provides_nothing() {
            let base = Scratch::new("rev42-mut-services-secret");
            let sim = bare_tenant();
            seed_services(&sim, "ngfw-shared", true);
            let dir = written(&base, &update_server(), &opts(Some("Existing")));
            assert_not_provided(&sim, &dir);
        }

        /// Of two settings objects above, a secret in either one is enough.
        #[test]
        fn rev42_mut_a_secret_in_any_of_two_settings_objects_above_provides_nothing() {
            let base = Scratch::new("rev42-mut-services-two");
            let dir = written(&base, &update_server(), &opts(Some("Existing")));
            let sim = bare_tenant();
            seed_services(&sim, "All", false);
            seed_services(&sim, "ngfw-shared", true);
            assert_not_provided(&sim, &dir);
            let sim = bare_tenant();
            seed_services(&sim, "All", true);
            seed_services(&sim, "ngfw-shared", false);
            assert_not_provided(&sim, &dir);
        }

        /// When more than one settings object above differs, the first of
        /// the listing is the one shown.
        #[test]
        fn rev42_mut_the_first_of_two_differing_settings_objects_is_shown() {
            let base = Scratch::new("rev42-mut-first-differing");
            let sim = bare_tenant();
            seed_banner(&sim, Home::folder("All"), "one");
            seed_banner(&sim, Home::folder("ngfw-shared"), "two");
            let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
            let (_, text) = diff_of(&sim, &dir);
            assert!(
                text.contains(
                    "~ Existing/motd-banner-settings/settings: folder `All` has this object \
                     with other content"
                ),
                "{text}"
            );
            assert!(text.contains("+  message: one"), "{text}");
            assert!(!text.contains("message: two"), "{text}");
        }

        /// Every settings object above is compared, not the first two: the
        /// third one is the only one that differs here.
        #[test]
        fn rev42_mut_a_third_settings_object_above_that_differs_is_other_content() {
            let base = Scratch::new("rev42-mut-third");
            let sim = bare_tenant();
            sim.add_snippet("extra");
            sim.attach("ngfw-shared", "extra");
            seed_banner(&sim, Home::folder("All"), "hello");
            seed_banner(&sim, Home::folder("ngfw-shared"), "hello");
            seed_banner(&sim, Home::snippet("extra"), "other");
            let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
            let (same, text) = diff_of(&sim, &dir);
            assert!(!same, "{text}");
            assert!(!text.contains("= Existing/motd-banner-settings"), "{text}");
            assert!(
                text.contains(
                    "~ Existing/motd-banner-settings/settings: snippet `extra` has this \
                     object with other content"
                ),
                "{text}"
            );
            assert!(text.contains("+  message: other"), "{text}");
        }

        /// Only a settings object is compared with every object above. A
        /// named object keeps the rule of item 33: the first object of its
        /// name in the listing decides.
        #[test]
        fn rev42_mut_a_named_object_is_still_compared_with_the_first_one_above() {
            let base = Scratch::new("rev42-mut-named");
            let sim = bare_tenant();
            sim.seed(
                "addresses",
                Home::folder("All"),
                &json!({"name": "X", "fqdn": "x.example.com"}),
            );
            sim.seed(
                "addresses",
                Home::folder("ngfw-shared"),
                &json!({"name": "X", "fqdn": "other.example.com"}),
            );
            let dir = written(&base, &config(&["X"], ""), &opts(Some("Existing")));
            let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
            assert!(
                text.contains(
                    "= Existing/addresses/X: already provided by folder `All` with the same \
                     content\n"
                ),
                "{text}"
            );
            assert!(!text.contains("~ Existing/addresses/X"), "{text}");
        }
    }

    /// Item 45: what an import of a converted snapshot reads of the tenant.
    mod narrow45 {
        use super::*;

        /// A tenant with a folder below the converted one, a snippet
        /// attached above it, and the converted rule `R` in that snippet.
        fn tenant() -> Sim {
            let sim = Sim::new(&[
                ("All", ""),
                ("ngfw-shared", "All"),
                ("Existing", "ngfw-shared"),
                ("Below", "Existing"),
            ]);
            sim.add_snippet("shared-rules");
            sim.attach("ngfw-shared", "shared-rules");
            sim.seed(
                "security-rules",
                Home::snippet("shared-rules"),
                &json!({"name": "R", "action": "allow", "from": ["any"], "to": ["any"],
                        "source": ["any"], "destination": ["any"], "application": ["any"],
                        "service": ["any"]}),
            );
            sim.seed(
                "addresses",
                Home::folder("Below"),
                &json!({"name": "X", "fqdn": "below.example.com"}),
            );
            sim.know(["X", "Y", "Z", "P", "G"].map(str::to_string));
            sim
        }

        fn query(url: &str, key: &str) -> Option<String> {
            let (_, query) = url.split_once('?')?;
            let value = query
                .split('&')
                .find_map(|p| p.strip_prefix(&format!("{key}=")))?;
            Some(value.replace("%20", " "))
        }

        #[test]
        fn a_converted_import_reads_its_folders_the_rules_of_snippets_and_the_setup_api() {
            let base = Scratch::new("narrow45");
            let sim = tenant();
            let dir = written(&base, &full(), &opts(Some("Existing")));
            let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
            let asked = sim.asked();
            // The folder below the converted one is not read.
            let folders: BTreeSet<String> =
                asked.iter().filter_map(|u| query(u, "folder")).collect();
            assert!(folders.contains("Existing"), "{folders:?}");
            assert!(!folders.contains("Below"), "{folders:?}");
            // Of a snippet only the rule collections are read.
            let of_snippets: Vec<&String> = asked
                .iter()
                .filter(|u| query(u, "snippet").is_some())
                .collect();
            assert!(!of_snippets.is_empty());
            for url in &of_snippets {
                assert!(url.contains("-rules") || url.contains("_rules"), "{url}");
            }
            assert!(
                of_snippets.len() <= 10,
                "{} snippet listings",
                of_snippets.len()
            );
            // No tenant-level API but setup (and the subscription).
            for url in &asked {
                let tenant_level = !url.contains("/config/");
                assert!(
                    !tenant_level || url.contains("/subscription/"),
                    "a tenant-level API the snapshot does not hold was read: {url}"
                );
            }
            // The snippet's rule is still found, so `R` is not created.
            assert!(!plan.contains("create Existing/security-rules/R"), "{plan}");
            assert!(plan.contains("create Existing/addresses/Z"), "{plan}");
        }
    }

    /// Mutation review of item 45.
    mod rev45_mut {
        use super::*;
        use crate::client::{self, Rulebase};

        /// `diff::rule_provider` looks for a converted rule in the snippet
        /// rules of every rulebase, so a converted import reads the rules
        /// of a snippet for each of the ten rulebase paths, once each, and
        /// not the security rules alone.
        #[test]
        fn rev45_mut_a_converted_import_reads_the_snippet_rules_of_every_rulebase() {
            let base = Scratch::new("rev45-mut-rulebases");
            let sim = Sim::new(&[
                ("All", ""),
                ("ngfw-shared", "All"),
                ("Existing", "ngfw-shared"),
            ]);
            sim.add_snippet("shared-rules");
            sim.attach("ngfw-shared", "shared-rules");
            sim.know(["X", "Y", "Z", "P", "G"].map(str::to_string));
            let dir = written(&base, &full(), &opts(Some("Existing")));
            import_of(&sim, &dir, Mode::DryRun, &plain());
            let of_snippet: Vec<String> = sim
                .asked()
                .into_iter()
                .filter(|url| url.contains("snippet=shared-rules"))
                .collect();
            let rulebases: Vec<&client::Collection> = client::default_collections()
                .filter(|c| c.rulebase() == Some(Rulebase::Pre))
                .collect();
            assert_eq!(rulebases.len(), 10);
            for c in &rulebases {
                let path = format!("/config/{}?", c.path.trim_start_matches("/config/"));
                let asked = of_snippet.iter().filter(|url| url.contains(&path)).count();
                assert_eq!(asked, 1, "{}: {of_snippet:#?}", c.name);
            }
            assert_eq!(of_snippet.len(), 10, "{of_snippet:#?}");
        }
    }

    /// Item 47: a converted pre rule that a folder above already holds in
    /// the tenant is provided, as one a snippet holds is.
    mod above47 {
        use super::*;

        fn rule(name: &str, action: &str) -> Value {
            json!({"name": name, "action": action, "from": ["any"], "to": ["any"],
                   "source": ["any"], "destination": ["any"], "application": ["any"],
                   "service": ["any"]})
        }

        /// `All` holds the given pre rules, in that order.
        fn tenant(rules: &[(&str, &str)]) -> Sim {
            let sim = bare_tenant();
            for (name, action) in rules {
                sim.seed("security-rules", Home::folder("All"), &rule(name, action));
            }
            sim
        }

        fn converted(base: &Scratch, rules: &[(&str, &str)]) -> std::path::PathBuf {
            written(
                base,
                &config(&[], &rules_xml(rules)),
                &opts(Some("Existing")),
            )
        }

        fn diff_text(sim: &Sim, dir: &std::path::Path) -> String {
            diff_in(sim, dir, &["Existing".to_string()]).1
        }

        fn plan(sim: &Sim, dir: &std::path::Path) -> String {
            import_of(sim, dir, Mode::DryRun, &plain())
        }

        #[test]
        fn a_rule_a_folder_above_holds_is_provided_and_not_created() {
            let base = Scratch::new("above47-same");
            let sim = tenant(&[("S", "allow"), ("T", "allow")]);
            let dir = converted(&base, &[("S", "allow"), ("T", "deny"), ("N", "allow")]);
            let text = diff_text(&sim, &dir);
            assert!(
                text.contains(
                    "= Existing/security-rules/S: already provided by folder `All` with the same \
                     content\n"
                ),
                "{text}"
            );
            assert!(
                text.contains(
                    "~ Existing/security-rules/T: folder `All` has a rule of this name with other \
                     content, which the tenant evaluates above this folder's own rules"
                ),
                "{text}"
            );
            assert!(text.contains("-action: deny"), "{text}");
            assert!(text.contains("D Existing/security-rules/N"), "{text}");
            assert!(!text.contains("D Existing/security-rules/S"), "{text}");
            assert!(!text.contains("D Existing/security-rules/T"), "{text}");

            let dry = plan(&sim, &dir);
            assert!(dry.contains("create Existing/security-rules/N"), "{dry}");
            assert!(!dry.contains("create Existing/security-rules/S"), "{dry}");
            assert!(!dry.contains("create Existing/security-rules/T"), "{dry}");
            assert!(
                dry.contains(
                    "? Existing/security-rules: 1 object(s) (`S`) that a folder above already \
                     holds with the same content, above this folder's own rules and in the same \
                     order, so the tenant already evaluates them there; not created\n"
                ),
                "{dry}"
            );
            assert!(
                dry.contains(
                    "? Existing/security-rules: the rule `T`, which folder `All` holds with other \
                     content; the tenant evaluates that rule above this folder's own rules, and \
                     the converted rule is not created, so its policy is not in the tenant \
                     (--override-inherited creates it in this folder, below that rule, which \
                     still matches first;"
                ),
                "{dry}"
            );
            assert!(dry.contains("-action: deny"), "{dry}");
            assert!(dry.contains("+action: allow"), "{dry}");
            let overriding = Limits {
                override_inherited: true,
                ..plain()
            };
            let dry = import_of(&sim, &dir, Mode::DryRun, &overriding);
            assert!(dry.contains("create Existing/security-rules/T"), "{dry}");
            assert!(!dry.contains("create Existing/security-rules/S"), "{dry}");

            import_of(&sim, &dir, Mode::Apply(Consent::Yes), &plain());
            let created: Vec<String> = sim
                .written()
                .iter()
                .filter(|w| w.url.contains("/security-rules"))
                .filter_map(|w| w.body.as_ref()?["name"].as_str().map(str::to_string))
                .collect();
            assert_eq!(created, ["N"]);
        }

        /// A rule is skipped only when every rule above it in the converted
        /// folder is one the folders above hold too, with the same content:
        /// otherwise the tenant would evaluate it above a rule that Panorama
        /// evaluated first.
        #[test]
        fn a_rule_below_one_the_tenant_lacks_is_created() {
            let base = Scratch::new("above47-prefix");
            let sim = tenant(&[("S", "allow")]);
            let dir = converted(&base, &[("N", "deny"), ("S", "allow")]);
            let text = diff_text(&sim, &dir);
            assert!(!text.contains("= Existing/security-rules/S"), "{text}");
            assert!(text.contains("D Existing/security-rules/S"), "{text}");
            let dry = plan(&sim, &dir);
            assert!(dry.contains("create Existing/security-rules/N"), "{dry}");
            assert!(dry.contains("create Existing/security-rules/S"), "{dry}");
            // The same below a rule the folder above holds with other content.
            let sim = tenant(&[("N", "allow"), ("S", "allow")]);
            let dry = plan(&sim, &dir);
            assert!(!dry.contains("create Existing/security-rules/N"), "{dry}");
            assert!(dry.contains("create Existing/security-rules/S"), "{dry}");
        }

        /// The folders above hold both rules in the other order: the first
        /// converted rule is provided, and the second, which the tenant
        /// evaluates above it, is not.
        #[test]
        fn rules_the_tenant_holds_in_another_order_are_not_all_provided() {
            let base = Scratch::new("above47-order");
            let sim = tenant(&[("B", "deny"), ("A", "allow")]);
            let dir = converted(&base, &[("A", "allow"), ("B", "deny")]);
            let text = diff_text(&sim, &dir);
            assert!(text.contains("= Existing/security-rules/A"), "{text}");
            assert!(!text.contains("= Existing/security-rules/B"), "{text}");
            let dry = plan(&sim, &dir);
            assert!(!dry.contains("create Existing/security-rules/A"), "{dry}");
            assert!(dry.contains("create Existing/security-rules/B"), "{dry}");
            // In the same order both are provided.
            let sim = tenant(&[("A", "allow"), ("B", "deny")]);
            let dry = plan(&sim, &dir);
            assert!(!dry.contains("create Existing/security-rules/A"), "{dry}");
            assert!(!dry.contains("create Existing/security-rules/B"), "{dry}");
        }

        /// A post rule of a folder above is evaluated below the folder's own
        /// post rules, and how a post listing orders them was never seen, so
        /// a post rule is created as before.
        #[test]
        fn a_post_rule_a_folder_above_holds_is_still_created() {
            let base = Scratch::new("above47-post");
            let sim = bare_tenant();
            sim.seed(
                "security-rules-post",
                Home::folder("All"),
                &rule("P", "deny"),
            );
            let post = rules_xml(&[("P", "deny")]).replace("pre-rulebase", "post-rulebase");
            let dir = written(&base, &config(&[], &post), &opts(Some("Existing")));
            let text = diff_text(&sim, &dir);
            assert!(!text.contains("= Existing/security-rules-post/P"), "{text}");
            let dry = plan(&sim, &dir);
            assert!(
                dry.contains("create Existing/security-rules-post/P"),
                "{dry}"
            );
        }

        /// The marker of a snippet has the name of its snippet and is no
        /// rule: a converted rule of that name is created.
        #[test]
        fn a_snippet_marker_of_the_rules_name_is_no_rule_above() {
            let base = Scratch::new("above47-marker");
            let sim = bare_tenant();
            sim.add_snippet("S");
            sim.attach("All", "S");
            let dir = converted(&base, &[("S", "allow")]);
            let text = diff_text(&sim, &dir);
            assert!(!text.contains("= Existing/security-rules/S"), "{text}");
            assert!(!text.contains("~ Existing/security-rules/S"), "{text}");
            let dry = plan(&sim, &dir);
            assert!(dry.contains("create Existing/security-rules/S"), "{dry}");
        }

        /// A folder the tenant lacks is below the folder its parent is in
        /// the tenant: that folder's own rules are above it too.
        #[test]
        fn the_rules_of_the_folder_above_a_new_folder_are_above_it() {
            let base = Scratch::new("above47-new");
            let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All")]);
            sim.seed(
                "security-rules",
                Home::folder("ngfw-shared"),
                &rule("S", "allow"),
            );
            let dir = converted(&base, &[("S", "allow"), ("N", "deny")]);
            let dry = plan(&sim, &dir);
            assert!(!dry.contains("create Existing/security-rules/S"), "{dry}");
            assert!(dry.contains("create Existing/security-rules/N"), "{dry}");
        }

        /// The tenant's own rule of the folder itself is the same rule, and
        /// no rule above: it is compared as any object the folder holds.
        #[test]
        fn the_folders_own_rule_is_no_rule_above() {
            let base = Scratch::new("above47-own");
            let sim = bare_tenant();
            sim.seed(
                "security-rules",
                Home::folder("Existing"),
                &rule("S", "allow"),
            );
            let dir = converted(&base, &[("S", "allow")]);
            let text = diff_text(&sim, &dir);
            assert!(
                !text.contains("Existing/security-rules/S: already provided"),
                "{text}"
            );
            let dry = plan(&sim, &dir);
            assert!(!dry.contains("create Existing/security-rules/S"), "{dry}");
        }
    }

    /// Security review of item 47 (a converted pre rule that a folder above
    /// already holds is provided). Every test here fails on the reviewed
    /// tree; none was fixed.
    mod rev47_sec {
        use super::*;

        fn rule_on(name: &str, action: &str, source: &str) -> Value {
            json!({"name": name, "action": action, "from": ["any"], "to": ["any"],
                   "source": [source], "destination": ["any"], "application": ["any"],
                   "service": ["any"]})
        }

        fn rule_xml(name: &str, action: &str, source: &str) -> String {
            format!(
                "<entry name='{name}'><from><member>any</member></from><to><member>any\
                 </member></to><source><member>{source}</member></source><destination><member>\
                 any</member></destination><application><member>any</member></application>\
                 <service><member>any</member></service><action>{action}</action></entry>"
            )
        }

        fn pre(entries: &str) -> String {
            format!("<pre-rulebase><security><rules>{entries}</rules></security></pre-rulebase>")
        }

        /// The `?` lines of a plan that name both the rule and the object.
        fn says(plan: &str, rule: &str, object: &str) -> bool {
            plan.lines().any(|l| {
                l.starts_with("? ")
                    && (l.contains(&format!("`{rule}`")) || l.contains(&format!("/{rule}:")))
                    && l.contains(&format!("`{object}`"))
            })
        }

        /// The device group defines its own address `web` (web.example.com)
        /// and the rule `S`, deny from `web`.
        fn converted_with_its_own_web(base: &Scratch) -> std::path::PathBuf {
            let xml = pre(&(rule_xml("S", "deny", "web") + &rule_xml("N", "allow", "any")));
            written(base, &config(&["web"], &xml), &opts(Some("Existing")))
        }

        /// Finding 1 (new with item 47 for folder rules). `All` holds the
        /// rule `S` (deny from `web`) and an address `web` with OTHER content
        /// than the device group's own `web`. The two rules are equal as
        /// text, so `S` is called "the same content ... the tenant already
        /// evaluates them there" and goes to the quiet notes. But the
        /// converted `web` is not created (other content above), so the
        /// tenant's `S` denies old.example.com and nothing denies
        /// web.example.com, which Panorama denied. Before item 47 the plan
        /// held `S` back with a note of its own that named `web` (item 33,
        /// `Dependent::shadowed`); now no line connects the rule with the
        /// object, and the note about `web` says that what names it "is held
        /// back", which is no longer true for `S`.
        #[test]
        fn rev47_sec_a_rule_is_not_the_same_when_an_object_it_names_differs_in_the_tenant() {
            let base = Scratch::new("rev47-sec-refs");
            let sim = bare_tenant();
            sim.seed(
                "addresses",
                Home::folder("All"),
                &json!({"name": "web", "fqdn": "old.example.com"}),
            );
            sim.seed(
                "security-rules",
                Home::folder("All"),
                &rule_on("S", "deny", "web"),
            );
            sim.know(["web".to_string()]);
            let dir = converted_with_its_own_web(&base);
            let text = diff_in(&sim, &dir, &["Existing".to_string()]).1;
            assert!(
                !text.contains("= Existing/security-rules/S: already provided"),
                "diff calls S the same content although its source `web` is another address \
                 in the tenant:\n{text}"
            );
            let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
            assert!(
                says(&plan, "S", "web"),
                "no note says that the tenant's rule S matches the tenant's `web`, which differs \
                 from the converted one:\n{plan}"
            );
            let brief = import_of(
                &sim,
                &dir,
                Mode::DryRun,
                &Limits {
                    brief: true,
                    ..plain()
                },
            );
            // Changed in the fix pass: the note that shows the rule is the
            // held-back note of item 33, which names it as a path.
            assert!(
                brief
                    .lines()
                    .any(|l| l.contains("`S`") || l.contains("security-rules/S:")),
                "the short plan counts S under the notes that need nothing done:\n{brief}"
            );
        }

        /// Finding 1 with `--use-inherited`: before item 47 the create of
        /// `S` got a note of its own with the diff of `web` (item 39). Now
        /// `S` is skipped quietly and that note is gone.
        #[test]
        fn rev47_sec_use_inherited_still_says_which_rule_uses_the_tenants_other_object() {
            let base = Scratch::new("rev47-sec-refs-use");
            let sim = bare_tenant();
            sim.seed(
                "addresses",
                Home::folder("All"),
                &json!({"name": "web", "fqdn": "old.example.com"}),
            );
            sim.seed(
                "security-rules",
                Home::folder("All"),
                &rule_on("S", "deny", "web"),
            );
            sim.know(["web".to_string()]);
            let dir = converted_with_its_own_web(&base);
            let using = Limits {
                use_inherited: true,
                ..plain()
            };
            let plan = import_of(&sim, &dir, Mode::DryRun, &using);
            assert!(says(&plan, "S", "web"), "{plan}");
            // Added after a read-only run on a customer tenant: with
            // `--use-inherited` the rule the tenant already holds is not
            // created a second time; the note says whose object it uses.
            assert!(
                !plan.contains("create Existing/security-rules/S\n"),
                "{plan}"
            );
            assert!(
                plan.contains(
                    "? Existing/security-rules: the rule `S`, which folder `All` already holds \
                     with the same content, but it names `web` (addresses), which the tenant \
                     holds with other content than the converted one, so the tenant's rule does \
                     not mean the same; the tenant's rule uses the tenant's objects, as \
                     --use-inherited asks, and the converted rule is not created. The converted `web` \
                     (-) against the tenant's (+), from folder `All`:\n"
                ),
                "{plan}"
            );
            assert!(
                plan.contains("create Existing/security-rules/N\n"),
                "{plan}"
            );
            let text = diff_in(&sim, &dir, &["Existing".to_string()]).1;
            assert!(
                text.contains(
                    "~ Existing/security-rules/S: folder `All` has a rule of this name with the \
                     same content, but it names `web` (addresses)"
                ),
                "{text}"
            );
        }

        /// Finding 1 with `--override-inherited`: the converted `web` is
        /// created in the folder, and `S` is still skipped with only the
        /// quiet note. The rule that then runs is the one `All` defines.
        /// Whether SCM resolves `web` for that rule in `All` (the old
        /// address) or per firewall folder was never seen; if in `All`, the
        /// converted deny is silently missing, where before item 47 `S` was
        /// created in the folder next to its own `web`. The plan must
        /// create `S` or say that it depends on how the tenant resolves
        /// `web`.
        #[test]
        fn rev47_sec_override_inherited_does_not_silently_leave_out_the_rule_of_an_overridden_object(
        ) {
            let base = Scratch::new("rev47-sec-refs-override");
            let sim = bare_tenant();
            sim.seed(
                "addresses",
                Home::folder("All"),
                &json!({"name": "web", "fqdn": "old.example.com"}),
            );
            sim.seed(
                "security-rules",
                Home::folder("All"),
                &rule_on("S", "deny", "web"),
            );
            sim.know(["web".to_string()]);
            let dir = converted_with_its_own_web(&base);
            let overriding = Limits {
                override_inherited: true,
                ..plain()
            };
            let plan = import_of(&sim, &dir, Mode::DryRun, &overriding);
            assert!(plan.contains("create Existing/addresses/web\n"), "{plan}");
            let created = plan.contains("create Existing/security-rules/S\n");
            assert!(created || says(&plan, "S", "web"), "{plan}");
        }

        /// Finding 1 exists equally in the snippet path of item 41: a
        /// snippet holds `S` (deny from `web`) and its own `web` with other
        /// content than the device group's.
        #[test]
        fn rev47_sec_item41_a_snippet_rule_is_not_the_same_when_an_object_it_names_differs() {
            let base = Scratch::new("rev47-sec-refs-snippet");
            let sim = bare_tenant();
            sim.add_snippet("snip");
            sim.seed(
                "addresses",
                Home::snippet("snip"),
                &json!({"name": "web", "fqdn": "old.example.com"}),
            );
            sim.seed(
                "security-rules",
                Home::snippet("snip"),
                &rule_on("S", "deny", "web"),
            );
            sim.attach("ngfw-shared", "snip");
            sim.know(["web".to_string()]);
            let dir = converted_with_its_own_web(&base);
            let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
            let created = plan.contains("create Existing/security-rules/S\n");
            assert!(created || says(&plan, "S", "web"), "{plan}");
        }

        /// Finding 2 (new with item 47). `All` holds A to E as allow rules
        /// and the device group holds A to E as deny rules. Only the first
        /// one gets the note about other content: the prefix rule turns
        /// every later rule into a plain create, with no word that `All`
        /// holds a rule of that name with other content that the tenant
        /// evaluates first (and that the API may refuse the name). A reader
        /// of the plan takes B to E for clean.
        #[test]
        fn rev47_sec_every_rule_a_folder_above_holds_with_other_content_is_named() {
            let base = Scratch::new("rev47-sec-later");
            let sim = bare_tenant();
            let names = ["A", "B", "C", "D", "E"];
            for n in names {
                sim.seed(
                    "security-rules",
                    Home::folder("All"),
                    &rule_on(n, "allow", "any"),
                );
            }
            let entries: String = names.iter().map(|n| rule_xml(n, "deny", "any")).collect();
            let dir = written(&base, &config(&[], &pre(&entries)), &opts(Some("Existing")));
            let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
            for n in names {
                let noted = plan.lines().any(|l| {
                    l.starts_with("? Existing/security-rules")
                        && (l.contains(&format!("`{n}`")) || l.contains(&format!("/{n}:")))
                });
                assert!(
                    noted,
                    "`All` holds an allow rule named {n} above the converted deny, and no note \
                     names it:\n{plan}"
                );
            }
            let text = diff_in(&sim, &dir, &["Existing".to_string()]).1;
            for n in ["B", "C", "D", "E"] {
                assert!(
                    !text.contains(&format!("D Existing/security-rules/{n} ")),
                    "diff shows {n} as a plain delete although `All` holds a rule of that name \
                     with other content:\n{text}"
                );
            }
        }

        /// Finding 3 (the same gap as kind 11 of item 41, repeated in the
        /// new kind 21). The plan note for a rule a folder above holds with
        /// other content names neither the folder nor the difference, so
        /// the plan does not show that the rule the tenant evaluates is an
        /// allow where the converted one is a deny. Item 42 gave a settings
        /// object this for the same reason: nothing names a rule, so no
        /// per-write note ever shows the diff.
        #[test]
        fn rev47_sec_the_note_for_other_content_names_the_folder_and_shows_the_difference() {
            let base = Scratch::new("rev47-sec-note");
            let sim = bare_tenant();
            sim.seed(
                "security-rules",
                Home::folder("All"),
                &rule_on("T", "allow", "any"),
            );
            let dir = written(
                &base,
                &config(&[], &pre(&rule_xml("T", "deny", "any"))),
                &opts(Some("Existing")),
            );
            let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
            let note = plan
                .lines()
                .find(|l| l.starts_with("? Existing/security-rules") && l.contains("`T`"))
                .unwrap_or_else(|| panic!("{plan}"));
            assert!(note.contains("folder `All`"), "{plan}");
            assert!(plan.contains("-action: deny"), "{plan}");
            assert!(plan.contains("+action: allow"), "{plan}");
        }

        /// Finding 4 (the same in item 41). With `--override-inherited` the
        /// converted deny `T` is created in the folder, and the plan has no
        /// note at all: not that the allow rule `T` of `All` still runs
        /// first (for a rule the flag overrides nothing), and not that the
        /// API was never seen to take a rule under a name a folder above
        /// holds. Both are said only in the plan WITHOUT the flag.
        #[test]
        fn rev47_sec_override_inherited_says_that_the_rule_above_still_runs_first() {
            let base = Scratch::new("rev47-sec-override");
            let sim = bare_tenant();
            sim.seed(
                "security-rules",
                Home::folder("All"),
                &rule_on("T", "allow", "any"),
            );
            let dir = written(
                &base,
                &config(&[], &pre(&rule_xml("T", "deny", "any"))),
                &opts(Some("Existing")),
            );
            let overriding = Limits {
                override_inherited: true,
                ..plain()
            };
            let plan = import_of(&sim, &dir, Mode::DryRun, &overriding);
            assert!(
                plan.contains("create Existing/security-rules/T\n"),
                "{plan}"
            );
            let noted = plan.lines().any(|l| {
                l.starts_with("? Existing/security-rules")
                    && (l.contains("`T`") || l.contains("/T:"))
            });
            assert!(noted, "{plan}");
        }
    }

    /// Bug review of item 47: a converted pre rule that a folder above
    /// holds. Each test fails on the reviewed tree.
    mod rev47_bugs {
        use super::*;

        fn rule(name: &str, action: &str) -> Value {
            json!({"name": name, "action": action, "from": ["any"], "to": ["any"],
                   "source": ["any"], "destination": ["any"], "application": ["any"],
                   "service": ["any"]})
        }

        fn converted(base: &Scratch, rules: &[(&str, &str)]) -> std::path::PathBuf {
            written(
                base,
                &config(&[], &rules_xml(rules)),
                &opts(Some("Existing")),
            )
        }

        /// The tenant's listing puts the rules of `All` above everything
        /// of `Existing`, the marker of a snippet attached to `Existing`
        /// included. `All` holds `R` with the converted content, so the
        /// tenant already evaluates the converted policy first. The rule of
        /// the same name in the snippet, with other content, sits below it
        /// and must not be reported as the rule that is in effect.
        #[test]
        fn rev47_bug_a_rule_of_a_folder_above_wins_over_a_snippet_rule_below_it() {
            let base = Scratch::new("rev47-bug-above-first");
            let sim = bare_tenant();
            sim.add_snippet("snip");
            sim.attach("Existing", "snip");
            sim.seed("security-rules", Home::snippet("snip"), &rule("R", "deny"));
            sim.seed("security-rules", Home::folder("All"), &rule("R", "allow"));
            let dir = converted(&base, &[("R", "allow")]);
            let text = diff_in(&sim, &dir, &["Existing".to_string()]).1;
            assert!(
                !text.contains("so the converted rule's policy is not in the tenant"),
                "{text}"
            );
            assert!(
                text.contains(
                    "= Existing/security-rules/R: already provided by folder `All` with the same \
                     content\n"
                ),
                "{text}"
            );
        }

        /// The reverse: `All` holds `R` with other content (deny) and the
        /// snippet attached to `Existing`, whose marker is below the rules
        /// of `All`, holds it with the converted content (allow). The
        /// tenant evaluates the deny first, so the rule is not one "the
        /// tenant already evaluates" with the same content, and its note
        /// must not be a quiet one.
        #[test]
        fn rev47_bug_a_snippet_rule_below_a_folder_rule_of_other_content_is_not_the_same() {
            let base = Scratch::new("rev47-bug-snippet-below");
            let sim = bare_tenant();
            sim.add_snippet("snip");
            sim.attach("Existing", "snip");
            sim.seed("security-rules", Home::snippet("snip"), &rule("R", "allow"));
            sim.seed("security-rules", Home::folder("All"), &rule("R", "deny"));
            let dir = converted(&base, &[("R", "allow")]);
            let text = diff_in(&sim, &dir, &["Existing".to_string()]).1;
            assert!(
                !text.contains("= Existing/security-rules/R: already provided"),
                "{text}"
            );
            let dry = import_of(&sim, &dir, Mode::DryRun, &plain());
            assert!(
                !dry.contains("already holds with the same content"),
                "{dry}"
            );
        }

        /// `rule_of_a_folder_above` walks the whole converted listing above
        /// each rule and builds the written form of both rules at every
        /// step, so a folder whose rules a folder above already holds costs
        /// the square of its rule count (item 33 pins 3,000 objects under
        /// 20 s; an import compares at least twice).
        #[test]
        fn rev47_bug_many_rules_a_folder_above_holds_are_compared_in_seconds() {
            let base = Scratch::new("rev47-bug-scale");
            let names: Vec<String> = (0..2000).map(|i| format!("r{i}")).collect();
            let rules: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "allow")).collect();
            let dir = converted(&base, &rules);
            let sim = bare_tenant();
            for (name, action) in &rules {
                sim.seed("security-rules", Home::folder("All"), &rule(name, action));
            }
            let started = std::time::Instant::now();
            let text = diff_in(&sim, &dir, &["Existing".to_string()]).1;
            let took = started.elapsed();
            let provided = text.lines().filter(|l| l.starts_with("= ")).count();
            assert_eq!(provided, 2000, "the case must reach the prefix check");
            assert!(
                took < std::time::Duration::from_secs(20),
                "diff of 2,000 rules a folder above holds took {took:?}"
            );
        }
    }

    /// Mutation review of item 47: the tests that kill the mutants of
    /// `rule_provider`, `rule_of_a_folder_above`, `above_rule`, and the
    /// note kinds of `provided_notes` that `above47` let live.
    mod rev47_mut {
        use super::*;

        fn rule(name: &str, action: &str) -> Value {
            json!({"name": name, "action": action, "from": ["any"], "to": ["any"],
                   "source": ["any"], "destination": ["any"], "application": ["any"],
                   "service": ["any"]})
        }

        /// `All` holds the given pre rules, in that order.
        fn tenant(rules: &[(&str, &str)]) -> Sim {
            let sim = bare_tenant();
            for (name, action) in rules {
                sim.seed("security-rules", Home::folder("All"), &rule(name, action));
            }
            sim
        }

        fn converted(base: &Scratch, rules: &[(&str, &str)]) -> std::path::PathBuf {
            written(
                base,
                &config(&[], &rules_xml(rules)),
                &opts(Some("Existing")),
            )
        }

        fn diff_text(sim: &Sim, dir: &std::path::Path) -> String {
            diff_in(sim, dir, &["Existing".to_string()]).1
        }

        fn plan(sim: &Sim, dir: &std::path::Path) -> String {
            import_of(sim, dir, Mode::DryRun, &plain())
        }

        /// The plan notes of a rule a snippet holds still speak of the
        /// snippet, and never of a folder above.
        #[test]
        fn rev47_mut_the_notes_of_a_snippet_rule_name_the_snippet() {
            let base = Scratch::new("rev47-mut-snippet-notes");
            let sim = tenant_with_snippet_rules();
            let dir = converted(&base, &[("S", "allow"), ("T", "deny")]);
            let dry = plan(&sim, &dir);
            assert!(
                dry.contains(
                    "? Existing/security-rules: 1 object(s) (`S`) that a snippet attached to this \
                     folder or a folder above already holds with the same content"
                ),
                "{dry}"
            );
            // Changed in the fix pass: a rule with other content has a note
            // of its own that names its provider.
            assert!(
                dry.contains(
                    "? Existing/security-rules: the rule `T`, which snippet `snip` holds with \
                     other content"
                ),
                "{dry}"
            );
            assert!(!dry.contains("that a folder above"), "{dry}");
            assert!(!dry.contains("which folder `"), "{dry}");
        }

        /// Three rules: the rules above a rule must be in the order of the
        /// folders above among themselves too, not only before the rule.
        #[test]
        fn rev47_mut_the_rules_above_a_rule_are_in_the_tenants_order_too() {
            let base = Scratch::new("rev47-mut-three");
            let dir = converted(&base, &[("A", "allow"), ("B", "deny"), ("C", "allow")]);
            // The same order: all three are provided.
            let sim = tenant(&[("A", "allow"), ("B", "deny"), ("C", "allow")]);
            let text = diff_text(&sim, &dir);
            for name in ["A", "B", "C"] {
                assert!(
                    text.contains(&format!(
                        "= Existing/security-rules/{name}: already provided by folder `All`"
                    )),
                    "{name}: {text}"
                );
            }
            let dry = plan(&sim, &dir);
            assert!(!dry.contains("create Existing/security-rules/"), "{dry}");
            // `A` and `B` the other way round: `C` is below both on either
            // side, and still the tenant would evaluate `B` before `A`.
            let sim = tenant(&[("B", "deny"), ("A", "allow"), ("C", "allow")]);
            let text = diff_text(&sim, &dir);
            assert!(text.contains("= Existing/security-rules/A"), "{text}");
            assert!(!text.contains("= Existing/security-rules/B"), "{text}");
            assert!(!text.contains("= Existing/security-rules/C"), "{text}");
            let dry = plan(&sim, &dir);
            assert!(!dry.contains("create Existing/security-rules/A"), "{dry}");
            assert!(dry.contains("create Existing/security-rules/B"), "{dry}");
            assert!(dry.contains("create Existing/security-rules/C"), "{dry}");
        }

        /// A rule without a name above a rule (a snapshot edited by hand)
        /// cannot be looked up, so the rule below it is not provided.
        #[test]
        fn rev47_mut_a_rule_below_a_nameless_rule_is_not_provided() {
            let base = Scratch::new("rev47-mut-nameless");
            let sim = tenant(&[("S", "allow")]);
            let dir = converted(&base, &[("Top", "deny"), ("S", "allow")]);
            let file = dir.join("Existing").join("security-rules.yaml");
            let text = std::fs::read_to_string(&file).unwrap();
            assert_eq!(text.matches("  name: Top\n").count(), 1, "{text}");
            std::fs::write(&file, text.replace("  name: Top\n", "")).unwrap();
            let text = diff_text(&sim, &dir);
            assert!(!text.contains("= Existing/security-rules/S"), "{text}");
            assert!(text.contains("D Existing/security-rules/S"), "{text}");
        }

        const OVERRIDE: &str = "<pre-rulebase><application-override><rules><entry name='S'>\
            <from><member>any</member></from><to><member>any</member></to>\
            <source><member>any</member></source><destination><member>any</member></destination>\
            <protocol>tcp</protocol><port>8080</port><application>web-browsing</application>\
            </entry></rules></application-override></pre-rulebase>";

        /// In a rulebase whose rules carry no content key (application
        /// override rules) only the marker test tells a snippet's marker
        /// from a rule: a converted rule of the marker's name is created.
        #[test]
        fn rev47_mut_a_marker_is_no_rule_in_a_rulebase_without_a_content_key() {
            let base = Scratch::new("rev47-mut-marker");
            let sim = bare_tenant();
            sim.add_snippet("S");
            sim.attach("All", "S");
            let dir = written(&base, &config(&[], OVERRIDE), &opts(Some("Existing")));
            let text = diff_text(&sim, &dir);
            assert!(text.contains("D Existing/app-override-rules/S"), "{text}");
            assert!(!text.contains("= Existing/app-override-rules/S"), "{text}");
            assert!(!text.contains("~ Existing/app-override-rules/S"), "{text}");
            let dry = plan(&sim, &dir);
            assert!(
                dry.contains("create Existing/app-override-rules/S"),
                "{dry}"
            );
        }

        /// A rule of a folder above without the content every rule of its
        /// rulebase carries (a stub) provides nothing.
        #[test]
        fn rev47_mut_a_rule_without_content_above_is_no_provider() {
            let base = Scratch::new("rev47-mut-stub");
            let sim = bare_tenant();
            sim.seed(
                "security-rules",
                Home::folder("All"),
                &json!({"name": "S", "description": "no content"}),
            );
            let dir = converted(&base, &[("S", "allow")]);
            let text = diff_text(&sim, &dir);
            assert!(text.contains("D Existing/security-rules/S"), "{text}");
            assert!(!text.contains("~ Existing/security-rules/S"), "{text}");
            assert!(!text.contains("= Existing/security-rules/S"), "{text}");
            let dry = plan(&sim, &dir);
            assert!(dry.contains("create Existing/security-rules/S"), "{dry}");
        }

        /// A marker of the rule's name that the listing holds before the
        /// rule is passed over, and the rule behind it still provides.
        #[test]
        fn rev47_mut_a_marker_before_a_rule_of_its_name_does_not_hide_the_rule() {
            let base = Scratch::new("rev47-mut-marker-first");
            let sim = bare_tenant();
            sim.add_snippet("S");
            sim.attach("All", "S");
            sim.seed(
                "security-rules",
                Home::folder("ngfw-shared"),
                &rule("S", "allow"),
            );
            let dir = converted(&base, &[("S", "allow")]);
            let text = diff_text(&sim, &dir);
            assert!(
                text.contains(
                    "= Existing/security-rules/S: already provided by folder `ngfw-shared` with \
                     the same content\n"
                ),
                "{text}"
            );
            let dry = plan(&sim, &dir);
            assert!(!dry.contains("create Existing/security-rules/S"), "{dry}");
        }

        /// An item of a folder's rule listing that carries a `snippet` is
        /// no rule of a folder above. (No tenant was seen to list a
        /// snippet's rule in a folder listing; the model is made to.)
        #[test]
        fn rev47_mut_a_listed_item_with_a_snippet_is_no_rule_of_a_folder_above() {
            let base = Scratch::new("rev47-mut-snippet-copy");
            let sim = bare_tenant();
            let mut copy = rule("S", "allow");
            copy.as_object_mut()
                .unwrap()
                .insert("snippet".to_string(), Value::from("elsewhere"));
            sim.seed("security-rules", Home::folder("All"), &copy);
            let dir = converted(&base, &[("S", "allow")]);
            let text = diff_text(&sim, &dir);
            assert!(text.contains("D Existing/security-rules/S"), "{text}");
            assert!(!text.contains("= Existing/security-rules/S"), "{text}");
        }
    }

    /// Bug review of the second fix pass of item 47 (`names_other`: a rule
    /// the tenant holds with the same text that names an object the tenant
    /// holds with other content is marked and not turned back into an add
    /// inside `diff`). Every test here fails on the reviewed tree; none was
    /// fixed.
    mod rev47b_bugs {
        use super::*;

        fn rule_on(name: &str, action: &str, source: &str) -> Value {
            json!({"name": name, "action": action, "from": ["any"], "to": ["any"],
                   "source": [source], "destination": ["any"], "application": ["any"],
                   "service": ["any"]})
        }

        fn rule_xml(name: &str, action: &str, source: &str) -> String {
            format!(
                "<entry name='{name}'><from><member>any</member></from><to><member>any\
                 </member></to><source><member>{source}</member></source><destination><member>\
                 any</member></destination><application><member>any</member></application>\
                 <service><member>any</member></service><action>{action}</action></entry>"
            )
        }

        fn pre(entries: &str) -> String {
            format!("<pre-rulebase><security><rules>{entries}</rules></security></pre-rulebase>")
        }

        fn using() -> Limits<'static> {
            Limits {
                use_inherited: true,
                ..plain()
            }
        }

        /// Finding 1. The device group `DG` (folder `Existing`) defines the
        /// address `web`, and its child group `DG-C` holds the rule `S`
        /// (deny from `web`). `All` of the tenant holds `web` with other
        /// content and the same rule `S`. `web` is an `Item::Provided` of
        /// other content at `Existing` and again, as the copy the lower
        /// folder lists, at `DG-C`, and `named_by` of both names the rule,
        /// so `without_other_objects` pushes the object twice and the `~`
        /// line of `diff` and the note of `import --use-inherited` name
        /// `web` twice.
        #[test]
        fn rev47b_bug_an_object_a_lower_folder_lists_as_a_copy_is_named_once() {
            let base = Scratch::new("rev47b-bug-twice");
            let sim = bare_tenant();
            sim.seed(
                "addresses",
                Home::folder("All"),
                &json!({"name": "web", "fqdn": "old.example.com"}),
            );
            sim.seed(
                "security-rules",
                Home::folder("All"),
                &rule_on("S", "deny", "web"),
            );
            sim.know(["web".to_string()]);
            let root = xml::parse(&format!(
                "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'><address><entry name='web'><fqdn>web.example.com</fqdn></entry>\
                 </address></entry><entry name='DG-C'>{}</entry></device-group></entry></devices>\
                 <readonly><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'/><entry name='DG-C'><parent-dg>DG</parent-dg></entry>\
                 </device-group></entry></devices></readonly></config>",
                pre(&rule_xml("S", "deny", "web"))
            ))
            .unwrap();
            let dir = written(&base, &root, &opts(Some("Existing")));
            let text = diff_of(&sim, &dir).1;
            let line = text
                .lines()
                .find(|l| l.starts_with("~ DG-C/security-rules/S:"))
                .unwrap_or_else(|| panic!("no line for the marked rule:\n{text}"));
            assert!(
                line.contains("but it names `web` (addresses), which the tenant holds"),
                "{line}"
            );
            let plan = import_of(&sim, &dir, Mode::DryRun, &using());
            let note = plan
                .lines()
                .find(|l| l.starts_with("? DG-C/security-rules: the rule `S`"))
                .unwrap_or_else(|| panic!("no note for the marked rule:\n{plan}"));
            assert!(
                note.contains("but it names `web` (addresses), which the tenant holds"),
                "{note}"
            );
        }

        /// Finding 2. With `--override-inherited` a marked rule is turned
        /// into a plain add before the loop that writes the note about a
        /// rule created under a name a folder above holds, so `S` is
        /// created in the folder with no `?` line at all: not that `All`
        /// holds a rule `S` that the tenant evaluates first (and that
        /// matches the tenant's `web`, old.example.com), and not that the
        /// API was never seen to take a rule under such a name. A rule of
        /// other content gets that note
        /// (`rev47_sec_override_inherited_says_that_the_rule_above_still_runs_first`).
        #[test]
        fn rev47b_bug_override_inherited_says_that_the_marked_rule_above_still_runs_first() {
            let base = Scratch::new("rev47b-bug-override");
            let sim = bare_tenant();
            sim.seed(
                "addresses",
                Home::folder("All"),
                &json!({"name": "web", "fqdn": "old.example.com"}),
            );
            sim.seed(
                "security-rules",
                Home::folder("All"),
                &rule_on("S", "deny", "web"),
            );
            sim.know(["web".to_string()]);
            let xml = pre(&rule_xml("S", "deny", "web"));
            let dir = written(&base, &config(&["web"], &xml), &opts(Some("Existing")));
            let overriding = Limits {
                override_inherited: true,
                ..plain()
            };
            let plan = import_of(&sim, &dir, Mode::DryRun, &overriding);
            assert!(
                plan.contains("create Existing/security-rules/S\n"),
                "{plan}"
            );
            let noted = plan.lines().any(|l| {
                l.starts_with("? Existing/security-rules")
                    && (l.contains("`S`") || l.contains("/S:"))
            });
            assert!(
                noted,
                "S is created under the name of a rule of `All` that still runs first, and no \
                 note says so:\n{plan}"
            );
        }

        /// Finding 3. The tenant holds `web` as an address GROUP in `All`
        /// (the partner collection of `addresses`) and the rule `S` that
        /// names it; the device group holds an address `web` and the same
        /// rule. `--use-inherited` does not accept a name the partner
        /// collection holds (a write that names it stays held back), but
        /// the marked rule is taken as provided with a note that says the
        /// tenant holds `web` (addresses) "with other content" and that the
        /// flag asks for the tenant's object. The tenant holds no address
        /// `web`; the lines must name the collection that holds the name.
        #[test]
        fn rev47b_bug_a_name_the_partner_collection_holds_is_not_called_other_content() {
            let base = Scratch::new("rev47b-bug-partner");
            let sim = bare_tenant();
            sim.seed(
                "address-groups",
                Home::folder("All"),
                &json!({"name": "web", "dynamic": {"filter": "'t'"}}),
            );
            sim.seed(
                "security-rules",
                Home::folder("All"),
                &rule_on("S", "deny", "web"),
            );
            sim.know(["web".to_string()]);
            let xml = pre(&rule_xml("S", "deny", "web"));
            let dir = written(&base, &config(&["web"], &xml), &opts(Some("Existing")));
            let text = diff_in(&sim, &dir, &["Existing".to_string()]).1;
            let line = text
                .lines()
                .find(|l| l.starts_with("~ Existing/security-rules/S:"))
                .unwrap_or_else(|| panic!("no line for the marked rule:\n{text}"));
            assert!(line.contains("address-groups"), "{line}");
            let plan = import_of(&sim, &dir, Mode::DryRun, &using());
            assert!(
                !plan.contains("create Existing/security-rules/S\n"),
                "{plan}"
            );
            let note = plan
                .lines()
                .find(|l| l.starts_with("? ") && l.contains("security-rules") && l.contains("S"))
                .unwrap_or_else(|| panic!("no note for the rule:\n{plan}"));
            assert!(
                !plan.contains("as --use-inherited asks"),
                "--use-inherited does not accept an address group under the name of an \
                 address:\n{note}\n{plan}"
            );
        }
    }

    /// Security review of the second form of item 47's fix
    /// (`Item::Provided::names_other`). Every test here fails on the
    /// reviewed tree; none was fixed.
    mod rev47b_sec {
        use super::*;

        fn rule_on(name: &str, action: &str, source: &str) -> Value {
            json!({"name": name, "action": action, "from": ["any"], "to": ["any"],
                   "source": [source], "destination": ["any"], "application": ["any"],
                   "service": ["any"]})
        }

        fn rule_xml(name: &str, action: &str, source: &str) -> String {
            format!(
                "<entry name='{name}'><from><member>any</member></from><to><member>any\
                 </member></to><source><member>{source}</member></source><destination><member>\
                 any</member></destination><application><member>any</member></application>\
                 <service><member>any</member></service><action>{action}</action></entry>"
            )
        }

        fn pre(entries: &str) -> String {
            format!("<pre-rulebase><security><rules>{entries}</rules></security></pre-rulebase>")
        }

        fn using() -> Limits<'static> {
            Limits {
                use_inherited: true,
                ..plain()
            }
        }

        /// The note lines of a plan about the rule `S`.
        fn about_s(plan: &str) -> Vec<&str> {
            plan.lines()
                // Widened in the fix pass: a rule that names a name the
                // partner collection holds is held back, and that note
                // names the rule by its path.
                .filter(|l| {
                    l.starts_with("? ")
                        && (l.contains("the rule `S`") || l.contains("security-rules/S:"))
                })
                .collect()
        }

        /// Finding 1. With `--use-inherited` the rule `S` is not created and
        /// its note names `web`, but nothing in the plan shows how the
        /// tenant's `web` differs from the converted one. Item 39 gave every
        /// write that uses a tenant object of other content a note with the
        /// provider and the unified diff, because the operator accepts the
        /// tenant's object only knowing what it is. Before this change `S`
        /// was such a write (and before item 47 too). Now it is no write, so
        /// that note is gone, and the grouped note about `web` has no diff
        /// either: the plan says "other content" twice and never which.
        #[test]
        fn rev47b_sec_use_inherited_shows_how_the_object_of_a_skipped_rule_differs() {
            let base = Scratch::new("rev47b-sec-diff");
            let sim = bare_tenant();
            sim.seed(
                "addresses",
                Home::folder("All"),
                &json!({"name": "web", "fqdn": "old.example.com"}),
            );
            sim.seed(
                "security-rules",
                Home::folder("All"),
                &rule_on("S", "deny", "web"),
            );
            sim.know(["web".to_string()]);
            let xml = pre(&rule_xml("S", "deny", "web"));
            let dir = written(&base, &config(&["web"], &xml), &opts(Some("Existing")));
            let plan = import_of(&sim, &dir, Mode::DryRun, &using());
            assert!(
                !plan.contains("create Existing/security-rules/S\n"),
                "{plan}"
            );
            assert_eq!(about_s(&plan).len(), 1, "{plan}");
            assert!(
                plan.contains("old.example.com"),
                "the tenant's rule S denies from the tenant's `web`, and the plan never shows \
                 what that address is (the full plan, as -v prints it):\n{plan}"
            );
        }

        /// Finding 2. The tenant holds `web` as an address GROUP in `All`,
        /// the converted config as an address. `--use-inherited` accepts a
        /// tenant object of other content in the same collection and never a
        /// name the partner collection holds (item 39: such a write stays
        /// held back, with a note that names the other collection). The note
        /// of the skipped rule says the tenant holds `web` (addresses) "with
        /// other content" and that the tenant's rule uses the tenant's
        /// objects "as --use-inherited asks", which the flag does not ask
        /// for an object of another kind. Without the flag the held-back
        /// note names `address-groups`.
        #[test]
        fn rev47b_sec_use_inherited_says_when_the_tenants_object_is_of_another_kind() {
            let base = Scratch::new("rev47b-sec-partner");
            let sim = bare_tenant();
            sim.seed(
                "address-groups",
                Home::folder("All"),
                &json!({"name": "web", "static": ["somewhere"]}),
            );
            sim.seed(
                "security-rules",
                Home::folder("All"),
                &rule_on("S", "deny", "web"),
            );
            sim.know(["web".to_string()]);
            let xml = pre(&rule_xml("S", "deny", "web"));
            let dir = written(&base, &config(&["web"], &xml), &opts(Some("Existing")));
            let held = import_of(&sim, &dir, Mode::DryRun, &plain());
            assert!(
                held.lines().any(|l| l.starts_with("? ")
                    && l.contains("security-rules/S:")
                    && l.contains("address-groups")),
                "control: without the flag the note names the other collection:\n{held}"
            );
            let plan = import_of(&sim, &dir, Mode::DryRun, &using());
            assert!(
                !plan.contains("create Existing/security-rules/S\n"),
                "{plan}"
            );
            let notes = about_s(&plan);
            assert!(
                notes.iter().any(|l| l.contains("address-groups")),
                "the note of the skipped rule does not say that the tenant's `web` is an \
                 address group:\n{plan}"
            );
            assert!(
                !notes
                    .iter()
                    .any(|l| l.contains("as --use-inherited asks") && !l.contains("address-groups")),
                "{plan}"
            );
        }
    }

    /// Security review of `--use-inherited` (rev40).
    mod rev40_sec {
        use super::*;

        fn use_limits() -> Limits<'static> {
            Limits {
                use_inherited: true,
                brief: false,
                ..plain()
            }
        }

        /// A provider from a predefined snippet with other content: a write
        /// that names it is planned under `--use-inherited`, so the note
        /// must say that its content can change with content updates, as
        /// the docs promise for a predefined provider.
        #[test]
        fn rev40_sec_a_predefined_provider_of_other_content_says_it_can_change() {
            let base = Scratch::new("rev40-sec-predefined");
            let sim = bare_tenant();
            sim.add_predefined_snippet("pre");
            sim.attach("ngfw-shared", "pre");
            sim.seed(
                "addresses",
                Home::snippet("pre"),
                &json!({"name": "S", "fqdn": "other.example.com"}),
            );
            sim.know(["S", "G1"].map(str::to_string));
            let dir = written(
                &base,
                &config(&["S"], &groups(&[("G1", &["S"])])),
                &opts(Some("Existing")),
            );
            let plan = import_of(&sim, &dir, Mode::DryRun, &use_limits());
            assert!(
                plan.contains("create Existing/address-groups/G1\n"),
                "{plan}"
            );
            assert!(plan.contains("content updates"), "{plan}");
        }

        /// The write that is planned to use the tenant's object gets no line
        /// of its own: the plan names only the provided objects, so a rule
        /// or group that now resolves to the tenant's content is not told
        /// apart from one that resolves to its own.
        #[test]
        fn rev40_sec_each_write_that_uses_the_tenants_object_is_named() {
            let base = Scratch::new("rev40-sec-per-write");
            let sim = tenant(true);
            let dir = written(
                &base,
                &config(&["Y"], &groups(&[("G1", &["Y"])])),
                &opts(Some("Existing")),
            );
            let plan = import_of(&sim, &dir, Mode::DryRun, &use_limits());
            assert!(
                plan.contains("create Existing/address-groups/G1\n"),
                "{plan}"
            );
            assert!(
                plan.lines()
                    .any(|l| l.starts_with('?') && l.contains("G1") && l.contains("`Y`")),
                "{plan}"
            );
        }

        /// Past three provided objects the note says `and N more`, so an
        /// object a write now resolves to the tenant's content is named
        /// nowhere in the plan.
        #[test]
        fn rev40_sec_a_provided_object_past_the_first_three_is_still_named() {
            let base = Scratch::new("rev40-sec-fourth");
            let sim = bare_tenant();
            for n in ["A1", "A2", "A3", "A4"] {
                sim.seed(
                    "addresses",
                    Home::folder("All"),
                    &json!({"name": n, "fqdn": "wide.example.com"}),
                );
            }
            sim.know(["A1", "A2", "A3", "A4", "G1"].map(str::to_string));
            let dir = written(
                &base,
                &config(&["A1", "A2", "A3", "A4"], &groups(&[("G1", &["A4"])])),
                &opts(Some("Existing")),
            );
            let plan = import_of(&sim, &dir, Mode::DryRun, &use_limits());
            assert!(
                plan.contains("create Existing/address-groups/G1\n"),
                "{plan}"
            );
            assert!(
                plan.lines().any(|l| l.starts_with('?') && l.contains("A4")),
                "{plan}"
            );
        }

        /// The plan does not show what the tenant's object holds, so the
        /// user cannot see from the plan that the write will match another
        /// address (or more group members, fewer profiles) than in Panorama.
        /// `diff` shows it; the plan of `--use-inherited` should too.
        #[test]
        fn rev40_sec_the_plan_shows_the_content_the_write_will_use() {
            let base = Scratch::new("rev40-sec-content");
            let sim = tenant(true);
            let dir = written(
                &base,
                &config(&["Y"], &groups(&[("G1", &["Y"])])),
                &opts(Some("Existing")),
            );
            let plan = import_of(&sim, &dir, Mode::DryRun, &use_limits());
            assert!(plan.contains("other.example.com"), "{plan}");
        }

        /// Control: the partner clash stays held back under
        /// `--use-inherited`, and so does what names that write.
        #[test]
        fn rev40_sec_ok_a_partner_clash_stays_held_back() {
            let base = Scratch::new("rev40-sec-partner");
            let sim = tenant(true);
            sim.know(["G3", "G5"].map(str::to_string));
            let dir = written(
                &base,
                &config(&["P"], &groups(&[("G3", &["P"]), ("G5", &["G3"])])),
                &opts(Some("Existing")),
            );
            let plan = import_of(&sim, &dir, Mode::DryRun, &use_limits());
            assert!(!plan.contains("create Existing/addresses/P\n"), "{plan}");
            assert!(
                !plan.contains("create Existing/address-groups/G3\n"),
                "{plan}"
            );
            assert!(
                !plan.contains("create Existing/address-groups/G5\n"),
                "{plan}"
            );
        }
    }

    /// Bug review of the `--use-inherited` change (2026-12-18).
    mod rev40_bugs {
        use super::*;

        fn using() -> Limits<'static> {
            Limits {
                use_inherited: true,
                brief: false,
                ..plain()
            }
        }

        /// A folder the tenant lacks: the provider is the tenant's object
        /// of the nearest folder above, and the group that names `Y` is
        /// created, applied, and a second run creates nothing more.
        #[test]
        fn rev40_use_inherited_in_a_new_folder_creates_the_referrer_once() {
            let base = Scratch::new("rev40-new-folder");
            let sim = tenant(false);
            let dir = written(
                &base,
                &config(&["Y"], &groups(&[("G1", &["Y"])])),
                &opts(Some("Existing")),
            );
            let plan = import_of(&sim, &dir, Mode::DryRun, &using());
            assert!(
                plan.contains("create Existing/address-groups/G1\n"),
                "{plan}"
            );
            assert!(!plan.contains("create Existing/addresses/Y\n"), "{plan}");
            let applied = import_of(&sim, &dir, Mode::Apply(Consent::Yes), &using());
            assert!(!applied.contains("FAILED"), "{applied}");
            let again = import_of(&sim, &dir, Mode::DryRun, &using());
            assert!(!again.contains("\ncreate "), "{again}");
        }

        /// A write in a lower converted folder that names an object its
        /// parent group defines, which a tenant folder above provides with
        /// other content, is planned and names the tenant's object.
        #[test]
        fn rev40_use_inherited_a_child_folder_write_names_the_tenants_object() {
            let base = Scratch::new("rev40-child");
            let sim = tenant(true);
            let root = xml::parse(
                "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'><address><entry name='Y'><fqdn>y.example.com</fqdn></entry>\
                 </address></entry><entry name='DGC'><address-group><entry name='C1'><static>\
                 <member>Y</member></static></entry></address-group></entry></device-group>\
                 </entry></devices><readonly><devices><entry name='localhost.localdomain'>\
                 <device-group><entry name='DGC'><parent-dg>DG</parent-dg></entry>\
                 </device-group></entry></devices></readonly></config>",
            )
            .unwrap();
            let dir = written(&base, &root, &opts(Some("Existing")));
            let held = import_of(&sim, &dir, Mode::DryRun, &plain());
            assert!(!held.contains("create DGC/address-groups/C1\n"), "{held}");
            let plan = import_of(&sim, &dir, Mode::DryRun, &using());
            assert!(plan.contains("create DGC/address-groups/C1\n"), "{plan}");
            let applied = import_of(&sim, &dir, Mode::Apply(Consent::Yes), &using());
            assert!(!applied.contains("FAILED"), "{applied}");
        }

        /// With `--use-inherited` a converted write is bound to an object of
        /// a predefined snippet, whose content can change with content
        /// updates; the note of other content says nothing of it, while
        /// the docs say the line does.
        #[test]
        fn rev40_use_inherited_on_a_predefined_provider_says_it_can_change() {
            let base = Scratch::new("rev40-predefined");
            let sim = bare_tenant();
            sim.add_predefined_snippet("pre");
            sim.attach("ngfw-shared", "pre");
            sim.seed(
                "addresses",
                Home::snippet("pre"),
                &json!({"name": "S", "fqdn": "other.example.com"}),
            );
            let dir = written(
                &base,
                &config(&["S"], &groups(&[("G1", &["S"])])),
                &opts(Some("Existing")),
            );
            let plan = import_of(&sim, &dir, Mode::DryRun, &using());
            assert!(
                plan.contains("create Existing/address-groups/G1\n"),
                "{plan}"
            );
            assert!(
                plan.contains("? Existing/addresses: 1 object(s) (`S`)")
                    && plan.contains("can change with content updates"),
                "{plan}"
            );
        }

        /// `diff` has no flag, and its line under a `~` of other content in
        /// the same collection says an import holds the referrers back,
        /// which `import --use-inherited` does not do.
        #[test]
        fn rev40_the_diff_line_of_other_content_does_not_claim_every_import_holds_back() {
            let base = Scratch::new("rev40-diff-text");
            let sim = tenant(true);
            let dir = written(
                &base,
                &config(&["Y"], &groups(&[("G1", &["Y"])])),
                &opts(Some("Existing")),
            );
            let (_, text) = diff_of(&sim, &dir);
            let line = text
                .lines()
                .find(|l| l.contains("named by") && l.contains("G1"))
                .unwrap_or_else(|| panic!("{text}"));
            assert!(
                !line.ends_with("which an import holds back too")
                    || line.contains("--use-inherited"),
                "{text}"
            );
        }
    }

    /// `--use-inherited` (2026-12-18): what names an object a folder above
    /// holds with other content is created and names the tenant's object,
    /// which is not created; a name the partner collection holds is still
    /// held back, and so is what names that write. Applied against the model
    /// tenant, nothing is refused.
    #[test]
    fn with_use_inherited_what_names_an_object_of_other_content_uses_the_tenants() {
        let base = Scratch::new("inherited38-use");
        let sim = tenant(true);
        let more = groups(&[
            ("G1", &["Y"]),
            ("G2", &["G1"]),
            ("G3", &["P"]),
            ("G4", &["Z"]),
        ]);
        let dir = written(
            &base,
            &config(&["Y", "P", "Z"], &more),
            &opts(Some("Existing")),
        );
        let limits = Limits {
            use_inherited: true,
            brief: false,
            ..plain()
        };
        let plan = import_of(&sim, &dir, Mode::DryRun, &limits);
        for name in ["G1", "G2", "G4"] {
            assert!(
                plan.contains(&format!("create Existing/address-groups/{name}\n")),
                "{plan}"
            );
        }
        assert!(!plan.contains("create Existing/addresses/Y\n"), "{plan}");
        assert!(
            !plan.contains("create Existing/address-groups/G3\n"),
            "{plan}"
        );
        assert!(
            plan.contains("uses the tenant's object (--use-inherited)"),
            "{plan}"
        );
        let applied = import_of(&sim, &dir, Mode::Apply(Consent::Yes), &limits);
        assert!(!applied.contains("FAILED"), "{applied}");
        let both = Limits {
            override_inherited: true,
            use_inherited: true,
            brief: false,
            ..plain()
        };
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
        let e = import::run_for(
            "lab",
            dir.to_str().unwrap(),
            &both,
            Mode::DryRun,
            &mut connect,
            &mut out,
            &mut notices,
        )
        .unwrap_err();
        assert!(
            format!("{e:#}").contains("cannot be given together"),
            "{e:#}"
        );
    }

    /// Fix pass (decision 7): an object of a predefined snippet still makes
    /// a converted one of the same content no create, and the line says
    /// that it can change with content updates.
    #[test]
    fn an_object_a_predefined_snippet_provides_says_it_can_change() {
        let base = Scratch::new("inherited33-predefined");
        let sim = bare_tenant();
        sim.add_predefined_snippet("pre");
        sim.attach("ngfw-shared", "pre");
        sim.seed(
            "addresses",
            Home::snippet("pre"),
            &json!({"name": "S", "fqdn": "s.example.com"}),
        );
        let dir = written(&base, &config(&["S"], ""), &opts(Some("Existing")));
        let (_, text) = diff_of(&sim, &dir);
        assert!(
            text.contains(
                "= Existing/addresses/S: already provided by snippet `pre` (predefined; it can \
                 change with content updates) with the same content\n"
            ),
            "{text}"
        );
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        assert!(!plan.contains("create Existing/addresses/S\n"), "{plan}");
        assert!(
            plan.contains(
                "? Existing/addresses: 1 object(s) (`S`) that the tenant already has in this \
                 folder from a predefined or read-only snippet with the same content; not \
                 created, and that content can change with content updates\n"
            ),
            "{plan}"
        );
    }

    /// A rule `S` whose content is `action`, and the security rule XML of
    /// each given name with that action.
    fn rules_xml(rules: &[(&str, &str)]) -> String {
        let entries: String = rules
            .iter()
            .map(|(name, action)| {
                format!(
                    "<entry name='{name}'><from><member>any</member></from><to><member>any\
                     </member></to><source><member>any</member></source><destination><member>\
                     any</member></destination><application><member>any</member></application>\
                     <service><member>any</member></service><action>{action}</action></entry>"
                )
            })
            .collect();
        format!("<pre-rulebase><security><rules>{entries}</rules></security></pre-rulebase>")
    }

    fn snippet_rule(name: &str, action: &str) -> crate::json::Value {
        json!({"name": name, "action": action, "from": ["any"], "to": ["any"],
               "source": ["any"], "destination": ["any"], "application": ["any"],
               "service": ["any"]})
    }

    /// A tenant whose snippet `snip`, attached to `ngfw-shared`, holds the
    /// rules `S` (allow) and `T` (allow), stored with the server's defaults.
    fn tenant_with_snippet_rules() -> Sim {
        let sim = bare_tenant();
        sim.add_snippet("snip");
        for name in ["S", "T"] {
            sim.seed(
                "security-rules",
                Home::snippet("snip"),
                &snippet_rule(name, "allow"),
            );
        }
        sim.attach("ngfw-shared", "snip");
        sim
    }

    /// Item 41: a converted rule that a snippet attached to the folder or
    /// above already holds with the same content is no difference and is
    /// not created; one with other content is a `~` line and is created
    /// only with `--override-inherited`; a rule of its own is created.
    #[test]
    fn a_rule_a_snippet_above_holds_is_provided_and_not_created() {
        let base = Scratch::new("item41-snippet-rules");
        let sim = tenant_with_snippet_rules();
        let root = config(
            &[],
            &rules_xml(&[("S", "allow"), ("T", "deny"), ("N", "allow")]),
        );
        let dir = written(&base, &root, &opts(Some("Existing")));
        let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
        assert!(
            text.contains(
                "= Existing/security-rules/S: already provided by snippet `snip` with the same \
                 content\n"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "~ Existing/security-rules/T: snippet `snip` has a rule of this name with other \
                 content, which the tenant evaluates above this folder's own rules"
            ),
            "{text}"
        );
        assert!(text.contains("-action: deny"), "{text}");
        assert!(text.contains("D Existing/security-rules/N"), "{text}");
        assert!(!text.contains("D Existing/security-rules/S"), "{text}");
        assert!(!text.contains("D Existing/security-rules/T"), "{text}");

        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        assert!(plan.contains("create Existing/security-rules/N"), "{plan}");
        assert!(!plan.contains("create Existing/security-rules/S"), "{plan}");
        assert!(!plan.contains("create Existing/security-rules/T"), "{plan}");

        let overriding = Limits {
            override_inherited: true,
            ..plain()
        };
        let plan = import_of(&sim, &dir, Mode::DryRun, &overriding);
        assert!(plan.contains("create Existing/security-rules/T"), "{plan}");
        assert!(!plan.contains("create Existing/security-rules/S"), "{plan}");
    }

    /// Item 41: the apply skips the rule a snippet provides at the top of
    /// the folder's rules, creates the rules below it in order, and a
    /// second run has nothing to do.
    #[test]
    fn an_apply_skips_a_provided_rule_and_places_the_others() {
        let base = Scratch::new("item41-apply");
        let sim = tenant_with_snippet_rules();
        let root = config(
            &[],
            &rules_xml(&[("S", "allow"), ("A", "allow"), ("B", "deny")]),
        );
        let dir = written(&base, &root, &opts(Some("Existing")));
        import_of(&sim, &dir, Mode::Apply(Consent::Yes), &plain());
        let order: Vec<String> = sim
            .order("security-rules", &Home::folder("Existing"))
            .into_iter()
            .filter(|n| n == "A" || n == "B" || n == "S")
            .collect();
        assert_eq!(order, ["A", "B"], "S stays in the snippet");
        let again = import_of(&sim, &dir, Mode::DryRun, &plain());
        assert!(!again.contains("\ncreate "), "{again}");
        assert!(!again.contains("\nmove "), "{again}");
    }

    /// The lines of `plan` that name the rule `S` of `collection`.
    fn rev41_sec_lines<'a>(plan: &'a str, collection: &str) -> Vec<&'a str> {
        plan.lines()
            .filter(|l| l.contains(collection) && l.contains('S'))
            .collect()
    }

    /// Security review of item 41: a converted `deny` rule `N` above an
    /// `allow any` rule `S`. The snippet attached to `ngfw-shared` holds `S`
    /// with the same content, and its marker sits above the folder's own
    /// rules, so skipping `S` puts an `allow any` in front of the deny: the
    /// tenant then allows what the converted policy denies. Same content is
    /// not the same policy when the place in the rulebase differs, so `S`
    /// must be created or the plan must say that the evaluation order
    /// changes.
    #[test]
    fn rev41_sec_a_provided_rule_evaluated_before_a_converted_deny_is_not_skipped_silently() {
        let base = Scratch::new("rev41-sec-order");
        let sim = tenant_with_snippet_rules();
        let root = config(&[], &rules_xml(&[("N", "deny"), ("S", "allow")]));
        let dir = written(&base, &root, &opts(Some("Existing")));
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        let created = plan.contains("create Existing/security-rules/S\n");
        let warned = plan.lines().any(|l| {
            l.starts_with("? ")
                && l.contains("`S`")
                && (l.contains("order") || l.contains("evaluat") || l.contains("before"))
        });
        assert!(created || warned, "{plan}");
    }

    /// Security review of item 41: a converted rule of the post rulebase is
    /// judged provided by a snippet rule, which the tenant evaluates at the
    /// snippet's marker in the pre rulebase. A post rule (often the final
    /// deny or catch-all) moved into the pre rulebase changes what matches
    /// first, so it must not count as provided.
    #[test]
    fn rev41_sec_a_post_rule_is_not_provided_by_a_snippet_rule_in_the_pre_rulebase() {
        let base = Scratch::new("rev41-sec-post");
        let sim = tenant_with_snippet_rules();
        let pre = rules_xml(&[("N", "allow")]);
        let post = pre
            .replace("pre-rulebase", "post-rulebase")
            .replace("'N'", "'S'");
        let root = config(&[], &format!("{pre}{post}"));
        let dir = written(&base, &root, &opts(Some("Existing")));
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        assert!(
            plan.contains("create Existing/security-rules-post/S"),
            "{}\n{plan}",
            rev41_sec_lines(&plan, "security-rules-post").join("\n")
        );
    }

    /// Security review of item 41: a converted rule with other content than
    /// the snippet's rule of its name (a `deny` where the snippet allows) is
    /// not created by default, and the plan note tells the user that
    /// creating it "would override those" and that "what names them is
    /// held back". A rule overrides nothing (both would be evaluated) and
    /// nothing names a rule, so the note hides that the tenant's policy now
    /// allows what the converted rule denies.
    #[test]
    fn rev41_sec_the_note_for_a_rule_of_other_content_does_not_speak_of_overriding() {
        let base = Scratch::new("rev41-sec-note");
        let sim = tenant_with_snippet_rules();
        let root = config(&[], &rules_xml(&[("T", "deny")]));
        let dir = written(&base, &root, &opts(Some("Existing")));
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        let note = plan
            .lines()
            .find(|l| l.starts_with("? Existing/security-rules") && l.contains("`T`"))
            .unwrap_or_else(|| panic!("no note for T\n{plan}"));
        assert!(!note.contains("override those"), "{note}");
        assert!(!note.contains("what names them is held back"), "{note}");
    }

    mod rev41_bugs {
        use super::*;

        fn entry(name: &str, action: &str) -> String {
            format!(
                "<entry name='{name}'><from><member>any</member></from><to><member>any\
                 </member></to><source><member>any</member></source><destination><member>\
                 any</member></destination><application><member>any</member></application>\
                 <service><member>any</member></service><action>{action}</action></entry>"
            )
        }

        /// A post rule is evaluated after every pre rule, and a snippet's
        /// rules sit at its marker in the pre rulebase (seen live), so a
        /// snippet rule of the same name does not provide a post rule.
        #[test]
        fn rev41_bug_a_post_rule_is_not_provided_by_a_snippet_rule() {
            let base = Scratch::new("rev41-post");
            let sim = tenant_with_snippet_rules();
            let more = format!(
                "<post-rulebase><security><rules>{}</rules></security></post-rulebase>",
                entry("S", "allow")
            );
            let root = config(&[], &more);
            let dir = written(&base, &root, &opts(Some("Existing")));
            let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
            assert!(
                !text.contains("= Existing/security-rules-post/S"),
                "a post rule matched a pre-rulebase snippet rule:\n{text}"
            );
            let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
            assert!(
                plan.contains("create Existing/security-rules-post/S"),
                "{plan}"
            );
        }

        /// The converted folder puts the deny rule `A` above the allow
        /// rule `S`. The snippet's `S` sits at its marker in `ngfw-shared`,
        /// above every rule of `Existing`, so skipping `S` lets it match
        /// before `A`: not the same policy, whatever the content.
        #[test]
        fn rev41_bug_a_provided_rule_below_a_created_rule_changes_the_order() {
            let base = Scratch::new("rev41-order");
            let sim = tenant_with_snippet_rules();
            let root = config(&[], &rules_xml(&[("A", "deny"), ("S", "allow")]));
            let dir = written(&base, &root, &opts(Some("Existing")));
            let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
            assert!(
                !text.contains("= Existing/security-rules/S: already provided"),
                "S is called provided although it would now match before A:\n{text}"
            );
        }

        /// A rule of the converted shared folder (`All`) is listed as a
        /// copy in the device group's folder. The snippet attached to
        /// `ngfw-shared`, below `All`, does not provide the rule of `All`,
        /// so its copy in `Existing` must not be called provided either.
        #[test]
        fn rev41_bug_the_copy_of_a_rule_from_above_is_not_provided_by_a_snippet_below_it() {
            let base = Scratch::new("rev41-copy");
            let sim = tenant_with_snippet_rules();
            let root = xml::parse(&format!(
                "<config><shared><pre-rulebase><security><rules>{}</rules></security>\
                 </pre-rulebase></shared><devices><entry name='localhost.localdomain'>\
                 <device-group><entry name='DG'/></device-group></entry></devices></config>",
                entry("S", "allow")
            ))
            .unwrap();
            let dir = written(&base, &root, &opts(Some("Existing")));
            let (_, text) = diff_of(&sim, &dir);
            assert!(
                !text.contains("= Existing/security-rules/S (folder All)"),
                "the copy is provided while its own rule in All is not:\n{text}"
            );
        }

        /// The `~` body of a rule leaves out the keys the server gave the
        /// snippet's rule, as the `same` check does, or every rule with
        /// other content shows `policy_type`, `log_end`, and `log_setting`
        /// as differences that are none.
        #[test]
        fn rev41_bug_the_other_content_body_shows_the_server_defaults() {
            let base = Scratch::new("rev41-defaults");
            let sim = bare_tenant();
            sim.add_snippet("snip");
            let mut rule = snippet_rule("T", "allow");
            if let crate::json::Value::Object(m) = &mut rule {
                m.insert("policy_type".into(), json!("Security"));
                m.insert("log_end".into(), json!(true));
                m.insert("log_setting".into(), json!("Cortex Data Lake"));
            }
            sim.seed("security-rules", Home::snippet("snip"), &rule);
            sim.attach("ngfw-shared", "snip");
            let root = config(&[], &rules_xml(&[("T", "deny")]));
            let dir = written(&base, &root, &opts(Some("Existing")));
            let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
            assert!(text.contains("~ Existing/security-rules/T"), "{text}");
            assert!(!text.contains("+log_end"), "{text}");
            assert!(!text.contains("+policy_type"), "{text}");
        }

        /// Control: a snippet attached to a sibling folder provides nothing.
        #[test]
        fn rev41_ok_a_snippet_of_a_sibling_provides_nothing() {
            let base = Scratch::new("rev41-sibling");
            let sim = bare_tenant();
            sim.add_folder("Other", "ngfw-shared");
            sim.add_snippet("snip");
            sim.seed(
                "security-rules",
                Home::snippet("snip"),
                &snippet_rule("S", "allow"),
            );
            sim.attach("Other", "snip");
            let root = config(&[], &rules_xml(&[("S", "allow")]));
            let dir = written(&base, &root, &opts(Some("Existing")));
            let (_, text) = diff_of(&sim, &dir);
            assert!(!text.contains("= Existing/security-rules/S"), "{text}");
            assert!(text.contains("D Existing/security-rules/S"), "{text}");
        }
    }

    /// A security rule entry `name` with `action` and the extra elements
    /// `more`.
    fn rule_entry(name: &str, action: &str, more: &str) -> String {
        format!(
            "<entry name='{name}'><from><member>any</member></from><to><member>any</member>\
             </to><source><member>any</member></source><destination><member>any</member>\
             </destination><application><member>any</member></application><service><member>\
             any</member></service><action>{action}</action>{more}</entry>"
        )
    }

    /// The text `diff` prints for `a` against `b`, limited to the folder
    /// `Existing` and to `collections`; `b` may be `tenant:lab` on `sim`.
    fn diff_limited(sim: &Sim, a: &std::path::Path, b: &str, collections: &[String]) -> String {
        let mut out = Vec::new();
        let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
        diff::run_in(
            a.to_str().unwrap(),
            b,
            &["Existing".to_string()],
            collections,
            &[],
            &mut connect,
            &mut out,
        )
        .unwrap();
        String::from_utf8(out).unwrap()
    }

    /// Mutation review of item 41: the line of folders goes on past the
    /// first parent, so a snippet attached to `All` provides a rule of a
    /// folder two levels below.
    #[test]
    fn rev41_mut_a_snippet_two_folders_up_provides_a_rule() {
        let base = Scratch::new("rev41-mut-two-up");
        let sim = bare_tenant();
        sim.add_snippet("snip");
        sim.seed(
            "security-rules",
            Home::snippet("snip"),
            &snippet_rule("S", "allow"),
        );
        sim.attach("All", "snip");
        let dir = written(
            &base,
            &config(&[], &rules_xml(&[("S", "allow")])),
            &opts(Some("Existing")),
        );
        let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
        let wanted = "= Existing/security-rules/S: already provided by snippet `snip` with the \
                      same content\n";
        assert!(text.contains(wanted), "{text}");
        // Limited to one collection, the tenant side reads no folder
        // definitions, and its tree alone says that `All` is above.
        let text = diff_limited(&sim, &dir, "tenant:lab", &["security-rules".to_string()]);
        assert!(text.contains(wanted), "{text}");
    }

    /// Mutation review of item 41: a key of the server's defaults that the
    /// converted rule sets itself is compared, and one the provider holds
    /// with another value than the default, or a default of another
    /// rulebase, is other content.
    #[test]
    fn rev41_mut_only_the_server_defaults_of_the_rulebase_are_left_out() {
        let base = Scratch::new("rev41-mut-defaults");
        let sim = bare_tenant();
        sim.add_snippet("snip");
        let custom = json!({"name": "L", "action": "allow", "from": ["any"], "to": ["any"],
               "source": ["any"], "destination": ["any"], "application": ["any"],
               "service": ["any"], "log_setting": "lf-custom"});
        let user = json!({"name": "U", "action": "allow", "from": ["any"], "to": ["any"],
               "source": ["any"], "destination": ["any"], "application": ["any"],
               "service": ["any"], "source_user": ["any"]});
        for rule in [snippet_rule("E", "allow"), custom, user] {
            sim.seed("security-rules", Home::snippet("snip"), &rule);
        }
        sim.attach("ngfw-shared", "snip");
        let rules = format!(
            "<pre-rulebase><security><rules>{}{}{}</rules></security></pre-rulebase>",
            rule_entry("E", "allow", "<log-end>yes</log-end>"),
            rule_entry("L", "allow", ""),
            rule_entry("U", "allow", "")
        );
        let dir = written(&base, &config(&[], &rules), &opts(Some("Existing")));
        let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
        assert!(
            text.contains("= Existing/security-rules/E: already provided by snippet `snip`"),
            "{text}"
        );
        assert!(
            text.contains(
                "~ Existing/security-rules/L: snippet `snip` has a rule of this name with other \
                 content"
            ),
            "{text}"
        );
        // `L` has other content, so a rule below it is not provided (it
        // would move above `L`); `U` is compared alone.
        let alone = Scratch::new("rev41-mut-defaults-u");
        let rules = format!(
            "<pre-rulebase><security><rules>{}</rules></security></pre-rulebase>",
            rule_entry("U", "allow", "")
        );
        let dir = written(&alone, &config(&[], &rules), &opts(Some("Existing")));
        let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
        assert!(
            text.contains(
                "~ Existing/security-rules/U: snippet `snip` has a rule of this name with other \
                 content"
            ),
            "{text}"
        );
    }

    /// Mutation review of item 41: a tenant folder of the converted name
    /// below another parent than the conversion gives it has no provider
    /// of a rule.
    #[test]
    fn rev41_mut_a_folder_below_another_parent_has_no_rule_provider() {
        let base = Scratch::new("rev41-mut-other-parent");
        let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All"), ("Existing", "All")]);
        sim.add_snippet("snip");
        sim.seed(
            "security-rules",
            Home::snippet("snip"),
            &snippet_rule("S", "allow"),
        );
        sim.attach("All", "snip");
        let dir = written(
            &base,
            &config(&[], &rules_xml(&[("S", "allow")])),
            &opts(Some("Existing")),
        );
        let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
        assert!(text.contains("D Existing/security-rules/S"), "{text}");
        assert!(!text.contains("already provided"), "{text}");
    }

    /// Mutation review of item 41: against a snapshot without folder
    /// definitions (exported with `--folder`), the line of folders follows
    /// the parents the converted side defines.
    #[test]
    fn rev41_mut_a_snapshot_without_definitions_walks_the_converted_parents() {
        let base = Scratch::new("rev41-mut-no-definitions");
        let sim = tenant_with_snippet_rules();
        let exported = base.join("exported");
        crate::export::export(
            &mut sim.client(),
            "tsg-lab",
            &exported,
            &["Existing".to_string()],
        )
        .unwrap();
        let dir = written(
            &base,
            &config(&[], &rules_xml(&[("S", "allow")])),
            &opts(Some("Existing")),
        );
        let text = diff_limited(&sim, &dir, exported.to_str().unwrap(), &[]);
        assert!(
            text.contains(
                "= Existing/security-rules/S: already provided by snippet `snip` with the same \
                 content\n"
            ),
            "{text}"
        );
    }

    /// Mutation review of item 41: against a snapshot without snippet data
    /// (written before snippets were exported) no rule is provided.
    #[test]
    fn rev41_mut_a_snapshot_without_snippet_data_provides_no_rule() {
        let base = Scratch::new("rev41-mut-no-snippets");
        let sim = tenant_with_snippet_rules();
        let exported = base.join("exported");
        crate::export::export(
            &mut sim.client(),
            "tsg-lab",
            &exported,
            &["Existing".to_string()],
        )
        .unwrap();
        let path = exported.join("manifest.yaml");
        let mut manifest = crate::yaml::parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let map = manifest.as_object_mut().unwrap();
        for key in [
            "attached_snippets",
            "snippets",
            "skipped_snippets",
            "snippet_collections",
        ] {
            map.remove(key);
        }
        if let Some(Value::Array(files)) = map.get_mut("files") {
            files.retain(|f| !f.as_str().unwrap_or_default().starts_with("snippets/"));
        }
        std::fs::write(&path, crate::yaml::emit(&manifest)).unwrap();
        let _ = std::fs::remove_dir_all(exported.join("snippets"));
        let dir = written(
            &base,
            &config(&[], &rules_xml(&[("S", "allow")])),
            &opts(Some("Existing")),
        );
        let text = diff_limited(&sim, &dir, exported.to_str().unwrap(), &[]);
        assert!(!text.contains("security-rules/S: "), "{text}");
        assert!(text.contains("D Existing/security-rules/S"), "{text}");
    }

    /// Mutation review of item 41: a snippet the other side did not read
    /// (a predefined one, read without predefined content) is passed over,
    /// and the next snippet of the folder still provides the rule.
    #[test]
    fn rev41_mut_an_unread_snippet_does_not_hide_the_next_one() {
        let base = Scratch::new("rev41-mut-unread");
        let sim = tenant_with_snippet_rules();
        sim.add_predefined_snippet("aaa");
        sim.attach("ngfw-shared", "aaa");
        let exported = base.join("exported");
        crate::export::export_default(&mut sim.client(), "tsg-lab", &exported, &[], &[], &[])
            .unwrap();
        let dir = written(
            &base,
            &config(&[], &rules_xml(&[("S", "allow")])),
            &opts(Some("Existing")),
        );
        let text = diff_limited(&sim, &dir, exported.to_str().unwrap(), &[]);
        assert!(
            text.contains(
                "= Existing/security-rules/S: already provided by snippet `snip` with the same \
                 content\n"
            ),
            "{text}"
        );
    }
}

/// Item 33: `--shared-needed` keeps of `shared` and the device groups above
/// a selected one only the objects that something kept names.
#[cfg(test)]
mod needed33 {
    use super::*;
    use crate::json::json;

    fn addr(name: &str, tag: &str) -> String {
        let tag = match tag {
            "" => String::new(),
            t => format!("<tag><member>{t}</member></tag>"),
        };
        format!("<entry name='{name}'><fqdn>{name}.example.com</fqdn>{tag}</entry>")
    }

    fn rule(name: &str, sources: &[&str], tag: &str) -> String {
        let sources: String = sources
            .iter()
            .map(|s| format!("<member>{s}</member>"))
            .collect();
        let tag = match tag {
            "" => String::new(),
            t => format!("<tag><member>{t}</member></tag>"),
        };
        format!(
            "<pre-rulebase><security><rules><entry name='{name}'><from><member>any</member>\
             </from><to><member>any</member></to><source>{sources}</source><destination>\
             <member>any</member></destination><application><member>any</member>\
             </application><service><member>any</member></service><action>allow</action>\
             {tag}</entry></rules></security></pre-rulebase>"
        )
    }

    /// `shared`, DG-P above DG-A and DG-B. DG-A's rule names objects of
    /// `shared`, of DG-P, and its own; `shared` has a rule of its own, a
    /// group that names an address, and a dynamic group.
    fn tree(filter: &str, more_a: &str) -> Element {
        let shared = format!(
            "<shared><address>{}{}{}{}{}{}</address><address-group>\
             <entry name='g-chain'><static><member>a-chain</member></static></entry>\
             <entry name='g-dyn'><dynamic><filter>{filter}</filter></dynamic></entry>\
             </address-group><tag><entry name='t-used'/><entry name='t-dyn'/>\
             <entry name='t-other'/><entry name='t-unused'/></tag>{}</shared>",
            addr("a-used", ""),
            addr("a-unused", ""),
            addr("a-rule", ""),
            addr("a-dyn", "t-dyn"),
            addr("a-chain", ""),
            addr("a-other", "t-other"),
            rule("SR", &["a-rule"], ""),
        );
        let groups = format!(
            "<entry name='DG-P'><reference-templates><member>T-P</member>\
             </reference-templates><address>{}{}</address></entry>\
             <entry name='DG-A'><address>{}</address>{}{more_a}</entry>\
             <entry name='DG-B'><address>{}</address>{}</entry>",
            addr("p-used", ""),
            addr("p-unused", ""),
            addr("own-a", ""),
            rule(
                "R",
                &["a-used", "p-used", "g-chain", "g-dyn", "own-a"],
                "t-used"
            ),
            addr("own-b", ""),
            rule("RB", &["a-used", "own-b"], ""),
        );
        xml::parse(&format!(
            "<config>{shared}<devices><entry name='localhost.localdomain'><device-group>\
             {groups}</device-group><template><entry name='T-P'><config><devices>\
             <entry name='localhost.localdomain'><network><interface><loopback><units>\
             <entry name='loopback.1'><comment>p</comment></entry></units></loopback>\
             </interface></network></entry></devices></config></entry></template></entry>\
             </devices><readonly><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG-P'/><entry name='DG-A'><parent-dg>DG-P</parent-dg></entry>\
             <entry name='DG-B'><parent-dg>DG-P</parent-dg></entry></device-group></entry>\
             </devices></readonly></config>"
        ))
        .unwrap()
    }

    fn needed(groups: &[&str]) -> Options {
        Options {
            shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
            only_groups: groups.iter().map(|g| g.to_string()).collect(),
            shared_needed: true,
            ..Options::default()
        }
    }

    fn own(c: &Converted, dir: &str, collection: &str) -> Vec<String> {
        let file = c
            .files
            .iter()
            .find(|(d, n, _)| d == dir && *n == collection);
        let items = file.map(|(_, _, i)| i.as_slice()).unwrap_or_default();
        let mut names: Vec<String> = items
            .iter()
            .filter(|v| v["folder"] == json!(dir))
            .map(|v| v["name"].as_str().unwrap_or_default().to_string())
            .collect();
        names.sort();
        names
    }

    /// Review of item 46: failing tests for what the bug review found.
    mod rev46_bugs {
        use super::*;

        fn whole(exclude: &[&str]) -> Options {
            Options {
                shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
                exclude: exclude.iter().map(|e| e.to_string()).collect(),
                ..Options::default()
            }
        }

        /// `shared`, and one device group `DG` that references the
        /// template `T`: `shared` and `group` are the children of those
        /// elements, `tshared` and `network` the children of the
        /// template's `config/shared` and `network`.
        fn cfg(shared: &str, group: &str, tshared: &str, network: &str) -> Element {
            xml::parse(&format!(
                "<config><shared>{shared}</shared><devices><entry name='localhost.localdomain'>\
                 <device-group><entry name='DG'><reference-templates><member>T</member>\
                 </reference-templates>{group}</entry></device-group><template>\
                 <entry name='T'><config><shared>{tshared}</shared><devices>\
                 <entry name='localhost.localdomain'><network>{network}</network></entry>\
                 </devices></config></entry></template></entry></devices><readonly><devices>\
                 <entry name='localhost.localdomain'><device-group><entry name='DG'/>\
                 </device-group></entry></devices></readonly></config>"
            ))
            .unwrap()
        }

        fn unused(c: &Converted, collection: &str) -> Vec<String> {
            let found = c
                .report
                .unused
                .iter()
                .filter(|((_, n), _)| *n == collection);
            found.flat_map(|(_, names)| names.iter().cloned()).collect()
        }

        /// An interface management profile that a loopback interface (or a
        /// tunnel, VLAN, or aggregate interface, or a subinterface) names
        /// is converted into that interface's `interface_management_profile`
        /// and is in use. `named_by` follows that field only as
        /// `layer3.interface_management_profile` of an ethernet interface,
        /// so the report calls the profile unused and points at --exclude.
        #[test]
        fn rev46_bug_a_management_profile_a_loopback_interface_names_is_not_unused() {
            let root = cfg(
                "",
                "",
                "",
                "<interface><loopback><units><entry name='loopback.1'>\
                 <interface-management-profile>M</interface-management-profile></entry></units>\
                 </loopback></interface><profiles><interface-management-profile>\
                 <entry name='M'><ping>yes</ping></entry></interface-management-profile>\
                 </profiles>",
            );
            let c = convert(&root, &whole(&[])).unwrap();
            // The converted interface does name the profile.
            let names_it = c.files.iter().any(|(_, n, items)| {
                *n == "loopback-interfaces"
                    && items
                        .iter()
                        .any(|v| v["interface_management_profile"] == json!("M"))
            });
            assert!(names_it, "the loopback interface names M");
            assert_eq!(
                unused(&c, "interface-management-profiles"),
                Vec::<String>::new(),
                "{}",
                c.report.render(true)
            );
        }

        /// An address object that an interface takes its IP address from
        /// (`<ip><entry name='fw-ip'/></ip>`, which PAN-OS allows) is
        /// named by the converted interface and is reported as unused.
        #[test]
        fn rev46_bug_an_address_an_interface_takes_its_ip_from_is_not_unused() {
            let root = cfg(
                "",
                &format!("<address>{}</address>", addr("fw-ip", "")),
                "",
                "<interface><loopback><units><entry name='loopback.1'><ip>\
                 <entry name='fw-ip'/></ip></entry></units></loopback></interface>",
            );
            let c = convert(&root, &whole(&[])).unwrap();
            let names_it = c.files.iter().any(|(_, n, items)| {
                *n == "loopback-interfaces"
                    && items.iter().any(|v| v["ip"][0]["name"] == json!("fw-ip"))
            });
            assert!(names_it, "the loopback interface names fw-ip");
            assert_eq!(
                unused(&c, "addresses"),
                Vec::<String>::new(),
                "{}",
                c.report.render(true)
            );
        }

        /// The certificate an IKE gateway authenticates with
        /// (`authentication.certificate.local_certificate`) is named by a
        /// converted object, and the `certificates:` line says `Not named`.
        #[test]
        fn rev46_bug_the_certificate_of_an_ike_gateway_is_listed_as_named() {
            let root = cfg(
                "",
                "",
                "<certificate><entry name='vpn-cert'><common-name>vpn</common-name></entry>\
                 </certificate>",
                "<ike><gateway><entry name='GW'><authentication><certificate>\
                 <local-certificate><name>vpn-cert</name></local-certificate></certificate>\
                 </authentication><peer-address><ip>203.0.113.9</ip></peer-address></entry>\
                 </gateway></ike>",
            );
            let c = convert(&root, &whole(&[])).unwrap();
            let names_it = c.files.iter().any(|(_, n, items)| {
                *n == "ike-gateways"
                    && items.iter().any(|v| {
                        v["authentication"]["certificate"]["local_certificate"]
                            ["local_certificate_name"]
                            == json!("vpn-cert")
                    })
            });
            assert!(names_it, "the gateway names the certificate");
            let certs: Vec<&(String, bool)> = c.report.certificates.values().flatten().collect();
            assert_eq!(certs, [&("vpn-cert".to_string(), true)]);
        }

        /// A device group overrides a shared address of the same name, and
        /// its rule names it. With the group's own object excluded the
        /// name still resolves, in the conversion itself: the group's file
        /// lists the copy of the shared address. The warning says that an
        /// import creates the rule only when the tenant has such an object.
        #[test]
        fn rev46_bug_a_name_that_still_resolves_in_a_folder_above_gets_no_warning() {
            let root = cfg(
                &format!("<address>{}</address>", addr("web", "")),
                &format!(
                    "<address>{}</address>{}",
                    addr("web", ""),
                    rule("R", &["web"], "")
                ),
                "",
                "",
            );
            let c = convert(&root, &whole(&["DG/addresses/web"])).unwrap();
            assert_eq!(c.report.excluded, ["DG/addresses/web"]);
            // The folder of the rule still lists an address `web`.
            let file = c
                .files
                .iter()
                .find(|(d, n, _)| d == "DG" && *n == "addresses")
                .unwrap();
            assert!(file.2.iter().any(|v| v["name"] == json!("web")));
            let text = c.report.render(true);
            assert!(!text.contains("--exclude left out"), "{text}");
        }

        /// A profile group names an anti-spyware profile with DNS
        /// policies, from which a DNS security profile of its name is
        /// converted. With the anti-spyware profile excluded,
        /// `link_profiles` (which runs after `note_unused`) still gives
        /// the group that DNS security profile, so the profile is named by
        /// a converted object in the snapshot and is reported as unused.
        #[test]
        fn rev46_bug_the_dns_profile_a_group_ends_up_naming_is_not_unused() {
            let shared = "<profiles><spyware><entry name='S'><botnet-domains><sinkhole>\
                 <ipv4-address>pan-sinkhole-default-ip</ipv4-address></sinkhole>\
                 </botnet-domains></entry></spyware></profiles><profile-group>\
                 <entry name='G'><spyware><member>S</member></spyware></entry></profile-group>\
                 <pre-rulebase><security><rules><entry name='R'><from><member>any</member>\
                 </from><to><member>any</member></to><source><member>any</member></source>\
                 <destination><member>any</member></destination><application>\
                 <member>any</member></application><service><member>any</member></service>\
                 <action>allow</action><profile-setting><group><member>G</member></group>\
                 </profile-setting></entry></rules></security></pre-rulebase>";
            let root = cfg(shared, "", "", "");
            let c = convert(&root, &whole(&["anti-spyware-profiles/S"])).unwrap();
            let group = c
                .files
                .iter()
                .filter(|(_, n, _)| *n == "profile-groups")
                .flat_map(|(_, _, items)| items)
                .find(|v| v["name"] == json!("G"))
                .expect("the group");
            assert_eq!(group["dns_security"], json!(["S"]), "the group names it");
            assert_eq!(
                unused(&c, "dns-security-profiles"),
                Vec::<String>::new(),
                "{}",
                c.report.render(true)
            );
        }

        /// The DNS security profile converted from an anti-spyware profile
        /// can be excluded. The anti-spyware profile holds no field that
        /// names it (only `link_profiles` puts it into a group), so its
        /// create does not depend on the tenant having that DNS security
        /// profile, which is what the warning says.
        #[test]
        fn rev46_bug_an_excluded_dns_profile_gives_no_warning_about_its_spyware_profile() {
            let shared = "<profiles><spyware><entry name='S'><botnet-domains><sinkhole>\
                 <ipv4-address>pan-sinkhole-default-ip</ipv4-address></sinkhole>\
                 </botnet-domains></entry></spyware></profiles>";
            let root = cfg(shared, "", "", "");
            let c = convert(&root, &whole(&["dns-security-profiles/S"])).unwrap();
            assert_eq!(c.report.excluded, ["All/dns-security-profiles/S"]);
            let text = c.report.render(true);
            assert!(
                !text.contains("which All/anti-spyware-profiles/S still name(s)"),
                "{text}"
            );
        }

        /// With `--shared-needed` the warning names a referrer that
        /// `keep_needed` then leaves out: the group `g-chain` of `shared`
        /// is named by nothing the selection keeps, so no converted object
        /// names the excluded address.
        #[test]
        fn rev46_bug_a_warning_names_no_object_that_shared_needed_leaves_out() {
            let opts = Options {
                exclude: vec!["addresses/a-chain".to_string()],
                ..needed(&["DG-B"])
            };
            let c = convert(&tree("'t-dyn'", ""), &opts).unwrap();
            assert_eq!(own(&c, "All", "address-groups"), Vec::<String>::new());
            let text = c.report.render(true);
            assert!(!text.contains("All/address-groups/g-chain still"), "{text}");
        }

        /// The docs say `<folder>/<collection>/<name>` leaves an object out
        /// in one converted folder. For a folder whose name is a
        /// collection name (a device group called `tags`) the value is
        /// read as collection `tags` and name `addresses/x`, and fails.
        #[test]
        fn rev46_bug_an_object_of_a_folder_named_like_a_collection_can_be_excluded() {
            let root = xml::parse(&format!(
                "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='tags'><address>{}</address></entry></device-group></entry>\
                 </devices></config>",
                addr("x", "")
            ))
            .unwrap();
            let c = convert(&root, &whole(&["tags/addresses/x"]));
            let c = c
                .map_err(|e| format!("{e:#}"))
                .expect("the value names tags/addresses/x");
            assert_eq!(c.report.excluded, ["tags/addresses/x"]);
        }

        /// The verbose `unused:` line says that a filter of a dynamic
        /// group is not followed, while `reach` follows the filter of a
        /// dynamic address group (and the docs say so).
        #[test]
        fn rev46_bug_the_unused_line_does_not_say_dynamic_filters_are_not_followed() {
            let c = convert(&tree("'t-dyn'", ""), &whole(&[])).unwrap();
            // `a-dyn` and `t-dyn` are used only through the filter.
            assert!(!unused(&c, "addresses").contains(&"a-dyn".to_string()));
            assert!(!unused(&c, "tags").contains(&"t-dyn".to_string()));
            let text = c.report.render(true);
            assert!(
                !text.contains("a filter of a dynamic group and a few profile fields are not"),
                "{text}"
            );
        }
    }

    /// Item 46: `--exclude`, and the objects nothing names.
    mod exclude46 {
        use super::*;

        fn whole(exclude: &[&str]) -> Options {
            Options {
                shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
                exclude: exclude.iter().map(|e| e.to_string()).collect(),
                ..Options::default()
            }
        }

        fn refused(exclude: &[&str]) -> String {
            let result = convert(&tree("'t-dyn'", ""), &whole(exclude));
            format!("{:#}", result.err().expect("an error"))
        }

        #[test]
        fn an_excluded_object_is_left_out_and_listed() {
            let c = convert(
                &tree("'t-dyn'", ""),
                &whole(&[
                    "addresses/a-unused",
                    "DG-A/security-rules/R",
                    "tags/t-unused",
                ]),
            )
            .unwrap();
            assert!(!own(&c, "All", "addresses").contains(&"a-unused".to_string()));
            assert!(own(&c, "All", "addresses").contains(&"a-used".to_string()));
            assert_eq!(own(&c, "DG-A", "security-rules"), Vec::<String>::new());
            assert_eq!(own(&c, "DG-B", "security-rules"), ["RB"]);
            assert_eq!(
                c.report.excluded,
                [
                    "All/addresses/a-unused",
                    "All/tags/t-unused",
                    "DG-A/security-rules/R"
                ]
            );
            // No file below lists a copy of what was left out.
            for (dir, collection, items) in &c.files {
                for item in items {
                    let gone = *collection == "addresses" && item["name"] == "a-unused";
                    assert!(!gone, "{dir}/{collection}");
                }
            }
            let text = c.report.render(false);
            assert!(
                text.contains(
                    "excluded: 3 object(s) left out with --exclude: All/addresses/a-unused, \
                     All/tags/t-unused, DG-A/security-rules/R\n"
                ),
                "{text}"
            );
            // Nothing named them, so no warning says that something still
            // names one. The rule that went gets a warning of its own.
            assert!(!text.contains("still name(s)"), "{text}");
            assert!(
                text.contains(
                    "warning: --exclude left out the rule DG-A/security-rules/R (action allow), \
                     so it is not in the converted policy, and what it matched falls to the \
                     rules below it\n"
                ),
                "{text}"
            );
        }

        /// A value with a folder leaves the object of that folder out and
        /// keeps the one of the same name elsewhere.
        #[test]
        fn a_folder_limits_an_exclusion_to_that_folder() {
            let c = convert(&tree("'t-dyn'", ""), &whole(&["DG-B/addresses/own-b"])).unwrap();
            assert_eq!(own(&c, "DG-B", "addresses"), Vec::<String>::new());
            assert_eq!(own(&c, "DG-A", "addresses"), ["own-a"]);
            assert_eq!(c.report.excluded, ["DG-B/addresses/own-b"]);
            // The rule of that folder still names it.
            let text = c.report.render(false);
            assert!(
                text.contains(
                    "warning: --exclude left out DG-B/addresses/own-b, which \
                     DG-B/security-rules/RB still name(s); an import creates what names it only \
                     when the tenant has an object of that name in that folder or above it, and \
                     what names it then uses the tenant's object, whatever that holds\n"
                ),
                "{text}"
            );
        }

        #[test]
        fn a_value_that_matches_nothing_or_has_no_form_is_an_error() {
            assert!(refused(&["addresses/nope"]).contains("matches no converted object"));
            assert!(refused(&["addresses/A-USED"]).contains("matches no converted object"));
            assert!(refused(&["DG-A/addresses/own-b"]).contains("matches no converted object"));
            assert!(refused(&["Nowhere/addresses/own-a"])
                .contains("the conversion has no folder `Nowhere`"));
            for bad in [
                "a-used",
                "addresses/",
                "no-such/a-used",
                "DG-A/no-such/x",
                "",
            ] {
                let e = refused(&[bad]);
                assert!(
                    e.contains("is not <collection>/<name> or <folder>/<collection>/<name>"),
                    "{bad}: {e}"
                );
            }
            // An escape in a value does not reach the terminal.
            let e = refused(&["addresses/x\u{1b}[2J"]);
            assert!(!e.contains('\u{1b}'), "{e:?}");
        }

        /// A name may hold a slash, as an interface does, and a settings
        /// object goes by `settings`.
        #[test]
        fn a_name_with_a_slash_and_a_settings_object_can_be_excluded() {
            assert_eq!(
                exclusion("ethernet-interfaces/ethernet1/1").unwrap(),
                (None, "ethernet-interfaces", "ethernet1/1")
            );
            assert_eq!(
                exclusion("DG/ethernet-interfaces/ethernet1/1").unwrap(),
                (Some("DG"), "ethernet-interfaces", "ethernet1/1")
            );
            assert_eq!(
                exclusion("DG/service-settings/settings").unwrap(),
                (Some("DG"), "service-settings", "settings")
            );
            // A folder may be named like a collection.
            assert_eq!(
                exclusion("tags/addresses/x").unwrap(),
                (None, "tags", "addresses/x")
            );
        }

        /// With `--shared-needed` the objects above are kept by what names
        /// them, counted from the first of them; an exclusion among them
        /// does not shift that.
        #[test]
        fn an_exclusion_does_not_shift_what_shared_needed_keeps() {
            let opts = Options {
                exclude: vec!["addresses/a-used".to_string()],
                ..needed(&["DG-A"])
            };
            let c = convert(&tree("'t-dyn' or t-none", ""), &opts).unwrap();
            assert_eq!(own(&c, "All", "addresses"), ["a-chain", "a-dyn", "a-rule"]);
            assert_eq!(own(&c, "DG-P", "addresses"), ["p-used"]);
            assert_eq!(own(&c, "DG-P", "loopback-interfaces").len(), 1);
            let text = c.report.render(false);
            assert!(
                text.contains(
                    "--exclude left out All/addresses/a-used, which DG-A/security-rules/R"
                ),
                "{text}"
            );
        }

        #[test]
        fn the_objects_nothing_names_are_reported() {
            let c = convert(&tree("'t-dyn'", ""), &whole(&[])).unwrap();
            let unused = |folder: &str, collection: &'static str| -> Vec<String> {
                let found = c.report.unused.get(&(folder.to_string(), collection));
                found.into_iter().flatten().cloned().collect()
            };
            // `a-dyn` carries the tag of a dynamic group a rule names;
            // `a-chain` is in a group a rule names; `a-other` and its tag
            // `t-other` hang on nothing.
            assert_eq!(unused("All", "addresses"), ["a-other", "a-unused"]);
            assert_eq!(unused("All", "tags"), ["t-other", "t-unused"]);
            assert_eq!(unused("All", "address-groups"), Vec::<String>::new());
            assert_eq!(unused("DG-P", "addresses"), ["p-unused"]);
            assert_eq!(unused("DG-A", "addresses"), Vec::<String>::new());
            // A rule and an interface are config by themselves.
            assert!(c.report.unused.keys().all(|(_, collection)| {
                !collection.contains("rules") && !collection.contains("interfaces")
            }));
            let short = c.report.render(false);
            assert!(
                short.contains(
                    "unused: 5 object(s) that nothing in use names through a field the \
                     conversion follows (--verbose lists them; check one before you leave it \
                     out with --exclude)\n"
                ),
                "{short}"
            );
            let full = c.report.render(true);
            assert!(
                full.contains(
                    "unused: All/addresses: nothing in use names `a-other`, `a-unused` \
                     through a field the conversion follows"
                ),
                "{full}"
            );
            assert!(!full.contains("unused: 5 object(s)"), "{full}");
        }

        /// What an excluded rule alone named becomes unused.
        #[test]
        fn what_only_an_excluded_rule_named_is_unused() {
            let c = convert(&tree("'t-dyn'", ""), &whole(&["DG-A/security-rules/R"])).unwrap();
            let names = &c.report.unused[&("DG-A".to_string(), "addresses")];
            assert!(names.contains("own-a"), "{names:?}");
        }

        /// The certificates of a folder are listed with whether a converted
        /// object names them, because an import never writes one.
        #[test]
        fn certificates_are_listed_by_whether_something_names_them() {
            let root = xml::parse(
                "<config><shared><certificate><entry name='used'><common-name>a</common-name>\
                 </entry><entry name='spare'><common-name>b</common-name></entry></certificate>\
                 <ssl-tls-service-profile><entry name='tls'><certificate>used</certificate>\
                 </entry></ssl-tls-service-profile></shared><devices>\
                 <entry name='localhost.localdomain'/></devices></config>",
            )
            .unwrap();
            let c = convert(&root, &whole(&[])).unwrap();
            assert_eq!(
                c.report.certificates["All"],
                [("used".to_string(), true), ("spare".to_string(), false)]
            );
            assert!(c
                .report
                .unused
                .keys()
                .all(|(_, collection)| *collection != "certificates"));
            let text = c.report.render(false);
            assert!(
                text.contains(
                    "certificates: folder `All` holds 2 certificate(s), converted without \
                     their private keys, and an import never writes a certificate, so the \
                     tenant must have the ones that are used. Named by converted objects: \
                     `used`. Not named through a field the conversion follows: `spare`\n"
                ),
                "{text}"
            );
        }
    }

    /// Security review of item 46.
    mod rev46_sec {
        use super::*;

        fn whole(exclude: &[&str]) -> Options {
            Options {
                shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
                exclude: exclude.iter().map(|e| e.to_string()).collect(),
                ..Options::default()
            }
        }

        fn unused(c: &Converted, folder: &str, collection: &'static str) -> Vec<String> {
            let found = c.report.unused.get(&(folder.to_string(), collection));
            found.into_iter().flatten().cloned().collect()
        }

        /// `shared` and one device group `DG` that references the template
        /// `T`, whose `config/shared` and network config are given.
        fn with_template(shared: &str, group: &str, t_shared: &str, t_network: &str) -> Element {
            xml::parse(&format!(
                "<config><shared>{shared}</shared><devices>\
                 <entry name='localhost.localdomain'><device-group><entry name='DG'>\
                 <reference-templates><member>T</member></reference-templates>{group}</entry>\
                 </device-group><template><entry name='T'><config><shared>{t_shared}</shared>\
                 <devices><entry name='localhost.localdomain'><network>{t_network}</network>\
                 </entry></devices></config></entry></template></entry></devices><readonly>\
                 <devices><entry name='localhost.localdomain'><device-group><entry name='DG'/>\
                 </device-group></entry></devices></readonly></config>"
            ))
            .unwrap()
        }

        /// `a-dyn` is a member of the dynamic group `g-dyn` through its tag,
        /// and the rule `R` matches on `g-dyn`. `reach` knows that (the
        /// address is not `unused`), but the warning of `--exclude` follows
        /// `named_by` alone, so leaving the address out shrinks the group a
        /// rule matches on without a word.
        #[test]
        fn rev46_sec_excluding_a_member_of_a_dynamic_group_gets_a_warning() {
            let plain = convert(&tree("'t-dyn'", ""), &whole(&[])).unwrap();
            assert!(!unused(&plain, "All", "addresses").contains(&"a-dyn".to_string()));
            let c = convert(&tree("'t-dyn'", ""), &whole(&["addresses/a-dyn"])).unwrap();
            let text = c.report.render(true);
            let warned = text.lines().any(|l| {
                l.starts_with("warning:")
                    && l.contains("All/addresses/a-dyn")
                    && l.contains("g-dyn")
            });
            assert!(warned, "{text}");
        }

        /// The same for the tag itself: the filter of `g-dyn` names `t-dyn`
        /// and the warning names only the address that carries the tag.
        #[test]
        fn rev46_sec_excluding_a_tag_a_dynamic_filter_names_warns_about_the_group() {
            let c = convert(&tree("'t-dyn'", ""), &whole(&["tags/t-dyn"])).unwrap();
            let text = c.report.render(true);
            let warned = text.lines().any(|l| {
                l.starts_with("warning:") && l.contains("All/tags/t-dyn") && l.contains("g-dyn")
            });
            assert!(warned, "{text}");
        }

        /// The device group overrides the shared address `X` with a narrow
        /// one, and its rule matches on `X`. With the group's `X` left out
        /// the snapshot still holds the shared `X`, which the folder lists
        /// as a copy, so an import creates the rule and it matches the
        /// shared (wider) object. The warning says the opposite: that the
        /// rule is created only when the tenant has an object of that name.
        #[test]
        fn rev46_sec_an_exclusion_that_uncovers_an_object_above_says_so() {
            let root = xml::parse(&format!(
                "<config><shared><address><entry name='X'><ip-netmask>10.0.0.0/8</ip-netmask>\
                 </entry></address></shared><devices><entry name='localhost.localdomain'>\
                 <device-group><entry name='DG'><address><entry name='X'>\
                 <ip-netmask>10.1.1.1/32</ip-netmask></entry></address>{}</entry>\
                 </device-group></entry></devices><readonly><devices>\
                 <entry name='localhost.localdomain'><device-group><entry name='DG'/>\
                 </device-group></entry></devices></readonly></config>",
                rule("R", &["X"], "")
            ))
            .unwrap();
            let c = convert(&root, &whole(&["DG/addresses/X"])).unwrap();
            // The file of DG still lists an `X`: the copy of the shared one.
            let file = c
                .files
                .iter()
                .find(|(d, n, _)| d == "DG" && *n == "addresses")
                .unwrap();
            assert!(file.2.iter().any(|v| v["name"] == "X"));
            let text = c.report.render(true);
            let line = text
                .lines()
                .find(|l| l.starts_with("warning:") && l.contains("DG/addresses/X"))
                .unwrap_or_else(|| panic!("{text}"));
            assert!(line.contains("All/addresses/X"), "{line}");
            assert!(!line.contains("only when the tenant has"), "{line}");
        }

        /// A loopback interface names an interface management profile. The
        /// registry follows that field for ethernet interfaces only, so the
        /// profile is listed as `unused`, and leaving it out gets no warning.
        #[test]
        fn rev46_sec_a_management_profile_a_loopback_names_is_not_unused() {
            let network = "<interface><loopback><units><entry name='loopback.1'>\
                           <interface-management-profile>MGMT</interface-management-profile>\
                           </entry></units></loopback></interface><profiles>\
                           <interface-management-profile><entry name='MGMT'><ping>yes</ping>\
                           <permitted-ip><entry name='10.0.0.0/8'/></permitted-ip></entry>\
                           </interface-management-profile></profiles>";
            let c = convert(&with_template("", "", "", network), &whole(&[])).unwrap();
            let loopbacks: Vec<&Value> = c
                .files
                .iter()
                .filter(|(_, n, _)| *n == "loopback-interfaces")
                .flat_map(|(_, _, items)| items)
                .collect();
            assert!(
                loopbacks
                    .iter()
                    .any(|l| l["interface_management_profile"] == "MGMT"),
                "{loopbacks:?}"
            );
            let all: Vec<_> = c.report.unused.iter().collect();
            assert!(
                c.report
                    .unused
                    .iter()
                    .all(|((_, collection), _)| *collection != "interface-management-profiles"),
                "{all:?}"
            );
        }

        #[test]
        fn rev46_sec_excluding_a_management_profile_a_loopback_names_gets_a_warning() {
            let network = "<interface><loopback><units><entry name='loopback.1'>\
                           <interface-management-profile>MGMT</interface-management-profile>\
                           </entry></units></loopback></interface><profiles>\
                           <interface-management-profile><entry name='MGMT'><ping>yes</ping>\
                           </entry></interface-management-profile></profiles>";
            let c = convert(
                &with_template("", "", "", network),
                &whole(&["interface-management-profiles/MGMT"]),
            )
            .unwrap();
            let text = c.report.render(true);
            assert!(text.contains("--exclude left out"), "{text}");
        }

        /// A log forwarding profile of `shared` sends to a syslog server
        /// profile that the template of `DG` defines. `place_dependents`
        /// (which runs after `note_unused`) moves the forwarding profile to
        /// `DG`, where it names the server profile; but names are resolved
        /// upward only and before that move, so the server profile is listed
        /// as `unused` and its exclusion gets no warning.
        #[test]
        fn rev46_sec_a_template_object_named_from_above_is_not_unused() {
            // A rule uses the forwarding profile. (The review's form had no
            // rule, so the profile was unused itself, and the server profile
            // that only an unused object names is unused too.)
            let logged = rule("R", &["any"], "").replace(
                "<action>allow</action>",
                "<action>allow</action><log-setting>LFP</log-setting>",
            );
            let shared = format!(
                "<log-settings><profiles><entry name='LFP'><match-list>\
                 <entry name='all'><log-type>traffic</log-type><filter>All Logs</filter>\
                 <send-syslog><member>SYS</member></send-syslog></entry></match-list>\
                 </entry></profiles></log-settings>{logged}"
            );
            let t_shared = "<log-settings><syslog><entry name='SYS'><server><entry name='s1'>\
                            <server>192.0.2.80</server></entry></server></entry></syslog>\
                            </log-settings>";
            let c = convert(&with_template(&shared, "", t_shared, ""), &whole(&[])).unwrap();
            // The forwarding profile ends up in DG, next to the server
            // profile it sends to.
            let profiles: Vec<&Value> = c
                .files
                .iter()
                .filter(|(d, n, _)| d == "DG" && *n == "log-forwarding-profiles")
                .flat_map(|(_, _, items)| items)
                .collect();
            assert!(
                profiles
                    .iter()
                    .any(|p| p["folder"] == "DG" && p["match_list"][0]["send_syslog"][0] == "SYS"),
                "{profiles:?}"
            );
            let all: Vec<_> = c.report.unused.iter().collect();
            assert!(
                c.report
                    .unused
                    .iter()
                    .all(|((_, collection), _)| *collection != "syslog-server-profiles"),
                "{all:?}"
            );
        }

        #[test]
        fn rev46_sec_excluding_a_template_object_named_from_above_gets_a_warning() {
            let shared = "<log-settings><profiles><entry name='LFP'><match-list>\
                          <entry name='all'><log-type>traffic</log-type><filter>All Logs</filter>\
                          <send-syslog><member>SYS</member></send-syslog></entry></match-list>\
                          </entry></profiles></log-settings>";
            let t_shared = "<log-settings><syslog><entry name='SYS'><server><entry name='s1'>\
                            <server>192.0.2.80</server></entry></server></entry></syslog>\
                            </log-settings>";
            let c = convert(
                &with_template(shared, "", t_shared, ""),
                &whole(&["syslog-server-profiles/SYS"]),
            )
            .unwrap();
            let text = c.report.render(true);
            assert!(text.contains("--exclude left out"), "{text}");
        }

        /// The certificate an IKE gateway authenticates with is in use, and
        /// the `certificates:` line says `Not named`.
        #[test]
        fn rev46_sec_the_certificate_of_an_ike_gateway_is_named() {
            let t_shared = "<certificate><entry name='vpn-cert'><common-name>vpn</common-name>\
                            </entry></certificate>";
            let network = "<ike><gateway><entry name='GW'><authentication><certificate>\
                           <local-certificate><name>vpn-cert</name></local-certificate>\
                           </certificate></authentication><peer-address><ip>198.51.100.1</ip>\
                           </peer-address></entry></gateway></ike>";
            let c = convert(&with_template("", "", t_shared, network), &whole(&[])).unwrap();
            let gateways: Vec<&Value> = c
                .files
                .iter()
                .filter(|(_, n, _)| *n == "ike-gateways")
                .flat_map(|(_, _, items)| items)
                .collect();
            assert!(
                gateways.iter().any(|g| {
                    g["authentication"]["certificate"]["local_certificate"]
                        ["local_certificate_name"]
                        == "vpn-cert"
                }),
                "{gateways:?}"
            );
            let certs: Vec<&(String, bool)> = c.report.certificates.values().flatten().collect();
            assert_eq!(certs, [&("vpn-cert".to_string(), true)]);
        }

        /// Leaving a deny rule out makes the converted policy allow what
        /// Panorama denied. The output lists the rule among the excluded
        /// objects, in the same line and words as an unused address, and
        /// no `warning:` line says that a rule is gone from the policy.
        #[test]
        fn rev46_sec_an_excluded_rule_gets_a_warning_of_its_own() {
            let deny = rule("DENY-BAD", &["a-used"], "").replace("allow", "deny");
            let root = xml::parse(&format!(
                "<config><shared><address>{}</address>{deny}</shared><devices>\
                 <entry name='localhost.localdomain'/></devices></config>",
                addr("a-used", "")
            ))
            .unwrap();
            let c = convert(&root, &whole(&["security-rules/DENY-BAD"])).unwrap();
            assert_eq!(c.report.excluded, ["All/security-rules/DENY-BAD"]);
            let text = c.report.render(false);
            let said = text
                .lines()
                .any(|l| l.starts_with("warning:") && l.contains("DENY-BAD"));
            assert!(said, "{text}");
        }
    }

    /// Mutation review of item 46.
    mod rev46_mut {
        use super::*;

        fn whole(exclude: &[&str]) -> Options {
            Options {
                shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
                exclude: exclude.iter().map(|e| e.to_string()).collect(),
                ..Options::default()
            }
        }

        fn refused(exclude: &[&str]) -> String {
            let result = convert(&tree("'t-dyn'", ""), &whole(exclude));
            format!("{:#}", result.err().expect("an error"))
        }

        fn unused(c: &Converted, folder: &str, collection: &'static str) -> Vec<String> {
            let found = c.report.unused.get(&(folder.to_string(), collection));
            found.into_iter().flatten().cloned().collect()
        }

        /// A tag of the name `t-used` in DG-A too, which the rule of DG-A
        /// then means.
        const OWN_TAG: &str = "<tag><entry name='t-used'><color>color1</color></entry></tag>";

        /// A bidi override, which XML allows in a name and a terminal must
        /// not get.
        const RLO: char = '\u{202e}';

        #[test]
        fn rev46_mut_a_value_with_a_folder_needs_a_name() {
            let e = format!("{:#}", exclusion("DG-A/addresses/").unwrap_err());
            assert!(e.contains("is not <collection>/<name> or"), "{e}");
            let e = refused(&["DG-A/addresses/"]);
            assert!(e.contains("is not <collection>/<name> or"), "{e}");
        }

        /// A settings object has no name, and `settings` is the word for it.
        #[test]
        fn rev46_mut_a_settings_object_is_left_out_by_the_word_settings() {
            let root = xml::parse(
                "<config><shared><ssl-decrypt><forward-trust-certificate><rsa>CA</rsa>\
                 </forward-trust-certificate></ssl-decrypt></shared><devices>\
                 <entry name='localhost.localdomain'/></devices></config>",
            )
            .unwrap();
            let kept = convert(&root, &whole(&[])).unwrap();
            let held = |c: &Converted| {
                c.files
                    .iter()
                    .any(|(_, n, items)| *n == "ssl-decryption-settings" && !items.is_empty())
            };
            assert!(held(&kept));
            let c = convert(&root, &whole(&["ssl-decryption-settings/settings"])).unwrap();
            assert!(!held(&c));
            assert_eq!(c.report.excluded, ["All/ssl-decryption-settings/settings"]);
            let c = convert(&root, &whole(&["All/ssl-decryption-settings/settings"])).unwrap();
            assert!(!held(&c));
        }

        /// A rule that is left out with the address it names is no reason
        /// for a warning about that address.
        #[test]
        fn rev46_mut_a_referrer_that_is_left_out_too_gets_no_warning() {
            let c = convert(
                &tree("'t-dyn'", ""),
                &whole(&["DG-B/addresses/own-b", "DG-B/security-rules/RB"]),
            )
            .unwrap();
            assert_eq!(
                c.report.excluded,
                ["DG-B/addresses/own-b", "DG-B/security-rules/RB"]
            );
            let text = c.report.render(true);
            assert!(!text.contains("still name(s)"), "{text}");
        }

        /// A name resolves in the nearest folder: the rule of DG-A means
        /// the tag of DG-A, so the tag of the same name above is not named
        /// by it, for the warning and for the unused list.
        #[test]
        fn rev46_mut_a_name_means_the_object_of_the_nearest_folder() {
            let c = convert(&tree("'t-dyn'", OWN_TAG), &whole(&[])).unwrap();
            assert_eq!(unused(&c, "All", "tags"), ["t-other", "t-unused", "t-used"]);
            assert_eq!(unused(&c, "DG-A", "tags"), Vec::<String>::new());

            let c = convert(&tree("'t-dyn'", OWN_TAG), &whole(&["All/tags/t-used"])).unwrap();
            assert_eq!(c.report.excluded, ["All/tags/t-used"]);
            let text = c.report.render(true);
            assert!(!text.contains("--exclude left out"), "{text}");

            let c = convert(&tree("'t-dyn'", OWN_TAG), &whole(&["DG-A/tags/t-used"])).unwrap();
            assert_eq!(c.report.excluded, ["DG-A/tags/t-used"]);
            let text = c.report.render(true);
            assert!(
                text.contains(
                    "warning: --exclude left out DG-A/tags/t-used, which DG-A/security-rules/R \
                     still name(s);"
                ),
                "{text}"
            );
        }

        /// A value without a folder leaves the object out of every folder
        /// that holds it, and the list is sorted.
        #[test]
        fn rev46_mut_a_value_without_a_folder_covers_every_folder_and_the_list_is_sorted() {
            let c = convert(&tree("'t-dyn'", OWN_TAG), &whole(&["tags/t-used"])).unwrap();
            assert_eq!(c.report.excluded, ["All/tags/t-used", "DG-A/tags/t-used"]);
            assert!(!own(&c, "All", "tags").contains(&"t-used".to_string()));
            assert_eq!(own(&c, "DG-A", "tags"), Vec::<String>::new());

            let c = convert(
                &tree("'t-dyn'", ""),
                &whole(&[
                    "addresses/p-unused",
                    "addresses/own-b",
                    "addresses/own-a",
                    "addresses/a-unused",
                ]),
            )
            .unwrap();
            assert_eq!(
                c.report.excluded,
                [
                    "All/addresses/a-unused",
                    "DG-A/addresses/own-a",
                    "DG-B/addresses/own-b",
                    "DG-P/addresses/p-unused"
                ]
            );
        }

        /// With `--shared-needed` only a folder's own objects are kept by
        /// what names them, counted from the first; its template objects
        /// stay. An exclusion of an own object lowers that count by one and
        /// an exclusion of a template object leaves it.
        #[test]
        fn rev46_mut_an_exclusion_keeps_the_line_between_own_and_template_objects() {
            let root = xml::parse(&format!(
                "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG-P'><reference-templates><member>T-P</member>\
                 </reference-templates><log-settings><syslog><entry name='own-1'><server/>\
                 </entry><entry name='own-2'><server/></entry></syslog></log-settings></entry>\
                 <entry name='DG-A'>{}</entry></device-group><template><entry name='T-P'>\
                 <config><shared><log-settings><syslog><entry name='tpl-1'><server/></entry>\
                 <entry name='tpl-2'><server/></entry></syslog></log-settings></shared>\
                 </config></entry></template></entry></devices><readonly><devices>\
                 <entry name='localhost.localdomain'><device-group><entry name='DG-P'/>\
                 <entry name='DG-A'><parent-dg>DG-P</parent-dg></entry></device-group></entry>\
                 </devices></readonly></config>",
                rule("R", &["any"], "")
            ))
            .unwrap();
            let with = |exclude: &[&str]| {
                let opts = Options {
                    exclude: exclude.iter().map(|e| e.to_string()).collect(),
                    ..needed(&["DG-A"])
                };
                let c = convert(&root, &opts).unwrap();
                own(&c, "DG-P", "syslog-server-profiles")
            };
            assert_eq!(with(&[]), ["tpl-1", "tpl-2"]);
            assert_eq!(with(&["syslog-server-profiles/own-1"]), ["tpl-1", "tpl-2"]);
            assert_eq!(with(&["syslog-server-profiles/tpl-1"]), ["tpl-2"]);
            assert_eq!(
                with(&[
                    "syslog-server-profiles/own-2",
                    "syslog-server-profiles/tpl-2"
                ]),
                ["tpl-1"]
            );
        }

        /// `--exclude` works before `--shared-needed` decides what is
        /// needed, and the unused list is made after it.
        #[test]
        fn rev46_mut_an_exclusion_comes_before_shared_needed_and_the_unused_list_after() {
            let opts = Options {
                exclude: vec!["DG-A/security-rules/R".to_string()],
                ..needed(&["DG-A"])
            };
            let c = convert(&tree("'t-dyn'", ""), &opts).unwrap();
            assert_eq!(own(&c, "All", "addresses"), ["a-rule"]);
            assert_eq!(own(&c, "DG-P", "addresses"), Vec::<String>::new());

            let c = convert(&tree("'t-dyn'", ""), &needed(&["DG-A"])).unwrap();
            assert!(own(&c, "All", "addresses").contains(&"a-used".to_string()));
            let above: Vec<_> = c
                .report
                .unused
                .iter()
                .filter(|((folder, _), _)| folder == "All" || folder == "DG-P")
                .collect();
            assert!(above.is_empty(), "{above:?}");
        }

        /// Services, service groups, and profile groups are kinds that do
        /// something only when they are named.
        #[test]
        fn rev46_mut_services_and_profile_groups_nothing_names_are_unused() {
            let more = "<service><entry name='s-unused'><protocol><tcp><port>80</port></tcp>\
                        </protocol></entry><entry name='s-member'><protocol><tcp><port>81</port>\
                        </tcp></protocol></entry></service><service-group>\
                        <entry name='sg-unused'><members><member>s-member</member></members>\
                        </entry></service-group><profile-group><entry name='pg-unused'>\
                        <url-filtering><member>default</member></url-filtering></entry>\
                        </profile-group>";
            let c = convert(&tree("'t-dyn'", more), &whole(&[])).unwrap();
            assert_eq!(own(&c, "DG-A", "services"), ["s-member", "s-unused"]);
            assert_eq!(own(&c, "DG-A", "profile-groups"), ["pg-unused"]);
            assert_eq!(unused(&c, "DG-A", "services"), ["s-member", "s-unused"]);
            assert_eq!(unused(&c, "DG-A", "service-groups"), ["sg-unused"]);
            assert_eq!(unused(&c, "DG-A", "profile-groups"), ["pg-unused"]);
        }

        /// Every kind is a collection of the registry that is no rulebase
        /// and no settings object, and is listed once.
        #[test]
        fn rev46_mut_every_referenced_kind_is_a_named_collection_that_is_no_rulebase() {
            let mut seen = BTreeSet::new();
            for kind in REFERENCED_KINDS {
                let (_, c) = client::collection_named(kind).expect(kind);
                assert!(c.rulebase().is_none(), "{kind}");
                assert!(c.identity != client::Identity::Single, "{kind}");
                assert!(seen.insert(*kind), "{kind} twice");
            }
            for kind in [
                "addresses",
                "address-groups",
                "services",
                "service-groups",
                "tags",
                "certificates",
                "profile-groups",
                "log-forwarding-profiles",
                "url-access-profiles",
            ] {
                assert!(REFERENCED_KINDS.contains(&kind), "{kind}");
            }
        }

        /// The report lines of a report that holds nothing of item 46, and
        /// the words for an empty certificate list.
        #[test]
        fn rev46_mut_the_report_says_nothing_about_what_it_does_not_hold() {
            for verbose in [false, true] {
                let text = Report::default().render(verbose);
                assert!(!text.contains("excluded:"), "{text}");
                assert!(!text.contains("unused:"), "{text}");
                assert!(!text.contains("certificates:"), "{text}");
            }
            let mut report = Report::default();
            report
                .certificates
                .insert("A".to_string(), vec![("c1".to_string(), true)]);
            report
                .certificates
                .insert("B".to_string(), vec![("c2".to_string(), false)]);
            let text = report.render(false);
            assert!(
                text.contains("folder `A` holds 1 certificate(s),"),
                "{text}"
            );
            assert!(
                text.contains(
                    "Named by converted objects: `c1`. Not named through a field the \
                     conversion follows: none\n"
                ),
                "{text}"
            );
            assert!(
                text.contains(
                    "Named by converted objects: none. Not named through a field the \
                     conversion follows: `c2`\n"
                ),
                "{text}"
            );
        }

        /// The short report counts the unused objects and names none, and
        /// the count is of objects, not of places.
        #[test]
        fn rev46_mut_the_short_report_counts_unused_objects_and_lists_none() {
            let mut report = Report::default();
            report.unused.insert(
                ("All".to_string(), "addresses"),
                ["a".to_string(), "b".to_string()].into(),
            );
            report
                .unused
                .insert(("All".to_string(), "tags"), ["t".to_string()].into());
            let short = report.render(false);
            assert!(
                short.contains("unused: 3 object(s) that nothing in use names"),
                "{short}"
            );
            assert!(!short.contains("unused: All/"), "{short}");
            assert!(!short.contains("In use is"), "{short}");
            let full = report.render(true);
            assert!(full.contains("unused: All/addresses: nothing in use names `a`, `b` "));
            assert!(full.contains("unused: All/tags: nothing in use names `t` "));
            assert!(!full.contains("object(s) that nothing"), "{full}");
        }

        /// A name from the config goes through `printable` in each of the
        /// three report blocks.
        #[test]
        fn rev46_mut_names_in_the_report_blocks_are_escaped() {
            let name = format!("x{RLO}y");
            let mut report = Report::default();
            report.excluded.push(format!("All/addresses/{name}"));
            let folder = format!("F{RLO}");
            report
                .certificates
                .insert(folder.clone(), vec![(name.clone(), false)]);
            report
                .unused
                .insert((folder, "addresses"), [name.clone()].into());
            let text = report.render(true);
            assert!(!text.contains(RLO), "{text:?}");
            assert!(
                text.contains("certificates: folder `F\\u{202e}` holds"),
                "{text}"
            );
            assert!(
                text.contains("unused: F\\u{202e}/addresses: nothing"),
                "{text}"
            );
            assert!(
                text.contains("--exclude: All/addresses/x\\u{202e}y\n"),
                "{text}"
            );
            assert!(
                text.contains("conversion follows: `x\\u{202e}y`\n"),
                "{text}"
            );
            assert!(text.contains("names `x\\u{202e}y` through"), "{text}");
        }

        /// A name from the config or from the command line goes through
        /// `printable` in the warning and in each error.
        #[test]
        fn rev46_mut_names_in_the_warning_and_the_errors_are_escaped() {
            let address = format!("a{RLO}b");
            let rule_name = format!("R{RLO}");
            let root = xml::parse(&format!(
                "<config><shared><address>{}</address>{}</shared><devices>\
                 <entry name='localhost.localdomain'/></devices></config>",
                addr(&address, ""),
                rule(&rule_name, &[&address], "")
            ))
            .unwrap();
            let value = format!("addresses/{address}");
            let c = convert(&root, &whole(&[&value])).unwrap();
            let text = c.report.render(true);
            assert!(!text.contains(RLO), "{text:?}");
            assert!(
                text.contains(
                    "warning: --exclude left out All/addresses/a\\u{202e}b, which \
                     All/security-rules/R\\u{202e} still name(s);"
                ),
                "{text}"
            );
            for bad in [
                format!("{RLO}"),
                format!("no{RLO}/x"),
                format!("No{RLO}where/addresses/own-a"),
                format!("addresses/x{RLO}"),
                format!("DG-A/addresses/x{RLO}"),
            ] {
                let e = refused(&[&bad]);
                assert!(!e.contains(RLO), "{e:?}");
                assert!(e.contains("\\u{202e}"), "{e}");
            }
            let e = refused(&[&format!("No{RLO}where/addresses/own-a")]);
            assert!(
                e.contains("the conversion has no folder `No\\u{202e}where`"),
                "{e}"
            );
        }
    }

    #[test]
    fn only_what_the_selection_and_the_kept_rules_name_is_kept_above() {
        let c = convert(&tree("'t-dyn' or t-none", ""), &needed(&["DG-A"])).unwrap();
        assert_eq!(
            own(&c, "All", "addresses"),
            ["a-chain", "a-dyn", "a-rule", "a-used"]
        );
        assert_eq!(own(&c, "All", "address-groups"), ["g-chain", "g-dyn"]);
        assert_eq!(own(&c, "All", "tags"), ["t-dyn", "t-used"]);
        assert_eq!(own(&c, "All", "security-rules"), ["SR"]);
        assert_eq!(own(&c, "DG-P", "addresses"), ["p-used"]);
        // Template config of a group above keeps today's behavior.
        assert_eq!(own(&c, "DG-P", "loopback-interfaces").len(), 1);
        assert_eq!(own(&c, "DG-A", "addresses"), ["own-a"]);
        assert_eq!(c.report.roles.get("All").copied(), Some(ROLE_NEEDED));
        assert_eq!(c.report.roles.get("DG-P").copied(), Some(ROLE_NEEDED));
        assert_eq!(c.report.roles.get("DG-A").copied(), Some(ROLE_SELECTED));
        let text = c.report.render(false);
        assert!(
            text.contains("All (from shared, above a selected device group, needed objects only)"),
            "{text}"
        );
        assert!(
            text.contains(
                "note: --shared-needed: folder `All` keeps 8 of its 12 objects, the ones the \
                 selected folders and the kept rules name, and leaves out 4"
            ),
            "{text}"
        );
        assert!(
            text.contains("note: --shared-needed: folder `DG-P` keeps 1 of its 2 objects"),
            "{text}"
        );
        assert!(
            text.contains("note: the dynamic address group(s) `g-dyn`"),
            "{text}"
        );
        assert!(!text.contains("left out: All/addresses"), "{text}");
        let verbose = c.report.render(true);
        assert!(
            verbose.contains("left out: All/addresses (--shared-needed): `a-other`, `a-unused`\n"),
            "{verbose}"
        );
        assert!(
            verbose.contains("left out: All/tags (--shared-needed): `t-other`, `t-unused`\n"),
            "{verbose}"
        );
    }

    #[test]
    fn without_the_flag_the_folders_above_are_converted_in_full() {
        let opts = Options {
            shared_needed: false,
            ..needed(&["DG-A"])
        };
        let c = convert(&tree("'t-dyn'", ""), &opts).unwrap();
        assert_eq!(own(&c, "All", "addresses").len(), 6);
        assert_eq!(own(&c, "DG-P", "addresses").len(), 2);
        assert_eq!(c.report.roles.get("All").copied(), Some(ROLE_ABOVE));
    }

    #[test]
    fn two_selected_groups_get_one_shared_object_once() {
        let c = convert(&tree("'t-dyn'", ""), &needed(&["DG-A", "DG-B"])).unwrap();
        assert_eq!(
            own(&c, "All", "addresses"),
            ["a-chain", "a-dyn", "a-rule", "a-used"]
        );
        let file = c
            .files
            .iter()
            .find(|(d, n, _)| d == "DG-B" && *n == "addresses")
            .unwrap();
        let copies = file
            .2
            .iter()
            .filter(|v| v["name"] == json!("a-used"))
            .count();
        assert_eq!(copies, 1);
    }

    #[test]
    fn a_filter_that_cannot_be_read_gets_a_warning_and_keeps_nothing_more() {
        let c = convert(&tree("'t-dyn", ""), &needed(&["DG-A"])).unwrap();
        assert_eq!(own(&c, "All", "addresses"), ["a-chain", "a-rule", "a-used"]);
        let text = c.report.render(false);
        assert!(
            text.contains(
                "warning: --shared-needed cannot read the filter of the dynamic address group \
                 `g-dyn`"
            ),
            "{text}"
        );
    }

    #[test]
    fn a_kept_dynamic_user_group_gets_a_note() {
        // Fix pass: the group sits in `shared`, its filter's tag is kept,
        // and the note counts the one kept object with an expression.
        let root = xml::parse(&format!(
            "<config><shared><tag><entry name='t-user'/><entry name='t-unused'/></tag>\
             <dynamic-user-group><entry name='dug'><filter>'t-user'</filter></entry>\
             </dynamic-user-group></shared><devices><entry name='localhost.localdomain'>\
             <device-group><entry name='DG-A'><address>{}</address><pre-rulebase><security>\
             <rules><entry name='R'><from><member>any</member></from><to><member>any</member>\
             </to><source><member>own-a</member></source><source-user><member>dug</member>\
             </source-user><destination><member>any</member></destination><application>\
             <member>any</member></application><service><member>any</member></service>\
             <action>allow</action></entry></rules></security></pre-rulebase></entry>\
             </device-group></entry></devices></config>",
            addr("own-a", "")
        ))
        .unwrap();
        let c = convert(&root, &needed(&["DG-A"])).unwrap();
        assert_eq!(own(&c, "All", "dynamic-user-groups"), ["dug"]);
        assert_eq!(own(&c, "All", "tags"), ["t-user"]);
        let text = c.report.render(false);
        assert!(
            text.contains(
                "note: --shared-needed follows the filters of dynamic user groups and the match \
                 expressions of HIP profiles only to the HIP objects and tags of the folders \
                 above, so what 1 kept object(s) name that way otherwise"
            ),
            "{text}"
        );
    }

    /// sec33: a custom threat signature of `shared` is named by nothing,
    /// yet every anti-spyware profile whose rules cover its severity uses
    /// it. `--shared-needed` leaves it out, so the selected firewalls stop
    /// detecting and dropping that threat: the policy gets weaker and no
    /// create fails. It must be kept (or the conversion must refuse).
    #[test]
    fn sec33_shared_needed_keeps_custom_threat_signatures() {
        let sig = "<threats><spyware><entry name='6900001'><threatname>c2-beacon</threatname>\
                   <severity>critical</severity><direction>both</direction><default-action>\
                   <drop/></default-action></entry></spyware><vulnerability><entry \
                   name='41999'><threatname>vuln-x</threatname><severity>high</severity>\
                   <direction>client2server</direction><affected-host><server>yes</server>\
                   </affected-host><default-action><reset-both/></default-action></entry>\
                   </vulnerability></threats>";
        let doc = format!(
            "<config><shared>{sig}</shared><devices><entry name='localhost.localdomain'>\
             <device-group><entry name='DG-A'><address>{}</address>{}</entry></device-group>\
             </entry></devices></config>",
            addr("own-a", ""),
            rule("R", &["own-a"], "")
        );
        let root = xml::parse(&doc).unwrap();
        // Fix pass: the signatures stay when a kept object uses a profile
        // of their kind, so the rule names a profile group with both kinds;
        // without one they are left out.
        let with_profiles = doc
            .replace(
                "</threats>",
                "</threats><profiles><spyware><entry name='AS'/></spyware><vulnerability>\
                 <entry name='VP'/></vulnerability></profiles><profile-group><entry name='PG'>\
                 <spyware><member>AS</member></spyware><vulnerability><member>VP</member>\
                 </vulnerability></entry></profile-group>",
            )
            .replace(
                "<action>allow</action>",
                "<action>allow</action><profile-setting><group><member>PG</member></group>\
                 </profile-setting>",
            );
        let bare = convert(&root, &needed(&["DG-A"])).unwrap();
        let root = xml::parse(&with_profiles).unwrap();
        let count = |c: &Converted, collection: &str| {
            c.files
                .iter()
                .filter(|(d, n, _)| d == "All" && *n == collection)
                .map(|(_, _, i)| i.len())
                .sum::<usize>()
        };
        let full = convert(
            &root,
            &Options {
                shared_needed: false,
                ..needed(&["DG-A"])
            },
        )
        .unwrap();
        assert_eq!(count(&full, "anti-spyware-signatures"), 1);
        assert_eq!(count(&full, "vulnerability-protection-signatures"), 1);
        assert_eq!(count(&bare, "anti-spyware-signatures"), 0);
        assert_eq!(count(&bare, "vulnerability-protection-signatures"), 0);
        let c = convert(&root, &needed(&["DG-A"])).unwrap();
        assert_eq!(
            count(&c, "anti-spyware-signatures"),
            1,
            "{}",
            c.report.render(true)
        );
        assert_eq!(
            count(&c, "vulnerability-protection-signatures"),
            1,
            "{}",
            c.report.render(true)
        );
    }

    /// sec33: each kept dynamic address group walks every address and
    /// address group of the folders above, so a config with many dynamic
    /// groups costs groups times addresses.
    #[test]
    fn sec33_shared_needed_with_many_dynamic_groups_converts_in_a_few_seconds() {
        let mut shared = String::from("<shared><address>");
        for i in 0..20_000 {
            shared.push_str(&format!(
                "<entry name='a{i}'><fqdn>h{i}.example.com</fqdn><tag><member>t{}</member>\
                 </tag></entry>",
                i % 100
            ));
        }
        shared.push_str("</address><address-group>");
        for j in 0..2_000 {
            shared.push_str(&format!(
                "<entry name='g{j}'><dynamic><filter>'t{}'</filter></dynamic></entry>",
                j % 100
            ));
        }
        shared.push_str("</address-group></shared>");
        let members: Vec<String> = (0..2_000).map(|j| format!("g{j}")).collect();
        let members: Vec<&str> = members.iter().map(String::as_str).collect();
        let doc = format!(
            "<config>{shared}<devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG-A'>{}</entry></device-group></entry></devices></config>",
            rule("R", &members, "")
        );
        let root = xml::parse(&doc).unwrap();
        let started = std::time::Instant::now();
        convert(&root, &needed(&["DG-A"])).unwrap();
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_secs(20), "took {took:?}");
    }

    /// Mutation review: a profile group names the DNS security profile of
    /// the name of its anti-spyware profile, and a `$` value names a
    /// variable. (Until item 46 the anti-spyware profile itself named that
    /// DNS security profile; the group does, because `link_profiles` gives
    /// the profile to the group.)
    #[test]
    fn mut33_a_spyware_profile_names_its_dns_profile_and_a_dollar_value_a_variable() {
        let named = named_by("anti-spyware-profiles", &json!({"name": "AS"}));
        assert!(
            !named.iter().any(|(to, _)| *to == ["dns-security-profiles"]),
            "{named:?}"
        );
        let named = named_by("profile-groups", &json!({"name": "G", "spyware": ["AS"]}));
        assert!(
            named
                .iter()
                .any(|(to, n)| *to == ["dns-security-profiles"] && n == "AS"),
            "{named:?}"
        );
        let named = named_by("addresses", &json!({"name": "a", "fqdn": "$host"}));
        assert!(
            named
                .iter()
                .any(|(to, n)| *to == [VARIABLES] && n == "$host"),
            "{named:?}"
        );
    }

    /// Mutation review: a tag that only a kept dynamic group's filter names,
    /// and that no kept address carries, is kept.
    #[test]
    fn mut33_a_tag_only_a_filter_names_is_kept() {
        let c = convert(&tree("'t-dyn' or 't-unused'", ""), &needed(&["DG-A"])).unwrap();
        assert_eq!(own(&c, "All", "tags"), ["t-dyn", "t-unused", "t-used"]);
    }

    /// Mutation review: a bare word in a filter is a tag.
    #[test]
    fn mut33_a_bare_word_in_a_filter_is_a_tag() {
        let c = convert(&tree("t-other or 't-dyn'", ""), &needed(&["DG-A"])).unwrap();
        let addresses = own(&c, "All", "addresses");
        assert!(addresses.contains(&"a-other".to_string()), "{addresses:?}");
        assert!(addresses.contains(&"a-dyn".to_string()), "{addresses:?}");
        assert!(own(&c, "All", "tags").contains(&"t-other".to_string()));
    }

    /// Mutation review: a filter with an open parenthesis cannot be read.
    #[test]
    fn mut33_a_filter_with_an_open_parenthesis_cannot_be_read() {
        let c = convert(&tree("('t-dyn'", ""), &needed(&["DG-A"])).unwrap();
        assert_eq!(own(&c, "All", "addresses"), ["a-chain", "a-rule", "a-used"]);
        assert!(c
            .report
            .render(false)
            .contains("warning: --shared-needed cannot read the filter"));
    }

    /// Mutation review: a name resolves in the nearest folder above, so of
    /// two objects of one name only the nearer one is kept.
    #[test]
    fn mut33_a_name_keeps_the_nearest_object_of_that_name() {
        let root = xml::parse(&format!(
            "<config><shared><address>{}</address></shared><devices>\
             <entry name='localhost.localdomain'><device-group>\
             <entry name='DG-P'><address>{}</address></entry>\
             <entry name='DG-A'>{}</entry></device-group></entry></devices><readonly>\
             <devices><entry name='localhost.localdomain'><device-group><entry name='DG-P'/>\
             <entry name='DG-A'><parent-dg>DG-P</parent-dg></entry></device-group></entry>\
             </devices></readonly></config>",
            addr("dup", ""),
            addr("dup", ""),
            rule("R", &["dup"], "")
        ))
        .unwrap();
        let c = convert(&root, &needed(&["DG-A"])).unwrap();
        assert_eq!(own(&c, "DG-P", "addresses"), ["dup"]);
        assert!(own(&c, "All", "addresses").is_empty());
    }

    /// Mutation review: the note counts every kept object with an
    /// expression the walk does not follow, HIP profiles included.
    #[test]
    fn mut33_the_expression_note_counts_hip_profiles_too() {
        let more = "<dynamic-user-group><entry name='dug'><filter>'x'</filter></entry>\
                    </dynamic-user-group><hip-profiles><entry name='hip'>\
                    <match>\"HIP-X\"</match></entry></hip-profiles>";
        let c = convert(&tree("'t-dyn'", more), &needed(&["DG-A"])).unwrap();
        let text = c.report.render(false);
        assert!(text.contains("so what 2 kept object(s) name"), "{text}");
    }
}

/// Item 33: a folder path in `--map-device-group`, and `--create-parents`.
#[cfg(test)]
mod paths33 {
    use super::*;
    use crate::import::{self, Consent, Limits, Mode};
    use crate::json::json;
    use crate::scratch::Scratch;
    use crate::sim::{Home, Sim};

    /// `shared` with the address `S`, DG-TOP with `X` and `T`, and DG-CHILD
    /// below DG-TOP.
    fn tree() -> Element {
        xml::parse(
            "<config><shared><address><entry name='S'><fqdn>s.example.com</fqdn></entry>\
             </address></shared><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG-TOP'><address><entry name='X'><fqdn>x.example.com</fqdn></entry>\
             <entry name='T'><fqdn>t.example.com</fqdn></entry></address><address-group>\
             <entry name='G'><static><member>X</member></static></entry></address-group></entry>\
             <entry name='DG-CHILD'><address><entry name='C'><fqdn>c.example.com</fqdn>\
             </entry></address></entry></device-group></entry></devices><readonly><devices>\
             <entry name='localhost.localdomain'><device-group><entry name='DG-TOP'/>\
             <entry name='DG-CHILD'><parent-dg>DG-TOP</parent-dg></entry></device-group>\
             </entry></devices></readonly></config>",
        )
        .unwrap()
    }

    fn mapped(maps: &[(&str, &str)], create: bool) -> Options {
        Options {
            shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
            device_groups: maps
                .iter()
                .map(|(f, t)| (f.to_string(), t.to_string()))
                .collect(),
            create_parents: create,
            ..Options::default()
        }
    }

    fn definitions(c: &Converted) -> Vec<(String, String)> {
        let setup = c
            .files
            .iter()
            .find(|(d, _, _)| d == "tenant/setup")
            .unwrap();
        let mut out: Vec<(String, String)> = setup
            .2
            .iter()
            .map(|v| {
                (
                    v["name"].as_str().unwrap().to_string(),
                    v["parent"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        out.sort();
        out
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = list
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        out.sort();
        out
    }

    fn failure(opts: &Options) -> String {
        match convert(&tree(), opts) {
            Ok(_) => panic!("converted"),
            Err(e) => format!("{e:#}"),
        }
    }

    #[test]
    fn a_path_puts_the_folder_below_its_next_to_last_element() {
        let c = convert(&tree(), &mapped(&[("DG-TOP", "Cloud-x/aws")], false)).unwrap();
        assert_eq!(
            definitions(&c),
            pairs(&[("aws", "Cloud-x"), ("DG-CHILD", "aws")])
        );
        assert_eq!(c.manifest.filter, ["All", "aws", "DG-CHILD"]);
        // The folder still sees what `shared` defines.
        let file = c
            .files
            .iter()
            .find(|(d, n, _)| d == "aws" && *n == "addresses");
        let names: Vec<(&str, &str)> = file
            .unwrap()
            .2
            .iter()
            .map(|v| (v["name"].as_str().unwrap(), v["folder"].as_str().unwrap()))
            .collect();
        assert!(names.contains(&("S", "All")), "{names:?}");
    }

    #[test]
    fn create_parents_defines_every_element_but_the_first_that_exists() {
        let c = convert(&tree(), &mapped(&[("DG-TOP", "Cloud-x/mid/aws")], true)).unwrap();
        assert_eq!(
            definitions(&c),
            pairs(&[
                ("Cloud-x", "ngfw-shared"),
                ("mid", "Cloud-x"),
                ("aws", "mid"),
                ("DG-CHILD", "aws")
            ])
        );
        for first in ["ngfw-shared", "All"] {
            let path = format!("{first}/mid/aws");
            let c = convert(&tree(), &mapped(&[("DG-TOP", path.as_str())], true)).unwrap();
            assert_eq!(
                definitions(&c),
                pairs(&[("mid", first), ("aws", "mid"), ("DG-CHILD", "aws")]),
                "{first}"
            );
        }
    }

    #[test]
    fn a_child_group_takes_a_path_only_below_the_folder_of_its_parent() {
        let maps = [("DG-TOP", "Cloud-x/aws"), ("DG-CHILD", "aws/kid")];
        let c = convert(&tree(), &mapped(&maps, false)).unwrap();
        assert_eq!(
            definitions(&c),
            pairs(&[("aws", "Cloud-x"), ("kid", "aws")])
        );
        let maps = [("DG-CHILD", "Other/kid")];
        let e = failure(&mapped(&maps, false));
        assert!(
            e.contains("device group `DG-CHILD` is below device group `DG-TOP`"),
            "{e}"
        );
    }

    #[test]
    fn a_bad_path_fails_before_anything_is_written() {
        for (path, says) in [
            ("Cloud-x//aws", "an empty element"),
            ("/aws", "an empty element"),
            ("Cloud-x/", "an empty element"),
            ("a/b/a", "names `a` twice"),
            ("a/b/c/d/e", "has 5 elements"),
            ("Cl@ud/aws", "does not match the SCM pattern"),
            (
                "Mobile Users/aws",
                "`Mobile Users` is a folder every tenant has",
            ),
            ("x/ngfw-shared/aws", "only the first element"),
        ] {
            let e = failure(&mapped(&[("DG-TOP", path)], true));
            assert!(e.contains(says), "{path}: {e}");
        }
        let e = failure(&mapped(&[("DG-TOP", "aws")], true));
        assert!(e.contains("--create-parents"), "{e}");
    }

    #[test]
    fn the_depth_warning_and_the_parent_note_count_the_path() {
        let c = convert(&tree(), &mapped(&[("DG-TOP", "a/b/c/aws")], false)).unwrap();
        let text = c.report.render(false);
        assert!(
            text.contains("warning: folder `DG-CHILD` is at level 5 below `ngfw-shared`"),
            "{text}"
        );
        // One element less puts the child at level 4, which SCM takes.
        let c = convert(&tree(), &mapped(&[("DG-TOP", "a/b/aws")], false)).unwrap();
        let text = c.report.render(false);
        assert!(!text.contains("warning: folder"), "{text}");
        assert!(!text.contains("goes to `a/b/aws`"), "{text}");
        let opts = Options {
            shared_folder: "Cloud-x".to_string(),
            ..mapped(&[("DG-TOP", "Other/aws")], false)
        };
        let text = convert(&tree(), &opts).unwrap().report.render(false);
        assert!(
            text.contains(
                "note: device group `DG-TOP` goes to `Other/aws`, so in the tenant `Other` must \
                 be `Cloud-x` or a folder below it"
            ),
            "{text}"
        );
    }

    #[test]
    fn an_import_creates_the_parents_first_and_leaves_out_what_all_provides() {
        let base = Scratch::new("paths33-import");
        let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All")]);
        sim.seed(
            "addresses",
            Home::folder("All"),
            &json!({"name": "X", "fqdn": "x.example.com"}),
        );
        let only = Options {
            only_groups: vec!["DG-TOP".to_string()],
            ..mapped(&[("DG-TOP", "Cloud-x/aws")], true)
        };
        let dir = base.join("converted");
        let c = convert(&tree(), &only).unwrap();
        crate::export::write_built(&dir, &c.manifest, &c.files).unwrap();
        let limits = Limits {
            map_folders: &[],
            collections: &[],
            snippets: &[],
            with_predefined: false,
            override_inherited: false,
            use_inherited: false,
            brief: false,
        };
        let run = |mode: Mode| {
            let (mut out, mut notices) = (Vec::new(), Vec::new());
            let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
            let r = import::run_for(
                "lab",
                dir.to_str().unwrap(),
                &limits,
                mode,
                &mut connect,
                &mut out,
                &mut notices,
            );
            let out = String::from_utf8(out).unwrap();
            r.unwrap_or_else(|e| panic!("{e:?}\n{out}"));
            out
        };
        let plan = run(Mode::DryRun);
        let parent = plan.find("create tenant setup/folders/Cloud-x\n");
        let child = plan.find("create tenant setup/folders/aws\n");
        assert!(parent.is_some() && parent < child, "{plan}");
        assert!(plan.contains("create aws/addresses/T\n"), "{plan}");
        assert!(!plan.contains("create aws/addresses/X\n"), "{plan}");
        // `G` names `X`, which the new folders list from `All`.
        assert!(plan.contains("create aws/address-groups/G\n"), "{plan}");
        assert!(!plan.contains("names `X`"), "{plan}");
        sim.know(["X", "T", "G", "C"].map(str::to_string));
        run(Mode::Apply(Consent::Yes));
        assert!(sim.written().iter().all(|w| w.status < 300));
        let below = sim.folders_seeing(&Home::folder("Cloud-x"));
        assert!(below.contains(&"aws".to_string()), "{below:?}");
    }

    /// A port the tenant's `ngfw-shared` holds is seen two folders down from
    /// a parent that `--create-parents` defines, so the folder below it
    /// starts from what the tenant lists above.
    #[test]
    fn a_port_taken_above_a_created_parent_holds_back_the_interface() {
        let base = Scratch::new("paths33-port");
        let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All")]);
        sim.seed(
            "ethernet-interfaces",
            Home::folder("ngfw-shared"),
            &json!({"name": "$eth-internet", "default_value": "ethernet1/1", "layer3": {}}),
        );
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/panorama/panorama.xml"
        );
        let root = xml::parse(&std::fs::read_to_string(path).unwrap()).unwrap();
        let opts = Options {
            only_groups: vec!["DG-BRANCH".to_string()],
            ..mapped(&[("DG-BRANCH", "Cloud-x/BR")], true)
        };
        let dir = base.join("converted");
        let c = convert(&root, &opts).unwrap();
        crate::export::write_built(&dir, &c.manifest, &c.files).unwrap();
        let limits = Limits {
            map_folders: &[],
            collections: &[],
            snippets: &[],
            with_predefined: false,
            override_inherited: false,
            use_inherited: false,
            brief: false,
        };
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
        let r = import::run_for(
            "lab",
            dir.to_str().unwrap(),
            &limits,
            Mode::DryRun,
            &mut connect,
            &mut out,
            &mut notices,
        );
        let out = String::from_utf8(out).unwrap();
        r.unwrap_or_else(|e| panic!("{e:?}\n{out}"));
        assert!(
            !out.contains("create BR/ethernet-interfaces/$ethernet1_1\n"),
            "{out}"
        );
        assert!(
            out.contains("? BR/ethernet-interfaces/$ethernet1_1: the tenant's"),
            "{out}"
        );
    }

    /// Mutation review: an element of a path that is also a folder the
    /// conversion makes is refused when it would be defined.
    #[test]
    fn mut33_a_path_element_that_is_a_converted_folder_is_refused() {
        let e = failure(&mapped(&[("DG-TOP", "DG-CHILD/aws")], true));
        assert!(
            e.contains("`DG-CHILD` of the folder path `DG-CHILD/aws` is also a folder"),
            "{e}"
        );
    }

    /// Mutation review: two paths that put one folder below two parents are
    /// refused.
    #[test]
    fn mut33_two_paths_that_disagree_about_a_parent_are_refused() {
        let root = xml::parse(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG-A'/><entry name='DG-B'/></device-group></entry></devices>\
             </config>",
        )
        .unwrap();
        let opts = mapped(&[("DG-A", "a/x/aws"), ("DG-B", "b/x/gcp")], true);
        let e = match convert(&root, &opts) {
            Ok(_) => panic!("converted"),
            Err(e) => format!("{e:#}"),
        };
        assert!(e.contains("put `x` below both"), "{e}");
    }

    /// Mutation review: `--create-parents` defines the parents of a top
    /// device group's path only; a child group's path starts at its
    /// parent's folder, which the conversion defines already.
    #[test]
    fn mut33_create_parents_leaves_the_path_of_a_child_group_alone() {
        let maps = [("DG-TOP", "Cloud-x/aws"), ("DG-CHILD", "aws/kid")];
        let c = convert(&tree(), &mapped(&maps, true)).unwrap();
        assert_eq!(
            definitions(&c),
            pairs(&[
                ("Cloud-x", "ngfw-shared"),
                ("aws", "Cloud-x"),
                ("kid", "aws")
            ])
        );
    }

    /// Mutation review: a path that starts at `ngfw-shared` or at `All`
    /// counts from there, so four levels give no depth warning, also when
    /// the device groups go below another parent, which counts as level 1.
    #[test]
    fn mut33_a_path_from_the_device_group_parent_counts_from_it() {
        for (parent, path) in [(None, "ngfw-shared/b/c/aws"), (Some("Mid"), "All/b/c/aws")] {
            let opts = Options {
                device_group_parent: parent.map(str::to_string),
                ..mapped(&[("DG-TOP", path)], false)
            };
            let text = convert(&tree(), &opts).unwrap().report.render(false);
            assert!(!text.contains("warning: folder"), "{parent:?}: {text}");
        }
    }

    /// Mutation review: with the shared folder `All` every folder sees it,
    /// so a path gets no note about the shared objects.
    #[test]
    fn mut33_a_path_below_all_gets_no_shared_note() {
        let c = convert(&tree(), &mapped(&[("DG-TOP", "Other/aws")], false)).unwrap();
        let text = c.report.render(false);
        assert!(!text.contains("goes to `Other/aws`"), "{text}");
    }

    /// Mutation review: a child group's path is counted below its parent's
    /// folder, not from the first element of the path.
    #[test]
    fn mut33_a_child_path_is_counted_below_its_parent() {
        let maps = [("DG-TOP", "a/b/c/aws"), ("DG-CHILD", "aws/kid")];
        let c = convert(&tree(), &mapped(&maps, false)).unwrap();
        let text = c.report.render(false);
        assert!(
            text.contains("warning: folder `kid` is at level 5 below `ngfw-shared`"),
            "{text}"
        );
    }
}

/// sec33: security review of the folder paths of item 33.
#[cfg(test)]
mod sec33_paths {
    use super::*;

    /// Two top device groups, DG-A and DG-B.
    fn two() -> Element {
        xml::parse(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG-A'><address><entry name='a'><fqdn>a.example.com</fqdn></entry>\
             </address></entry><entry name='DG-B'><address><entry name='b'><fqdn>\
             b.example.com</fqdn></entry></address><pre-rulebase><security><rules>\
             <entry name='b-allow'><from><member>any</member></from><to><member>any</member>\
             </to><source><member>any</member></source><destination><member>any</member>\
             </destination><application><member>any</member></application><service>\
             <member>any</member></service><action>allow</action></entry></rules>\
             </security></pre-rulebase></entry></device-group></entry></devices></config>",
        )
        .unwrap()
    }

    fn mapped(maps: &[(&str, &str)], create: bool) -> Options {
        Options {
            shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
            device_groups: maps
                .iter()
                .map(|(f, t)| (f.to_string(), t.to_string()))
                .collect(),
            create_parents: create,
            ..Options::default()
        }
    }

    /// sec33: `--create-parents` refuses a path element that is a folder
    /// the conversion makes, but a path without the flag takes it: DG-A's
    /// folder is defined below DG-B's folder, so an import creates it there
    /// and DG-A's firewalls get DG-B's rules (`b-allow`) and objects.
    #[test]
    fn sec33_a_path_through_another_converted_folder_is_refused_without_create_parents() {
        let opts = mapped(&[("DG-A", "DG-B/aws")], false);
        match convert(&two(), &opts) {
            Err(_) => {}
            Ok(c) => {
                let setup = c.files.iter().find(|(d, _, _)| d == "tenant/setup");
                let defs: Vec<String> = setup
                    .map(|(_, _, i)| i.iter().map(json::to_string).collect())
                    .unwrap_or_default();
                panic!(
                    "DG-A's folder is placed below the folder of the sibling device group \
                     DG-B: {defs:?}"
                );
            }
        }
    }

    /// sec33: the same path, imported: the plan creates DG-B and then
    /// DG-A's folder `aws` below it, so `aws` inherits DG-B's rule.
    #[test]
    fn sec33_an_import_never_creates_a_device_group_folder_below_a_sibling_group() {
        use crate::import::{self, Limits, Mode};
        use crate::scratch::Scratch;
        use crate::sim::Sim;
        let base = Scratch::new("sec33-sibling");
        let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All")]);
        // Fix pass: the conversion itself refuses this path now, which is
        // the safe outcome, so a refused conversion passes too.
        let Ok(c) = convert(&two(), &mapped(&[("DG-A", "DG-B/aws")], false)) else {
            return;
        };
        let dir = base.join("converted");
        crate::export::write_built(&dir, &c.manifest, &c.files).unwrap();
        let limits = Limits {
            map_folders: &[],
            collections: &[],
            snippets: &[],
            with_predefined: false,
            override_inherited: false,
            use_inherited: false,
            brief: false,
        };
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
        let r = import::run_for(
            "lab",
            dir.to_str().unwrap(),
            &limits,
            Mode::DryRun,
            &mut connect,
            &mut out,
            &mut notices,
        );
        let out = String::from_utf8(out).unwrap();
        if r.is_err() {
            return;
        }
        let creates_below_sibling =
            out.contains("create tenant setup/folders/aws") && out.contains("+parent: DG-B");
        assert!(!creates_below_sibling, "{out}");
    }

    /// sec33: the collision check of `--create-parents` compares folder
    /// names exactly, while snapshot directories may not differ only in
    /// letter case. `dg-b` is defined as a new empty parent next to the
    /// converted folder `DG-B`.
    #[test]
    fn sec33_a_path_element_that_differs_from_a_converted_folder_only_in_case_is_refused() {
        let opts = mapped(&[("DG-A", "dg-b/aws")], true);
        assert!(
            convert(&two(), &opts).is_err(),
            "the parent `dg-b` was defined next to the converted folder `DG-B`"
        );
    }
}

/// Review of item 33 (bugs): `--shared-needed` closure and folder paths.
#[cfg(test)]
mod rev33_bugs {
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
}

/// Review of item 33 (bugs): objects a folder above provides.
#[cfg(test)]
mod rev33_provided {
    use super::*;
    use crate::diff;
    use crate::scratch::Scratch;
    use crate::sim::{Home, Sim};

    fn dg(inner: &str) -> Element {
        xml::parse(&format!(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG'>{inner}</entry></device-group></entry></devices></config>"
        ))
        .unwrap()
    }

    fn opts(folder: Option<&str>) -> Options {
        Options {
            shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
            device_groups: folder
                .map(|f| vec![("DG".to_string(), f.to_string())])
                .unwrap_or_default(),
            ..Options::default()
        }
    }

    fn sim(existing: bool) -> Sim {
        let mut folders = vec![("All", ""), ("ngfw-shared", "All")];
        if existing {
            folders.push(("Existing", "ngfw-shared"));
        }
        Sim::new(&folders)
    }

    fn written(base: &Scratch, root: &Element, opts: &Options) -> std::path::PathBuf {
        let dir = base.join("converted");
        let c = convert(root, opts).unwrap();
        crate::export::write_built(&dir, &c.manifest, &c.files).unwrap();
        dir
    }

    fn diff_of(sim: &Sim, dir: &std::path::Path) -> String {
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
        String::from_utf8(out).unwrap()
    }

    /// Both sides hold the placeholder at a secret path, so `written_form`
    /// cannot tell two lists with different passwords apart, and the line
    /// says `same content`. Before item 33 the import said that the object
    /// holds a secret and is to be created by hand.
    #[test]
    fn rev33_an_object_with_a_secret_is_never_provided_with_the_same_content() {
        let base = Scratch::new("rev33-secret");
        let sim = sim(true);
        let root = dg("<external-list><entry name='E'><type><ip><url>\
                       https://lists.example.com/e.txt</url><recurring><five-minute/>\
                       </recurring><auth><username>u</username><password>-AQ==panorama\
                       </password></auth></ip></type></entry></external-list>");
        let c = convert(&root, &opts(Some("Existing"))).unwrap();
        let mut edl = c
            .files
            .iter()
            .find(|(d, n, _)| d == "Existing" && *n == "external-dynamic-lists")
            .map(|(_, _, i)| i[0].clone())
            .expect("precondition: the list is converted");
        let fields = edl.as_object_mut().unwrap();
        fields.remove("folder");
        fields
            .get_mut("type")
            .and_then(|t| t.get_mut("ip"))
            .and_then(|t| t.get_mut("auth"))
            .and_then(Value::as_object_mut)
            .unwrap()
            .insert("password".into(), "tenant-password".into());
        sim.seed("external-dynamic-lists", Home::folder("All"), &edl);
        let dir = written(&base, &root, &opts(Some("Existing")));
        let text = diff_of(&sim, &dir);
        assert!(
            text.contains("Existing/external-dynamic-lists/E"),
            "precondition: the list is compared\n{text}"
        );
        assert!(
            !text.contains("= Existing/external-dynamic-lists/E"),
            "a secret that may differ is reported as the same content\n{text}"
        );
    }

    /// The tenant side of a diff now reads the first folder above a folder
    /// the tenant lacks. That folder is in no converted manifest, so it
    /// gets a `?` line of its own, which a diff without any new flag did
    /// not print before item 33.
    #[test]
    fn rev33_the_folder_read_above_a_new_folder_adds_no_question_line() {
        let base = Scratch::new("rev33-question");
        let sim = sim(false);
        let root = dg("<address><entry name='Z'><fqdn>z.example.com</fqdn></entry></address>");
        let dir = written(&base, &root, &opts(None));
        let text = diff_of(&sim, &dir);
        assert!(
            !text
                .lines()
                .any(|l| l.starts_with("? ") && l.contains("ngfw-shared")),
            "{text}"
        );
    }

    /// `provider` reads the converted folder's file again for every object
    /// that only the converted side holds, and the tenant listing once
    /// more, so a large device group is compared in quadratic time.
    #[test]
    fn rev33_a_large_device_group_is_compared_in_a_few_seconds() {
        let base = Scratch::new("rev33-scale");
        let sim = sim(true);
        let entries: String = (0..2000)
            .map(|n| format!("<entry name='a{n}'><fqdn>a{n}.example.com</fqdn></entry>"))
            .collect();
        let dir = written(
            &base,
            &dg(&format!("<address>{entries}</address>")),
            &opts(Some("Existing")),
        );
        let started = std::time::Instant::now();
        let text = diff_of(&sim, &dir);
        let took = started.elapsed();
        assert!(text.contains("D Existing/addresses/a1999"), "{text}");
        assert!(took.as_secs() < 20, "the diff took {took:?}");
    }
}

/// Bug review of the older parts of the conversion (2026-12-17). Each test
/// fails on the code it was written against.
#[cfg(test)]
mod audit_bugs {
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
}
/// Security audit of the Panorama conversion (2026-12-17). Each test fails
/// as long as the finding it names stands. Invented XML only.
#[cfg(test)]
mod audit_panorama_sec {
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
            !rules.iter().any(|r| r["action"].as_str() == Some("allow")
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
}

/// The fixes of the audit of 2026-12-17 where the review tests do not
/// reach: what a rule may hold and still be converted, the query of a list
/// URL, and the other router choices.
#[cfg(test)]
mod audit_fixes {
    use super::*;

    fn opts() -> Options {
        Options {
            shared_folder: "ngfw-shared".to_string(),
            ..Options::default()
        }
    }

    fn security(extra: &str) -> Converted {
        let doc = format!(
            "<config><shared><pre-rulebase><security><rules><entry name='R'><from><member>any\
             </member></from><to><member>any</member></to><source><member>10.0.0.1</member>\
             </source><destination><member>any</member></destination><service><member>any\
             </member></service><application><member>any</member></application><action>allow\
             </action>{extra}</entry></rules></security></pre-rulebase></shared></config>"
        );
        convert(&xml::parse(&doc).unwrap(), &opts()).unwrap()
    }

    fn has_rule(c: &Converted) -> bool {
        c.files.iter().any(|(_, n, items)| {
            *n == "security-rules" && items.iter().any(|v| v["name"].as_str() == Some("R"))
        })
    }

    #[test]
    fn a_rule_whose_unmapped_children_mean_nothing_is_still_converted() {
        for extra in [
            "<target><negate>no</negate></target>",
            "<target><devices/><tags/><negate>no</negate></target>",
            "<group-tag>web</group-tag>",
            "<saas-user-list><member>any</member></saas-user-list>",
            "<icmp-unreachable/>",
        ] {
            assert!(has_rule(&security(extra)), "{extra}");
        }
    }

    #[test]
    fn a_rule_with_a_tag_target_or_an_unmapped_setting_is_not_converted() {
        for (extra, word) in [
            (
                "<target><tags><member>branch</member></tags></target>",
                "target",
            ),
            ("<target><devices/><negate>yes</negate></target>", "target"),
            (
                "<icmp-unreachable>yes</icmp-unreachable>",
                "icmp-unreachable",
            ),
            (
                "<source-imsi><member>001</member></source-imsi>",
                "source-imsi",
            ),
        ] {
            let c = security(extra);
            assert!(!has_rule(&c), "{extra}");
            assert!(
                c.report
                    .not_converted
                    .iter()
                    .any(|l| l.starts_with("security-rules `R`") && l.contains(word)),
                "{:?}",
                c.report.not_converted
            );
            assert!(c
                .report
                .render(false)
                .contains("Panorama parts or fields were not converted"));
        }
    }

    #[test]
    fn a_dos_rule_has_no_negation_field_and_converts_without_one() {
        let doc = "<config><shared><pre-rulebase><dos><rules><entry name='D'><from><zone>\
                   <member>untrust</member></zone></from><to><zone><member>trust</member></zone>\
                   </to><source><member>any</member></source><negate-source>no</negate-source>\
                   <destination><member>any</member></destination><service><member>any\
                   </member></service><action><protect/></action></entry></rules></dos>\
                   </pre-rulebase></shared></config>";
        let c = convert(&xml::parse(doc).unwrap(), &opts()).unwrap();
        let rule = c
            .files
            .iter()
            .filter(|(_, n, _)| *n == "dos-protection-rules")
            .flat_map(|(_, _, items)| items.iter())
            .find(|v| v["name"].as_str() == Some("D"))
            .expect("the rule is converted");
        assert_eq!(rule["negate_source"], Value::Null);
    }

    #[test]
    fn a_credential_in_a_query_is_found_by_its_parameter_name_only() {
        for (url, found) in [
            ("https://h.example.com/l.txt?api_key=1", Some("api_key")),
            ("https://h.example.com/l.txt?a=1&Token=2#x", Some("Token")),
            ("https://h.example.com/l.txt?sig=3", Some("sig")),
            ("https://h.example.com/l.txt?format=plain", None),
            ("https://h.example.com/key/list.txt", None),
        ] {
            let name = credential_parameter(url).map(|p| match p {
                crate::scope::SecretParameter::Named(n) => n,
                crate::scope::SecretParameter::Nameless => String::new(),
            });
            assert_eq!(name.as_deref(), found, "{url}");
        }
        for url in [
            "https://h.example.com:8443/l.txt",
            "https://h.example.com/a@b.txt",
            "h.example.com/l.txt",
        ] {
            assert!(!url_has_userinfo(url), "{url}");
        }
    }

    #[test]
    fn a_stack_override_replaces_the_ospf_area_type_and_the_peer_group_type() {
        let vr = |area: &str, group: &str| {
            format!(
                "<network><virtual-router><entry name='vr'><protocol><ospf><area>\
                 <entry name='0.0.0.1'><type>{area}</type></entry></area></ospf><bgp>\
                 <peer-group><entry name='pg'><type>{group}</type></entry></peer-group></bgp>\
                 </protocol></entry></virtual-router></network>"
            )
        };
        let devices = |inner: String| {
            format!(
                "<config><devices><entry name='localhost.localdomain'>{inner}</entry>\
                 </devices></config>"
            )
        };
        let doc = format!(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG'><reference-templates><member>S</member></reference-templates>\
             </entry></device-group><template><entry name='T'>{}</entry></template>\
             <template-stack><entry name='S'><templates><member>T</member></templates>{}\
             </entry></template-stack></entry></devices></config>",
            devices(vr("<normal/>", "<ebgp/>")),
            devices(vr("<stub/>", "<ibgp/>"))
        );
        let c = convert(&xml::parse(&doc).unwrap(), &opts()).unwrap();
        let routers: Vec<&Value> = c
            .files
            .iter()
            .filter(|(d, n, _)| d == "DG" && *n == "virtual-routers")
            .flat_map(|(_, _, items)| items.iter())
            .collect();
        let vr = &routers[0]["protocol"];
        let area = vr["ospf"]["area"][0]["type"].as_object().unwrap();
        assert_eq!(area.keys().collect::<Vec<_>>(), ["stub"]);
        let group = vr["bgp"]["peer_group"][0]["type"].as_object().unwrap();
        assert_eq!(group.keys().collect::<Vec<_>>(), ["ibgp"]);
    }
}

/// Review of the audit fix pass (2026-12-17). Each test fails while the
/// regression it names is in the code.
#[cfg(test)]
mod fix34_panorama {
    use super::*;

    fn opts() -> Options {
        Options {
            shared_folder: "ngfw-shared".to_string(),
            ..Options::default()
        }
    }

    fn security(extra: &str) -> Converted {
        let doc = format!(
            "<config><shared><pre-rulebase><security><rules><entry name='R'><from><member>any\
             </member></from><to><member>any</member></to><source><member>10.0.0.1</member>\
             </source><destination><member>any</member></destination><service><member>any\
             </member></service><application><member>any</member></application><action>allow\
             </action>{extra}</entry></rules></security></pre-rulebase></shared></config>"
        );
        convert(&xml::parse(&doc).unwrap(), &opts()).unwrap()
    }

    fn has_rule(c: &Converted) -> bool {
        c.files.iter().any(|(_, n, items)| {
            *n == "security-rules" && items.iter().any(|v| v["name"].as_str() == Some("R"))
        })
    }

    /// Panorama writes `<option><disable-server-response-inspection>no
    /// </disable-server-response-inspection></option>` into a security rule
    /// whenever the option was ever touched in the UI; `no` is the default
    /// and means what a rule without the element means. `rule_refusal`
    /// counts only a direct `negate-*` child with `no` as harmless, so such
    /// a rule is no longer converted. Measured on the lab config
    /// `04995120_2026-12-17_pano-12-16-26.xml`: three security rules with
    /// this element set to `no` converted at HEAD and are refused now.
    #[test]
    fn fix34_a_rule_with_server_response_inspection_left_on_is_still_converted() {
        let c = security(
            "<option><disable-server-response-inspection>no\
             </disable-server-response-inspection></option>",
        );
        assert!(
            has_rule(&c),
            "a rule with the default `disable-server-response-inspection no` was refused"
        );
    }

    /// `<icmp-unreachable>no</icmp-unreachable>` is the default of a
    /// security rule. The fix notes say only `icmp-unreachable yes`
    /// refuses a rule, but the code treats `no` as harmless only for a
    /// child whose name starts with `negate`, so `no` refuses it too.
    #[test]
    fn fix34_a_rule_with_icmp_unreachable_no_is_still_converted() {
        let c = security("<icmp-unreachable>no</icmp-unreachable>");
        assert!(
            has_rule(&c),
            "a rule with the default `icmp-unreachable no` was refused"
        );
    }
}
/// Security review of the fix pass of 2026-12-17 (fix34-sec). Each test
/// fails as long as the finding it names stands.
#[cfg(test)]
mod fix34sec {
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
}

#[cfg(test)]
mod fix34_rules {
    use super::*;

    fn conv(extra: &str) -> Converted {
        let doc = format!(
            "<config><shared><pre-rulebase><security><rules><entry name='R'><from><member>any\
             </member></from><to><member>any</member></to><source><member>any</member>\
             </source><destination><member>any</member></destination><service><member>any\
             </member></service><application><member>any</member></application><action>allow\
             </action>{extra}</entry></rules></security></pre-rulebase></shared></config>"
        );
        let opts = Options {
            shared_folder: "ngfw-shared".to_string(),
            ..Options::default()
        };
        convert(&xml::parse(&doc).unwrap(), &opts).unwrap()
    }

    fn converted(c: &Converted) -> bool {
        c.files.iter().any(|(_, n, items)| {
            *n == "security-rules" && items.iter().any(|v| v["name"].as_str() == Some("R"))
        })
    }

    #[test]
    fn a_rule_with_a_field_it_cannot_read_is_named_with_the_field() {
        let c = conv("<disabled>Yes</disabled>");
        assert!(!converted(&c));
        let line = c.report.not_converted.join("\n");
        assert!(
            line.contains("security-rules `R` in folder `ngfw-shared`: its `disabled` holds"),
            "{line}"
        );
    }

    #[test]
    fn an_unmapped_child_that_holds_only_no_or_nothing_is_harmless_and_yes_is_not() {
        assert!(converted(&conv("<option><a>no</a><b/></option>")));
        assert!(!converted(&conv("<option><a>no</a><b>yes</b></option>")));
    }

    #[test]
    fn a_target_with_text_in_its_devices_refuses_the_rule() {
        assert!(!converted(&conv("<target><devices>fw</devices></target>")));
        assert!(converted(&conv(
            "<target><devices/><negate>no</negate></target>"
        )));
    }
}

/// Tests of the third fix pass of item 34 beyond the review tests.
#[cfg(test)]
mod fix34c_rules {
    use super::*;

    fn conv(doc: &str) -> Converted {
        let opts = Options {
            shared_folder: "ngfw-shared".to_string(),
            ..Options::default()
        };
        convert(&xml::parse(doc).unwrap(), &opts).unwrap()
    }

    /// SCM refused `profile_setting: {}` (HTTP 400, "profile-setting is
    /// missing 'profile-setting'", seen live on 2026-12-17), so an object
    /// whose children all convert to nothing is no field.
    #[test]
    fn an_empty_profile_group_gives_no_profile_setting() {
        let doc = "<config><shared><pre-rulebase><security><rules><entry name='R'>\
            <from><member>any</member></from><to><member>any</member></to>\
            <source><member>any</member></source><destination><member>any</member>\
            </destination><service><member>any</member></service><application>\
            <member>any</member></application><action>allow</action>\
            <profile-setting><group/></profile-setting></entry></rules></security>\
            </pre-rulebase></shared></config>";
        let c = conv(doc);
        let rule = c
            .files
            .iter()
            .filter(|(_, n, _)| *n == "security-rules")
            .flat_map(|(_, _, items)| items)
            .find(|v| v["name"].as_str() == Some("R"))
            .expect("rule converted");
        assert!(rule.get("profile_setting").is_none(), "{rule:?}");
    }

    /// Panorama writes an empty `<group/>` under `profile-setting` for a
    /// rule without a profile group (seen in two lab configs), which is no
    /// match field, so the rule converts.
    #[test]
    fn an_empty_profile_group_does_not_refuse_a_rule() {
        let doc = "<config><shared><pre-rulebase><security><rules><entry name='R'>\
            <from><member>any</member></from><to><member>any</member></to>\
            <source><member>any</member></source><destination><member>any</member>\
            </destination><service><member>any</member></service><application>\
            <member>any</member></application><action>allow</action>\
            <profile-setting><group/></profile-setting></entry></rules></security>\
            </pre-rulebase></shared></config>";
        let c = conv(doc);
        let found = c
            .files
            .iter()
            .filter(|(_, n, _)| *n == "security-rules")
            .flat_map(|(_, _, items)| items)
            .any(|v| v["name"].as_str() == Some("R"));
        assert!(found, "{:?}", c.report.not_converted);
    }

    /// `<dscp-tos><any/></dscp-tos>` gives no `dscp_tos` key.
    #[test]
    fn a_dscp_tos_of_any_is_no_field() {
        let doc = "<config><shared><pre-rulebase><qos><rules><entry name='Q'>\
            <action><class>4</class></action><from><member>any</member></from>\
            <to><member>any</member></to><dscp-tos><any/></dscp-tos></entry></rules></qos>\
            </pre-rulebase></shared></config>";
        let c = conv(doc);
        let rule = c
            .files
            .iter()
            .filter(|(_, n, _)| *n == "qos-policy-rules")
            .flat_map(|(_, _, items)| items)
            .find(|v| v["name"].as_str() == Some("Q"))
            .cloned();
        let rule = rule.expect("the rule converts");
        assert!(rule.get("dscp_tos").is_none(), "{rule:?}");
    }
}

/// Bug review of the second fix pass of item 34 (fix34b-bug). Each test
/// fails as long as the finding it names stands.
#[cfg(test)]
mod fix34b {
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
}

/// Security review of the second fix pass of item 34 (fix34b-sec). Each
/// test fails as long as the finding it names stands.
#[cfg(test)]
mod fix34bsec {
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
}

#[cfg(test)]
mod fix34c_bug {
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
}

/// Security review of the third fix pass of item 34 (fix34c-sec). Each
/// test fails as long as the finding it names stands.
#[cfg(test)]
mod fix34csec {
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
}

/// Bug review of the fourth fix pass of item 34 (fix34d-bug).
#[cfg(test)]
mod fix34d_bug {
    use super::*;

    /// The refusal for a security rule without one of the six match fields
    /// is one string literal that wraps a line without a `\`, so the line
    /// `convert` prints holds the source indentation: "and without it" and
    /// "the rule would match" are separated by a newline-free run of 14
    /// spaces.
    #[test]
    fn fix34d_the_missing_match_field_line_has_no_run_of_spaces() {
        let doc = "<config><shared><pre-rulebase><security><rules><entry name='R'>\
            <from><member>trust</member></from><to><member>untrust</member></to>\
            <source><member>any</member></source><service><member>any</member></service>\
            <application><member>any</member></application><action>allow</action>\
            </entry></rules></security></pre-rulebase></shared></config>";
        let opts = Options {
            shared_folder: "ngfw-shared".to_string(),
            ..Options::default()
        };
        let c = convert(&xml::parse(doc).unwrap(), &opts).unwrap();
        let line = c
            .report
            .not_converted
            .iter()
            .find(|l| l.contains("destination"))
            .expect("a line about the rule without a destination");
        assert!(!line.contains("  "), "{line:?}");
    }
}

/// Security review of the fourth fix pass of item 34 (fix34d-sec).
#[cfg(test)]
mod fix34dsec {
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
}

#[cfg(test)]
mod rev36_bugs {
    use super::*;

    fn rule(profile: &str, rulebase: &str, collection: &str) -> Option<Value> {
        let doc = format!(
            "<config><shared><{rulebase}><security><rules><entry name='R'>\
            <from><member>any</member></from><to><member>any</member></to>\
            <source><member>any</member></source><destination><member>any</member>\
            </destination><service><member>any</member></service><application>\
            <member>any</member></application><action>allow</action>\
            {profile}</entry></rules></security></{rulebase}></shared></config>"
        );
        let opts = Options {
            shared_folder: "ngfw-shared".to_string(),
            ..Options::default()
        };
        let c = convert(&xml::parse(&doc).unwrap(), &opts).unwrap();
        c.files
            .iter()
            .filter(|(_, n, _)| *n == collection)
            .flat_map(|(_, _, items)| items)
            .find(|v| v["name"].as_str() == Some("R"))
            .cloned()
    }

    fn no_empty_profile(profile: &str, rulebase: &str, collection: &str) {
        if let Some(r) = rule(profile, rulebase, collection) {
            assert!(
                !matches!(r.get("profile_setting"), Some(Value::Object(o)) if o.is_empty()),
                "{profile}: {r:?}"
            );
        }
    }

    #[test]
    fn rev36_a_bare_profile_setting_gives_no_empty_object() {
        no_empty_profile("<profile-setting/>", "pre-rulebase", "security-rules");
    }

    #[test]
    fn rev36_an_open_and_closed_empty_group_gives_no_profile_setting() {
        no_empty_profile(
            "<profile-setting><group></group></profile-setting>",
            "pre-rulebase",
            "security-rules",
        );
        no_empty_profile(
            "<profile-setting>\n  <group>\n  </group>\n</profile-setting>",
            "pre-rulebase",
            "security-rules",
        );
        no_empty_profile(
            "<profile-setting><group x='1'/></profile-setting>",
            "pre-rulebase",
            "security-rules",
        );
    }

    #[test]
    fn rev36_an_empty_group_in_a_post_rule_gives_no_profile_setting() {
        let r = rule(
            "<profile-setting><group/></profile-setting>",
            "post-rulebase",
            "security-rules-post",
        )
        .expect("the post rule converts");
        assert!(r.get("profile_setting").is_none(), "{r:?}");
    }

    #[test]
    fn rev36_a_group_with_a_member_is_kept() {
        let r = rule(
            "<profile-setting><group><member>PG</member></group></profile-setting>",
            "pre-rulebase",
            "security-rules",
        )
        .expect("converts");
        assert_eq!(r["profile_setting"]["group"][0].as_str(), Some("PG"));
    }

    #[test]
    fn rev36_an_unknown_child_next_to_an_empty_group_refuses_the_rule() {
        assert!(rule(
            "<profile-setting><group/><foo/></profile-setting>",
            "pre-rulebase",
            "security-rules",
        )
        .is_none());
    }
}

#[cfg(test)]
mod rev36_sec {
    use super::*;

    fn rule(setting: &str) -> Option<Value> {
        let doc = format!(
            "<config><shared><pre-rulebase><security><rules><entry name='R'>\
            <from><member>any</member></from><to><member>any</member></to>\
            <source><member>any</member></source><destination><member>any</member>\
            </destination><service><member>any</member></service><application>\
            <member>any</member></application><action>allow</action>{setting}\
            </entry></rules></security></pre-rulebase></shared></config>"
        );
        let opts = Options {
            shared_folder: "ngfw-shared".to_string(),
            ..Options::default()
        };
        let c = convert(&xml::parse(&doc).unwrap(), &opts).unwrap();
        c.files
            .iter()
            .filter(|(_, n, _)| *n == "security-rules")
            .flat_map(|(_, _, items)| items)
            .find(|v| v["name"].as_str() == Some("R"))
            .cloned()
    }

    #[test]
    fn rev36_a_second_group_with_a_member_refuses_the_rule() {
        for s in [
            "<profile-setting><group/><group><member>PG</member></group></profile-setting>",
            "<profile-setting><group><member>PG</member></group><group/></profile-setting>",
            "<profile-setting><group/><group/></profile-setting>",
        ] {
            assert!(rule(s).is_none(), "{s}");
        }
    }

    #[test]
    fn rev36_single_profiles_next_to_an_empty_group_refuse_the_rule() {
        for s in [
            "<profile-setting><group/><profiles><virus><member>AV</member></virus>\
             </profiles></profile-setting>",
            "<profile-setting><group/><profiles/></profile-setting>",
            "<profile-setting><profiles/><group/></profile-setting>",
        ] {
            assert!(rule(s).is_none(), "{s}");
        }
    }

    #[test]
    fn rev36_text_or_an_unknown_child_next_to_an_empty_group_refuses_the_rule() {
        for s in [
            "<profile-setting>PG<group/></profile-setting>",
            "<profile-setting><group/><tag/></profile-setting>",
            "<profile-setting><group/><x:group/></profile-setting>",
            "<profile-setting><group>PG</group></profile-setting>",
            "<profile-setting><group> <member/> </group></profile-setting>",
        ] {
            assert!(rule(s).is_none(), "{s}");
        }
    }

    #[test]
    fn rev36_a_group_with_a_member_is_kept() {
        let r = rule("<profile-setting><group><member>PG</member></group></profile-setting>")
            .expect("converted");
        assert_eq!(r["profile_setting"]["group"][0].as_str(), Some("PG"));
    }

    #[test]
    fn rev36_only_an_empty_group_drops_the_field() {
        for s in [
            "<profile-setting><group/></profile-setting>",
            "<profile-setting><group uuid='x'/></profile-setting>",
            "<profile-setting><group>  </group></profile-setting>",
            "<tag/><profile-setting><group/></profile-setting>",
        ] {
            let r = rule(s).unwrap_or_else(|| panic!("refused: {s}"));
            assert!(r.get("profile_setting").is_none(), "{s}: {r:?}");
        }
    }

    /// Not a weakening (SCM refuses the import loudly), but an empty
    /// `<profile-setting/>` still gives the `profile_setting: {}` the fix
    /// was made for, because `!e.children.is_empty()` keeps it.
    #[test]
    fn rev36_an_empty_profile_setting_element_gives_no_field() {
        let r = rule("<profile-setting/>").expect("converted");
        assert!(r.get("profile_setting").is_none(), "{r:?}");
    }
}

#[cfg(test)]
mod rev36_mut {
    use super::*;

    /// A DoS protection rule takes `protection: {}` (seen live in item 18,
    /// where a create without `protection` was refused), so an empty
    /// `<protection/>` stays an empty object and is not dropped with the
    /// empty profile group.
    #[test]
    fn an_empty_protection_of_a_dos_rule_stays_an_empty_object() {
        let doc = "<config><shared><pre-rulebase><dos><rules><entry name='D'><from><zone>\
                   <member>untrust</member></zone></from><to><zone><member>trust</member>\
                   </zone></to><source><member>any</member></source><destination><member>\
                   any</member></destination><service><member>any</member></service>\
                   <action><protect/></action><protection/></entry></rules></dos>\
                   </pre-rulebase></shared></config>";
        let opts = Options {
            shared_folder: "ngfw-shared".to_string(),
            ..Options::default()
        };
        let c = convert(&xml::parse(doc).unwrap(), &opts).unwrap();
        let rule = c
            .files
            .iter()
            .filter(|(_, n, _)| *n == "dos-protection-rules")
            .flat_map(|(_, _, items)| items.iter())
            .find(|v| v["name"].as_str() == Some("D"))
            .expect("the rule is converted");
        assert_eq!(
            rule["protection"],
            Value::Object(json::Map::new()),
            "{rule:?}"
        );
    }
}
