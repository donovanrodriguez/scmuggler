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
        "algorithm:s ca:t common_name:s expiry_epoch:s issuer:s public_key:s subject:s \
         private_key=private-key:p",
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
                ecdsa:s} ssl_exclude_cert:! root_ca_exclude_list:[s] \
                trusted_root_CA:[s] disabled_ssl_exclude_cert_from_predefined:[s]",
    ),
    // SCM holds the exclusions as objects of their own; the settings
    // object only repeats them in a listing.
    m(
        &["ssl-decrypt", "ssl-exclude-cert"],
        "decryption-exclusions",
        "description:s exclude:!",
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
    (
        "private-key",
        "the key is not under Panorama's default master key, so it cannot be read; an import \
         at a terminal asks for the key file",
    ),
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
    /// Secrets that were under Panorama's default master key and are in
    /// the snapshot, and encrypted values that could not be read.
    pub secrets_read: usize,
    pub secrets_unread: usize,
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
        if self.secrets_read > 0 {
            out.push_str(&format!(
                "secrets: {} secret(s) and private key(s) were under Panorama's default master \
                 key and are in the snapshot as plain text, so an import sends them; keep the \
                 snapshot as safe as the Panorama config\n",
                self.secrets_read
            ));
        }
        if self.secrets_unread > 0 {
            out.push_str(&format!(
                "secrets: {} encrypted value(s) are not under Panorama's default master key \
                 and could not be read; the objects that hold them are not created by an \
                 import\n",
                self.secrets_unread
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
                "certificates: folder `{}` holds {} certificate(s). One whose private key was \
                 under Panorama's default master key carries it; for any other, an import at \
                 a terminal asks for the key file when something uses the key. Named by \
                 converted objects: {}. Not named through a field the conversion follows: {}\n",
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
    note_unused(&containers, &own, &mut report);
    place_dependents(&containers, &mut own, &mut report);
    warn_still_named(&containers, &own, still_named, &mut report);
    rename_interfaces(&containers, &mut own, &mut report);
    link_profiles(&containers, &mut own, &mut report);
    substitute_predefined_profiles(&containers, &mut own, &mut report);
    drop_default_actions(&mut own);
    carry_keys(&mut own, &mut report);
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
            // What `convert` read stays at the secret paths; a `-AQ==` text
            // of the Panorama config never does.
            let mut items = snapshot::canonicalize_keeping(raw, c, true);
            for item in &mut items {
                snapshot::converted_only(item, c.secrets);
            }
            files.push((dir.clone(), c.name, items));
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
        secrets_kept: false,
        tenant_secrets: false,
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
/// Gives each object of a keyed collection (a certificate) its private key
/// as the registry holds one: the PEM key block that `convert` read, and a
/// passphrase derived from the key, so that two conversions are equal. A
/// key that could not be read is left out with a line, and the certificate
/// goes without it.
/// What the walker writes for an encrypted value it could not read, until
/// `carry_keys` counts it and puts the placeholder in its place.
const UNREAD_SECRET: &str = "<secret not exported: not under the default master key>";

fn carry_keys(own: &mut [BTreeMap<&'static str, Vec<Value>>], report: &mut Report) {
    fn count_unread(v: &mut Value) -> usize {
        match v {
            Value::String(text) if text == UNREAD_SECRET => {
                *v = Value::from(snapshot::SECRET_PLACEHOLDER);
                1
            }
            Value::Array(members) => members.iter_mut().map(count_unread).sum(),
            Value::Object(map) => map.values_mut().map(count_unread).sum(),
            _ => 0,
        }
    }
    report.secrets_unread = 0;
    // Counted here, on what the snapshot will hold: an object that was
    // excluded or left out took its secret along.
    fn plain_forms(v: &Value) -> usize {
        match v {
            Value::String(_) => usize::from(snapshot::plain_text(v).is_some()),
            Value::Array(members) => members.iter().map(plain_forms).sum(),
            Value::Object(map) => map.values().map(plain_forms).sum(),
            _ => 0,
        }
    }
    report.secrets_read = 0;
    for folder in own.iter_mut() {
        for (name, items) in folder.iter_mut() {
            let Some(keyed) = client::collection_named(name).and_then(|(_, c)| c.keyed) else {
                continue;
            };
            for item in items.iter_mut() {
                let Some(fields) = item.as_object_mut() else {
                    continue;
                };
                let Some(held) = fields.remove(keyed.key) else {
                    continue;
                };
                if held.as_str() == Some(UNREAD_SECRET) {
                    report.secrets_unread += 1;
                }
                // A key under a passphrase of its own cannot be opened by
                // one scmuggler makes, so it is left out like an unread key.
                let text = snapshot::plain_text(&held);
                match text
                    .as_deref()
                    .and_then(snapshot::key_block_in)
                    .filter(|key| {
                        !key.starts_with("-----BEGIN ENCRYPTED")
                            && !key.contains("Proc-Type: 4,ENCRYPTED")
                    }) {
                    Some(key) => {
                        report.secrets_read += 1;
                        let digest = crate::sha256::sha256(&[key.as_bytes()]);
                        let mut seed = [0u8; 12];
                        seed.copy_from_slice(&digest[..12]);
                        fields.insert(keyed.key.to_string(), Value::from(key));
                        fields.insert(
                            keyed.passphrase.to_string(),
                            Value::from(snapshot::key_passphrase(&seed)),
                        );
                    }
                    None => {
                        *report
                            .left_out
                            .entry((name, "private-key".to_string()))
                            .or_default() += 1;
                    }
                }
            }
        }
    }
    report.secrets_read += own
        .iter()
        .flat_map(|folder| folder.values().flatten())
        .map(plain_forms)
        .sum::<usize>();
    report.secrets_unread += own
        .iter_mut()
        .flat_map(|folder| folder.values_mut().flatten())
        .map(count_unread)
        .sum::<usize>();
}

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
        let mut dns: BTreeSet<String> = line
            .iter()
            .flat_map(|&i| own[i].get("dns-security-profiles").into_iter().flatten())
            .map(item_key)
            .collect();
        // A profile `--exclude` left out is still named: the group then
        // uses the tenant's profile of that name, as the warning says, and
        // does not lose DNS security without a word.
        for &i in line {
            let prefix = format!("{}/dns-security-profiles/", containers[i].folder);
            let left_out = report
                .excluded
                .iter()
                .filter_map(|e| e.strip_prefix(&prefix));
            dns.extend(left_out.map(str::to_string));
        }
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
    // A static route can give its destination and its next hop as an
    // address object (PAN-OS; not checked against a tenant). A literal
    // prefix or address names nothing.
    (
        "virtual-routers",
        "routing_table.ip.static_route.destination",
        &["addresses"],
    ),
    (
        "virtual-routers",
        "routing_table.ip.static_route.nexthop.ip_address",
        &["addresses"],
    ),
    (
        "virtual-routers",
        "routing_table.ipv6.static_route.destination",
        &["addresses"],
    ),
    (
        "virtual-routers",
        "routing_table.ipv6.static_route.nexthop.ipv6_address",
        &["addresses"],
    ),
    (
        "logical-routers",
        "vrf.routing_table.ip.static_route.destination",
        &["addresses"],
    ),
    (
        "logical-routers",
        "vrf.routing_table.ip.static_route.nexthop.ip_address",
        &["addresses"],
    ),
    (
        "logical-routers",
        "vrf.routing_table.ipv6.static_route.destination",
        &["addresses"],
    ),
    (
        "logical-routers",
        "vrf.routing_table.ipv6.static_route.nexthop.ipv6_address",
        &["addresses"],
    ),
    // More places PAN-OS takes an address object by name (from memory of
    // PAN-OS, as the static route rows; a literal address names nothing).
    (
        "pbf-rules",
        "action.forward.nexthop.ip_address",
        &["addresses"],
    ),
    (
        "pbf-rules-post",
        "action.forward.nexthop.ip_address",
        &["addresses"],
    ),
    (
        "virtual-routers",
        "protocol.bgp.peer_group.peer.peer_address.ip",
        &["addresses"],
    ),
    (
        "virtual-routers",
        "protocol.bgp.peer_group.peer.local_address.ip",
        &["addresses"],
    ),
    (
        "logical-routers",
        "vrf.bgp.peer_group.peer.peer_address.ip",
        &["addresses"],
    ),
    (
        "logical-routers",
        "vrf.bgp.peer_group.peer.local_address.ip",
        &["addresses"],
    ),
    ("ike-gateways", "peer_address.ip", &["addresses"]),
    ("ike-gateways", "local_address.ip", &["addresses"]),
    // The User-ID include and exclude lists of a zone hold addresses and
    // address groups (item 46 had taken them for users).
    (
        "zones",
        "user_acl.include_list",
        &["addresses", "address-groups"],
    ),
    (
        "zones",
        "user_acl.exclude_list",
        &["addresses", "address-groups"],
    ),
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
    // What a name resolves to from a folder: the nearest object of one of
    // the collections in the folder's line.
    let resolve = |from: usize, targets: &[&'static str], name: &str| {
        lines[from].iter().rev().find_map(|&j| {
            targets.iter().find_map(|t| {
                let at = by_name.get(&(j, *t, name.to_string()))?;
                Some((j, *t, *at))
            })
        })
    };
    // Two objects of one name are the same for what names them when their
    // text is the same and every name in them resolves to the same object
    // from both folders (a group of the same members whose member is
    // overridden below is another group).
    let same_object = |a: (usize, &'static str, usize), b: (usize, &'static str, usize)| {
        let (x, y) = (&own[a.0][a.1][a.2], &own[b.0][b.1][b.2]);
        if without_folder(x) != without_folder(y) {
            return false;
        }
        let mut wanted = named_by(a.1, x);
        wanted.extend(named_in_expressions(a.1, x));
        wanted
            .iter()
            .all(|(targets, name)| resolve(a.0, targets, name) == resolve(b.0, targets, name))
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
                    // An object of the name in a folder below overrides the
                    // one this item sees for the firewalls of that folder.
                    // When it goes, they get the one above instead.
                    for low in hits_in(&lowers[i]) {
                        if !gone.contains(&low) {
                            continue;
                        }
                        let next = lines[low.0].iter().rev().skip(1).find_map(|&k| {
                            targets.iter().find_map(|u| {
                                let at = by_name.get(&(k, *u, name.clone()))?;
                                let hit = (k, own[k].get_key_value(u)?.0, *at);
                                (!gone.contains(&(hit.0, *hit.1, hit.2))).then_some(hit)
                            })
                        });
                        if let Some((k, u, at)) = next {
                            if !same_object((k, *u, at), low) {
                                let target = label(low.0, low.1, &own[low.0][low.1][low.2]);
                                let now = label(k, u, &own[k][u][at]);
                                named
                                    .uncovered
                                    .entry((target, now))
                                    .or_default()
                                    .insert(by.clone());
                            }
                        }
                    }
                    if !gone.contains(&(j, t, at)) {
                        continue;
                    }
                    let target = label(j, t, &own[j][t][at]);
                    match above.iter().find(|hit| !gone.contains(hit)) {
                        // The name now resolves to an object above.
                        Some(&(k, u, next)) => {
                            let now = &own[k][u][next];
                            if !same_object((k, u, next), (j, t, at)) {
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
                // Only a group whose firewalls see the member loses it: the
                // member is in the group's line, or below the group.
                let sees = lines[i].contains(j) || lowers[i].contains(j);
                if sees && tags.iter().any(|tag| carried.contains(&tag.as_str())) {
                    named
                        .members
                        .entry(label(*j, t, member))
                        .or_default()
                        .insert((i, *c, item_key(group)));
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
    let referrers = named
        .gone
        .values()
        .chain(named.uncovered.values())
        .chain(named.members.values());
    let mut was = BTreeMap::new();
    for by in referrers.flatten() {
        let list = own[by.0].get(by.1).map(Vec::as_slice).unwrap_or_default();
        if let Some(item) = list.iter().find(|v| item_key(v) == by.2) {
            was.insert(by.clone(), item.clone());
        }
    }
    named.was = was;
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
    /// By the label of an excluded address or address group: the dynamic
    /// address groups that can see it and whose filter matches a tag it
    /// carries.
    members: BTreeMap<String, Referrers>,
    /// Each referrer as it was when the objects were excluded, so that an
    /// object of its name that a folder below defines itself is not taken
    /// for it after `place_dependents` moved things.
    was: BTreeMap<(usize, &'static str, String), Value>,
}

/// One warning for each excluded object that an object still in the
/// conversion names (`--shared-needed` may have left a referrer out since).
fn warn_still_named(
    containers: &[Container],
    own: &[BTreeMap<&'static str, Vec<Value>>],
    named: StillNamed,
    report: &mut Report,
) {
    let lines: Vec<Vec<usize>> = lineages(containers);
    let lowers = lowers_of(&lines);
    // The referrer itself, not another object of its name: the content is
    // the one it had when the objects were excluded.
    let holds = |i: usize, by: &(usize, &'static str, String)| {
        let list = own[i].get(by.1).map(Vec::as_slice).unwrap_or_default();
        // `place_dependents` gives a copy the folder it goes to.
        let bare = |v: &Value| {
            let mut v = v.clone();
            if let Some(fields) = v.as_object_mut() {
                fields.remove("folder");
            }
            v
        };
        let was = named.was.get(by).map(bare);
        list.iter()
            .any(|v| item_key(v) == by.2 && was.as_ref().is_some_and(|w| *w == bare(v)))
    };
    // A referrer is named where it is now: in its folder, or in the
    // folders below that `place_dependents` moved it to. One that is not
    // converted any more is not named.
    let shown = |by: &Referrers| -> Option<String> {
        let mut labels: Vec<String> = Vec::new();
        for referrer in by {
            let (i, c, key) = referrer;
            let at: Vec<usize> = match holds(*i, referrer) {
                true => vec![*i],
                false => lowers[*i]
                    .iter()
                    .copied()
                    .filter(|&j| holds(j, referrer))
                    .collect(),
            };
            for j in at {
                labels.push(printable(&format!(
                    "{}/{c}/{}",
                    containers[j].folder,
                    shown_key(key)
                )));
            }
        }
        (!labels.is_empty()).then(|| labels.join(", "))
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
    for (target, by) in &named.members {
        let Some(by) = shown(by) else { continue };
        report.warnings.push(format!(
            "--exclude left out {}, which carries a tag that the filter of {by} matches, so \
             that dynamic address group loses it as a member unless the tenant has an object \
             with that tag",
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
                        // With `below`, only a member the group's firewalls
                        // see counts: one in its line or below it.
                        let sees = |j: usize| {
                            below.is_none_or(|b| lines[i].contains(&j) || b[i].contains(&j))
                        };
                        for tag in &tags {
                            for &at in tagged.get(tag).into_iter().flatten() {
                                if sees(at.0) {
                                    keep(at, &mut queue);
                                }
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
                // Without `below` the nearest object is the one: an
                // override in a folder below is not looked for.
            }
            // With `below`, every object of that name in a container below
            // counts too: it overrides the name for the firewalls of that
            // folder, and for a name no container of the line defines,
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
    if collection == "decryption-exclusions" {
        let off = entry
            .child("exclude")
            .is_some_and(|e| e.text.trim() == "no");
        return off.then(|| {
            "it is switched off (`exclude no`), and a decryption exclusion of SCM has no such \
             state"
                .to_string()
        });
    }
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
            // A secret under Panorama's default master key is read, and so
            // is a private key that is written out; any other stays hidden.
            Ty::Secret if plain => Some(Value::from(match crate::mkey::decrypt(text) {
                // A text that is empty or no UTF-8 was read all the same;
                // it is no secret a field can take.
                Some(bytes) => match String::from_utf8(bytes) {
                    Ok(secret) if !secret.is_empty() => snapshot::plain(&secret),
                    _ => snapshot::SECRET_PLACEHOLDER.to_string(),
                },
                None => match snapshot::key_block_in(text) {
                    Some(key) => snapshot::plain(key),
                    // Counted in `carry_keys`, on what the snapshot holds.
                    None => match text.trim().starts_with(snapshot::STORED_SECRET_PREFIX) {
                        true => UNREAD_SECRET.to_string(),
                        false => snapshot::SECRET_PLACEHOLDER.to_string(),
                    },
                },
            })),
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
mod tests;

#[cfg(test)]
mod review25;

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
mod selection29;

#[cfg(test)]
mod scale25;

/// Tests of the security review of 2026-12-15 (area 4, the converter).
/// Each fails as long as the finding it names stands.
#[cfg(test)]
mod sec_review_1215;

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
mod inherited33;

/// Item 33: `--shared-needed` keeps of `shared` and the device groups above
/// a selected one only the objects that something kept names.
#[cfg(test)]
mod needed33;

/// Item 33: a folder path in `--map-device-group`, and `--create-parents`.
#[cfg(test)]
mod paths33;

/// sec33: security review of the folder paths of item 33.
#[cfg(test)]
mod sec33_paths;

/// Review of item 33 (bugs): `--shared-needed` closure and folder paths.
#[cfg(test)]
mod rev33_bugs;

/// Review of item 33 (bugs): objects a folder above provides.
#[cfg(test)]
mod rev33_provided;

/// Bug review of the older parts of the conversion (2026-12-17). Each test
/// fails on the code it was written against.
#[cfg(test)]
mod audit_bugs;
/// Security audit of the Panorama conversion (2026-12-17). Each test fails
/// as long as the finding it names stands. Invented XML only.
#[cfg(test)]
mod audit_panorama_sec;

/// The fixes of the audit of 2026-12-17 where the review tests do not
/// reach: what a rule may hold and still be converted, the query of a list
/// URL, and the other router choices.
#[cfg(test)]
mod audit_fixes;

/// Review of the audit fix pass (2026-12-17). Each test fails while the
/// regression it names is in the code.
#[cfg(test)]
mod fix34_panorama;
/// Security review of the fix pass of 2026-12-17 (fix34-sec). Each test
/// fails as long as the finding it names stands.
#[cfg(test)]
mod fix34sec;

#[cfg(test)]
mod fix34_rules;

/// Tests of the third fix pass of item 34 beyond the review tests.
#[cfg(test)]
mod fix34c_rules;

/// Bug review of the second fix pass of item 34 (fix34b-bug). Each test
/// fails as long as the finding it names stands.
#[cfg(test)]
mod fix34b;

/// Security review of the second fix pass of item 34 (fix34b-sec). Each
/// test fails as long as the finding it names stands.
#[cfg(test)]
mod fix34bsec;

#[cfg(test)]
mod fix34c_bug;

/// Security review of the third fix pass of item 34 (fix34c-sec). Each
/// test fails as long as the finding it names stands.
#[cfg(test)]
mod fix34csec;

/// Bug review of the fourth fix pass of item 34 (fix34d-bug).
#[cfg(test)]
mod fix34d_bug;

/// Security review of the fourth fix pass of item 34 (fix34d-sec).
#[cfg(test)]
mod fix34dsec;

#[cfg(test)]
mod rev36_bugs;

#[cfg(test)]
mod rev36_sec;

#[cfg(test)]
mod rev36_mut;

/// Item 58: secrets and private keys that a Panorama config holds under
/// the default master key are read and carried into the snapshot.
#[cfg(test)]
mod secrets58;

/// Bug review of item 58.
#[cfg(test)]
mod rev58_bugs;

/// Mutation review of item 58: what counts as read and as unread, a key
/// that is written out, an empty secret, the passphrase of a carried key,
/// and a cipher text in a field that is no secret.
#[cfg(test)]
mod rev58_mut;

/// End-of-round bug review, part B (items 52 to 61).
#[cfg(test)]
mod final_bugs;
