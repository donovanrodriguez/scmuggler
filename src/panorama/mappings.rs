use super::*;

/// One Panorama element that becomes a registry collection: its path below
/// a container (`shared`, a device group entry, or the merged config of a
/// template stack, see `template_root`) and the shape of what it holds,
/// written as described at `parse_fields`. A `*` in the path stands for any
/// named entry.
pub(super) struct Mapping {
    pub(super) path: &'static [&'static str],
    pub(super) collection: &'static str,
    pub(super) shape: &'static str,
    pub(super) kind: Kind,
    /// The key that gets the name of the entry the last `*` of the path
    /// matched (the parent interface of a subinterface).
    pub(super) parent: Option<&'static str>,
    /// Read this child of each entry instead of the entry itself; an entry
    /// without it gives no item.
    pub(super) within: Option<&'static str>,
    /// The key the entry's name goes to.
    pub(super) name_key: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Kind {
    /// Each named `entry` child is an item.
    Entries,
    /// The element's children are fields of the one settings object of the
    /// collection, at this dotted key path ("" is the top level). Several
    /// mappings can share a path and split its children.
    Single(&'static str),
}

pub(super) const fn m(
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

pub(super) const fn single(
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
    pub(super) const fn parent(self, key: &'static str) -> Mapping {
        Mapping {
            parent: Some(key),
            ..self
        }
    }

    pub(super) const fn within(self, child: &'static str) -> Mapping {
        Mapping {
            within: Some(child),
            ..self
        }
    }

    pub(super) const fn named(self, key: &'static str) -> Mapping {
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
pub(super) const MAPPINGS: &[Mapping] = &[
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
pub(super) const FOLDER_ELEMENTS: &[&str] = &["description", "reference-templates"];

/// Elements that are known and not converted, with the reason the report
/// gives.
pub(super) const NOT_CONVERTED: &[(&[&str], &str)] = &[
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
pub(super) const LEFT_OUT_REASONS: &[(&str, &str)] = &[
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
pub(super) const TEMPLATE_REFS: &[(&str, &str, &str)] = &[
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
pub(super) fn note_template_names(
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
pub(super) const VARIABLE_TYPES: &[&str] = &[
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
pub(super) const COLORS: &[(&str, &str)] = &[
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
