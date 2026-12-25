//! Prisma SD-WAN (`sdwan/unified/open_api_unified.json` in the pan.dev
//! repo): the tenant-scoped policy and profile families and the rules of
//! the policy sets as one `scope::TenantApi`. The lab tenant answered on
//! 2026-12-15; see "Live check of Prisma SD-WAN" and "Item 28 facts" in
//! CLAUDE.md for what was seen and what is from the spec.
//!
//! Each family is listed at the newest version the spec has for it. The
//! keys a snapshot keeps are the properties of the family's create request
//! without the ones the server sets; a key that holds the id of an object
//! of another family listed here holds that object's name in a snapshot
//! (`IdRef::id`), and every other key that holds an id is under `id_keys`,
//! so such an object is written only into the tenant it came from.
//!
//! The rules of a policy set live below the set
//! (`/<sets>/{parent}/<rules>`, `TenantCollection::within`). A rule keeps
//! the keys the live listing has and the name of its set under
//! `policyset`, which no write sends. A prefix filter id of a rule can
//! belong to the global or to the local family (`IdRef::or`), an
//! application is named through `appdefs`, which is read only for its ids
//! and names (`lookup`), and the ids of devices and directory users are
//! under `id_keys`. The rule order of a NAT, security, or performance
//! policy set is a second view of the set's listing (`view_of`), written
//! after the rules exist. The NAT set refuses the delete of a rule its
//! order names (seen live on 2026-12-16), so its order is written before
//! the deletes of a plan (`blocks_deletes`); the security set took such a
//! delete, and its order and the performance set's, which was not seen
//! either way, are written after them (`after_deletes`).
//!
//! The config below a site (`/sites/{parent}/<family>`, item 28) is read
//! and never written, like the sites themselves: WAN interfaces, LAN
//! networks, DHCP servers, clusters, zones, prefixes, and a few settings.
//! What names a device is left out of it (the elements of a hub cluster,
//! the interfaces of an element in a zone, the MAC addresses of a DHCP
//! server's static mappings), and so is the free-form `conf` of an
//! extension. Nothing below an element is read, nor the elements, the
//! machines, and the element shells: config of one device does not carry
//! over to another tenant's hardware, and no serial number or hardware id
//! reaches a snapshot.
//!
//! The legacy security and network policies, the event correlation
//! policy, the enterprise prefix set, and the custom application
//! definitions are read and never written as well (`SDWAN_READ_ONLY`). No
//! tenant showed an object of any of them, so each is `unseen`: a listing
//! scmuggler cannot read is left out with a warning.
//!
//! The families that hold keys or name people are not read.

use crate::scope::{
    Effect, IdRef, IdShape, Lock, Paging, TenantApi, TenantCollection, Within, PLAIN,
};

/// What every family shares: `{count, items}` in one answer, an `id`, and
/// an `_etag` that an update sends back.
const SDWAN_OBJECT: TenantCollection = TenantCollection {
    list_key: "items",
    id_shape: IdShape::Token,
    strip: &["id", "_etag"],
    body_etag: Some("_etag"),
    whole_schema: true,
    ..PLAIN
};

/// A family that is exported and compared and never written, and that no
/// tenant was seen to answer with an object: its shape is the spec's.
const SDWAN_READ_ONLY: TenantCollection = TenantCollection {
    creates: false,
    changes: false,
    deletes: false,
    whole_schema: false,
    unseen: true,
    ..SDWAN_OBJECT
};

/// Why the config below a site is never written.
const SITE_REASON: &str = "it is config of a site, where devices are deployed, and scmuggler \
                           does not create, change, or delete a site or what is configured \
                           below it";

/// Why the legacy policy families are never written.
const LEGACY_REASON: &str = "it is a legacy policy family that no tenant showed an object of, \
                             so scmuggler only reads it";

/// Why the event correlation policy is never written.
const EVENT_REASON: &str = "the spec gives no usable request schema for an event correlation \
                            policy set, and no tenant answered the listing";

/// Why the enterprise prefix set is never written.
const PREFIXSET_REASON: &str = "the enterprise prefixes decide what every site routes as \
                                internal, and no tenant showed the object";

/// Why a custom application definition is never written.
const APPDEF_REASON: &str = "the spec does not give the shape of the IP and UDP rules of an \
                             application definition, which a snapshot leaves out, so a write \
                             would be incomplete";

/// True for an application definition a tenant made itself. The create
/// request of the spec takes `custom` as the only `app_type`; that the
/// predefined definitions of a listing carry another value was not seen.
fn is_custom_appdef(v: &crate::json::Value) -> bool {
    v.get("app_type").and_then(crate::json::Value::as_str) == Some("custom")
}

pub static SDWAN: TenantApi = TenantApi {
    name: "sdwan",
    title: "Prisma SD-WAN",
    base_url: "https://api.sase.paloaltonetworks.com",
    prefix: "/sdwan",
    // Seen live on 2026-12-15: a tenant service group without Prisma
    // SD-WAN answers the profile call with HTTP 400
    // (`PROFILE_INVALID_TSG_ID`).
    absent_when: &[400, 403, 404],
    unseen: false,
    asked_once: true,
    licensed_by: &["cgx"],
    refusal_hint: "",
    region_header: None,
    // The docs say every other call answers 403 until this one was made
    // with the access token.
    session_path: Some("/sdwan/v2.1/api/profile"),
    paging: Paging::Whole,
    page_size: 200,
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "networkcontexts",
            list_path: "/sdwan/v2.0/api/networkcontexts",
            keep: Some(&["description", "name"]),
            sends: Some(&["description", "name"]),
            create_path: "/sdwan/v2.0/api/networkcontexts",
            update_path: "/sdwan/v2.0/api/networkcontexts",
            delete_path: "/sdwan/v2.0/api/networkcontexts",
            noun: "networkcontexts entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "securityzones",
            list_path: "/sdwan/v2.2/api/securityzones",
            keep: Some(&["is_l2", "tcp_allow_non_syn", "description", "name"]),
            sends: Some(&["is_l2", "tcp_allow_non_syn", "description", "name"]),
            create_path: "/sdwan/v2.2/api/securityzones",
            update_path: "/sdwan/v2.2/api/securityzones",
            delete_path: "/sdwan/v2.2/api/securityzones",
            noun: "securityzones entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "natzones",
            list_path: "/sdwan/v2.0/api/natzones",
            keep: Some(&["tags", "description", "name", "default_for_public_interfaces"]),
            sends: Some(&["tags", "description", "name"]),
            locked: &[Lock::Flag("default_for_public_interfaces")],
            create_path: "/sdwan/v2.0/api/natzones",
            update_path: "/sdwan/v2.0/api/natzones",
            delete_path: "/sdwan/v2.0/api/natzones",
            noun: "natzones entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "natpolicypools",
            list_path: "/sdwan/v2.0/api/natpolicypools",
            keep: Some(&["description", "name", "tags"]),
            sends: Some(&["description", "name", "tags"]),
            create_path: "/sdwan/v2.0/api/natpolicypools",
            update_path: "/sdwan/v2.0/api/natpolicypools",
            delete_path: "/sdwan/v2.0/api/natpolicypools",
            noun: "natpolicypools entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "natglobalprefixes",
            list_path: "/sdwan/v2.0/api/natglobalprefixes",
            keep: Some(&["ipv4_prefixes", "tags", "description", "name"]),
            sends: Some(&["ipv4_prefixes", "tags", "description", "name"]),
            create_path: "/sdwan/v2.0/api/natglobalprefixes",
            update_path: "/sdwan/v2.0/api/natglobalprefixes",
            delete_path: "/sdwan/v2.0/api/natglobalprefixes",
            noun: "natglobalprefixes entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "natlocalprefixes",
            list_path: "/sdwan/v2.0/api/natlocalprefixes",
            keep: Some(&["tags", "description", "name"]),
            sends: Some(&["tags", "description", "name"]),
            create_path: "/sdwan/v2.0/api/natlocalprefixes",
            update_path: "/sdwan/v2.0/api/natlocalprefixes",
            delete_path: "/sdwan/v2.0/api/natlocalprefixes",
            noun: "natlocalprefixes entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "networkpolicyglobalprefixes",
            list_path: "/sdwan/v2.1/api/networkpolicyglobalprefixes",
            keep: Some(&["ipv6_prefixes", "ipv4_prefixes", "tags", "description", "name"]),
            sends: Some(&["ipv6_prefixes", "ipv4_prefixes", "tags", "description", "name"]),
            create_path: "/sdwan/v2.1/api/networkpolicyglobalprefixes",
            update_path: "/sdwan/v2.1/api/networkpolicyglobalprefixes",
            delete_path: "/sdwan/v2.1/api/networkpolicyglobalprefixes",
            noun: "networkpolicyglobalprefixes entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "networkpolicylocalprefixes",
            list_path: "/sdwan/v2.0/api/networkpolicylocalprefixes",
            keep: Some(&["tags", "description", "name"]),
            sends: Some(&["tags", "description", "name"]),
            create_path: "/sdwan/v2.0/api/networkpolicylocalprefixes",
            update_path: "/sdwan/v2.0/api/networkpolicylocalprefixes",
            delete_path: "/sdwan/v2.0/api/networkpolicylocalprefixes",
            noun: "networkpolicylocalprefixes entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "prioritypolicyglobalprefixes",
            list_path: "/sdwan/v2.1/api/prioritypolicyglobalprefixes",
            keep: Some(&["ipv6_prefixes", "ipv4_prefixes", "tags", "description", "name"]),
            sends: Some(&["ipv6_prefixes", "ipv4_prefixes", "tags", "description", "name"]),
            create_path: "/sdwan/v2.1/api/prioritypolicyglobalprefixes",
            update_path: "/sdwan/v2.1/api/prioritypolicyglobalprefixes",
            delete_path: "/sdwan/v2.1/api/prioritypolicyglobalprefixes",
            noun: "prioritypolicyglobalprefixes entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "prioritypolicylocalprefixes",
            list_path: "/sdwan/v2.0/api/prioritypolicylocalprefixes",
            keep: Some(&["tags", "description", "name"]),
            sends: Some(&["tags", "description", "name"]),
            create_path: "/sdwan/v2.0/api/prioritypolicylocalprefixes",
            update_path: "/sdwan/v2.0/api/prioritypolicylocalprefixes",
            delete_path: "/sdwan/v2.0/api/prioritypolicylocalprefixes",
            noun: "prioritypolicylocalprefixes entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "ngfwsecuritypolicyglobalprefixes",
            list_path: "/sdwan/v2.1/api/ngfwsecuritypolicyglobalprefixes",
            keep: Some(&["ipv6_prefixes", "ipv4_prefixes", "tags", "description", "name"]),
            sends: Some(&["ipv6_prefixes", "ipv4_prefixes", "tags", "description", "name"]),
            create_path: "/sdwan/v2.1/api/ngfwsecuritypolicyglobalprefixes",
            update_path: "/sdwan/v2.1/api/ngfwsecuritypolicyglobalprefixes",
            delete_path: "/sdwan/v2.1/api/ngfwsecuritypolicyglobalprefixes",
            noun: "ngfwsecuritypolicyglobalprefixes entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "ngfwsecuritypolicylocalprefixes",
            list_path: "/sdwan/v2.0/api/ngfwsecuritypolicylocalprefixes",
            keep: Some(&["tags", "description", "name"]),
            sends: Some(&["tags", "description", "name"]),
            create_path: "/sdwan/v2.0/api/ngfwsecuritypolicylocalprefixes",
            update_path: "/sdwan/v2.0/api/ngfwsecuritypolicylocalprefixes",
            delete_path: "/sdwan/v2.0/api/ngfwsecuritypolicylocalprefixes",
            noun: "ngfwsecuritypolicylocalprefixes entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "globalprefixfilters",
            list_path: "/sdwan/v2.0/api/globalprefixfilters",
            keep: Some(&["filters", "description", "name"]),
            sends: Some(&["filters", "description", "name"]),
            create_path: "/sdwan/v2.0/api/globalprefixfilters",
            update_path: "/sdwan/v2.0/api/globalprefixfilters",
            delete_path: "/sdwan/v2.0/api/globalprefixfilters",
            noun: "globalprefixfilters entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "localprefixfilters",
            list_path: "/sdwan/v2.0/api/localprefixfilters",
            keep: Some(&["description", "name"]),
            sends: Some(&["description", "name"]),
            create_path: "/sdwan/v2.0/api/localprefixfilters",
            update_path: "/sdwan/v2.0/api/localprefixfilters",
            delete_path: "/sdwan/v2.0/api/localprefixfilters",
            noun: "localprefixfilters entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "ipfixcollectorcontexts",
            list_path: "/sdwan/v2.0/api/ipfixcollectorcontexts",
            keep: Some(&["description", "name"]),
            sends: Some(&["description", "name"]),
            create_path: "/sdwan/v2.0/api/ipfixcollectorcontexts",
            update_path: "/sdwan/v2.0/api/ipfixcollectorcontexts",
            delete_path: "/sdwan/v2.0/api/ipfixcollectorcontexts",
            noun: "ipfixcollectorcontexts entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "ipfixfiltercontexts",
            list_path: "/sdwan/v2.0/api/ipfixfiltercontexts",
            keep: Some(&["description", "name"]),
            sends: Some(&["description", "name"]),
            create_path: "/sdwan/v2.0/api/ipfixfiltercontexts",
            update_path: "/sdwan/v2.0/api/ipfixfiltercontexts",
            delete_path: "/sdwan/v2.0/api/ipfixfiltercontexts",
            noun: "ipfixfiltercontexts entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "ipfixglobalprefixes",
            list_path: "/sdwan/v2.0/api/ipfixglobalprefixes",
            keep: Some(&["ipv4_prefixes", "tags", "description", "name"]),
            sends: Some(&["ipv4_prefixes", "tags", "description", "name"]),
            create_path: "/sdwan/v2.0/api/ipfixglobalprefixes",
            update_path: "/sdwan/v2.0/api/ipfixglobalprefixes",
            delete_path: "/sdwan/v2.0/api/ipfixglobalprefixes",
            noun: "ipfixglobalprefixes entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "ipfixlocalprefixes",
            list_path: "/sdwan/v2.0/api/ipfixlocalprefixes",
            keep: Some(&["tags", "description", "name"]),
            sends: Some(&["tags", "description", "name"]),
            create_path: "/sdwan/v2.0/api/ipfixlocalprefixes",
            update_path: "/sdwan/v2.0/api/ipfixlocalprefixes",
            delete_path: "/sdwan/v2.0/api/ipfixlocalprefixes",
            noun: "ipfixlocalprefixes entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "ipfixtemplates",
            list_path: "/sdwan/v2.0/api/ipfixtemplates",
            keep: Some(&["option_export_timeout", "template_export_timeout", "options", "generate_biflow", "flow_fields", "tags", "description", "name"]),
            sends: Some(&["option_export_timeout", "template_export_timeout", "options", "generate_biflow", "flow_fields", "tags", "description", "name"]),
            create_path: "/sdwan/v2.0/api/ipfixtemplates",
            update_path: "/sdwan/v2.0/api/ipfixtemplates",
            delete_path: "/sdwan/v2.0/api/ipfixtemplates",
            noun: "ipfixtemplates entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "ipfixprofiles",
            list_path: "/sdwan/v2.0/api/ipfixprofiles",
            keep: Some(&["sampler", "export_cache_timeout", "ipfixtemplate_id", "filters", "collector_config", "tags", "description", "name"]),
            sends: Some(&["sampler", "export_cache_timeout", "ipfixtemplate_id", "filters", "collector_config", "tags", "description", "name"]),
            refs: &[IdRef::id("", "ipfixtemplate_id", "ipfixtemplates"), IdRef::id("filters", "ipfixfiltercontext_ids", "ipfixfiltercontexts"), IdRef::id("collector_config", "ipfixcollectorcontext_id", "ipfixcollectorcontexts")],
            id_keys: &["app_def_ids", "src_prefixes_id", "dst_prefixes_id"],
            create_path: "/sdwan/v2.0/api/ipfixprofiles",
            update_path: "/sdwan/v2.0/api/ipfixprofiles",
            delete_path: "/sdwan/v2.0/api/ipfixprofiles",
            noun: "ipfixprofiles entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "dnsserviceroles",
            list_path: "/sdwan/v2.0/api/dnsserviceroles",
            keep: Some(&["tags", "description", "name"]),
            sends: Some(&["tags", "description", "name"]),
            create_path: "/sdwan/v2.0/api/dnsserviceroles",
            update_path: "/sdwan/v2.0/api/dnsserviceroles",
            delete_path: "/sdwan/v2.0/api/dnsserviceroles",
            noun: "dnsserviceroles entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "dnsserviceprofiles",
            list_path: "/sdwan/v2.1/api/dnsserviceprofiles",
            keep: Some(&["dns_forward_config", "authoritative_config", "domains_to_addresses", "dnssec_config", "enable_dnssec_proxy", "dns_rebind_config", "cache_config", "dns_response_overrides", "dns_queries_metadata", "edns_packet_max", "enable_dns_loop_detection", "enable_strict_domain_name", "listen_port", "listen_dnsservicerole_id", "tags", "description", "name"]),
            sends: Some(&["dns_forward_config", "authoritative_config", "domains_to_addresses", "dnssec_config", "enable_dnssec_proxy", "dns_rebind_config", "cache_config", "dns_response_overrides", "dns_queries_metadata", "edns_packet_max", "enable_dns_loop_detection", "enable_strict_domain_name", "listen_port", "listen_dnsservicerole_id", "tags", "description", "name"]),
            refs: &[IdRef::id("dns_forward_config.dns_servers", "forward_dnsservicerole_id", "dnsserviceroles"), IdRef::id("authoritative_config.servers", "dnsservicerole_id", "dnsserviceroles"), IdRef::id("", "listen_dnsservicerole_id", "dnsserviceroles")],
            create_path: "/sdwan/v2.1/api/dnsserviceprofiles",
            update_path: "/sdwan/v2.1/api/dnsserviceprofiles",
            delete_path: "/sdwan/v2.1/api/dnsserviceprofiles",
            noun: "dnsserviceprofiles entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "elementsystemlimitprofiles",
            list_path: "/sdwan/v2.0/api/elementsystemlimitprofiles",
            keep: Some(&["flow_acceptance_criteria", "tags", "description", "name"]),
            sends: Some(&["flow_acceptance_criteria", "tags", "description", "name"]),
            create_path: "/sdwan/v2.0/api/elementsystemlimitprofiles",
            update_path: "/sdwan/v2.0/api/elementsystemlimitprofiles",
            delete_path: "/sdwan/v2.0/api/elementsystemlimitprofiles",
            noun: "elementsystemlimitprofiles entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "pathgroups",
            list_path: "/sdwan/v2.1/api/pathgroups",
            keep: Some(&["paths", "description", "name"]),
            sends: Some(&["paths", "description", "name"]),
            create_path: "/sdwan/v2.1/api/pathgroups",
            update_path: "/sdwan/v2.1/api/pathgroups",
            delete_path: "/sdwan/v2.1/api/pathgroups",
            noun: "pathgroups entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "wannetworks",
            list_path: "/sdwan/v2.1/api/wannetworks",
            keep: Some(&["provider_as_numbers", "type", "tags", "description", "name"]),
            sends: Some(&["provider_as_numbers", "type", "tags", "description", "name"]),
            create_path: "/sdwan/v2.1/api/wannetworks",
            update_path: "/sdwan/v2.1/api/wannetworks",
            delete_path: "/sdwan/v2.1/api/wannetworks",
            noun: "wannetworks entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "wanoverlays",
            list_path: "/sdwan/v2.0/api/wanoverlays",
            keep: Some(&["vni", "description", "name"]),
            sends: Some(&["vni", "description", "name"]),
            create_path: "/sdwan/v2.0/api/wanoverlays",
            update_path: "/sdwan/v2.0/api/wanoverlays",
            delete_path: "/sdwan/v2.0/api/wanoverlays",
            noun: "wanoverlays entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "vrfcontexts",
            list_path: "/sdwan/v2.0/api/vrfcontexts",
            keep: Some(&["tags", "description", "name", "default_vrf_context"]),
            sends: Some(&["tags", "description", "name"]),
            locked: &[Lock::Flag("default_vrf_context")],
            create_path: "/sdwan/v2.0/api/vrfcontexts",
            update_path: "/sdwan/v2.0/api/vrfcontexts",
            delete_path: "/sdwan/v2.0/api/vrfcontexts",
            noun: "vrfcontexts entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "vrfcontextprofiles",
            list_path: "/sdwan/v2.0/api/vrfcontextprofiles",
            keep: Some(&["vrf_context_route_leak_rules", "vrf_context_ids", "tags", "description", "name", "default_vrf_context_profile"]),
            sends: Some(&["vrf_context_route_leak_rules", "vrf_context_ids", "tags", "description", "name"]),
            locked: &[Lock::Flag("default_vrf_context_profile")],
            refs: &[IdRef::id("vrf_context_route_leak_rules", "dest_vrf_context_id", "vrfcontexts"), IdRef::id("vrf_context_route_leak_rules", "src_vrf_context_id", "vrfcontexts"), IdRef::id("", "vrf_context_ids", "vrfcontexts")],
            create_path: "/sdwan/v2.0/api/vrfcontextprofiles",
            update_path: "/sdwan/v2.0/api/vrfcontextprofiles",
            delete_path: "/sdwan/v2.0/api/vrfcontextprofiles",
            noun: "vrfcontextprofiles entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "probeconfigs",
            list_path: "/sdwan/v2.1/api/probeconfigs",
            keep: Some(&["enabled", "endpoints", "tags", "description", "name"]),
            sends: Some(&["enabled", "endpoints", "tags", "description", "name"]),
            create_path: "/sdwan/v2.1/api/probeconfigs",
            update_path: "/sdwan/v2.1/api/probeconfigs",
            delete_path: "/sdwan/v2.1/api/probeconfigs",
            noun: "probeconfigs entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "probeprofiles",
            list_path: "/sdwan/v2.0/api/probeprofiles",
            keep: Some(&["probe_config_ids", "tags", "description", "name"]),
            sends: Some(&["probe_config_ids", "tags", "description", "name"]),
            refs: &[IdRef::id("", "probe_config_ids", "probeconfigs")],
            create_path: "/sdwan/v2.0/api/probeprofiles",
            update_path: "/sdwan/v2.0/api/probeprofiles",
            delete_path: "/sdwan/v2.0/api/probeprofiles",
            noun: "probeprofiles entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "waninterfacelabels",
            list_path: "/sdwan/v2.6/api/waninterfacelabels",
            keep: Some(&["app_acceleration_enabled", "probe_profile_id", "l3_reachability", "bwc_enabled", "use_lqm_for_non_hub_paths", "lqm_enabled", "use_for_application_reachability_probes", "use_for_controller_connections", "vpnlink_configuration", "label", "tags", "description", "name"]),
            sends: Some(&["app_acceleration_enabled", "probe_profile_id", "l3_reachability", "bwc_enabled", "use_lqm_for_non_hub_paths", "lqm_enabled", "use_for_application_reachability_probes", "use_for_controller_connections", "vpnlink_configuration", "label", "tags", "description", "name"]),
            refs: &[IdRef::id("", "probe_profile_id", "probeprofiles"), IdRef::id("l3_reachability", "probe_config_ids", "probeconfigs")],
            creates: false,
            update_path: "/sdwan/v2.6/api/waninterfacelabels",
            deletes: false,
            reason: "the API has no create or delete request for it",
            noun: "waninterfacelabels entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "perfmgmtthresholdprofiles",
            list_path: "/sdwan/v2.1/api/perfmgmtthresholdprofiles",
            keep: Some(&["hard_limit_app_metrics", "soft_limit_app_metrics", "lqm_thresholds", "tags", "description", "name", "is_default"]),
            sends: Some(&["hard_limit_app_metrics", "soft_limit_app_metrics", "lqm_thresholds", "tags", "description", "name"]),
            locked: &[Lock::Flag("is_default")],
            create_path: "/sdwan/v2.1/api/perfmgmtthresholdprofiles",
            update_path: "/sdwan/v2.1/api/perfmgmtthresholdprofiles",
            delete_path: "/sdwan/v2.1/api/perfmgmtthresholdprofiles",
            noun: "perfmgmtthresholdprofiles entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "natpolicysets",
            list_path: "/sdwan/v2.0/api/natpolicysets",
            keep: Some(&["tags", "description", "name"]),
            sends: Some(&["tags", "description", "name"]),
            create_path: "/sdwan/v2.0/api/natpolicysets",
            update_path: "/sdwan/v2.0/api/natpolicysets",
            delete_path: "/sdwan/v2.0/api/natpolicysets",
            noun: "natpolicysets entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "networkpolicysets",
            list_path: "/sdwan/v2.0/api/networkpolicysets",
            keep: Some(&["tags", "description", "name", "defaultrule_policyset"]),
            sends: Some(&["tags", "description", "name"]),
            locked: &[Lock::Flag("defaultrule_policyset")],
            create_path: "/sdwan/v2.0/api/networkpolicysets",
            update_path: "/sdwan/v2.0/api/networkpolicysets",
            delete_path: "/sdwan/v2.0/api/networkpolicysets",
            noun: "networkpolicysets entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "prioritypolicysets",
            list_path: "/sdwan/v2.0/api/prioritypolicysets",
            keep: Some(&["template", "default_rule_dscp_mappings", "business_priority_names", "bandwidth_allocation_schemes", "tags", "description", "name", "defaultrule_policyset"]),
            sends: Some(&["template", "default_rule_dscp_mappings", "business_priority_names", "bandwidth_allocation_schemes", "tags", "description", "name"]),
            locked: &[Lock::Flag("defaultrule_policyset")],
            create_path: "/sdwan/v2.0/api/prioritypolicysets",
            update_path: "/sdwan/v2.0/api/prioritypolicysets",
            delete_path: "/sdwan/v2.0/api/prioritypolicysets",
            noun: "prioritypolicysets entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "ngfwsecuritypolicysets",
            list_path: "/sdwan/v2.0/api/ngfwsecuritypolicysets",
            keep: Some(&["tags", "description", "name", "defaultrule_policyset"]),
            sends: Some(&["tags", "description", "name"]),
            locked: &[Lock::Flag("defaultrule_policyset")],
            create_path: "/sdwan/v2.0/api/ngfwsecuritypolicysets",
            update_path: "/sdwan/v2.0/api/ngfwsecuritypolicysets",
            delete_path: "/sdwan/v2.0/api/ngfwsecuritypolicysets",
            noun: "ngfwsecuritypolicysets entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "perfmgmtpolicysets",
            list_path: "/sdwan/v2.0/api/perfmgmtpolicysets",
            keep: Some(&["tags", "description", "name", "defaultrule_policyset"]),
            sends: Some(&["tags", "description", "name"]),
            locked: &[Lock::Flag("defaultrule_policyset")],
            create_path: "/sdwan/v2.0/api/perfmgmtpolicysets",
            update_path: "/sdwan/v2.0/api/perfmgmtpolicysets",
            delete_path: "/sdwan/v2.0/api/perfmgmtpolicysets",
            noun: "perfmgmtpolicysets entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "natpolicysetstacks",
            list_path: "/sdwan/v2.0/api/natpolicysetstacks",
            keep: Some(&["policyset_ids", "tags", "description", "name", "default_policysetstack"]),
            sends: Some(&["policyset_ids", "tags", "description", "name"]),
            locked: &[Lock::Flag("default_policysetstack")],
            refs: &[IdRef::id("", "policyset_ids", "natpolicysets")],
            create_path: "/sdwan/v2.0/api/natpolicysetstacks",
            update_path: "/sdwan/v2.0/api/natpolicysetstacks",
            delete_path: "/sdwan/v2.0/api/natpolicysetstacks",
            noun: "natpolicysetstacks entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "networkpolicysetstacks",
            list_path: "/sdwan/v2.0/api/networkpolicysetstacks",
            keep: Some(&["defaultrule_policyset_id", "policyset_ids", "tags", "description", "name", "default_policysetstack"]),
            sends: Some(&["defaultrule_policyset_id", "policyset_ids", "tags", "description", "name"]),
            locked: &[Lock::Flag("default_policysetstack")],
            refs: &[IdRef::id("", "defaultrule_policyset_id", "networkpolicysets"), IdRef::id("", "policyset_ids", "networkpolicysets")],
            create_path: "/sdwan/v2.0/api/networkpolicysetstacks",
            update_path: "/sdwan/v2.0/api/networkpolicysetstacks",
            delete_path: "/sdwan/v2.0/api/networkpolicysetstacks",
            noun: "networkpolicysetstacks entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "prioritypolicysetstacks",
            list_path: "/sdwan/v2.0/api/prioritypolicysetstacks",
            keep: Some(&["defaultrule_policyset_id", "policyset_ids", "tags", "description", "name", "default_policysetstack"]),
            sends: Some(&["defaultrule_policyset_id", "policyset_ids", "tags", "description", "name"]),
            locked: &[Lock::Flag("default_policysetstack")],
            refs: &[IdRef::id("", "defaultrule_policyset_id", "prioritypolicysets"), IdRef::id("", "policyset_ids", "prioritypolicysets")],
            create_path: "/sdwan/v2.0/api/prioritypolicysetstacks",
            update_path: "/sdwan/v2.0/api/prioritypolicysetstacks",
            delete_path: "/sdwan/v2.0/api/prioritypolicysetstacks",
            noun: "prioritypolicysetstacks entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "ngfwsecuritypolicysetstacks",
            list_path: "/sdwan/v2.0/api/ngfwsecuritypolicysetstacks",
            keep: Some(&["defaultrule_policyset_id", "policyset_ids", "tags", "description", "name"]),
            sends: Some(&["defaultrule_policyset_id", "policyset_ids", "tags", "description", "name"]),
            refs: &[IdRef::id("", "defaultrule_policyset_id", "ngfwsecuritypolicysets"), IdRef::id("", "policyset_ids", "ngfwsecuritypolicysets")],
            create_path: "/sdwan/v2.0/api/ngfwsecuritypolicysetstacks",
            update_path: "/sdwan/v2.0/api/ngfwsecuritypolicysetstacks",
            delete_path: "/sdwan/v2.0/api/ngfwsecuritypolicysetstacks",
            noun: "ngfwsecuritypolicysetstacks entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "perfmgmtpolicysetstacks",
            list_path: "/sdwan/v2.0/api/perfmgmtpolicysetstacks",
            keep: Some(&["defaultrule_policyset_id", "policyset_ids", "tags", "description", "name", "default_policysetstack"]),
            sends: Some(&["defaultrule_policyset_id", "policyset_ids", "tags", "description", "name"]),
            locked: &[Lock::Flag("default_policysetstack")],
            refs: &[IdRef::id("", "defaultrule_policyset_id", "perfmgmtpolicysets"), IdRef::id("", "policyset_ids", "perfmgmtpolicysets")],
            create_path: "/sdwan/v2.0/api/perfmgmtpolicysetstacks",
            update_path: "/sdwan/v2.0/api/perfmgmtpolicysetstacks",
            delete_path: "/sdwan/v2.0/api/perfmgmtpolicysetstacks",
            noun: "perfmgmtpolicysetstacks entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "securityprofilegroups",
            list_path: "/sdwan/v2.0/api/securityprofilegroups",
            strip: &["id", "_etag", "dns_security_profile.profile_id", "dns_security_profile.etag", "dns_security_profile.cm_version", "url_filtering_profile.profile_id", "url_filtering_profile.etag", "url_filtering_profile.cm_version", "spyware_profile.profile_id", "spyware_profile.etag", "spyware_profile.cm_version", "vulnerability_profile.profile_id", "vulnerability_profile.etag", "vulnerability_profile.cm_version"],
            keep: Some(&["dns_security_profile", "url_filtering_profile", "spyware_profile", "vulnerability_profile", "name", "predefined"]),
            sends: Some(&["dns_security_profile", "url_filtering_profile", "spyware_profile", "vulnerability_profile", "name"]),
            locked: &[Lock::Flag("predefined")],
            create_path: "/sdwan/v2.0/api/securityprofilegroups",
            update_path: "/sdwan/v2.0/api/securityprofilegroups",
            delete_path: "/sdwan/v2.0/api/securityprofilegroups",
            noun: "securityprofilegroups entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "syslogserverprofiles",
            list_path: "/sdwan/v2.1/api/syslogserverprofiles",
            keep: Some(&["enable_url_logging", "enable_dns_logging", "enable_threat_logging", "remote_ca_certificate", "enable_flow_logging", "severity_level", "protocol", "server_port", "server_fqdn", "server_ip", "tags", "description", "name"]),
            sends: Some(&["enable_url_logging", "enable_dns_logging", "enable_threat_logging", "remote_ca_certificate", "enable_flow_logging", "severity_level", "protocol", "server_port", "server_fqdn", "server_ip", "tags", "description", "name"]),
            create_path: "/sdwan/v2.1/api/syslogserverprofiles",
            update_path: "/sdwan/v2.1/api/syslogserverprofiles",
            delete_path: "/sdwan/v2.1/api/syslogserverprofiles",
            noun: "syslogserverprofiles entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "ntp-templates",
            list_path: "/sdwan/v2.0/api/templates/ntp",
            keep: Some(&["ntp_servers", "tags", "description", "name", "default_template"]),
            sends: Some(&["ntp_servers", "tags", "description", "name"]),
            locked: &[Lock::Flag("default_template")],
            create_path: "/sdwan/v2.0/api/templates/ntp",
            update_path: "/sdwan/v2.0/api/templates/ntp",
            delete_path: "/sdwan/v2.0/api/templates/ntp",
            noun: "ntp-templates entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "apnprofiles",
            list_path: "/sdwan/v2.0/api/apnprofiles",
            keep: Some(&["authentication", "clear_password", "password", "user_name", "apn", "tags", "description", "name"]),
            sends: Some(&["authentication", "clear_password", "password", "user_name", "apn", "tags", "description", "name"]),
            // `clear_password` is a boolean of the spec (whether the
            // password is sent in clear), no secret.
            secrets: &["password"],
            create_path: "/sdwan/v2.0/api/apnprofiles",
            update_path: "/sdwan/v2.0/api/apnprofiles",
            delete_path: "/sdwan/v2.0/api/apnprofiles",
            noun: "apnprofiles entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "deviceidprofiles",
            list_path: "/sdwan/v2.0/api/deviceidprofiles",
            keep: Some(&["v3_config", "v2_config", "snmp_version", "snmp_discovery_device_refresh_frequency", "snmp_discovery_network_refresh_frequency", "snmp_discovery_use_local_neighbours", "snmp_discovery_enabled", "tags", "description", "name"]),
            sends: Some(&["v3_config", "v2_config", "snmp_version", "snmp_discovery_device_refresh_frequency", "snmp_discovery_network_refresh_frequency", "snmp_discovery_use_local_neighbours", "snmp_discovery_enabled", "tags", "description", "name"]),
            secrets: &["v3_config.snmp_privacy_password_encrypted", "v3_config.snmp_privacy_password", "v3_config.snmp_auth_password_encrypted", "v3_config.snmp_auth_password", "v2_config.snmp_community_string"],
            create_path: "/sdwan/v2.0/api/deviceidprofiles",
            update_path: "/sdwan/v2.0/api/deviceidprofiles",
            delete_path: "/sdwan/v2.0/api/deviceidprofiles",
            noun: "deviceidprofiles entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "ipsecprofiles",
            list_path: "/sdwan/v2.3/api/ipsecprofiles",
            keep: Some(&["used_for", "dpd_timeout", "dpd_delay", "dpd_enable", "authentication", "ike_group", "esp_group", "tags", "description", "name"]),
            sends: Some(&["used_for", "dpd_timeout", "dpd_delay", "dpd_enable", "authentication", "ike_group", "esp_group", "tags", "description", "name"]),
            secrets: &["authentication.ppk_config.ppk_secret_hash", "authentication.ppk_config.ppk_secret_encrypted", "authentication.ppk_config.ppk_secret", "authentication.ikev1_params.xauth_secret_encrypted", "authentication.ikev1_params.xauth_secret_hash", "authentication.ikev1_params.xauth_secret", "authentication.x509Objects.passphrase", "authentication.x509Objects.private_key", "authentication.passphrase_encrypted", "authentication.passphrase", "authentication.private_key_encrypted", "authentication.private_key", "authentication.secret_encrypted", "authentication.secret_hash", "authentication.secret", "authentication.x509Objects.pkcs12_certificate", "authentication.x509Objects.keyPair", "authentication.x509Objects.certHolder"],
            id_keys: &["ppk_key_id", "certificate_profile_id", "local_pa_certificate_id", "pa_master_key_id"],
            create_path: "/sdwan/v2.3/api/ipsecprofiles",
            update_path: "/sdwan/v2.3/api/ipsecprofiles",
            delete_path: "/sdwan/v2.3/api/ipsecprofiles",
            // Seen live on 2026-12-25: an update of the profile Prisma
            // Access makes itself answers HTTP 400
            // `IPSECCONFIG_AUTO_CREATED` ("IPSec Profile auto created and
            // cannot be deleted or modified by user"). No listed field
            // marks it (its description says `Auto Generated by Prisma
            // Access`), so it is locked by its name.
            locked: &[Lock::In("name", &["Auto_PA_SDWAN_IPSecCrypto"])],
            // Seen live on 2026-12-24: a create with `secret: null`, or
            // without the key, answers HTTP 400
            // `IPSECCONFIG_AUTH_SECRET_NULL` for the type `psk`; an update
            // with `secret: null` answers 200, and so does one with a new
            // secret. No listing, read by id, or query gives the key. A
            // secret that is no base64 text answers HTTP 400
            // `IPSECCONFIG_INVALID_ENCODED_AUTH_SECRET` ("Authentication
            // secret should be encoded in base64").
            new_secret: Some(crate::scope::NewSecret {
                path: "authentication.secret",
                when: ("authentication.type", "psk"),
                base64: true,
                // The spec's flags for the post-quantum key and for XAuth.
                others: &[
                    "authentication.ppk_config.ppk_secret_configured",
                    "authentication.ikev1_params.xauth_type",
                ],
            }),
            noun: "ipsecprofiles entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "tacacs-plus-profiles",
            list_path: "/sdwan/v2.0/api/tacacs_plus_profiles",
            keep: Some(&["authentication_protocol", "tacacs_plus_servers", "tags", "description", "name"]),
            sends: Some(&["authentication_protocol", "tacacs_plus_servers", "tags", "description", "name"]),
            secrets: &["tacacs_plus_servers.secret"],
            create_path: "/sdwan/v2.0/api/tacacs_plus_profiles",
            update_path: "/sdwan/v2.0/api/tacacs_plus_profiles",
            delete_path: "/sdwan/v2.0/api/tacacs_plus_profiles",
            noun: "tacacs-plus-profiles entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "servicelabels",
            list_path: "/sdwan/v2.1/api/servicelabels",
            keep: Some(&["sase_properties", "type", "description", "name", "tags"]),
            sends: Some(&["sase_properties", "type", "description", "name", "tags"]),
            create_path: "/sdwan/v2.1/api/servicelabels",
            update_path: "/sdwan/v2.1/api/servicelabels",
            delete_path: "/sdwan/v2.1/api/servicelabels",
            noun: "servicelabels entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "multicastpeergroups",
            list_path: "/sdwan/v2.1/api/multicastpeergroups",
            keep: Some(&["is_source_site_receiver", "peer_sites", "tags", "description", "name"]),
            sends: Some(&["is_source_site_receiver", "peer_sites", "tags", "description", "name"]),
            id_keys: &["peer_site_id"],
            create_path: "/sdwan/v2.1/api/multicastpeergroups",
            update_path: "/sdwan/v2.1/api/multicastpeergroups",
            delete_path: "/sdwan/v2.1/api/multicastpeergroups",
            noun: "multicastpeergroups entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "sites",
            list_path: "/sdwan/v4.13/api/sites",
            keep: Some(&["element_system_limit_profile_id", "sgi_config", "app_acceleration_enabled", "prefer_lan_default_over_wan_default_route", "branch_gateway", "perfmgmt_policysetstack_id", "vrf_context_profile_id", "multicast_peer_group_id", "security_policysetstack_id", "extended_tags", "nat_policysetstack_id", "priority_policysetstack_id", "network_policysetstack_id", "service_binding", "security_policyset_id", "element_cluster_role", "policy_set_id", "location", "address", "admin_state", "tags", "description", "name"]),
            sends: Some(&["element_system_limit_profile_id", "sgi_config", "app_acceleration_enabled", "prefer_lan_default_over_wan_default_route", "branch_gateway", "perfmgmt_policysetstack_id", "vrf_context_profile_id", "multicast_peer_group_id", "security_policysetstack_id", "extended_tags", "nat_policysetstack_id", "priority_policysetstack_id", "network_policysetstack_id", "service_binding", "security_policyset_id", "element_cluster_role", "policy_set_id", "location", "address", "admin_state", "tags", "description", "name"]),
            refs: &[IdRef::id("", "element_system_limit_profile_id", "elementsystemlimitprofiles"), IdRef::id("", "perfmgmt_policysetstack_id", "perfmgmtpolicysetstacks"), IdRef::id("", "vrf_context_profile_id", "vrfcontextprofiles"), IdRef::id("", "multicast_peer_group_id", "multicastpeergroups"), IdRef::id("", "nat_policysetstack_id", "natpolicysetstacks"), IdRef::id("", "priority_policysetstack_id", "prioritypolicysetstacks"), IdRef::id("", "network_policysetstack_id", "networkpolicysetstacks")],
            id_keys: &["service_binding", "security_policysetstack_id", "security_policyset_id", "policy_set_id"],
            creates: false,
            changes: false,
            deletes: false,
            reason: "a site is where devices are deployed, and scmuggler does not create, change, or delete one",
            noun: "sites entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "serviceendpoints",
            list_path: "/sdwan/v3.1/api/serviceendpoints",
            keep: Some(&["liveliness_probe", "sase_properties", "disable_tunnel_reoptimization", "location", "address", "allow_enterprise_traffic", "service_link_peers", "site_id", "admin_up", "type", "description", "name", "tags", "is_sase"]),
            sends: Some(&["liveliness_probe", "sase_properties", "disable_tunnel_reoptimization", "location", "address", "allow_enterprise_traffic", "service_link_peers", "site_id", "admin_up", "type", "description", "name", "tags"]),
            locked: &[Lock::Flag("is_sase")],
            secret_urls: &["liveliness_probe.http.url"],
            refs: &[IdRef::id("", "site_id", "sites")],
            create_path: "/sdwan/v3.1/api/serviceendpoints",
            update_path: "/sdwan/v3.1/api/serviceendpoints",
            delete_path: "/sdwan/v3.1/api/serviceendpoints",
            noun: "serviceendpoints entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "servicebindingmaps",
            list_path: "/sdwan/v2.1/api/servicebindingmaps",
            keep: Some(&["service_bindings", "description", "name", "tags", "is_default"]),
            sends: Some(&["service_bindings", "description", "name", "tags"]),
            locked: &[Lock::Flag("is_default")],
            refs: &[IdRef::id("service_bindings", "service_endpoint_ids", "serviceendpoints"), IdRef::id("service_bindings", "service_label_id", "servicelabels")],
            create_path: "/sdwan/v2.1/api/servicebindingmaps",
            update_path: "/sdwan/v2.1/api/servicebindingmaps",
            delete_path: "/sdwan/v2.1/api/servicebindingmaps",
            noun: "servicebindingmaps entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "useridagents",
            list_path: "/sdwan/v2.0/api/useridagents",
            keep: Some(&["enabled", "authentication", "source_interface", "port", "server_fqdn", "server_ip", "tags", "description", "name", "site_id"]),
            sends: Some(&["enabled", "authentication", "source_interface", "port", "server_fqdn", "server_ip", "tags", "description", "name", "site_id"]),
            secrets: &["authentication.passphrase", "authentication.local_private_key", "authentication.collector_secret_encrypted", "authentication.collector_secret"],
            refs: &[IdRef::id("", "site_id", "sites")],
            create_path: "/sdwan/v2.0/api/useridagents",
            update_path: "/sdwan/v2.0/api/useridagents",
            delete_path: "/sdwan/v2.0/api/useridagents",
            noun: "useridagents entry",
            ..SDWAN_OBJECT
        },
        // Read only for the ids and names of the application definitions,
        // which the rules below name by id; see `TenantCollection::lookup`.
        TenantCollection {
            name: "appdefs",
            list_path: "/sdwan/v2.6/api/appdefs",
            name_key: "display_name",
            keep: Some(&["display_name"]),
            lookup: true,
            creates: false,
            changes: false,
            deletes: false,
            whole_schema: false,
            reason: "application definitions are read only to name the ones a rule uses",
            noun: "appdefs entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "networkpolicyrules",
            list_path: "/sdwan/v2.5/api/networkpolicysets/{parent}/networkpolicyrules",
            keep: Some(&["policyset", "app_def_ids", "best_path_config", "description", "dest_device_ids", "destination_prefixes_id", "enabled", "name", "network_context_id", "order_number", "paths_allowed", "service_context", "source_prefixes_id", "src_device_ids", "tags", "user_or_group"]),
            sends: Some(&["app_def_ids", "best_path_config", "description", "dest_device_ids", "destination_prefixes_id", "enabled", "name", "network_context_id", "order_number", "paths_allowed", "service_context", "source_prefixes_id", "src_device_ids", "tags", "user_or_group"]),
            refs: &[IdRef::id("", "app_def_ids", "appdefs"), IdRef::id("best_path_config", "probe_config_id", "probeconfigs"), IdRef::id("", "destination_prefixes_id", "networkpolicyglobalprefixes").or(&["networkpolicylocalprefixes"]), IdRef::id("", "source_prefixes_id", "networkpolicyglobalprefixes").or(&["networkpolicylocalprefixes"]), IdRef::id("", "network_context_id", "networkcontexts"), IdRef::id("service_context", "active_service_label_id", "servicelabels"), IdRef::id("service_context", "backup_service_label_id", "servicelabels")],
            id_keys: &["dest_device_ids", "src_device_ids", "user_group_ids", "user_ids"],
            within: Some(Within { parent: "networkpolicysets", key: "policyset" }),
            key_also: &["policyset"],
            names: &[("policyset", "networkpolicysets")],
            create_path: "/sdwan/v2.5/api/networkpolicysets/{parent}/networkpolicyrules",
            update_path: "/sdwan/v2.5/api/networkpolicysets/{parent}/networkpolicyrules",
            delete_path: "/sdwan/v2.5/api/networkpolicysets/{parent}/networkpolicyrules",
            noun: "networkpolicyrules entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "prioritypolicyrules",
            list_path: "/sdwan/v2.2/api/prioritypolicysets/{parent}/prioritypolicyrules",
            keep: Some(&["policyset", "app_def_ids", "description", "dest_device_ids", "destination_prefixes_id", "dscp", "enabled", "name", "network_context_id", "order_number", "priority_number", "source_prefixes_id", "src_device_ids", "tags", "user_or_group"]),
            sends: Some(&["app_def_ids", "description", "dest_device_ids", "destination_prefixes_id", "dscp", "enabled", "name", "network_context_id", "order_number", "priority_number", "source_prefixes_id", "src_device_ids", "tags", "user_or_group"]),
            refs: &[IdRef::id("", "app_def_ids", "appdefs"), IdRef::id("", "destination_prefixes_id", "prioritypolicyglobalprefixes").or(&["prioritypolicylocalprefixes"]), IdRef::id("", "source_prefixes_id", "prioritypolicyglobalprefixes").or(&["prioritypolicylocalprefixes"]), IdRef::id("", "network_context_id", "networkcontexts")],
            id_keys: &["dest_device_ids", "src_device_ids", "user_group_ids", "user_ids"],
            within: Some(Within { parent: "prioritypolicysets", key: "policyset" }),
            key_also: &["policyset"],
            names: &[("policyset", "prioritypolicysets")],
            create_path: "/sdwan/v2.2/api/prioritypolicysets/{parent}/prioritypolicyrules",
            update_path: "/sdwan/v2.2/api/prioritypolicysets/{parent}/prioritypolicyrules",
            delete_path: "/sdwan/v2.2/api/prioritypolicysets/{parent}/prioritypolicyrules",
            noun: "prioritypolicyrules entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "natpolicyrules",
            list_path: "/sdwan/v2.0/api/natpolicysets/{parent}/natpolicyrules",
            keep: Some(&["policyset", "actions", "description", "destination_ports", "destination_prefixes_id", "destination_zone_id", "enabled", "name", "protocol", "source_ports", "source_prefixes_id", "source_zone_id", "tags"]),
            sends: Some(&["actions", "description", "destination_ports", "destination_prefixes_id", "destination_zone_id", "enabled", "name", "protocol", "source_ports", "source_prefixes_id", "source_zone_id", "tags"]),
            refs: &[IdRef::id("actions", "nat_pool_id", "natpolicypools"), IdRef::id("", "destination_prefixes_id", "natglobalprefixes").or(&["natlocalprefixes"]), IdRef::id("", "source_prefixes_id", "natglobalprefixes").or(&["natlocalprefixes"]), IdRef::id("", "destination_zone_id", "natzones"), IdRef::id("", "source_zone_id", "natzones")],
            within: Some(Within { parent: "natpolicysets", key: "policyset" }),
            key_also: &["policyset"],
            names: &[("policyset", "natpolicysets")],
            create_path: "/sdwan/v2.0/api/natpolicysets/{parent}/natpolicyrules",
            update_path: "/sdwan/v2.0/api/natpolicysets/{parent}/natpolicyrules",
            delete_path: "/sdwan/v2.0/api/natpolicysets/{parent}/natpolicyrules",
            noun: "natpolicyrules entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "ngfwsecuritypolicyrules",
            list_path: "/sdwan/v2.3/api/ngfwsecuritypolicysets/{parent}/ngfwsecuritypolicyrules",
            keep: Some(&["policyset", "action", "app_def_ids", "description", "dest_device_ids", "destination_prefix_ids", "destination_zone_ids", "enabled", "name", "security_profile_group_id", "services", "source_prefix_ids", "source_zone_ids", "src_device_ids", "tags", "user_or_group"]),
            sends: Some(&["action", "app_def_ids", "description", "dest_device_ids", "destination_prefix_ids", "destination_zone_ids", "enabled", "name", "security_profile_group_id", "services", "source_prefix_ids", "source_zone_ids", "src_device_ids", "tags", "user_or_group"]),
            refs: &[IdRef::id("", "app_def_ids", "appdefs"), IdRef::id("", "destination_prefix_ids", "ngfwsecuritypolicyglobalprefixes").or(&["ngfwsecuritypolicylocalprefixes"]), IdRef::id("", "source_prefix_ids", "ngfwsecuritypolicyglobalprefixes").or(&["ngfwsecuritypolicylocalprefixes"]), IdRef::id("", "destination_zone_ids", "securityzones"), IdRef::id("", "source_zone_ids", "securityzones"), IdRef::id("", "security_profile_group_id", "securityprofilegroups")],
            id_keys: &["dest_device_ids", "src_device_ids", "user_group_ids", "user_ids"],
            within: Some(Within { parent: "ngfwsecuritypolicysets", key: "policyset" }),
            key_also: &["policyset"],
            names: &[("policyset", "ngfwsecuritypolicysets")],
            create_path: "/sdwan/v2.3/api/ngfwsecuritypolicysets/{parent}/ngfwsecuritypolicyrules",
            update_path: "/sdwan/v2.3/api/ngfwsecuritypolicysets/{parent}/ngfwsecuritypolicyrules",
            delete_path: "/sdwan/v2.3/api/ngfwsecuritypolicysets/{parent}/ngfwsecuritypolicyrules",
            noun: "ngfwsecuritypolicyrules entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "perfmgmtpolicyrules",
            list_path: "/sdwan/v2.3/api/perfmgmtpolicysets/{parent}/perfmgmtpolicyrules",
            keep: Some(&["policyset", "actions", "app_filters", "description", "enabled", "name", "network_context_ids", "path_filters", "service_label_ids", "tags", "thresholdprofile_id", "type"]),
            sends: Some(&["actions", "app_filters", "description", "enabled", "name", "network_context_ids", "path_filters", "service_label_ids", "tags", "thresholdprofile_id", "type"]),
            refs: &[IdRef::id("app_filters", "application_ids", "appdefs"), IdRef::id("", "network_context_ids", "networkcontexts"), IdRef::id("", "service_label_ids", "servicelabels"), IdRef::id("", "thresholdprofile_id", "perfmgmtthresholdprofiles")],
            within: Some(Within { parent: "perfmgmtpolicysets", key: "policyset" }),
            key_also: &["policyset"],
            names: &[("policyset", "perfmgmtpolicysets")],
            create_path: "/sdwan/v2.3/api/perfmgmtpolicysets/{parent}/perfmgmtpolicyrules",
            update_path: "/sdwan/v2.3/api/perfmgmtpolicysets/{parent}/perfmgmtpolicyrules",
            delete_path: "/sdwan/v2.3/api/perfmgmtpolicysets/{parent}/perfmgmtpolicyrules",
            noun: "perfmgmtpolicyrules entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "natpolicyset-order",
            list_path: "/sdwan/v2.0/api/natpolicysets",
            keep: Some(&["name", "destination_zone_policyrule_order", "source_zone_policyrule_order"]),
            sends: Some(&["destination_zone_policyrule_order", "source_zone_policyrule_order"]),
            refs: &[IdRef::id("", "destination_zone_policyrule_order", "natpolicyrules"), IdRef::id("", "source_zone_policyrule_order", "natpolicyrules")],
            update_path: "/sdwan/v2.0/api/natpolicysets",
            view_of: Some("natpolicysets"),
            blocks_deletes: true,
            creates: false,
            deletes: false,
            whole_schema: false,
            reason: "the order is a part of the policy set, which is created and deleted as such",
            noun: "natpolicyset-order entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "ngfwsecuritypolicyset-order",
            list_path: "/sdwan/v2.0/api/ngfwsecuritypolicysets",
            keep: Some(&["name", "policyrule_order", "defaultrule_policyset"]),
            sends: Some(&["policyrule_order"]),
            locked: &[Lock::Flag("defaultrule_policyset")],
            refs: &[IdRef::id("", "policyrule_order", "ngfwsecuritypolicyrules")],
            update_path: "/sdwan/v2.0/api/ngfwsecuritypolicysets",
            view_of: Some("ngfwsecuritypolicysets"),
            after_deletes: true,
            creates: false,
            deletes: false,
            whole_schema: false,
            reason: "the order is a part of the policy set, which is created and deleted as such",
            noun: "ngfwsecuritypolicyset-order entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "perfmgmtpolicyset-order",
            list_path: "/sdwan/v2.0/api/perfmgmtpolicysets",
            keep: Some(&["name", "link_health_policyrule_order", "defaultrule_policyset"]),
            sends: Some(&["link_health_policyrule_order"]),
            locked: &[Lock::Flag("defaultrule_policyset")],
            refs: &[IdRef::id("", "link_health_policyrule_order", "perfmgmtpolicyrules")],
            update_path: "/sdwan/v2.0/api/perfmgmtpolicysets",
            view_of: Some("perfmgmtpolicysets"),
            after_deletes: true,
            creates: false,
            deletes: false,
            whole_schema: false,
            reason: "the order is a part of the policy set, which is created and deleted as such",
            noun: "perfmgmtpolicyset-order entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "securitypolicysets",
            list_path: "/sdwan/v2.0/api/securitypolicysets",
            keep: Some(&["name", "description"]),
            reason: LEGACY_REASON,
            noun: "securitypolicysets entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "securitypolicyrules",
            list_path: "/sdwan/v2.0/api/securitypolicysets/{parent}/securitypolicyrules",
            keep: Some(&["policyset", "disabled_flag", "action", "application_ids", "destination_filter_ids", "source_filter_ids", "destination_zone_ids", "source_zone_ids", "description", "name"]),
            refs: &[IdRef::id("", "application_ids", "appdefs"), IdRef::id("", "destination_filter_ids", "globalprefixfilters").or(&["localprefixfilters"]), IdRef::id("", "source_filter_ids", "globalprefixfilters").or(&["localprefixfilters"]), IdRef::id("", "destination_zone_ids", "securityzones"), IdRef::id("", "source_zone_ids", "securityzones")],
            within: Some(Within { parent: "securitypolicysets", key: "policyset" }),
            key_also: &["policyset"],
            names: &[("policyset", "securitypolicysets")],
            reason: LEGACY_REASON,
            noun: "securitypolicyrules entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "securitypolicyset-order",
            list_path: "/sdwan/v2.0/api/securitypolicysets",
            keep: Some(&["name", "policyrule_order"]),
            refs: &[IdRef::id("", "policyrule_order", "securitypolicyrules")],
            view_of: Some("securitypolicysets"),
            reason: LEGACY_REASON,
            noun: "securitypolicyset-order entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "policysets",
            list_path: "/sdwan/v3.0/api/policysets",
            keep: Some(&["name", "description", "business_priority_names", "bandwidth_allocation_schemes", "default_policy", "policy_stance"]),
            locked: &[Lock::Flag("default_policy")],
            reason: LEGACY_REASON,
            noun: "policysets entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "policyrules",
            list_path: "/sdwan/v3.1/api/policysets/{parent}/policyrules",
            keep: Some(&["policyset", "name", "description", "app_def_id", "network_context_id", "priority_num", "paths_allowed", "service_context", "default_rule", "disabled", "lan_network_ids"]),
            refs: &[IdRef::id("", "app_def_id", "appdefs"), IdRef::id("", "network_context_id", "networkcontexts"), IdRef::id("service_context", "active_service_label_id", "servicelabels"), IdRef::id("service_context", "backup_service_label_id", "servicelabels")],
            id_keys: &["lan_network_ids"],
            locked: &[Lock::Flag("default_rule")],
            within: Some(Within { parent: "policysets", key: "policyset" }),
            key_also: &["policyset"],
            names: &[("policyset", "policysets")],
            reason: LEGACY_REASON,
            noun: "policyrules entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "eventcorrelationpolicysets",
            list_path: "/sdwan/v2.0/api/eventcorrelationpolicysets",
            keep: Some(&["name", "description", "tags", "active_policyset", "severity_priority_mapping"]),
            reason: EVENT_REASON,
            noun: "eventcorrelationpolicysets entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "eventcorrelationpolicyrules",
            list_path: "/sdwan/v2.1/api/eventcorrelationpolicysets/{parent}/eventcorrelationpolicyrules",
            keep: Some(&["policyset", "dampening_duration", "escalation_rules", "enabled", "priority", "suppress", "event_codes", "end_time", "start_time", "sub_resource_type", "resource_type", "tags", "description", "name"]),
            within: Some(Within { parent: "eventcorrelationpolicysets", key: "policyset" }),
            key_also: &["policyset"],
            names: &[("policyset", "eventcorrelationpolicysets")],
            reason: EVENT_REASON,
            noun: "eventcorrelationpolicyrules entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "enterpriseprefixset",
            list_path: "/sdwan/v2.1/api/enterpriseprefixset",
            keep: Some(&["name", "ipv4_enterprise_prefixes", "ipv6_enterprise_prefixes"]),
            paging: Some(Paging::Object),
            reason: PREFIXSET_REASON,
            noun: "enterprise prefix set",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "appdefs-custom",
            list_path: "/sdwan/v2.6/api/appdefs",
            name_key: "display_name",
            keep: Some(&["supported_base_software_version", "p_parent_id", "supported_engines", "p_sub_category", "p_category", "network_scan_application", "app_unreachability_detection", "use_parentapp_network_policy", "parent_id", "is_deprecated", "description", "tags", "system_app_overridden", "overrides_allowed", "order_number", "aggregate_flows", "session_timeout", "category", "app_type", "transfer_type", "tcp_rules", "domains", "abbreviation", "display_name", "conn_idle_timeout", "ingress_traffic_pct", "path_affinity"]),
            refs: &[IdRef::id("", "parent_id", "appdefs")],
            id_keys: &["p_parent_id"],
            only: Some(is_custom_appdef),
            unseen: false,
            reason: APPDEF_REASON,
            noun: "appdefs-custom entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "site-waninterfaces",
            list_path: "/sdwan/v2.10/api/sites/{parent}/waninterfaces",
            keep: Some(&["site", "app_acceleration_enabled", "lqm_config", "probe_profile_id", "l3_reachability", "bwc_enabled", "use_lqm_for_non_hub_paths", "lqm_enabled", "use_for_application_reachability_probes", "use_for_controller_connections", "type", "vpnlink_configuration", "cost", "label_id", "bfd_mode", "bw_config_mode", "link_bw_up", "link_bw_down", "network_id", "tags", "description", "name"]),
            refs: &[IdRef::id("", "network_id", "wannetworks"), IdRef::id("", "label_id", "waninterfacelabels"), IdRef::id("", "probe_profile_id", "probeprofiles"), IdRef::id("l3_reachability", "probe_config_ids", "probeconfigs"), IdRef::id("lqm_config", "hub_site_ids", "sites")],
            within: Some(Within { parent: "sites", key: "site" }),
            key_also: &["site"],
            names: &[("site", "sites")],
            reason: SITE_REASON,
            noun: "site-waninterfaces entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "site-lannetworks",
            list_path: "/sdwan/v3.3/api/sites/{parent}/lannetworks",
            keep: Some(&["site", "vrf_context_id", "ipv6_config", "network_context_id", "ipv4_config", "scope", "tags", "description", "name"]),
            strip: &["id", "_etag", "ipv4_config.dhcp_relay.source_interface", "ipv4_config.dhcp_relay.option_82.remote_id", "ipv4_config.dhcp_relay.option_82.circuit_id"],
            refs: &[IdRef::id("", "vrf_context_id", "vrfcontexts"), IdRef::id("", "network_context_id", "networkcontexts")],
            within: Some(Within { parent: "sites", key: "site" }),
            key_also: &["site"],
            names: &[("site", "sites")],
            reason: SITE_REASON,
            noun: "site-lannetworks entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "site-dhcpservers",
            list_path: "/sdwan/v2.3/api/sites/{parent}/dhcpservers",
            name_key: "subnet",
            keep: Some(&["site", "vrf_context_id", "address_family", "custom_options", "ip_ranges", "max_lease_time", "default_lease_time", "dns_servers", "domain_name", "broadcast_address", "gateway", "subnet", "network_context_id", "description", "tags", "disabled"]),
            refs: &[IdRef::id("", "vrf_context_id", "vrfcontexts"), IdRef::id("", "network_context_id", "networkcontexts")],
            within: Some(Within { parent: "sites", key: "site" }),
            key_also: &["site"],
            names: &[("site", "sites")],
            reason: SITE_REASON,
            noun: "site-dhcpservers entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "site-hubclusters",
            list_path: "/sdwan/v4.0/api/sites/{parent}/hubclusters",
            keep: Some(&["site", "peer_sites", "site_count_alarm_threshold", "tags", "description", "default_cluster", "name"]),
            refs: &[IdRef::id("", "peer_sites", "sites")],
            within: Some(Within { parent: "sites", key: "site" }),
            key_also: &["site"],
            names: &[("site", "sites")],
            reason: SITE_REASON,
            noun: "site-hubclusters entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "site-spokeclusters",
            list_path: "/sdwan/v2.0/api/sites/{parent}/spokeclusters",
            keep: Some(&["site", "advertisement_interval", "preempt", "tags", "description", "name"]),
            within: Some(Within { parent: "sites", key: "site" }),
            key_also: &["site"],
            names: &[("site", "sites")],
            reason: SITE_REASON,
            noun: "site-spokeclusters entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "site-securityzones",
            list_path: "/sdwan/v2.1/api/sites/{parent}/sitesecurityzones",
            name_key: "zone_id",
            keep: Some(&["site", "networks", "zone_id"]),
            refs: &[IdRef::id("", "zone_id", "securityzones")],
            id_keys: &["network_id"],
            within: Some(Within { parent: "sites", key: "site" }),
            key_also: &["site"],
            names: &[("site", "sites")],
            reason: SITE_REASON,
            noun: "site-securityzones entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "site-natlocalprefixes",
            list_path: "/sdwan/v2.0/api/sites/{parent}/natlocalprefixes",
            name_key: "prefix_id",
            keep: Some(&["site", "ipv4_prefixes", "prefix_id", "tags"]),
            refs: &[IdRef::id("", "prefix_id", "natlocalprefixes")],
            within: Some(Within { parent: "sites", key: "site" }),
            key_also: &["site"],
            names: &[("site", "sites")],
            reason: SITE_REASON,
            noun: "site-natlocalprefixes entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "site-networkpolicylocalprefixes",
            list_path: "/sdwan/v2.1/api/sites/{parent}/networkpolicylocalprefixes",
            name_key: "prefix_id",
            keep: Some(&["site", "ipv6_prefixes", "ipv4_prefixes", "prefix_id", "tags"]),
            refs: &[IdRef::id("", "prefix_id", "networkpolicylocalprefixes")],
            within: Some(Within { parent: "sites", key: "site" }),
            key_also: &["site"],
            names: &[("site", "sites")],
            reason: SITE_REASON,
            noun: "site-networkpolicylocalprefixes entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "site-prioritypolicylocalprefixes",
            list_path: "/sdwan/v2.1/api/sites/{parent}/prioritypolicylocalprefixes",
            name_key: "prefix_id",
            keep: Some(&["site", "ipv6_prefixes", "ipv4_prefixes", "prefix_id", "tags"]),
            refs: &[IdRef::id("", "prefix_id", "prioritypolicylocalprefixes")],
            within: Some(Within { parent: "sites", key: "site" }),
            key_also: &["site"],
            names: &[("site", "sites")],
            reason: SITE_REASON,
            noun: "site-prioritypolicylocalprefixes entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "site-ngfwsecuritypolicylocalprefixes",
            list_path: "/sdwan/v2.1/api/sites/{parent}/ngfwsecuritypolicylocalprefixes",
            name_key: "prefix_id",
            keep: Some(&["site", "ipv6_prefixes", "ipv4_prefixes", "prefix_id", "tags"]),
            refs: &[IdRef::id("", "prefix_id", "ngfwsecuritypolicylocalprefixes")],
            within: Some(Within { parent: "sites", key: "site" }),
            key_also: &["site"],
            names: &[("site", "sites")],
            reason: SITE_REASON,
            noun: "site-ngfwsecuritypolicylocalprefixes entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "site-ipfixlocalprefixes",
            list_path: "/sdwan/v2.0/api/sites/{parent}/ipfixlocalprefixes",
            name_key: "prefix_id",
            keep: Some(&["site", "ipv4_prefixes", "prefix_id", "tags"]),
            refs: &[IdRef::id("", "prefix_id", "ipfixlocalprefixes")],
            within: Some(Within { parent: "sites", key: "site" }),
            key_also: &["site"],
            names: &[("site", "sites")],
            reason: SITE_REASON,
            noun: "site-ipfixlocalprefixes entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "site-prefixfilters",
            list_path: "/sdwan/v2.0/api/sites/{parent}/prefixfilters",
            name_key: "prefix_filter_id",
            keep: Some(&["site", "filters", "prefix_filter_id"]),
            strip: &["id", "_etag", "filters.elements", "filters.site", "filters.wn_path", "filters.path"],
            refs: &[IdRef::id("", "prefix_filter_id", "localprefixfilters")],
            within: Some(Within { parent: "sites", key: "site" }),
            key_also: &["site"],
            names: &[("site", "sites")],
            reason: SITE_REASON,
            noun: "site-prefixfilters entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "site-multicastsourcesiteconfigs",
            list_path: "/sdwan/v2.0/api/sites/{parent}/multicastsourcesiteconfigs",
            name_key: "site",
            keep: Some(&["site", "site_configs"]),
            within: Some(Within { parent: "sites", key: "site" }),
            names: &[("site", "sites")],
            reason: SITE_REASON,
            noun: "site-multicastsourcesiteconfigs entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "site-demsiteconfigs",
            list_path: "/sdwan/v2.0/api/sites/{parent}/demsiteconfigs",
            name_key: "site",
            keep: Some(&["site", "adem_enabled"]),
            within: Some(Within { parent: "sites", key: "site" }),
            names: &[("site", "sites")],
            reason: SITE_REASON,
            noun: "site-demsiteconfigs entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "site-deviceidconfigs",
            list_path: "/sdwan/v2.1/api/sites/{parent}/deviceidconfigs",
            name_key: "site",
            keep: Some(&["site", "deviceid_profile_id", "cfg_device_id_enabled"]),
            refs: &[IdRef::id("", "deviceid_profile_id", "deviceidprofiles")],
            within: Some(Within { parent: "sites", key: "site" }),
            names: &[("site", "sites")],
            reason: SITE_REASON,
            noun: "site-deviceidconfigs entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "site-extensions",
            list_path: "/sdwan/v2.0/api/sites/{parent}/extensions",
            keep: Some(&["site", "name", "namespace", "disabled"]),
            within: Some(Within { parent: "sites", key: "site" }),
            key_also: &["site"],
            names: &[("site", "sites")],
            reason: SITE_REASON,
            noun: "site-extensions entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "site-pathprefixdistributionfilters",
            list_path: "/sdwan/v2.0/api/sites/{parent}/pathprefixdistributionfilters",
            keep: Some(&["site", "path_prefix_filter_list", "tags", "description", "name"]),
            refs: &[IdRef::id("path_prefix_filter_list", "vrf_context_id", "vrfcontexts")],
            within: Some(Within { parent: "sites", key: "site" }),
            key_also: &["site"],
            names: &[("site", "sites")],
            reason: SITE_REASON,
            noun: "site-pathprefixdistributionfilters entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "site-pathprefixdistributionfilterassociation",
            list_path: "/sdwan/v2.0/api/sites/{parent}/pathprefixdistributionfilterassociation",
            keep: Some(&["site", "peer_site_ids", "path_prefix_distribution_filter_id", "tags", "description", "name"]),
            refs: &[IdRef::id("", "path_prefix_distribution_filter_id", "site-pathprefixdistributionfilters"), IdRef::id("", "peer_site_ids", "sites")],
            within: Some(Within { parent: "sites", key: "site" }),
            key_also: &["site"],
            names: &[("site", "sites")],
            reason: SITE_REASON,
            noun: "site-pathprefixdistributionfilterassociation entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "site-prefixdistributionspokelists",
            list_path: "/sdwan/v2.0/api/sites/{parent}/prefixdistributionspokelists",
            keep: Some(&["site", "spoke_site_ids", "tags", "description", "name"]),
            refs: &[IdRef::id("", "spoke_site_ids", "sites")],
            within: Some(Within { parent: "sites", key: "site" }),
            key_also: &["site"],
            names: &[("site", "sites")],
            reason: SITE_REASON,
            noun: "site-prefixdistributionspokelists entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "site-prismaaccess-configs",
            list_path: "/sdwan/v2.0/api/sites/{parent}/prismaaccess_configs",
            name_key: "site",
            keep: Some(&["site", "remote_networks"]),
            strip: &["id", "_etag", "remote_networks.service_link_ids"],
            within: Some(Within { parent: "sites", key: "site" }),
            names: &[("site", "sites")],
            reason: SITE_REASON,
            noun: "site-prismaaccess-configs entry",
            ..SDWAN_READ_ONLY
        },
        TenantCollection {
            name: "site-ciphers",
            list_path: "/sdwan/v2.1/api/sites/{parent}/siteciphers",
            name_key: "site",
            keep: Some(&["site", "tls13_controller_connection_cipher", "tls13_enabled", "controller_connection_cipher", "vpn_ciphers"]),
            within: Some(Within { parent: "sites", key: "site" }),
            names: &[("site", "sites")],
            reason: SITE_REASON,
            noun: "site-ciphers entry",
            ..SDWAN_READ_ONLY
        },
    ],
};
