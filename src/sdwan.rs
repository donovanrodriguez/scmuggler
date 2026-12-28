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
//! The config below a site (`/sites/{parent}/<family>`) is written like
//! the sites themselves since item 71, which created, changed, deleted,
//! and re-created most of it on a lab tenant. A site is never deleted. The
//! server makes some of it with the site (`server_made`), and the default
//! cluster of a hub is written first (`first`). What names a device is
//! left out (the elements of a hub cluster, the interfaces of an element
//! in a zone), and an update keeps what the tenant has there. Nothing
//! below an element is read, nor the elements, the machines, and the
//! element shells: config of one device does not carry over to another
//! tenant's hardware, and no serial number or hardware id reaches a
//! snapshot.
//!
//! The legacy security and network policies, the event correlation
//! policy, the enterprise prefix set, and the custom application
//! definitions are written as well.
//!
//! The families that hold keys or name people are not read.

use crate::scope::{
    Added, At, BodySpec, Content, Effect, IdRef, IdShape, Identity, LinkSpec, ListSpec, Lock,
    Paging, PlanNotes, PlanSpec, RequestSpec, SecretSpec, TenantApi, TenantCollection, Verbs,
    ViewOrder, Within, PLAIN,
};

/// What every family shares: `{count, items}` in one answer, an `id`, and
/// an `_etag` that an update sends back.
const SDWAN_OBJECT: TenantCollection = TenantCollection {
    list_key: "items",
    identity: Identity {
        id_shape: IdShape::Token,
        ..PLAIN.identity
    },
    strip: &["id", "_etag"],
    request: RequestSpec {
        body_etag: Some("_etag"),
        whole_schema: true,
        ..PLAIN.request
    },
    ..PLAIN
};

/// A family no tenant showed config of before its first write: a listing
/// scmuggler cannot read is left out with a warning.
const SDWAN_SITE: TenantCollection = TenantCollection {
    list: ListSpec {
        unseen: true,
        ..SDWAN_OBJECT.list
    },
    notes: PlanNotes {
        whole_since: crate::scope::WHOLE_71,
        ..SDWAN_OBJECT.notes
    },
    ..SDWAN_OBJECT
};

/// True for an application definition a tenant made itself. The create
/// request takes `custom` as the only `app_type`, and the predefined ones
/// of a listing are `system` (seen live on 2026-12-27).
fn is_custom_appdef(v: &crate::json::Value) -> bool {
    v.get("app_type").and_then(crate::json::Value::as_str) == Some("custom")
}

/// The definitions the vendor ships. A custom one is named through
/// `appdefs-custom`, so a name never belongs to both.
fn is_system_appdef(v: &crate::json::Value) -> bool {
    !is_custom_appdef(v)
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
            keep: Some(&[
                "tags",
                "description",
                "name",
                "default_for_public_interfaces",
            ]),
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
            keep: Some(&[
                "ipv6_prefixes",
                "ipv4_prefixes",
                "tags",
                "description",
                "name",
            ]),
            sends: Some(&[
                "ipv6_prefixes",
                "ipv4_prefixes",
                "tags",
                "description",
                "name",
            ]),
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
            keep: Some(&[
                "ipv6_prefixes",
                "ipv4_prefixes",
                "tags",
                "description",
                "name",
            ]),
            sends: Some(&[
                "ipv6_prefixes",
                "ipv4_prefixes",
                "tags",
                "description",
                "name",
            ]),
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
            keep: Some(&[
                "ipv6_prefixes",
                "ipv4_prefixes",
                "tags",
                "description",
                "name",
            ]),
            sends: Some(&[
                "ipv6_prefixes",
                "ipv4_prefixes",
                "tags",
                "description",
                "name",
            ]),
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
            keep: Some(&[
                "option_export_timeout",
                "template_export_timeout",
                "options",
                "generate_biflow",
                "flow_fields",
                "tags",
                "description",
                "name",
            ]),
            sends: Some(&[
                "option_export_timeout",
                "template_export_timeout",
                "options",
                "generate_biflow",
                "flow_fields",
                "tags",
                "description",
                "name",
            ]),
            create_path: "/sdwan/v2.0/api/ipfixtemplates",
            update_path: "/sdwan/v2.0/api/ipfixtemplates",
            delete_path: "/sdwan/v2.0/api/ipfixtemplates",
            noun: "ipfixtemplates entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "ipfixprofiles",
            list_path: "/sdwan/v2.0/api/ipfixprofiles",
            keep: Some(&[
                "sampler",
                "export_cache_timeout",
                "ipfixtemplate_id",
                "filters",
                "collector_config",
                "tags",
                "description",
                "name",
            ]),
            sends: Some(&[
                "sampler",
                "export_cache_timeout",
                "ipfixtemplate_id",
                "filters",
                "collector_config",
                "tags",
                "description",
                "name",
            ]),
            refs: &[
                IdRef::id("", "ipfixtemplate_id", "ipfixtemplates"),
                IdRef::id("filters", "ipfixfiltercontext_ids", "ipfixfiltercontexts"),
                IdRef::id(
                    "collector_config",
                    "ipfixcollectorcontext_id",
                    "ipfixcollectorcontexts",
                ),
            ],
            links: LinkSpec {
                id_keys: &["app_def_ids", "src_prefixes_id", "dst_prefixes_id"],
                ..SDWAN_OBJECT.links
            },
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
            keep: Some(&[
                "dns_forward_config",
                "authoritative_config",
                "domains_to_addresses",
                "dnssec_config",
                "enable_dnssec_proxy",
                "dns_rebind_config",
                "cache_config",
                "dns_response_overrides",
                "dns_queries_metadata",
                "edns_packet_max",
                "enable_dns_loop_detection",
                "enable_strict_domain_name",
                "listen_port",
                "listen_dnsservicerole_id",
                "tags",
                "description",
                "name",
            ]),
            sends: Some(&[
                "dns_forward_config",
                "authoritative_config",
                "domains_to_addresses",
                "dnssec_config",
                "enable_dnssec_proxy",
                "dns_rebind_config",
                "cache_config",
                "dns_response_overrides",
                "dns_queries_metadata",
                "edns_packet_max",
                "enable_dns_loop_detection",
                "enable_strict_domain_name",
                "listen_port",
                "listen_dnsservicerole_id",
                "tags",
                "description",
                "name",
            ]),
            refs: &[
                IdRef::id(
                    "dns_forward_config.dns_servers",
                    "forward_dnsservicerole_id",
                    "dnsserviceroles",
                ),
                IdRef::id(
                    "authoritative_config.servers",
                    "dnsservicerole_id",
                    "dnsserviceroles",
                ),
                IdRef::id("", "listen_dnsservicerole_id", "dnsserviceroles"),
            ],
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
            keep: Some(&[
                "vrf_context_route_leak_rules",
                "vrf_context_ids",
                "tags",
                "description",
                "name",
                "default_vrf_context_profile",
            ]),
            sends: Some(&[
                "vrf_context_route_leak_rules",
                "vrf_context_ids",
                "tags",
                "description",
                "name",
            ]),
            locked: &[Lock::Flag("default_vrf_context_profile")],
            refs: &[
                IdRef::id(
                    "vrf_context_route_leak_rules",
                    "dest_vrf_context_id",
                    "vrfcontexts",
                ),
                IdRef::id(
                    "vrf_context_route_leak_rules",
                    "src_vrf_context_id",
                    "vrfcontexts",
                ),
                IdRef::id("", "vrf_context_ids", "vrfcontexts"),
            ],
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
            keep: Some(&[
                "app_acceleration_enabled",
                "probe_profile_id",
                "l3_reachability",
                "bwc_enabled",
                "use_lqm_for_non_hub_paths",
                "lqm_enabled",
                "use_for_application_reachability_probes",
                "use_for_controller_connections",
                "vpnlink_configuration",
                "label",
                "tags",
                "description",
                "name",
            ]),
            sends: Some(&[
                "app_acceleration_enabled",
                "probe_profile_id",
                "l3_reachability",
                "bwc_enabled",
                "use_lqm_for_non_hub_paths",
                "lqm_enabled",
                "use_for_application_reachability_probes",
                "use_for_controller_connections",
                "vpnlink_configuration",
                "label",
                "tags",
                "description",
                "name",
            ]),
            refs: &[
                IdRef::id("", "probe_profile_id", "probeprofiles"),
                IdRef::id("l3_reachability", "probe_config_ids", "probeconfigs"),
            ],
            allow: Verbs {
                creates: false,
                deletes: false,
                reason: "the API has no create or delete request for it",
                ..SDWAN_OBJECT.allow
            },
            update_path: "/sdwan/v2.6/api/waninterfacelabels",
            noun: "waninterfacelabels entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "perfmgmtthresholdprofiles",
            list_path: "/sdwan/v2.1/api/perfmgmtthresholdprofiles",
            keep: Some(&[
                "hard_limit_app_metrics",
                "soft_limit_app_metrics",
                "lqm_thresholds",
                "tags",
                "description",
                "name",
                "is_default",
                "circuit_utilization_metrics_thresholds",
                "flow_metrics_thresholds",
                "synthetic_probe_thresholds",
                "system_health_metrics_thresholds",
            ]),
            sends: Some(&[
                "hard_limit_app_metrics",
                "soft_limit_app_metrics",
                "lqm_thresholds",
                "tags",
                "description",
                "name",
                "circuit_utilization_metrics_thresholds",
                "flow_metrics_thresholds",
                "synthetic_probe_thresholds",
                "system_health_metrics_thresholds",
            ]),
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
            keep: Some(&[
                "template",
                "default_rule_dscp_mappings",
                "business_priority_names",
                "bandwidth_allocation_schemes",
                "tags",
                "description",
                "name",
                "defaultrule_policyset",
            ]),
            sends: Some(&[
                "template",
                "default_rule_dscp_mappings",
                "business_priority_names",
                "bandwidth_allocation_schemes",
                "tags",
                "description",
                "name",
            ]),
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
            keep: Some(&[
                "policyset_ids",
                "tags",
                "description",
                "name",
                "default_policysetstack",
            ]),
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
            keep: Some(&[
                "defaultrule_policyset_id",
                "policyset_ids",
                "tags",
                "description",
                "name",
                "default_policysetstack",
            ]),
            sends: Some(&[
                "defaultrule_policyset_id",
                "policyset_ids",
                "tags",
                "description",
                "name",
            ]),
            locked: &[Lock::Flag("default_policysetstack")],
            refs: &[
                IdRef::id("", "defaultrule_policyset_id", "networkpolicysets"),
                IdRef::id("", "policyset_ids", "networkpolicysets"),
            ],
            create_path: "/sdwan/v2.0/api/networkpolicysetstacks",
            update_path: "/sdwan/v2.0/api/networkpolicysetstacks",
            delete_path: "/sdwan/v2.0/api/networkpolicysetstacks",
            noun: "networkpolicysetstacks entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "prioritypolicysetstacks",
            list_path: "/sdwan/v2.0/api/prioritypolicysetstacks",
            keep: Some(&[
                "defaultrule_policyset_id",
                "policyset_ids",
                "tags",
                "description",
                "name",
                "default_policysetstack",
            ]),
            sends: Some(&[
                "defaultrule_policyset_id",
                "policyset_ids",
                "tags",
                "description",
                "name",
            ]),
            locked: &[Lock::Flag("default_policysetstack")],
            refs: &[
                IdRef::id("", "defaultrule_policyset_id", "prioritypolicysets"),
                IdRef::id("", "policyset_ids", "prioritypolicysets"),
            ],
            create_path: "/sdwan/v2.0/api/prioritypolicysetstacks",
            update_path: "/sdwan/v2.0/api/prioritypolicysetstacks",
            delete_path: "/sdwan/v2.0/api/prioritypolicysetstacks",
            noun: "prioritypolicysetstacks entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "ngfwsecuritypolicysetstacks",
            list_path: "/sdwan/v2.0/api/ngfwsecuritypolicysetstacks",
            keep: Some(&[
                "defaultrule_policyset_id",
                "policyset_ids",
                "tags",
                "description",
                "name",
            ]),
            sends: Some(&[
                "defaultrule_policyset_id",
                "policyset_ids",
                "tags",
                "description",
                "name",
            ]),
            refs: &[
                IdRef::id("", "defaultrule_policyset_id", "ngfwsecuritypolicysets"),
                IdRef::id("", "policyset_ids", "ngfwsecuritypolicysets"),
            ],
            create_path: "/sdwan/v2.0/api/ngfwsecuritypolicysetstacks",
            update_path: "/sdwan/v2.0/api/ngfwsecuritypolicysetstacks",
            delete_path: "/sdwan/v2.0/api/ngfwsecuritypolicysetstacks",
            noun: "ngfwsecuritypolicysetstacks entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "perfmgmtpolicysetstacks",
            list_path: "/sdwan/v2.0/api/perfmgmtpolicysetstacks",
            keep: Some(&[
                "defaultrule_policyset_id",
                "policyset_ids",
                "tags",
                "description",
                "name",
                "default_policysetstack",
            ]),
            sends: Some(&[
                "defaultrule_policyset_id",
                "policyset_ids",
                "tags",
                "description",
                "name",
            ]),
            locked: &[Lock::Flag("default_policysetstack")],
            refs: &[
                IdRef::id("", "defaultrule_policyset_id", "perfmgmtpolicysets"),
                IdRef::id("", "policyset_ids", "perfmgmtpolicysets"),
            ],
            create_path: "/sdwan/v2.0/api/perfmgmtpolicysetstacks",
            update_path: "/sdwan/v2.0/api/perfmgmtpolicysetstacks",
            delete_path: "/sdwan/v2.0/api/perfmgmtpolicysetstacks",
            noun: "perfmgmtpolicysetstacks entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "securityprofilegroups",
            list_path: "/sdwan/v2.0/api/securityprofilegroups",
            strip: &[
                "id",
                "_etag",
                "dns_security_profile.profile_id",
                "dns_security_profile.etag",
                "dns_security_profile.cm_version",
                "url_filtering_profile.profile_id",
                "url_filtering_profile.etag",
                "url_filtering_profile.cm_version",
                "spyware_profile.profile_id",
                "spyware_profile.etag",
                "spyware_profile.cm_version",
                "vulnerability_profile.profile_id",
                "vulnerability_profile.etag",
                "vulnerability_profile.cm_version",
            ],
            keep: Some(&[
                "dns_security_profile",
                "url_filtering_profile",
                "spyware_profile",
                "vulnerability_profile",
                "name",
                "predefined",
            ]),
            sends: Some(&[
                "dns_security_profile",
                "url_filtering_profile",
                "spyware_profile",
                "vulnerability_profile",
                "name",
            ]),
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
            keep: Some(&[
                "enable_url_logging",
                "enable_dns_logging",
                "enable_threat_logging",
                "remote_ca_certificate",
                "enable_flow_logging",
                "severity_level",
                "protocol",
                "server_port",
                "server_fqdn",
                "server_ip",
                "tags",
                "description",
                "name",
            ]),
            sends: Some(&[
                "enable_url_logging",
                "enable_dns_logging",
                "enable_threat_logging",
                "remote_ca_certificate",
                "enable_flow_logging",
                "severity_level",
                "protocol",
                "server_port",
                "server_fqdn",
                "server_ip",
                "tags",
                "description",
                "name",
            ]),
            create_path: "/sdwan/v2.1/api/syslogserverprofiles",
            update_path: "/sdwan/v2.1/api/syslogserverprofiles",
            delete_path: "/sdwan/v2.1/api/syslogserverprofiles",
            noun: "syslogserverprofiles entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "ntp-templates",
            list_path: "/sdwan/v2.0/api/templates/ntp",
            keep: Some(&[
                "ntp_servers",
                "tags",
                "description",
                "name",
                "default_template",
            ]),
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
            keep: Some(&[
                "authentication",
                "clear_password",
                "password",
                "user_name",
                "apn",
                "tags",
                "description",
                "name",
            ]),
            sends: Some(&[
                "authentication",
                "clear_password",
                "password",
                "user_name",
                "apn",
                "tags",
                "description",
                "name",
            ]),
            secret: SecretSpec {
                // `clear_password` is a boolean of the spec (whether the
                // password is sent in clear), no secret.
                paths: &["password"],
                ..SDWAN_OBJECT.secret
            },
            create_path: "/sdwan/v2.0/api/apnprofiles",
            update_path: "/sdwan/v2.0/api/apnprofiles",
            delete_path: "/sdwan/v2.0/api/apnprofiles",
            noun: "apnprofiles entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "deviceidprofiles",
            list_path: "/sdwan/v2.0/api/deviceidprofiles",
            keep: Some(&[
                "v3_config",
                "v2_config",
                "snmp_version",
                "snmp_discovery_device_refresh_frequency",
                "snmp_discovery_network_refresh_frequency",
                "snmp_discovery_use_local_neighbours",
                "snmp_discovery_enabled",
                "tags",
                "description",
                "name",
            ]),
            sends: Some(&[
                "v3_config",
                "v2_config",
                "snmp_version",
                "snmp_discovery_device_refresh_frequency",
                "snmp_discovery_network_refresh_frequency",
                "snmp_discovery_use_local_neighbours",
                "snmp_discovery_enabled",
                "tags",
                "description",
                "name",
            ]),
            secret: SecretSpec {
                paths: &[
                    "v3_config.snmp_privacy_password_encrypted",
                    "v3_config.snmp_privacy_password",
                    "v3_config.snmp_auth_password_encrypted",
                    "v3_config.snmp_auth_password",
                    "v2_config.snmp_community_string",
                ],
                ..SDWAN_OBJECT.secret
            },
            create_path: "/sdwan/v2.0/api/deviceidprofiles",
            update_path: "/sdwan/v2.0/api/deviceidprofiles",
            delete_path: "/sdwan/v2.0/api/deviceidprofiles",
            noun: "deviceidprofiles entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "ipsecprofiles",
            list_path: "/sdwan/v2.3/api/ipsecprofiles",
            keep: Some(&[
                "used_for",
                "dpd_timeout",
                "dpd_delay",
                "dpd_enable",
                "authentication",
                "ike_group",
                "esp_group",
                "tags",
                "description",
                "name",
            ]),
            sends: Some(&[
                "used_for",
                "dpd_timeout",
                "dpd_delay",
                "dpd_enable",
                "authentication",
                "ike_group",
                "esp_group",
                "tags",
                "description",
                "name",
            ]),
            secret: SecretSpec {
                paths: &[
                    "authentication.ppk_config.ppk_secret_hash",
                    "authentication.ppk_config.ppk_secret_encrypted",
                    "authentication.ppk_config.ppk_secret",
                    "authentication.ikev1_params.xauth_secret_encrypted",
                    "authentication.ikev1_params.xauth_secret_hash",
                    "authentication.ikev1_params.xauth_secret",
                    "authentication.x509Objects.passphrase",
                    "authentication.x509Objects.private_key",
                    "authentication.passphrase_encrypted",
                    "authentication.passphrase",
                    "authentication.private_key_encrypted",
                    "authentication.private_key",
                    "authentication.secret_encrypted",
                    "authentication.secret_hash",
                    "authentication.secret",
                    "authentication.x509Objects.pkcs12_certificate",
                    "authentication.x509Objects.keyPair",
                    "authentication.x509Objects.certHolder",
                ],

                // Seen live on 2026-12-24: a create with `secret: null`, or
                // without the key, answers HTTP 400
                // `IPSECCONFIG_AUTH_SECRET_NULL` for the type `psk`; an update
                // with `secret: null` answers 200, and so does one with a new
                // secret. No listing, read by id, or query gives the key. A
                // secret that is no base64 text answers HTTP 400
                // `IPSECCONFIG_INVALID_ENCODED_AUTH_SECRET` ("Authentication
                // secret should be encoded in base64").
                new: Some(crate::scope::NewSecret {
                    path: "authentication.secret",
                    when: ("authentication.type", "psk"),
                    base64: true,
                    // The spec's flags for the post-quantum key and for XAuth.
                    others: &[
                        "authentication.ppk_config.ppk_secret_configured",
                        "authentication.ikev1_params.xauth_type",
                    ],
                }),
                ..SDWAN_OBJECT.secret
            },
            links: LinkSpec {
                id_keys: &[
                    "ppk_key_id",
                    "certificate_profile_id",
                    "local_pa_certificate_id",
                    "pa_master_key_id",
                ],
                ..SDWAN_OBJECT.links
            },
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
            noun: "ipsecprofiles entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "tacacs-plus-profiles",
            list_path: "/sdwan/v2.0/api/tacacs_plus_profiles",
            keep: Some(&[
                "authentication_protocol",
                "tacacs_plus_servers",
                "tags",
                "description",
                "name",
            ]),
            sends: Some(&[
                "authentication_protocol",
                "tacacs_plus_servers",
                "tags",
                "description",
                "name",
            ]),
            secret: SecretSpec {
                paths: &["tacacs_plus_servers.secret"],
                ..SDWAN_OBJECT.secret
            },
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
            keep: Some(&[
                "is_source_site_receiver",
                "peer_sites",
                "tags",
                "description",
                "name",
            ]),
            sends: Some(&[
                "is_source_site_receiver",
                "peer_sites",
                "tags",
                "description",
                "name",
            ]),
            links: LinkSpec {
                id_keys: &["peer_site_id"],
                ..SDWAN_OBJECT.links
            },
            create_path: "/sdwan/v2.1/api/multicastpeergroups",
            update_path: "/sdwan/v2.1/api/multicastpeergroups",
            delete_path: "/sdwan/v2.1/api/multicastpeergroups",
            noun: "multicastpeergroups entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "securitypolicysets",
            list_path: "/sdwan/v2.0/api/securitypolicysets",
            keep: Some(&["name", "description"]),
            noun: "securitypolicysets entry",
            sends: Some(&["name", "description"]),
            update_path: "/sdwan/v2.0/api/securitypolicysets",
            create_path: "/sdwan/v2.0/api/securitypolicysets",
            delete_path: "/sdwan/v2.0/api/securitypolicysets",
            body: BodySpec {
                create_nulls: &["clone_from", "policyrule_order"],
                ..SDWAN_SITE.body
            },
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "policysets",
            list_path: "/sdwan/v3.0/api/policysets",
            keep: Some(&[
                "name",
                "description",
                "business_priority_names",
                "bandwidth_allocation_schemes",
                "default_policy",
                "policy_stance",
            ]),
            locked: &[Lock::Flag("default_policy")],
            noun: "policysets entry",
            sends: Some(&[
                "name",
                "description",
                "business_priority_names",
                "bandwidth_allocation_schemes",
                "policy_stance",
            ]),
            update_path: "/sdwan/v3.0/api/policysets",
            create_path: "/sdwan/v3.0/api/policysets",
            delete_path: "/sdwan/v3.0/api/policysets",
            body: BodySpec {
                create_nulls: &["clone_from"],
                ..SDWAN_SITE.body
            },
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "sites",
            list_path: "/sdwan/v4.13/api/sites",
            keep: Some(&[
                "element_system_limit_profile_id",
                "sgi_config",
                "app_acceleration_enabled",
                "prefer_lan_default_over_wan_default_route",
                "branch_gateway",
                "perfmgmt_policysetstack_id",
                "vrf_context_profile_id",
                "multicast_peer_group_id",
                "security_policysetstack_id",
                "extended_tags",
                "nat_policysetstack_id",
                "priority_policysetstack_id",
                "network_policysetstack_id",
                "security_policyset_id",
                "element_cluster_role",
                "policy_set_id",
                "location",
                "address",
                "admin_state",
                "tags",
                "description",
                "name",
            ]),
            sends: Some(&[
                "element_system_limit_profile_id",
                "sgi_config",
                "app_acceleration_enabled",
                "prefer_lan_default_over_wan_default_route",
                "branch_gateway",
                "perfmgmt_policysetstack_id",
                "vrf_context_profile_id",
                "multicast_peer_group_id",
                "security_policysetstack_id",
                "extended_tags",
                "nat_policysetstack_id",
                "priority_policysetstack_id",
                "network_policysetstack_id",
                "security_policyset_id",
                "element_cluster_role",
                "policy_set_id",
                "location",
                "address",
                "admin_state",
                "tags",
                "description",
                "name",
            ]),
            refs: &[
                IdRef::id(
                    "",
                    "element_system_limit_profile_id",
                    "elementsystemlimitprofiles",
                ),
                IdRef::id("", "perfmgmt_policysetstack_id", "perfmgmtpolicysetstacks"),
                IdRef::id("", "vrf_context_profile_id", "vrfcontextprofiles"),
                IdRef::id("", "multicast_peer_group_id", "multicastpeergroups"),
                IdRef::id("", "nat_policysetstack_id", "natpolicysetstacks"),
                IdRef::id("", "priority_policysetstack_id", "prioritypolicysetstacks"),
                IdRef::id("", "network_policysetstack_id", "networkpolicysetstacks"),
                IdRef::id(
                    "",
                    "security_policysetstack_id",
                    "ngfwsecuritypolicysetstacks",
                ),
                IdRef::id("", "security_policyset_id", "securitypolicysets"),
                IdRef::id("", "policy_set_id", "policysets"),
            ],
            notes: PlanNotes {
                whole_since: crate::scope::WHOLE_71,
                ..SDWAN_OBJECT.notes
            },
            allow: Verbs {
                deletes: false,
                reason: "a site is where devices are deployed, so scmuggler never deletes one",
                ..SDWAN_OBJECT.allow
            },
            create_path: "/sdwan/v4.13/api/sites",
            update_path: "/sdwan/v4.13/api/sites",
            noun: "sites entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "serviceendpoints",
            list_path: "/sdwan/v3.1/api/serviceendpoints",
            keep: Some(&[
                "liveliness_probe",
                "sase_properties",
                "disable_tunnel_reoptimization",
                "location",
                "address",
                "allow_enterprise_traffic",
                "service_link_peers",
                "site_id",
                "admin_up",
                "type",
                "description",
                "name",
                "tags",
                "is_sase",
            ]),
            sends: Some(&[
                "liveliness_probe",
                "sase_properties",
                "disable_tunnel_reoptimization",
                "location",
                "address",
                "allow_enterprise_traffic",
                "service_link_peers",
                "site_id",
                "admin_up",
                "type",
                "description",
                "name",
                "tags",
            ]),
            locked: &[Lock::Flag("is_sase")],
            secret: SecretSpec {
                urls: &["liveliness_probe.http.url"],
                ..SDWAN_OBJECT.secret
            },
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
            keep: Some(&[
                "service_bindings",
                "description",
                "name",
                "tags",
                "is_default",
            ]),
            sends: Some(&["service_bindings", "description", "name", "tags"]),
            content: Content {
                sets: &["service_bindings.service_endpoint_ids"],
                ..SDWAN_OBJECT.content
            },
            locked: &[Lock::Flag("is_default")],
            refs: &[
                IdRef::id(
                    "service_bindings",
                    "service_endpoint_ids",
                    "serviceendpoints",
                ),
                IdRef::id("service_bindings", "service_label_id", "servicelabels"),
            ],
            create_path: "/sdwan/v2.1/api/servicebindingmaps",
            update_path: "/sdwan/v2.1/api/servicebindingmaps",
            delete_path: "/sdwan/v2.1/api/servicebindingmaps",
            noun: "servicebindingmaps entry",
            ..SDWAN_OBJECT
        },
        // Which service binding map a site uses is a view of its own: a map
        // names service endpoints, and an endpoint names a site, so it can
        // be set only after all three exist.
        TenantCollection {
            name: "sites-service-binding",
            list_path: "/sdwan/v4.13/api/sites",
            keep: Some(&["name", "service_binding"]),
            sends: Some(&["service_binding"]),
            refs: &[IdRef::id("", "service_binding", "servicebindingmaps")],
            update_path: "/sdwan/v4.13/api/sites",
            links: LinkSpec {
                view_of: Some("sites"),
                ..SDWAN_OBJECT.links
            },
            allow: Verbs {
                creates: false,
                deletes: false,
                reason: "the service binding is a part of the site, which is created as such",
                ..SDWAN_OBJECT.allow
            },
            request: RequestSpec {
                whole_schema: false,
                ..SDWAN_OBJECT.request
            },
            noun: "sites-service-binding entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "useridagents",
            list_path: "/sdwan/v2.0/api/useridagents",
            keep: Some(&[
                "enabled",
                "authentication",
                "source_interface",
                "port",
                "server_fqdn",
                "server_ip",
                "tags",
                "description",
                "name",
                "site_id",
            ]),
            sends: Some(&[
                "enabled",
                "authentication",
                "source_interface",
                "port",
                "server_fqdn",
                "server_ip",
                "tags",
                "description",
                "name",
                "site_id",
            ]),
            secret: SecretSpec {
                paths: &[
                    "authentication.passphrase",
                    "authentication.local_private_key",
                    "authentication.collector_secret_encrypted",
                    "authentication.collector_secret",
                ],
                ..SDWAN_OBJECT.secret
            },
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
            list: ListSpec {
                lookup: true,
                only: Some(is_system_appdef),
                ..SDWAN_OBJECT.list
            },
            allow: Verbs {
                creates: false,
                changes: false,
                deletes: false,
                reason: "application definitions are read only to name the ones a rule uses",
            },
            request: RequestSpec {
                whole_schema: false,
                ..SDWAN_OBJECT.request
            },
            noun: "appdefs entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "appdefs-custom",
            list_path: "/sdwan/v2.6/api/appdefs",
            name_key: "display_name",
            keep: Some(&[
                "supported_base_software_version",
                "p_parent_id",
                "supported_engines",
                "p_sub_category",
                "p_category",
                "network_scan_application",
                "app_unreachability_detection",
                "use_parentapp_network_policy",
                "parent_id",
                "is_deprecated",
                "description",
                "tags",
                "system_app_overridden",
                "overrides_allowed",
                "order_number",
                "aggregate_flows",
                "session_timeout",
                "category",
                "app_type",
                "transfer_type",
                "tcp_rules",
                "domains",
                "abbreviation",
                "display_name",
                "conn_idle_timeout",
                "ingress_traffic_pct",
                "path_affinity",
                "ip_rules",
                "udp_rules",
            ]),
            refs: &[
                IdRef::id("", "parent_id", "appdefs").or(&["appdefs-custom"]),
                IdRef::id("", "p_parent_id", "appdefs"),
                IdRef::id("ip_rules", "src_filters", "globalprefixfilters")
                    .or(&["localprefixfilters"]),
                IdRef::id("ip_rules", "dest_filters", "globalprefixfilters")
                    .or(&["localprefixfilters"]),
                IdRef::id("udp_rules", "udp_filters", "globalprefixfilters")
                    .or(&["localprefixfilters"]),
                IdRef::id("udp_rules", "dest_filters", "globalprefixfilters")
                    .or(&["localprefixfilters"]),
            ],
            list: ListSpec {
                only: Some(is_custom_appdef),
                unseen: false,
                ..SDWAN_SITE.list
            },
            noun: "appdefs-custom entry",
            sends: Some(&[
                "supported_base_software_version",
                "p_parent_id",
                "supported_engines",
                "p_sub_category",
                "p_category",
                "network_scan_application",
                "app_unreachability_detection",
                "use_parentapp_network_policy",
                "parent_id",
                "is_deprecated",
                "description",
                "tags",
                "system_app_overridden",
                "overrides_allowed",
                "order_number",
                "aggregate_flows",
                "session_timeout",
                "category",
                "app_type",
                "transfer_type",
                "tcp_rules",
                "domains",
                "abbreviation",
                "display_name",
                "conn_idle_timeout",
                "ingress_traffic_pct",
                "path_affinity",
                "ip_rules",
                "udp_rules",
            ]),
            update_path: "/sdwan/v2.6/api/appdefs",
            create_path: "/sdwan/v2.6/api/appdefs",
            delete_path: "/sdwan/v2.6/api/appdefs",
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "networkpolicyrules",
            list_path: "/sdwan/v2.5/api/networkpolicysets/{parent}/networkpolicyrules",
            keep: Some(&[
                "policyset",
                "app_def_ids",
                "best_path_config",
                "description",
                "dest_device_ids",
                "destination_prefixes_id",
                "enabled",
                "name",
                "network_context_id",
                "order_number",
                "paths_allowed",
                "service_context",
                "source_prefixes_id",
                "src_device_ids",
                "tags",
                "user_or_group",
            ]),
            sends: Some(&[
                "app_def_ids",
                "best_path_config",
                "description",
                "dest_device_ids",
                "destination_prefixes_id",
                "enabled",
                "name",
                "network_context_id",
                "order_number",
                "paths_allowed",
                "service_context",
                "source_prefixes_id",
                "src_device_ids",
                "tags",
                "user_or_group",
            ]),
            refs: &[
                IdRef::id("", "app_def_ids", "appdefs").or(&["appdefs-custom"]),
                IdRef::id("best_path_config", "probe_config_id", "probeconfigs"),
                IdRef::id("", "destination_prefixes_id", "networkpolicyglobalprefixes")
                    .or(&["networkpolicylocalprefixes"]),
                IdRef::id("", "source_prefixes_id", "networkpolicyglobalprefixes")
                    .or(&["networkpolicylocalprefixes"]),
                IdRef::id("", "network_context_id", "networkcontexts"),
                IdRef::id(
                    "service_context",
                    "active_service_label_id",
                    "servicelabels",
                ),
                IdRef::id(
                    "service_context",
                    "backup_service_label_id",
                    "servicelabels",
                ),
            ],
            links: LinkSpec {
                id_keys: &[
                    "dest_device_ids",
                    "src_device_ids",
                    "user_group_ids",
                    "user_ids",
                ],
                ..SDWAN_OBJECT.links
            },
            within: Some(Within {
                parent: "networkpolicysets",
                key: "policyset",
            }),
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
            keep: Some(&[
                "policyset",
                "app_def_ids",
                "description",
                "dest_device_ids",
                "destination_prefixes_id",
                "dscp",
                "enabled",
                "name",
                "network_context_id",
                "order_number",
                "priority_number",
                "source_prefixes_id",
                "src_device_ids",
                "tags",
                "user_or_group",
            ]),
            sends: Some(&[
                "app_def_ids",
                "description",
                "dest_device_ids",
                "destination_prefixes_id",
                "dscp",
                "enabled",
                "name",
                "network_context_id",
                "order_number",
                "priority_number",
                "source_prefixes_id",
                "src_device_ids",
                "tags",
                "user_or_group",
            ]),
            refs: &[
                IdRef::id("", "app_def_ids", "appdefs").or(&["appdefs-custom"]),
                IdRef::id(
                    "",
                    "destination_prefixes_id",
                    "prioritypolicyglobalprefixes",
                )
                .or(&["prioritypolicylocalprefixes"]),
                IdRef::id("", "source_prefixes_id", "prioritypolicyglobalprefixes")
                    .or(&["prioritypolicylocalprefixes"]),
                IdRef::id("", "network_context_id", "networkcontexts"),
            ],
            links: LinkSpec {
                id_keys: &[
                    "dest_device_ids",
                    "src_device_ids",
                    "user_group_ids",
                    "user_ids",
                ],
                ..SDWAN_OBJECT.links
            },
            within: Some(Within {
                parent: "prioritypolicysets",
                key: "policyset",
            }),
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
            keep: Some(&[
                "policyset",
                "actions",
                "description",
                "destination_ports",
                "destination_prefixes_id",
                "destination_zone_id",
                "enabled",
                "name",
                "protocol",
                "source_ports",
                "source_prefixes_id",
                "source_zone_id",
                "tags",
            ]),
            sends: Some(&[
                "actions",
                "description",
                "destination_ports",
                "destination_prefixes_id",
                "destination_zone_id",
                "enabled",
                "name",
                "protocol",
                "source_ports",
                "source_prefixes_id",
                "source_zone_id",
                "tags",
            ]),
            refs: &[
                IdRef::id("actions", "nat_pool_id", "natpolicypools"),
                IdRef::id("", "destination_prefixes_id", "natglobalprefixes")
                    .or(&["natlocalprefixes"]),
                IdRef::id("", "source_prefixes_id", "natglobalprefixes").or(&["natlocalprefixes"]),
                IdRef::id("", "destination_zone_id", "natzones"),
                IdRef::id("", "source_zone_id", "natzones"),
            ],
            within: Some(Within {
                parent: "natpolicysets",
                key: "policyset",
            }),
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
            keep: Some(&[
                "policyset",
                "action",
                "app_def_ids",
                "description",
                "dest_device_ids",
                "destination_prefix_ids",
                "destination_zone_ids",
                "enabled",
                "name",
                "security_profile_group_id",
                "services",
                "source_prefix_ids",
                "source_zone_ids",
                "src_device_ids",
                "tags",
                "user_or_group",
            ]),
            sends: Some(&[
                "action",
                "app_def_ids",
                "description",
                "dest_device_ids",
                "destination_prefix_ids",
                "destination_zone_ids",
                "enabled",
                "name",
                "security_profile_group_id",
                "services",
                "source_prefix_ids",
                "source_zone_ids",
                "src_device_ids",
                "tags",
                "user_or_group",
            ]),
            refs: &[
                IdRef::id("", "app_def_ids", "appdefs").or(&["appdefs-custom"]),
                IdRef::id(
                    "",
                    "destination_prefix_ids",
                    "ngfwsecuritypolicyglobalprefixes",
                )
                .or(&["ngfwsecuritypolicylocalprefixes"]),
                IdRef::id("", "source_prefix_ids", "ngfwsecuritypolicyglobalprefixes")
                    .or(&["ngfwsecuritypolicylocalprefixes"]),
                IdRef::id("", "destination_zone_ids", "securityzones"),
                IdRef::id("", "source_zone_ids", "securityzones"),
                IdRef::id("", "security_profile_group_id", "securityprofilegroups"),
            ],
            links: LinkSpec {
                id_keys: &[
                    "dest_device_ids",
                    "src_device_ids",
                    "user_group_ids",
                    "user_ids",
                ],
                ..SDWAN_OBJECT.links
            },
            within: Some(Within {
                parent: "ngfwsecuritypolicysets",
                key: "policyset",
            }),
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
            keep: Some(&[
                "policyset",
                "actions",
                "app_filters",
                "description",
                "enabled",
                "name",
                "network_context_ids",
                "path_filters",
                "service_label_ids",
                "tags",
                "thresholdprofile_id",
                "type",
            ]),
            sends: Some(&[
                "actions",
                "app_filters",
                "description",
                "enabled",
                "name",
                "network_context_ids",
                "path_filters",
                "service_label_ids",
                "tags",
                "thresholdprofile_id",
                "type",
            ]),
            refs: &[
                IdRef::id("app_filters", "application_ids", "appdefs").or(&["appdefs-custom"]),
                IdRef::id("", "network_context_ids", "networkcontexts"),
                IdRef::id("", "service_label_ids", "servicelabels"),
                IdRef::id("", "thresholdprofile_id", "perfmgmtthresholdprofiles"),
            ],
            within: Some(Within {
                parent: "perfmgmtpolicysets",
                key: "policyset",
            }),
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
            keep: Some(&[
                "name",
                "destination_zone_policyrule_order",
                "source_zone_policyrule_order",
            ]),
            sends: Some(&[
                "destination_zone_policyrule_order",
                "source_zone_policyrule_order",
            ]),
            refs: &[
                IdRef::id("", "destination_zone_policyrule_order", "natpolicyrules"),
                IdRef::id("", "source_zone_policyrule_order", "natpolicyrules"),
            ],
            update_path: "/sdwan/v2.0/api/natpolicysets",
            links: LinkSpec {
                view_of: Some("natpolicysets"),
                ..SDWAN_OBJECT.links
            },
            plan: PlanSpec {
                order: ViewOrder::BeforeDeletes,
                ..SDWAN_OBJECT.plan
            },
            allow: Verbs {
                creates: false,
                deletes: false,
                reason:
                    "the order is a part of the policy set, which is created and deleted as such",
                ..SDWAN_OBJECT.allow
            },
            request: RequestSpec {
                whole_schema: false,
                ..SDWAN_OBJECT.request
            },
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
            links: LinkSpec {
                view_of: Some("ngfwsecuritypolicysets"),
                ..SDWAN_OBJECT.links
            },
            plan: PlanSpec {
                order: ViewOrder::AfterDeletes,
                ..SDWAN_OBJECT.plan
            },
            allow: Verbs {
                creates: false,
                deletes: false,
                reason:
                    "the order is a part of the policy set, which is created and deleted as such",
                ..SDWAN_OBJECT.allow
            },
            request: RequestSpec {
                whole_schema: false,
                ..SDWAN_OBJECT.request
            },
            noun: "ngfwsecuritypolicyset-order entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "perfmgmtpolicyset-order",
            list_path: "/sdwan/v2.0/api/perfmgmtpolicysets",
            keep: Some(&[
                "name",
                "link_health_policyrule_order",
                "defaultrule_policyset",
            ]),
            sends: Some(&["link_health_policyrule_order"]),
            locked: &[Lock::Flag("defaultrule_policyset")],
            refs: &[IdRef::id(
                "",
                "link_health_policyrule_order",
                "perfmgmtpolicyrules",
            )],
            update_path: "/sdwan/v2.0/api/perfmgmtpolicysets",
            links: LinkSpec {
                view_of: Some("perfmgmtpolicysets"),
                ..SDWAN_OBJECT.links
            },
            plan: PlanSpec {
                order: ViewOrder::AfterDeletes,
                ..SDWAN_OBJECT.plan
            },
            allow: Verbs {
                creates: false,
                deletes: false,
                reason:
                    "the order is a part of the policy set, which is created and deleted as such",
                ..SDWAN_OBJECT.allow
            },
            request: RequestSpec {
                whole_schema: false,
                ..SDWAN_OBJECT.request
            },
            noun: "perfmgmtpolicyset-order entry",
            ..SDWAN_OBJECT
        },
        TenantCollection {
            name: "securitypolicyrules",
            list_path: "/sdwan/v2.0/api/securitypolicysets/{parent}/securitypolicyrules",
            keep: Some(&[
                "policyset",
                "disabled_flag",
                "action",
                "application_ids",
                "destination_filter_ids",
                "source_filter_ids",
                "destination_zone_ids",
                "source_zone_ids",
                "description",
                "name",
            ]),
            refs: &[
                IdRef::id("", "application_ids", "appdefs").or(&["appdefs-custom"]),
                IdRef::id("", "destination_filter_ids", "globalprefixfilters")
                    .or(&["localprefixfilters"]),
                IdRef::id("", "source_filter_ids", "globalprefixfilters")
                    .or(&["localprefixfilters"]),
                IdRef::id("", "destination_zone_ids", "securityzones"),
                IdRef::id("", "source_zone_ids", "securityzones"),
            ],
            within: Some(Within {
                parent: "securitypolicysets",
                key: "policyset",
            }),
            key_also: &["policyset"],
            names: &[("policyset", "securitypolicysets")],
            noun: "securitypolicyrules entry",
            sends: Some(&[
                "disabled_flag",
                "action",
                "application_ids",
                "destination_filter_ids",
                "source_filter_ids",
                "destination_zone_ids",
                "source_zone_ids",
                "description",
                "name",
            ]),
            update_path: "/sdwan/v2.0/api/securitypolicysets/{parent}/securitypolicyrules",
            create_path: "/sdwan/v2.0/api/securitypolicysets/{parent}/securitypolicyrules",
            delete_path: "/sdwan/v2.0/api/securitypolicysets/{parent}/securitypolicyrules",
            plan: PlanSpec {
                server_made: true,
                ..SDWAN_SITE.plan
            },
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "securitypolicyset-order",
            list_path: "/sdwan/v2.0/api/securitypolicysets",
            keep: Some(&["name", "policyrule_order"]),
            refs: &[IdRef::id("", "policyrule_order", "securitypolicyrules")],
            links: LinkSpec {
                view_of: Some("securitypolicysets"),
                ..SDWAN_SITE.links
            },
            noun: "securitypolicyset-order entry",
            sends: Some(&["policyrule_order"]),
            update_path: "/sdwan/v2.0/api/securitypolicysets",
            allow: Verbs {
                creates: false,
                deletes: false,
                reason:
                    "the order is a part of the policy set, which is created and deleted as such",
                ..SDWAN_SITE.allow
            },
            plan: PlanSpec {
                order: ViewOrder::AfterDeletes,
                ..SDWAN_SITE.plan
            },
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "policyrules",
            list_path: "/sdwan/v3.1/api/policysets/{parent}/policyrules",
            keep: Some(&[
                "policyset",
                "name",
                "description",
                "app_def_id",
                "network_context_id",
                "priority_num",
                "paths_allowed",
                "service_context",
                "default_rule",
                "disabled",
                "lan_network_ids",
            ]),
            refs: &[
                IdRef::id("", "app_def_id", "appdefs").or(&["appdefs-custom"]),
                IdRef::id("", "network_context_id", "networkcontexts"),
                IdRef::id(
                    "service_context",
                    "active_service_label_id",
                    "servicelabels",
                ),
                IdRef::id(
                    "service_context",
                    "backup_service_label_id",
                    "servicelabels",
                ),
            ],
            links: LinkSpec {
                id_keys: &["lan_network_ids"],
                ..SDWAN_SITE.links
            },
            locked: &[Lock::Flag("default_rule")],
            within: Some(Within {
                parent: "policysets",
                key: "policyset",
            }),
            key_also: &["policyset"],
            names: &[("policyset", "policysets")],
            noun: "policyrules entry",
            sends: Some(&[
                "name",
                "description",
                "app_def_id",
                "network_context_id",
                "priority_num",
                "paths_allowed",
                "service_context",
                "disabled",
                "lan_network_ids",
            ]),
            update_path: "/sdwan/v3.1/api/policysets/{parent}/policyrules",
            create_path: "/sdwan/v3.1/api/policysets/{parent}/policyrules",
            delete_path: "/sdwan/v3.1/api/policysets/{parent}/policyrules",
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "eventcorrelationpolicysets",
            list_path: "/sdwan/v2.0/api/eventcorrelationpolicysets",
            keep: Some(&[
                "name",
                "description",
                "tags",
                "active_policyset",
                "severity_priority_mapping",
            ]),
            noun: "eventcorrelationpolicysets entry",
            sends: Some(&[
                "name",
                "description",
                "tags",
                "active_policyset",
                "severity_priority_mapping",
            ]),
            update_path: "/sdwan/v2.0/api/eventcorrelationpolicysets",
            create_path: "/sdwan/v2.0/api/eventcorrelationpolicysets",
            delete_path: "/sdwan/v2.0/api/eventcorrelationpolicysets",
            body: BodySpec {
                create_nulls: &["clone_from", "policyrule_order"],
                ..SDWAN_SITE.body
            },
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "eventcorrelationpolicyrules",
            list_path:
                "/sdwan/v2.1/api/eventcorrelationpolicysets/{parent}/eventcorrelationpolicyrules",
            keep: Some(&[
                "policyset",
                "dampening_duration",
                "escalation_rules",
                "enabled",
                "priority",
                "suppress",
                "event_codes",
                "resource_ids",
                "end_time",
                "start_time",
                "sub_resource_type",
                "resource_type",
                "tags",
                "description",
                "name",
            ]),
            refs: &[IdRef::id("", "resource_ids", "sites")],
            within: Some(Within {
                parent: "eventcorrelationpolicysets",
                key: "policyset",
            }),
            key_also: &["policyset"],
            names: &[("policyset", "eventcorrelationpolicysets")],
            noun: "eventcorrelationpolicyrules entry",
            sends: Some(&[
                "dampening_duration",
                "escalation_rules",
                "enabled",
                "priority",
                "suppress",
                "event_codes",
                "resource_ids",
                "end_time",
                "start_time",
                "sub_resource_type",
                "resource_type",
                "tags",
                "description",
                "name",
            ]),
            update_path:
                "/sdwan/v2.1/api/eventcorrelationpolicysets/{parent}/eventcorrelationpolicyrules",
            create_path:
                "/sdwan/v2.1/api/eventcorrelationpolicysets/{parent}/eventcorrelationpolicyrules",
            delete_path:
                "/sdwan/v2.1/api/eventcorrelationpolicysets/{parent}/eventcorrelationpolicyrules",
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "eventcorrelationpolicyset-order",
            list_path: "/sdwan/v2.0/api/eventcorrelationpolicysets",
            keep: Some(&["name", "policyrule_order"]),
            refs: &[IdRef::id(
                "",
                "policyrule_order",
                "eventcorrelationpolicyrules",
            )],
            links: LinkSpec {
                view_of: Some("eventcorrelationpolicysets"),
                ..SDWAN_SITE.links
            },
            noun: "eventcorrelationpolicyset-order entry",
            sends: Some(&["policyrule_order"]),
            update_path: "/sdwan/v2.0/api/eventcorrelationpolicysets",
            allow: Verbs {
                creates: false,
                deletes: false,
                reason:
                    "the order is a part of the policy set, which is created and deleted as such",
                ..SDWAN_SITE.allow
            },
            plan: PlanSpec {
                order: ViewOrder::AfterDeletes,
                ..SDWAN_SITE.plan
            },
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "enterpriseprefixset",
            list_path: "/sdwan/v2.1/api/enterpriseprefixset",
            keep: Some(&[
                "name",
                "ipv4_enterprise_prefixes",
                "ipv6_enterprise_prefixes",
            ]),
            paging: Some(Paging::Object),
            noun: "enterprise prefix set",
            sends: Some(&["ipv4_enterprise_prefixes", "ipv6_enterprise_prefixes"]),
            update_path: "/sdwan/v2.1/api/enterpriseprefixset",
            allow: Verbs {
                deletes: false,
                reason: "the server keeps one, which is only changed",
                creates: false,
                ..SDWAN_SITE.allow
            },
            request: RequestSpec {
                update_at: At::Path,
                ..SDWAN_SITE.request
            },
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "site-waninterfaces",
            list_path: "/sdwan/v2.10/api/sites/{parent}/waninterfaces",
            keep: Some(&[
                "site",
                "app_acceleration_enabled",
                "lqm_config",
                "probe_profile_id",
                "l3_reachability",
                "bwc_enabled",
                "use_lqm_for_non_hub_paths",
                "lqm_enabled",
                "use_for_application_reachability_probes",
                "use_for_controller_connections",
                "type",
                "vpnlink_configuration",
                "cost",
                "label_id",
                "bfd_mode",
                "bw_config_mode",
                "link_bw_up",
                "link_bw_down",
                "network_id",
                "tags",
                "description",
                "name",
            ]),
            refs: &[
                IdRef::id("", "network_id", "wannetworks"),
                IdRef::id("", "label_id", "waninterfacelabels"),
                IdRef::id("", "probe_profile_id", "probeprofiles"),
                IdRef::id("l3_reachability", "probe_config_ids", "probeconfigs"),
                IdRef::id("lqm_config", "hub_site_ids", "sites"),
            ],
            within: Some(Within {
                parent: "sites",
                key: "site",
            }),
            key_also: &["site"],
            names: &[("site", "sites")],
            noun: "site-waninterfaces entry",
            sends: Some(&[
                "app_acceleration_enabled",
                "lqm_config",
                "probe_profile_id",
                "l3_reachability",
                "bwc_enabled",
                "use_lqm_for_non_hub_paths",
                "lqm_enabled",
                "use_for_application_reachability_probes",
                "use_for_controller_connections",
                "type",
                "vpnlink_configuration",
                "cost",
                "label_id",
                "bfd_mode",
                "bw_config_mode",
                "link_bw_up",
                "link_bw_down",
                "network_id",
                "tags",
                "description",
                "name",
            ]),
            update_path: "/sdwan/v2.10/api/sites/{parent}/waninterfaces",
            create_path: "/sdwan/v2.10/api/sites/{parent}/waninterfaces",
            delete_path: "/sdwan/v2.10/api/sites/{parent}/waninterfaces",
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "site-lannetworks",
            list_path: "/sdwan/v3.3/api/sites/{parent}/lannetworks",
            keep: Some(&[
                "site",
                "vrf_context_id",
                "ipv6_config",
                "network_context_id",
                "ipv4_config",
                "scope",
                "tags",
                "description",
                "name",
            ]),
            strip: &["id", "_etag", "ipv4_config.dhcp_relay.source_interface"],
            refs: &[
                IdRef::id("", "vrf_context_id", "vrfcontexts"),
                IdRef::id("", "network_context_id", "networkcontexts"),
            ],
            within: Some(Within {
                parent: "sites",
                key: "site",
            }),
            key_also: &["site"],
            names: &[("site", "sites")],
            noun: "site-lannetworks entry",
            sends: Some(&[
                "vrf_context_id",
                "ipv6_config",
                "network_context_id",
                "ipv4_config",
                "scope",
                "tags",
                "description",
                "name",
            ]),
            update_path: "/sdwan/v3.3/api/sites/{parent}/lannetworks",
            create_path: "/sdwan/v3.3/api/sites/{parent}/lannetworks",
            delete_path: "/sdwan/v3.3/api/sites/{parent}/lannetworks",
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "site-dhcpservers",
            list_path: "/sdwan/v2.3/api/sites/{parent}/dhcpservers",
            name_key: "subnet",
            keep: Some(&[
                "site",
                "vrf_context_id",
                "address_family",
                "custom_options",
                "ip_ranges",
                "max_lease_time",
                "default_lease_time",
                "dns_servers",
                "domain_name",
                "broadcast_address",
                "gateway",
                "subnet",
                "network_context_id",
                "description",
                "tags",
                "disabled",
                "static_mappings",
            ]),
            refs: &[
                IdRef::id("", "vrf_context_id", "vrfcontexts"),
                IdRef::id("", "network_context_id", "networkcontexts"),
            ],
            within: Some(Within {
                parent: "sites",
                key: "site",
            }),
            key_also: &["site"],
            names: &[("site", "sites")],
            noun: "site-dhcpservers entry",
            sends: Some(&[
                "vrf_context_id",
                "address_family",
                "custom_options",
                "ip_ranges",
                "max_lease_time",
                "default_lease_time",
                "dns_servers",
                "domain_name",
                "broadcast_address",
                "gateway",
                "subnet",
                "network_context_id",
                "description",
                "tags",
                "disabled",
                "static_mappings",
            ]),
            update_path: "/sdwan/v2.3/api/sites/{parent}/dhcpservers",
            create_path: "/sdwan/v2.3/api/sites/{parent}/dhcpservers",
            delete_path: "/sdwan/v2.3/api/sites/{parent}/dhcpservers",
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "site-hubclusters",
            list_path: "/sdwan/v4.0/api/sites/{parent}/hubclusters",
            keep: Some(&[
                "site",
                "peer_sites",
                "site_count_alarm_threshold",
                "tags",
                "description",
                "default_cluster",
                "name",
            ]),
            refs: &[IdRef::id("", "peer_sites", "sites")],
            within: Some(Within {
                parent: "sites",
                key: "site",
            }),
            key_also: &["site"],
            names: &[("site", "sites")],
            noun: "site-hubclusters entry",
            sends: Some(&[
                "peer_sites",
                "site_count_alarm_threshold",
                "tags",
                "description",
                "default_cluster",
                "name",
            ]),
            update_path: "/sdwan/v4.0/api/sites/{parent}/hubclusters",
            create_path: "/sdwan/v4.0/api/sites/{parent}/hubclusters",
            delete_path: "/sdwan/v4.0/api/sites/{parent}/hubclusters",
            plan: PlanSpec {
                server_made: true,
                first: Some("default_cluster"),
                exclusive: Some("peer_sites"),
                standing: Some("default_cluster"),
                ..SDWAN_SITE.plan
            },
            body: BodySpec {
                create_nulls: &["elements"],
                ..SDWAN_SITE.body
            },
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "site-spokeclusters",
            list_path: "/sdwan/v2.0/api/sites/{parent}/spokeclusters",
            keep: Some(&[
                "site",
                "advertisement_interval",
                "preempt",
                "tags",
                "description",
                "name",
            ]),
            within: Some(Within {
                parent: "sites",
                key: "site",
            }),
            key_also: &["site"],
            names: &[("site", "sites")],
            noun: "site-spokeclusters entry",
            sends: Some(&[
                "advertisement_interval",
                "preempt",
                "tags",
                "description",
                "name",
            ]),
            update_path: "/sdwan/v2.0/api/sites/{parent}/spokeclusters",
            create_path: "/sdwan/v2.0/api/sites/{parent}/spokeclusters",
            delete_path: "/sdwan/v2.0/api/sites/{parent}/spokeclusters",
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "site-securityzones",
            list_path: "/sdwan/v2.1/api/sites/{parent}/sitesecurityzones",
            name_key: "zone_id",
            keep: Some(&["site", "networks", "zone_id"]),
            refs: &[
                IdRef::id("", "zone_id", "securityzones"),
                IdRef::id("networks", "network_id", "site-lannetworks")
                    .or(&["wannetworks", "wanoverlays"]),
            ],
            within: Some(Within {
                parent: "sites",
                key: "site",
            }),
            key_also: &["site"],
            names: &[("site", "sites")],
            noun: "site-securityzones entry",
            sends: Some(&["networks", "zone_id"]),
            update_path: "/sdwan/v2.1/api/sites/{parent}/sitesecurityzones",
            create_path: "/sdwan/v2.1/api/sites/{parent}/sitesecurityzones",
            delete_path: "/sdwan/v2.1/api/sites/{parent}/sitesecurityzones",
            body: BodySpec {
                create_nulls: &["element_interfaces"],
                ..SDWAN_SITE.body
            },
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "site-natlocalprefixes",
            list_path: "/sdwan/v2.0/api/sites/{parent}/natlocalprefixes",
            name_key: "prefix_id",
            keep: Some(&["site", "ipv4_prefixes", "prefix_id", "tags"]),
            refs: &[IdRef::id("", "prefix_id", "natlocalprefixes")],
            within: Some(Within {
                parent: "sites",
                key: "site",
            }),
            key_also: &["site"],
            names: &[("site", "sites")],
            noun: "site-natlocalprefixes entry",
            sends: Some(&["ipv4_prefixes", "prefix_id", "tags"]),
            update_path: "/sdwan/v2.0/api/sites/{parent}/natlocalprefixes",
            create_path: "/sdwan/v2.0/api/sites/{parent}/natlocalprefixes",
            delete_path: "/sdwan/v2.0/api/sites/{parent}/natlocalprefixes",
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "site-networkpolicylocalprefixes",
            list_path: "/sdwan/v2.1/api/sites/{parent}/networkpolicylocalprefixes",
            name_key: "prefix_id",
            keep: Some(&[
                "site",
                "ipv6_prefixes",
                "ipv4_prefixes",
                "prefix_id",
                "tags",
            ]),
            refs: &[IdRef::id("", "prefix_id", "networkpolicylocalprefixes")],
            within: Some(Within {
                parent: "sites",
                key: "site",
            }),
            key_also: &["site"],
            names: &[("site", "sites")],
            noun: "site-networkpolicylocalprefixes entry",
            sends: Some(&["ipv6_prefixes", "ipv4_prefixes", "prefix_id", "tags"]),
            update_path: "/sdwan/v2.1/api/sites/{parent}/networkpolicylocalprefixes",
            create_path: "/sdwan/v2.1/api/sites/{parent}/networkpolicylocalprefixes",
            delete_path: "/sdwan/v2.1/api/sites/{parent}/networkpolicylocalprefixes",
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "site-prioritypolicylocalprefixes",
            list_path: "/sdwan/v2.1/api/sites/{parent}/prioritypolicylocalprefixes",
            name_key: "prefix_id",
            keep: Some(&[
                "site",
                "ipv6_prefixes",
                "ipv4_prefixes",
                "prefix_id",
                "tags",
            ]),
            refs: &[IdRef::id("", "prefix_id", "prioritypolicylocalprefixes")],
            within: Some(Within {
                parent: "sites",
                key: "site",
            }),
            key_also: &["site"],
            names: &[("site", "sites")],
            noun: "site-prioritypolicylocalprefixes entry",
            sends: Some(&["ipv6_prefixes", "ipv4_prefixes", "prefix_id", "tags"]),
            update_path: "/sdwan/v2.1/api/sites/{parent}/prioritypolicylocalprefixes",
            create_path: "/sdwan/v2.1/api/sites/{parent}/prioritypolicylocalprefixes",
            delete_path: "/sdwan/v2.1/api/sites/{parent}/prioritypolicylocalprefixes",
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "site-ngfwsecuritypolicylocalprefixes",
            list_path: "/sdwan/v2.1/api/sites/{parent}/ngfwsecuritypolicylocalprefixes",
            name_key: "prefix_id",
            keep: Some(&[
                "site",
                "ipv6_prefixes",
                "ipv4_prefixes",
                "prefix_id",
                "tags",
            ]),
            refs: &[IdRef::id(
                "",
                "prefix_id",
                "ngfwsecuritypolicylocalprefixes",
            )],
            within: Some(Within {
                parent: "sites",
                key: "site",
            }),
            key_also: &["site"],
            names: &[("site", "sites")],
            noun: "site-ngfwsecuritypolicylocalprefixes entry",
            sends: Some(&["ipv6_prefixes", "ipv4_prefixes", "prefix_id", "tags"]),
            update_path: "/sdwan/v2.1/api/sites/{parent}/ngfwsecuritypolicylocalprefixes",
            create_path: "/sdwan/v2.1/api/sites/{parent}/ngfwsecuritypolicylocalprefixes",
            delete_path: "/sdwan/v2.1/api/sites/{parent}/ngfwsecuritypolicylocalprefixes",
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "site-ipfixlocalprefixes",
            list_path: "/sdwan/v2.0/api/sites/{parent}/ipfixlocalprefixes",
            name_key: "prefix_id",
            keep: Some(&["site", "ipv4_prefixes", "prefix_id", "tags"]),
            refs: &[IdRef::id("", "prefix_id", "ipfixlocalprefixes")],
            within: Some(Within {
                parent: "sites",
                key: "site",
            }),
            key_also: &["site"],
            names: &[("site", "sites")],
            noun: "site-ipfixlocalprefixes entry",
            sends: Some(&["ipv4_prefixes", "prefix_id", "tags"]),
            update_path: "/sdwan/v2.0/api/sites/{parent}/ipfixlocalprefixes",
            create_path: "/sdwan/v2.0/api/sites/{parent}/ipfixlocalprefixes",
            delete_path: "/sdwan/v2.0/api/sites/{parent}/ipfixlocalprefixes",
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "site-prefixfilters",
            list_path: "/sdwan/v2.0/api/sites/{parent}/prefixfilters",
            name_key: "prefix_filter_id",
            keep: Some(&["site", "filters", "prefix_filter_id"]),
            strip: &[
                "id",
                "_etag",
                "filters.elements",
                "filters.site",
                "filters.wn_path",
                "filters.path",
            ],
            refs: &[IdRef::id("", "prefix_filter_id", "localprefixfilters")],
            within: Some(Within {
                parent: "sites",
                key: "site",
            }),
            key_also: &["site"],
            names: &[("site", "sites")],
            noun: "site-prefixfilters entry",
            sends: Some(&["filters", "prefix_filter_id"]),
            update_path: "/sdwan/v2.0/api/sites/{parent}/prefixfilters",
            create_path: "/sdwan/v2.0/api/sites/{parent}/prefixfilters",
            delete_path: "/sdwan/v2.0/api/sites/{parent}/prefixfilters",
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "site-multicastsourcesiteconfigs",
            list_path: "/sdwan/v2.0/api/sites/{parent}/multicastsourcesiteconfigs",
            name_key: "site",
            keep: Some(&["site", "site_configs"]),
            within: Some(Within {
                parent: "sites",
                key: "site",
            }),
            names: &[("site", "sites")],
            noun: "site-multicastsourcesiteconfigs entry",
            sends: Some(&["site_configs"]),
            update_path: "/sdwan/v2.0/api/sites/{parent}/multicastsourcesiteconfigs",
            create_path: "/sdwan/v2.0/api/sites/{parent}/multicastsourcesiteconfigs",
            delete_path: "/sdwan/v2.0/api/sites/{parent}/multicastsourcesiteconfigs",
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "site-demsiteconfigs",
            list_path: "/sdwan/v2.0/api/sites/{parent}/demsiteconfigs",
            name_key: "site",
            keep: Some(&["site", "adem_enabled"]),
            within: Some(Within {
                parent: "sites",
                key: "site",
            }),
            names: &[("site", "sites")],
            noun: "site-demsiteconfigs entry",
            sends: Some(&["adem_enabled"]),
            update_path: "/sdwan/v2.0/api/sites/{parent}/demsiteconfigs",
            create_path: "/sdwan/v2.0/api/sites/{parent}/demsiteconfigs",
            allow: Verbs {
                deletes: false,
                reason: "the server keeps one, which is only changed",
                ..SDWAN_SITE.allow
            },
            plan: PlanSpec {
                server_made: true,
                ..SDWAN_SITE.plan
            },
            body: BodySpec {
                update_adds: &[("tenant_id", Added::Tenant), ("site_id", Added::Parent)],
                ..SDWAN_SITE.body
            },
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "site-deviceidconfigs",
            list_path: "/sdwan/v2.1/api/sites/{parent}/deviceidconfigs",
            name_key: "site",
            keep: Some(&["site", "deviceid_profile_id", "cfg_device_id_enabled"]),
            refs: &[IdRef::id("", "deviceid_profile_id", "deviceidprofiles")],
            within: Some(Within {
                parent: "sites",
                key: "site",
            }),
            names: &[("site", "sites")],
            noun: "site-deviceidconfigs entry",
            sends: Some(&["deviceid_profile_id", "cfg_device_id_enabled"]),
            update_path: "/sdwan/v2.1/api/sites/{parent}/deviceidconfigs",
            create_path: "/sdwan/v2.1/api/sites/{parent}/deviceidconfigs",
            allow: Verbs {
                deletes: false,
                reason: "the server keeps one, which is only changed",
                ..SDWAN_SITE.allow
            },
            plan: PlanSpec {
                server_made: true,
                ..SDWAN_SITE.plan
            },
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "site-extensions",
            list_path: "/sdwan/v2.0/api/sites/{parent}/extensions",
            keep: Some(&["site", "name", "namespace", "disabled", "conf", "entity_id"]),
            refs: &[IdRef::id("", "entity_id", "sites")],
            secret: SecretSpec {
                paths: &["conf"],
                ..SDWAN_SITE.secret
            },
            within: Some(Within {
                parent: "sites",
                key: "site",
            }),
            key_also: &["site"],
            names: &[("site", "sites")],
            noun: "site-extensions entry",
            sends: Some(&["name", "namespace", "disabled", "conf", "entity_id"]),
            update_path: "/sdwan/v2.0/api/sites/{parent}/extensions",
            create_path: "/sdwan/v2.0/api/sites/{parent}/extensions",
            delete_path: "/sdwan/v2.0/api/sites/{parent}/extensions",
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "site-pathprefixdistributionfilters",
            list_path: "/sdwan/v2.0/api/sites/{parent}/pathprefixdistributionfilters",
            keep: Some(&[
                "site",
                "path_prefix_filter_list",
                "tags",
                "description",
                "name",
            ]),
            refs: &[IdRef::id(
                "path_prefix_filter_list",
                "vrf_context_id",
                "vrfcontexts",
            )],
            within: Some(Within {
                parent: "sites",
                key: "site",
            }),
            key_also: &["site"],
            names: &[("site", "sites")],
            noun: "site-pathprefixdistributionfilters entry",
            sends: Some(&["path_prefix_filter_list", "tags", "description", "name"]),
            update_path: "/sdwan/v2.0/api/sites/{parent}/pathprefixdistributionfilters",
            create_path: "/sdwan/v2.0/api/sites/{parent}/pathprefixdistributionfilters",
            delete_path: "/sdwan/v2.0/api/sites/{parent}/pathprefixdistributionfilters",
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "site-pathprefixdistributionfilterassociation",
            list_path: "/sdwan/v2.0/api/sites/{parent}/pathprefixdistributionfilterassociation",
            keep: Some(&[
                "site",
                "peer_site_ids",
                "path_prefix_distribution_filter_id",
                "tags",
                "description",
                "name",
            ]),
            refs: &[
                IdRef::id(
                    "",
                    "path_prefix_distribution_filter_id",
                    "site-pathprefixdistributionfilters",
                ),
                IdRef::id("", "peer_site_ids", "sites"),
            ],
            within: Some(Within {
                parent: "sites",
                key: "site",
            }),
            key_also: &["site"],
            names: &[("site", "sites")],
            noun: "site-pathprefixdistributionfilterassociation entry",
            sends: Some(&[
                "peer_site_ids",
                "path_prefix_distribution_filter_id",
                "tags",
                "description",
                "name",
            ]),
            update_path: "/sdwan/v2.0/api/sites/{parent}/pathprefixdistributionfilterassociation",
            create_path: "/sdwan/v2.0/api/sites/{parent}/pathprefixdistributionfilterassociation",
            delete_path: "/sdwan/v2.0/api/sites/{parent}/pathprefixdistributionfilterassociation",
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "site-prefixdistributionspokelists",
            list_path: "/sdwan/v2.0/api/sites/{parent}/prefixdistributionspokelists",
            keep: Some(&["site", "spoke_site_ids", "tags", "description", "name"]),
            refs: &[IdRef::id("", "spoke_site_ids", "sites")],
            within: Some(Within {
                parent: "sites",
                key: "site",
            }),
            key_also: &["site"],
            names: &[("site", "sites")],
            noun: "site-prefixdistributionspokelists entry",
            sends: Some(&["spoke_site_ids", "tags", "description", "name"]),
            update_path: "/sdwan/v2.0/api/sites/{parent}/prefixdistributionspokelists",
            create_path: "/sdwan/v2.0/api/sites/{parent}/prefixdistributionspokelists",
            delete_path: "/sdwan/v2.0/api/sites/{parent}/prefixdistributionspokelists",
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "site-prismaaccess-configs",
            list_path: "/sdwan/v2.0/api/sites/{parent}/prismaaccess_configs",
            name_key: "site",
            keep: Some(&["site", "remote_networks"]),
            strip: &["id", "_etag", "remote_networks.service_link_ids"],
            within: Some(Within {
                parent: "sites",
                key: "site",
            }),
            names: &[("site", "sites")],
            noun: "site-prismaaccess-configs entry",
            sends: Some(&["remote_networks"]),
            update_path: "/sdwan/v2.0/api/sites/{parent}/prismaaccess_configs",
            create_path: "/sdwan/v2.0/api/sites/{parent}/prismaaccess_configs",
            delete_path: "/sdwan/v2.0/api/sites/{parent}/prismaaccess_configs",
            ..SDWAN_SITE
        },
        TenantCollection {
            name: "site-ciphers",
            list_path: "/sdwan/v2.1/api/sites/{parent}/siteciphers",
            name_key: "site",
            keep: Some(&[
                "site",
                "tls13_controller_connection_cipher",
                "tls13_enabled",
                "controller_connection_cipher",
                "vpn_ciphers",
            ]),
            within: Some(Within {
                parent: "sites",
                key: "site",
            }),
            names: &[("site", "sites")],
            noun: "site-ciphers entry",
            sends: Some(&[
                "tls13_controller_connection_cipher",
                "tls13_enabled",
                "controller_connection_cipher",
                "vpn_ciphers",
            ]),
            update_path: "/sdwan/v2.1/api/sites/{parent}/siteciphers",
            create_path: "/sdwan/v2.1/api/sites/{parent}/siteciphers",
            allow: Verbs {
                deletes: false,
                reason: "the server keeps one, which is only changed",
                ..SDWAN_SITE.allow
            },
            plan: PlanSpec {
                server_made: true,
                ..SDWAN_SITE.plan
            },
            request: RequestSpec {
                update_at: At::Path,
                ..SDWAN_SITE.request
            },
            paging: Some(Paging::Object),
            ..SDWAN_SITE
        },
    ],
};
