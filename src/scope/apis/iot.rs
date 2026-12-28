use crate::scope::*;

/// True for a node of the organization hierarchy that is a group.
fn is_org_group(v: &Value) -> bool {
    v.get("type").and_then(Value::as_str) == Some("group")
}

const IOT_GROUPS: &str = "/iot/pub/v1/organization/group";
const IOT_SITES: &str = "/iot/pub/v1/site";
const IOT_SEGMENTS: &str = "/iot/pub/v1/networkSegment";
const IOT_SUBNETS: &str = "/iot/pub/v1/subnet";

const BY_SITE_ID: &[IdName] = &[IdName {
    key: "siteid",
    into: "site",
    from: "sites",
}];

const SITE_KEYS: &[&str] = &[
    "external_id",
    "location",
    "description",
    "group",
    "subnetsList",
];

const SUBNET_KEYS: &[&str] = &[
    "prefix",
    "vlan",
    "description",
    "static",
    "monitored",
    "name",
    "site",
    "shared_block",
];

/// Device Security (`iot/iot.yaml`): the organization groups, sites,
/// network segments, subnets, and user custom attributes. Devices, alerts,
/// vulnerabilities, and tags are data about devices and are not exported.
/// The lab tenant answered the sites with `{api, ver, list}` holding 7
/// items and the custom attributes with `{fields}` (2026-12-14).
pub static IOT: TenantApi = TenantApi {
    name: "iot",
    title: "Device Security (IoT)",
    base_url: "https://api.strata.paloaltonetworks.com",
    prefix: "/iot/pub/v1",
    absent_when: OPTIONAL,
    unseen: false,
    asked_once: false,
    licensed_by: &["zingbox"],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::Single {
        size: None,
        count: Some("total"),
    },
    page_size: 1000,
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "groups",
            list_path: "/iot/pub/v1/organization",
            list_key: "list",
            query: &[("type", "group")],
            id_key: "",
            only: Some(is_org_group),
            strip: &["type", "path"],
            keep: Some(&["name", "parent"]),
            parent_key: Some("parent"),
            top_parent: true,
            sends: Some(&["name", "parent"]),
            update_sends: Some(&["parent"]),
            // A group is never renamed: the name is what identifies it.
            updates: Some(&["parent"]),
            create_path: IOT_GROUPS,
            update_path: IOT_GROUPS,
            delete_path: IOT_GROUPS,
            update_at: At::Body(&[("group", Part::Name)]),
            delete_at: At::Body(&[("group", Part::Name)]),
            create_reply: Reply::Ignored,
            update_reply: Reply::Ignored,
            noun: "group",
            ..PLAIN
        },
        TenantCollection {
            name: "sites",
            list_path: IOT_SITES,
            list_key: "list",
            name_key: "external_id",
            id_key: "siteid",
            id_shape: IdShape::Token,
            strip: &["siteid", "segmentIdsList"],
            keep: Some(SITE_KEYS),
            names: &[("group", "groups")],
            sends: Some(SITE_KEYS),
            wrap: true,
            create_path: IOT_SITES,
            update_path: IOT_SITES,
            delete_path: IOT_SITES,
            update_at: At::Body(&[]),
            delete_at: At::NameInQuery("external_id"),
            create_reply: Reply::Ignored,
            update_reply: Reply::Ignored,
            noun: "site",
            ..PLAIN
        },
        TenantCollection {
            name: "network-segments",
            list_path: IOT_SEGMENTS,
            list_key: "networkSegments",
            paging: Some(Paging::Offset {
                limit: "pagelength",
            }),
            id_key: "segmentId",
            id_shape: IdShape::Token,
            page_total: true,
            id_names: BY_SITE_ID,
            // `firewallsList` and `firewall` name firewalls by serial number.
            strip: &[
                "_id",
                "segmentId",
                "tenantid",
                "siteCreation",
                "firewall",
                "firewallsList",
            ],
            keep: Some(&["name", "description", "site"]),
            names: &[("site", "sites")],
            sends: Some(&["name", "description", "site"]),
            wrap: true,
            create_path: IOT_SEGMENTS,
            delete_path: IOT_SEGMENTS,
            delete_at: At::Body(&[("segmentIdsList", Part::IdList)]),
            create_reply: Reply::Ignored,
            update_path: IOT_SEGMENTS,
            update_at: At::Body(&[("segmentId", Part::Id)]),
            update_reply: Reply::Ignored,
            // The firewalls of the tenant's segment stay as they are.
            carried: &["firewallsList"],
            noun: "network segment",
            ..PLAIN
        },
        TenantCollection {
            name: "subnets",
            list_path: IOT_SUBNETS,
            list_key: "subnets",
            query: &[("flat", "true")],
            paging: Some(Paging::Offset {
                limit: "pagelength",
            }),
            name_key: "prefix",
            id_key: "",
            id_names: BY_SITE_ID,
            // A shared block is listed once per segment it is shared into.
            strip: &["segmentId", "parent"],
            keep: Some(SUBNET_KEYS),
            same_name_twice: true,
            names: &[("site", "sites")],
            sends: Some(SUBNET_KEYS),
            wrap: true,
            create_path: IOT_SUBNETS,
            update_path: IOT_SUBNETS,
            delete_path: IOT_SUBNETS,
            update_at: At::Body(&[]),
            delete_at: At::Body(&[("subnetPrefixList", Part::NameList)]),
            create_reply: Reply::Ignored,
            update_reply: Reply::Ignored,
            noun: "subnet",
            ..PLAIN
        },
        // The saved filters a custom attribute gives its values by.
        TenantCollection {
            name: "filters",
            list_path: "/iot/pub/v1/filters",
            list_key: "filters",
            paging: Some(Paging::Single {
                size: None,
                count: None,
            }),
            name_key: "filterName",
            id_key: "filterId",
            id_shape: IdShape::Token,
            keep: Some(&["filterName"]),
            lookup: true,
            reason: "saved filters are read only to name the ones an attribute uses",
            noun: "saved filter",
            ..READ_ONLY
        },
        TenantCollection {
            name: "custom-attributes",
            list_path: "/iot/pub/v1/customAttributes",
            list_key: "fields",
            query: &[("type", "user")],
            paging: Some(Paging::Single {
                size: None,
                count: None,
            }),
            name_key: "customAttributeName",
            id_key: "customAttributeId",
            id_shape: IdShape::Token,
            keep: Some(&["customAttributeName", "defaultValue", "ruleOrders"]),
            sends: Some(&["customAttributeName", "defaultValue", "ruleOrders"]),
            strip: &[
                "customAttributeId",
                "ruleOrders.filter",
                "ruleOrders.ruleId",
            ],
            refs: &[IdRef::id("ruleOrders", "filterId", "filters")],
            send_as: &[("ruleOrders", "valueFilterMapping")],
            whole_since: WHOLE_72,
            create_path: IOT_ATTRIBUTE,
            update_path: IOT_ATTRIBUTE,
            delete_path: IOT_ATTRIBUTE,
            update_at: At::Body(&[("customAttributeId", Part::Id)]),
            delete_at: At::IdInQuery("customAttributeId"),
            create_reply: Reply::Ignored,
            update_reply: Reply::Ignored,
            noun: "custom attribute",
            ..PLAIN
        },
    ],
};

const IOT_ATTRIBUTE: &str = "/iot/pub/v1/customAttribute";
