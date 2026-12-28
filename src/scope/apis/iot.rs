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
            list: ListSpec {
                query: &[("type", "group")],
                only: Some(is_org_group),
                ..PLAIN.list
            },
            id_key: "",
            strip: &["type", "path"],
            keep: Some(&["name", "parent"]),
            content: Content {
                parent_key: Some("parent"),
                top_parent: true,
                ..PLAIN.content
            },
            sends: Some(&["name", "parent"]),
            body: BodySpec {
                update_sends: Some(&["parent"]),

                // A group is never renamed: the name is what identifies it.
                updates: Some(&["parent"]),
                ..PLAIN.body
            },
            create_path: IOT_GROUPS,
            update_path: IOT_GROUPS,
            delete_path: IOT_GROUPS,
            request: RequestSpec {
                update_at: At::Body(&[("group", Part::Name)]),
                delete_at: At::Body(&[("group", Part::Name)]),
                create_reply: Reply::Ignored,
                update_reply: Reply::Ignored,
                ..PLAIN.request
            },
            noun: "group",
            ..PLAIN
        },
        TenantCollection {
            name: "sites",
            list_path: IOT_SITES,
            list_key: "list",
            name_key: "external_id",
            id_key: "siteid",
            identity: Identity {
                id_shape: IdShape::Token,
                ..PLAIN.identity
            },
            strip: &["siteid", "segmentIdsList"],
            keep: Some(SITE_KEYS),
            names: &[("group", "groups")],
            sends: Some(SITE_KEYS),
            request: RequestSpec {
                wrap: true,
                update_at: At::Body(&[]),
                delete_at: At::NameInQuery("external_id"),
                create_reply: Reply::Ignored,
                update_reply: Reply::Ignored,
                ..PLAIN.request
            },
            create_path: IOT_SITES,
            update_path: IOT_SITES,
            delete_path: IOT_SITES,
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
            identity: Identity {
                id_shape: IdShape::Token,
                ..PLAIN.identity
            },
            list: ListSpec {
                page_total: true,
                ..PLAIN.list
            },
            links: LinkSpec {
                id_names: BY_SITE_ID,
                ..PLAIN.links
            },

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
            request: RequestSpec {
                wrap: true,
                delete_at: At::Body(&[("segmentIdsList", Part::IdList)]),
                create_reply: Reply::Ignored,
                update_at: At::Body(&[("segmentId", Part::Id)]),
                update_reply: Reply::Ignored,
                ..PLAIN.request
            },
            create_path: IOT_SEGMENTS,
            delete_path: IOT_SEGMENTS,
            update_path: IOT_SEGMENTS,
            body: BodySpec {
                // The firewalls of the tenant's segment stay as they are.
                carried: &["firewallsList"],
                ..PLAIN.body
            },
            noun: "network segment",
            ..PLAIN
        },
        TenantCollection {
            name: "subnets",
            list_path: IOT_SUBNETS,
            list_key: "subnets",
            list: ListSpec {
                query: &[("flat", "true")],
                ..PLAIN.list
            },
            paging: Some(Paging::Offset {
                limit: "pagelength",
            }),
            name_key: "prefix",
            id_key: "",
            links: LinkSpec {
                id_names: BY_SITE_ID,
                ..PLAIN.links
            },

            // A shared block is listed once per segment it is shared into.
            strip: &["segmentId", "parent"],
            keep: Some(SUBNET_KEYS),
            identity: Identity {
                same_name_twice: true,
                ..PLAIN.identity
            },
            names: &[("site", "sites")],
            sends: Some(SUBNET_KEYS),
            request: RequestSpec {
                wrap: true,
                update_at: At::Body(&[]),
                delete_at: At::Body(&[("subnetPrefixList", Part::NameList)]),
                create_reply: Reply::Ignored,
                update_reply: Reply::Ignored,
                ..PLAIN.request
            },
            create_path: IOT_SUBNETS,
            update_path: IOT_SUBNETS,
            delete_path: IOT_SUBNETS,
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
            identity: Identity {
                id_shape: IdShape::Token,
                ..READ_ONLY.identity
            },
            keep: Some(&["filterName"]),
            list: ListSpec {
                lookup: true,
                ..READ_ONLY.list
            },
            allow: Verbs {
                reason: "saved filters are read only to name the ones an attribute uses",
                ..READ_ONLY.allow
            },
            noun: "saved filter",
            ..READ_ONLY
        },
        TenantCollection {
            name: "custom-attributes",
            list_path: "/iot/pub/v1/customAttributes",
            list_key: "fields",
            list: ListSpec {
                query: &[("type", "user")],
                ..PLAIN.list
            },
            paging: Some(Paging::Single {
                size: None,
                count: None,
            }),
            name_key: "customAttributeName",
            id_key: "customAttributeId",
            identity: Identity {
                id_shape: IdShape::Token,
                ..PLAIN.identity
            },
            keep: Some(&["customAttributeName", "defaultValue", "ruleOrders"]),
            sends: Some(&["customAttributeName", "defaultValue", "ruleOrders"]),
            strip: &[
                "customAttributeId",
                "ruleOrders.filter",
                "ruleOrders.ruleId",
            ],
            refs: &[IdRef::id("ruleOrders", "filterId", "filters")],
            body: BodySpec {
                send_as: &[("ruleOrders", "valueFilterMapping")],
                ..PLAIN.body
            },
            notes: PlanNotes {
                whole_since: WHOLE_72,
                ..PLAIN.notes
            },
            create_path: IOT_ATTRIBUTE,
            update_path: IOT_ATTRIBUTE,
            delete_path: IOT_ATTRIBUTE,
            request: RequestSpec {
                update_at: At::Body(&[("customAttributeId", Part::Id)]),
                delete_at: At::IdInQuery("customAttributeId"),
                create_reply: Reply::Ignored,
                update_reply: Reply::Ignored,
                ..PLAIN.request
            },
            noun: "custom attribute",
            ..PLAIN
        },
    ],
};

const IOT_ATTRIBUTE: &str = "/iot/pub/v1/customAttribute";
