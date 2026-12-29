use crate::scope::*;

const ZTNA_GROUPS: &str = "/sse/connector/v2.0/api/connector-groups";
const ZTNA_APPS: &str = "/sse/connector/v2.0/api/applications";
const ZTNA_SUBNETS: &str = "/sse/connector/v2.0/api/subnets";
const ZTNA_WILDCARDS: &str = "/sse/connector/v2.0/api/wildcards";

/// What the collections of the ZTNA Connector API share: an id under
/// `oid`, and writes whose answers hold nothing.
const ZTNA_OBJECT: TenantCollection = TenantCollection {
    id_key: "oid",
    request: RequestSpec {
        create_reply: Reply::Ignored,
        update_reply: Reply::Ignored,
        ..UNDER_DATA.request
    },
    ..UNDER_DATA
};

/// An application, a subnet, and a wildcard name their connector groups
/// by id, several of them in one string with commas between.
const ZTNA_BY_GROUP: &[IdRef] = &[IdRef {
    path: "",
    to: "connector-groups",
    name_key: "group",
    id_key: "group",
    revision_key: None,
    form: RefForm::IdsWithCommas,
    or: &[],
}];

const ZTNA_GROUP_KEYS: &[&str] = &[
    "name",
    "description",
    "is_autoscale",
    "preserve_user_id",
    "is_ngfw",
    "pba_project_name",
];

const ZTNA_APP_KEYS: &[&str] = &[
    "name",
    "description",
    "group",
    "spec",
    "app_enabled",
    "icmp_allowed",
    "use_dc_ip",
];

const ZTNA_SUBNET_KEYS: &[&str] = &[
    "name",
    "description",
    "group",
    "ip_subnets",
    "app_enabled",
    "icmp_allowed",
];

const ZTNA_WILDCARD_KEYS: &[&str] = &[
    "name",
    "description",
    "group",
    "fqdn",
    "tcp_port",
    "udp_port",
    "probe_type",
    "probe_port",
    "app_enabled",
    "icmp_allowed",
    "enable_policy",
    "use_dc_ip",
];

/// The update request of a wildcard marks `fqdn` read-only.
const ZTNA_WILDCARD_CHANGES: &[&str] = &[
    "name",
    "description",
    "group",
    "tcp_port",
    "udp_port",
    "probe_type",
    "probe_port",
    "app_enabled",
    "icmp_allowed",
    "enable_policy",
    "use_dc_ip",
];

/// The ZTNA Connector (`access/ztna/latest_ztna_connector-v1.1.yaml`). The
/// lab tenant answered HTTP 424 without the `x-panw-region` header, which
/// the docs say this API requires, and HTTP 424 with it ("tenant not
/// found"), so nothing here was seen.
/// A connector is a deployed virtual machine and is exported and compared
/// only; its tokens and addresses are left out.
const ZTNA_CONNECTORS: &str = "/sse/connector/v2.0/api/connectors";

pub static ZTNA: TenantApi = TenantApi {
    name: "ztna-connector",
    title: "ZTNA Connector",
    base_url: "https://api.sase.paloaltonetworks.com",
    prefix: "/sse/connector/v2.0/api",
    absent_when: OPTIONAL,
    unseen: true,
    asked_once: true,
    licensed_by: &[],
    refusal_hint: "",
    region_header: Some("x-panw-region"),
    session_path: None,
    paging: Paging::Offset { limit: "limit" },
    // The spec gives `limit` neither a default nor a maximum.
    page_size: 100,
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "connector-groups",
            list_path: ZTNA_GROUPS,
            strip: &["oid", "token_active", "token_secret"],
            keep: Some(ZTNA_GROUP_KEYS),
            sends: Some(ZTNA_GROUP_KEYS),
            body: BodySpec {
                // The update request marks every other key read-only.
                update_sends: Some(&["description", "pba_project_name"]),
                ..ZTNA_OBJECT.body
            },
            create_path: ZTNA_GROUPS,
            update_path: ZTNA_GROUPS,
            allow: Verbs {
                deletes: false,
                reason: "a connector group holds deployed connectors, which a snapshot does not \
                     know of",
                ..ZTNA_OBJECT.allow
            },
            noun: "connector group",
            ..ZTNA_OBJECT
        },
        TenantCollection {
            name: "connectors",
            list_path: ZTNA_CONNECTORS,
            strip: &["oid", "token_active", "token_secret"],
            keep: Some(&["name", "description", "group"]),
            refs: &[IdRef::id("", "group", "connector-groups")],
            sends: Some(&["name", "description", "group"]),
            body: BodySpec {
                // The update request marks the name and the group read-only.
                update_sends: Some(&["description"]),
                ..ZTNA_OBJECT.body
            },
            create_path: ZTNA_CONNECTORS,
            update_path: ZTNA_CONNECTORS,
            allow: Verbs {
                deletes: false,
                reason: "a connector is a deployed virtual machine, which has to be removed first",
                ..ZTNA_OBJECT.allow
            },
            notes: PlanNotes {
                side_effect: "makes a connector whose virtual machine has to be deployed with the \
                          new token the product shows for it",
                ..ZTNA_OBJECT.notes
            },
            noun: "connector",
            ..ZTNA_OBJECT
        },
        TenantCollection {
            name: "applications",
            list_path: ZTNA_APPS,
            strip: &["oid", "anycast_ip"],
            keep: Some(ZTNA_APP_KEYS),
            refs: ZTNA_BY_GROUP,
            notes: PlanNotes {
                opens: "what the connectors of its groups make reachable",
                many_deletes: "the admin guide of the ZTNA Connector says to space each delete at \
                           least 30 seconds apart and that deletes without that spacing may \
                           behave unexpectedly; scmuggler sends them one right after the \
                           other, so apply them in separate runs or delete by hand",
                ..ZTNA_OBJECT.notes
            },
            sends: Some(ZTNA_APP_KEYS),
            body: BodySpec {
                // The update request marks the `fqdn` of a `spec` entry
                // read-only (`fqdn_rule-existing`), as it does a wildcard's.
                update_fixed: &["spec.fqdn"],
                ..ZTNA_OBJECT.body
            },
            create_path: ZTNA_APPS,
            update_path: ZTNA_APPS,
            delete_path: ZTNA_APPS,
            noun: "application",
            ..ZTNA_OBJECT
        },
        TenantCollection {
            name: "subnets",
            list_path: ZTNA_SUBNETS,
            strip: &["oid"],
            keep: Some(ZTNA_SUBNET_KEYS),
            refs: ZTNA_BY_GROUP,
            notes: PlanNotes {
                opens: "what the connectors of its groups make reachable",
                ..ZTNA_OBJECT.notes
            },
            sends: Some(ZTNA_SUBNET_KEYS),
            create_path: ZTNA_SUBNETS,
            update_path: ZTNA_SUBNETS,
            delete_path: ZTNA_SUBNETS,
            noun: "subnet",
            ..ZTNA_OBJECT
        },
        TenantCollection {
            name: "wildcards",
            list_path: ZTNA_WILDCARDS,
            id_key: "id",

            // `applications` lists what the wildcard discovered.
            strip: &["id", "applications"],
            keep: Some(ZTNA_WILDCARD_KEYS),
            refs: ZTNA_BY_GROUP,
            notes: PlanNotes {
                opens: "what the connectors of its groups make reachable",
                side_effect: WILDCARD_COMMIT,
                delete_effect: WILDCARD_COMMIT,
                ..ZTNA_OBJECT.notes
            },
            sends: Some(ZTNA_WILDCARD_KEYS),
            body: BodySpec {
                update_sends: Some(ZTNA_WILDCARD_CHANGES),
                ..ZTNA_OBJECT.body
            },
            create_path: ZTNA_WILDCARDS,
            update_path: ZTNA_WILDCARDS,
            delete_path: ZTNA_WILDCARDS,
            noun: "wildcard",
            ..ZTNA_OBJECT
        },
    ],
};

/// What the admin guide says a wildcard target sets off when it is added
/// or deleted.
const WILDCARD_COMMIT: &str = "can set off a commit on the Prisma Access side (mobile users or \
     remote networks) that adds or removes DNS proxy forwarding rules; the admin guide says so \
     for the UI, and the API is taken to do the same";
