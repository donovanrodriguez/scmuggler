use crate::scope::*;

const ADNS_EDLS: &str = "/adns-resolver/v1/edls";
const ADNS_INTERNAL: &str = "/adns-resolver/v1/internal-domains";
const ADNS_MISCONFIGURED: &str = "/adns-resolver/v1/misconfigured-domains";
const ADNS_PROFILES: &str = "/adns-resolver/v1/profiles";
const ADNS_SOURCES: &str = "/adns-resolver/v1/connection-sources";

const ADNS_ONE_PAGE: Option<Paging> = Some(Paging::Single {
    size: None,
    count: None,
});

const ADNS_EDL_KEYS: &[&str] = &[
    "name",
    "url",
    "user",
    "poll_duration",
    "is_expansion_enabled",
    "ca_cert_id",
];

const ADNS_PROFILE_KEYS: &[&str] = &[
    "name",
    "description",
    "category_overrides",
    "custom_fqdn_overrides",
    "edl_overrides",
    "safesearch_enabled",
    "youtube_restricted_mode",
];

/// An override of a DNS profile names its list by id and, in a listing,
/// by name too; the request schema has only the id.
const fn adns_override(path: &'static str, to: &'static str) -> IdRef {
    IdRef {
        path,
        to,
        name_key: "name",
        id_key: "id",
        revision_key: None,
        form: RefForm::SendId,
        or: &[],
    }
}

/// The Advanced DNS Security resolver (`scm/config/adnsr/adnsr-apis.yaml`).
/// The lab tenant answered its listings on 2026-12-15 (read-only); see
/// "Live check of the ADNS resolver and the compliance frameworks" in
/// CLAUDE.md. Every write is from the spec alone.
pub static ADNS: TenantApi = TenantApi {
    name: "adns",
    title: "Advanced DNS Security resolver",
    base_url: "https://api.strata.paloaltonetworks.com",
    prefix: "/adns-resolver/v1",
    absent_when: OPTIONAL,
    unseen: false,
    asked_once: true,
    licensed_by: &["adnsr"],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::Offset { limit: "limit" },
    // The spec's default `limit`; its maximum is 1,000.
    page_size: 200,
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "ca-certs",
            notes: PlanNotes {
                whole_since: WHOLE_71,
                ..UNDER_DATA.notes
            },
            list_path: "/adns-resolver/v1/ca-certs",
            paging: ADNS_ONE_PAGE,
            strip: &["id", "download_path"],
            keep: Some(&["name", "certificate"]),
            sends: Some(&["name", "certificate"]),
            detail: DetailSpec {
                download: Some(("download", "certificate")),
                ..UNDER_DATA.detail
            },
            request: RequestSpec {
                upload: Some(Upload {
                    json: None,
                    file: "cert",
                    file_name: "ca.pem",
                    kind: "application/x-pem-file",
                    named_by: None,
                    from: "certificate",
                    training: None,
                }),
                create_reply: Reply::Under("item"),
                ..UNDER_DATA.request
            },
            create_path: "/adns-resolver/v1/ca-certs:upload",
            delete_path: "/adns-resolver/v1/ca-certs",
            allow: Verbs {
                changes: false,
                reason: "the API has no request that replaces a CA certificate",
                ..UNDER_DATA.allow
            },
            noun: "CA certificate",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "edls",
            list_path: ADNS_EDLS,
            paging: ADNS_ONE_PAGE,
            strip: &["id"],
            keep: Some(&[
                "name",
                "url",
                "user",
                "password",
                "poll_duration",
                "is_expansion_enabled",
                "ca_cert_id",
            ]),
            secret: SecretSpec {
                // A listing never holds the password, only `has_password`.
                paths: &["password"],
                flags: &[("has_password", "password")],
                urls: &["url"],
                ..UNDER_DATA.secret
            },
            refs: &[IdRef::id("", "ca_cert_id", "ca-certs")],
            sends: Some(ADNS_EDL_KEYS),
            create_path: ADNS_EDLS,
            update_path: ADNS_EDLS,
            delete_path: ADNS_EDLS,
            request: RequestSpec {
                create_reply: Reply::Under("item"),
                update_reply: Reply::Under("item"),
                ..UNDER_DATA.request
            },
            noun: "external dynamic list",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "custom-fqdns",
            notes: PlanNotes {
                whole_since: WHOLE_71,
                ..UNDER_DATA.notes
            },
            list_path: "/adns-resolver/v1/custom-fqdns",

            // The answer by id holds the FQDNs as a page (`{data, limit,
            // offset, total}`) under `item`, and the client reads every
            // page. The total stays next to the FQDNs, so a list that
            // could not be read to its end shows as such.
            strip: &["id", "fqdns.limit", "fqdns.offset"],
            keep: Some(&["name", "description", "fqdns"]),
            detail: DetailSpec {
                keys: &["fqdns"],
                under: Some("item"),

                // `fqdn-limit` (default 100, maximum 1,000) and `fqdn-offset`
                // of the spec.
                pages: Some(DetailPages {
                    key: "fqdns",
                    items: "data",
                    total: "total",
                    limit: ("fqdn-limit", 1000),
                    offset: "fqdn-offset",
                }),
                ..UNDER_DATA.detail
            },
            sends: Some(&["name", "description", "fqdns"]),
            request: RequestSpec {
                upload: Some(Upload {
                    json: None,
                    file: "fqdns",
                    file_name: "fqdns.txt",
                    kind: "text/plain",
                    named_by: None,
                    from: "fqdns.data.fqdn",
                    training: None,
                }),
                create_reply: Reply::Under("data"),
                update_reply: Reply::Ignored,
                ..UNDER_DATA.request
            },
            create_path: "/adns-resolver/v1/custom-fqdns",
            update_path: "/adns-resolver/v1/custom-fqdns",
            delete_path: "/adns-resolver/v1/custom-fqdns",
            noun: "custom FQDN list",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "internal-domains",
            list_path: ADNS_INTERNAL,
            name_key: "domain",
            strip: &["id"],
            keep: Some(&["domain", "description"]),
            sends: Some(&["domain", "description"]),
            create_path: ADNS_INTERNAL,
            update_path: ADNS_INTERNAL,
            delete_path: ADNS_INTERNAL,
            request: RequestSpec {
                create_reply: Reply::Under("item"),
                update_reply: Reply::Under("item"),
                ..UNDER_DATA.request
            },
            noun: "internal domain",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "misconfigured-domains",
            list_path: ADNS_MISCONFIGURED,
            name_key: "domain",
            strip: &["id"],
            keep: Some(&["domain", "description"]),
            sends: Some(&["domain", "description"]),
            create_path: ADNS_MISCONFIGURED,
            update_path: ADNS_MISCONFIGURED,
            delete_path: ADNS_MISCONFIGURED,
            request: RequestSpec {
                create_reply: Reply::Under("item"),
                update_reply: Reply::Under("item"),
                ..UNDER_DATA.request
            },
            noun: "misconfigured domain",
            ..UNDER_DATA
        },
        // Read only for the ids and names of the DNS categories, which a
        // profile's category overrides name by id (seen live on
        // 2026-12-29: `{data: [{id, name, group_name, ...}]}`, 74 of
        // them); see `TenantCollection::lookup`.
        TenantCollection {
            name: "categories",
            list_path: "/adns-resolver/v1/profiles/categories",
            paging: ADNS_ONE_PAGE,
            keep: Some(&["name"]),
            list: ListSpec {
                lookup: true,
                ..UNDER_DATA.list
            },
            allow: Verbs {
                creates: false,
                changes: false,
                deletes: false,
                reason: "the DNS categories are read only to name the ones a profile overrides",
            },
            noun: "DNS category",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "profiles",
            list_path: ADNS_PROFILES,
            strip: &["id"],
            locked: &[Lock::Flag("read_only")],
            keep: Some(&[
                "name",
                "description",
                "category_overrides",
                "custom_fqdn_overrides",
                "edl_overrides",
                "safesearch_enabled",
                "youtube_restricted_mode",
                "read_only",
            ]),
            refs: &[
                adns_override("edl_overrides", "edls"),
                adns_override("custom_fqdn_overrides", "custom-fqdns"),
                // No tenant showed that the ids of the category catalog
                // are the same in every tenant, so a category travels by
                // its name.
                IdRef::id("category_overrides", "category_id", "categories"),
            ],
            links: LinkSpec {
                // The spec does not say what a custom sinkhole id names.
                id_keys: &["custom_sinkhole_id"],
                ..UNDER_DATA.links
            },
            sends: Some(ADNS_PROFILE_KEYS),
            create_path: ADNS_PROFILES,
            update_path: ADNS_PROFILES,
            delete_path: ADNS_PROFILES,
            request: RequestSpec {
                create_reply: Reply::Under("item"),
                update_reply: Reply::Under("item"),
                ..UNDER_DATA.request
            },
            noun: "DNS profile",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "connection-sources",
            list_path: ADNS_SOURCES,
            strip: &["id"],

            // `type` is set by the server. The one source the lab tenant
            // has is `Predefined` and names the read-only profile; the spec
            // gives no other value, so every type but `Custom` locks, and
            // whether a source someone made is listed as `Custom` was not
            // seen.
            keep: Some(&["name", "description", "is_dynamic_ip", "profile_id", "type"]),
            locked: &[Lock::Other("type", &["Custom"]), Lock::Empty("type")],
            refs: &[IdRef::id("", "profile_id", "profiles")],
            sends: Some(&["name", "description", "is_dynamic_ip", "profile_id"]),
            body: BodySpec {
                update_sends: Some(&["name", "description", "profile_id"]),
                ..UNDER_DATA.body
            },
            create_path: ADNS_SOURCES,
            update_path: ADNS_SOURCES,
            delete_path: ADNS_SOURCES,
            request: RequestSpec {
                create_reply: Reply::Under("item"),
                update_reply: Reply::Under("item"),
                ..UNDER_DATA.request
            },
            noun: "connection source",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "connection-source-subnets",
            list_path: ADNS_SUBNETS,
            name_key: "cidr",
            key_also: &["connection_source_id"],
            keep: Some(&["cidr", "name", "connection_source_id"]),
            sends: Some(&["cidr", "name"]),
            within: Some(Within {
                parent: "connection-sources",
                key: "connection_source_id",
            }),
            names: &[("connection_source_id", "connection-sources")],
            create_path: ADNS_SUBNETS,
            delete_path: ADNS_SUBNETS,
            request: RequestSpec {
                create_reply: Reply::Under("item"),
                ..UNDER_DATA.request
            },
            allow: Verbs {
                changes: false,
                reason: "a subnet is only its address range and a name",
                ..UNDER_DATA.allow
            },
            notes: PlanNotes {
                side_effect:
                    "adds a subnet that is used only after someone opened its verification \
                          address from that network (the resolver shows it), and a subnet larger \
                          than /28 needs a verified one first",
                ..UNDER_DATA.notes
            },
            noun: "connection source subnet",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "security-policy-rules",
            list_path: "/adns-resolver/v1/security-policy/rules",
            id_key: "rule_id",
            strip: &["rule_id", "policy_id", "tsg_id"],
            keep: Some(&[
                "name",
                "description",
                "is_enabled",
                "priority",
                "profile_id",
                "rule",
            ]),
            refs: &[IdRef::id("", "profile_id", "profiles")],
            content: Content {
                // A listing gives a directory group as `{id, value}`, and a
                // request takes the value (`directory\group`).
                from_listing: Some(dns_rule_listed),
                ..UNDER_DATA.content
            },
            notes: PlanNotes {
                whole_since: WHOLE_72,
                ..UNDER_DATA.notes
            },
            sends: Some(&[
                "name",
                "description",
                "is_enabled",
                "priority",
                "profile_id",
                "rule",
            ]),
            plan: PlanSpec {
                ranked: Some("priority"),
                ..UNDER_DATA.plan
            },
            create_path: "/adns-resolver/v1/security-policy/rules",
            update_path: "/adns-resolver/v1/security-policy/rules",
            delete_path: "/adns-resolver/v1/security-policy/rules",
            request: RequestSpec {
                create_reply: Reply::Under("item"),
                update_reply: Reply::Under("item"),
                ..UNDER_DATA.request
            },
            noun: "DNS security policy rule",
            ..UNDER_DATA
        },
    ],
};

const ADNS_SUBNETS: &str = "/adns-resolver/v1/connection-sources/{parent}/subnets";

fn dns_rule_listed(v: &mut Value) {
    let _ = each_mut(v, &["rule", "conditions"], &mut |condition| {
        if let Some(Value::Array(values)) = condition.get_mut("values") {
            for value in values.iter_mut() {
                if let Some(text) = value.get_mut("value").map(Value::take) {
                    *value = text;
                }
            }
        }
        Ok(())
    });
}
