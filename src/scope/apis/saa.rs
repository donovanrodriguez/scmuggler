use crate::scope::*;

const SAA_PROFILES: &str = "/secure-agentless-access/v1/application-profiles";
const SAA_APPS: &str = "/secure-agentless-access/v1/applications";
const SAA_GROUPS: &str = "/secure-agentless-access/v1/application-groups";
const SAA_POLICIES: &str = "/secure-agentless-access/v1/application-policies";

const SAA_PROFILE_KEYS: &[&str] = &["name", "description", "rdp", "ssh", "vnc"];

const SAA_APP_KEYS: &[&str] = &[
    "name",
    "description",
    "type",
    "destinations",
    "rdp_settings",
    "ssh_settings",
    "vnc_settings",
    "webapp_settings",
];

const SAA_POLICY_KEYS: &[&str] = &[
    "name",
    "description",
    "enabled",
    "profile_id",
    "app_ids",
    "app_group_ids",
    "rules",
];

/// Secure Agentless Access (`scm/config/secure_agentless_access/
/// saa-apis.yaml`). The lab tenant answered in part on 2026-12-15: the
/// application profiles (one) and the application policies (none) were
/// listed, and `applications` and `application-groups` answered HTTP 404.
/// No item of the two that matter most was seen, and no write was sent, so
/// the API stays `unseen` and every write shape is from the spec. The spec
/// lists the `x-panw-region` header as optional here, and scmuggler does
/// not send it.
pub static SAA: TenantApi = TenantApi {
    name: "agentless-access",
    title: "Secure Agentless Access",
    base_url: "https://api.strata.paloaltonetworks.com",
    prefix: "/secure-agentless-access/v1",
    absent_when: OPTIONAL,
    unseen: true,
    asked_once: true,
    licensed_by: &[],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::Offset { limit: "limit" },
    // The spec's default `limit` is 20 and its maximum 1,000.
    page_size: 200,
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "application-profiles",
            list_path: SAA_PROFILES,
            id_key: "profile_id",
            strip: &["profile_id"],
            locked: &[Lock::Flag("is_read_only")],
            keep: Some(&["name", "description", "rdp", "ssh", "vnc", "is_read_only"]),
            sends: Some(SAA_PROFILE_KEYS),
            create_path: SAA_PROFILES,
            update_path: SAA_PROFILES,
            delete_path: SAA_PROFILES,
            noun: "application profile",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "applications",
            list_path: SAA_APPS,
            id_key: "app_id",

            // The groups say which applications they hold (`app_ids`).
            strip: &[
                "app_id",
                "destinations.id",
                "rdp_settings.has_credentials",
                "ssh_settings.has_credentials",
                "vnc_settings.has_credentials",
                "webapp_settings.access_domains.fqdn_id",
                "webapp_settings.access_domains.generated_cname",
            ],
            body: BodySpec {
                // A listing gives the subdomain of a web application as
                // `assigned_subdomain` (read-only) and a request takes
                // `subdomain`. They are taken to be one value; no tenant showed
                // it.
                send_as: &[(
                    "webapp_settings.access_domains.assigned_subdomain",
                    "subdomain",
                )],
                ..UNDER_DATA.body
            },
            links: LinkSpec {
                membership: Some(Membership {
                    by: "application-groups",
                    key: "app_ids",
                    note: "the update request holds no `app_group_ids`, which the request schema \
                       has, so the update may take the application out of its groups",
                }),
                ..UNDER_DATA.links
            },
            keep: Some(SAA_APP_KEYS),
            secret: SecretSpec {
                // A listing never holds these; `has_credentials` says which exist.
                paths: &[
                    "rdp_settings.credentials.password",
                    "ssh_settings.credentials.password",
                    "ssh_settings.passphrase",
                    "ssh_settings.private_key",
                    "vnc_settings.credentials.password",
                    "vnc_settings.sftp_password",
                    "vnc_settings.sftp_passphrase",
                    "vnc_settings.sftp_private_key",
                ],
                flags: &[
                    (
                        "rdp_settings.has_credentials.has_password",
                        "rdp_settings.credentials.password",
                    ),
                    (
                        "ssh_settings.has_credentials.has_password",
                        "ssh_settings.credentials.password",
                    ),
                    (
                        "ssh_settings.has_credentials.has_passphrase",
                        "ssh_settings.passphrase",
                    ),
                    (
                        "ssh_settings.has_credentials.has_private_key",
                        "ssh_settings.private_key",
                    ),
                    (
                        "vnc_settings.has_credentials.has_password",
                        "vnc_settings.credentials.password",
                    ),
                    (
                        "vnc_settings.has_credentials.has_sftp_password",
                        "vnc_settings.sftp_password",
                    ),
                    (
                        "vnc_settings.has_credentials.has_sftp_passphrase",
                        "vnc_settings.sftp_passphrase",
                    ),
                    (
                        "vnc_settings.has_credentials.has_sftp_private_key",
                        "vnc_settings.sftp_private_key",
                    ),
                ],

                // A flag this version does not know still marks a secret.
                flag_objects: &[
                    (
                        "rdp_settings.has_credentials",
                        "rdp_settings.credentials.password",
                    ),
                    (
                        "ssh_settings.has_credentials",
                        "ssh_settings.credentials.password",
                    ),
                    (
                        "vnc_settings.has_credentials",
                        "vnc_settings.credentials.password",
                    ),
                ],
                ..UNDER_DATA.secret
            },
            sends: Some(SAA_APP_KEYS),
            create_path: SAA_APPS,
            update_path: SAA_APPS,
            delete_path: SAA_APPS,
            noun: "application",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "application-groups",
            list_path: SAA_GROUPS,
            id_key: "group_id",
            strip: &["group_id", "apps"],
            keep: Some(&["name", "description", "app_ids"]),
            refs: &[IdRef::id("", "app_ids", "applications")],
            sends: Some(&["name", "description", "app_ids"]),
            create_path: SAA_GROUPS,
            update_path: SAA_GROUPS,
            delete_path: SAA_GROUPS,
            noun: "application group",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "application-policies",
            list_path: SAA_POLICIES,
            id_key: "policy_id",
            strip: &["policy_id"],
            keep: Some(SAA_POLICY_KEYS),
            refs: &[
                IdRef::id("", "profile_id", "application-profiles"),
                IdRef::id("", "app_ids", "applications"),
                IdRef::id("", "app_group_ids", "application-groups"),
            ],
            links: LinkSpec {
                // The users and groups of a rule come from the tenant's directory.
                id_keys: &["users", "user_groups"],
                ..UNDER_DATA.links
            },
            notes: PlanNotes {
                opens: "who can reach which application without an agent",
                ..UNDER_DATA.notes
            },
            sends: Some(SAA_POLICY_KEYS),
            create_path: SAA_POLICIES,
            update_path: SAA_POLICIES,
            delete_path: SAA_POLICIES,
            noun: "application policy",
            ..UNDER_DATA
        },
    ],
};
