use crate::scope::*;

const LOG_SYSLOG: &str = "/logging-service/logforwarding/v1/syslog-profiles";
const LOG_HTTPS: &str = "/logging-service/logforwarding/v1/https-profiles";
const LOG_EMAIL: &str = "/logging-service/logforwarding/v1/email-profiles";

/// What the three kinds of log forwarding profile share.
const LOG_PROFILE: TenantCollection = TenantCollection {
    list_key: "profiles",
    name_key: "destination.displayName",
    id_key: "profileId",
    strip: &["profileId", "status"],
    keep: Some(&["destination", "logtypes"]),
    sends: Some(&["destination", "logtypes"]),
    request: RequestSpec {
        create_reply: Reply::Id,
        update_reply: Reply::Ignored,
        etag: Some("etag"),
        ..PLAIN.request
    },
    noun: "profile",
    ..PLAIN
};

/// Log forwarding of Strata Logging Service
/// (`cdl/logforwarding/{Syslog,HTTPS,Email}Profiles.yaml`). Each listing
/// answered `{profiles: []}` on the lab tenant (2026-12-14), where the spec
/// describes a bare array; both are read.
pub static LOG_FORWARDING: TenantApi = TenantApi {
    name: "log-forwarding",
    title: "Strata Logging Service log forwarding",
    base_url: "https://api.sase.paloaltonetworks.com",
    prefix: "/logging-service/logforwarding/v1",
    absent_when: OPTIONAL,
    unseen: false,
    asked_once: false,
    licensed_by: &["logging_service"],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::Single {
        size: Some("resultSize"),
        count: None,
    },
    // The spec's default for `resultSize`; its maximum is not documented.
    page_size: 100,
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "syslog-profiles",
            list_path: LOG_SYSLOG,
            secret: SecretSpec {
                paths: &["destination.profileToken"],
                ..LOG_PROFILE.secret
            },
            create_path: LOG_SYSLOG,
            update_path: LOG_SYSLOG,
            delete_path: LOG_SYSLOG,
            noun: "syslog profile",
            ..LOG_PROFILE
        },
        TenantCollection {
            name: "https-profiles",
            list_path: LOG_HTTPS,
            secret: SecretSpec {
                // A URI can carry user info or a token.
                paths: &[
                    "destination.uri",
                    "destination.profileToken",
                    "destination.clientAuth.password",
                    "destination.clientAuth.hecToken",
                    "destination.clientAuth.primaryKey",
                    "destination.clientAuth.serviceAccount",
                ],
                not_given: &["destination.uri"],
                ..LOG_PROFILE.secret
            },
            create_path: LOG_HTTPS,
            update_path: LOG_HTTPS,
            delete_path: LOG_HTTPS,
            noun: "HTTPS profile",
            ..LOG_PROFILE
        },
        TenantCollection {
            name: "email-profiles",
            list_path: LOG_EMAIL,
            create_path: LOG_EMAIL,
            update_path: LOG_EMAIL,
            delete_path: LOG_EMAIL,
            noun: "email profile",
            ..LOG_PROFILE
        },
    ],
};
