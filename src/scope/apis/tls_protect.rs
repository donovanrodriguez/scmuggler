use crate::scope::*;

/// The keys kept of a certificate issuing template.
const TLS_TEMPLATE_KEYS: &[&str] = &[
    "name",
    "description",
    "certificateAuthority",
    "csrUploadAllowed",
    "driverGeneratedCsr",
    "customExtendedKeyUsageOidValues",
    "extendedKeyUsageValues",
    "keyAlgorithmTypes",
    "keyGeneratedByVenafiAllowed",
    "keyReuse",
    "keyTypes",
    "keyUsageValues",
    "priority",
    "product",
    "recommendedSettings",
    "sanDnsNameRegexes",
    "sanIpAddressRegexes",
    "sanRegexes",
    "sanRfc822NameRegexes",
    "sanUniformResourceIdentifierRegexes",
    "sanUpnRegexes",
    "subjectCNRegexes",
    "subjectCValues",
    "subjectLRegexes",
    "subjectORegexes",
    "subjectOURegexes",
    "subjectSTRegexes",
    "shareWithAll",
    "everyoneIsConsumer",
    "systemGenerated",
];

/// The keys kept of an approval rule.
const TLS_APPROVAL_KEYS: &[&str] = &[
    "name",
    "type",
    "priority",
    "atLeast",
    "autoApproveOnRenew",
    "autoRejectionThreshold",
];

const TLS_TAGS: &str = "/ngts/v1/tags";
const TLS_POLICIES: &str = "/ngts/v1/distributedissuers/policies";

/// The keys of an issuer policy. The workspaces and tenants it is shared
/// with, and the configurations that use it, are ids of the source tenant.
const TLS_POLICY_KEYS: &[&str] = &[
    "name",
    "extendedKeyUsages",
    "keyAlgorithm",
    "keyUsages",
    "sans",
    "subject",
    "validityPeriod",
    "shareWithAll",
];

fn tag_value_request(v: &mut Value) {
    if let Some(fields) = v.as_object_mut() {
        if let Some(value) = fields.remove("value") {
            fields.insert("values".to_string(), Value::Array(vec![value]));
        }
    }
}

const TLS_UNBUILT: &str = "it names a certificate authority account, people, or workspaces by ids \
                           of the tenant it was read from, which no listing gives a name for";

/// TLS Protect Cloud (`scm/config/ngts/tlsprotect-cloud.yaml`). The lab
/// tenant answered HTTP 503 with a body that is no JSON. The listings read
/// are config that holds no secret, each with an allowlist that leaves out
/// the ids of accounts, workspaces, applications, and people; nothing is
/// written. Credentials, service accounts, sub CA providers (an HSM pin),
/// and the issuer configurations that name them are not read.
pub static TLS_PROTECT: TenantApi = TenantApi {
    name: "tls-protect",
    title: "TLS Protect Cloud",
    base_url: "https://api.strata.paloaltonetworks.com",
    prefix: "/ngts",
    absent_when: OPTIONAL,
    unseen: true,
    asked_once: true,
    licensed_by: &[],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::Single {
        size: None,
        count: None,
    },
    page_size: 200,
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "tags",
            list_path: "/ngts/v1/tags",
            list_key: "tags",
            paging: Some(Paging::Single {
                size: None,
                count: Some("count"),
            }),
            strip: &["id", "companyId"],
            locked: &[Lock::Flag("isReserved")],
            keep: Some(&["name", "key", "isReserved"]),
            sends: Some(&["name"]),
            create_path: TLS_TAGS,
            delete_path: TLS_TAGS,
            request: RequestSpec {
                delete_at: At::NameInPath,
                create_reply: Reply::Ignored,
                ..UNDER_DATA.request
            },
            allow: Verbs {
                changes: false,
                reason: "a tag is only its name",
                ..UNDER_DATA.allow
            },
            noun: "tag",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "issuer-policies",
            list_path: "/ngts/v1/distributedissuers/policies",
            list_key: "policies",
            strip: &["id", "companyId", "creationDate", "modificationDate"],
            keep: Some(TLS_POLICY_KEYS),
            sends: Some(TLS_POLICY_KEYS),
            request: RequestSpec {
                update_verb: Verb::Patch,
                create_reply: Reply::Ignored,
                update_reply: Reply::Ignored,
                ..UNDER_DATA.request
            },
            create_path: TLS_POLICIES,
            update_path: TLS_POLICIES,
            delete_path: TLS_POLICIES,
            noun: "issuer policy",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "tag-values",
            list_path: "/ngts/v1/tags/values",
            list_key: "values",
            paging: Some(Paging::Single {
                size: None,
                count: Some("count"),
            }),
            name_key: "value",

            // Two tags may have a value of one name.
            key_also: &["tag"],
            strip: &["id", "companyId"],
            keep: Some(&["value", "tag"]),
            links: LinkSpec {
                id_names: &[IdName {
                    key: "tagId",
                    into: "tag",
                    from: "tags",
                }],
                ..UNDER_DATA.links
            },
            names: &[("tag", "tags")],
            sends: Some(&["value", "tag"]),
            request: RequestSpec {
                to_request: Some(tag_value_request),
                path_name: Some("tag"),
                create_reply: Reply::Ignored,
                ..UNDER_DATA.request
            },
            notes: PlanNotes {
                whole_since: WHOLE_72,
                ..UNDER_DATA.notes
            },
            create_path: "/ngts/v1/tags/{named}/values",
            allow: Verbs {
                changes: false,
                deletes: false,
                reason: "a value of a tag is only its text, and scmuggler does not take one away \
                     from the certificates that hold it",
                ..UNDER_DATA.allow
            },
            noun: "tag value",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "issuing-templates",
            list_path: "/ngts/v1/certificateissuingtemplates",
            list_key: "certificateIssuingTemplates",
            strip: &["id", "companyId", "creationDate", "modificationDate"],

            // Without the ids of accounts, drivers, key pairs, locations,
            // workspaces, applications, teams, and users, and without the
            // state the server reports (`status`, `reason`, `trackingData`).
            keep: Some(TLS_TEMPLATE_KEYS),
            allow: Verbs {
                reason: TLS_UNBUILT,
                creates: false,
                changes: false,
                deletes: false,
            },
            noun: "certificate issuing template",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "request-approval-rules",
            list_path: "/ngts/v1/certificaterequests/approvalrules",
            list_key: "approvalRules",
            strip: &["id", "creationDate", "modificationDate"],

            // The approvers, the final approver, the conditions, and the
            // exceptions of a rule are ids of people, teams, applications,
            // accounts, and workspaces, and are left out.
            keep: Some(TLS_APPROVAL_KEYS),
            allow: Verbs {
                reason: TLS_UNBUILT,
                creates: false,
                changes: false,
                deletes: false,
            },
            noun: "certificate request approval rule",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "revocation-approval-rules",
            list_path: "/ngts/v1/certificates/revocations/approvalrules",
            list_key: "approvalRules",
            strip: &["id", "creationDate", "modificationDate"],
            keep: Some(TLS_APPROVAL_KEYS),
            allow: Verbs {
                reason: TLS_UNBUILT,
                creates: false,
                changes: false,
                deletes: false,
            },
            noun: "certificate revocation approval rule",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "auto-renewal",
            list_path: "/ngts/v1/autorenewal/tenantconfiguration",
            paging: Some(Paging::Object),
            strip: &["id"],
            keep: Some(&[
                "name",
                "defaultIssuingTemplateId",
                "renewalActions",
                "renewalWindow",
            ]),
            refs: &[IdRef::id(
                "",
                "defaultIssuingTemplateId",
                "issuing-templates",
            )],
            sends: Some(&[
                "defaultIssuingTemplateId",
                "renewalActions",
                "renewalWindow",
            ]),
            update_path: "/ngts/v1/autorenewal/tenantconfiguration",
            request: RequestSpec {
                // The request names the configuration by its id.
                update_at: At::Body(&[("id", Part::Id)]),
                update_verb: Verb::Put,
                update_reply: Reply::Ignored,
                ..UNDER_DATA.request
            },
            allow: Verbs {
                creates: false,
                deletes: false,
                reason: "the product keeps one, which is only changed",
                ..UNDER_DATA.allow
            },
            noun: "auto-renewal configuration",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "expiration-notifications",
            list_path: "/ngts/v1/expirationnotifications/tenantconfiguration",
            paging: Some(Paging::Object),

            // `additionalRecipients` are ids of users and teams.
            keep: Some(&[
                "name",
                "channels",
                "enabled",
                "fallbackToPKIAdmin",
                "includeCertificateDetails",
                "personas",
            ]),
            sends: Some(&[
                "channels",
                "enabled",
                "fallbackToPKIAdmin",
                "includeCertificateDetails",
                "personas",
            ]),
            update_path: "/ngts/v1/expirationnotifications/tenantconfiguration",
            request: RequestSpec {
                update_at: At::Path,
                update_verb: Verb::Put,
                update_reply: Reply::Ignored,
                ..UNDER_DATA.request
            },
            body: BodySpec {
                // The request replaces the object.
                carried: &["additionalRecipients"],
                ..UNDER_DATA.body
            },
            allow: Verbs {
                creates: false,
                deletes: false,
                reason: "the product keeps one, which is only changed",
                ..UNDER_DATA.allow
            },
            noun: "expiration notification configuration",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "updates-config",
            list_path: "/ngts/v1/updatesconfig",
            paging: Some(Paging::Object),
            keep: Some(&["name", "updateConfigSchedulerPattern"]),
            sends: Some(&["updateConfigSchedulerPattern"]),
            update_path: "/ngts/v1/updatesconfig",
            request: RequestSpec {
                update_at: At::Path,
                update_verb: Verb::Patch,
                update_reply: Reply::Ignored,
                ..UNDER_DATA.request
            },
            allow: Verbs {
                creates: false,
                deletes: false,
                reason: "the product keeps one, which is only changed",
                ..UNDER_DATA.allow
            },
            noun: "update schedule",
            ..UNDER_DATA
        },
    ],
};
