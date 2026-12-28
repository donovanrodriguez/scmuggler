use crate::scope::*;

const COMPLIANCE_DEFINITIONS: &str = "/posture/compliance-frameworks/v1/definitions";

const FRAMEWORK_KEYS: &[&str] = &[
    "name",
    "description",
    "source_url",
    "source",
    "category",
    "hierarchy_header",
    "hierarchy_data",
    "logo",
];

/// Custom compliance frameworks (`scm/config/posture-management/
/// compliance-framework/compliance-center.yaml`). The lab tenant answered
/// HTTP 403. Every request needs the `X-PANW-Region` header (spec), and an
/// update lands in an in-progress revision that someone releases later.
pub static COMPLIANCE: TenantApi = TenantApi {
    name: "compliance",
    title: "compliance frameworks",
    base_url: "https://api.strata.paloaltonetworks.com",
    prefix: "/posture/compliance-frameworks/v1",
    absent_when: OPTIONAL,
    unseen: false,
    asked_once: true,
    licensed_by: &[],
    refusal_hint: "",
    region_header: Some("X-PANW-Region"),
    session_path: None,
    paging: Paging::Single {
        size: None,
        count: None,
    },
    page_size: 200,
    effect: Effect::Candidate,
    collections: &[TenantCollection {
        name: "definitions",
        list_path: COMPLIANCE_DEFINITIONS,

        // `status` and `releasable` say whether a revision is released,
        // which scmuggler never does.
        strip: &["id", "status", "releasable", "created_at", "updated_at"],

        // `PCF` is a framework of Palo Alto Networks and `CCF` a custom one.
        locked: &[Lock::Other("category", &["CCF"]), Lock::Empty("category")],
        keep: Some(FRAMEWORK_KEYS),
        sends: Some(FRAMEWORK_KEYS),
        create_path: COMPLIANCE_DEFINITIONS,
        update_path: COMPLIANCE_DEFINITIONS,
        delete_path: COMPLIANCE_DEFINITIONS,
        request: RequestSpec {
            // The answers repeat the request and hold no id.
            create_reply: Reply::Ignored,
            update_reply: Reply::Ignored,
            ..UNDER_DATA.request
        },
        noun: "compliance framework",
        ..UNDER_DATA
    }],
};
