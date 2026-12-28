use crate::scope::*;

const POSTURE_CHECKS: &str = "/posture/checks/v1/all-checks";

const CHECK_KEYS: &[&str] = &[
    "name",
    "description",
    "rationale",
    "object_type",
    "sub_type",
    "severity",
    "management_type",
    "action",
    "data",
    "sub_feature",
];

/// Custom posture checks (`scm/config/posture-management/checks/
/// posture-checks.yaml`). The listing mixes predefined and custom checks
/// (100 on the lab tenant, 2026-12-14); a predefined one is never written.
pub static POSTURE: TenantApi = TenantApi {
    name: "posture",
    title: "posture checks",
    base_url: "https://api.strata.paloaltonetworks.com",
    prefix: "/posture/checks/v1",
    absent_when: OPTIONAL,
    unseen: false,
    asked_once: false,
    licensed_by: &[],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::OffsetWithTotal,
    // The spec's maximum `limit`.
    page_size: 200,
    effect: Effect::Unknown,
    collections: &[TenantCollection {
        name: "checks",
        list_path: POSTURE_CHECKS,
        list_key: "data",
        identity: Identity {
            id_shape: IdShape::Token,
            same_name_twice: true,
            ..PLAIN.identity
        },
        strip: &["id", "created_at", "updated_at"],

        // The live listing repeats a name for each platform (live,
        // 2026-12-15); both keys are in the create request.
        key_also: &["management_type", "object_type"],
        detail: DetailSpec {
            // The listing leaves `data` and `sub_type` out of a check (live,
            // 2026-12-15); the answer by id has them.
            keys: &["data", "sub_type"],
            unlocked: true,
            ..PLAIN.detail
        },
        locked: &[Lock::Other("type", &["custom"]), Lock::Empty("type")],
        keep: Some(&[
            "name",
            "description",
            "rationale",
            "object_type",
            "sub_type",
            "severity",
            "management_type",
            "action",
            "data",
            "sub_feature",
            "type",
        ]),
        sends: Some(CHECK_KEYS),
        create_path: POSTURE_CHECKS,
        update_path: POSTURE_CHECKS,
        delete_path: POSTURE_CHECKS,
        noun: "posture check",
        ..PLAIN
    }],
};
