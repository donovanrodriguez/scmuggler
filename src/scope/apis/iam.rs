use crate::scope::*;

const CUSTOM_ROLES: &str = "/iam/v1/custom_roles";

/// Custom roles of Identity and Access Management (`scm/iam/CustomRoles.
/// yaml`); the lab tenant listed none (2026-12-14). Service accounts,
/// access policies, SSO users, and tenant service groups are not exported:
/// they issue credentials, grant access to people, or change the tenant.
pub static IAM: TenantApi = TenantApi {
    name: "iam",
    title: "Identity and Access Management",
    base_url: "https://api.sase.paloaltonetworks.com",
    prefix: "/iam/v1",
    absent_when: OPTIONAL,
    unseen: false,
    asked_once: false,
    licensed_by: &[],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::Single {
        size: None,
        count: Some("count"),
    },
    page_size: 200,
    effect: Effect::Access,
    collections: &[TenantCollection {
        name: "custom-roles",
        list_path: CUSTOM_ROLES,
        list_key: "items",
        id_key: "",
        strip: &["id", "tsg_id", "aggregated_permissions"],
        identity: Identity {
            tenant_key: Some("tsg_id"),
            ..PLAIN.identity
        },
        locked: &[Lock::Flag(INHERITED_FROM)],
        keep: Some(&[
            "name",
            "label",
            "description",
            "permission_sets",
            "permissions",
            INHERITED_FROM,
        ]),
        sends: Some(&[
            "name",
            "label",
            "description",
            "permission_sets",
            "permissions",
        ]),
        body: BodySpec {
            update_sends: Some(&["label", "description", "permission_sets", "permissions"]),
            ..PLAIN.body
        },
        notes: PlanNotes {
            grants: &[("permissions", "iam."), ("permission_sets.id", "iam")],
            ..PLAIN.notes
        },
        create_path: CUSTOM_ROLES,
        update_path: CUSTOM_ROLES,
        request: RequestSpec {
            update_at: At::NameInPath,
            delete_at: At::NameInPath,
            ..PLAIN.request
        },
        allow: Verbs {
            deletes: false,
            reason: "a role may be assigned to users and service accounts the snapshot does not \
                 know of",
            ..PLAIN.allow
        },
        noun: "custom role",
        ..PLAIN
    }],
};
