use crate::scope::*;

const AIRS_TOPIC_REF: IdRef = IdRef {
    path: "policy.ai-security-profiles.model-configuration.model-protection.topic-list.topic",
    to: "topics",
    name_key: "topic_name",
    id_key: "topic_id",
    revision_key: Some("revision"),
    form: RefForm::Pair,
    or: &[],
};

/// AI Security (Prisma AIRS) management config: custom topics and the
/// security profiles that can name them. API keys are secrets and are
/// never read. Customer apps, DLP profiles, and deployment profiles are not
/// exported (see CLAUDE.md for the reasons).
pub static AIRS: TenantApi = TenantApi {
    name: "airs",
    title: "AI Security (Prisma AIRS)",
    base_url: "https://api.sase.paloaltonetworks.com",
    prefix: "/aisec",
    absent_when: OPTIONAL,
    unseen: false,
    asked_once: false,
    licensed_by: &["airs_api", "airs_gw"],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::OffsetWithTotalItems,
    page_size: 100,
    effect: Effect::AtOnce,
    collections: &[
        TenantCollection {
            name: "topics",
            list_path: "/aisec/v1/mgmt/topics",
            list_key: "custom_topics",
            name_key: "topic_name",
            id_key: "topic_id",
            identity: Identity {
                revision_key: Some("revision"),
                every_revision_listed: false,
                ..PLAIN.identity
            },
            strip: &[
                "topic_id",
                "revision",
                "last_modified_ts",
                "created_ts",
                "created_by",
                "updated_by",
                "csp_id",
                "tsg_id",
            ],
            refs: &[],
            keep: Some(&["topic_name", "active", "description", "examples"]),
            create_path: "/aisec/v1/mgmt/topic",
            update_path: "/aisec/v1/mgmt/topic/uuid",
            delete_path: "/aisec/v1/mgmt/topic",
            ..PLAIN
        },
        TenantCollection {
            name: "profiles",
            list_path: "/aisec/v1/mgmt/profiles",
            list_key: "ai_profiles",
            name_key: "profile_name",
            id_key: "profile_id",
            identity: Identity {
                revision_key: Some("revision"),
                every_revision_listed: true,
                ..PLAIN.identity
            },
            strip: &[
                "profile_id",
                "revision",
                "last_modified_ts",
                "created_by",
                "updated_by",
                "csp_id",
                "tsg_id",
            ],
            refs: &[AIRS_TOPIC_REF],
            keep: Some(&["profile_name", "active", "policy"]),
            content: Content {
                from_listing: Some(airs_profile_listed),
                ..PLAIN.content
            },
            notes: PlanNotes {
                whole_since: WHOLE_72,
                ..PLAIN.notes
            },
            request: RequestSpec {
                to_request: Some(airs_profile_request),
                ..PLAIN.request
            },
            links: LinkSpec {
                needs: &[(
                    "policy.ai-security-profiles.model-configuration.data-protection.\
                 data-leak-detection.member.text",
                    "dlp:data-profiles",
                )],
                ..PLAIN.links
            },
            create_path: "/aisec/v1/mgmt/profile",
            update_path: "/aisec/v1/mgmt/profile/uuid",
            delete_path: "/aisec/v1/mgmt/profile",
            ..PLAIN
        },
    ],
};

/// An AI Security profile names a DLP data profile by its name, and the
/// API fills in the rest (seen live), so a snapshot holds the names alone.
fn airs_profile_listed(v: &mut Value) {
    let member = [
        "ai-security-profiles",
        "model-configuration",
        "data-protection",
    ];
    if let Some(policy) = v.get_mut("policy") {
        let _ = each_mut(policy, &member, &mut |held| {
            let leak = held.get_mut("data-leak-detection");
            let members = leak.and_then(|l| l.get_mut("member"));
            if let Some(Value::Array(members)) = members {
                for member in members.iter_mut().filter_map(Value::as_object_mut) {
                    member.remove("id");
                    member.remove("version");
                }
            }
            Ok(())
        });
        if let Some(fields) = policy.as_object_mut() {
            fields.remove("dlp-data-profiles");
        }
    }
}

/// The request wants the list the API fills.
fn airs_profile_request(v: &mut Value) {
    if let Some(policy) = v.get_mut("policy").and_then(Value::as_object_mut) {
        policy.insert("dlp-data-profiles".to_string(), Value::Array(Vec::new()));
    }
}
