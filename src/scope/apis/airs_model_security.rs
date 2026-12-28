use crate::scope::*;

fn is_tombstone(v: &Value) -> bool {
    v.get("is_tombstone") == Some(&Value::Bool(true))
}

fn is_archived_rule(v: &Value) -> bool {
    v.get("is_archived") == Some(&Value::Bool(true))
}

const AIMS_GROUPS: &str = "/aims/mgmt/v1/security-groups";
const AIMS_SUPPLY_CHAIN: &str = "/aims/mgmt/v1/supply-chain-security-groups";
const AIMS_CUSTOM_RULES: &str = "/aims/mgmt/v1/custom-rules";

const AIMS_RULE_KEYS: &[&str] = &[
    "name",
    "description",
    "artifact_type",
    "compatible_sources",
    "condition",
    "remediation_message",
    "rule_action",
    "violation_message",
];

/// AIRS model security management (`prisma-airs-model-security/management/
/// mgmt-plane.yml`). The lab tenant answered HTTP 403. The spec names no
/// authentication scheme; the bearer token of the other AIRS API is sent.
const AIMS_ASSIGNMENTS: &str = "/aims/mgmt/v1/custom-rules/{parent}/security-groups";

/// An assignment goes out as a batch of one.
fn assignment_request(v: &mut Value) {
    if let Some(fields) = v.as_object_mut() {
        let mut one = json::Map::new();
        for (from, to) in [("name", "security_group_uuid"), ("rule_state", "state")] {
            if let Some(value) = fields.remove(from) {
                one.insert(to.to_string(), value);
            }
        }
        let batch = Value::Array(vec![Value::Object(one)]);
        fields.insert("assignments".to_string(), batch);
    }
}

pub static AIRS_MODEL_SECURITY: TenantApi = TenantApi {
    name: "airs-model-security",
    title: "AIRS model security",
    base_url: "https://api.sase.paloaltonetworks.com",
    prefix: "/aims/mgmt",
    absent_when: OPTIONAL,
    unseen: true,
    asked_once: true,
    licensed_by: &[],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::Skip,
    // The spec's maximum `limit`.
    page_size: 100,
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "security-groups",
            list_path: AIMS_GROUPS,
            list_key: "security_groups",
            id_key: "uuid",
            strip: &["uuid", "tsg_id", "created_at", "updated_at"],
            list: ListSpec {
                archived: Some(is_tombstone),
                ..UNDER_DATA.list
            },
            keep: Some(&["name", "description", "source_type", "artifact_type"]),
            sends: Some(&["name", "description", "source_type"]),
            body: BodySpec {
                // The update request takes a name and a description alone.
                update_sends: Some(&["name", "description"]),
                ..UNDER_DATA.body
            },
            create_path: AIMS_GROUPS,
            update_path: AIMS_GROUPS,
            delete_path: AIMS_GROUPS,
            noun: "security group",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "supply-chain-security-groups",
            list_path: AIMS_SUPPLY_CHAIN,
            list_key: "supply_chain_security_groups",
            id_key: "uuid",

            // The member groups are only in the answer by id. Their rule
            // count, state, and version change on their own.
            strip: &[
                "uuid",
                "tsg_id",
                "version",
                "created_at",
                "updated_at",
                "model_security_groups.enabled_rule_count",
                "model_security_groups.state",
                "model_security_groups.version",
                "skill_security_groups.enabled_rule_count",
                "skill_security_groups.state",
                "skill_security_groups.version",
            ],
            list: ListSpec {
                archived: Some(is_tombstone),
                ..UNDER_DATA.list
            },
            keep: Some(&[
                "name",
                "description",
                "model_security_groups",
                "skill_security_groups",
            ]),
            detail: DetailSpec {
                keys: &["model_security_groups", "skill_security_groups"],
                ..UNDER_DATA.detail
            },
            refs: &[
                IdRef::id(
                    "model_security_groups",
                    "artifact_sg_uuid",
                    "security-groups",
                ),
                IdRef::id(
                    "skill_security_groups",
                    "artifact_sg_uuid",
                    "security-groups",
                ),
            ],
            sends: Some(&["name", "description"]),
            create_path: AIMS_SUPPLY_CHAIN,
            update_path: AIMS_SUPPLY_CHAIN,
            delete_path: AIMS_SUPPLY_CHAIN,
            request: RequestSpec {
                update_verb: Verb::Patch,
                ..UNDER_DATA.request
            },
            noun: "supply chain security group",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "custom-rules",
            list_path: AIMS_CUSTOM_RULES,
            list_key: "custom_rules",
            id_key: "uuid",
            strip: &["uuid", "tsg_id", "created_at", "updated_at"],
            list: ListSpec {
                archived: Some(is_archived_rule),
                ..UNDER_DATA.list
            },
            keep: Some(AIMS_RULE_KEYS),
            sends: Some(AIMS_RULE_KEYS),
            body: BodySpec {
                update_sends: Some(&[
                    "name",
                    "description",
                    "condition",
                    "remediation_message",
                    "rule_action",
                    "violation_message",
                ]),
                ..UNDER_DATA.body
            },
            create_path: AIMS_CUSTOM_RULES,
            update_path: AIMS_CUSTOM_RULES,
            allow: Verbs {
                deletes: false,
                reason: "the API archives a custom rule and has no delete request",
                ..UNDER_DATA.allow
            },
            noun: "custom rule",
            ..UNDER_DATA
        },
        // The security groups a custom rule is assigned to, with the state
        // the rule has in each.
        TenantCollection {
            name: "custom-rule-assignments",
            list_path: AIMS_ASSIGNMENTS,
            list_key: "security_groups",
            id_key: "uuid",
            key_also: &["custom_rule"],
            keep: Some(&["custom_rule", "name", "rule_state", "source_type"]),
            within: Some(Within {
                parent: "custom-rules",
                key: "custom_rule",
            }),
            names: &[("custom_rule", "custom-rules"), ("name", "security-groups")],
            refs: &[IdRef::id("", "name", "security-groups")],
            sends: Some(&["name", "rule_state"]),
            request: RequestSpec {
                to_request: Some(assignment_request),
                create_reply: Reply::Results,
                ..UNDER_DATA.request
            },
            create_path: AIMS_ASSIGNMENTS,
            delete_path: AIMS_ASSIGNMENTS,
            allow: Verbs {
                changes: false,
                reason: "the state of an assigned rule is the one of its rule instance",
                ..UNDER_DATA.allow
            },
            noun: "custom rule assignment",
            ..UNDER_DATA
        },
        // The rules of a security group, each with its state and field
        // values. A rule instance names a predefined rule or a custom rule,
        // and a snapshot holds the name of either; the instance is told
        // apart by its group and those two names.
        TenantCollection {
            name: "rule-instances",
            list_path: "/aims/mgmt/v1/security-groups/{parent}/rule-instances",
            list_key: "rule_instances",
            name_key: "security_group",
            id_key: "uuid",
            key_also: &["rule", "custom_rule"],
            keep: Some(&[
                "security_group",
                "rule",
                "custom_rule",
                "state",
                "field_values",
            ]),
            content: Content {
                flatten: &[("rule", "name"), ("custom_rule", "name")],
                ..UNDER_DATA.content
            },
            within: Some(Within {
                parent: "security-groups",
                key: "security_group",
            }),
            names: &[("security_group", "security-groups")],

            // The API makes an instance with its group, or with the
            // assignment of a custom rule, so it is only changed.
            sends: Some(&["state", "field_values"]),
            request: RequestSpec {
                parent_in_body: Some("security_group_uuid"),
                ..UNDER_DATA.request
            },
            update_path: "/aims/mgmt/v1/security-groups/{parent}/rule-instances",
            create_path: "/aims/mgmt/v1/security-groups/{parent}/rule-instances",
            plan: PlanSpec {
                server_made: true,
                ..UNDER_DATA.plan
            },
            allow: Verbs {
                deletes: false,
                reason: "a rule instance goes with its security group",
                ..UNDER_DATA.allow
            },
            noun: "rule instance",
            ..UNDER_DATA
        },
    ],
};
