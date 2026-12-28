use crate::scope::*;

fn is_archived_set(v: &Value) -> bool {
    v.get("archive") == Some(&Value::Bool(true))
}

const REDTEAM_SETS: &str = "/ai-red-teaming/mgmt-plane/v1/custom-attack/custom-prompt-set";
const REDTEAM_PROMPTS_LISTED: &str =
    "/ai-red-teaming/mgmt-plane/v1/custom-attack/custom-prompt-set/{parent}/list-custom-prompts";
const REDTEAM_PROMPTS: &str =
    "/ai-red-teaming/mgmt-plane/v1/custom-attack/custom-prompt-set/{parent}/custom-prompt";

/// AIRS red teaming management (`prisma-airs-redteam/management/
/// mp-openapi.yaml`). The lab tenant answered HTTP 403. A target holds
/// credentials and an adapter a script; a listing gives neither, so both
/// are exported as the listing shows them and never written.
/// What a red teaming target is made of; the rest of an answer is the
/// state of its scans.
const REDTEAM_TARGET: &[&str] = &[
    "name",
    "description",
    "target_type",
    "connection_type",
    "api_endpoint_type",
    "response_mode",
    "auth_type",
    "session_supported",
    "adapter_uuid",
    "connection_params",
    "auth_config",
    "network_broker_channel_uuid",
    "extra_info",
    "target_metadata",
    "target_background",
    "additional_context",
    "adapter_variable_overrides",
];

/// What a red teaming adapter is made of. An update replaces the object.
const REDTEAM_ADAPTER: &[&str] = &[
    "name",
    "description",
    "script_b64",
    "variables",
    "network_broker_channel_uuid",
];

fn adapter_request(v: &mut Value) {
    if let Some(fields) = v.as_object_mut() {
        fields.insert("prompt".to_string(), Value::from("Hello"));
    }
}

fn data_of(items: Vec<Value>) -> Value {
    let first = items.into_iter().next();
    first
        .and_then(|mut v| v.get_mut("data").map(Value::take))
        .unwrap_or(Value::Null)
}

fn fields_of(pairs: &[(&str, &str)]) -> Value {
    let pairs = pairs.iter();
    Value::Object(
        pairs
            .map(|(k, v)| (k.to_string(), Value::from(*v)))
            .collect(),
    )
}

/// `{data: [name]}` as one object per name.
fn property_names(items: Vec<Value>) -> Result<Vec<Value>, String> {
    let data = data_of(items);
    let names = data
        .as_array()
        .ok_or("the response holds no list of names")?;
    let names = names.iter().map(|name| match name.as_str() {
        Some(name) => Ok(fields_of(&[("name", name)])),
        None => Err("a name in the response is not a string".to_string()),
    });
    names.collect()
}

/// `{data: {name: [value]}}` as one object per value.
fn property_values(items: Vec<Value>) -> Result<Vec<Value>, String> {
    let data = data_of(items);
    let mut all = Vec::new();
    for (name, values) in data.as_object().ok_or("the response holds no values")? {
        for value in values.as_array().ok_or("the values are not a list")? {
            let value = value.as_str().ok_or("a value is not a string")?;
            all.push(fields_of(&[
                ("property_name", name),
                ("property_value", value),
            ]));
        }
    }
    Ok(all)
}

pub static AIRS_RED_TEAMING: TenantApi = TenantApi {
    name: "airs-red-teaming",
    title: "AIRS red teaming",
    base_url: "https://api.sase.paloaltonetworks.com",
    prefix: "/ai-red-teaming/mgmt-plane",
    absent_when: OPTIONAL,
    unseen: false,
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
            name: "adapters",
            list_path: "/ai-red-teaming/mgmt-plane/v1/adapters",
            id_key: "uuid",
            strip: &["uuid", "created_at", "updated_at", "variables.is_redacted"],

            // The script and the variables are in the answer by id. The
            // API masks the value of a secret variable (`type`); the script
            // is code that can embed a credential, and is a secret field
            // like the values.
            keep: Some(REDTEAM_ADAPTER),
            sends: Some(REDTEAM_ADAPTER),
            detail: DetailSpec {
                keys: &[
                    "description",
                    "script_b64",
                    "variables",
                    "network_broker_channel_uuid",
                ],
                ..UNDER_DATA.detail
            },
            links: LinkSpec {
                id_keys: &["network_broker_channel_uuid"],
                ..UNDER_DATA.links
            },
            notes: PlanNotes {
                whole_since: WHOLE_72,
                ..UNDER_DATA.notes
            },
            secret: SecretSpec {
                paths: &["script_b64", "variables.value"],
                ..UNDER_DATA.secret
            },
            request: RequestSpec {
                // The request wants a prompt to try the adapter with.
                to_request: Some(adapter_request),
                ..UNDER_DATA.request
            },
            create_path: "/ai-red-teaming/mgmt-plane/v1/adapters",
            update_path: "/ai-red-teaming/mgmt-plane/v1/adapters",
            delete_path: "/ai-red-teaming/mgmt-plane/v1/adapters",
            noun: "adapter",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "targets",
            list_path: "/ai-red-teaming/mgmt-plane/v1/target",
            id_key: "uuid",
            strip: &[
                "uuid",
                "tsg_id",
                "created_at",
                "updated_at",
                // The same request as a command line, with the masks in it.
                "connection_params.curl",
                "connection_params.audio_curl",
            ],
            keep: Some(REDTEAM_TARGET),
            sends: Some(REDTEAM_TARGET),
            detail: DetailSpec {
                keys: &[
                    "connection_params",
                    "auth_config",
                    "network_broker_channel_uuid",
                    "extra_info",
                    "target_metadata",
                    "target_background",
                    "additional_context",
                    "adapter_variable_overrides",
                ],
                ..UNDER_DATA.detail
            },
            secret: SecretSpec {
                // The API masks what it knows for a credential.
                paths: &[
                    "connection_params.request_headers",
                    "connection_params.request_json",
                    "connection_params.curl",
                    "connection_params.audio_curl",
                    "connection_params.target_connection_config",
                    "auth_config",
                    "adapter_variable_overrides.value",
                ],
                urls: &["connection_params.api_endpoint"],
                ..UNDER_DATA.secret
            },
            refs: &[IdRef::id("", "adapter_uuid", "adapters")],
            links: LinkSpec {
                id_keys: &["network_broker_channel_uuid"],
                ..UNDER_DATA.links
            },
            notes: PlanNotes {
                whole_since: WHOLE_72,
                side_effect:
                    "leaves a target that has to be validated in the product before a scan",
                ..UNDER_DATA.notes
            },
            request: RequestSpec {
                // Without a check that the target can be reached.
                write_query: &[("validate", "false")],
                ..UNDER_DATA.request
            },
            create_path: "/ai-red-teaming/mgmt-plane/v1/target",
            update_path: "/ai-red-teaming/mgmt-plane/v1/target",
            delete_path: "/ai-red-teaming/mgmt-plane/v1/target",
            noun: "target",
            ..UNDER_DATA
        },
        // The properties a prompt can have, and their values. The API has
        // no request that takes one away.
        TenantCollection {
            name: "property-names",
            list_path: "/ai-red-teaming/mgmt-plane/v1/custom-attack/property-names",
            paging: Some(Paging::Object),
            list: ListSpec {
                gather: Some(property_names),
                ..UNDER_DATA.list
            },
            id_key: "",
            keep: Some(&["name"]),
            sends: Some(&["name"]),
            create_path: "/ai-red-teaming/mgmt-plane/v1/custom-attack/property-names",
            request: RequestSpec {
                create_reply: Reply::Ignored,
                ..UNDER_DATA.request
            },
            allow: Verbs {
                changes: false,
                deletes: false,
                reason: "the API has no such request for a property",
                ..UNDER_DATA.allow
            },
            noun: "prompt property",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "property-values",
            list_path: "/ai-red-teaming/mgmt-plane/v1/custom-attack/property-values",
            paging: Some(Paging::Object),
            list: ListSpec {
                gather: Some(property_values),
                asks_for: Some(("property_names", "property-names")),
                ..UNDER_DATA.list
            },
            id_key: "",
            name_key: "property_value",
            key_also: &["property_name"],
            names: &[("property_name", "property-names")],
            keep: Some(&["property_name", "property_value"]),
            sends: Some(&["property_name", "property_value"]),
            create_path: "/ai-red-teaming/mgmt-plane/v1/custom-attack/property-values",
            request: RequestSpec {
                create_reply: Reply::Ignored,
                ..UNDER_DATA.request
            },
            allow: Verbs {
                changes: false,
                deletes: false,
                reason: "the API has no such request for a property value",
                ..UNDER_DATA.allow
            },
            noun: "prompt property value",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "custom-prompt-sets",
            list_path: "/ai-red-teaming/mgmt-plane/v1/custom-attack/list-custom-prompt-sets",
            id_key: "uuid",
            strip: &["uuid", "created_at", "updated_at"],
            list: ListSpec {
                archived: Some(is_archived_set),
                ..UNDER_DATA.list
            },
            keep: Some(&["name", "description", "language", "property_names"]),
            content: Content {
                // A listing gives the language as `{code, name}` and a create
                // takes the code; an update cannot change it.
                flatten: &[("language", "code")],
                ..UNDER_DATA.content
            },
            names: &[("property_names", "property-names")],
            sends: Some(&["name", "description", "language", "property_names"]),
            body: BodySpec {
                update_sends: Some(&["name", "description", "property_names"]),
                ..UNDER_DATA.body
            },
            create_path: REDTEAM_SETS,
            update_path: REDTEAM_SETS,
            allow: Verbs {
                deletes: false,
                reason: "the API archives a custom prompt set and has no delete request",
                ..UNDER_DATA.allow
            },
            noun: "custom prompt set",
            ..UNDER_DATA
        },
        // The prompts of a custom prompt set. A prompt has no name: its
        // text identifies it in its set. A create names the set by its id
        // in the body (`prompt_set_id`), which is the key a snapshot holds
        // the set's name under; an update and a delete go to a path below
        // the set.
        TenantCollection {
            name: "custom-prompts",
            list_path: REDTEAM_PROMPTS_LISTED,
            name_key: "prompt",
            id_key: "uuid",
            key_also: &["prompt_set_id"],
            keep: Some(&["prompt_set_id", "prompt", "goal", "properties"]),
            sends: Some(&["prompt_set_id", "prompt", "goal", "properties"]),
            body: BodySpec {
                update_sends: Some(&["prompt", "goal", "properties"]),
                ..UNDER_DATA.body
            },
            refs: &[IdRef::id("", "prompt_set_id", "custom-prompt-sets")],
            within: Some(Within {
                parent: "custom-prompt-sets",
                key: "prompt_set_id",
            }),
            names: &[("prompt_set_id", "custom-prompt-sets")],
            create_path:
                "/ai-red-teaming/mgmt-plane/v1/custom-attack/custom-prompt-set/custom-prompt",
            update_path: REDTEAM_PROMPTS,
            delete_path: REDTEAM_PROMPTS,
            noun: "custom prompt",
            ..UNDER_DATA
        },
    ],
};
