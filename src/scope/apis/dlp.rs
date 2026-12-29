use crate::scope::*;

/// Server keys of every Enterprise DLP object. A `keep` list leaves out the
/// rest of what the server adds (`license_type`, `status`).
const DLP_STRIP: &[&str] = &["id", "version", "tenant_id", "audit_metadata"];

/// A predefined DLP object, one with a type this version does not know,
/// and one a parent tenant manages are never written.
const DLP_LOCKS: &[Lock] = &[
    Lock::Other("type", &["custom"]),
    Lock::Flag("is_parent_managed"),
];

/// As `DLP_LOCKS`, and an object without a `type` is locked too.
const DLP_TYPED_LOCKS: &[Lock] = &[
    Lock::Other("type", &["custom"]),
    Lock::Empty("type"),
    Lock::Flag("is_parent_managed"),
];

/// A data pattern the server keeps with `status: deleted` (spec): it is no
/// config, and a pattern created again under its name is the current one.
fn is_deleted_pattern(v: &Value) -> bool {
    v.get("status").and_then(Value::as_str) == Some("deleted")
}

/// A data profile with `profile_status: deleted` (spec), as a pattern.
fn is_deleted_profile(v: &Value) -> bool {
    v.get("profile_status").and_then(Value::as_str) == Some("deleted")
}

const DATA_PATTERNS: &str = "/v2/api/data-patterns";
const DATA_PROFILES: &str = "/v2/api/data-profiles";
const DATA_FILTERING: &str = "/v2/api/data-filtering-profiles";
const PERIPHERALS: &str = "/v2/api/peripherals";
const ENDPOINT_POLICIES: &str = "/v2/api/endpoint-policies";

const PATTERN_KEYS: &[&str] = &[
    "name",
    "description",
    "type",
    "tags",
    "detection_config",
    "matching_rules",
];

const PROFILE_KEYS: &[&str] = &[
    "name",
    "description",
    "detection_rules",
    "is_granular_data_profile",
];

const FILTERING_KEYS: &[&str] = &[
    "description",
    "data_profile_id",
    "direction",
    "log_severity",
    "file_based",
    "non_file_based",
    "scan_type",
    "file_type",
    "exclusions",
    "rule1",
    "rule2",
    "criteria_details",
    "exception_rules",
    "is_end_user_coaching_enabled",
    "euc_template_id",
    "is_granular_profile",
];

const PERIPHERAL_KEYS: &[&str] = &[
    "type",
    "name",
    "description",
    "vendor_id",
    "product_id",
    "serial_number",
    "model_name",
    "manufacturer_name",
    "printer_type",
    "printer_name",
    "ip_address",
    "server_address",
    "directory_path",
];

const ENDPOINT_KEYS: &[&str] = &[
    "name",
    "description",
    "type",
    "severity",
    "enabled",
    "classifiers",
    "scope",
    "response",
    "priority",
];

/// Enterprise DLP (`dlp/dlp-api-spec-v2.yaml` in the pan.dev repo). The
/// lab tenant answered the data patterns with Spring pages of at most 50
/// items that overlap unless the listing is sorted, the OCR settings with a
/// bare array of 6, and the peripherals with an empty page; the rest is
/// from the spec (see "Item 26 API facts" in CLAUDE.md).
/// The name of the training file is in the metadata of a listing.
fn document_type_listed(v: &mut Value) {
    let name = v
        .get("metadata")
        .and_then(|m| m.get("original_file_name"))
        .cloned();
    if let (Some(name @ Value::String(_)), Some(fields)) = (name, v.as_object_mut()) {
        fields.insert("original_file_name".to_string(), name);
    }
}

/// The files a create of a document type takes (seen live): one document
/// for a fingerprint, and examples and counterexamples for a classifier.
fn training_parts(v: &Value) -> &'static [&'static str] {
    match v.get("detection_technique").and_then(Value::as_str) {
        Some("document_fingerprint") => &["file"],
        _ => &["positive", "negative"],
    }
}

pub static DLP: TenantApi = TenantApi {
    name: "dlp",
    title: "Enterprise DLP",
    base_url: "https://api.dlp.paloaltonetworks.com",
    prefix: "/v2/api",
    absent_when: OPTIONAL,
    unseen: false,
    asked_once: false,
    licensed_by: &["dlp"],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::SpringPage,
    // The server caps `size` at 50 (seen live).
    page_size: 50,
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "data-patterns",
            list_path: DATA_PATTERNS,
            list_key: "content",
            strip: DLP_STRIP,
            identity: Identity {
                id_shape: IdShape::Token,
                ..PLAIN.identity
            },
            list: ListSpec {
                archived: Some(is_deleted_pattern),
                ..PLAIN.list
            },
            locked: DLP_TYPED_LOCKS,
            keep: Some(&[
                "name",
                "description",
                "type",
                "tags",
                "detection_config",
                "matching_rules",
                "is_parent_managed",
            ]),
            sends: Some(PATTERN_KEYS),
            create_path: DATA_PATTERNS,
            update_path: DATA_PATTERNS,
            delete_path: DATA_PATTERNS,
            noun: "data pattern",
            ..PLAIN
        },
        TenantCollection {
            name: "dictionaries",
            notes: PlanNotes {
                whole_since: WHOLE_71,
                ..PLAIN.notes
            },
            list_path: "/v2/api/dictionaries",
            list_key: "content",
            list: ListSpec {
                query: &[("keywords", "true")],
                ..PLAIN.list
            },
            strip: DLP_STRIP,
            identity: Identity {
                id_shape: IdShape::Token,

                // The API takes a second dictionary under a name (seen live).
                same_name_twice: true,
                ..PLAIN.identity
            },
            locked: DLP_LOCKS,
            keep: Some(&[
                "name",
                "category",
                "description",
                "is_case_sensitive",
                "region_name",
                "type",
                "keywords",
                "is_parent_managed",
            ]),
            sends: Some(&[
                "name",
                "category",
                "description",
                "is_case_sensitive",
                "region_name",
                "keywords",
            ]),
            request: RequestSpec {
                upload: Some(Upload {
                    json: Some("json"),
                    file: "file",
                    file_name: "keywords.txt",
                    kind: "text/plain",
                    named_by: Some("original_file_name"),
                    from: "keywords",
                    training: None,
                }),
                ..PLAIN.request
            },
            create_path: "/v2/api/dictionaries",
            update_path: "/v2/api/dictionaries",
            delete_path: "/v2/api/dictionaries",
            noun: "dictionary",
            ..PLAIN
        },
        TenantCollection {
            name: "document-types",
            list_path: "/v2/api/document-types",
            list_key: "content",
            strip: DLP_STRIP,
            identity: Identity {
                id_shape: IdShape::Token,
                ..PLAIN.identity
            },
            locked: DLP_LOCKS,
            keep: Some(&[
                "name",
                "category",
                "description",
                "detection_technique",
                "type",
                "l1_category_id",
                "l2_category_id",
                "original_file_name",
            ]),
            content: Content {
                from_listing: Some(document_type_listed),
                ..PLAIN.content
            },
            notes: PlanNotes {
                whole_since: WHOLE_72,
                ..PLAIN.notes
            },
            sends: Some(&[
                "name",
                "category",
                "description",
                "detection_technique",
                "l1_category_id",
                "l2_category_id",
                "original_file_name",
            ]),
            request: RequestSpec {
                upload: Some(Upload {
                    json: Some("json"),
                    file: "file",
                    file_name: "",
                    kind: "application/octet-stream",
                    named_by: None,
                    from: "",
                    training: Some(training_parts),
                }),
                ..PLAIN.request
            },
            create_path: "/v2/api/document-types",
            update_path: "/v2/api/document-types",
            delete_path: "/v2/api/document-types",
            noun: "document type",
            ..PLAIN
        },
        TenantCollection {
            name: "edm-datasets",
            list_path: "/v2/api/edm-datasets",
            list_key: "content",
            strip: &["id", "tenant_id", "audit_metadata", "index_status"],
            identity: Identity {
                id_shape: IdShape::Token,
                ..READ_ONLY.identity
            },
            keep: Some(&["name", "region_name", "active_fields", "all_fields"]),
            allow: Verbs {
                reason: "the API has no create or update request for an EDM dataset",
                ..READ_ONLY.allow
            },
            noun: "EDM dataset",
            notes: PlanNotes {
                by_hand: "create a dataset of this name in Enterprise DLP and upload its data \
                          there, then run the import again, so that what names it is written",
                ..READ_ONLY.notes
            },
            ..READ_ONLY
        },
        TenantCollection {
            name: "data-profiles",
            notes: PlanNotes {
                whole_since: WHOLE_71,
                ..PLAIN.notes
            },
            list_path: DATA_PROFILES,
            list_key: "content",

            // The version a rule names is the one the object has now, and
            // the API fills it in (seen live).
            strip: &[
                "id",
                "version",
                "tenant_id",
                "audit_metadata",
                "detection_rules.**.version",
            ],
            identity: Identity {
                id_shape: IdShape::Token,
                ..PLAIN.identity
            },
            refs: &[
                IdRef::id("detection_rules.**", "id", "data-patterns")
                    .or(&["dictionaries", "document-types"]),
                IdRef::id("detection_rules.**", "edm_dataset_id", "edm-datasets"),
                IdRef::number("detection_rules.**", "data_profile_ids", "data-profiles"),
            ],
            list: ListSpec {
                archived: Some(is_deleted_profile),
                ..PLAIN.list
            },
            locked: DLP_TYPED_LOCKS,
            keep: Some(&[
                "name",
                "description",
                "detection_rules",
                "is_granular_data_profile",
                "type",
                "is_parent_managed",
            ]),
            sends: Some(PROFILE_KEYS),
            create_path: DATA_PROFILES,
            update_path: DATA_PROFILES,
            allow: Verbs {
                // The lab tenant answered a delete with 204 and kept the
                // profile (seen live on 2026-12-27).
                deletes: false,
                reason: "the API has no delete request for a data profile",
                ..PLAIN.allow
            },
            noun: "data profile",
            ..PLAIN
        },
        TenantCollection {
            name: "data-filtering-profiles",
            notes: PlanNotes {
                whole_since: WHOLE_71,
                ..PLAIN.notes
            },
            list_path: DATA_FILTERING,
            list_key: "content",
            strip: DLP_STRIP,
            identity: Identity {
                id_shape: IdShape::Token,
                ..PLAIN.identity
            },
            links: LinkSpec {
                id_keys: &[
                    "id",
                    "edm_dataset_id",
                    "data_profile_ids",
                    "euc_template_id",
                    "unique_id",
                    "user_ids",
                    "user_group_ids",
                ],
                ..PLAIN.links
            },
            refs: &[
                IdRef::number("**", "data_profile_id", "data-profiles"),
                IdRef::number("**", "dataProfileId", "data-profiles"),
            ],
            locked: DLP_TYPED_LOCKS,
            keep: Some(&[
                "name",
                "description",
                "data_profile_id",
                "direction",
                "log_severity",
                "file_based",
                "non_file_based",
                "scan_type",
                "file_type",
                "exclusions",
                "rule1",
                "rule2",
                "criteria_details",
                "exception_rules",
                "is_end_user_coaching_enabled",
                "euc_template_id",
                "is_granular_profile",
                "type",
                "is_parent_managed",
            ]),

            // The request schema has no `name`.
            sends: Some(FILTERING_KEYS),
            update_path: DATA_FILTERING,
            plan: PlanSpec {
                // The server makes one with each data profile and takes it away
                // with it (seen live).
                server_made: true,
                ..PLAIN.plan
            },
            create_path: DATA_FILTERING,
            allow: Verbs {
                deletes: false,
                reason: "a data filtering profile goes with its data profile",
                ..PLAIN.allow
            },
            noun: "data filtering profile",
            ..PLAIN
        },
        TenantCollection {
            name: "peripherals",
            list_path: PERIPHERALS,
            list_key: "content",
            strip: DLP_STRIP,
            identity: Identity {
                id_shape: IdShape::Token,
                ..PLAIN.identity
            },

            // The serial number of a peripheral is exported: it is what the
            // rule matches, and the user decided on 2026-12-15 that it is
            // config to copy and no secret.
            keep: Some(PERIPHERAL_KEYS),
            sends: Some(PERIPHERAL_KEYS),
            create_path: PERIPHERALS,
            update_path: PERIPHERALS,
            delete_path: PERIPHERALS,
            noun: "peripheral",
            ..PLAIN
        },
        TenantCollection {
            name: "endpoint-policies",
            notes: PlanNotes {
                whole_since: WHOLE_71,
                ..PLAIN.notes
            },
            list_path: ENDPOINT_POLICIES,
            list_key: "content",
            strip: DLP_STRIP,
            identity: Identity {
                id_shape: IdShape::Token,
                ..PLAIN.identity
            },
            links: LinkSpec {
                id_keys: &[
                    "id",
                    "edm_dataset_id",
                    "euc_template_id",
                    "unique_id",
                    "user_ids",
                    "user_group_ids",
                ],
                ..PLAIN.links
            },
            refs: &[
                IdRef::number("**", "data_profile_id", "data-profiles"),
                IdRef::number("**", "data_profile_ids", "data-profiles"),
            ],
            keep: Some(ENDPOINT_KEYS),
            sends: Some(ENDPOINT_KEYS),
            create_path: ENDPOINT_POLICIES,
            update_path: ENDPOINT_POLICIES,
            delete_path: ENDPOINT_POLICIES,
            noun: "endpoint policy",
            ..PLAIN
        },
        TenantCollection {
            name: "ocr",
            list_path: "/v2/api/ocr",
            list_key: "",
            paging: Some(Paging::Single {
                size: None,
                count: None,
            }),
            name_key: "service_name",
            id_key: "",
            strip: &["audit_metadata"],
            keep: Some(&["service_name", "ocr_enablement"]),
            update_path: "/v2/api/ocr",
            request: RequestSpec {
                update_at: At::Body(&[("target_service_name", Part::Name)]),
                update_reply: Reply::Ignored,
                ..PLAIN.request
            },
            sends: Some(&["ocr_enablement"]),
            body: BodySpec {
                update_needs: &["ocr_enablement"],
                ..PLAIN.body
            },
            allow: Verbs {
                creates: false,
                deletes: false,
                reason: "the API keeps one OCR setting per service and only changes it",
                ..PLAIN.allow
            },
            noun: "OCR setting",
            ..PLAIN
        },
    ],
};
