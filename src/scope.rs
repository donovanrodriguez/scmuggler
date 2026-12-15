//! Config scopes.
//!
//! SCM config lives in three kinds of place, and a snapshot has one area for
//! each:
//!
//! - a folder: the collections in `client::EXPORT_PATHS`, listed with
//!   `folder=<name>` and written to `<dir>/<collection>.yaml`
//! - a snippet: every collection that is not bound to folders
//!   (`client::snippet_collections`), listed with `snippet=<name>` and
//!   written to `snippets/<dir>/<collection>.yaml`
//! - the tenant: the collections of a `TenantApi`, which belong to no folder
//!   and are written to `tenant/<api>/<collection>.yaml`
//!
//! A tenant API has its own host, list shape, paging, and write paths, so
//! each one is described here as data and the client, the export, `diff`,
//! and the import planner work from that description. Adding an API means
//! adding a `TenantApi` to `TENANT_APIS`.
//!
//! `SETUP` describes the labels, the snippet definitions, and the folder
//! tree of the SCM config API the same way (roadmap item 20). Its entries
//! also say what an import never does: which objects are locked, which
//! collections are never deleted from, and which fields an update changes.
//!
//! The AI Security (Prisma AIRS) entries follow the management API spec
//! (`prisma-airs/management/mgmt-service_latest.yaml` in the pan.dev repo)
//! and a live check on 2026-12-06; see "AI Security API facts" in CLAUDE.md.

use crate::json::{self, Value};
use std::collections::BTreeMap;

/// A place inside an object that names an object of another collection of
/// the same API and carries that object's server id next to the name. The
/// id means nothing in another tenant, so a snapshot keeps only the name
/// and a write puts the target tenant's id back.
#[derive(Debug)]
pub struct IdRef {
    /// Object keys from the item down to the referring objects, joined with
    /// `.`; an array on the way adds no part.
    pub path: &'static str,
    /// Name of the collection the reference points into.
    pub to: &'static str,
    pub name_key: &'static str,
    pub id_key: &'static str,
    /// The referring object also repeats the revision of its target here.
    pub revision_key: Option<&'static str>,
}

/// How a write request names the object it is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum At {
    /// `<path>/<id>`.
    IdInPath,
    /// `<path>/<name>`, the name percent-encoded.
    NameInPath,
    /// `<path>?<param>=<name>`.
    NameInQuery(&'static str),
    /// `<path>` alone. An update adds these keys to the object it sends; a
    /// delete sends a body of these keys alone.
    Body(&'static [(&'static str, Part)]),
}

/// A value that `At::Body` puts into a request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Name,
    /// An array that holds the id.
    IdList,
    /// An array that holds the name.
    NameList,
}

/// What a server id of a collection looks like. It becomes a path segment
/// or a body value, so anything else is refused before a request is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdShape {
    Uuid,
    /// 1 to 128 ASCII letters, digits, `-`, `_`, and `.`, not starting with
    /// `.` (the numeric and hexadecimal ids some products use).
    Token,
}

/// What the answer to a create or update holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// The stored object, with its id.
    Object,
    /// The id of the new object, as a JSON string or as plain text.
    Id,
    /// Nothing scmuggler uses (a count or a status message).
    Ignored,
}

/// A key whose value is the server id of an object of another collection
/// of the same API, which a snapshot replaces with that object's name.
#[derive(Debug)]
pub struct IdName {
    /// The key the listing holds the id under. It is removed.
    pub key: &'static str,
    /// The key the name is written to, which a write sends.
    pub into: &'static str,
    /// The collection whose objects the id belongs to; it is listed first.
    pub from: &'static str,
}

/// A key whose values are server ids of objects of other collections of
/// the same API, as listed (a data profile names its patterns by id).
#[derive(Debug)]
pub struct IdLink {
    /// The top-level key below which `key` is looked for, at any depth;
    /// empty for the whole object.
    pub under: &'static str,
    pub key: &'static str,
    /// The collections whose objects the ids can belong to.
    pub to: &'static [&'static str],
}

/// The key `TenantCollection::own_tenant` writes for an object that
/// belongs to another tenant service group, with that group's id.
pub const INHERITED_FROM: &str = "inherited_from";

/// One tenant-level collection.
#[derive(Debug)]
pub struct TenantCollection {
    /// Snapshot file name; unique within the API.
    pub name: &'static str,
    pub list_path: &'static str,
    /// Key of the item array in a list response; empty when the answer is
    /// the array itself.
    pub list_key: &'static str,
    /// The key of the object's name. A `.` walks into an object
    /// (`destination.displayName`).
    pub name_key: &'static str,
    /// Empty when the listing gives no id.
    pub id_key: &'static str,
    /// Key of the revision counter the server keeps per object.
    pub revision_key: Option<&'static str>,
    /// True when a listing holds one item per stored revision of an object,
    /// each with its own id. A snapshot keeps the highest revision.
    pub every_revision_listed: bool,
    /// Top-level keys the server assigns; a snapshot does not hold them and
    /// a write does not send them.
    pub strip: &'static [&'static str],
    pub refs: &'static [IdRef],
    /// `POST <create_path>`.
    pub create_path: &'static str,
    /// `PUT <update_path>/<id>`.
    pub update_path: &'static str,
    /// `DELETE <delete_path>/<id>`.
    pub delete_path: &'static str,
    /// When set, only the items for which it is true are config of this
    /// collection; the rest of a listing is left out. The folders listing
    /// also holds the tenant's devices (`folders::is_config_folder`).
    pub only: Option<fn(&Value) -> bool>,
    /// An item is locked when one of these rules holds for it. A locked
    /// item is exported and compared and never written, and neither is the
    /// config inside it (a predefined snippet).
    pub locked: &'static [Lock],
    /// False when `import` never deletes an object of this collection. The
    /// client then refuses a delete before anything is sent.
    pub deletes: bool,
    /// The fields that `GET <list_path>/<id>` has and the listing leaves
    /// out (a folder's `description`). When the list is not empty each item
    /// is read by id as well, and only these keys are taken from the answer.
    pub detail: &'static [&'static str],
    /// When set, the only top-level keys a snapshot keeps of an item. A key
    /// the server adds later, or one that describes a device, then never
    /// reaches a file.
    pub keep: Option<&'static [&'static str]>,
    /// Fields that hold names of objects of other collections of the API,
    /// as a string or an array of strings: the field and the collection.
    pub names: &'static [(&'static str, &'static str)],
    /// A field that names an object of the same collection which must
    /// exist first (a folder's `parent`).
    pub parent_key: Option<&'static str>,
    /// Fields an update may change. `None` means the whole object is
    /// sent; with a list, a difference in any other field is noted and
    /// not written (a folder is never moved or renamed).
    pub updates: Option<&'static [&'static str]>,
    /// The keys a create or update sends. `None` means every key the
    /// canonical object has.
    pub sends: Option<&'static [&'static str]>,
    /// What one object is called in a note (`folder`, `snippet`).
    pub noun: &'static str,
    /// True for the collection whose objects are the config folders. Its
    /// names follow a `--map-folder` rename.
    pub is_folders: bool,
    /// The list shape when it differs from the API's.
    pub paging: Option<Paging>,
    /// Fixed query pairs of a list request.
    pub query: &'static [(&'static str, &'static str)],
    /// Paths of fields that hold a secret, written as in
    /// `client::Collection::secrets`. A snapshot holds the placeholder
    /// there, and an object with a value at one is never written.
    pub secrets: &'static [&'static str],
    /// Keys that hold, at any depth, the server id of another object (a
    /// data profile, an EDM dataset). Such an id means nothing in another
    /// tenant, so an object with a value under one is written only into the
    /// tenant it was exported from.
    pub id_keys: &'static [&'static str],
    pub id_shape: IdShape,
    /// False when `import` never creates an object of this collection.
    pub creates: bool,
    /// False when `import` never updates an object of this collection.
    pub changes: bool,
    /// Why some write is never planned; part of the note.
    pub reason: &'static str,
    /// The keys an update sends when they differ from `sends`.
    pub update_sends: Option<&'static [&'static str]>,
    /// A create or update sends an array of the one object.
    pub wrap: bool,
    /// How an update names its object (`PUT <update_path>...`).
    pub update_at: At,
    /// How a delete names its object (`DELETE <delete_path>...`).
    pub delete_at: At,
    pub create_reply: Reply,
    pub update_reply: Reply,
    /// The response header of `GET <list_path>/<id>` whose value an update
    /// sends back in a request header of the same name.
    pub etag: Option<&'static str>,
    /// Two items of one name are one object when their canonical forms are
    /// equal (a subnet listed once per network segment).
    pub same_name_twice: bool,
    /// A `parent_key` value that names no listed item names the top of the
    /// tree, which every tenant names differently; it is removed.
    pub top_parent: bool,
    pub id_names: &'static [IdName],
    /// Keys whose values identify an object together with its name, for a
    /// collection whose names repeat (a posture check per platform).
    pub key_also: &'static [&'static str],
    /// Ids of other objects this collection's objects hold, which a delete
    /// of such an object must not leave dangling.
    pub id_links: &'static [IdLink],
    /// Items the server keeps after a delete (`status: deleted`): they are
    /// no config and are left out.
    pub archived: Option<fn(&Value) -> bool>,
    /// A key that holds the id of the tenant (service group) an item
    /// belongs to. An item of another one gets `INHERITED_FROM`.
    pub tenant_key: Option<&'static str>,
    /// Values a write grants that deserve a note: a path (an array on the
    /// way adds no part) and the start of a string value there.
    pub grants: &'static [(&'static str, &'static str)],
}

/// One rule that locks an item of a collection.
#[derive(Debug)]
pub enum Lock {
    /// The field holds one of the values.
    In(&'static str, &'static [&'static str]),
    /// The field is present and holds something other than these values, so
    /// a value this version does not know locks the item.
    Other(&'static str, &'static [&'static str]),
    /// The field is missing, is no string, or is empty.
    Empty(&'static str),
    /// The field is present and is neither `false` nor `null` (a flag such
    /// as `is_parent_managed`; a value of another type locks too).
    Flag(&'static str),
}

/// What a write to an API does to the running config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// The API has no candidate config and no push (seen for AIRS).
    AtOnce,
    /// The write changes candidate config, which someone pushes later.
    #[allow(dead_code)]
    Candidate,
    /// It was never verified which of the two holds.
    Unknown,
    /// The write changes who can do what in the tenant (custom roles), and
    /// whether it waits for a push was never verified.
    Access,
}

/// How a list request of an API pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Paging {
    /// `offset` and `limit` in the query; the answer holds
    /// `pagination: {limit, skip, total_items}` and, while more items
    /// remain, `next_offset`.
    OffsetWithTotalItems,
    /// The list shape of the SCM config API: `limit` and `offset` in the
    /// query, and an answer of `{data, limit, offset, total}`.
    OffsetWithTotal,
    /// One request. The items are under `list_key` or are the answer
    /// itself. With `size`, that query parameter caps the answer at the page
    /// size, and a full answer is an error because it may be cut off. With
    /// `count`, a number under that key must equal the number of items.
    Single {
        size: Option<&'static str>,
        count: Option<&'static str>,
    },
    /// `page` (from 0) and `size` in the query, and a Spring page in the
    /// answer: `content`, `total_elements` (or `totalElements`), `number`.
    SpringPage,
    /// `offset` and the page size under `limit` in the query; paging goes
    /// on until a page holds fewer items than were asked for.
    Offset { limit: &'static str },
}

/// A config API whose objects belong to the tenant and to no folder.
#[derive(Debug)]
pub struct TenantApi {
    /// Directory name under `tenant/` and the name in the manifest. Only
    /// lower-case ASCII letters, digits, and `-`.
    pub name: &'static str,
    /// What the API is called in messages.
    pub title: &'static str,
    /// Scheme and host; the paths of the collections follow it.
    pub base_url: &'static str,
    /// The start every path of the API has. Two APIs can share a host
    /// (`api.strata` serves the config API, Device Security, and posture
    /// checks), and the path tells them apart.
    #[cfg_attr(not(test), allow(dead_code))]
    pub prefix: &'static str,
    /// The statuses that, on the first page of a listing, mean the tenant
    /// does not have the product (or the service account lacks a role for
    /// it). Any other status, and these on a later page, is a failure.
    pub absent_when: &'static [u16],
    pub paging: Paging,
    pub page_size: usize,
    /// Whether a write is in effect at once or waits for a push.
    pub effect: Effect,
    /// In dependency order: a collection comes after the ones its objects
    /// refer to.
    pub collections: &'static [TenantCollection],
}

/// The fields most collections leave at these values.
const PLAIN: TenantCollection = TenantCollection {
    name: "",
    list_path: "",
    list_key: "",
    name_key: "name",
    id_key: "id",
    revision_key: None,
    every_revision_listed: false,
    strip: &[],
    refs: &[],
    create_path: "",
    update_path: "",
    delete_path: "",
    only: None,
    locked: &[],
    deletes: true,
    detail: &[],
    keep: None,
    names: &[],
    parent_key: None,
    updates: None,
    sends: None,
    noun: "object",
    is_folders: false,
    paging: None,
    query: &[],
    secrets: &[],
    id_keys: &[],
    id_shape: IdShape::Uuid,
    creates: true,
    changes: true,
    reason: "",
    update_sends: None,
    wrap: false,
    update_at: At::IdInPath,
    delete_at: At::IdInPath,
    create_reply: Reply::Object,
    update_reply: Reply::Object,
    etag: None,
    same_name_twice: false,
    top_parent: false,
    id_names: &[],
    key_also: &[],
    id_links: &[],
    archived: None,
    tenant_key: None,
    grants: &[],
};

/// A collection that is exported and compared and never written.
const READ_ONLY: TenantCollection = TenantCollection {
    creates: false,
    changes: false,
    deletes: false,
    ..PLAIN
};

/// A product that answers 403 or 404 when the tenant does not have it.
const OPTIONAL: &[u16] = &[403, 404];

const AIRS_TOPIC_REF: IdRef = IdRef {
    path: "policy.ai-security-profiles.model-configuration.model-protection.topic-list.topic",
    to: "topics",
    name_key: "topic_name",
    id_key: "topic_id",
    revision_key: Some("revision"),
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
            revision_key: Some("revision"),
            every_revision_listed: false,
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
            revision_key: Some("revision"),
            every_revision_listed: true,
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
            create_path: "/aisec/v1/mgmt/profile",
            update_path: "/aisec/v1/mgmt/profile/uuid",
            delete_path: "/aisec/v1/mgmt/profile",
            ..PLAIN
        },
    ],
};

/// Names of the collections of `SETUP` that other modules ask for.
pub const SETUP_SNIPPETS: &str = "snippets";
pub const SETUP_FOLDERS: &str = "folders";

const LABELS_PATH: &str = "/config/setup/v1/labels";
const SNIPPETS_PATH: &str = "/config/setup/v1/snippets";
const FOLDERS_PATH: &str = "/config/setup/v1/folders";

/// The name of the snippet that holds the predefined objects. The snippets
/// listing gives it no `type` (seen live), so it is locked by name.
pub const PREDEFINED_SNIPPET: &str = "predefined-snippet";

/// The container folders every tenant is taken to have next to the root
/// and the cloud folders. The API does not mark a default folder, so they
/// are locked by name; the names are from the lab tenant's listing.
const DEFAULT_CONTAINERS: &[&str] = &["Prisma Access", "Mobile Users Container", "ngfw-shared"];

/// The setup API of the SCM config service (item 20): labels, the snippet
/// definitions, and the folder tree. A folder names its parent, its labels,
/// and the snippets attached to it, so the collections are in that order.
/// See "Item 20 API facts" in CLAUDE.md for what was seen live.
pub static SETUP: TenantApi = TenantApi {
    name: "setup",
    title: "setup (labels, snippets, and folders)",
    base_url: "https://api.strata.paloaltonetworks.com",
    prefix: "/config/setup/v1",
    // The setup API is part of every tenant, so a 403 or 404 is a failure.
    absent_when: &[],
    paging: Paging::OffsetWithTotal,
    page_size: 200,
    // A created folder, snippet, and label were listed at once, as candidate
    // objects are too, so the listing does not settle it.
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "labels",
            list_path: LABELS_PATH,
            list_key: "data",
            strip: &["id"],
            create_path: LABELS_PATH,
            update_path: LABELS_PATH,
            // The API does not mark the labels a tenant comes with, so a
            // label the snapshot lacks is left alone.
            deletes: false,
            noun: "label",
            ..PLAIN
        },
        TenantCollection {
            name: SETUP_SNIPPETS,
            list_path: SNIPPETS_PATH,
            list_key: "data",
            // `folders` repeats what the folders say, and the other three
            // are set by the server.
            strip: &["id", "last_update", "created_in", "shared_in", "folders"],
            create_path: SNIPPETS_PATH,
            update_path: SNIPPETS_PATH,
            // A custom snippet is listed without a `type` (seen live), and
            // the spec's value for one is `custom`. Any other value locks.
            locked: &[
                Lock::Other("type", &["custom"]),
                Lock::In("name", &[PREDEFINED_SNIPPET]),
            ],
            deletes: false,
            keep: Some(&[
                "name",
                "display_name",
                "description",
                "type",
                "enable_prefix",
                "labels",
            ]),
            names: &[("labels", "labels")],
            sends: Some(&["name", "description", "labels"]),
            noun: "snippet",
            ..PLAIN
        },
        TenantCollection {
            name: SETUP_FOLDERS,
            list_path: FOLDERS_PATH,
            list_key: "data",
            strip: &["id"],
            create_path: FOLDERS_PATH,
            update_path: FOLDERS_PATH,
            only: Some(crate::folders::is_config_folder),
            // A cloud folder is part of Prisma Access, the root has no
            // parent, and three containers come with the tenant; none of
            // them is ever made or changed by an import.
            locked: &[
                Lock::In("type", &["cloud"]),
                Lock::Empty("parent"),
                Lock::In("name", DEFAULT_CONTAINERS),
            ],
            deletes: false,
            detail: &["description", "labels", "snippets"],
            // The answer by id also has `children`, device data, and
            // timestamps, which are no config of the folder.
            keep: Some(&[
                "name",
                "parent",
                "type",
                "display_name",
                "description",
                "labels",
                "snippets",
            ]),
            names: &[("labels", "labels"), ("snippets", "snippets")],
            parent_key: Some("parent"),
            updates: Some(&["description", "labels", "snippets"]),
            sends: Some(&["name", "parent", "description", "labels", "snippets"]),
            noun: "folder",
            is_folders: true,
            ..PLAIN
        },
    ],
};

/// Server keys of every Enterprise DLP object. A `keep` list leaves out the
/// rest of what the server adds (`license_type`, `status`).
const DLP_STRIP: &[&str] = &["id", "version", "tenant_id", "audit_metadata"];

/// Keys under which a DLP object holds the id of another object: the
/// patterns, dictionaries, and document types of a detection rule, an EDM
/// dataset, data profiles, exception rules, and end-user coaching templates,
/// and the directory users and groups of a policy scope.
const DLP_IDS: &[&str] = &[
    "id",
    "edm_dataset_id",
    "data_profile_id",
    "data_profile_ids",
    "dataProfileId",
    "euc_template_id",
    "unique_id",
    "user_ids",
    "user_group_ids",
];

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

/// The data profiles a DLP object names by their ids.
const BY_DATA_PROFILE_ID: &[IdLink] = &[
    IdLink {
        under: "",
        key: "data_profile_id",
        to: &["data-profiles"],
    },
    IdLink {
        under: "",
        key: "dataProfileId",
        to: &["data-profiles"],
    },
    IdLink {
        under: "",
        key: "data_profile_ids",
        to: &["data-profiles"],
    },
];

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
pub static DLP: TenantApi = TenantApi {
    name: "dlp",
    title: "Enterprise DLP",
    base_url: "https://api.dlp.paloaltonetworks.com",
    prefix: "/v2/api",
    absent_when: OPTIONAL,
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
            id_shape: IdShape::Token,
            archived: Some(is_deleted_pattern),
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
            list_path: "/v2/api/dictionaries",
            list_key: "content",
            query: &[("keywords", "true")],
            strip: DLP_STRIP,
            id_shape: IdShape::Token,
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
            reason: "a dictionary is created and replaced by uploading its keyword file \
                     (multipart/form-data), which scmuggler does not send",
            noun: "dictionary",
            ..READ_ONLY
        },
        TenantCollection {
            name: "document-types",
            list_path: "/v2/api/document-types",
            list_key: "content",
            strip: DLP_STRIP,
            id_shape: IdShape::Token,
            locked: DLP_LOCKS,
            keep: Some(&[
                "name",
                "category",
                "description",
                "detection_technique",
                "type",
            ]),
            reason: "a document type is created and replaced by uploading training files \
                     (multipart/form-data), which scmuggler does not send",
            noun: "document type",
            ..READ_ONLY
        },
        TenantCollection {
            name: "edm-datasets",
            list_path: "/v2/api/edm-datasets",
            list_key: "content",
            strip: &["id", "tenant_id", "audit_metadata", "index_status"],
            id_shape: IdShape::Token,
            keep: Some(&["name", "region_name", "active_fields", "all_fields"]),
            reason: "the API has no create or update request for an EDM dataset",
            noun: "EDM dataset",
            ..READ_ONLY
        },
        TenantCollection {
            name: "data-profiles",
            list_path: DATA_PROFILES,
            list_key: "content",
            strip: DLP_STRIP,
            id_shape: IdShape::Token,
            id_keys: DLP_IDS,
            id_links: &[
                IdLink {
                    under: "detection_rules",
                    key: "id",
                    to: &["data-patterns", "dictionaries", "document-types"],
                },
                IdLink {
                    under: "detection_rules",
                    key: "edm_dataset_id",
                    to: &["edm-datasets"],
                },
                IdLink {
                    under: "detection_rules",
                    key: "data_profile_ids",
                    to: &["data-profiles"],
                },
            ],
            archived: Some(is_deleted_profile),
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
            deletes: false,
            reason: "the API has no delete request for a data profile",
            noun: "data profile",
            ..PLAIN
        },
        TenantCollection {
            name: "data-filtering-profiles",
            list_path: DATA_FILTERING,
            list_key: "content",
            strip: DLP_STRIP,
            id_shape: IdShape::Token,
            id_keys: DLP_IDS,
            id_links: BY_DATA_PROFILE_ID,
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
            creates: false,
            deletes: false,
            reason: "the API has no create or delete request for a data filtering profile",
            noun: "data filtering profile",
            ..PLAIN
        },
        TenantCollection {
            name: "peripherals",
            list_path: PERIPHERALS,
            list_key: "content",
            strip: DLP_STRIP,
            id_shape: IdShape::Token,
            // The serial number of a device is no config to copy.
            secrets: &["serial_number"],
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
            list_path: ENDPOINT_POLICIES,
            list_key: "content",
            strip: DLP_STRIP,
            id_shape: IdShape::Token,
            id_keys: DLP_IDS,
            id_links: BY_DATA_PROFILE_ID,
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
            update_at: At::Body(&[("target_service_name", Part::Name)]),
            sends: Some(&["ocr_enablement"]),
            update_reply: Reply::Ignored,
            creates: false,
            deletes: false,
            reason: "the API keeps one OCR setting per service and only changes it",
            noun: "OCR setting",
            ..PLAIN
        },
    ],
};

/// True for a node of the organization hierarchy that is a group.
fn is_org_group(v: &Value) -> bool {
    v.get("type").and_then(Value::as_str) == Some("group")
}

const IOT_GROUPS: &str = "/iot/pub/v1/organization/group";
const IOT_SITES: &str = "/iot/pub/v1/site";
const IOT_SEGMENTS: &str = "/iot/pub/v1/networkSegment";
const IOT_SUBNETS: &str = "/iot/pub/v1/subnet";

const BY_SITE_ID: &[IdName] = &[IdName {
    key: "siteid",
    into: "site",
    from: "sites",
}];

const SITE_KEYS: &[&str] = &[
    "external_id",
    "location",
    "description",
    "group",
    "subnetsList",
];

const SUBNET_KEYS: &[&str] = &[
    "prefix",
    "vlan",
    "description",
    "static",
    "monitored",
    "name",
    "site",
    "shared_block",
];

/// Device Security (`iot/iot.yaml`): the organization groups, sites,
/// network segments, subnets, and user custom attributes. Devices, alerts,
/// vulnerabilities, and tags are data about devices and are not exported.
/// The lab tenant answered the sites with `{api, ver, list}` holding 7
/// items and the custom attributes with `{fields}` (2026-12-14).
pub static IOT: TenantApi = TenantApi {
    name: "iot",
    title: "Device Security (IoT)",
    base_url: "https://api.strata.paloaltonetworks.com",
    prefix: "/iot/pub/v1",
    absent_when: OPTIONAL,
    paging: Paging::Single {
        size: None,
        count: Some("total"),
    },
    page_size: 1000,
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "groups",
            list_path: "/iot/pub/v1/organization",
            list_key: "list",
            query: &[("type", "group")],
            id_key: "",
            only: Some(is_org_group),
            strip: &["type", "path"],
            keep: Some(&["name", "parent"]),
            parent_key: Some("parent"),
            top_parent: true,
            sends: Some(&["name", "parent"]),
            update_sends: Some(&["parent"]),
            // A group is never renamed: the name is what identifies it.
            updates: Some(&["parent"]),
            create_path: IOT_GROUPS,
            update_path: IOT_GROUPS,
            delete_path: IOT_GROUPS,
            update_at: At::Body(&[("group", Part::Name)]),
            delete_at: At::Body(&[("group", Part::Name)]),
            create_reply: Reply::Ignored,
            update_reply: Reply::Ignored,
            noun: "group",
            ..PLAIN
        },
        TenantCollection {
            name: "sites",
            list_path: IOT_SITES,
            list_key: "list",
            name_key: "external_id",
            id_key: "siteid",
            id_shape: IdShape::Token,
            strip: &["siteid", "segmentIdsList"],
            keep: Some(SITE_KEYS),
            names: &[("group", "groups")],
            sends: Some(SITE_KEYS),
            wrap: true,
            create_path: IOT_SITES,
            update_path: IOT_SITES,
            delete_path: IOT_SITES,
            update_at: At::Body(&[]),
            delete_at: At::NameInQuery("external_id"),
            create_reply: Reply::Ignored,
            update_reply: Reply::Ignored,
            noun: "site",
            ..PLAIN
        },
        TenantCollection {
            name: "network-segments",
            list_path: IOT_SEGMENTS,
            list_key: "networkSegments",
            paging: Some(Paging::Offset {
                limit: "pagelength",
            }),
            id_key: "segmentId",
            id_shape: IdShape::Token,
            id_names: BY_SITE_ID,
            // `firewallsList` and `firewall` name firewalls by serial number.
            strip: &[
                "_id",
                "segmentId",
                "tenantid",
                "siteCreation",
                "firewall",
                "firewallsList",
            ],
            keep: Some(&["name", "description", "site"]),
            names: &[("site", "sites")],
            sends: Some(&["name", "description", "site"]),
            wrap: true,
            create_path: IOT_SEGMENTS,
            delete_path: IOT_SEGMENTS,
            delete_at: At::Body(&[("segmentIdsList", Part::IdList)]),
            create_reply: Reply::Ignored,
            changes: false,
            reason: "a snapshot never holds the firewalls of a segment, which are named by \
                     serial number, and an update without them may remove them",
            noun: "network segment",
            ..PLAIN
        },
        TenantCollection {
            name: "subnets",
            list_path: IOT_SUBNETS,
            list_key: "subnets",
            query: &[("flat", "true")],
            paging: Some(Paging::Offset {
                limit: "pagelength",
            }),
            name_key: "prefix",
            id_key: "",
            id_names: BY_SITE_ID,
            // A shared block is listed once per segment it is shared into.
            strip: &["segmentId", "parent"],
            keep: Some(SUBNET_KEYS),
            same_name_twice: true,
            names: &[("site", "sites")],
            sends: Some(SUBNET_KEYS),
            wrap: true,
            create_path: IOT_SUBNETS,
            update_path: IOT_SUBNETS,
            delete_path: IOT_SUBNETS,
            update_at: At::Body(&[]),
            delete_at: At::Body(&[("subnetPrefixList", Part::NameList)]),
            create_reply: Reply::Ignored,
            update_reply: Reply::Ignored,
            noun: "subnet",
            ..PLAIN
        },
        TenantCollection {
            name: "custom-attributes",
            list_path: "/iot/pub/v1/customAttributes",
            list_key: "fields",
            query: &[("type", "user")],
            paging: Some(Paging::Single {
                size: None,
                count: None,
            }),
            name_key: "customAttributeName",
            id_key: "customAttributeId",
            id_shape: IdShape::Token,
            strip: &["customAttributeId"],
            keep: Some(&[
                "customAttributeName",
                "defaultValue",
                "docType",
                "fieldName",
                "ruleOrders",
            ]),
            reason: "a write sends `valueFilterMapping`, which has another shape than the \
                     listed `ruleOrders` and names saved filters by their id",
            noun: "custom attribute",
            ..READ_ONLY
        },
    ],
};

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
    create_reply: Reply::Id,
    update_reply: Reply::Ignored,
    etag: Some("etag"),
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
            secrets: &["destination.profileToken"],
            create_path: LOG_SYSLOG,
            update_path: LOG_SYSLOG,
            delete_path: LOG_SYSLOG,
            noun: "syslog profile",
            ..LOG_PROFILE
        },
        TenantCollection {
            name: "https-profiles",
            list_path: LOG_HTTPS,
            // A URI can carry user info or a token.
            secrets: &[
                "destination.uri",
                "destination.profileToken",
                "destination.clientAuth.password",
                "destination.clientAuth.hecToken",
                "destination.clientAuth.primaryKey",
                "destination.clientAuth.serviceAccount",
            ],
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
    paging: Paging::OffsetWithTotal,
    // The spec's maximum `limit`.
    page_size: 200,
    effect: Effect::Unknown,
    collections: &[TenantCollection {
        name: "checks",
        list_path: POSTURE_CHECKS,
        list_key: "data",
        id_shape: IdShape::Token,
        strip: &["id", "created_at", "updated_at"],
        // The live listing repeats a name for each platform (live,
        // 2026-12-15); both keys are in the create request.
        key_also: &["management_type", "object_type"],
        same_name_twice: true,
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
        tenant_key: Some("tsg_id"),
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
        update_sends: Some(&["label", "description", "permission_sets", "permissions"]),
        grants: &[("permissions", "iam."), ("permission_sets.id", "iam")],
        create_path: CUSTOM_ROLES,
        update_path: CUSTOM_ROLES,
        update_at: At::NameInPath,
        delete_at: At::NameInPath,
        deletes: false,
        reason: "a role may be assigned to users and service accounts the snapshot does not \
                 know of",
        noun: "custom role",
        ..PLAIN
    }],
};

/// Every tenant API an export reads, in the order it reads them.
pub static TENANT_APIS: &[&TenantApi] =
    &[&AIRS, &SETUP, &DLP, &IOT, &LOG_FORWARDING, &POSTURE, &IAM];

/// The API called `name` in a manifest.
pub fn api(name: &str) -> Option<&'static TenantApi> {
    TENANT_APIS.iter().copied().find(|a| a.name == name)
}

impl TenantApi {
    pub fn collection(&self, name: &str) -> Option<&'static TenantCollection> {
        self.collections.iter().find(|c| c.name == name)
    }
}

/// What a raw listing says about one stored revision of an object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub name: String,
    pub id: String,
    pub revision: Option<u64>,
    /// The objects this revision names, as collection and name.
    pub names: Vec<(&'static str, String)>,
}

/// The id and revision a reference to an object carries.
pub type Known = (String, Option<u64>);

fn each<'v>(v: &'v Value, parts: &[&str], found: &mut Vec<&'v Value>) {
    match v {
        Value::Array(members) => {
            for m in members {
                each(m, parts, found);
            }
        }
        Value::Object(map) => match parts.split_first() {
            None => found.push(v),
            Some((key, rest)) => {
                if let Some(child) = map.get(*key) {
                    each(child, rest, found);
                }
            }
        },
        _ => {}
    }
}

fn each_mut(
    v: &mut Value,
    parts: &[&str],
    change: &mut dyn FnMut(&mut json::Map) -> Result<(), String>,
) -> Result<(), String> {
    match v {
        Value::Array(members) => members
            .iter_mut()
            .try_for_each(|m| each_mut(m, parts, change)),
        Value::Object(map) => match parts.split_first() {
            None => change(map),
            Some((key, rest)) => match map.get_mut(*key) {
                Some(child) => each_mut(child, rest, change),
                None => Ok(()),
            },
        },
        _ => Ok(()),
    }
}

fn parts(path: &str) -> Vec<&str> {
    path.split('.').collect()
}

/// `v` with only the top-level keys in `keys`.
fn keep_keys(v: &Value, keys: &[&str]) -> Value {
    match v.as_object() {
        Some(fields) => Value::Object(
            fields
                .iter()
                .filter(|(k, _)| keys.contains(&k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        ),
        None => v.clone(),
    }
}

/// True for a name that may be a path segment: not `.` or `..`, which a
/// URL parser takes as a step in the path.
pub fn is_path_name(name: &str) -> bool {
    !matches!(name.trim(), "." | "..")
}

/// True for an id of the `IdShape::Token` form.
pub fn is_token(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && !id.starts_with('.')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

impl TenantCollection {
    /// True when `v` belongs to this collection (see `only`).
    pub fn holds(&self, v: &Value) -> bool {
        self.only.is_none_or(|config| config(v))
    }

    /// True when `v` is never written (see `locked`).
    pub fn is_locked(&self, v: &Value) -> bool {
        let text = |key: &str| v.get(key).and_then(Value::as_str);
        self.locked.iter().any(|lock| match lock {
            Lock::In(key, values) => text(key).is_some_and(|found| values.contains(&found)),
            Lock::Other(key, values) => {
                v.get(key).is_some() && !text(key).is_some_and(|found| values.contains(&found))
            }
            Lock::Empty(key) => text(key).is_none_or(str::is_empty),
            Lock::Flag(key) => !matches!(v.get(key), None | Some(Value::Null | Value::Bool(false))),
        })
    }

    /// The keys a write sends of `v`: `update_sends` for an update when it
    /// is set, and `sends` otherwise (see `sent`).
    pub fn sent_for(&self, update: bool, v: &Value) -> Value {
        match (update, self.update_sends) {
            (true, Some(keys)) => keep_keys(v, keys),
            _ => self.sent(v),
        }
    }

    /// True when a write names its object by the server id.
    pub fn uses_id(&self) -> bool {
        let by_id = |at: At| match at {
            At::IdInPath => true,
            At::Body(parts) => parts.iter().any(|(_, p)| *p == Part::IdList),
            At::NameInPath | At::NameInQuery(_) => false,
        };
        (self.changes && by_id(self.update_at))
            || (self.deletes && by_id(self.delete_at))
            || (self.changes && self.etag.is_some())
    }

    /// True when `id` can be sent for an object of this collection. A
    /// collection that names its objects by name needs no id.
    pub fn usable_id(&self, id: &str) -> bool {
        if !self.uses_id() {
            return true;
        }
        match self.id_shape {
            IdShape::Uuid => crate::client::is_uuid(id),
            IdShape::Token => is_token(id),
        }
    }

    /// True when `v` has a value at one of the `secrets` paths.
    pub fn has_secret(&self, v: &Value) -> bool {
        crate::snapshot::has_secret_field(v, self.secrets)
    }

    /// True when `name` can name an object in a request. A name that
    /// becomes a path segment must not be `.` or `..`, which collapse the
    /// path, and a name a request carries must not be empty or only
    /// whitespace.
    pub fn name_ok(&self, name: &str) -> bool {
        let in_path = [self.update_at, self.delete_at].contains(&At::NameInPath);
        let named = |at: At| match at {
            At::NameInPath | At::NameInQuery(_) => true,
            At::Body(parts) => parts
                .iter()
                .any(|(_, p)| matches!(p, Part::Name | Part::NameList)),
            At::IdInPath => false,
        };
        let usable = !name.trim().is_empty();
        match in_path {
            true => usable && is_path_name(name),
            false if named(self.update_at) || named(self.delete_at) => usable,
            false => true,
        }
    }

    /// The ids `v` holds of objects of other collections (`id_links`), each
    /// with the collections it can belong to. A number counts by its text.
    pub fn linked_ids(&self, v: &Value) -> Vec<(&'static [&'static str], String)> {
        fn walk(v: &Value, key: &str, found: &mut Vec<String>) {
            match v {
                Value::Object(map) => {
                    for (k, child) in map {
                        if k == key {
                            collect(child, found);
                        } else {
                            walk(child, key, found);
                        }
                    }
                }
                Value::Array(members) => members.iter().for_each(|m| walk(m, key, found)),
                _ => {}
            }
        }
        fn collect(v: &Value, found: &mut Vec<String>) {
            match v {
                Value::String(s) => found.push(s.clone()),
                Value::Number(_) => found.push(v.to_string()),
                Value::Array(members) => members.iter().for_each(|m| collect(m, found)),
                _ => {}
            }
        }
        let mut out = Vec::new();
        for link in self.id_links {
            let start = match link.under {
                "" => Some(v),
                key => v.get(key),
            };
            let mut found = Vec::new();
            if let Some(start) = start {
                walk(start, link.key, &mut found);
            }
            out.extend(found.into_iter().map(|id| (link.to, id)));
        }
        out
    }

    /// The values of `v` at the `grants` paths that start as they say,
    /// sorted and without repeats.
    pub fn granted(&self, v: &Value) -> Vec<String> {
        let mut out = Vec::new();
        for (path, start) in self.grants {
            let mut found = Vec::new();
            let path = parts(path);
            let (last, above) = path.split_last().expect("a grant path is not empty");
            each(v, above, &mut found);
            for holder in found {
                let values = match holder.get(last) {
                    Some(Value::Array(members)) => members.iter().collect(),
                    Some(other) => vec![other],
                    None => Vec::new(),
                };
                out.extend(
                    values
                        .into_iter()
                        .filter_map(Value::as_str)
                        .filter(|s| s.starts_with(start))
                        .map(str::to_string),
                );
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Marks the items of a raw listing that belong to another tenant
    /// service group than `tsg` (see `tenant_key`): they get
    /// `INHERITED_FROM` with that group's id, which locks them.
    pub fn own_tenant(&self, raw: &mut [Value], tsg: &str) {
        let Some(key) = self.tenant_key else {
            return;
        };
        for item in raw.iter_mut() {
            let owner = match item.get(key) {
                Some(Value::String(owner)) => owner.clone(),
                Some(number @ Value::Number(_)) => number.to_string(),
                _ => continue,
            };
            if let (true, Some(fields)) = (owner != tsg, item.as_object_mut()) {
                fields.insert(INHERITED_FROM.to_string(), Value::from(owner));
            }
        }
    }

    /// True when `v` holds a value other than `null` under one of the
    /// `id_keys`, at any depth.
    pub fn holds_ids(&self, v: &Value) -> bool {
        fn walk(v: &Value, keys: &[&str]) -> bool {
            match v {
                Value::Object(map) => map.iter().any(|(k, child)| {
                    (keys.contains(&k.as_str()) && !matches!(child, Value::Null))
                        || walk(child, keys)
                }),
                Value::Array(members) => members.iter().any(|m| walk(m, keys)),
                _ => false,
            }
        }
        !self.id_keys.is_empty() && walk(v, self.id_keys)
    }

    /// Turns a raw listing into one that holds names where the server put
    /// its own ids: a `parent_key` value that names no listed item goes
    /// (see `top_parent`), and each key of `id_names` is replaced by the
    /// name `name_of` gives for its collection and id. A null or empty id is
    /// removed, and an id `name_of` does not know is an error that gives
    /// the item index.
    pub fn localize(
        &self,
        raw: &mut [Value],
        name_of: &dyn Fn(&str, &str) -> Option<String>,
    ) -> Result<(), String> {
        if let (true, Some(key)) = (self.top_parent, self.parent_key) {
            let names: std::collections::BTreeSet<String> = raw
                .iter()
                .filter_map(|v| self.name_of(v))
                .map(str::to_string)
                .collect();
            for item in raw.iter_mut() {
                let outside = item
                    .get(key)
                    .and_then(Value::as_str)
                    .is_some_and(|p| !names.contains(p));
                if let (true, Some(fields)) = (outside, item.as_object_mut()) {
                    fields.remove(key);
                }
            }
        }
        for (i, item) in raw.iter_mut().enumerate() {
            let Some(fields) = item.as_object_mut() else {
                continue;
            };
            for rule in self.id_names {
                let id = match fields.remove(rule.key) {
                    Some(Value::String(id)) if !id.is_empty() => id,
                    Some(Value::Null | Value::String(_)) | None => continue,
                    Some(_) => {
                        return Err(format!("item {i} has a `{}` that is no string", rule.key))
                    }
                };
                let Some(name) = name_of(rule.from, &id) else {
                    return Err(format!(
                        "item {i} names an object of `{}` by an id its listing does not hold",
                        rule.from
                    ));
                };
                fields.insert(rule.into.to_string(), Value::from(name));
            }
        }
        Ok(())
    }

    /// `v` with only the keys a write sends (see `sends`).
    pub fn sent(&self, v: &Value) -> Value {
        match self.sends {
            Some(keys) => keep_keys(v, keys),
            None => v.clone(),
        }
    }

    /// The names `v` holds of objects of other collections (see `names`),
    /// each with the field and the collection.
    pub fn named<'v>(&self, v: &'v Value) -> Vec<(&'static str, &'static str, &'v str)> {
        let mut found = Vec::new();
        for (field, to) in self.names {
            match v.get(field) {
                Some(Value::String(name)) => found.push((*field, *to, name.as_str())),
                Some(Value::Array(members)) => found.extend(
                    members
                        .iter()
                        .filter_map(Value::as_str)
                        .map(|name| (*field, *to, name)),
                ),
                _ => {}
            }
        }
        found
    }

    /// What identifies an object of this collection: its name, followed by
    /// the values of `key_also` in parentheses when the collection has any
    /// (`name (cloud, security_rule)`). A missing value shows as `-`.
    pub fn key_of(&self, v: &Value) -> Option<String> {
        let name = self.name_of(v)?;
        if self.key_also.is_empty() {
            return Some(name.to_string());
        }
        let parts: Vec<String> = self
            .key_also
            .iter()
            .map(|k| match v.get(k) {
                Some(Value::String(s)) => s.clone(),
                None | Some(Value::Null) => "-".to_string(),
                Some(other) => other.to_string(),
            })
            .collect();
        Some(format!("{name} ({})", parts.join(", ")))
    }

    /// The keys of `key_of`, for a message.
    pub fn key_names(&self) -> String {
        let all: Vec<String> = std::iter::once(self.name_key)
            .chain(self.key_also.iter().copied())
            .map(|k| format!("`{k}`"))
            .collect();
        match all.as_slice() {
            [one] => one.clone(),
            [rest @ .., last] => format!("{}, and {last}", rest.join(", ")),
            [] => String::new(),
        }
    }

    /// The object's name, when it has a string one.
    pub fn name_of<'v>(&self, v: &'v Value) -> Option<&'v str> {
        let mut at = v;
        for key in self.name_key.split('.') {
            at = at.as_object()?.get(key)?;
        }
        at.as_str()
    }

    /// The names `v` refers to, each with the reference that holds it.
    pub fn referenced<'v>(&self, v: &'v Value) -> Vec<(&'static IdRef, &'v str)> {
        let mut out = Vec::new();
        for reference in self.refs {
            let mut found = Vec::new();
            each(v, &parts(reference.path), &mut found);
            for holder in found {
                if let Some(name) = holder.get(reference.name_key).and_then(Value::as_str) {
                    out.push((reference, name));
                }
            }
        }
        out
    }

    /// What one raw item says about the revision it is: `None` when it has
    /// no string name or no string id.
    pub fn listed(&self, raw: &Value) -> Option<Listed> {
        let name = self.key_of(raw)?;
        let id = match raw.get(self.id_key).and_then(Value::as_str) {
            Some(id) => id.to_string(),
            None if !self.uses_id() => String::new(),
            None => return None,
        };
        let revision = self
            .revision_key
            .and_then(|k| raw.get(k))
            .and_then(Value::as_u64);
        let names = self
            .referenced(raw)
            .into_iter()
            .map(|(r, n)| (r.to, n.to_string()))
            .collect();
        Some(Listed {
            name,
            id,
            revision,
            names,
        })
    }

    /// The raw items a snapshot is built from. For a collection that lists
    /// every revision, that is the highest revision of each name; an item
    /// without an integer revision, or two items with one name and one
    /// revision, is an error, because nothing says which one is current.
    /// For any other collection two items with one name are an error. The
    /// message gives the item index and never the name.
    pub fn current(&self, mut raw: Vec<Value>) -> Result<Vec<Value>, String> {
        if let Some(archived) = self.archived {
            raw.retain(|v| !archived(v));
        }
        let mut best: BTreeMap<String, (Option<u64>, usize)> = BTreeMap::new();
        // Copies of one key that are all kept: locked ones with other content.
        let mut kept: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (i, item) in raw.iter().enumerate() {
            let Some(name) = self.key_of(item) else {
                continue;
            };
            let revision = self
                .revision_key
                .and_then(|k| item.get(k))
                .and_then(Value::as_u64);
            if self.every_revision_listed && revision.is_none() {
                return Err(format!("item {i} has no integer revision"));
            }
            let copies = kept.get(&name).map(Vec::as_slice).unwrap_or_default();
            match best.get(&name) {
                None => {
                    best.insert(name.clone(), (revision, i));
                    kept.insert(name, vec![i]);
                }
                Some(_)
                    if self.same_name_twice
                        && copies.iter().any(|at| self.same_object(&raw[*at], item)) => {}
                Some(_)
                    if !self.every_revision_listed
                        && self.is_locked(item)
                        && copies.iter().all(|at| self.is_locked(&raw[*at])) =>
                {
                    kept.entry(name).or_default().push(i);
                }
                Some(_) if !self.every_revision_listed => {
                    return Err(format!("item {i} has the name of an earlier item"));
                }
                Some((earlier, _)) if *earlier == revision => {
                    return Err(format!(
                        "item {i} has the name and the revision of an earlier item"
                    ));
                }
                Some((earlier, _)) if *earlier < revision => {
                    best.insert(name.clone(), (revision, i));
                    kept.insert(name, vec![i]);
                }
                Some(_) => {}
            }
        }
        let keep: Vec<bool> = raw
            .iter()
            .enumerate()
            .map(|(i, item)| match self.key_of(item) {
                Some(name) => kept.get(&name).is_some_and(|at| at.contains(&i)),
                None => true,
            })
            .collect();
        let mut keep = keep.into_iter();
        Ok(raw
            .into_iter()
            .filter(|_| keep.next().unwrap_or(false))
            .collect())
    }

    /// True when two raw items have the same canonical form.
    fn same_object(&self, a: &Value, b: &Value) -> bool {
        self.canonical_one(a.clone()) == self.canonical_one(b.clone())
    }

    /// Canonical form of the current items: without the keys the server
    /// assigns (`strip` at the top level, the id and revision of each
    /// reference), sorted by name and then by the item's JSON text.
    pub fn canonicalize(&self, mut items: Vec<Value>) -> Vec<Value> {
        if let Some(archived) = self.archived {
            items.retain(|v| !archived(v));
        }
        let mut items: Vec<Value> = items.into_iter().map(|v| self.canonical_one(v)).collect();
        items.sort_by_cached_key(|v| (self.key_of(v).unwrap_or_default(), v.to_string()));
        items
    }

    /// The canonical form of one item, also of one `archived` leaves out
    /// of a listing.
    pub fn canonical_one(&self, mut item: Value) -> Value {
        {
            let item = &mut item;
            if let Some(fields) = item.as_object_mut() {
                for key in self.strip {
                    fields.remove(*key);
                }
                if let Some(keep) = self.keep {
                    fields.retain(|key, _| keep.contains(&key.as_str()));
                }
            }
            crate::snapshot::hide_secret_values(item, self.secrets);
            for reference in self.refs {
                let _ = each_mut(item, &parts(reference.path), &mut |holder| {
                    holder.remove(reference.id_key);
                    if let Some(key) = reference.revision_key {
                        holder.remove(key);
                    }
                    Ok(())
                });
            }
        }
        item
    }

    /// The body of a create or update: the canonical object with the id and
    /// revision of every reference filled in from `known`, which answers for
    /// a collection name and an object name. A reference to a name `known`
    /// does not have is an error, because the API drops a reference that
    /// comes without an id (seen live). Messages never quote the object.
    pub fn write_body(
        &self,
        object: &Value,
        known: &dyn Fn(&str, &str) -> Option<Known>,
    ) -> Result<Value, String> {
        if object.as_object().is_none() {
            return Err("the object to write must be a JSON object".to_string());
        }
        if self.name_of(object).is_none_or(str::is_empty) {
            return Err(format!("the object has no `{}`", self.name_key));
        }
        let body = self.canonical_one(object.clone());
        self.fill_refs(body, known)
    }

    /// `body` with the id and revision of every reference filled in from
    /// `known`, as for `write_body`; the body of an update, which may hold
    /// no name, is sent this way.
    pub fn fill_refs(
        &self,
        mut body: Value,
        known: &dyn Fn(&str, &str) -> Option<Known>,
    ) -> Result<Value, String> {
        if body.as_object().is_none() {
            return Err("the object to write must be a JSON object".to_string());
        }
        for reference in self.refs {
            each_mut(&mut body, &parts(reference.path), &mut |holder| {
                let Some(name) = holder.get(reference.name_key).and_then(Value::as_str) else {
                    return Err(format!(
                        "a reference under `{}` has no `{}`",
                        reference.path, reference.name_key
                    ));
                };
                let Some((id, revision)) = known(reference.to, name) else {
                    return Err(format!(
                        "a reference under `{}` names an object of `{}` whose id in the tenant \
                         is not known",
                        reference.path, reference.to
                    ));
                };
                holder.insert(reference.id_key.to_string(), Value::from(id));
                if let (Some(key), Some(revision)) = (reference.revision_key, revision) {
                    holder.insert(key.to_string(), Value::from(revision));
                }
                Ok(())
            })?;
        }
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;

    fn topics() -> &'static TenantCollection {
        AIRS.collection("topics").unwrap()
    }

    fn profiles() -> &'static TenantCollection {
        AIRS.collection("profiles").unwrap()
    }

    fn profile(name: &str, revision: u64, topics: &[&str]) -> Value {
        let refs: Vec<Value> = topics
            .iter()
            .map(|t| json!({"topic_name": (*t), "topic_id": (format!("id-{t}")), "revision": 4, "severity": "medium"}))
            .collect();
        json!({
            "profile_name": name,
            "profile_id": (format!("id-{name}-{revision}")),
            "revision": revision,
            "active": true,
            "tsg_id": "1",
            "csp_id": "2",
            "created_by": "a@example.com",
            "updated_by": "a@example.com",
            "last_modified_ts": "2026-01-01T00:00:00Z",
            "policy": {
                "dlp-data-profiles": [],
                "ai-security-profiles": [{
                    "model-type": "default",
                    "model-configuration": {
                        "latency": {"max-inline-latency": 5},
                        "model-protection": [
                            {"name": "prompt-injection", "action": "block"},
                            {"name": "topic-guardrails", "action": "block",
                             "topic-list": [{"action": "block", "topic": refs}]}
                        ]
                    }
                }]
            }
        })
    }

    #[test]
    fn every_api_and_collection_has_a_plain_unique_name() {
        let plain = |s: &str| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        };
        for (i, a) in TENANT_APIS.iter().enumerate() {
            assert!(plain(a.name), "{}", a.name);
            assert!(a.base_url.starts_with("https://"));
            assert!(!a.base_url.ends_with('/'));
            assert!(TENANT_APIS[..i].iter().all(|b| b.name != a.name));
            for (j, c) in a.collections.iter().enumerate() {
                assert!(plain(c.name), "{}", c.name);
                assert!(a.collections[..j].iter().all(|d| d.name != c.name));
                assert_eq!(c.creates, !c.create_path.is_empty(), "{}", c.name);
                assert_eq!(c.changes, !c.update_path.is_empty(), "{}", c.name);
                assert_eq!(c.deletes, !c.delete_path.is_empty(), "{}", c.name);
                let paths = [c.list_path, c.create_path, c.update_path, c.delete_path];
                for path in paths.into_iter().filter(|p| !p.is_empty()) {
                    assert!(!path.ends_with('/'), "{path}");
                    let rest = path.strip_prefix(a.prefix);
                    assert!(
                        rest.is_some_and(|r| r.is_empty() || r.starts_with('/')),
                        "{path} is not under {}",
                        a.prefix
                    );
                }
                assert!(a.prefix.starts_with('/') && !a.prefix.ends_with('/'));
                if c.uses_id() {
                    assert!(!c.id_key.is_empty(), "{} names objects by an id", c.name);
                }
                if c.create_reply == Reply::Id {
                    assert!(!c.id_key.is_empty(), "{}", c.name);
                }
            }
        }
    }

    #[test]
    fn a_collection_comes_after_the_collections_it_refers_to() {
        for a in TENANT_APIS {
            for (i, c) in a.collections.iter().enumerate() {
                for r in c.refs {
                    let at = a.collections.iter().position(|d| d.name == r.to);
                    assert!(at.is_some_and(|at| at < i), "{} -> {}", c.name, r.to);
                }
            }
        }
    }

    #[test]
    fn no_tenant_api_path_reads_or_writes_api_keys() {
        for api in TENANT_APIS {
            for c in api.collections {
                for path in [c.list_path, c.create_path, c.update_path, c.delete_path] {
                    assert!(!path.to_ascii_lowercase().contains("apikey"), "{path}");
                }
            }
        }
    }

    /// The token goes to every host named here, so the list is pinned.
    #[test]
    fn the_tenant_api_hosts_are_exactly_the_known_ones() {
        let hosts: Vec<(&str, &str, &str)> = TENANT_APIS
            .iter()
            .map(|a| (a.name, a.base_url, a.prefix))
            .collect();
        assert_eq!(
            hosts,
            [
                ("airs", "https://api.sase.paloaltonetworks.com", "/aisec"),
                (
                    "setup",
                    "https://api.strata.paloaltonetworks.com",
                    "/config/setup/v1"
                ),
                ("dlp", "https://api.dlp.paloaltonetworks.com", "/v2/api"),
                (
                    "iot",
                    "https://api.strata.paloaltonetworks.com",
                    "/iot/pub/v1"
                ),
                (
                    "log-forwarding",
                    "https://api.sase.paloaltonetworks.com",
                    "/logging-service/logforwarding/v1"
                ),
                (
                    "posture",
                    "https://api.strata.paloaltonetworks.com",
                    "/posture/checks/v1"
                ),
                ("iam", "https://api.sase.paloaltonetworks.com", "/iam/v1"),
            ]
        );
    }

    /// Two APIs on one host must not share a path prefix, or the requests
    /// of one would be taken for the other's.
    #[test]
    fn no_two_tenant_apis_on_one_host_share_a_path_prefix() {
        for (i, a) in TENANT_APIS.iter().enumerate() {
            for b in &TENANT_APIS[..i] {
                if a.base_url != b.base_url {
                    continue;
                }
                let nested = |x: &str, y: &str| {
                    x.strip_prefix(y)
                        .is_some_and(|r| r.is_empty() || r.starts_with('/'))
                };
                assert!(!nested(a.prefix, b.prefix) && !nested(b.prefix, a.prefix));
                assert!(
                    !a.prefix.starts_with("/config/") || a.name == SETUP.name,
                    "{} shares the path of the config API",
                    a.name
                );
            }
        }
    }

    #[test]
    fn nameless_items_are_kept_and_sorted_by_their_json_text() {
        let a = json!({"description": "a"});
        let b = json!({"description": "b"});
        let named = json!({"topic_name": "n", "topic_id": "x", "revision": 1});
        let raw = vec![b.clone(), named.clone(), a.clone()];
        let current = topics().current(raw).unwrap();
        assert_eq!(current.len(), 3);
        let out = topics().canonicalize(current);
        assert_eq!(out, vec![a.clone(), b.clone(), json!({"topic_name": "n"})]);
        let again = topics().canonicalize(vec![a.clone(), named, b.clone()]);
        assert_eq!(out, again);
        let both = profiles().current(vec![a.clone(), b.clone()]).unwrap();
        assert_eq!(both, vec![a, b]);
    }

    #[test]
    fn two_items_with_one_name_sort_by_their_json_text() {
        let one = json!({"topic_name": "n", "description": "1"});
        let two = json!({"topic_name": "n", "description": "2"});
        let out = topics().canonicalize(vec![two.clone(), one.clone()]);
        assert_eq!(out, vec![one, two]);
    }

    #[test]
    fn a_topic_loses_every_key_the_server_assigns() {
        let raw = json!({"topic_name": "t", "topic_id": "x", "revision": 2, "active": true,
            "description": "d", "examples": ["e"], "created_ts": "2026-01-01T00:00:00Z",
            "last_modified_ts": "2026-01-01T00:00:00Z", "created_by": "a@example.com",
            "updated_by": "a@example.com", "csp_id": "1", "tsg_id": "2"});
        assert_eq!(
            topics().canonicalize(vec![raw]),
            vec![json!({"topic_name": "t", "active": true, "description": "d", "examples": ["e"]})]
        );
    }

    #[test]
    fn a_reference_without_a_name_is_not_a_reference_and_cannot_be_written() {
        let p = json!({"profile_name": "a", "policy": {"ai-security-profiles": [{
            "model-configuration": {"model-protection": [
                {"name": "topic-guardrails", "topic-list": [{"action": "block",
                    "topic": [{"severity": "medium"}]}]}
            ]}
        }]}});
        assert!(profiles().referenced(&p).is_empty());
        let e = profiles()
            .write_body(&p, &|_, _| Some((String::new(), None)))
            .unwrap_err();
        assert_eq!(
            e,
            "a reference under \
             `policy.ai-security-profiles.model-configuration.model-protection.topic-list.topic` \
             has no `topic_name`"
        );
    }

    #[test]
    fn write_body_refuses_an_empty_name() {
        let e = topics()
            .write_body(&json!({"topic_name": ""}), &|_, _| None)
            .unwrap_err();
        assert_eq!(e, "the object has no `topic_name`");
    }

    #[test]
    fn write_body_leaves_out_a_revision_the_tenant_did_not_give() {
        let stored = profiles()
            .canonicalize(vec![profile("a", 3, &["t"])])
            .pop()
            .unwrap();
        let body = profiles()
            .write_body(&stored, &|_, _| Some(("id-1".to_string(), None)))
            .unwrap();
        let topic = &body["policy"]["ai-security-profiles"][0]["model-configuration"]
            ["model-protection"][1]["topic-list"][0]["topic"][0];
        assert_eq!(
            topic.to_string(),
            r#"{"severity":"medium","topic_id":"id-1","topic_name":"t"}"#
        );
    }

    #[test]
    fn canonicalize_strips_server_keys_and_reference_ids_and_sorts_by_name() {
        let items = vec![profile("b", 2, &["t"]), profile("a", 1, &[])];
        let out = profiles().canonicalize(items);
        assert_eq!(profiles().name_of(&out[0]), Some("a"));
        let text = out[1].to_string();
        for gone in [
            "profile_id",
            "tsg_id",
            "csp_id",
            "created_by",
            "updated_by",
            "last_modified_ts",
            "topic_id",
            "revision",
        ] {
            assert!(!text.contains(gone), "{gone} in {text}");
        }
        assert!(text.contains("\"topic_name\":\"t\""));
        assert!(text.contains("\"severity\":\"medium\""));
        assert!(text.contains("\"active\":true"));
    }

    #[test]
    fn two_listing_orders_give_the_same_canonical_items() {
        let a = vec![profile("b", 2, &["t"]), profile("a", 1, &[])];
        let b = vec![profile("a", 1, &[]), profile("b", 2, &["t"])];
        assert_eq!(profiles().canonicalize(a), profiles().canonicalize(b));
    }

    #[test]
    fn a_null_topic_list_is_left_alone() {
        let p = json!({"profile_name": "a", "policy": {"ai-security-profiles": [{
            "model-configuration": {"model-protection": [
                {"name": "topic-guardrails", "topic-list": [{"action": "block", "topic": null}]}
            ]}
        }]}});
        let out = profiles().canonicalize(vec![p.clone()]);
        assert!(out[0].to_string().contains("\"topic\":null"));
        assert!(profiles().referenced(&p).is_empty());
    }

    #[test]
    fn current_keeps_the_highest_revision_of_each_name() {
        let raw = vec![
            profile("a", 3, &[]),
            profile("b", 1, &[]),
            profile("a", 1, &[]),
            profile("a", 2, &[]),
        ];
        let out = profiles().current(raw).unwrap();
        let seen: Vec<(String, u64)> = out
            .iter()
            .map(|v| {
                (
                    v["profile_name"].as_str().unwrap().to_string(),
                    v["revision"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(seen, [("a".to_string(), 3), ("b".to_string(), 1)]);
    }

    #[test]
    fn current_refuses_a_listing_that_does_not_say_which_revision_is_latest() {
        let twice = vec![profile("a", 2, &[]), profile("a", 2, &[])];
        let e = profiles().current(twice).unwrap_err();
        assert_eq!(e, "item 1 has the name and the revision of an earlier item");
        let mut bare = profile("a", 1, &[]);
        bare.as_object_mut().unwrap().remove("revision");
        let e = profiles().current(vec![bare]).unwrap_err();
        assert_eq!(e, "item 0 has no integer revision");
    }

    #[test]
    fn current_refuses_two_topics_with_one_name() {
        let t = json!({"topic_name": "t", "topic_id": "x", "revision": 1});
        let e = topics().current(vec![t.clone(), t]).unwrap_err();
        assert_eq!(e, "item 1 has the name of an earlier item");
    }

    #[test]
    fn listed_gives_the_id_the_revision_and_the_names_referred_to() {
        let l = profiles().listed(&profile("a", 3, &["t", "u"])).unwrap();
        assert_eq!(l.name, "a");
        assert_eq!(l.id, "id-a-3");
        assert_eq!(l.revision, Some(3));
        assert_eq!(
            l.names,
            [("topics", "t".to_string()), ("topics", "u".to_string())]
        );
        assert!(profiles().listed(&json!({"profile_name": "a"})).is_none());
    }

    #[test]
    fn write_body_fills_the_id_and_revision_of_each_reference() {
        let stored = profiles()
            .canonicalize(vec![profile("a", 3, &["t"])])
            .pop()
            .unwrap();
        let known = |c: &str, n: &str| {
            (c == "topics" && n == "t")
                .then(|| ("11111111-2222-3333-4444-555555555555".to_string(), Some(7)))
        };
        let body = profiles().write_body(&stored, &known).unwrap();
        let topic = &body["policy"]["ai-security-profiles"][0]["model-configuration"]
            ["model-protection"][1]["topic-list"][0]["topic"][0];
        assert_eq!(
            topic.to_string(),
            r#"{"revision":7,"severity":"medium","topic_id":"11111111-2222-3333-4444-555555555555","topic_name":"t"}"#
        );
        assert!(body.get("profile_id").is_none());
        assert!(body.get("revision").is_none());
    }

    #[test]
    fn write_body_drops_server_keys_a_hand_written_object_still_has() {
        let body = profiles()
            .write_body(&profile("a", 3, &[]), &|_, _| None)
            .unwrap();
        assert!(body.get("profile_id").is_none());
        assert!(body.get("tsg_id").is_none());
    }

    #[test]
    fn write_body_refuses_a_reference_it_cannot_fill_and_never_quotes_the_object() {
        let stored = profiles()
            .canonicalize(vec![profile("secret-name", 3, &["secret-topic"])])
            .pop()
            .unwrap();
        let e = profiles().write_body(&stored, &|_, _| None).unwrap_err();
        assert!(e.contains("whose id in the tenant is not known"), "{e}");
        assert!(!e.contains("secret"), "{e}");
        let e = profiles()
            .write_body(&json!({"policy": {}}), &|_, _| None)
            .unwrap_err();
        assert_eq!(e, "the object has no `profile_name`");
        let e = topics().write_body(&json!([1]), &|_, _| None).unwrap_err();
        assert_eq!(e, "the object to write must be a JSON object");
    }

    fn setup(name: &str) -> &'static TenantCollection {
        SETUP.collection(name).unwrap()
    }

    /// The setup API as an import may use it: what is config, what is
    /// locked, what is never deleted, and what a write sends.
    #[test]
    fn the_setup_collections_say_what_is_written_and_what_never_is() {
        let names: Vec<&str> = SETUP.collections.iter().map(|c| c.name).collect();
        assert_eq!(names, ["labels", "snippets", "folders"]);
        assert_eq!(SETUP.paging, Paging::OffsetWithTotal);
        assert_eq!(
            (SETUP.effect, AIRS.effect),
            (Effect::Unknown, Effect::AtOnce)
        );
        let deletes: Vec<bool> = SETUP.collections.iter().map(|c| c.deletes).collect();
        assert_eq!(deletes, [false, false, false]);

        let folders = setup(SETUP_FOLDERS);
        assert!(folders.is_folders);
        assert_eq!(folders.detail, ["description", "labels", "snippets"]);
        assert!(folders.holds(&json!({"name": "a", "type": "container"})));
        assert!(folders.holds(&json!({"name": "a", "type": "cloud"})));
        assert!(!folders.holds(&json!({"name": "0001", "type": "on-prem"})));
        assert!(!folders.holds(&json!({"name": "a"})));
        for resource in [
            json!({"name": "000000000000009", "type": "cloud", "serial_number": "000000000000009"}),
            json!({"name": "r", "type": "container", "device_only": true}),
            json!({"name": "r", "type": "example-new-type", "model": "example-model"}),
            json!({"name": "r", "type": "cloud", "model": "example-model"}),
        ] {
            assert!(!folders.holds(&resource), "{resource:?}");
            assert_eq!(
                folders.holds(&resource),
                crate::folders::is_config_folder(&resource)
            );
        }
        for locked in [
            json!({"name": "All", "parent": "", "type": "container"}),
            json!({"name": "Root", "type": "container"}),
            json!({"name": "Root", "parent": null, "type": "container"}),
            json!({"name": "Mobile Users", "parent": "x", "type": "cloud"}),
            json!({"name": "Prisma Access", "parent": "All", "type": "container"}),
            json!({"name": "ngfw-shared", "parent": "All", "type": "container"}),
            json!({"name": "Mobile Users Container", "parent": "x", "type": "container"}),
        ] {
            assert!(folders.is_locked(&locked), "{locked:?}");
        }
        assert!(
            !folders.is_locked(&json!({"name": "Branch", "parent": "All", "type": "container"}))
        );
        assert_eq!(
            folders.updates,
            Some(&["description", "labels", "snippets"][..])
        );
        assert_eq!(folders.parent_key, Some("parent"));
        let full = json!({"name": "b", "parent": "All", "type": "container", "display_name": "B",
                          "description": "d", "labels": ["l"], "snippets": ["s"]});
        assert_eq!(
            folders.sent(&full),
            json!({"name": "b", "parent": "All", "description": "d", "labels": ["l"],
                   "snippets": ["s"]})
        );
        assert_eq!(
            folders.named(&full),
            [("labels", "labels", "l"), ("snippets", "snippets", "s")]
        );

        let detailed = json!({"id": "i", "name": "b", "parent": "All", "type": "container",
                              "description": "d", "children": ["000000000000001"],
                              "serial_number": "000000000000001", "model": "m",
                              "devices": ["000000000000001"], "last_update": "t"});
        assert_eq!(
            folders.canonicalize(vec![detailed]),
            [json!({"name": "b", "parent": "All", "type": "container", "description": "d"})],
            "only the allowlisted keys of a folder reach a snapshot"
        );

        let snippets = setup(SETUP_SNIPPETS);
        assert_eq!(
            snippets.canonicalize(vec![json!({"name": "s", "type": "custom", "owner": "x"})]),
            [json!({"name": "s", "type": "custom"})]
        );
        assert!(snippets.is_locked(&json!({"name": "x", "type": "predefined"})));
        assert!(snippets.is_locked(&json!({"name": "x", "type": "readonly"})));
        assert!(snippets.is_locked(&json!({"name": "predefined-snippet"})));
        assert!(!snippets.is_locked(&json!({"name": "mine", "enable_prefix": false})));
        assert!(!snippets.is_locked(&json!({"name": "mine", "type": "custom"})));
        // A type this version does not know locks the snippet.
        assert!(snippets.is_locked(&json!({"name": "x", "type": "shared"})));
        assert!(snippets.is_locked(&json!({"name": "x", "type": null})));
        assert!(snippets.is_locked(&json!({"name": "x", "type": ""})));
        let listed = json!({"id": "i", "name": "mine", "description": "d", "labels": ["l"],
                            "enable_prefix": false, "last_update": "t", "created_in": "t",
                            "shared_in": "local", "folders": [{"id": "f", "name": "All"}]});
        assert_eq!(
            snippets.canonicalize(vec![listed.clone()]),
            [json!({"name": "mine", "description": "d", "labels": ["l"], "enable_prefix": false})]
        );
        assert_eq!(
            snippets.sent(&listed),
            json!({"name": "mine", "description": "d", "labels": ["l"]})
        );
        assert_eq!(
            setup("labels").sent(&json!({"name": "l", "x": 1})),
            json!({"name": "l", "x": 1})
        );
    }

    fn product(api: &str, name: &str) -> &'static TenantCollection {
        super::api(api).unwrap().collection(name).unwrap()
    }

    /// The raw items of a product fixture, as the listing gives them.
    fn raw(api: &str, name: &str) -> Vec<Value> {
        let c = product(api, name);
        let mut body = json::parse(fixtures::body(api, name)).unwrap();
        match (&mut body, c.list_key) {
            (Value::Array(items), _) => std::mem::take(items),
            (other, key) => match other.get_mut(key).map(Value::take) {
                Some(Value::Array(items)) => items,
                _ => panic!("{api}/{name}: no item array"),
            },
        }
    }

    /// What each collection of the APIs of item 26 lets an import do, and
    /// why when it does not.
    #[test]
    fn the_product_apis_say_what_is_written_and_what_never_is() {
        let table: Vec<(&str, &str, bool, bool, bool)> = TENANT_APIS[2..]
            .iter()
            .flat_map(|a| {
                a.collections
                    .iter()
                    .map(move |c| (a.name, c.name, c.creates, c.changes, c.deletes))
            })
            .collect();
        assert_eq!(
            table,
            [
                ("dlp", "data-patterns", true, true, true),
                ("dlp", "dictionaries", false, false, false),
                ("dlp", "document-types", false, false, false),
                ("dlp", "edm-datasets", false, false, false),
                ("dlp", "data-profiles", true, true, false),
                ("dlp", "data-filtering-profiles", false, true, false),
                ("dlp", "peripherals", true, true, true),
                ("dlp", "endpoint-policies", true, true, true),
                ("dlp", "ocr", false, true, false),
                ("iot", "groups", true, true, true),
                ("iot", "sites", true, true, true),
                ("iot", "network-segments", true, false, true),
                ("iot", "subnets", true, true, true),
                ("iot", "custom-attributes", false, false, false),
                ("log-forwarding", "syslog-profiles", true, true, true),
                ("log-forwarding", "https-profiles", true, true, true),
                ("log-forwarding", "email-profiles", true, true, true),
                ("posture", "checks", true, true, true),
                ("iam", "custom-roles", true, true, false),
            ]
        );
        for a in &TENANT_APIS[2..] {
            let effect = match a.name {
                "iam" => Effect::Access,
                _ => Effect::Unknown,
            };
            assert_eq!(a.effect, effect, "{}", a.name);
            assert_eq!(a.absent_when, [403, 404], "{}", a.name);
            for c in a.collections {
                let refuses = !(c.creates && c.changes && c.deletes);
                assert_eq!(refuses, !c.reason.is_empty(), "{}/{}", a.name, c.name);
            }
        }
        assert_eq!(
            product("dlp", "ocr").paging,
            Some(Paging::Single {
                size: None,
                count: None
            })
        );
        assert_eq!(
            product("iot", "subnets").paging,
            Some(Paging::Offset {
                limit: "pagelength"
            })
        );
    }

    #[test]
    fn a_predefined_or_parent_managed_object_is_locked() {
        let patterns = product("dlp", "data-patterns");
        assert!(patterns.is_locked(&json!({"name": "p", "type": "predefined"})));
        assert!(patterns.is_locked(&json!({"name": "p", "type": "file_property"})));
        assert!(patterns.is_locked(&json!({"name": "p"})));
        assert!(
            patterns.is_locked(&json!({"name": "p", "type": "custom", "is_parent_managed": true}))
        );
        assert!(
            patterns.is_locked(&json!({"name": "p", "type": "custom", "is_parent_managed": "yes"}))
        );
        assert!(!patterns
            .is_locked(&json!({"name": "p", "type": "custom", "is_parent_managed": false})));
        assert!(
            !patterns.is_locked(&json!({"name": "p", "type": "custom", "is_parent_managed": null}))
        );
        let checks = product("posture", "checks");
        assert!(checks.is_locked(&json!({"name": "c", "type": "predefined"})));
        assert!(checks.is_locked(&json!({"name": "c"})));
        assert!(!checks.is_locked(&json!({"name": "c", "type": "custom"})));
        let filtering = product("dlp", "data-filtering-profiles");
        assert!(
            filtering.is_locked(&json!({"name": "f", "type": "custom", "is_parent_managed": true}))
        );
        assert!(filtering.is_locked(&json!({"name": "f", "type": "dlp"})));
        assert!(filtering.is_locked(&json!({"name": "f"})));
        assert!(!filtering.is_locked(&json!({"name": "f", "type": "custom"})));
    }

    /// Every collection of an API with a secret field hides it in a
    /// snapshot, and the fixture holds a value there, so the check is not
    /// empty.
    #[test]
    fn no_secret_of_any_secret_bearing_tenant_collection_reaches_the_snapshot() {
        let mut checked = Vec::new();
        for a in TENANT_APIS {
            for c in a.collections.iter().filter(|c| !c.secrets.is_empty()) {
                let items = raw(a.name, c.name);
                assert!(
                    items.iter().any(|v| c.has_secret(v)),
                    "{}/{}",
                    a.name,
                    c.name
                );
                let text = format!("{:?}", c.canonicalize(c.current(items).unwrap()));
                assert!(!text.contains("example-secret-value"), "{text}");
                assert!(text.contains(crate::snapshot::SECRET_PLACEHOLDER), "{text}");
                checked.push(c.name);
            }
        }
        assert_eq!(
            checked,
            ["peripherals", "syslog-profiles", "https-profiles"]
        );
    }

    #[test]
    fn a_log_forwarding_profile_is_named_by_its_display_name() {
        let syslog = product("log-forwarding", "syslog-profiles");
        let items = syslog.canonicalize(raw("log-forwarding", "syslog-profiles"));
        assert_eq!(syslog.name_of(&items[0]), Some("example-syslog"));
        assert!(items[0].get("profileId").is_none() && items[0].get("status").is_none());
        assert_eq!(
            items[0]["destination"]["profileToken"].as_str(),
            Some(crate::snapshot::SECRET_PLACEHOLDER)
        );
        assert_eq!(syslog.name_of(&json!({"destination": "x"})), None);
        assert_eq!(
            syslog.name_of(&json!({"destination": {"displayName": 1}})),
            None
        );
        let listed = syslog
            .listed(&raw("log-forwarding", "syslog-profiles")[0])
            .unwrap();
        assert_eq!(listed.id, "00000000-0000-0000-0000-0000000000e1");
        assert!(syslog.uses_id());
    }

    #[test]
    fn a_site_id_becomes_the_site_name_and_the_top_group_goes() {
        let names = |from: &str, id: &str| match (from, id) {
            ("sites", "32") => Some("example-site".to_string()),
            _ => None,
        };
        let segments = product("iot", "network-segments");
        let mut items = raw("iot", "network-segments");
        segments.localize(&mut items, &names).unwrap();
        let out = segments.canonicalize(items);
        assert_eq!(
            out,
            [
                json!({"name": "example-segment", "description": "An example segment",
                    "site": "example-site"})
            ],
            "no firewall serial number and no server id reaches a snapshot"
        );
        let mut unknown = vec![json!({"name": "s", "siteid": "99"})];
        assert_eq!(
            segments.localize(&mut unknown, &names).unwrap_err(),
            "item 0 names an object of `sites` by an id its listing does not hold"
        );
        let mut empty = vec![
            json!({"name": "s", "siteid": ""}),
            json!({"name": "t", "siteid": null}),
        ];
        segments.localize(&mut empty, &names).unwrap();
        assert_eq!(empty, [json!({"name": "s"}), json!({"name": "t"})]);

        let groups = product("iot", "groups");
        let mut items = raw("iot", "groups");
        items.retain(|v| groups.holds(v));
        groups.localize(&mut items, &names).unwrap();
        assert_eq!(
            groups.canonicalize(items),
            [
                json!({"name": "example-country", "parent": "example-region"}),
                json!({"name": "example-region"}),
            ]
        );
        assert!(!groups.holds(&json!({"name": "example-tenant", "type": "root"})));
        assert!(!groups.holds(&json!({"name": "example-site", "type": "site"})));
    }

    #[test]
    fn a_subnet_listed_once_per_segment_is_one_object() {
        let subnets = product("iot", "subnets");
        let current = subnets.current(raw("iot", "subnets")).unwrap();
        assert_eq!(current.len(), 2);
        let mut differing = raw("iot", "subnets");
        differing[2]
            .as_object_mut()
            .unwrap()
            .insert("description".to_string(), Value::from("another"));
        assert_eq!(
            subnets.current(differing).unwrap_err(),
            "item 2 has the name of an earlier item"
        );
        let sites = product("iot", "sites");
        let twice = vec![json!({"external_id": "s"}), json!({"external_id": "s"})];
        assert!(sites.current(twice).is_err(), "only subnets merge copies");
    }

    #[test]
    fn an_id_of_another_object_is_found_at_any_depth() {
        let profiles = product("dlp", "data-profiles");
        let listed = profiles.canonicalize(raw("dlp", "data-profiles"));
        assert!(profiles.holds_ids(&listed[0]));
        assert!(!profiles.holds_ids(&json!({"name": "p", "detection_rules": []})));
        assert!(!profiles.holds_ids(&json!({"name": "p", "data_profile_id": null})));
        assert!(profiles.holds_ids(&json!({"name": "p", "a": [{"b": {"edm_dataset_id": "1"}}]})));
        let patterns = product("dlp", "data-patterns");
        assert!(!patterns.holds_ids(&json!({"name": "p", "x": {"id": "1"}})));
    }

    #[test]
    fn an_update_sends_its_own_keys_and_ids_have_a_shape() {
        let roles = product("iam", "custom-roles");
        let role = roles.canonicalize(raw("iam", "custom-roles")).remove(0);
        assert!(role.get("name").is_some());
        assert!(roles.sent_for(true, &role).get("name").is_none());
        assert!(roles.sent_for(false, &role).get("label").is_some());
        assert!(!roles.uses_id() && roles.usable_id(""));
        let patterns = product("dlp", "data-patterns");
        assert!(patterns.usable_id("1001") && patterns.usable_id("a-b_c.d"));
        for bad in ["", ".x", "a/b", "a?b", "1%2F", &"1".repeat(129)] {
            assert!(!patterns.usable_id(bad), "{bad}");
        }
        assert!(!AIRS.collection("topics").unwrap().usable_id("1001"));
        let filtering = product("dlp", "data-filtering-profiles");
        let f = filtering
            .canonicalize(raw("dlp", "data-filtering-profiles"))
            .remove(0);
        assert!(filtering.sent_for(true, &f).get("name").is_none());
    }

    /// Every key the server assigns is in the fixture and is gone from the
    /// snapshot form, and each collection names its objects by the key the
    /// spec gives, so the fixture names come out as they went in.
    #[test]
    fn every_server_key_of_a_product_fixture_is_stripped_and_the_names_are_kept() {
        let table: &[(&str, &str, &[&str], &[&str])] = &[
            (
                "dlp",
                "data-patterns",
                &["id", "version", "tenant_id", "audit_metadata"],
                &["example-credit-card", "example-employee-id"],
            ),
            (
                "dlp",
                "dictionaries",
                &["id", "version", "audit_metadata"],
                &["example-dictionary"],
            ),
            (
                "dlp",
                "document-types",
                &["id", "version", "audit_metadata"],
                &["example-contract"],
            ),
            (
                "dlp",
                "edm-datasets",
                &["id", "tenant_id", "audit_metadata", "index_status"],
                &["example-dataset"],
            ),
            (
                "dlp",
                "data-profiles",
                &["id", "version", "tenant_id", "audit_metadata"],
                &["example-profile"],
            ),
            (
                "dlp",
                "data-filtering-profiles",
                &["id", "version", "tenant_id", "audit_metadata"],
                &["example-profile"],
            ),
            (
                "dlp",
                "peripherals",
                &["id", "version", "audit_metadata"],
                &["example-usb"],
            ),
            (
                "dlp",
                "endpoint-policies",
                &["id", "audit_metadata"],
                &["example-endpoint-policy"],
            ),
            (
                "dlp",
                "ocr",
                &["audit_metadata"],
                &["ngfw", "prisma-access"],
            ),
            (
                "iot",
                "groups",
                &["type", "path"],
                &["example-country", "example-region"],
            ),
            (
                "iot",
                "sites",
                &["siteid", "segmentIdsList"],
                &["example-lab", "example-site"],
            ),
            (
                "iot",
                "network-segments",
                &[
                    "_id",
                    "segmentId",
                    "tenantid",
                    "siteCreation",
                    "firewall",
                    "firewallsList",
                    "siteid",
                ],
                &["example-segment"],
            ),
            (
                "iot",
                "subnets",
                &["segmentId", "parent", "siteid"],
                &["192.0.2.0/24", "198.51.100.0/24"],
            ),
            (
                "iot",
                "custom-attributes",
                &["customAttributeId"],
                &["example-owner"],
            ),
            (
                "log-forwarding",
                "syslog-profiles",
                &["profileId", "status"],
                &["example-syslog"],
            ),
            (
                "log-forwarding",
                "https-profiles",
                &["profileId", "status"],
                &["example-basic", "example-splunk"],
            ),
            (
                "log-forwarding",
                "email-profiles",
                &["profileId", "status"],
                &["example-email"],
            ),
            (
                "posture",
                "checks",
                &["id", "created_at", "updated_at"],
                &["example-custom-check", "example-predefined-check"],
            ),
            (
                "iam",
                "custom-roles",
                &["id", "tsg_id", "aggregated_permissions"],
                &["example_viewer"],
            ),
        ];
        let names = |from: &str, id: &str| match (from, id) {
            ("sites", "32") => Some("example-site".to_string()),
            _ => None,
        };
        let covered: Vec<(&str, &str)> = table.iter().map(|(a, c, _, _)| (*a, *c)).collect();
        let all: Vec<(&str, &str)> = fixtures::PRODUCTS
            .iter()
            .map(|(a, c, _)| (*a, *c))
            .collect();
        assert_eq!(covered, all);
        for (api, name, server, expected) in table {
            let c = product(api, name);
            let mut items = raw(api, name);
            items.retain(|v| c.holds(v));
            for key in *server {
                assert!(
                    items.iter().any(|v| v.get(key).is_some()),
                    "{api}/{name}: the fixture has no `{key}`"
                );
            }
            c.localize(&mut items, &names).unwrap();
            let out = c.canonicalize(c.current(items).unwrap());
            for item in &out {
                for key in *server {
                    assert!(
                        item.get(key).is_none(),
                        "{api}/{name}: `{key}` kept: {item:?}"
                    );
                }
            }
            let shown: Vec<&str> = out.iter().filter_map(|v| c.name_of(v)).collect();
            assert_eq!(shown, *expected, "{api}/{name}");
        }
    }

    /// Each key that holds the id of another DLP object marks the object
    /// on its own, in each DLP collection whose objects can hold one.
    #[test]
    fn every_dlp_id_key_marks_an_object_of_each_collection_that_holds_ids() {
        let holding: Vec<&str> = DLP
            .collections
            .iter()
            .filter(|c| !c.id_keys.is_empty())
            .map(|c| c.name)
            .collect();
        assert_eq!(
            holding,
            [
                "data-profiles",
                "data-filtering-profiles",
                "endpoint-policies"
            ]
        );
        for name in holding {
            let c = product("dlp", name);
            for key in [
                "id",
                "edm_dataset_id",
                "data_profile_id",
                "data_profile_ids",
                "dataProfileId",
                "euc_template_id",
            ] {
                let mut inner = json::Map::new();
                inner.insert(key.to_string(), Value::from("1"));
                let v = json!({"name": "p", "a": [{"b": (Value::Object(inner))}]});
                assert!(c.holds_ids(&v), "{name}: {key}");
            }
        }
        let policy = product("dlp", "endpoint-policies");
        assert!(policy.holds_ids(&json!({"name": "p", "classifiers": {"data_profile_id": 7}})));
    }

    #[test]
    fn a_data_profile_without_a_custom_type_is_locked() {
        let profiles = product("dlp", "data-profiles");
        assert!(profiles.is_locked(&json!({"name": "p", "type": "predefined"})));
        assert!(profiles.is_locked(&json!({"name": "p"})));
        assert!(profiles.is_locked(&json!({"name": "p", "type": ""})));
        assert!(
            profiles.is_locked(&json!({"name": "p", "type": "custom", "is_parent_managed": true}))
        );
        assert!(!profiles.is_locked(&json!({"name": "p", "type": "custom"})));
    }

    #[test]
    fn a_site_id_that_is_no_string_stops_the_listing() {
        let segments = product("iot", "network-segments");
        let names = |_: &str, _: &str| Some("example-site".to_string());
        let mut items = vec![json!({"name": "s", "siteid": 32})];
        assert_eq!(
            segments.localize(&mut items, &names).unwrap_err(),
            "item 0 has a `siteid` that is no string"
        );
    }

    /// Every product collection keeps only the keys of its allowlist, so a
    /// key the server adds later, or one that names a device or a person,
    /// never reaches a snapshot.
    #[test]
    fn every_product_collection_keeps_only_its_allowlisted_keys() {
        for a in &TENANT_APIS[2..] {
            for c in a.collections {
                let keep = c
                    .keep
                    .unwrap_or_else(|| panic!("{}/{} has no keep", a.name, c.name));
                for key in c
                    .sends
                    .into_iter()
                    .flatten()
                    .chain(c.update_sends.into_iter().flatten())
                {
                    assert!(
                        keep.contains(key),
                        "{}/{} sends `{key}` and drops it",
                        a.name,
                        c.name
                    );
                }
                let key = c.name_key.split('.').next().unwrap();
                assert!(
                    keep.contains(&key),
                    "{}/{} drops its name key",
                    a.name,
                    c.name
                );
            }
        }
        let segments = product("iot", "network-segments");
        let out = segments.canonicalize(vec![json!({"name": "seg",
            "firewallsList": ["000000000000001"], "firewallSerial": "000000000000001",
            "devices": [{"serial_number": "000000000000001"}]})]);
        assert_eq!(out, [json!({"name": "seg"})]);
        let patterns = product("dlp", "data-patterns");
        let out = patterns.canonicalize(vec![json!({"id": "1", "name": "p", "type": "custom",
            "license_type": "enterprise", "status": "active", "tenant_id": "0",
            "audit_metadata": {}, "version": 3})]);
        assert_eq!(out, [json!({"name": "p", "type": "custom"})]);
    }

    /// A peripheral's serial number and an HTTPS profile's URI are secrets.
    #[test]
    fn a_serial_number_and_a_receiver_uri_are_hidden() {
        let hidden = crate::snapshot::SECRET_PLACEHOLDER;
        let peripherals = product("dlp", "peripherals");
        let out = peripherals.canonicalize(vec![json!({"id": "1", "name": "u", "type": "usb",
            "serial_number": "SN-1", "ip_address": "192.0.2.1"})]);
        assert_eq!(out[0]["serial_number"].as_str(), Some(hidden));
        assert_eq!(out[0]["ip_address"].as_str(), Some("192.0.2.1"));
        let https = product("log-forwarding", "https-profiles");
        let out = https.canonicalize(vec![json!({"profileId": "x", "destination": {
            "displayName": "d", "uri": "https://u:pw@example.com/f?code=1",
            "clientAuthType": "None"}, "logtypes": []})]);
        assert_eq!(out[0]["destination"]["uri"].as_str(), Some(hidden));
        assert!(https.has_secret(&out[0]));
    }

    /// The directory users and groups of a policy scope are ids too.
    #[test]
    fn a_directory_user_or_group_id_marks_an_endpoint_policy() {
        let policies = product("dlp", "endpoint-policies");
        for v in [
            json!({"name": "p", "scope": {"users": {"in": {"ids": [{"unique_id": "S-1"}]}}}}),
            json!({"name": "p", "scope": {"users": {"in": {"user_ids": ["a"]}}}}),
            json!({"name": "p", "scope": {"users": {"nin": {"user_group_ids": ["g"]}}}}),
        ] {
            assert!(policies.holds_ids(&v), "{v:?}");
        }
    }

    /// A deleted data profile is left out; a deprecated pattern stays.
    #[test]
    fn deleted_dlp_objects_are_left_out_and_deprecated_ones_stay() {
        let profiles = product("dlp", "data-profiles");
        let deleted = json!({"name": "p", "type": "custom", "profile_status": "deleted"});
        assert!(profiles.canonicalize(vec![deleted.clone()]).is_empty());
        assert_eq!(
            profiles.current(vec![deleted]).unwrap(),
            Vec::<Value>::new()
        );
        let patterns = product("dlp", "data-patterns");
        let deprecated = json!({"name": "q", "type": "predefined", "status": "deprecated"});
        assert_eq!(patterns.canonicalize(vec![deprecated]).len(), 1);
        assert!(patterns
            .canonical_one(json!({"name": "q", "status": "deleted"}))
            .get("status")
            .is_none());
    }

    /// A data profile names its patterns, dictionaries, and document types
    /// by id at any depth of its detection rules.
    #[test]
    fn the_ids_a_data_profile_holds_are_found_with_their_collections() {
        let profiles = product("dlp", "data-profiles");
        let v = json!({"name": "p", "detection_rules": [{"expression_tree": {
            "rule_item": {"id": "1"},
            "sub_expressions": [{"rule_item": {"id": "2", "edm_dataset_id": "e"}}]}},
            {"multi_profile": {"data_profile_ids": [7]}}]});
        let found: Vec<(&[&str], String)> = profiles.linked_ids(&v);
        let shown: Vec<(String, &str)> = found.iter().map(|(to, id)| (id.clone(), to[0])).collect();
        assert_eq!(
            shown,
            [
                ("1".to_string(), "data-patterns"),
                ("2".to_string(), "data-patterns"),
                ("e".to_string(), "edm-datasets"),
                ("7".to_string(), "data-profiles"),
            ]
        );
        let roles = product("iam", "custom-roles");
        let role = json!({"name": "r", "permissions": ["x.get", "iam.role.update"],
            "permission_sets": [{"id": "iam.access", "access_types": ["read"]}, {"id": "other"}]});
        assert_eq!(roles.granted(&role), ["iam.access", "iam.role.update"]);
        assert!(!roles.name_ok("..") && !roles.name_ok(" . ") && !roles.name_ok(" "));
        assert!(roles.name_ok("a.b"));
        assert!(product("dlp", "data-patterns").name_ok(".."), "named by id");
        assert!(!product("iot", "sites").name_ok(" "));
    }

    /// A custom role of another tenant service group is marked and locked;
    /// one of the tenant itself is not.
    #[test]
    fn a_role_of_another_tenant_service_group_is_locked() {
        let roles = product("iam", "custom-roles");
        let mut raw = vec![
            json!({"name": "own", "tsg_id": "1"}),
            json!({"name": "up", "tsg_id": "2"}),
            json!({"name": "none"}),
        ];
        roles.own_tenant(&mut raw, "1");
        let out = roles.canonicalize(raw);
        assert_eq!(
            out,
            [
                json!({"name": "none"}),
                json!({"name": "own"}),
                json!({"name": "up", "inherited_from": "2"}),
            ]
        );
        assert_eq!(
            out.iter().map(|v| roles.is_locked(v)).collect::<Vec<_>>(),
            [false, false, true]
        );
    }

    fn duplicates() -> Vec<Value> {
        let body = json::parse(include_str!(
            "../tests/fixtures/api/posture-checks-duplicates.json"
        ));
        match body.unwrap().get_mut("data").map(Value::take) {
            Some(Value::Array(items)) => items,
            _ => panic!("fixture shape"),
        }
    }

    /// A posture check is identified by its name, management type, and
    /// object type together.
    #[test]
    fn a_posture_check_is_keyed_by_name_management_type_and_object_type() {
        let checks = product("posture", "checks");
        let keys: Vec<Option<String>> = duplicates().iter().map(|v| checks.key_of(v)).collect();
        assert_eq!(
            keys[0].as_deref(),
            Some("example-twice (cloud, security_rule)")
        );
        assert_eq!(
            keys[1].as_deref(),
            Some("example-twice (panorama, panorama_security_rule)")
        );
        assert_eq!(
            checks.key_of(&json!({"name": "n"})).as_deref(),
            Some("n (-, -)")
        );
        assert_eq!(checks.key_of(&json!({"type": "custom"})), None);
        assert_eq!(
            checks.key_names(),
            "`name`, `management_type`, and `object_type`"
        );
        let topics = AIRS.collection("topics").unwrap();
        assert_eq!(
            topics.key_of(&json!({"topic_name": "t"})).as_deref(),
            Some("t")
        );
        assert_eq!(topics.key_names(), "`topic_name`");
        let listed = checks.listed(&duplicates()[0]).unwrap();
        assert_eq!(listed.name, "example-twice (cloud, security_rule)");
    }

    /// Copies with one key that are equal after canonicalization are one
    /// object; locked copies with other content are both kept; writable
    /// ones with one key still fail.
    #[test]
    fn copies_of_one_posture_check_merge_or_stay_by_their_content_and_lock() {
        let checks = product("posture", "checks");
        let current = checks.current(duplicates()).unwrap();
        let mut keys: Vec<String> = current.iter().filter_map(|v| checks.key_of(v)).collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "example-differ (cloud, address)",
                "example-differ (cloud, address)",
                "example-equal (ngfw, address)",
                "example-twice (cloud, security_rule)",
                "example-twice (panorama, panorama_security_rule)",
            ]
        );
        let mut custom = duplicates();
        custom.retain(|v| v["name"] == "example-differ");
        for v in custom.iter_mut() {
            v.as_object_mut()
                .unwrap()
                .insert("type".to_string(), json!("custom"));
        }
        assert_eq!(
            checks.current(custom).unwrap_err(),
            "item 1 has the name of an earlier item"
        );
        let out = checks.canonicalize(checks.current(duplicates()).unwrap());
        let again = {
            let mut reversed = duplicates();
            reversed.reverse();
            checks.canonicalize(checks.current(reversed).unwrap())
        };
        assert_eq!(out, again, "the order of the listing does not matter");
    }
}

/// The fixtures of the collections of the product APIs of item 26, in the
/// order a pull lists them.
#[cfg(test)]
pub mod fixtures {
    use crate::http::fake::FakeTransport;

    pub const PRODUCTS: &[(&str, &str, &str)] = &[
        (
            "dlp",
            "data-patterns",
            include_str!("../tests/fixtures/api/dlp-data-patterns.json"),
        ),
        (
            "dlp",
            "dictionaries",
            include_str!("../tests/fixtures/api/dlp-dictionaries.json"),
        ),
        (
            "dlp",
            "document-types",
            include_str!("../tests/fixtures/api/dlp-document-types.json"),
        ),
        (
            "dlp",
            "edm-datasets",
            include_str!("../tests/fixtures/api/dlp-edm-datasets.json"),
        ),
        (
            "dlp",
            "data-profiles",
            include_str!("../tests/fixtures/api/dlp-data-profiles.json"),
        ),
        (
            "dlp",
            "data-filtering-profiles",
            include_str!("../tests/fixtures/api/dlp-data-filtering-profiles.json"),
        ),
        (
            "dlp",
            "peripherals",
            include_str!("../tests/fixtures/api/dlp-peripherals.json"),
        ),
        (
            "dlp",
            "endpoint-policies",
            include_str!("../tests/fixtures/api/dlp-endpoint-policies.json"),
        ),
        (
            "dlp",
            "ocr",
            include_str!("../tests/fixtures/api/dlp-ocr.json"),
        ),
        (
            "iot",
            "groups",
            include_str!("../tests/fixtures/api/iot-groups.json"),
        ),
        (
            "iot",
            "sites",
            include_str!("../tests/fixtures/api/iot-sites.json"),
        ),
        (
            "iot",
            "network-segments",
            include_str!("../tests/fixtures/api/iot-network-segments.json"),
        ),
        (
            "iot",
            "subnets",
            include_str!("../tests/fixtures/api/iot-subnets.json"),
        ),
        (
            "iot",
            "custom-attributes",
            include_str!("../tests/fixtures/api/iot-custom-attributes.json"),
        ),
        (
            "log-forwarding",
            "syslog-profiles",
            include_str!("../tests/fixtures/api/log-forwarding-syslog-profiles.json"),
        ),
        (
            "log-forwarding",
            "https-profiles",
            include_str!("../tests/fixtures/api/log-forwarding-https-profiles.json"),
        ),
        (
            "log-forwarding",
            "email-profiles",
            include_str!("../tests/fixtures/api/log-forwarding-email-profiles.json"),
        ),
        (
            "posture",
            "checks",
            include_str!("../tests/fixtures/api/posture-checks.json"),
        ),
        (
            "iam",
            "custom-roles",
            include_str!("../tests/fixtures/api/iam-custom-roles.json"),
        ),
    ];

    pub fn body(api: &str, collection: &str) -> &'static str {
        PRODUCTS
            .iter()
            .find(|(a, c, _)| *a == api && *c == collection)
            .map(|(_, _, body)| *body)
            .unwrap_or_else(|| panic!("no fixture for {api}/{collection}"))
    }

    /// Queues the fixture listing of every collection of `api`, in order.
    pub fn queue(t: &FakeTransport, api: &'static str) {
        for (a, _, body) in PRODUCTS.iter().filter(|(a, _, _)| *a == api) {
            t.respond_api(a, 200, body);
        }
    }

    /// Queues the fixture listings of every product API.
    pub fn queue_all(t: &FakeTransport) {
        for api in ["dlp", "iot", "log-forwarding", "posture", "iam"] {
            queue(t, api);
        }
    }

    #[test]
    fn there_is_a_fixture_for_every_collection_of_the_product_apis_in_pull_order() {
        let pulled: Vec<(&str, &str)> = super::TENANT_APIS[2..]
            .iter()
            .flat_map(|a| a.collections.iter().map(move |c| (a.name, c.name)))
            .collect();
        let held: Vec<(&str, &str)> = PRODUCTS.iter().map(|(a, c, _)| (*a, *c)).collect();
        assert_eq!(pulled, held);
    }

    #[test]
    fn review_an_archived_pattern_does_not_stop_the_export_or_come_back() {
        use crate::json::json;
        let c = crate::scope::DLP.collection("data-patterns").unwrap();
        let archived = json!({"id": "1001", "name": "p", "type": "custom", "status": "deleted",
            "detection_config": {}});
        let active = json!({"id": "1002", "name": "p", "type": "custom", "status": "active",
            "detection_config": {}});
        let got = c.current(vec![archived.clone(), active]);
        assert!(
            got.is_ok(),
            "a pattern re-created after a soft delete fails the export: {got:?}"
        );
        let kept = c.canonicalize(vec![archived]);
        assert!(
            kept.is_empty(),
            "an archived pattern is a snapshot object: {kept:?}"
        );
    }
}
