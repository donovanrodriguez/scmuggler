use crate::scope::*;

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

/// A folder keeps its description when the request has an empty one or none,
/// and a blank clears it (seen live).
fn folder_request(v: &mut Value) {
    if let Some(text) = v.get_mut("description") {
        if text.as_str() == Some("") {
            *text = Value::from(" ");
        }
    }
}

/// The API refuses a label with an empty description, and a request without
/// one clears it (seen live).
fn label_request(v: &mut Value) {
    if v.get("description").and_then(Value::as_str) == Some("") {
        if let Some(fields) = v.as_object_mut() {
            fields.remove("description");
        }
    }
}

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
    unseen: false,
    asked_once: false,
    licensed_by: &[],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::OffsetWithTotal,
    page_size: 200,
    // A created folder, snippet, and label were listed at once, as candidate
    // objects are too, so the listing does not settle it.
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "labels",
            list_path: LABELS_PATH,
            request: RequestSpec {
                to_request: Some(label_request),
                ..PLAIN.request
            },
            list_key: "data",
            strip: &["id"],
            keep: Some(&["name", "description"]),
            create_path: LABELS_PATH,
            update_path: LABELS_PATH,
            allow: Verbs {
                // The API does not mark the labels a tenant comes with, so a
                // label the snapshot lacks is left alone.
                deletes: false,
                ..PLAIN.allow
            },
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
            allow: Verbs {
                deletes: false,
                ..PLAIN.allow
            },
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
            list: ListSpec {
                only: Some(crate::folders::is_config_folder),
                ..PLAIN.list
            },

            // A cloud folder is part of Prisma Access, the root has no
            // parent, and three containers come with the tenant; none of
            // them is ever made or changed by an import.
            locked: &[
                Lock::In("type", &["cloud"]),
                Lock::Empty("parent"),
                Lock::In("name", DEFAULT_CONTAINERS),
            ],
            allow: Verbs {
                deletes: false,
                ..PLAIN.allow
            },
            detail: DetailSpec {
                keys: &["description", "labels", "snippets"],
                ..PLAIN.detail
            },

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
            content: Content {
                parent_key: Some("parent"),
                ..PLAIN.content
            },
            body: BodySpec {
                updates: Some(&["description", "labels", "snippets"]),
                ..PLAIN.body
            },
            sends: Some(&["name", "parent", "description", "labels", "snippets"]),
            noun: "folder",
            identity: Identity {
                is_folders: true,
                ..PLAIN.identity
            },
            request: RequestSpec {
                to_request: Some(folder_request),
                ..PLAIN.request
            },
            ..PLAIN
        },
    ],
};
