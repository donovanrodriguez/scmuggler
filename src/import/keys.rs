use super::*;

/// What `Target::folder` and the planner's listings hold for a snippet in
/// place of a folder name: this prefix and the snippet's name. No folder
/// name starts with a NUL character (`plan_in` refuses one that does), so
/// a snippet never takes the place of a folder.
pub(super) const SNIPPET_KEY: &str = "\u{0}snippet\u{0}";

/// The key of the snippet `name` among the planner's containers.
pub fn snippet_key(name: &str) -> String {
    format!("{SNIPPET_KEY}{name}")
}

/// The snippet a container key stands for, or `None` for a folder name.
pub fn snippet_of(container: &str) -> Option<&str> {
    container.strip_prefix(SNIPPET_KEY)
}

pub(super) fn container_of(key: &str) -> Container<'_> {
    match snippet_of(key) {
        Some(snippet) => Container::Snippet(snippet),
        None => Container::Folder(key),
    }
}

/// A container as a plan prints it: the folder's name, or `snippet <name>`.
pub(super) fn shown_container(key: &str) -> String {
    match snippet_of(key) {
        Some(snippet) => format!("snippet {}", printable(snippet)),
        None => printable(key),
    }
}

/// The key an object has in every listing the planner holds. A folder
/// lists the objects of an attached snippet with the folder's name and a
/// `snippet` field; here such a copy gets the key of the snippet's own
/// object, so a planned change to that object reaches every listing that
/// shows it.
pub(super) fn home_key(mut key: ObjectKey) -> ObjectKey {
    if let Some(snippet) = key.snippet.take() {
        key.folder = snippet_key(&snippet);
    }
    key
}

/// The key the `IdMap` has for an object of the planner's listings.
pub(super) fn id_key(key: &ObjectKey) -> ObjectKey {
    match snippet_of(&key.folder) {
        Some(snippet) => ObjectKey {
            name: key.name.clone(),
            folder: String::new(),
            snippet: Some(snippet.to_string()),
        },
        None => key.clone(),
    }
}

pub(super) type Place = (String, &'static str);
/// An object of a container: the container key, the collection, and the
/// name.
pub(super) type Held = (String, &'static str, String);
