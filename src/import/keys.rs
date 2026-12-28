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

/// A collection of a container: the container key and the collection.
/// The derived order is the one of the pair `(container, collection)`,
/// which the planner's maps of places are walked in.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Place {
    pub(super) container: String,
    pub(super) collection: &'static str,
}

impl Place {
    pub(super) fn new(container: impl Into<String>, collection: &'static str) -> Place {
        Place {
            container: container.into(),
            collection,
        }
    }

    pub(super) fn as_ref(&self) -> PlaceRef<'_> {
        PlaceRef {
            container: &self.container,
            collection: self.collection,
        }
    }
}

/// A `Place` that borrows its parts. It sorts as the `Place` does, and a
/// map keyed by `Place` is asked with one through `PlaceRef::key`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct PlaceRef<'a> {
    pub(super) container: &'a str,
    pub(super) collection: &'a str,
}

impl<'a> PlaceRef<'a> {
    pub(super) fn new(container: &'a str, collection: &'a str) -> PlaceRef<'a> {
        PlaceRef {
            container,
            collection,
        }
    }

    /// The form a map or set keyed by `Place` is asked with.
    pub(super) fn key(&self) -> &(dyn AtPlace + '_) {
        self
    }
}

/// What names a place, owned or borrowed, so that a map keyed by `Place`
/// is asked without building a `String`.
pub(super) trait AtPlace {
    fn place_ref(&self) -> PlaceRef<'_>;
}

impl AtPlace for Place {
    fn place_ref(&self) -> PlaceRef<'_> {
        self.as_ref()
    }
}

impl AtPlace for PlaceRef<'_> {
    fn place_ref(&self) -> PlaceRef<'_> {
        *self
    }
}

impl<'a> std::borrow::Borrow<dyn AtPlace + 'a> for Place {
    fn borrow(&self) -> &(dyn AtPlace + 'a) {
        self
    }
}

impl PartialEq for dyn AtPlace + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.place_ref() == other.place_ref()
    }
}

impl Eq for dyn AtPlace + '_ {}

impl PartialOrd for dyn AtPlace + '_ {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for dyn AtPlace + '_ {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.place_ref().cmp(&other.place_ref())
    }
}

/// An object of a container: the container key, the collection, and the
/// name. The derived order is the one of the triple in that order, which
/// the planner's maps of held-back objects are walked in.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ObjectAt {
    pub(super) container: String,
    pub(super) collection: &'static str,
    pub(super) name: String,
}

impl ObjectAt {
    pub(super) fn new(
        container: impl Into<String>,
        collection: &'static str,
        name: impl Into<String>,
    ) -> ObjectAt {
        ObjectAt {
            container: container.into(),
            collection,
            name: name.into(),
        }
    }

    /// The object a folder or snippet operation is about.
    pub(super) fn of(at: &Target) -> ObjectAt {
        ObjectAt::new(at.folder.as_str(), at.collection, at.name.as_str())
    }

    pub(super) fn as_ref(&self) -> ObjectAtRef<'_> {
        ObjectAtRef {
            container: &self.container,
            collection: self.collection,
            name: &self.name,
        }
    }
}

/// An `ObjectAt` that borrows its parts. It sorts as the `ObjectAt` does,
/// and a map keyed by `ObjectAt` is asked with one through
/// `ObjectAtRef::key`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ObjectAtRef<'a> {
    pub(super) container: &'a str,
    pub(super) collection: &'a str,
    pub(super) name: &'a str,
}

impl<'a> ObjectAtRef<'a> {
    pub(super) fn new(container: &'a str, collection: &'a str, name: &'a str) -> ObjectAtRef<'a> {
        ObjectAtRef {
            container,
            collection,
            name,
        }
    }

    /// The object a folder or snippet operation is about.
    pub(super) fn of(at: &'a Target) -> ObjectAtRef<'a> {
        ObjectAtRef::new(&at.folder, at.collection, &at.name)
    }

    /// The form a map or set keyed by `ObjectAt` is asked with.
    pub(super) fn key(&self) -> &(dyn AtObject + '_) {
        self
    }
}

/// What names an object of a container, owned or borrowed, so that a map
/// keyed by `ObjectAt` is asked without building a `String`.
pub(super) trait AtObject {
    fn object_ref(&self) -> ObjectAtRef<'_>;
}

impl AtObject for ObjectAt {
    fn object_ref(&self) -> ObjectAtRef<'_> {
        self.as_ref()
    }
}

impl AtObject for ObjectAtRef<'_> {
    fn object_ref(&self) -> ObjectAtRef<'_> {
        *self
    }
}

impl<'a> std::borrow::Borrow<dyn AtObject + 'a> for ObjectAt {
    fn borrow(&self) -> &(dyn AtObject + 'a) {
        self
    }
}

impl PartialEq for dyn AtObject + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.object_ref() == other.object_ref()
    }
}

impl Eq for dyn AtObject + '_ {}

impl PartialOrd for dyn AtObject + '_ {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for dyn AtObject + '_ {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.object_ref().cmp(&other.object_ref())
    }
}
