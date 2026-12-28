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

/// The key of a container among the planner's containers: a folder by its
/// name, or a snippet. It holds the form `Target::folder` and a saved plan
/// have (a folder name, or `SNIPPET_KEY` and the snippet's name), so it
/// sorts exactly as that text does: every snippet before every folder
/// whose name starts with no NUL character.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct ContainerKey(String);

impl ContainerKey {
    /// The key of the folder `name`.
    pub(super) fn folder(name: impl Into<String>) -> ContainerKey {
        ContainerKey(name.into())
    }

    /// The key of the snippet `name`.
    pub(super) fn snippet(name: &str) -> ContainerKey {
        ContainerKey(snippet_key(name))
    }

    pub(super) fn as_ref(&self) -> ContainerRef<'_> {
        ContainerRef(&self.0)
    }

    /// The form `Target::folder` and the `folder` of a planner's
    /// `ObjectKey` hold.
    pub(super) fn as_str(&self) -> &str {
        &self.0
    }
}

/// A `ContainerKey` that borrows its text. It sorts as the key does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct ContainerRef<'a>(&'a str);

impl<'a> ContainerRef<'a> {
    /// The key that `Target::folder` or the `folder` of a planner's
    /// `ObjectKey` holds.
    pub(super) fn of(text: &'a str) -> ContainerRef<'a> {
        ContainerRef(text)
    }

    /// The snippet the key stands for, or `None` for a folder.
    pub(super) fn snippet(self) -> Option<&'a str> {
        snippet_of(self.0)
    }

    pub(super) fn is_snippet(self) -> bool {
        self.snippet().is_some()
    }

    /// The form `Target::folder` and the `folder` of a planner's
    /// `ObjectKey` hold; for a folder, its name.
    pub(super) fn as_str(self) -> &'a str {
        self.0
    }

    /// The container as a request names it.
    pub(super) fn container(self) -> Container<'a> {
        container_of(self.0)
    }

    /// The container as a plan prints it.
    pub(super) fn shown(self) -> String {
        shown_container(self.0)
    }

    pub(super) fn to_key(self) -> ContainerKey {
        ContainerKey(self.0.to_string())
    }
}

impl Target {
    /// The container of a folder or snippet operation. `Target::folder`
    /// stays the text a saved plan holds; this is where the planner reads
    /// it as a key.
    pub(super) fn container(&self) -> ContainerRef<'_> {
        ContainerRef::of(&self.folder)
    }
}

/// The container that holds the object of a planner's key (`home_key`).
pub(super) fn home_of(key: &ObjectKey) -> ContainerRef<'_> {
    ContainerRef::of(&key.folder)
}

/// A map keyed by `ContainerRef` is asked with the text of another one,
/// which is what both compare by.
impl std::borrow::Borrow<str> for ContainerRef<'_> {
    fn borrow(&self) -> &str {
        self.0
    }
}

/// A collection of a container: the container key and the collection.
/// The derived order is the one of the pair `(container, collection)`,
/// which the planner's maps of places are walked in.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Place {
    pub(super) container: ContainerKey,
    pub(super) collection: &'static str,
}

impl Place {
    pub(super) fn new(container: ContainerKey, collection: &'static str) -> Place {
        Place {
            container,
            collection,
        }
    }

    pub(super) fn as_ref(&self) -> PlaceRef<'_> {
        PlaceRef {
            container: self.container.as_ref(),
            collection: self.collection,
        }
    }
}

/// A `Place` that borrows its parts. It sorts as the `Place` does, and a
/// map keyed by `Place` is asked with one through `PlaceRef::key`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct PlaceRef<'a> {
    pub(super) container: ContainerRef<'a>,
    pub(super) collection: &'a str,
}

impl<'a> PlaceRef<'a> {
    pub(super) fn new(container: ContainerRef<'a>, collection: &'a str) -> PlaceRef<'a> {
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
    pub(super) container: ContainerKey,
    pub(super) collection: &'static str,
    pub(super) name: String,
}

impl ObjectAt {
    pub(super) fn new(
        container: ContainerKey,
        collection: &'static str,
        name: impl Into<String>,
    ) -> ObjectAt {
        ObjectAt {
            container,
            collection,
            name: name.into(),
        }
    }

    /// The object a folder or snippet operation is about.
    pub(super) fn of(at: &Target) -> ObjectAt {
        ObjectAtRef::of(at).to_owned(at.collection)
    }

    pub(super) fn as_ref(&self) -> ObjectAtRef<'_> {
        ObjectAtRef {
            container: self.container.as_ref(),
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
    pub(super) container: ContainerRef<'a>,
    pub(super) collection: &'a str,
    pub(super) name: &'a str,
}

impl<'a> ObjectAtRef<'a> {
    pub(super) fn new(
        container: ContainerRef<'a>,
        collection: &'a str,
        name: &'a str,
    ) -> ObjectAtRef<'a> {
        ObjectAtRef {
            container,
            collection,
            name,
        }
    }

    /// The object a folder or snippet operation is about.
    pub(super) fn of(at: &'a Target) -> ObjectAtRef<'a> {
        ObjectAtRef::new(at.container(), at.collection, &at.name)
    }

    /// The same object, owned, in the collection it is in.
    pub(super) fn to_owned(self, collection: &'static str) -> ObjectAt {
        ObjectAt::new(self.container.to_key(), collection, self.name)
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
