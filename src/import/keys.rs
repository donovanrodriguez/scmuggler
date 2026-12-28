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

#[cfg(test)]
mod revkeys {
    use super::*;
    use std::cmp::Ordering;
    use std::collections::hash_map::DefaultHasher;
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::hash::{Hash, Hasher};

    const NAMES: [&str; 12] = [
        "",
        "a",
        "ab",
        "a ",
        "A",
        "All",
        "Al",
        "\u{e9}",
        "\u{65e5}\u{672c}",
        "\u{0}",
        "a\u{0}b",
        "snippet",
    ];

    const COLLECTIONS: [&str; 7] = [
        "",
        "addresses",
        "address-groups",
        "security-rules",
        "security-rules-post",
        "tags",
        "\u{e9}",
    ];

    fn containers() -> Vec<ContainerKey> {
        let mut all: Vec<ContainerKey> = NAMES.iter().map(|n| ContainerKey::folder(*n)).collect();
        all.extend(NAMES.iter().map(|n| ContainerKey::snippet(n)));
        all
    }

    fn objects() -> Vec<ObjectAt> {
        let mut all = Vec::new();
        for container in containers() {
            for collection in COLLECTIONS {
                for name in NAMES {
                    all.push(ObjectAt::new(container.clone(), collection, name));
                }
            }
        }
        all
    }

    fn places() -> Vec<Place> {
        let mut all = Vec::new();
        for container in containers() {
            for collection in COLLECTIONS {
                all.push(Place::new(container.clone(), collection));
            }
        }
        all
    }

    fn hash_of<T: Hash + ?Sized>(value: &T) -> u64 {
        let mut hasher = DefaultHasher::new();
        value.hash(&mut hasher);
        hasher.finish()
    }

    /// The tuple the planner's maps of held-back objects had as their key
    /// before `ObjectAt`: container text, collection, name.
    fn triple(o: &ObjectAt) -> (&str, &str, &str) {
        (o.container.as_str(), o.collection, o.name.as_str())
    }

    #[test]
    fn revkeys_a_container_key_orders_and_hashes_as_its_text() {
        let all = containers();
        for a in &all {
            assert_eq!(hash_of(a), hash_of(a.as_str()));
            assert_eq!(hash_of(&a.as_ref()), hash_of(a.as_str()));
            let lent = a.as_ref();
            let borrowed: &str = std::borrow::Borrow::borrow(&lent);
            assert_eq!(borrowed, a.as_str());
            assert_eq!(a.as_ref().to_key(), *a);
            for b in &all {
                let text = a.as_str().cmp(b.as_str());
                assert_eq!(a.cmp(b), text);
                assert_eq!(a.partial_cmp(b), Some(text));
                assert_eq!(a.as_ref().cmp(&b.as_ref()), text);
                assert_eq!(a == b, text == Ordering::Equal);
                assert_eq!(a.as_ref() == b.as_ref(), text == Ordering::Equal);
            }
        }
    }

    #[test]
    fn revkeys_a_snippet_key_is_told_from_a_folder_and_sorts_before_it() {
        for name in NAMES {
            let snippet = ContainerKey::snippet(name);
            assert_eq!(snippet.as_str(), snippet_key(name));
            assert_eq!(snippet.as_ref().snippet(), Some(name));
            assert!(snippet.as_ref().is_snippet());
            assert!(matches!(snippet.as_ref().container(), Container::Snippet(n) if n == name));
            assert_eq!(
                snippet.as_ref().shown(),
                shown_container(&snippet_key(name))
            );
            let folder = ContainerKey::folder(name);
            assert_eq!(folder.as_str(), name);
            assert_eq!(folder.as_ref().snippet(), None);
            assert!(!folder.as_ref().is_snippet());
            assert!(matches!(folder.as_ref().container(), Container::Folder(n) if n == name));
            assert_eq!(folder.as_ref().shown(), shown_container(name));
            // The text decides: a container key built from the text of a
            // snippet key is that snippet, as it was for the bare string.
            let through_text = ContainerKey::folder(snippet.as_str());
            assert_eq!(through_text, snippet);
            assert_eq!(ContainerRef::of(snippet.as_str()), snippet.as_ref());
            // An empty name is the one text that sorts before a snippet key.
            assert!(ContainerKey::folder("") < snippet);
            let named = NAMES.iter().filter(|n| !n.is_empty());
            for other in named.filter(|n| !n.starts_with('\u{0}')) {
                assert!(snippet < ContainerKey::folder(*other));
            }
        }
    }

    #[test]
    fn revkeys_a_map_by_container_ref_is_asked_with_the_text() {
        let all = containers();
        let tree: BTreeMap<ContainerRef, usize> = all
            .iter()
            .enumerate()
            .map(|(i, c)| (c.as_ref(), i))
            .collect();
        let hashed: HashMap<ContainerRef, usize> = all
            .iter()
            .enumerate()
            .map(|(i, c)| (c.as_ref(), i))
            .collect();
        assert_eq!(tree.len(), all.len());
        let texts: Vec<&str> = tree.keys().map(|c| c.as_str()).collect();
        let mut sorted = texts.clone();
        sorted.sort_unstable();
        assert_eq!(texts, sorted);
        for (i, c) in all.iter().enumerate() {
            let text = c.as_str().to_string();
            assert_eq!(tree.get(text.as_str()), Some(&i));
            assert_eq!(hashed.get(text.as_str()), Some(&i));
            assert_eq!(tree.get(&ContainerRef::of(&text)), Some(&i));
        }
        for absent in ["absent", "\u{0}snippet\u{0}absent", "\u{0}snippet", "AL"] {
            assert_eq!(tree.get(absent), None);
            assert_eq!(hashed.get(absent), None);
        }
    }

    #[test]
    fn revkeys_an_object_key_sorts_as_the_triple_in_every_form() {
        let all = objects();
        // Texts that are not the `'static` ones of the keys, so that a
        // comparison by address cannot pass.
        let copies: Vec<(String, String, String)> = all
            .iter()
            .map(|o| {
                (
                    o.container.as_str().to_string(),
                    o.collection.to_string(),
                    o.name.clone(),
                )
            })
            .collect();
        let refs: Vec<ObjectAtRef> = copies
            .iter()
            .map(|(container, collection, name)| {
                ObjectAtRef::new(ContainerRef::of(container), collection, name)
            })
            .collect();
        for (a, ra) in all.iter().zip(&refs) {
            assert_eq!(a.as_ref(), *ra);
            for (b, rb) in all.iter().zip(&refs) {
                let wanted = triple(a).cmp(&triple(b));
                assert_eq!(a.cmp(b), wanted, "{a:?} against {b:?}");
                assert_eq!(a.partial_cmp(b), Some(wanted));
                assert_eq!(ra.cmp(rb), wanted);
                assert_eq!(ra.partial_cmp(rb), Some(wanted));
                assert_eq!(a.as_ref().cmp(&b.as_ref()), wanted);
                assert_eq!(a == b, wanted == Ordering::Equal);
                assert_eq!(ra == rb, wanted == Ordering::Equal);
                let (owned_a, owned_b): (&dyn AtObject, &dyn AtObject) = (a, b);
                let (lent_a, lent_b): (&dyn AtObject, &dyn AtObject) = (ra.key(), rb.key());
                for (x, y) in [
                    (owned_a, owned_b),
                    (owned_a, lent_b),
                    (lent_a, owned_b),
                    (lent_a, lent_b),
                ] {
                    assert_eq!(x.cmp(y), wanted);
                    assert_eq!(x.partial_cmp(y), Some(wanted));
                    assert_eq!(x == y, wanted == Ordering::Equal);
                }
                let through: &dyn AtObject = std::borrow::Borrow::borrow(a);
                assert_eq!(through.cmp(lent_b), wanted);
            }
        }
    }

    #[test]
    fn revkeys_a_map_by_object_is_asked_with_a_borrowed_key_and_finds_that_object_alone() {
        let all = objects();
        let map: BTreeMap<ObjectAt, usize> = all
            .iter()
            .cloned()
            .enumerate()
            .map(|(i, o)| (o, i))
            .collect();
        let set: BTreeSet<ObjectAt> = all.iter().cloned().collect();
        assert_eq!(map.len(), all.len());
        // The map is walked in the order of the triples.
        let walked: Vec<(&str, &str, &str)> = map.keys().map(triple).collect();
        let mut sorted = walked.clone();
        sorted.sort_unstable();
        assert_eq!(walked, sorted);
        for (i, o) in all.iter().enumerate() {
            let (container, collection, name) = (
                o.container.as_str().to_string(),
                o.collection.to_string(),
                o.name.clone(),
            );
            let lent = ObjectAtRef::new(ContainerRef::of(&container), &collection, &name);
            assert_eq!(map.get(lent.key()), Some(&i));
            assert_eq!(map.get_key_value(lent.key()).map(|(k, _)| k), Some(o));
            assert!(map.contains_key(lent.key()));
            assert!(set.contains(lent.key()));
            assert_eq!(set.get(lent.key()), Some(o));
            assert_eq!(lent.to_owned(o.collection), *o);
            // A key that differs in one part is another key.
            let other_name = format!("{name}\u{1}");
            let miss = ObjectAtRef::new(ContainerRef::of(&container), &collection, &other_name);
            assert_eq!(map.get(miss.key()), None);
            let other_collection = format!("{collection}-post-x");
            let miss = ObjectAtRef::new(ContainerRef::of(&container), &other_collection, &name);
            assert_eq!(map.get(miss.key()), None);
            let other_container = format!("{container}\u{1}");
            let miss = ObjectAtRef::new(ContainerRef::of(&other_container), &collection, &name);
            assert_eq!(map.get(miss.key()), None);
        }
        // Removing by a borrowed key takes exactly that entry.
        let mut rest = map.clone();
        for (i, o) in all.iter().enumerate().step_by(7) {
            assert_eq!(rest.remove(o.as_ref().key()), Some(i));
            assert_eq!(rest.remove(o.as_ref().key()), None);
        }
        assert_eq!(rest.len(), all.len() - all.len().div_ceil(7));
    }

    #[test]
    fn revkeys_the_parts_of_a_key_are_not_run_together() {
        // The same characters cut at other points are other keys.
        let a = ObjectAt::new(ContainerKey::folder("ab"), "c", "d");
        let b = ObjectAt::new(ContainerKey::folder("a"), "bc", "d");
        let c = ObjectAt::new(ContainerKey::folder("a"), "b", "cd");
        let set: BTreeSet<ObjectAt> = [a.clone(), b.clone(), c.clone()].into_iter().collect();
        assert_eq!(set.len(), 3);
        for o in [&a, &b, &c] {
            assert_eq!(set.get(o.as_ref().key()), Some(o));
        }
        // A rule of the pre rulebase is not its twin of the post rulebase.
        let pre = ObjectAt::new(ContainerKey::folder("All"), "security-rules", "r");
        let post = ObjectAt::new(ContainerKey::folder("All"), "security-rules-post", "r");
        let set: BTreeSet<ObjectAt> = [post.clone()].into_iter().collect();
        assert!(!set.contains(pre.as_ref().key()));
        assert!(set.contains(post.as_ref().key()));
        // A folder and a snippet of one name are two containers.
        let folder = ObjectAt::new(ContainerKey::folder("x"), "tags", "t");
        let snippet = ObjectAt::new(ContainerKey::snippet("x"), "tags", "t");
        let set: BTreeSet<ObjectAt> = [snippet.clone()].into_iter().collect();
        assert!(!set.contains(folder.as_ref().key()));
        assert!(set.contains(snippet.as_ref().key()));
    }

    #[test]
    fn revkeys_a_place_sorts_as_the_pair_in_every_form_and_is_found_by_a_borrowed_key() {
        let all = places();
        let copies: Vec<(String, String)> = all
            .iter()
            .map(|p| (p.container.as_str().to_string(), p.collection.to_string()))
            .collect();
        let refs: Vec<PlaceRef> = copies
            .iter()
            .map(|(container, collection)| PlaceRef::new(ContainerRef::of(container), collection))
            .collect();
        let pair = |p: &Place| (p.container.as_str().to_string(), p.collection);
        for (a, ra) in all.iter().zip(&refs) {
            assert_eq!(a.as_ref(), *ra);
            for (b, rb) in all.iter().zip(&refs) {
                let wanted = pair(a).cmp(&pair(b));
                assert_eq!(a.cmp(b), wanted, "{a:?} against {b:?}");
                assert_eq!(a.partial_cmp(b), Some(wanted));
                assert_eq!(ra.cmp(rb), wanted);
                assert_eq!(ra.partial_cmp(rb), Some(wanted));
                assert_eq!(a == b, wanted == Ordering::Equal);
                assert_eq!(ra == rb, wanted == Ordering::Equal);
                let (owned_a, owned_b): (&dyn AtPlace, &dyn AtPlace) = (a, b);
                let (lent_a, lent_b): (&dyn AtPlace, &dyn AtPlace) = (ra.key(), rb.key());
                for (x, y) in [
                    (owned_a, owned_b),
                    (owned_a, lent_b),
                    (lent_a, owned_b),
                    (lent_a, lent_b),
                ] {
                    assert_eq!(x.cmp(y), wanted);
                    assert_eq!(x.partial_cmp(y), Some(wanted));
                    assert_eq!(x == y, wanted == Ordering::Equal);
                }
            }
        }
        let map: BTreeMap<Place, usize> = all
            .iter()
            .cloned()
            .enumerate()
            .map(|(i, p)| (p, i))
            .collect();
        let set: BTreeSet<Place> = all.iter().cloned().collect();
        assert_eq!(map.len(), all.len());
        let walked: Vec<(String, &str)> = map.keys().map(pair).collect();
        let mut sorted = walked.clone();
        sorted.sort();
        assert_eq!(walked, sorted);
        for (i, (p, lent)) in all.iter().zip(&refs).enumerate() {
            assert_eq!(map.get(lent.key()), Some(&i));
            assert_eq!(map.get_key_value(lent.key()).map(|(k, _)| k), Some(p));
            assert_eq!(set.get(lent.key()), Some(p));
            let other = format!("{}-x", p.collection);
            let miss = PlaceRef::new(p.container.as_ref(), &other);
            assert_eq!(map.get(miss.key()), None);
            let other = format!("{}\u{1}", p.container.as_str());
            let miss = PlaceRef::new(ContainerRef::of(&other), p.collection);
            assert_eq!(map.get(miss.key()), None);
        }
        // The same characters cut at another point are another place.
        let cut: BTreeSet<Place> = [Place::new(ContainerKey::folder("ab"), "c")].into();
        assert!(!cut.contains(PlaceRef::new(ContainerRef::of("a"), "bc").key()));
    }

    #[test]
    fn revkeys_the_key_of_a_target_is_its_folder_text_collection_and_name() {
        for folder in [
            "All".to_string(),
            String::new(),
            snippet_key("s"),
            "s".to_string(),
        ] {
            let at = Target {
                collection: "security-rules",
                folder: folder.clone(),
                name: "r\u{e9}".to_string(),
                tenant: None,
            };
            assert_eq!(at.container().as_str(), folder);
            let lent = ObjectAtRef::of(&at);
            assert_eq!(
                (lent.container.as_str(), lent.collection, lent.name),
                (folder.as_str(), "security-rules", "r\u{e9}")
            );
            let owned = ObjectAt::of(&at);
            assert_eq!(
                triple(&owned),
                (folder.as_str(), "security-rules", "r\u{e9}")
            );
            // The twin of a rule is the same object in the collection given.
            let twin = lent.to_owned("security-rules-post");
            assert_eq!(
                triple(&twin),
                (folder.as_str(), "security-rules-post", "r\u{e9}")
            );
            let key = ObjectKey {
                name: Some("n".to_string()),
                folder: folder.clone(),
                snippet: None,
            };
            assert_eq!(home_of(&key).as_str(), folder);
            assert_eq!(home_of(&key).snippet(), snippet_of(&folder));
        }
    }
}
