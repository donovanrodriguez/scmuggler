//! The listings of the tenant as a pass works with them: as they were read,
//! and as they will be once the planned operations ran.

use super::containers::{holds_snippet, Containers};
use super::pass::{PassInput, PassState, Scope};
use crate::client;
use crate::diff::{SharedItems, Snapshot};
use crate::error::Result;
use crate::folders::Tree;
use crate::import::{at_of, home_key, home_of, ContainerKey, ContainerRef, Op, Place, PlaceRef};
use crate::json::Value;
use crate::snapshot::ObjectKey;
use crate::text::printable;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Deref;
use std::sync::Arc;

/// The planned operations by what they do to a listing.
pub(super) struct Changes<'p> {
    /// The snapshot's value of each object the plan updates.
    pub(super) updated: BTreeMap<(&'static str, &'p ObjectKey), &'p Arc<Value>>,
    /// The objects the plan deletes.
    pub(super) deleted: BTreeSet<(&'static str, &'p ObjectKey)>,
    /// The creates of each container and collection.
    pub(super) created: BTreeMap<PlaceRef<'p>, Vec<&'p Pending>>,
}

impl<'p> Changes<'p> {
    /// Sorts the pending operations by kind.
    pub(super) fn of(pending: &'p [Pending]) -> Changes<'p> {
        let updated: BTreeMap<(&'static str, &ObjectKey), &Arc<Value>> = pending
            .iter()
            .filter(|p| p.kind == Kind::Update)
            .map(|p| ((at_of(&p.op).collection, &p.key), &p.value))
            .collect();
        let deleted: BTreeSet<(&'static str, &ObjectKey)> = pending
            .iter()
            .filter(|p| p.kind == Kind::Delete)
            .map(|p| (at_of(&p.op).collection, &p.key))
            .collect();
        let mut created: BTreeMap<PlaceRef, Vec<&Pending>> = BTreeMap::new();
        for p in pending.iter().filter(|p| p.kind == Kind::Create) {
            let at = at_of(&p.op);
            created
                .entry(PlaceRef::new(at.container(), at.collection))
                .or_default()
                .push(p);
        }
        Changes {
            updated,
            deleted,
            created,
        }
    }
}

/// The tenant's listings by place before and after the plan. A place the
/// tenant did not list is in neither map.
pub(super) struct Listings {
    pub(super) before: BTreeMap<Place, Listing>,
    pub(super) after: BTreeMap<Place, Listing>,
    /// The copies a folder no longer lists because the plan detaches their
    /// snippet from it or from a folder above it.
    pub(super) gone: BTreeSet<(Place, ObjectKey)>,
}

impl Listings {
    /// Reads the listings of the tenant and applies the planned operations
    /// and attachments to a copy of them.
    pub(super) fn build(
        inp: &PassInput,
        scope: &Scope,
        cx: &Containers,
        changes: &Changes,
        st: &mut PassState,
    ) -> Result<Listings> {
        let before = before(inp, scope, cx, &mut st.problems)?;
        // An object is listed in its folder and in every folder below it, so a
        // delete or update changes each listing that holds the object, also in
        // a folder or collection the snapshot has no data for, and a create
        // shows up in the object's folder and in the tenant folders below it.
        let mut after = before.clone();
        let overrides = take_out(&mut after, changes);
        bring_back(&mut after, overrides, &cx.tree, inp.snap, &mut st.notes);
        let gone = follow_attachments(&mut after, cx, changes);
        let listings = Listings {
            before,
            after,
            gone,
        };
        #[cfg(test)]
        SHARING.with(|last| last.set(listings.sharing()));
        Ok(listings)
    }

    /// Counts how the entries of the listings share their objects.
    #[cfg(test)]
    fn sharing(&self) -> Sharing {
        let own = |v: &Shared| matches!(v, Shared::Own(_));
        let count = |state: &BTreeMap<Place, Listing>, which: &dyn Fn(&Shared) -> bool| {
            state.values().flatten().filter(|(_, v)| which(v)).count()
        };
        Sharing {
            before: count(&self.before, &|_| true),
            before_own: count(&self.before, &own),
            after: count(&self.after, &|_| true),
            after_own: count(&self.after, &own),
        }
    }
}

/// How the listings of a pass share their objects: the entries before and
/// after the plan, and how many of each are an object of a planned
/// operation and not one a side handed out. No entry is a copy.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::import) struct Sharing {
    pub(in crate::import) before: usize,
    pub(in crate::import) before_own: usize,
    pub(in crate::import) after: usize,
    pub(in crate::import) after_own: usize,
}

#[cfg(test)]
thread_local! {
    static SHARING: std::cell::Cell<Sharing> = const { std::cell::Cell::new(Sharing {
        before: 0,
        before_own: 0,
        after: 0,
        after_own: 0,
    }) };
}

/// The sharing of the listings the last pass on this thread built.
#[cfg(test)]
pub(in crate::import) fn last_sharing() -> Sharing {
    SHARING.with(std::cell::Cell::get)
}

/// The listings of a pass with the named objects of each, for the phases
/// that only read them.
pub(super) struct Views<'v> {
    pub(super) before: &'v BTreeMap<Place, Listing>,
    pub(super) after: &'v BTreeMap<Place, Listing>,
    pub(super) before_names: Names<'v>,
    pub(super) after_names: Names<'v>,
    pub(super) gone: &'v BTreeSet<(Place, ObjectKey)>,
}

impl<'v> Views<'v> {
    /// Indexes the named objects of both sets of listings.
    pub(super) fn of(listings: &'v Listings) -> Views<'v> {
        Views {
            before: &listings.before,
            after: &listings.after,
            before_names: names_of(&listings.before),
            after_names: names_of(&listings.after),
            gone: &listings.gone,
        }
    }
}

/// The tenant's listings now: every folder the tenant listed, every snippet
/// it listed or this plan creates, and what a folder this plan creates
/// starts with.
fn before(
    inp: &PassInput,
    scope: &Scope,
    cx: &Containers,
    problems: &mut Vec<String>,
) -> Result<BTreeMap<Place, Listing>> {
    let (live, snap) = (inp.live, inp.snap);
    let mut before: BTreeMap<Place, Listing> = BTreeMap::new();
    for folder in &live.manifest().folders {
        for c in client::all_collections() {
            let Some(items) = live.shared_listing(&folder.name, c.name)? else {
                continue;
            };
            let nul = |v: &Value, key: &str| {
                let text = v.get(key).and_then(Value::as_str);
                text.is_some_and(|t| t.contains('\u{0}'))
            };
            if items.iter().any(|v| nul(v, "folder") || nul(v, "snippet")) {
                problems.push(format!(
                    "an object of {} in folder {} has a NUL character in its `folder` or \
                     `snippet` value, which no name of SCM has",
                    c.name,
                    printable(&folder.name)
                ));
                continue;
            }
            let container = ContainerKey::folder(folder.name.as_str());
            let listing = Shared::all_of(&items)
                .map(|v| (key_in(c.name, &v, container.as_ref()), v))
                .collect();
            before.insert(Place::new(container, c.name), listing);
        }
    }
    // The snippets the tenant listed, each under its own key. One that
    // this plan creates has every collection, and none holds an object.
    for entry in live.manifest().snippets.iter().flat_map(|s| &s.exported) {
        let container = ContainerKey::snippet(&entry.name);
        for c in live.snippet_collections() {
            let items = live.shared_snippet_listing(&entry.name, c.name)?;
            let listing = items
                .iter()
                .flat_map(Shared::all_of)
                .map(|v| (key_in(c.name, &v, container.as_ref()), v))
                .collect();
            before.insert(Place::new(container.clone(), c.name), listing);
        }
    }
    for name in cx.snippet_names.iter().filter(|n| !holds_snippet(live, n)) {
        for c in &scope.of_snippets {
            before.insert(Place::new(ContainerKey::snippet(name), c.name), Vec::new());
        }
    }
    // A folder this plan creates lists what its parent lists, and the
    // objects of the snippets attached to it.
    for (name, parent) in &cx.new_folders {
        let (container, above) = (ContainerRef::of(name), ContainerRef::of(parent));
        for c in client::all_collections().filter(|c| c.list.bound_to.is_empty()) {
            let Some(mut listing) = before.get(PlaceRef::new(above, c.name).key()).cloned() else {
                continue;
            };
            for snippet in cx.attached_final(name) {
                let from = ContainerKey::snippet(snippet);
                let own = before.get(PlaceRef::new(from.as_ref(), c.name).key());
                listing.extend(own.into_iter().flatten().cloned());
            }
            // The markers of the snippets attached to the new folder come
            // with it, below what it inherits.
            if c.is_ordered() {
                let wanted = snap.shared_listing(name, c.name)?;
                let own = wanted.iter().flat_map(Shared::all_of).filter(|v| {
                    snap.manifest().is_marker(v, name)
                        && v.get("folder").and_then(Value::as_str) == Some(name.as_str())
                });
                listing.extend(own.map(|v| (key_in(c.name, &v, container), v)));
            }
            before.insert(Place::new(container.to_key(), c.name), listing);
        }
    }
    Ok(before)
}

/// An own object of a folder that the plan deletes, in a listing that held
/// it: the listing, the folder of the deleted object, and its name.
struct Override {
    place: Place,
    home: String,
    name: String,
}

/// Takes the deleted objects out of every listing and puts the updated
/// values in. Returns the overrides that went.
fn take_out(after: &mut BTreeMap<Place, Listing>, changes: &Changes) -> Vec<Override> {
    let (updated, deleted) = (&changes.updated, &changes.deleted);
    // A folder lists its own object alone where it has one under the name
    // of an object of a folder above (seen live). When the plan deletes
    // such an override, the folders that listed it list the object above
    // again, which is found once the deletes are taken out.
    let mut overrides: Vec<Override> = Vec::new();
    for (place, listing) in after.iter_mut() {
        let collection = &place.collection;
        if !place.container.as_ref().is_snippet() {
            for (k, _) in listing.iter() {
                let own = k.snippet.is_none() && !home_of(k).is_snippet();
                if let (true, true, Some(name)) =
                    (own, deleted.contains(&(*collection, k)), k.name.as_ref())
                {
                    overrides.push(Override {
                        place: place.clone(),
                        home: k.folder.clone(),
                        name: name.clone(),
                    });
                }
            }
        }
        listing.retain(|(k, _)| !deleted.contains(&(*collection, k)));
        for (k, v) in listing.iter_mut() {
            if let Some(new) = updated.get(&(*collection, &*k)) {
                *v = Shared::Own(Arc::clone(new));
            }
        }
    }
    overrides
}

/// Puts the object of a folder above back into each listing that lost an
/// override of it, and takes back the note that said the copy differs.
fn bring_back(
    after: &mut BTreeMap<Place, Listing>,
    overrides: Vec<Override>,
    tree: &Tree,
    snap: &Snapshot,
    notes: &mut Vec<String>,
) {
    let mut back: Vec<(Place, ObjectKey, Shared)> = Vec::new();
    for Override { place, home, name } in overrides {
        let here = after.get(&place);
        if here.is_some_and(|l| l.iter().any(|(k, _)| k.name.as_deref() == Some(&name))) {
            continue;
        }
        let above = tree.lineage(&home).into_iter().skip(1).find_map(|above| {
            let listing =
                after.get(PlaceRef::new(ContainerRef::of(above), place.collection).key())?;
            listing
                .iter()
                .find(|(k, _)| {
                    k.name.as_deref() == Some(name.as_str())
                        && k.snippet.is_none()
                        && k.folder == above
                })
                .cloned()
        });
        if let Some((key, value)) = above {
            back.push((place, key, value));
        }
    }
    for (place, key, value) in back {
        // The copy that comes back is no difference the plan leaves.
        let text = format!(
            "{}/{} (folder {}): the listing of a folder below {} differs between the \
             tenant and {}, but the listing of {} itself does not; not planned",
            place.collection,
            printable(key.name.as_deref().unwrap_or_default()),
            printable(&key.folder),
            printable(&key.folder),
            snap.shown(),
            printable(&key.folder)
        );
        notes.retain(|n| *n != text);
        if let Some(listing) = after.get_mut(&place) {
            listing.push((key, value));
        }
    }
}

/// Applies the attachments after the plan and the creates to every
/// listing. Returns the copies a folder loses with a detached snippet.
fn follow_attachments(
    after: &mut BTreeMap<Place, Listing>,
    cx: &Containers,
    changes: &Changes,
) -> BTreeSet<(Place, ObjectKey)> {
    let (tree, created) = (&cx.tree, &changes.created);
    // What each snippet holds of the objects the tenant has now.
    let snippet_state: BTreeMap<Place, Listing> = after
        .iter()
        .filter(|(place, _)| place.container.as_ref().is_snippet())
        .map(|(place, listing)| (place.clone(), listing.clone()))
        .collect();
    // The copies a folder no longer lists because the plan detaches their
    // snippet from it or from a folder above it.
    let mut gone: BTreeSet<(Place, ObjectKey)> = BTreeSet::new();
    for (place, listing) in after.iter_mut() {
        let (folder, collection) = (place.container.as_str(), &place.collection);
        if !place.container.as_ref().is_snippet() {
            let line = tree.lineage(folder);
            let was: BTreeSet<&str> = line.iter().flat_map(|f| cx.attached_before(f)).collect();
            let will: BTreeSet<&str> = line.iter().flat_map(|f| cx.attached_final(f)).collect();
            listing.retain(|(k, _)| {
                let from = home_of(k).snippet();
                let detached = from.is_some_and(|s| was.contains(s) && !will.contains(s));
                if detached {
                    gone.insert((place.clone(), k.clone()));
                }
                !detached
            });
            // A snippet the plan attaches brings the objects it holds.
            for snippet in will.difference(&was) {
                let from = ContainerKey::snippet(snippet);
                let own = snippet_state.get(PlaceRef::new(from.as_ref(), collection).key());
                for (k, v) in own.into_iter().flatten() {
                    if !listing.iter().any(|(listed, _)| listed == k) {
                        listing.push((k.clone(), v.clone()));
                    }
                }
            }
        }
        for defining in tree.lineage(folder) {
            for p in created
                .get(&PlaceRef::new(ContainerRef::of(defining), collection))
                .into_iter()
                .flatten()
            {
                listing.push((p.key.clone(), Shared::Own(Arc::clone(&p.value))));
            }
            // The folder also lists the objects of the snippets attached
            // to it or to a folder above it.
            for snippet in cx.attached_final(defining) {
                let container = ContainerKey::snippet(snippet);
                let new = created.get(&PlaceRef::new(container.as_ref(), collection));
                for p in new.into_iter().flatten() {
                    listing.push((p.key.clone(), Shared::Own(Arc::clone(&p.value))));
                }
            }
        }
    }
    gone
}

pub(super) type Listing = Vec<(ObjectKey, Shared)>;

/// One object of a listing, shared with where it came from: a clone of it
/// copies no object. It reads as the `Value` it stands for.
#[derive(Clone)]
pub(super) enum Shared {
    /// The object at an index of a listing as a side hands it out.
    Listed(SharedItems, usize),
    /// The object of a planned operation.
    Own(Arc<Value>),
}

impl Shared {
    /// Every object of a listing a side handed out, in its order.
    pub(super) fn all_of(items: &SharedItems) -> impl Iterator<Item = Shared> + '_ {
        (0..items.len()).map(move |i| Shared::Listed(Arc::clone(items), i))
    }
}

impl Deref for Shared {
    type Target = Value;

    fn deref(&self) -> &Value {
        match self {
            Shared::Listed(items, at) => &items[*at],
            Shared::Own(value) => value,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::import) enum Kind {
    Create,
    Update,
    Delete,
}

/// An operation before the plan is put in order.
pub(super) struct Pending {
    /// The order when no reference says otherwise: collection rank, folder
    /// index, place in the snapshot's rulebase (for a create in a rulebase
    /// without a move request, else 0), and name.
    pub(super) rank: Rank,
    pub(super) kind: Kind,
    pub(super) key: ObjectKey,
    pub(super) op: Op,
    /// For a create or update the snapshot's object, for a delete the
    /// tenant's. Its references decide the order.
    pub(super) value: Arc<Value>,
    /// For a delete in a collection with a deferrable reference: the
    /// tenant's object as an update would send it, when an update can
    /// carry it. A loop of deletes is broken by sending it without the
    /// entries that form the loop.
    pub(super) sent: Option<Value>,
    /// For a create whose value another object of the tenant holds
    /// (`Collection::unique_in_line`) while this plan deletes that object:
    /// the folder and name of that object, whose delete is sent right
    /// before this create, and the note for the case that it cannot be.
    pub(super) after_delete: Option<HolderSwap>,
}

/// The order of a pending operation when no reference says otherwise. The
/// derived order compares the fields from the first to the last.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Rank {
    /// The rank of the collection in the registry.
    pub(super) collection: usize,
    /// The place of the container among the containers of the plan.
    pub(super) container: usize,
    /// The place in the snapshot's rulebase, for a create in a rulebase
    /// without a move request or in a new container; else 0.
    pub(super) listed_at: usize,
    pub(super) name: String,
}

/// The holder of a value a create needs, whose delete goes right before
/// the create.
pub(super) struct HolderSwap {
    /// The folder of the holder.
    pub(super) home: ContainerKey,
    /// The name the holder has.
    pub(super) held_as: String,
    /// The note for the case that the delete cannot go first.
    pub(super) note: String,
}

/// The key of `value` in the planner's listing of `container`.
pub(super) fn key_in(collection: &str, value: &Value, container: ContainerRef) -> ObjectKey {
    home_key(ObjectKey::keyed(collection, value, container.as_str()))
}

/// The listing of one collection of a folder; empty when there is none.
pub(super) fn listed<'a>(
    state: &'a BTreeMap<Place, Listing>,
    folder: ContainerRef,
    collection: &'static str,
) -> &'a [(ObjectKey, Shared)] {
    state
        .get(PlaceRef::new(folder, collection).key())
        .map_or(&[], Vec::as_slice)
}

/// The named objects of every listing, by container, collection, and name. A
/// place the tenant did not list has no entry.
pub(super) type Names<'a> =
    BTreeMap<ContainerRef<'a>, BTreeMap<&'static str, BTreeMap<&'a str, Vec<&'a ObjectKey>>>>;

pub(super) fn names_of(state: &BTreeMap<Place, Listing>) -> Names<'_> {
    let mut names = Names::new();
    for (place, listing) in state {
        let here = names
            .entry(place.container.as_ref())
            .or_default()
            .entry(place.collection)
            .or_default();
        for (key, _) in listing {
            if let Some(name) = key.name.as_deref() {
                here.entry(name).or_default().push(key);
            }
        }
    }
    names
}

/// True when the tenant listed `collection` for `folder`.
pub(super) fn has_listing(names: &Names, folder: ContainerRef, collection: &str) -> bool {
    names
        .get(folder.as_str())
        .is_some_and(|here| here.contains_key(collection))
}

/// The objects called `name` that `folder` lists in `collection`.
pub(super) fn named<'n, 'a>(
    names: &'n Names<'a>,
    folder: ContainerRef,
    collection: &str,
    name: &str,
) -> &'n [&'a ObjectKey] {
    names
        .get(folder.as_str())
        .and_then(|here| here.get(collection))
        .and_then(|here| here.get(name))
        .map_or(&[], Vec::as_slice)
}

#[cfg(test)]
mod sharing {
    use super::{take_out, Changes, Listing, Place, Shared};
    use crate::diff::SharedItems;
    use crate::import::ContainerKey;
    use crate::json::{json, Value};
    use crate::snapshot::ObjectKey;
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    fn key(name: &str) -> ObjectKey {
        ObjectKey::keyed("addresses", &json!({"name": name, "folder": "All"}), "All")
    }

    #[test]
    fn an_entry_of_a_listing_is_the_object_the_side_handed_out() {
        let items: SharedItems = Arc::new(vec![json!({"name": "a"}), json!({"name": "b"})]);
        let entries: Vec<Shared> = Shared::all_of(&items).collect();
        assert_eq!(entries.len(), 2);
        for (i, entry) in entries.iter().enumerate() {
            assert!(std::ptr::eq::<Value>(&**entry, &items[i]));
            assert!(std::ptr::eq::<Value>(&*entry.clone(), &items[i]));
        }
        // One count for the side and one for each entry: no second list.
        assert_eq!(Arc::strong_count(&items), 3);
    }

    #[test]
    fn a_delete_and_an_update_change_one_entry_each_and_copy_no_object() {
        let items: SharedItems = Arc::new(vec![
            json!({"name": "stays", "folder": "All"}),
            json!({"name": "goes", "folder": "All"}),
            json!({"name": "changes", "folder": "All"}),
        ]);
        let listing: Listing = Shared::all_of(&items)
            .map(|v| (key(v["name"].as_str().unwrap()), v))
            .collect();
        let place = Place::new(ContainerKey::folder("All"), "addresses");
        let before: BTreeMap<Place, Listing> = [(place.clone(), listing)].into();
        let mut after = before.clone();
        let (goes, changes) = (key("goes"), key("changes"));
        let new = Arc::new(json!({"name": "changes", "folder": "All", "description": "x"}));
        let planned = Changes {
            updated: [(("addresses", &changes), &new)].into(),
            deleted: BTreeSet::from([("addresses", &goes)]),
            created: BTreeMap::new(),
        };
        take_out(&mut after, &planned);
        let after = &after[&place];
        assert_eq!(after.len(), 2);
        assert!(std::ptr::eq::<Value>(&*after[0].1, &items[0]));
        assert!(std::ptr::eq::<Value>(&*after[1].1, &*new));
        // The listing before still holds the three objects of the side.
        for (i, (_, v)) in before[&place].iter().enumerate() {
            assert!(std::ptr::eq::<Value>(&**v, &items[i]));
        }
    }
}

#[cfg(test)]
mod revkeys {
    use super::Rank;

    #[test]
    fn revkeys_a_rank_sorts_as_the_tuple_of_its_fields_in_their_order() {
        let numbers = [0, 1, 2, usize::MAX];
        let names = ["", "a", "ab", "B", "\u{e9}"];
        let mut ranks = Vec::new();
        for collection in numbers {
            for container in numbers {
                for listed_at in numbers {
                    for name in names {
                        ranks.push(Rank {
                            collection,
                            container,
                            listed_at,
                            name: name.to_string(),
                        });
                    }
                }
            }
        }
        let tuple = |r: &Rank| (r.collection, r.container, r.listed_at, r.name.clone());
        for a in &ranks {
            for b in &ranks {
                assert_eq!(a.cmp(b), tuple(a).cmp(&tuple(b)), "{a:?} against {b:?}");
                assert_eq!(a.partial_cmp(b), tuple(a).partial_cmp(&tuple(b)));
                assert_eq!(a == b, tuple(a) == tuple(b));
            }
        }
    }
}
