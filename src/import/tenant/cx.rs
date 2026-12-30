//! What the planner of one API works with: the context it reads and never
//! changes (the two sides, what the tenant holds, and what is locked), and
//! the state it adds to.

use super::changes::{Pushed, TenantChange};
use super::TenantPlan;
use crate::diff::{self, Snapshot};
use crate::error::Result;
use crate::folders::Tree;
use crate::import::{at_of, Op, Target, TenantAt};
use crate::json::Value;
use crate::scope::{self, TenantApi, TenantCollection};
use crate::snapshot::IdMap;
use crate::text::printable;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

/// What the tenant holds of each collection: `None` when it listed none.
pub(super) type Held = BTreeMap<&'static str, Option<BTreeSet<String>>>;

/// One side of the plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Side {
    /// The tenant as it was read.
    Live,
    /// The snapshot to import.
    Snap,
}

/// What one side holds of one tenant-level collection.
#[derive(Clone)]
pub(super) struct Listing(Rc<Option<Vec<Value>>>);

impl Listing {
    /// The objects, or `None` when the side holds no data for the
    /// collection.
    pub(super) fn get(&self) -> Option<&[Value]> {
        self.0.as_deref()
    }

    /// The objects, and none when the side holds no data for the
    /// collection.
    pub(super) fn items(&self) -> &[Value] {
        self.get().unwrap_or_default()
    }
}

/// The tenant-level listings of both sides. `Snapshot::tenant_listing`
/// reads and parses a file, or copies every object, on each call, so a
/// planning pass asks for each listing here: it is read the first time
/// something asks for it, at the place that asks, and kept for the pass.
/// A read that fails is not kept: its error ends the plan.
pub(super) struct Listings<'a> {
    live: &'a Snapshot,
    snap: &'a Snapshot,
    /// The listings read so far, by side, API, and collection.
    read: RefCell<BTreeMap<(Side, &'static str, &'static str), Listing>>,
}

impl<'a> Listings<'a> {
    pub(super) fn new(live: &'a Snapshot, snap: &'a Snapshot) -> Self {
        Listings {
            live,
            snap,
            read: RefCell::new(BTreeMap::new()),
        }
    }

    /// What `side` holds of the collection `c` of `api`.
    pub(super) fn of(&self, side: Side, api: &TenantApi, c: &TenantCollection) -> Result<Listing> {
        let key = (side, api.name, c.name);
        if let Some(kept) = self.read.borrow().get(&key) {
            return Ok(kept.clone());
        }
        let from = match side {
            Side::Live => self.live,
            Side::Snap => self.snap,
        };
        #[cfg(test)]
        counted::count(key);
        let listing = Listing(Rc::new(from.tenant_listing(api, c)?));
        self.read.borrow_mut().insert(key, listing.clone());
        Ok(listing)
    }

    /// What the tenant holds of the collection.
    pub(super) fn live(&self, api: &TenantApi, c: &TenantCollection) -> Result<Listing> {
        self.of(Side::Live, api, c)
    }

    /// What the snapshot holds of the collection.
    pub(super) fn snap(&self, api: &TenantApi, c: &TenantCollection) -> Result<Listing> {
        self.of(Side::Snap, api, c)
    }
}

/// The read-only context of the plan of one API.
pub(super) struct ApiCx<'a> {
    pub(super) api: &'static TenantApi,
    /// The tenant as it was read.
    pub(super) live: &'a Snapshot,
    /// The snapshot to import.
    pub(super) snap: &'a Snapshot,
    /// The ids the tenant listed its objects with.
    pub(super) ids: &'a IdMap,
    /// The tenant-level listings of both sides, as far as they were read.
    pub(super) listings: &'a Listings<'a>,
    /// True when the snapshot was exported from this tenant. A write that
    /// would carry ids of the tenant the snapshot was exported from is
    /// planned only into that tenant.
    pub(super) same_tenant: bool,
    /// The config and listed names of the tenant's folders (setup only).
    pub(super) tenant_folder_names: BTreeSet<String>,
    /// The ranked objects that the changes above them move.
    pub(super) pushed: &'a [Pushed],
    /// What the tenant holds now, by collection, and what an API that was
    /// planned before listed of the collections this one names.
    pub(super) held: Held,
    /// The objects of each collection that are never written (see
    /// `TenantCollection::locked`), on either side.
    pub(super) locked: BTreeMap<&'static str, BTreeSet<String>>,
    /// The objects that are never written because of what they hold (see
    /// `TenantCollection::member_lock`), on either side.
    pub(super) member_locked: BTreeMap<&'static str, BTreeSet<String>>,
    /// The objects only the tenant holds for which the comparison already
    /// says which collections the tenant read did not list for them
    /// (`diff::OneSided::ParentOnlyUnread`), by collection and name.
    pub(super) said_unread: BTreeMap<(&'static str, String), Vec<&'static str>>,
    /// The objects only the tenant holds that the comparison left alone,
    /// because they hold an id of a collection the tenant read did not
    /// list in whole (`diff::OneSided::OnlyNamesUnread`): by collection
    /// and name, that collection.
    pub(super) left_unread: BTreeMap<(&'static str, String), &'static str>,
}

impl ApiCx<'_> {
    /// The label of an object in a note or a problem.
    pub(super) fn label(&self, c: &TenantCollection, name: &str) -> String {
        change_label(self.api, c, name)
    }

    /// The target of an operation for a change.
    pub(super) fn at(
        &self,
        c: &'static TenantCollection,
        change: &TenantChange,
        revision: Option<u64>,
    ) -> Target {
        let api = self.api;
        let object = change.wanted.or(change.current);
        Target {
            collection: c.name,
            folder: String::new(),
            name: change.name.to_string(),
            tenant: Some(TenantAt {
                api: api.name,
                revision,
                within: object.and_then(|v| c.parent_of(v)).map(str::to_string),
            }),
        }
    }

    /// True when the tenant listed the object and every id it has can be
    /// sent.
    pub(super) fn usable(&self, c: &TenantCollection, name: &str) -> bool {
        let (api, ids) = (self.api, self.ids);
        let revisions = ids.revisions(api.name, c.name, name);
        !revisions.is_empty() && revisions.iter().all(|l| c.usable_id(&l.id))
    }

    /// Why the object is never written because of what it holds, if so.
    pub(super) fn held_back(&self, c: &TenantCollection, name: &str) -> Option<&'static str> {
        let member_locked = &self.member_locked;
        let locked = member_locked.get(c.name).is_some_and(|n| n.contains(name));
        c.links.member_lock.filter(|_| locked).map(|lock| lock.why)
    }

    /// True when the tenant holds the object now.
    pub(super) fn in_tenant(&self, collection: &str, name: &str) -> bool {
        let held = &self.held;
        held.get(collection)
            .and_then(Option::as_ref)
            .is_some_and(|n| n.contains(name))
    }
}

/// The accumulators of the plan of one API: the notes and problems of the
/// pass, the tenant-level plan, and what the writes leave for the deletes.
pub(super) struct ApiState<'s, 'c, 'r> {
    /// The `?` notes of the plan, in the order the phases wrote them.
    pub(super) notes: &'s mut Vec<String>,
    /// What keeps the plan from being made.
    pub(super) problems: &'s mut Vec<String>,
    /// The tenant-level plan of every API so far.
    pub(super) plan: &'s mut TenantPlan,
    /// What each collection will hold after the plan, as far as the writes
    /// got, with what the APIs planned before this one will hold of the
    /// collections this one names.
    pub(super) after: BTreeMap<&'static str, BTreeSet<String>>,
    /// The creates and updates that were planned, in plan order.
    pub(super) written: Vec<&'c TenantChange<'r>>,
    /// The writes of a collection that is written by number, which go
    /// behind the deletes of that collection.
    pub(super) ranked: BTreeMap<&'static str, Vec<Op>>,
}

/// True when `sets` holds the object `name` under `collection`.
pub(super) fn holds(
    collection: &str,
    name: &str,
    sets: &BTreeMap<&'static str, BTreeSet<String>>,
) -> bool {
    sets.get(collection).is_some_and(|n| n.contains(name))
}

/// The label of an object of `api` in a note or a problem.
pub(super) fn change_label(api: &TenantApi, c: &TenantCollection, name: &str) -> String {
    format!(
        "{}/{}",
        diff::tenant_subject(api.name, Some(c.name)),
        printable(name)
    )
}

/// The string members of a list, or none for anything else.
pub(super) fn strings(v: Option<&Value>) -> Vec<String> {
    let members = v.and_then(Value::as_array).map(Vec::as_slice);
    let members = members.unwrap_or_default().iter();
    members
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect()
}

/// The names of the tenant's folders, by config and listed name, which a
/// folder definition must not repeat. Only the setup API has folders; for
/// every other API the set holds what the manifest lists and `All`.
pub(super) fn folder_names(
    api: &'static TenantApi,
    live: &Snapshot,
    pulled_tree: &Tree,
    listings: &Listings,
) -> Result<BTreeSet<String>> {
    let live_tree = match api.name == scope::SETUP.name {
        true => live.folder_tree()?,
        false => None,
    };
    let mut tenant_folder_names: BTreeSet<String> = ["All".to_string()].into();
    let setup = api.name == scope::SETUP.name;
    let folders_of = scope::SETUP
        .collections
        .iter()
        .find(|c| c.identity.is_folders);
    if let (true, Some(c)) = (setup, folders_of) {
        for item in listings.live(&scope::SETUP, c)?.items() {
            tenant_folder_names.extend(c.name_of(item).map(str::to_string));
        }
    }
    let pulled = setup.then_some(pulled_tree);
    for tree in live_tree.iter().chain(pulled) {
        let names = tree.names();
        let listed = crate::folders::SHARED_LISTED_AS;
        if names.contains("Shared") || names.contains(listed) {
            tenant_folder_names.extend(["Shared".to_string(), listed.to_string()]);
        }
        tenant_folder_names.extend(names.into_iter().map(str::to_string));
    }
    for f in &live.manifest().folders {
        tenant_folder_names.insert(f.name.clone());
        tenant_folder_names.extend(f.listed_as.clone());
    }
    Ok(tenant_folder_names)
}

/// What the tenant holds now, by collection, and what this API's objects
/// name in an API that was planned before it. Records the id of each
/// listed object in the plan.
pub(super) fn holdings(
    api: &'static TenantApi,
    listings: &Listings,
    ids: &IdMap,
    plan: &mut TenantPlan,
) -> Result<(Held, BTreeMap<&'static str, BTreeSet<String>>)> {
    // What the tenant holds now, by collection: `None` when it listed none.
    let mut held: BTreeMap<&'static str, Option<BTreeSet<String>>> = BTreeMap::new();
    for c in api.collections {
        let names = match c.list.lookup {
            // Such a collection has no file; the pull recorded its names.
            true => Some(
                ids.tenant_objects(api.name, c.name)
                    .map(|(name, _)| name.to_string())
                    .collect(),
            ),
            false => listings
                .live(api, c)?
                .get()
                .map(|items| items.iter().filter_map(|v| c.key_of(v)).collect()),
        };
        held.insert(c.name, names);
        for (name, revisions) in ids.tenant_objects(api.name, c.name) {
            if let Some(latest) = revisions.last() {
                let known = (latest.id.clone(), latest.revision);
                plan.ids.insert((api.name, c.name, name.to_string()), known);
            }
        }
    }
    // What this API's objects name in an API that was planned before it.
    let mut elsewhere: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    let targets = api.collections.iter().flat_map(|c| c.refs);
    for to in targets
        .flat_map(|r| r.targets())
        .filter(|to| to.contains(':'))
    {
        let (home, of) = scope::home_of(api.name, to);
        let listed: BTreeSet<String> = ids
            .tenant_objects(home, of)
            .map(|(name, _)| name.to_string())
            .collect();
        let mut names = listed.clone();
        for op in &plan.writes {
            let target = at_of(op);
            if target.tenant.as_ref().is_some_and(|t| t.api == home) && target.collection == of {
                names.insert(target.name.clone());
            }
        }
        held.insert(to, Some(listed));
        elsewhere.insert(to, names);
    }
    Ok((held, elsewhere))
}

/// The objects of each collection that are never written (see
/// `TenantCollection::locked`), on either side.
pub(super) fn find_locked(
    api: &'static TenantApi,
    listings: &Listings,
) -> Result<BTreeMap<&'static str, BTreeSet<String>>> {
    let mut locked: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    for c in api.collections {
        let mut names = BTreeSet::new();
        for side in [Side::Live, Side::Snap] {
            for item in listings.of(side, api, c)?.items() {
                if let (true, Some(name)) = (c.is_locked(item), c.key_of(item)) {
                    names.insert(name);
                }
            }
        }
        locked.insert(c.name, names);
    }
    Ok(locked)
}

/// The objects that are never written because of what they hold (see
/// `TenantCollection::member_lock`), on either side.
pub(super) fn find_member_locked(
    api: &'static TenantApi,
    snap: &Snapshot,
    listings: &Listings,
) -> Result<BTreeMap<&'static str, BTreeSet<String>>> {
    let mut member_locked: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    for c in api.collections {
        let Some(lock) = c.links.member_lock else {
            continue;
        };
        let Some(of) = api.collection(lock.of) else {
            continue;
        };
        let mut names = BTreeSet::new();
        // A member is looked up on both sides, the tenant first: a snapshot
        // without predefined content does not hold the members that are
        // shipped content (the browser's catalog applications), and the
        // tenant side holds its full listing. A member such a snapshot
        // names that neither side holds counts as one of the lock's kind,
        // so the object is not written on a guess.
        let listed = listings.live(api, of)?;
        // The tenant's members were not listed in this run (the listing
        // was refused or left out).
        let unlisted = listed.get().is_none();
        let wanted = listings.snap(api, of)?;
        // By key once: the listing can hold tens of thousands of members.
        let mut by_key: BTreeMap<String, &Value> = BTreeMap::new();
        for member in listed.items().iter().chain(wanted.items()) {
            if let Some(key) = of.key_of(member) {
                by_key.entry(key).or_insert(member);
            }
        }
        let guess = snap.manifest().without_predefined.is_some();
        // A member no side holds: for an object of the tenant it locks (no
        // value locks) when the tenant's members were not listed, because
        // a delete names no member and nothing else would hold it back. For
        // an object of the snapshot it is shipped content when the
        // snapshot is without predefined content, and else a missing
        // reference, which the reference check notes.
        let field_of = |unresolved_locks: bool| {
            let by_key = &by_key;
            move |_: &str, name: &str, field: &str| -> Option<String> {
                match by_key.get(name) {
                    Some(found) => found.get(field)?.as_str().map(str::to_string),
                    None if unresolved_locks => None,
                    None => lock.open.first().map(|v| v.to_string()),
                }
            }
        };
        for (side, unresolved_locks) in [(Side::Live, unlisted), (Side::Snap, guess)] {
            let field_of = field_of(unresolved_locks);
            for item in listings.of(side, api, c)?.items() {
                if let (true, Some(name)) = (c.locked_by_members(item, &field_of), c.key_of(item)) {
                    names.insert(name);
                }
            }
        }
        member_locked.insert(c.name, names);
    }
    Ok(member_locked)
}

/// True when the tenant listed the object with ids that can be sent.
pub(super) fn usable_in(api: &TenantApi, ids: &IdMap, collection: &str, name: &str) -> bool {
    let (home, collection) = scope::home_of(api.name, collection);
    let Some(api) = scope::api(home) else {
        return false;
    };
    let Some(c) = api.collection(collection) else {
        return false;
    };
    let listed = ids.revisions(api.name, collection, name);
    // Where a listing holds one entry per object, two ids under one name
    // are two objects (two entries of the browser's catalog), and a
    // reference by that name cannot say which one is meant.
    let ids_of: BTreeSet<&str> = listed.iter().map(|l| l.id.as_str()).collect();
    if !c.identity.every_revision_listed && ids_of.len() > 1 {
        return false;
    }
    listed.last().is_some_and(|l| c.usable_id(&l.id))
}

/// Whether a request for this change would name one of several objects of
/// one name, or put such a name into its body, where it says nothing about
/// which of them is meant (`TenantCollection::number_copies`).
pub(super) fn two_of_a_name(
    listings: &Listings,
    api: &TenantApi,
    change: &TenantChange,
) -> Result<bool> {
    let c = change.c;
    let sides = [change.wanted, change.current];
    let mut sides = sides.into_iter().flatten();
    let numbered = |v: &Value| v.get(scope::COPY).is_some();
    let to_copy = |v: &Value| {
        c.links.id_names.iter().any(|n| {
            let name = v.get(n.into).and_then(Value::as_str);
            name.is_some_and(|name| scope::without_copy(name) != name)
        })
    };
    if change.wanted.is_some_and(to_copy) {
        return Ok(true);
    }
    if !c.addressed_by_name() {
        return Ok(false);
    }
    if sides.any(numbered) {
        return Ok(true);
    }
    let listed = listings.live(api, c)?;
    Ok(listed.items().iter().any(|v| {
        let key = c.key_of(v);
        numbered(v) && key.is_some_and(|key| scope::without_copy(&key) == change.name)
    }))
}

/// How often each listing was read from its side, for the tests.
#[cfg(test)]
pub(super) mod counted {
    use super::Side;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    pub(in crate::import::tenant) type Key = (Side, &'static str, &'static str);

    thread_local! {
        static READS: RefCell<BTreeMap<Key, usize>> = const { RefCell::new(BTreeMap::new()) };
    }

    pub(super) fn count(key: Key) {
        READS.with(|reads| *reads.borrow_mut().entry(key).or_default() += 1);
    }

    /// Takes the counts of this thread and starts anew.
    pub(in crate::import::tenant) fn take() -> BTreeMap<Key, usize> {
        READS.with(|reads| std::mem::take(&mut *reads.borrow_mut()))
    }
}
