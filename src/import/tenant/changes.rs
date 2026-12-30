//! The changes the comparison found for one API, as the planner works
//! with them.

use super::cx::{change_label, Listings};
use super::Outputs;
use crate::diff::{self, Item};
use crate::error::Result;
use crate::import::Kind;
use crate::json::Value;
use crate::scope::{TenantApi, TenantCollection};
use crate::snapshot;
use crate::text::printable;
use std::collections::{BTreeMap, BTreeSet};

/// A change to one named tenant-level object.
pub(super) struct TenantChange<'r> {
    pub(super) c: &'static TenantCollection,
    pub(super) name: &'r str,
    pub(super) kind: Kind,
    /// The snapshot's object for a create or update.
    pub(super) wanted: Option<&'r Value>,
    /// The tenant's object for an update or delete.
    pub(super) current: Option<&'r Value>,
}

/// What the vendor ships for each item of the report: `Some` for an object
/// of the vendor's that only the tenant changed, which goes back to that.
pub(super) fn resets_of(api: &'static TenantApi, report: &diff::Report) -> Vec<Option<Value>> {
    report
        .items
        .iter()
        .map(|item| match item {
            Item::Deleted { place, value, .. }
                if place.scope == diff::Scope::Tenant && place.folder == api.name =>
            {
                place
                    .tenant_collection()?
                    .plan
                    .reset
                    .map(|reset| reset(value))
            }
            _ => None,
        })
        .collect()
}

/// The changes to the named objects of `api`, in the order they are
/// looked at: the items of the report, the standing objects under their
/// tenant names, and the objects a change above them pushes down.
pub(super) fn changes_of<'r>(
    api: &'static TenantApi,
    report: &'r diff::Report,
    resets: &'r [Option<Value>],
    pushed: &'r [Pushed],
    resent: &'r [Pushed],
    out: &mut Outputs,
) -> Vec<TenantChange<'r>> {
    let (notes, plan) = (&mut *out.notes, &mut *out.plan);
    let (mut changes, nameless) = listed_changes(api, report, resets, notes);
    stand_in(api, &mut changes, notes);
    // An update only for a secret gets its note from the finished plan.
    for (c, name, wanted, current) in resent.iter().chain(pushed) {
        changes.push(TenantChange {
            c,
            name,
            kind: Kind::Update,
            wanted: Some(wanted),
            current: Some(current),
        });
    }
    if let Some((c, ..)) = pushed.first() {
        plan.info.push(format!(
            "{}: a request puts an object at its number and moves the ones below it, so {} \
             object(s) below the first change are sent again as they are",
            diff::tenant_subject(api.name, Some(c.name)),
            pushed.len()
        ));
    }
    for (collection, count) in &nameless {
        notes.push(format!(
            "{}: {count} change(s) to objects without a name, which cannot be addressed; not \
             planned",
            diff::tenant_subject(api.name, Some(collection))
        ));
    }
    changes
}

/// The changes of the report's items for `api`, and how many of each
/// collection have no name. Copies that are matched by content get a note.
fn listed_changes<'r>(
    api: &'static TenantApi,
    report: &'r diff::Report,
    resets: &'r [Option<Value>],
    notes: &mut Vec<String>,
) -> (Vec<TenantChange<'r>>, BTreeMap<&'static str, usize>) {
    let mut changes: Vec<TenantChange> = Vec::new();
    let mut nameless: BTreeMap<&'static str, usize> = BTreeMap::new();
    for (item, reset) in report.items.iter().zip(resets) {
        let (place, key, kind, current, wanted) = match item {
            Item::Added {
                place, key, value, ..
            } => (place, key, Kind::Create, None, Some(value)),
            Item::Deleted {
                place, key, value, ..
            } if reset.is_some() => (place, key, Kind::Update, Some(value), reset.as_ref()),
            Item::Modified {
                place,
                key,
                before,
                after,
            } => (place, key, Kind::Update, Some(before), Some(after)),
            Item::Deleted {
                place, key, value, ..
            } => (place, key, Kind::Delete, Some(value), None),
            _ => continue,
        };
        if place.scope != diff::Scope::Tenant || place.folder != api.name {
            continue;
        }
        let Some(c) = place.tenant_collection() else {
            continue;
        };
        if let (Some(name), Some(_)) = (&key.object.name, &key.content) {
            notes.push(format!(
                "{}/{}: listed more than once with other content, so its copies are matched by \
                 their content; scmuggler never writes them; not planned",
                diff::tenant_subject(api.name, Some(c.name)),
                printable(name)
            ));
            continue;
        }
        match key.object.name.as_deref().filter(|_| key.content.is_none()) {
            Some(name) => changes.push(TenantChange {
                c,
                name,
                kind,
                wanted,
                current,
            }),
            None => *nameless.entry(c.name).or_default() += 1,
        }
    }
    (changes, nameless)
}

/// Turns the create of a standing object and the delete of the tenant's
/// own into one update, or notes that the tenant has none to change.
fn stand_in(api: &'static TenantApi, changes: &mut Vec<TenantChange>, notes: &mut Vec<String>) {
    // The object every tenant has one of (the baseline rule of a policy) is
    // the same one under another name: it is changed and never created.
    for c in api
        .collections
        .iter()
        .filter(|c| c.plan.standing.is_some() && !c.plan.server_made)
    {
        let of = |changes: &[TenantChange], kind: Kind| {
            changes.iter().position(|ch| {
                let object = ch.wanted.or(ch.current);
                std::ptr::eq(ch.c, c) && ch.kind == kind && object.is_some_and(|v| c.stands(v))
            })
        };
        let Some(create) = of(changes, Kind::Create) else {
            continue;
        };
        let wanted = changes.remove(create);
        match of(changes, Kind::Delete) {
            Some(theirs) => {
                changes[theirs].kind = Kind::Update;
                changes[theirs].wanted = wanted.wanted;
            }
            None => notes.push(format!(
                "{}: the tenant lists no baseline of its own to change, and the API creates \
                 none; not planned",
                change_label(api, c, wanted.name)
            )),
        }
    }
}

/// The objects of a collection that is written by number (`ranked`) which
/// both sides hold alike and which the changes above them move: collection,
/// name, and the object of each side.
pub(super) type Pushed = (&'static TenantCollection, String, Value, Value);

pub(super) fn pushed_down(
    api: &'static TenantApi,
    report: &diff::Report,
    listings: &Listings,
) -> Result<Vec<Pushed>> {
    let mut pushed = Vec::new();
    for c in api.collections {
        let Some(key) = c.plan.ranked else { continue };
        let rank = |v: &Value| v.get(key).and_then(Value::as_u64);
        let mut first: Option<u64> = None;
        let mut changed: BTreeSet<&str> = BTreeSet::new();
        for item in &report.items {
            let (place, name, sides) = match item {
                Item::Added {
                    place, key, value, ..
                }
                | Item::Deleted {
                    place, key, value, ..
                } => (place, &key.object.name, [Some(value), None]),
                Item::Modified {
                    place,
                    key,
                    before,
                    after,
                } => (place, &key.object.name, [Some(before), Some(after)]),
                _ => continue,
            };
            let here = place.scope == diff::Scope::Tenant && place.folder == api.name;
            if !here || place.collection != c.name {
                continue;
            }
            changed.extend(name.as_deref());
            let ranks: Vec<Option<u64>> = sides.iter().map(|v| v.and_then(rank)).collect();
            if ranks[0] != ranks[1] {
                first = ranks.into_iter().flatten().chain(first).min();
            }
        }
        let Some(first) = first else { continue };
        let theirs = listings.live(api, c)?;
        for ours in listings.snap(api, c)?.items() {
            let Some(name) = c.key_of(ours) else {
                continue;
            };
            if changed.contains(name.as_str()) || rank(ours).is_none_or(|n| n < first) {
                continue;
            }
            let mut held = theirs.items().iter();
            let held = held.find(|v| c.key_of(v).as_ref() == Some(&name));
            if let Some(held) = held {
                pushed.push((c, name, ours.clone(), held.clone()));
            }
        }
    }
    Ok(pushed)
}

/// What the values the file of missing secrets gives mean for the objects
/// both sides hold alike.
#[derive(Default)]
pub(super) struct Resend {
    /// The objects that get an update only for a secret: a value of the
    /// file differs from the one recorded for the tenant.
    pub(super) updates: Vec<Pushed>,
    /// The notes of the objects whose values were noted for the record
    /// and not sent.
    pub(super) notes: Vec<String>,
}

/// What the report says the comparison did not compare of `api`, and what
/// it found to differ.
struct Compared<'r> {
    /// The whole API was left out.
    nothing: bool,
    /// The collections that were left out.
    left_out: BTreeSet<&'r str>,
    /// The subjects of the lines about content one side holds another
    /// way: a collection or one object.
    one_sided: BTreeSet<&'r str>,
    /// The names of the objects that differ, by collection.
    changed: BTreeMap<&'r str, BTreeSet<&'r str>>,
}

impl<'r> Compared<'r> {
    fn of(api: &TenantApi, report: &'r diff::Report) -> Self {
        let mut found = Compared {
            nothing: false,
            left_out: BTreeSet::new(),
            one_sided: BTreeSet::new(),
            changed: BTreeMap::new(),
        };
        for item in &report.items {
            let (place, key) = match item {
                Item::TenantNotCompared {
                    api: of,
                    collection,
                    ..
                } if of == api.name => {
                    found.nothing |= collection.is_none();
                    found.left_out.extend(collection);
                    continue;
                }
                Item::ShippedOnOneSide { subject, .. } => {
                    found.one_sided.insert(subject);
                    continue;
                }
                Item::Added { place, key, .. }
                | Item::Deleted { place, key, .. }
                | Item::Modified { place, key, .. } => (place, key),
                _ => continue,
            };
            if place.scope == diff::Scope::Tenant && place.folder == api.name {
                let names = found.changed.entry(place.collection).or_default();
                names.extend(key.object.name.as_deref());
            }
        }
        found
    }
}

/// The objects of a listing by their key. A key two objects share names
/// neither.
fn by_key<'v>(c: &TenantCollection, items: &'v [Value]) -> BTreeMap<String, Option<&'v Value>> {
    let mut found: BTreeMap<String, Option<&Value>> = BTreeMap::new();
    for item in items {
        if let Some(key) = c.key_of(item) {
            found
                .entry(key)
                .and_modify(|held| *held = None)
                .or_insert(Some(item));
        }
    }
    found
}

/// The secret paths of `v` that `pick` accepts.
fn secret_paths_where(
    c: &TenantCollection,
    v: &Value,
    pick: &dyn Fn(&Value) -> bool,
) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();
    snapshot::each_secret_mut(&mut v.clone(), c.secret.paths, &[], &mut |path, value| {
        if pick(value) {
            paths.insert(path.to_string());
        }
        None
    });
    paths
}

/// The objects of `api` that the comparison compared and found alike and
/// whose secrets the file of missing secrets gives: the tenant does not
/// give the secret out, the file gives a value for every secret place
/// the tenant's object hides, and an update carries those places. Such an
/// object gets an update when a value differs from the one recorded for
/// the tenant. Where nothing is recorded the value is noted and nothing
/// is sent. `compared` says whether the comparison looked at the tenant
/// level at all. An object the comparison left out for any reason (a
/// collection a side holds in another form or not at all, content a side
/// ships or locks, a parent that was not read, a name two objects share)
/// gets nothing, and so does a collection whose secret scmuggler makes
/// anew.
pub(super) fn secrets_to_resend(
    api: &'static TenantApi,
    report: &diff::Report,
    listings: &Listings,
    (live, snap): (&diff::Snapshot, &diff::Snapshot),
    compared: bool,
) -> Result<Resend> {
    let mut resend = Resend::default();
    // An import of a converted snapshot only creates.
    let Some(file) = snap
        .missing_secrets()
        .filter(|_| compared && snap.manifest().converted_from.is_none())
    else {
        return Ok(resend);
    };
    let Some(sent) = file.sent.as_ref().filter(|_| !file.values.is_empty()) else {
        return Ok(resend);
    };
    let seen = Compared::of(api, report);
    if seen.nothing {
        return Ok(resend);
    }
    let hidden = |v: &Value| v.as_str() == Some(snapshot::SECRET_PLACEHOLDER);
    let none = BTreeSet::new();
    for c in api.collections {
        let subject = diff::tenant_subject(api.name, Some(c.name));
        if c.secret.paths.is_empty()
            || c.secret.new.is_some()
            || seen.left_out.contains(c.name)
            || seen.one_sided.contains(subject.as_str())
        {
            continue;
        }
        let (theirs, ours) = (listings.live(api, c)?, listings.snap(api, c)?);
        let (Some(theirs), Some(ours)) = (theirs.get(), ours.get()) else {
            continue;
        };
        let changed = seen.changed.get(c.name).unwrap_or(&none);
        // What a side ships or locks, and what is below a parent a side
        // ships, locks, or did not read, was not compared.
        let mut locked_parents = BTreeSet::new();
        let parents = c.within.and_then(|within| api.collection(within.parent));
        if let Some(parents) = parents {
            for side in [listings.live(api, parents)?, listings.snap(api, parents)?] {
                locked_parents.extend(parents.locked_names(side.items()));
            }
        }
        let unread = [live, snap].map(|side| side.unread_parents(api.name, c.name));
        let apart = |v: &Value| {
            let below_unread = c
                .parent_of(v)
                .is_some_and(|parent| unread.iter().any(|u| u.iter().any(|p| p == parent)));
            c.ships(v, &locked_parents) || below_unread
        };
        let (theirs, ours) = (by_key(c, theirs), by_key(c, ours));
        for (name, mine) in &ours {
            let (Some(mine), Some(Some(held))) = (mine, theirs.get(name)) else {
                continue;
            };
            let label = change_label(api, c, name);
            if changed.contains(name.as_str())
                || apart(mine)
                || apart(held)
                || seen.one_sided.contains(label.as_str())
            {
                continue;
            }
            // Only a place an update carries: a write of some collections
            // never sends the secret.
            let carried = c.sent_for(true, &c.sendable_one(Value::clone(mine)));
            let carried = secret_paths_where(c, &carried, &|_| true);
            let mut states = Vec::new();
            let given = secret_paths_where(c, mine, &|v| hidden(v))
                .into_iter()
                .filter(|path| c.may_be_given(path) && carried.contains(path))
                .filter(|path| {
                    let place = diff::tenant_place(api.name, c.name, name, path);
                    let value = file.values.get(&place).filter(|text| !text.is_empty());
                    let state = value.map(|value| sent.state(&place, value));
                    state.is_some_and(|state| {
                        states.push((place, state));
                        true
                    })
                })
                .collect::<BTreeSet<String>>();
            let kept = secret_paths_where(c, held, &|v| hidden(v));
            if given.is_empty() || !kept.is_subset(&given) {
                continue;
            }
            match diff::FileSecrets::of(states) {
                diff::FileSecrets::Changed => {
                    let pair = (Value::clone(mine), Value::clone(held));
                    resend.updates.push((c, name.clone(), pair.0, pair.1));
                }
                diff::FileSecrets::Unrecorded(places) => {
                    snap.note_baseline(&places, &label);
                    let why = crate::import::Unsent::Noted;
                    resend.notes.push(crate::import::unsent_note(&label, why));
                }
                diff::FileSecrets::Settled => {}
            }
        }
    }
    Ok(resend)
}
