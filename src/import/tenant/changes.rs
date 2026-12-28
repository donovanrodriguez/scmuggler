//! The changes the comparison found for one API, as the planner works
//! with them.

use super::cx::{change_label, Listings};
use super::Outputs;
use crate::diff::{self, Item};
use crate::error::Result;
use crate::import::Kind;
use crate::json::Value;
use crate::scope::{TenantApi, TenantCollection};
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
    out: &mut Outputs,
) -> Vec<TenantChange<'r>> {
    let (notes, plan) = (&mut *out.notes, &mut *out.plan);
    let (mut changes, nameless) = listed_changes(api, report, resets, notes);
    stand_in(api, &mut changes, notes);
    for (c, name, wanted, current) in pushed {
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
