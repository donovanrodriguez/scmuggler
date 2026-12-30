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
    resent: &'r [Resent],
    out: &mut Outputs,
) -> Vec<TenantChange<'r>> {
    let (notes, plan) = (&mut *out.notes, &mut *out.plan);
    let (mut changes, nameless) = listed_changes(api, report, resets, notes);
    stand_in(api, &mut changes, notes);
    for ((c, name, wanted, current), why) in resent {
        changes.push(TenantChange {
            c,
            name,
            kind: Kind::Update,
            wanted: Some(wanted),
            current: Some(current),
        });
        notes.push(format!(
            "{}: {}, which does not give it out, with the value in {} of the snapshot, \
             because {why}; nothing else of the object differs (the update stays planned)",
            change_label(api, c, name),
            crate::import::REPLACES_A_SECRET,
            snapshot::MISSING_SECRETS_FILE
        ));
    }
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

/// An object both sides hold alike whose secret the file of missing
/// secrets gives with a value that was not the one sent last, and why.
pub(super) type Resent = (Pushed, &'static str);

/// The objects of `api` that both sides hold alike and that get an update
/// only for a secret: the tenant does not give the secret out, the file
/// of missing secrets gives a value for every secret place the tenant's
/// object hides, and the record of what was sent does not hold one of
/// those values. A collection whose secret scmuggler makes anew is left
/// out, and so is every object without a record to go by.
pub(super) fn secrets_to_resend(
    api: &'static TenantApi,
    report: &diff::Report,
    listings: &Listings,
    snap: &diff::Snapshot,
) -> Result<Vec<Resent>> {
    let mut resent = Vec::new();
    // An import of a converted snapshot only creates.
    let Some(file) = snap
        .missing_secrets()
        .filter(|_| snap.manifest().converted_from.is_none())
    else {
        return Ok(resent);
    };
    let Some(sent) = file.sent.as_ref().filter(|_| !file.values.is_empty()) else {
        return Ok(resent);
    };
    let hidden = |v: &Value| v.as_str() == Some(snapshot::SECRET_PLACEHOLDER);
    for c in api.collections {
        if c.secret.paths.is_empty() || c.secret.new.is_some() {
            continue;
        }
        let changed: BTreeSet<&str> = report
            .items
            .iter()
            .filter_map(|item| match item {
                Item::Added { place, key, .. }
                | Item::Deleted { place, key, .. }
                | Item::Modified { place, key, .. } => Some((place, key)),
                _ => None,
            })
            .filter(|(place, _)| {
                place.scope == diff::Scope::Tenant
                    && place.folder == api.name
                    && place.collection == c.name
            })
            .filter_map(|(_, key)| key.object.name.as_deref())
            .collect();
        let theirs = listings.live(api, c)?;
        for ours in listings.snap(api, c)?.items() {
            let Some(name) = c.key_of(ours).filter(|n| !changed.contains(n.as_str())) else {
                continue;
            };
            let mut held = theirs.items().iter();
            let Some(held) = held.find(|v| c.key_of(v).as_ref() == Some(&name)) else {
                continue;
            };
            let mut given = BTreeSet::new();
            let mut states = Vec::new();
            snapshot::each_secret_mut(&mut ours.clone(), c.secret.paths, &[], &mut |path, v| {
                let place = format!("tenant {}/{}/{name}/{path}", api.name, c.name);
                let value = file.values.get(&place).filter(|text| !text.is_empty());
                if let (true, true, Some(value)) = (hidden(v), c.may_be_given(path), value) {
                    given.insert(path.to_string());
                    states.push(sent.state(&place, value));
                }
                None
            });
            let mut kept = BTreeSet::new();
            snapshot::each_secret_mut(&mut held.clone(), c.secret.paths, &[], &mut |path, v| {
                if hidden(v) {
                    kept.insert(path.to_string());
                }
                None
            });
            let why = match () {
                () if given.is_empty() || !kept.is_subset(&given) => continue,
                () if states.contains(&diff::Sent::Other) => {
                    "that value differs from the one sent to this tenant before"
                }
                () if states.contains(&diff::Sent::Never) => {
                    "that value was not sent to this tenant before"
                }
                () => continue,
            };
            resent.push(((c, name, ours.clone(), held.clone()), why));
        }
    }
    Ok(resent)
}
