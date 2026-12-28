//! The tenant-level part of a plan: the objects of the product APIs of
//! `scope.rs`, planned API by API.

use super::*;

mod changes;
mod cx;
mod order;
mod state;
mod write;

use changes::*;
use cx::*;
use order::*;
use state::*;
use write::*;

/// The tenant-level part of a plan.
pub(super) struct TenantPlan {
    /// Creates and updates, each collection after the ones it refers to.
    pub(super) writes: Vec<Op>,
    /// Deletes, each collection before the ones it refers to.
    pub(super) deletes: Vec<Op>,
    /// Updates that are sent after every delete of the plan
    /// (`TenantCollection::after_deletes`).
    pub(super) late: Vec<Op>,
    pub(super) ids: TenantIds,
    /// See `Plan::info`.
    pub(super) info: Vec<String>,
}

/// Plans the tenant-level changes of `report` (see `scope.rs`).
///
/// An added object is created, a changed one is updated by the id of its
/// current revision, and a deleted one is deleted. Where the API keeps
/// every revision of an object, a delete removes each stored revision with
/// one operation, lowest revision first, so that a run that stops half way
/// leaves the current revision in place.
///
/// A create or update that names an object the tenant will not have after
/// the plan is not planned, because the API drops a reference it cannot
/// resolve (seen live). A delete of an object that an object the plan
/// leaves or writes still names is a problem, as for folder objects. A
/// delete that only stored older revisions of a remaining object block is
/// left out with a note: the API refuses it (seen live), and scmuggler does
/// not delete single revisions of an object it keeps.
pub(super) fn plan_tenant(
    report: &diff::Report,
    (live, tree): (&Snapshot, &Tree),
    snap: &Snapshot,
    ids: &IdMap,
    notes: &mut Vec<String>,
    problems: &mut Vec<String>,
) -> Result<TenantPlan> {
    let mut plan = TenantPlan {
        writes: Vec::new(),
        deletes: Vec::new(),
        late: Vec::new(),
        ids: TenantIds::new(),
        info: Vec::new(),
    };
    for api in scope::TENANT_APIS.iter().copied() {
        plan_tenant_api(
            api,
            report,
            (live, tree),
            snap,
            ids,
            notes,
            problems,
            &mut plan,
        )?;
    }
    write_needed_first(&mut plan, live, notes)?;
    Ok(plan)
}

/// Puts the writes of a collection that names objects of another API
/// (`TenantCollection::needs`) behind the writes of that API, and leaves out
/// one that names an object the tenant will not have, because the API
/// refuses it. Nothing is left out when the tenant's objects were not read.
fn write_needed_first(
    plan: &mut TenantPlan,
    live: &Snapshot,
    notes: &mut Vec<String>,
) -> Result<()> {
    let of = |op: &Op| {
        let at = at_of(op);
        scope::api(at.tenant.as_ref()?.api)?.collection(at.collection)
    };
    let mut waiting = Vec::new();
    for op in std::mem::take(&mut plan.writes) {
        match of(&op).is_some_and(|c| !c.needs.is_empty()) {
            true => waiting.push(op),
            false => plan.writes.push(op),
        }
    }
    for op in waiting {
        let Some(c) = of(&op) else { continue };
        let (Op::Create { body, .. } | Op::Update { body, .. }) = &op else {
            plan.writes.push(op);
            continue;
        };
        let mut lacks = None;
        for (path, target) in c.needs {
            let (home, name) = scope::home_of("", target);
            let Some((api, to)) = scope::api(home).and_then(|a| Some((a, a.collection(name)?)))
            else {
                continue;
            };
            let Some(listed) = live.tenant_listing(api, to)? else {
                continue;
            };
            let mut there: BTreeSet<String> = listed.iter().filter_map(|v| to.key_of(v)).collect();
            for planned in &plan.writes {
                let at = at_of(planned);
                if at.tenant.as_ref().is_some_and(|t| t.api == home) && at.collection == name {
                    there.insert(at.name.clone());
                }
            }
            // The lab's own profile holds a predefined name in lower case.
            let there: BTreeSet<String> = there.iter().map(|n| n.to_lowercase()).collect();
            let named = scope::texts_at(body, path);
            lacks = lacks.or(named
                .into_iter()
                .find(|n| !there.contains(&n.to_lowercase()))
                .map(|n| (n.to_string(), home, name)));
        }
        match lacks {
            None => plan.writes.push(op),
            Some((name, home, of)) => notes.push(format!(
                "{}: names `{}` of {}, which the tenant will not have after this plan; not \
                 planned",
                target_label(at_of(&op)),
                printable(&name),
                diff::tenant_subject(home, Some(of))
            )),
        }
    }
    Ok(())
}

/// A change to one named tenant-level object.
struct TenantChange<'r> {
    c: &'static TenantCollection,
    name: &'r str,
    kind: Kind,
    /// The snapshot's object for a create or update.
    wanted: Option<&'r Value>,
    /// The tenant's object for an update or delete.
    current: Option<&'r Value>,
}

#[allow(clippy::too_many_arguments)]
fn plan_tenant_api(
    api: &'static TenantApi,
    report: &diff::Report,
    (live, pulled_tree): (&Snapshot, &Tree),
    snap: &Snapshot,
    ids: &IdMap,
    notes: &mut Vec<String>,
    problems: &mut Vec<String>,
    plan: &mut TenantPlan,
) -> Result<()> {
    let tenant_folder_names = folder_names(api, live, pulled_tree)?;
    // An object of the vendor's that only the tenant changed goes back to
    // what the vendor ships.
    let resets = resets_of(api, report);
    let pushed = pushed_down(api, report, live, snap)?;
    let changes = changes_of(api, report, &resets, &pushed, notes, plan);
    let (held, elsewhere) = holdings(api, live, ids, plan)?;
    let cx = ApiCx {
        api,
        live,
        snap,
        ids,
        same_tenant: snap.manifest().tsg_id == live.manifest().tsg_id,
        tenant_folder_names,
        pushed: &pushed,
        held,
        locked: locked_names(api, live, snap)?,
        member_locked: member_locked_names(api, live, snap)?,
    };
    // Writes, collection by collection, so that a reference is checked
    // against what the earlier collections will hold after the plan.
    let mut st = ApiState {
        notes,
        problems,
        plan,
        after: elsewhere,
        written: Vec::new(),
        ranked: BTreeMap::new(),
    };
    for c in api.collections {
        plan_writes(&cx, &mut st, &changes, c)?;
    }
    let ApiState {
        notes,
        problems,
        plan,
        written,
        mut ranked,
        ..
    } = st;
    let label = |c: &TenantCollection, name: &str| cx.label(c, name);
    let at = |c: &'static TenantCollection, change: &TenantChange, revision: Option<u64>| {
        cx.at(c, change, revision)
    };
    let usable = |c: &TenantCollection, name: &str| cx.usable(c, name);
    let held_back = |c: &TenantCollection, name: &str| cx.held_back(c, name);
    let locked = &cx.locked;

    // Deletes, the last collection first.
    let first_delete = plan.deletes.len();
    let deleting: BTreeSet<(&'static str, &str)> = changes
        .iter()
        .filter(|ch| ch.kind == Kind::Delete)
        .map(|ch| (ch.c.name, ch.name))
        .collect();
    // The objects the snapshot lacks that stay in the tenant all the same,
    // because the tool never deletes them. What belongs to such an object
    // (`within`) stays with it: the snapshot says nothing about the parent,
    // so its lack of the children is no statement about them either.
    let mut staying: BTreeSet<(&'static str, &str)> = changes
        .iter()
        .filter(|ch| ch.kind == Kind::Delete && ch.c.view_of.is_none())
        .filter(|ch| {
            !ch.c.deletes
                || ch
                    .current
                    .is_some_and(|v| ch.c.is_locked(v) || ch.c.stands(v))
                || held_back(ch.c, ch.name).is_some()
                || !ch.c.name_ok(ch.name)
        })
        .map(|ch| (ch.c.name, ch.name))
        .collect();
    for ch in changes.iter().filter(|ch| ch.kind == Kind::Delete) {
        if two_of_a_name(live, api, ch)? {
            staying.insert((ch.c.name, ch.name));
        }
    }
    // What belongs to a staying or locked object, and the view of a staying
    // object, stay too. Parents rank before their children, so one walk in
    // registry order reaches every level.
    for c in api.collections {
        for ch in changes
            .iter()
            .filter(|ch| std::ptr::eq(ch.c, c) && ch.kind == Kind::Delete)
        {
            let by_parent = c.within.is_some_and(|w| {
                ch.current.and_then(|v| c.parent_of(v)).is_some_and(|p| {
                    staying.contains(&(w.parent, p)) || locked[w.parent].contains(p)
                })
            });
            let by_view = c.view_of.is_some_and(|of| staying.contains(&(of, ch.name)));
            if by_parent || by_view {
                staying.insert((c.name, ch.name));
            }
        }
    }
    for c in api.collections.iter().rev() {
        let mut mine: Vec<&TenantChange> = changes
            .iter()
            .filter(|ch| std::ptr::eq(ch.c, c) && ch.kind == Kind::Delete)
            .collect();
        mine.sort_by_key(|ch| ch.name);
        let deletes_before = plan.deletes.len();
        let mut left_with: BTreeMap<&str, usize> = BTreeMap::new();
        for change in mine {
            let label = label(c, change.name);
            if let Some(why) = held_back(c, change.name) {
                notes.push(format!(
                    "{label}: in the tenant and not in {}; {why}, so it is left alone",
                    snap.shown()
                ));
                continue;
            }
            // A view goes with the object it is a view of, which has a
            // change of its own.
            if c.view_of.is_some() {
                continue;
            }
            // What goes with the object it is told by needs no line.
            let goes_along = c.names.iter().any(|(field, to)| {
                let parent = change.current.and_then(|v| v.get(field)?.as_str());
                (c.key_also.contains(field) || c.name_key == *field)
                    && parent.is_some_and(|p| {
                        deleting.contains(&(*to, p)) && !staying.contains(&(*to, p))
                    })
            });
            if !c.deletes && goes_along {
                continue;
            }
            if !c.deletes {
                notes.push(format!(
                    "{label}: in the tenant and not in {}; scmuggler never deletes {}{}, so it \
                     is left alone",
                    snap.shown(),
                    a(c.noun),
                    because(c)
                ));
                continue;
            }
            if change
                .current
                .is_some_and(|v| c.is_locked(v) || c.stands(v))
            {
                notes.push(format!(
                    "{label}: in the tenant and not in {}; a predefined or default {}, which \
                     scmuggler never deletes, so it is left alone",
                    snap.shown(),
                    c.noun
                ));
                continue;
            }
            if !c.name_ok(change.name) {
                notes.push(unaddressable(&label, c));
                continue;
            }
            if two_of_a_name(live, api, change)? {
                notes.push(by_name_note(&label, c));
                continue;
            }
            if let Some(within) = c.within {
                let parent = change.current.and_then(|v| c.parent_of(v));
                if let Some(p) = parent.filter(|p| staying.contains(&(within.parent, *p))) {
                    *left_with.entry(p).or_default() += 1;
                    continue;
                }
                if parent.is_some_and(|p| locked[within.parent].contains(p)) {
                    notes.push(format!(
                        "{label}: in the tenant and not in {}; it belongs to a predefined or \
                         default object of {}, whose content scmuggler never changes, so it is \
                         left alone",
                        snap.shown(),
                        diff::tenant_subject(api.name, Some(within.parent))
                    ));
                    continue;
                }
                if !parent.is_some_and(|p| usable_in(api, ids, within.parent, p)) {
                    problems.push(format!(
                        "cannot delete {label}: the tenant listed no usable id for the object \
                         of {} it belongs to",
                        diff::tenant_subject(api.name, Some(within.parent))
                    ));
                    continue;
                }
            }
            let own_ids: Vec<&str> = ids
                .revisions(api.name, c.name, change.name)
                .iter()
                .map(|l| l.id.as_str())
                .filter(|id| !id.is_empty())
                .collect();
            // Objects the plan writes or leaves as they are that name this one.
            let mut named_by: Vec<String> = Vec::new();
            // Stored revisions of remaining objects that name it.
            let mut revisions_naming: Vec<String> = Vec::new();
            let mut unread: Vec<&'static str> = Vec::new();
            for referrer in api.collections {
                let by_name = referrer.names.iter().any(|(_, to)| *to == c.name);
                let by_id = referrer.id_links.iter().any(|l| l.to.contains(&c.name));
                if !referrer.refs.iter().any(|r| r.names(c.name)) && !by_name && !by_id {
                    continue;
                }
                // The API takes a deleted object out of an order that is
                // written after the deletes.
                if referrer.after_deletes {
                    continue;
                }
                let links_it = |v: &Value| {
                    referrer
                        .linked_ids(v)
                        .iter()
                        .any(|(to, id)| to.contains(&c.name) && own_ids.contains(&id.as_str()))
                };
                let Some(items) = live.tenant_listing(api, referrer)? else {
                    unread.push(referrer.name);
                    continue;
                };
                let names_it = |v: &Value| {
                    let by_ref = referrer
                        .referenced(v)
                        .iter()
                        .any(|(r, n)| r.points(n).contains(&(c.name, change.name)));
                    let by_name = referrer
                        .named(v)
                        .iter()
                        .any(|(_, to, n)| *to == c.name && *n == change.name);
                    by_ref || by_name
                };
                for item in &items {
                    let Some(name) = referrer.key_of(item) else {
                        continue;
                    };
                    let name = name.as_str();
                    let key = (referrer.name, name);
                    // What cannot be deleted by itself goes with the object
                    // it is told by (a value of a tag, a rule instance).
                    let part_of = !referrer.deletes
                        && referrer.names.iter().any(|(field, to)| {
                            *to == c.name
                                && (referrer.key_also.contains(field)
                                    || referrer.name_key == *field)
                                && item.get(field).and_then(Value::as_str) == Some(change.name)
                        });
                    if part_of {
                        continue;
                    }
                    if deleting.contains(&key) && !staying.contains(&key) {
                        continue;
                    }
                    // A write that names an object the plan deletes is never
                    // planned, so a written referrer no longer names it.
                    // The same goes for a write of another view of it.
                    let rewritten = written.iter().any(|w| {
                        let view = [w.c.reuse, w.c.view_of].contains(&Some(referrer.name));
                        (std::ptr::eq(w.c, referrer) || view) && w.name == name
                    });
                    if !rewritten && names_it(item) {
                        named_by.push(label_of(api, referrer, name));
                        continue;
                    }
                    // An id survives a rewrite when the new body holds it.
                    let rewrite = written
                        .iter()
                        .find(|w| std::ptr::eq(w.c, referrer) && w.name == name)
                        .and_then(|w| w.wanted);
                    if rewrite.map_or(links_it(item), links_it) {
                        named_by.push(format!("{} (by id)", label_of(api, referrer, name)));
                        continue;
                    }
                    for stored in ids.revisions(api.name, referrer.name, name) {
                        if stored
                            .names
                            .iter()
                            .any(|(to, n)| *to == c.name && n == change.name)
                        {
                            revisions_naming.push(match stored.revision {
                                Some(r) => {
                                    format!("revision {r} of {}", label_of(api, referrer, name))
                                }
                                None => label_of(api, referrer, name),
                            });
                        }
                    }
                }
            }
            let shown = |found: &[String]| {
                let mut names: Vec<String> = found.iter().take(REFERRERS_SHOWN).cloned().collect();
                if found.len() > REFERRERS_SHOWN {
                    names.push(format!("{} more", found.len() - REFERRERS_SHOWN));
                }
                names.join(", ")
            };
            if !named_by.is_empty() {
                problems.push(format!(
                    "cannot delete {label}: still named by {}, which the plan leaves in place; \
                     remove the reference in the snapshot's source or keep the object",
                    shown(&named_by)
                ));
                continue;
            }
            if !revisions_naming.is_empty() {
                notes.push(format!(
                    "{label}: still named by {}; the API keeps every revision of an object and \
                     refuses this delete while one of them names it, so it is not planned",
                    shown(&revisions_naming)
                ));
                staying.insert((c.name, change.name));
                continue;
            }
            for referrer in unread {
                notes.push(format!(
                    "{}: {} did not list it, so references from it to {label} were not checked",
                    diff::tenant_subject(api.name, Some(referrer)),
                    live.shown()
                ));
            }
            if !usable(c, change.name) {
                problems.push(format!(
                    "cannot delete {label}: the tenant listed no usable id for it"
                ));
                continue;
            }
            let stored = ids.revisions(api.name, c.name, change.name);
            // Without revisions, two entries are copies of one object (a
            // subnet listed once per segment), and one delete removes it.
            let stored = match c.every_revision_listed {
                true => stored,
                false => &stored[stored.len().saturating_sub(1)..],
            };
            for stored in stored {
                let revision = match c.every_revision_listed {
                    true => stored.revision,
                    false => None,
                };
                plan.deletes.push(Op::Delete {
                    at: at(c, change, revision),
                    id: stored.id.clone(),
                });
            }
            if !c.side_effect.is_empty() {
                notes.push(format!(
                    "{label}: this delete {} (the delete stays planned)",
                    c.side_effect
                ));
            }
        }
        let subject = diff::tenant_subject(api.name, Some(c.name));
        if let Some(within) = c.within {
            for (parent, count) in &left_with {
                notes.push(format!(
                    "{subject}: {count} object(s) of {} are in the tenant and not in {}; that \
                     object is not in the snapshot either and scmuggler never deletes it, so what \
                     belongs to it is left alone",
                    printable(&label_of(
                        api,
                        api.collection(within.parent).unwrap_or(c),
                        parent
                    )),
                    snap.shown()
                ));
            }
        }
        let deleted = plan.deletes.len() - deletes_before;
        plan.deletes
            .extend(ranked.remove(c.name).unwrap_or_default());
        if deleted > 1 && !c.many_deletes.is_empty() {
            notes.push(format!(
                "{subject}: {deleted} deletes are planned, and {} (the deletes stay planned)",
                c.many_deletes
            ));
        }
        let created = plan.writes.iter().any(|op| {
            let here = at_of(op);
            let api_here = here.tenant.as_ref().is_some_and(|t| t.api == api.name);
            matches!(op, Op::Create { .. }) && api_here && here.collection == c.name
        });
        if created && deleted > 0 && !c.no_rename.is_empty() {
            notes.push(format!(
                "{subject}: this plan creates and deletes objects, and {} (both stay planned)",
                c.no_rename
            ));
        }
    }

    // A view whose lists keep the objects they name from being deleted
    // (`blocks_deletes`). An update of such a view is among the writes, so
    // it is sent before the deletes. A view that goes with its object has
    // no update: when the plan deletes objects its lists name, one update
    // takes those names out, right before the deletes of this API.
    let planned: BTreeSet<(&'static str, String)> = plan.deletes[first_delete..]
        .iter()
        .filter(|op| matches!(op, Op::Delete { .. }))
        .map(at_of)
        .map(|at| (at.collection, at.name.clone()))
        .collect();
    let mut releases: Vec<Op> = Vec::new();
    for change in changes.iter().filter(|ch| ch.kind == Kind::Delete) {
        let c = change.c;
        let (true, Some(_), Some(current)) = (c.blocks_deletes, c.view_of, change.current) else {
            continue;
        };
        let old = c.sent_for(true, &c.sendable_one(current.clone()));
        let gone = |r: &'static scope::IdRef, name: &str| {
            r.targets()
                .any(|t| planned.contains(&(t, name.to_string())))
        };
        let Some(body) = c.without_listed(&old, &gone) else {
            continue;
        };
        let label = label(c, change.name);
        let latest = ids.revisions(api.name, c.name, change.name).last();
        let Some(id) = latest.map(|l| &l.id).filter(|id| c.usable_id(id)) else {
            problems.push(format!(
                "cannot update {label}: the tenant listed no usable id for it, and its lists \
                 name objects this plan deletes"
            ));
            continue;
        };
        plan.info.push(format!(
            "{label}: it is updated before the deletes although it goes with its {}: the API \
             refuses the delete of an object that this list names (seen live), so the names \
             of the objects this plan deletes are taken out of it first",
            c.view_of.unwrap_or_default()
        ));
        releases.push(Op::Update {
            at: at(c, change, None),
            id: id.clone(),
            before: old,
            body,
        });
    }
    plan.deletes.splice(first_delete..first_delete, releases);
    Ok(())
}

/// True when the tenant listed the object with ids that can be sent.
fn usable_in(api: &TenantApi, ids: &IdMap, collection: &str, name: &str) -> bool {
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
    if !c.every_revision_listed && ids_of.len() > 1 {
        return false;
    }
    listed.last().is_some_and(|l| c.usable_id(&l.id))
}
/// Whether a request for this change would name one of several objects of
/// one name, or put such a name into its body, where it says nothing about
/// which of them is meant (`TenantCollection::number_copies`).
fn two_of_a_name(live: &Snapshot, api: &TenantApi, change: &TenantChange) -> Result<bool> {
    let c = change.c;
    let sides = [change.wanted, change.current];
    let mut sides = sides.into_iter().flatten();
    let numbered = |v: &Value| v.get(scope::COPY).is_some();
    let to_copy = |v: &Value| {
        c.id_names.iter().any(|n| {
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
    let listed = live.tenant_listing(api, c)?.unwrap_or_default();
    Ok(listed.iter().any(|v| {
        let key = c.key_of(v);
        numbered(v) && key.is_some_and(|key| scope::without_copy(&key) == change.name)
    }))
}
