//! The deletes of one tenant API.

use super::changes::TenantChange;
use super::cx::{two_of_a_name, usable_in, ApiCx, ApiState};
use super::write::{settled, Step, Stop};
use crate::diff;
use crate::error::Result;
use crate::import::tenant_text::{a, because, by_name_note, label_of, unaddressable};
use crate::import::{at_of, Kind, Op, REFERRERS_SHOWN};
use crate::json::Value;
use crate::scope::{self, TenantCollection};
use crate::text::printable;
use std::collections::{BTreeMap, BTreeSet};

/// The objects the snapshot lacks, by collection and name.
struct Deletes<'r> {
    /// Every object the snapshot lacks and the tenant has.
    deleting: BTreeSet<(&'static str, &'r str)>,
    /// Those of them that stay in the tenant all the same.
    staying: BTreeSet<(&'static str, &'r str)>,
    /// The deletes whose request would name one of several objects of one
    /// name (`two_of_a_name`), which was looked up once for each, by their
    /// place in the changes of the API.
    named_twice: BTreeSet<usize>,
    /// The objects the snapshot holds another object of the same name
    /// for, which the comparison took apart from the tenant's
    /// (`diff::apart_by_standing`). The plan never creates that other
    /// object while the tenant's has the name (`guard::twin`), so the
    /// tenant's object keeps the name and is not deleted.
    twins: BTreeSet<(&'static str, String)>,
    /// How many objects of the collection at hand are left alone with each
    /// parent that stays, by the parent's name.
    left_with: BTreeMap<&'r str, usize>,
    /// The planned deletes whose references from a collection were not
    /// checked, because the tenant did not list that collection for some
    /// of the objects it belongs to: by that collection, their labels.
    unchecked: BTreeMap<&'static str, Vec<String>>,
    /// The objects of the tenant that are left alone because a side did not
    /// list a collection in whole, with that collection: what the
    /// comparison left, what belongs to a parent with an unread listing,
    /// and what such an object names.
    unread: Unread,
}

/// Objects by collection and name, each with why it is left alone.
type Unread = BTreeMap<(&'static str, String), NotListed>;

/// A collection one side did not list in whole.
#[derive(Clone, Copy)]
struct NotListed {
    collection: &'static str,
    /// True when it was the export of the snapshot, and false for the read
    /// of the tenant.
    in_snapshot: bool,
}

impl NotListed {
    fn by_tenant(collection: &'static str) -> Self {
        NotListed {
            collection,
            in_snapshot: false,
        }
    }
}

/// The delete that is planned, with what every step reads.
struct Deleting<'c, 'r> {
    c: &'static TenantCollection,
    change: &'c TenantChange<'r>,
    /// The place of the change in the changes of the API.
    index: usize,
    /// The object as a note or a problem names it.
    label: String,
}

/// What still names an object the plan would delete.
struct Referrers {
    /// Objects the plan writes or leaves as they are that name this one.
    named_by: Vec<String>,
    /// Stored revisions of remaining objects that name it.
    revisions_naming: Vec<String>,
    /// The collections the tenant did not list, whose references were not
    /// checked.
    unread: Vec<&'static str>,
    /// The collections the tenant did not list for some of the objects
    /// they belong to.
    unread_for: Vec<&'static str>,
    /// Objects that name this one and are left alone because a side did not
    /// list a collection in whole: their labels, and the first such
    /// collection.
    left_unread: Vec<String>,
    not_listed: Option<NotListed>,
}

/// Plans the deletes of an API, the last collection first, and puts the
/// updates that release what a delete needs in front of them.
pub(super) fn plan_deletes<'r>(
    cx: &ApiCx,
    st: &mut ApiState<'_, '_, 'r>,
    changes: &[TenantChange<'r>],
) -> Result<()> {
    // Deletes, the last collection first.
    let first_delete = st.plan.deletes.len();
    let deleting: BTreeSet<(&'static str, &'r str)> = changes
        .iter()
        .filter(|ch| ch.kind == Kind::Delete)
        .map(|ch| (ch.c.name, ch.name))
        .collect();
    let twins: BTreeSet<(&'static str, String)> = changes
        .iter()
        .filter(|ch| ch.kind == Kind::Create && ch.c.plan.standing.is_some())
        .map(|ch| (ch.c.name, ch.name.to_string()))
        .collect();
    let (staying, named_twice, unread) = staying(cx, changes, &twins)?;
    let mut del = Deletes {
        twins,
        deleting,
        staying,
        named_twice,
        left_with: BTreeMap::new(),
        unchecked: BTreeMap::new(),
        unread,
    };
    for c in cx.api.collections.iter().rev() {
        delete_collection(cx, st, &mut del, changes, c)?;
    }
    note_unchecked(cx, st, &del.unchecked);
    release_before(cx, st, changes, first_delete);
    Ok(())
}

/// Objects of the tenant, by collection and name.
type Named<'r> = BTreeSet<(&'static str, &'r str)>;

/// The objects the snapshot lacks that stay in the tenant, with what
/// belongs to them and the views of them, and the deletes whose request
/// would name one of several objects of one name.
fn staying<'r>(
    cx: &ApiCx,
    changes: &[TenantChange<'r>],
    twins: &BTreeSet<(&'static str, String)>,
) -> Result<(Named<'r>, BTreeSet<usize>, Unread)> {
    let api = cx.api;
    let mut named_twice = BTreeSet::new();
    // The objects the snapshot lacks that stay in the tenant all the same,
    // because the tool never deletes them. What belongs to such an object
    // (`within`) stays with it: the snapshot says nothing about the parent,
    // so its lack of the children is no statement about them either. A
    // parent that is left alone for a listing the API refused counts too,
    // so that what it names and what else belongs to it stay with it (no
    // collection of the registry has both a delete and two kinds of
    // children at present, so today this only guards a later entry).
    let mut staying: BTreeSet<(&'static str, &'r str)> = changes
        .iter()
        .filter(|ch| ch.kind == Kind::Delete && ch.c.links.view_of.is_none())
        .filter(|ch| {
            !ch.c.allow.deletes
                || ch
                    .current
                    .is_some_and(|v| ch.c.is_locked(v) || ch.c.stands(v))
                || cx.held_back(ch.c, ch.name).is_some()
                || !ch.c.name_ok(ch.name)
                || !unread_below(cx, ch.c, ch.name).is_empty()
                || twins.contains(&(ch.c.name, ch.name.to_string()))
        })
        .map(|ch| (ch.c.name, ch.name))
        .collect();
    let left = cx.left_unread.iter();
    let mut unread: Unread = left
        .map(|(at, c)| (at.clone(), NotListed::by_tenant(c)))
        .collect();
    unread.extend(below_unread_of_the_snapshot(cx)?);
    for ch in changes.iter().filter(|ch| ch.kind == Kind::Delete) {
        if let Some(child) = unread_below(cx, ch.c, ch.name).first() {
            let why = NotListed::by_tenant(child);
            unread.insert((ch.c.name, ch.name.to_string()), why);
        }
    }
    let deletes = changes.iter().enumerate();
    for (index, ch) in deletes.filter(|(_, ch)| ch.kind == Kind::Delete) {
        if two_of_a_name(cx.listings, api, ch)? {
            staying.insert((ch.c.name, ch.name));
            named_twice.insert(index);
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
            let parent = c
                .within
                .and_then(|w| Some((w.parent, ch.current.and_then(|v| c.parent_of(v))?)));
            let by_parent = parent
                .is_some_and(|(of, p)| staying.contains(&(of, p)) || cx.locked[of].contains(p));
            let view = c.links.view_of.map(|of| (of, ch.name));
            let by_view = view.is_some_and(|of| staying.contains(&of));
            if by_parent || by_view {
                staying.insert((c.name, ch.name));
            }
            // What stays with an object that an unread listing keeps in
            // place stays for that listing too.
            let with = [parent, view].into_iter().flatten();
            let why = with
                .filter_map(|(of, name)| unread.get(&(of, name.to_string())).copied())
                .next();
            if let Some(why) = why {
                unread.insert((c.name, ch.name.to_string()), why);
            }
        }
    }
    Ok((staying, named_twice, unread))
}

/// The tenant's objects below the parents whose listing the export of the
/// snapshot was refused. The comparison leaves them alone, because the
/// snapshot says nothing about them.
fn below_unread_of_the_snapshot(cx: &ApiCx) -> Result<Unread> {
    let mut found = Unread::new();
    for c in cx.api.collections {
        let parents = cx.snap.unread_parents(cx.api.name, c.name);
        if parents.is_empty() {
            continue;
        }
        let listed = cx.listings.live(cx.api, c)?;
        for item in listed.get().into_iter().flat_map(|items| items.iter()) {
            let below = c
                .parent_of(item)
                .is_some_and(|p| parents.iter().any(|unread| unread == p));
            if let (true, Some(key)) = (below, c.key_of(item)) {
                let why = NotListed {
                    collection: c.name,
                    in_snapshot: true,
                };
                found.insert((c.name, key), why);
            }
        }
    }
    Ok(found)
}

/// Plans the deletes of one collection in name order, and notes what the
/// collection says about many deletes and about a create next to a delete.
fn delete_collection<'r>(
    cx: &ApiCx,
    st: &mut ApiState<'_, '_, 'r>,
    del: &mut Deletes<'r>,
    changes: &[TenantChange<'r>],
    c: &'static TenantCollection,
) -> Result<()> {
    let (api, snap) = (cx.api, cx.snap);
    let mut mine: Vec<(usize, &TenantChange)> = changes
        .iter()
        .enumerate()
        .filter(|(_, ch)| std::ptr::eq(ch.c, c) && ch.kind == Kind::Delete)
        .collect();
    mine.sort_by_key(|(_, ch)| ch.name);
    let deletes_before = st.plan.deletes.len();
    for (index, change) in mine {
        plan_delete(cx, st, del, c, (index, change))?;
    }
    let left_with = std::mem::take(&mut del.left_with);
    let subject = diff::tenant_subject(api.name, Some(c.name));
    if let Some(within) = c.within {
        for (parent, count) in &left_with {
            st.notes.push(format!(
                "{subject}: {count} object(s) of {} are in the tenant and not in {}; that \
                 object is not in the snapshot either and the plan leaves it in place, so what \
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
    let deleted = st.plan.deletes.len() - deletes_before;
    st.plan
        .deletes
        .extend(st.ranked.remove(c.name).unwrap_or_default());
    if deleted > 1 && !c.notes.many_deletes.is_empty() {
        st.notes.push(format!(
            "{subject}: {deleted} deletes are planned, and {} (the deletes stay planned)",
            c.notes.many_deletes
        ));
    }
    let created = st.plan.writes.iter().any(|op| {
        let here = at_of(op);
        let api_here = here.tenant.as_ref().is_some_and(|t| t.api == api.name);
        matches!(op, Op::Create { .. }) && api_here && here.collection == c.name
    });
    if created && deleted > 0 && !c.notes.no_rename.is_empty() {
        st.notes.push(format!(
            "{subject}: this plan creates and deletes objects, and {} (both stay planned)",
            c.notes.no_rename
        ));
    }
    Ok(())
}

/// One note for each collection that the tenant did not list for some of
/// the objects it belongs to, about the planned deletes of what it can
/// name: which objects those are, how many deletes, and the first of them.
fn note_unchecked(cx: &ApiCx, st: &mut ApiState, unchecked: &BTreeMap<&'static str, Vec<String>>) {
    let shown = |all: &[String], more: &str| {
        let mut names: Vec<String> = all.iter().take(REFERRERS_SHOWN).cloned().collect();
        match all.len().saturating_sub(REFERRERS_SHOWN) {
            0 => {}
            n => names.push(format!("{more} {n} more")),
        }
        names.join(", ")
    };
    for (referrer, labels) in unchecked {
        let parents: Vec<String> = cx
            .live
            .unread_parents(cx.api.name, referrer)
            .iter()
            .map(|p| format!("`{}`", printable(p)))
            .collect();
        st.notes.push(format!(
            "{}: {} did not list it for {} (the API refused that listing), so references from \
             what belongs there to the {} object(s) this plan deletes were not checked: {} \
             (the deletes stay planned)",
            diff::tenant_subject(cx.api.name, Some(referrer)),
            cx.live.shown(),
            shown(&parents, "and"),
            labels.len(),
            shown(labels, "and")
        ));
    }
}

/// The collections below the object `name` of `c` that the tenant side
/// did not read for it, because the API refused that listing.
fn unread_below(cx: &ApiCx, c: &TenantCollection, name: &str) -> Vec<&'static str> {
    let below = cx.api.collections.iter().filter(|child| {
        child.within.is_some_and(|w| w.parent == c.name)
            && cx
                .live
                .unread_parents(cx.api.name, child.name)
                .iter()
                .any(|p| p == name)
    });
    below.map(|child| child.name).collect()
}

/// Plans the delete of one object, or says why it is left alone.
fn plan_delete<'r>(
    cx: &ApiCx,
    st: &mut ApiState<'_, '_, 'r>,
    del: &mut Deletes<'r>,
    c: &'static TenantCollection,
    (index, change): (usize, &TenantChange<'r>),
) -> Result<()> {
    let label = cx.label(c, change.name);
    let deleting = Deleting {
        c,
        change,
        index,
        label,
    };
    settled(delete_steps(cx, st, del, &deleting))
}

/// The steps of `plan_delete`.
fn delete_steps<'r>(
    cx: &ApiCx,
    st: &mut ApiState<'_, '_, 'r>,
    del: &mut Deletes<'r>,
    d: &Deleting<'_, 'r>,
) -> Step {
    let (api, live, ids) = (cx.api, cx.live, cx.ids);
    let (c, change, label) = (d.c, d.change, &d.label);
    left_alone(cx, st, del, d)?;
    let found = referrers(cx, del, &st.written, d)?;
    let shown = |found: &[String]| {
        let mut names: Vec<String> = found.iter().take(REFERRERS_SHOWN).cloned().collect();
        if found.len() > REFERRERS_SHOWN {
            names.push(format!("{} more", found.len() - REFERRERS_SHOWN));
        }
        names.join(", ")
    };
    if !found.named_by.is_empty() {
        st.problems.push(format!(
            "cannot delete {label}: still named by {}, which the plan leaves in place; \
             remove the reference in the snapshot's source or keep the object",
            shown(&found.named_by)
        ));
        return Err(Stop::Skip);
    }
    if let Some(not_listed) = found.not_listed {
        // One listing that the API refused never fails the plan: what
        // such an object names stays with it.
        let (by, then) = match not_listed.in_snapshot {
            true => (
                "the export of the snapshot",
                "export again and repeat the import",
            ),
            false => (live.shown(), "run the import again"),
        };
        st.notes.push(format!(
            "{label}: in the tenant and not in {}; still named by {}, which this plan leaves \
             alone because {by} did not list `{}` for every object it belongs to (the \
             API refused that listing, which may be a passing failure), so it is left alone \
             too; {then}",
            cx.snap.shown(),
            shown(&found.left_unread),
            not_listed.collection
        ));
        del.staying.insert((c.name, change.name));
        del.unread
            .insert((c.name, change.name.to_string()), not_listed);
        return Err(Stop::Skip);
    }
    if !found.revisions_naming.is_empty() {
        st.notes.push(format!(
            "{label}: still named by {}; the API keeps every revision of an object and \
             refuses this delete while one of them names it, so it is not planned",
            shown(&found.revisions_naming)
        ));
        del.staying.insert((c.name, change.name));
        return Err(Stop::Skip);
    }
    for referrer in found.unread {
        st.notes.push(format!(
            "{}: {} did not list it, so references from it to {label} were not checked",
            diff::tenant_subject(api.name, Some(referrer)),
            live.shown()
        ));
    }
    if !cx.usable(c, change.name) {
        st.problems.push(format!(
            "cannot delete {label}: the tenant listed no usable id for it"
        ));
        return Err(Stop::Skip);
    }
    let stored = ids.revisions(api.name, c.name, change.name);
    // Without revisions, two entries are two objects of one name and
    // content when a delete names its object by id, and each gets its
    // request. Otherwise they are copies of one object (a subnet listed
    // once per segment), and one delete removes it.
    let last = &stored[stored.len().saturating_sub(1)..];
    let mut seen = BTreeSet::new();
    let each: Vec<&scope::Listed> = stored
        .iter()
        .filter(|l| seen.insert(l.id.as_str()))
        .collect();
    let stored: Vec<&scope::Listed> = match c.identity.every_revision_listed {
        true => stored.iter().collect(),
        false if c.delete_names_id() => each,
        false => last.iter().collect(),
    };
    for stored in stored {
        let revision = match c.identity.every_revision_listed {
            true => stored.revision,
            false => None,
        };
        st.plan.deletes.push(Op::Delete {
            at: cx.at(c, change, revision),
            id: stored.id.clone(),
        });
    }
    for referrer in found.unread_for {
        del.unchecked
            .entry(referrer)
            .or_default()
            .push(label.clone());
    }
    if !c.notes.delete_effect.is_empty() {
        st.notes.push(format!(
            "{label}: this delete {} (the delete stays planned)",
            c.notes.delete_effect
        ));
    }
    Ok(())
}

/// The reasons a delete is not planned that need no look at what names the
/// object: it is held back, goes with another object, is never deleted, has
/// no usable name, or belongs to an object that stays.
fn left_alone<'r>(
    cx: &ApiCx,
    st: &mut ApiState,
    del: &mut Deletes<'r>,
    d: &Deleting<'_, 'r>,
) -> Step {
    let (c, change, label) = (d.c, d.change, &d.label);
    let (api, snap, ids) = (cx.api, cx.snap, cx.ids);
    if let Some(why) = cx.held_back(c, change.name) {
        st.notes.push(format!(
            "{label}: in the tenant and not in {}; {why}, so it is left alone",
            snap.shown()
        ));
        return Err(Stop::Skip);
    }
    // A view goes with the object it is a view of, which has a
    // change of its own.
    if c.links.view_of.is_some() {
        return Err(Stop::Skip);
    }
    let unread = unread_below(cx, c, change.name);
    if !unread.is_empty() {
        // The comparison has one line for the object that names the
        // collections and says that an import leaves the object alone.
        let said = cx.said_unread.get(&(c.name, change.name.to_string()));
        let said = |child: &&'static str| said.is_some_and(|told| told.contains(child));
        let unsaid: Vec<&str> = unread
            .iter()
            .filter(|child| !said(child))
            .copied()
            .collect();
        if !unsaid.is_empty() {
            st.notes.push(format!(
                "{label}: in the tenant and not in {}; the API refused to list {} for it, so \
                 what belongs to it is not known and it is left alone",
                snap.shown(),
                unsaid.join(", ")
            ));
        }
        return Err(Stop::Skip);
    }
    // What goes with the object it is told by needs no line.
    let goes_along = c.names.iter().any(|(field, to)| {
        let parent = change.current.and_then(|v| v.get(field)?.as_str());
        (c.key_also.contains(field) || c.name_key == *field)
            && parent.is_some_and(|p| {
                del.deleting.contains(&(*to, p)) && !del.staying.contains(&(*to, p))
            })
    });
    if !c.allow.deletes && goes_along {
        return Err(Stop::Skip);
    }
    if !c.allow.deletes {
        st.notes.push(format!(
            "{label}: in the tenant and not in {}; scmuggler never deletes {}{}, so it \
             is left alone",
            snap.shown(),
            a(c.noun),
            because(c)
        ));
        return Err(Stop::Skip);
    }
    if change
        .current
        .is_some_and(|v| c.is_locked(v) || c.stands(v))
    {
        st.notes.push(format!(
            "{label}: in the tenant and not in {}; a predefined or default {}, which \
             scmuggler never deletes, so it is left alone",
            snap.shown(),
            c.noun
        ));
        return Err(Stop::Skip);
    }
    if !c.name_ok(change.name) {
        st.notes.push(unaddressable(label, c));
        return Err(Stop::Skip);
    }
    if del.twins.contains(&(c.name, change.name.to_string())) {
        st.notes.push(format!(
            "{label}: {} holds another {} of this name, which this plan does not create (see \
             its own line), so the one of {} is not deleted either and keeps the name",
            snap.shown(),
            c.noun,
            cx.live.shown()
        ));
        return Err(Stop::Skip);
    }
    if del.named_twice.contains(&d.index) {
        st.notes.push(by_name_note(label, c));
        return Err(Stop::Skip);
    }
    if let Some(within) = c.within {
        let parent = change.current.and_then(|v| c.parent_of(v));
        if let Some(p) = parent.filter(|p| del.staying.contains(&(within.parent, *p))) {
            *del.left_with.entry(p).or_default() += 1;
            return Err(Stop::Skip);
        }
        if parent.is_some_and(|p| cx.locked[within.parent].contains(p)) {
            st.notes.push(format!(
                "{label}: in the tenant and not in {}; it belongs to a predefined or \
                 default object of {}, whose content scmuggler never changes, so it is \
                 left alone",
                snap.shown(),
                diff::tenant_subject(api.name, Some(within.parent))
            ));
            return Err(Stop::Skip);
        }
        if !parent.is_some_and(|p| usable_in(api, ids, within.parent, p)) {
            st.problems.push(format!(
                "cannot delete {label}: the tenant listed no usable id for the object \
                 of {} it belongs to",
                diff::tenant_subject(api.name, Some(within.parent))
            ));
            return Err(Stop::Skip);
        }
    }
    Ok(())
}

/// Looks through every collection that can name an object of `c` for what
/// still names the object after the plan.
fn referrers(
    cx: &ApiCx,
    del: &Deletes,
    written: &[&TenantChange],
    d: &Deleting,
) -> Result<Referrers> {
    let (c, change) = (d.c, d.change);
    let (api, ids) = (cx.api, cx.ids);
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
    let mut unread_for: Vec<&'static str> = Vec::new();
    let mut left_unread: Vec<String> = Vec::new();
    let mut not_listed = None;
    for referrer in api.collections {
        let by_name = referrer.names.iter().any(|(_, to)| *to == c.name);
        let by_id = referrer
            .links
            .id_links
            .iter()
            .any(|l| l.to.contains(&c.name));
        if !referrer.refs.iter().any(|r| r.names(c.name)) && !by_name && !by_id {
            continue;
        }
        // The API takes a deleted object out of an order that is
        // written after the deletes.
        if referrer.after_deletes() {
            continue;
        }
        let links_it = |v: &Value| {
            referrer
                .linked_ids(v)
                .iter()
                .any(|(to, id)| to.contains(&c.name) && own_ids.contains(&id.as_str()))
        };
        let listed = cx.listings.live(api, referrer)?;
        let Some(items) = listed.get() else {
            unread.push(referrer.name);
            continue;
        };
        if !cx.live.unread_parents(api.name, referrer.name).is_empty() {
            unread_for.push(referrer.name);
        }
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
        for item in items {
            let Some(name) = referrer.key_of(item) else {
                continue;
            };
            let name = name.as_str();
            let key = (referrer.name, name);
            // What cannot be deleted by itself goes with the object
            // it is told by (a value of a tag, a rule instance).
            let part_of = !referrer.allow.deletes
                && referrer.names.iter().any(|(field, to)| {
                    *to == c.name
                        && (referrer.key_also.contains(field) || referrer.name_key == *field)
                        && item.get(field).and_then(Value::as_str) == Some(change.name)
                });
            if part_of {
                continue;
            }
            if del.deleting.contains(&key) && !del.staying.contains(&key) {
                continue;
            }
            // An object that is left alone for a listing the API refused
            // keeps what it names in place, without a problem.
            if let Some(why) = del.unread.get(&(referrer.name, name.to_string())) {
                if names_it(item) || links_it(item) {
                    left_unread.push(label_of(api, referrer, name));
                    not_listed.get_or_insert(*why);
                }
                continue;
            }
            // A write that names an object the plan deletes is never
            // planned, so a written referrer no longer names it.
            // The same goes for a write of another view of it.
            let rewritten = written.iter().any(|w| {
                let view = [w.c.list.reuse, w.c.links.view_of].contains(&Some(referrer.name));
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
    Ok(Referrers {
        named_by,
        revisions_naming,
        unread,
        unread_for,
        left_unread,
        not_listed,
    })
}

/// Puts updates in front of the deletes of this API for the views whose
/// lists keep the objects they name from being deleted.
fn release_before(cx: &ApiCx, st: &mut ApiState, changes: &[TenantChange], first_delete: usize) {
    let (api, ids) = (cx.api, cx.ids);
    // A view whose lists keep the objects they name from being deleted
    // (`blocks_deletes`). An update of such a view is among the writes, so
    // it is sent before the deletes. A view that goes with its object has
    // no update: when the plan deletes objects its lists name, one update
    // takes those names out, right before the deletes of this API.
    let planned: BTreeSet<(&'static str, String)> = st.plan.deletes[first_delete..]
        .iter()
        .filter(|op| matches!(op, Op::Delete { .. }))
        .map(at_of)
        .map(|at| (at.collection, at.name.clone()))
        .collect();
    let mut releases: Vec<Op> = Vec::new();
    for change in changes.iter().filter(|ch| ch.kind == Kind::Delete) {
        let c = change.c;
        let (true, Some(_), Some(current)) = (c.blocks_deletes(), c.links.view_of, change.current)
        else {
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
        let label = cx.label(c, change.name);
        let latest = ids.revisions(api.name, c.name, change.name).last();
        let Some(id) = latest.map(|l| &l.id).filter(|id| c.usable_id(id)) else {
            st.problems.push(format!(
                "cannot update {label}: the tenant listed no usable id for it, and its lists \
                 name objects this plan deletes"
            ));
            continue;
        };
        st.plan.info.push(format!(
            "{label}: it is updated before the deletes although it goes with its {}: the API \
             refuses the delete of an object that this list names (seen live), so the names \
             of the objects this plan deletes are taken out of it first",
            c.links.view_of.unwrap_or_default()
        ));
        releases.push(Op::Update {
            at: cx.at(c, change, None),
            id: id.clone(),
            before: old,
            body,
        });
    }
    st.plan.deletes.splice(first_delete..first_delete, releases);
}
