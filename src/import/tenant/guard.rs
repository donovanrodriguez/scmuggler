//! The checks that leave a tenant-level create or update out of the plan
//! before its body is built.

use super::cx::{holds, two_of_a_name, usable_in, ApiCx, ApiState};
use super::write::{CollectionWrites, Step, Stop, Writing};
use crate::client;
use crate::diff;
use crate::import::tenant_text::{a, because, by_name_note, unaddressable};
use crate::import::Kind;
use crate::json::Value;
use crate::scope;
use crate::text::printable;
use std::collections::{BTreeMap, BTreeSet};

/// A predefined or default object, and one that is never written because
/// of what it holds, is not planned.
pub(super) fn writable(cx: &ApiCx, st: &mut ApiState, w: &Writing) -> Step {
    let c = w.c;
    let change = w.change;
    let wanted = w.wanted;
    let label = &w.label;
    // The tenant's copy may be locked although the comparison took
    // it out as shipped content, so `current` is empty for it.
    let locked_here = cx
        .locked
        .get(c.name)
        .is_some_and(|n| n.contains(change.name));
    if c.is_locked(wanted) || change.current.is_some_and(|v| c.is_locked(v)) || locked_here {
        st.notes.push(format!(
            "{label}: a predefined or default {}, which scmuggler never {}; not planned",
            c.noun,
            match change.kind {
                Kind::Create => "creates",
                _ => "changes",
            }
        ));
        return Err(Stop::Skip);
    }
    if let Some(why) = cx.held_back(c, change.name) {
        st.notes.push(format!("{label}: {why}; not planned"));
        return Err(Stop::Skip);
    }
    Ok(())
}

/// A create under a name the tenant holds: the object every place has one
/// of and an ordinary object of its name are two objects
/// (`diff::apart_by_standing`), and the new one is not written while the
/// tenant's has the name. What names it finds no object of that name.
pub(super) fn twin(cx: &ApiCx, st: &mut ApiState, col: &mut CollectionWrites, w: &Writing) -> Step {
    let (c, change) = (w.c, w.change);
    let clash = change.kind == Kind::Create
        && c.plan.standing.is_some()
        && cx.in_tenant(c.name, change.name);
    if !clash {
        return Ok(());
    }
    let (default, other) = match c.stands(w.wanted) {
        true => ("the default one", "an ordinary one"),
        false => ("an ordinary one", "the default one"),
    };
    st.notes.push(format!(
        "{}: {} holds {} of this name that is {other} there, and the one of {} is {default}, \
         so they are not the same object; a second one of that name is not created; not \
         planned (once the tenant's has another name or is gone, run the import again)",
        w.label,
        cx.live.shown(),
        a(c.noun),
        cx.snap.shown()
    ));
    col.names.remove(change.name);
    Err(Stop::Skip)
}

/// A new folder is not planned under a name that begins or ends with
/// whitespace, and it is a problem when it names itself as its parent, sits
/// on a loop of parents, or has the name of a folder the tenant or this plan
/// already has.
pub(super) fn folder_create(
    cx: &ApiCx,
    st: &mut ApiState,
    col: &CollectionWrites,
    w: &Writing,
) -> Step {
    let snap = cx.snap;
    let c = w.c;
    let change = w.change;
    let wanted = w.wanted;
    let label = &w.label;
    // A folder definition that is its own parent, is part of a loop
    // of parents, or has the config or listed name of a folder the
    // tenant has (`Shared` and `Prisma Access` name one folder),
    // trimmed and in any letter case. A limited pull lists only the
    // folders it read, so the tenant's tree, which comes from the
    // whole folders listing, counts, and so does the root `All`.
    if c.identity.is_folders && change.kind == Kind::Create {
        if change.name.trim() != change.name {
            st.notes.push(format!(
                "{label}: its name begins or ends with whitespace, and whether SCM \
                 keeps it apart from the name without it was never seen; not planned \
                 (rename it in the snapshot's source)"
            ));
            return Err(Stop::Skip);
        }
        let parent = c.content.parent_key.and_then(|k| wanted.get(k)?.as_str());
        let known = cx
            .tenant_folder_names
            .iter()
            .any(|n| n.trim().eq_ignore_ascii_case(change.name.trim()));
        let why = if parent == Some(change.name) {
            Some("it names itself as its parent")
        } else if col.looping.contains(change.name) {
            Some("its parents form a loop")
        } else if known {
            Some("the tenant has a folder of this name (by its config or its listed name)")
        } else if col
            .planned_folders
            .contains(&change.name.trim().to_ascii_lowercase())
        {
            Some("this plan creates another folder of this name in another letter case")
        } else {
            None
        };
        if let Some(why) = why {
            st.problems.push(format!(
                "cannot create {label}: {why}; fix the folder definitions of {}",
                snap.shown()
            ));
            return Err(Stop::Skip);
        }
    }
    Ok(())
}

/// A new snippet is not planned under a name that is, in some letter case
/// or with other whitespace, the name of a locked snippet, of a snippet of
/// the tenant, or of another snippet this plan creates.
pub(super) fn snippet_create(
    cx: &ApiCx,
    st: &mut ApiState,
    col: &CollectionWrites,
    w: &Writing,
) -> Step {
    let snap = cx.snap;
    let c = w.c;
    let change = w.change;
    let snippets = w.snippets;
    let label = &w.label;
    // A snippet under a name scmuggler treats as locked, or under the
    // name of a locked snippet in another letter case: whether SCM
    // keeps such names apart was never seen.
    if snippets && change.kind == Kind::Create {
        if change.name.trim() != change.name {
            st.notes.push(format!(
                "{label}: its name begins or ends with whitespace, and whether SCM \
                 keeps it apart from the name without it was never seen; not planned \
                 (rename it in the snapshot's source)"
            ));
            return Err(Stop::Skip);
        }
        let lower = change.name.trim().to_lowercase();
        let pseudo = client::is_locked_snippet_name(change.name);
        let alike = cx
            .locked
            .get(c.name)
            .is_some_and(|n| n.iter().any(|n| n.trim().to_lowercase() == lower));
        let theirs = cx.held.get(c.name).and_then(Option::as_ref).and_then(|n| {
            n.iter()
                .find(|n| *n != change.name && n.trim().to_lowercase() == lower)
        });
        if let Some(theirs) = theirs.filter(|_| !pseudo && !alike) {
            st.notes.push(format!(
                "{label}: the tenant has the snippet `{}`, whose name differs only in \
                 letter case or surrounding whitespace, and whether SCM keeps the two \
                 apart was never seen; not planned (rename it in the snapshot's source)",
                printable(theirs)
            ));
            return Err(Stop::Skip);
        }
        if pseudo || alike {
            st.notes.push(format!(
                "{label}: its name is, in some letter case, the name of a predefined or \
                 read-only snippet, which scmuggler never creates or writes into; not \
                 planned (rename it in the snapshot's source)"
            ));
            return Err(Stop::Skip);
        }
        if col.planned_snippets.contains(&lower) {
            st.problems.push(format!(
                "cannot create {label}: this plan creates another snippet of this name in \
                 another letter case; fix the snippet definitions of {}",
                snap.shown()
            ));
            return Err(Stop::Skip);
        }
    }
    Ok(())
}

/// Why the object `name` of `collection`, which this one needs the id of,
/// cannot be used by a write of this plan.
fn unusable_holder(
    cx: &ApiCx,
    after: &BTreeMap<&'static str, BTreeSet<String>>,
    collection: &'static str,
    name: &str,
) -> Option<String> {
    let api = cx.api;
    let ids = cx.ids;
    let subject = diff::tenant_subject(api.name, Some(collection));
    if !holds(collection, name, after) {
        return Some(format!(
            "the tenant will not have `{}` of {subject} after this plan",
            printable(name)
        ));
    }
    let answers = api
        .collection(collection)
        .is_some_and(|holder| holder.request.create_reply != scope::Reply::Ignored);
    match cx.in_tenant(collection, name) {
        true if !usable_in(api, ids, collection, name) => Some(format!(
            "the tenant listed no usable id for `{}` of {subject}",
            printable(name)
        )),
        false if !answers => Some(format!(
            "this plan creates `{}` of {subject}, and the answer to that create \
             gives no id; run the import again after this plan was applied",
            printable(name)
        )),
        _ => None,
    }
}

/// The object of the collection this object belongs to, or is another
/// view of, must be one a request of this plan can name by its id.
pub(super) fn holder(cx: &ApiCx, st: &mut ApiState, w: &Writing) -> Step {
    let api = cx.api;
    let c = w.c;
    let change = w.change;
    let wanted = w.wanted;
    let label = &w.label;
    if let Some(within) = c.within {
        let Some(parent) = c.parent_of(wanted) else {
            st.notes.push(format!(
                "{label}: it has no `{}`, which says what it belongs to; not planned",
                within.key
            ));
            return Err(Stop::Skip);
        };
        if cx.locked[within.parent].contains(parent) {
            st.notes.push(format!(
                "{label}: it belongs to a predefined or default object of {}, whose \
                 content scmuggler never {}; not planned",
                diff::tenant_subject(api.name, Some(within.parent)),
                match change.kind {
                    Kind::Create => "adds to",
                    _ => "changes",
                }
            ));
            return Err(Stop::Skip);
        }
        if let Some(why) = unusable_holder(cx, &st.after, within.parent, parent) {
            st.notes.push(format!(
                "{label}: it belongs to an object the request must name by its id, and \
                 {why}; not planned"
            ));
            return Err(Stop::Skip);
        }
    }
    // An object the tenant's view lacks is written by an update of
    // the object it is a view of, which this plan may create.
    let viewed = w.viewed;
    if let Some(viewed) = viewed {
        if let Some(why) = unusable_holder(cx, &st.after, viewed, change.name) {
            st.notes.push(format!(
                "{label}: it is written with an update of the object of that name, and \
                 {why}; not planned"
            ));
            return Err(Stop::Skip);
        }
    }
    Ok(())
}

/// The collection must take the kind of write this change needs.
pub(super) fn allowed(st: &mut ApiState, w: &Writing) -> Step {
    let c = w.c;
    let change = w.change;
    let viewed = w.viewed;
    let label = &w.label;
    let allowed = match change.kind {
        Kind::Create => c.allow.creates || (viewed.is_some() && c.allow.changes),
        _ => c.allow.changes,
    };
    if !allowed {
        let note = format!(
            "{label}: scmuggler never {} {}{}; not planned",
            match change.kind {
                Kind::Create => "creates",
                _ => "changes",
            },
            a(c.noun),
            because(c)
        );
        // An object the tenant lacks and the API cannot make is work for
        // a person, and the plan says what.
        if change.kind == Kind::Create && !c.notes.by_hand.is_empty() {
            let note = format!("{note}. By hand: {}", c.notes.by_hand);
            st.plan.by_hand.push(note.clone());
            st.notes.push(note);
        } else {
            st.notes.push(note);
        }
        return Err(Stop::Skip);
    }
    Ok(())
}

/// The object must be one a request can name, with ids that mean something
/// in this tenant, and the snapshot must be one that changes definitions
/// the tenant already has.
pub(super) fn addressable(cx: &ApiCx, st: &mut ApiState, w: &Writing) -> Step {
    let api = cx.api;
    let live = cx.live;
    let snap = cx.snap;
    let c = w.c;
    let change = w.change;
    let wanted = w.wanted;
    let label = &w.label;
    if !c.name_ok(change.name) {
        st.notes.push(unaddressable(label, c));
        return Err(Stop::Skip);
    }
    if two_of_a_name(cx.listings, api, change)? {
        st.notes.push(by_name_note(label, c));
        return Err(Stop::Skip);
    }
    // A path at the place of a file's id is the planner's own form
    // for a file the user named, so a snapshot never brings one.
    if c.holds_no_id_at_a_file(wanted) {
        st.notes.push(format!(
            "{label}: it holds something that is no id where it names an uploaded \
             file, which no export writes; not planned (correct the snapshot)"
        ));
        return Err(Stop::Skip);
    }
    if !cx.same_tenant && c.holds_ids(&c.without_assets(wanted)) {
        st.notes.push(format!(
            "{label}: it names other objects by their ids in the tenant {} was exported \
             from (tsg {}), which mean nothing in tsg {}; not planned (create or change \
             it by hand)",
            snap.shown(),
            printable(&snap.manifest().tsg_id),
            printable(&live.manifest().tsg_id)
        ));
        return Err(Stop::Skip);
    }
    // A converted snapshot defines what it converted, which says
    // nothing about the rest of a definition the tenant already has
    // (the labels and snippets of a folder, for example).
    if change.kind == Kind::Update && snap.manifest().converted_from.is_some() {
        // A converted folder must sit below the parent the
        // conversion gives it, converted or not. Below another
        // parent it is another folder of the tenant that only has
        // the device group's name (`Mobile Users`, a branch folder
        // someone made): its objects would not see what the
        // converted folders above define, and the device group's
        // rules would land in a folder that serves something else.
        let parent = |v: Option<&Value>| {
            v.and_then(|v| v.get("parent"))
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        let (want, have) = (parent(change.wanted), parent(change.current));
        if c.identity.is_folders && want.is_some() && want != have {
            st.problems.push(format!(
                "{label}: the tenant has this folder below `{}`, and {} puts it below \
                 `{}`, so it is another folder that only has this name; nothing is \
                 planned (give the device group another folder name with \
                 --map-device-group, or move the folder in SCM)",
                printable(have.as_deref().unwrap_or_default()),
                snap.shown(),
                printable(want.as_deref().unwrap_or_default())
            ));
            return Err(Stop::Skip);
        }
        st.notes.push(format!(
            "{label}: differs from {}, which was converted from a Panorama config; an \
             import of a converted snapshot only creates tenant-level objects, so it is \
             left as it is",
            snap.shown()
        ));
        return Err(Stop::Skip);
    }
    if change.kind == Kind::Create
        && snap.was_renamed(change.name)
        && c.content.parent_key.is_some()
    {
        st.notes.push(format!(
            "{label}: the tenant has no {} of this name, which --map-folder gave it; \
             scmuggler does not create the target of a --map-folder; not planned",
            c.noun
        ));
        return Err(Stop::Skip);
    }
    // The target of a --map-folder is the tenant's own folder. The
    // snapshot's folder of another name says nothing about its
    // description, labels, or snippets.
    if change.kind == Kind::Update && c.identity.is_folders && snap.was_renamed(change.name) {
        st.notes.push(format!(
            "{label}: its definition differs from the one of the folder --map-folder \
             gave this name; scmuggler never changes the definition of the target of a \
             --map-folder, so it is left as it is"
        ));
        return Err(Stop::Skip);
    }
    Ok(())
}
