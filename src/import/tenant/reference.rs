//! What a tenant-level write names, and what it does besides writing.

use super::cx::{holds, strings, usable_in, ApiCx, ApiState, Listing};
use super::write::{CollectionWrites, Step, Stop, Writing};
use crate::diff;
use crate::import::Kind;
use crate::json::Value;
use crate::scope;
use crate::text::printable;

/// For a name the tenant will not have: the collection the tenant side
/// did not read for the object that the named object belongs to in the
/// snapshot, with that object. The tenant may well hold the named object.
fn unread_home(
    cx: &ApiCx,
    reference: &scope::IdRef,
    name: &str,
) -> crate::error::Result<Option<(&'static str, String)>> {
    for (to, name) in reference.points(name) {
        let unread = cx.live.unread_parents(cx.api.name, to);
        let Some(home) = cx.api.collection(to).filter(|_| !unread.is_empty()) else {
            continue;
        };
        let held = cx.listings.snap(cx.api, home)?;
        let named = |v: &&Value| home.key_of(v).as_deref() == Some(name);
        let parent = held
            .items()
            .iter()
            .find(named)
            .and_then(|v| home.parent_of(v));
        if let Some(parent) = parent.filter(|p| unread.iter().any(|u| u == p)) {
            return Ok(Some((to, parent.to_string())));
        }
    }
    Ok(None)
}

/// Every object the write names must be one the tenant will have with a
/// usable id after the plan, and a name must say which object is meant.
pub(super) fn check(cx: &ApiCx, st: &mut ApiState, col: &CollectionWrites, w: &Writing) -> Step {
    let api = cx.api;
    let ids = cx.ids;
    let c = w.c;
    let change = w.change;
    let wanted = w.wanted;
    let verb = w.verb;
    let label = &w.label;
    // A name that two of the collections a reference can point
    // into hold does not say which object is meant.
    let twice = c.referenced(wanted).into_iter().find(|(reference, name)| {
        let points = reference.points(name);
        let homes = points
            .iter()
            .filter(|(to, name)| holds(to, name, &st.after));
        homes.count() > 1
    });
    if let Some((reference, name)) = twice {
        let all: Vec<String> = reference
            .targets()
            .map(|to| diff::tenant_subject(api.name, Some(to)))
            .collect();
        st.notes.push(format!(
            "{label}: names `{}`, and more than one of {} will hold an object of that \
             name after this plan, so the name does not say which is meant; the {verb} \
             is not planned",
            printable(name),
            all.join(", ")
        ));
        return Err(Stop::Skip);
    }
    let missing = c.referenced(wanted).into_iter().find(|(reference, name)| {
        // The parent of a folder has a check of its own below.
        if reference.to == c.name && c.content.parent_key.is_some() {
            return false;
        }
        // `names` holds what the tenant has and what this plan
        // wrote so far of the object's own collection.
        let home = reference
            .points(name)
            .into_iter()
            .find(|(to, name)| match *to == c.name {
                true => col.names.contains(*name),
                false => holds(to, name, &st.after),
            });
        match home {
            // An id no listing had goes back to its own tenant.
            None => !(cx.same_tenant && scope::looks_listed(name)),
            Some((to, name)) => cx.in_tenant(to, name) && !usable_in(api, ids, to, name),
        }
    });
    if let Some((reference, name)) = missing {
        if let Some((to, parent)) = unread_home(cx, reference, name)? {
            st.notes.push(format!(
                "{label}: names `{}` of {}, and {} did not list that collection for `{}` (the \
                 API refused that listing), so whether the tenant has the object is not \
                 known; the {verb} is not planned",
                printable(name),
                diff::tenant_subject(api.name, Some(to)),
                cx.live.shown(),
                printable(&parent)
            ));
            return Err(Stop::Skip);
        }
        st.notes.push(format!(
            "{label}: names `{}` of {}, which the tenant will not have with a usable id \
             after this plan, and the API drops a reference it cannot resolve; the \
             {verb} is not planned",
            printable(name),
            diff::tenant_subject(api.name, Some(reference.to))
        ));
        st.plan.held.extend(st.notes.last().cloned());
        return Err(Stop::Skip);
    }
    let parent = c
        .content
        .parent_key
        .filter(|_| change.kind == Kind::Create)
        .and_then(|key| wanted.get(key))
        .and_then(Value::as_str);
    if let Some(parent) = parent.filter(|p| !col.names.contains(*p)) {
        st.notes.push(format!(
            "{label}: its parent `{}` is not in the tenant and is not created by this \
             plan; not planned",
            printable(parent)
        ));
        return Err(Stop::Skip);
    }
    Ok(())
}

/// A name the write would add must be one the tenant will have. Notes
/// what the write grants, opens, and brings about, and which objects list
/// the one it updates.
pub(super) fn effects(cx: &ApiCx, st: &mut ApiState, w: &Writing, body: &Value) -> Step {
    let api = cx.api;
    let c = w.c;
    let change = w.change;
    let verb = w.verb;
    let label = &w.label;
    // A name the tenant's object already carries stays, known or
    // not; the check is for what this write would add.
    let carried = |field: &str, name: &str| {
        let now = change.current.and_then(|v| v.get(field));
        strings(now).iter().any(|n| n == name)
    };
    let unknown = c.named(body).into_iter().find(|(field, to, name)| {
        !st.after.get(to).is_some_and(|n| n.contains(*name)) && !carried(field, name)
    });
    if let Some((field, to, name)) = unknown {
        st.notes.push(format!(
            "{label}: its `{field}` name `{}` of {}, which the tenant will not have \
             after this plan; the {verb} is not planned",
            printable(name),
            diff::tenant_subject(api.name, Some(to))
        ));
        st.plan.held.extend(st.notes.last().cloned());
        return Err(Stop::Skip);
    }
    let granted = c.granted(body);
    if !granted.is_empty() {
        let shown: Vec<String> = granted
            .iter()
            .map(|g| format!("`{}`", printable(g)))
            .collect();
        st.notes.push(format!(
            "{label}: this {verb} grants {}, which control who can manage access to the \
             tenant; check it before applying (the {verb} stays planned)",
            shown.join(", ")
        ));
    }
    if !c.notes.opens.is_empty() {
        st.notes.push(format!(
            "{label}: this {verb} changes {}; check it before applying (the {verb} stays \
             planned)",
            c.notes.opens
        ));
    }
    if change.kind == Kind::Create && !c.notes.side_effect.is_empty() {
        st.notes.push(format!(
            "{label}: this create {} (the create stays planned)",
            c.notes.side_effect
        ));
    }
    // An object that an object of another collection lists: the
    // update request may not carry that membership.
    if let (Kind::Update, Some(m)) = (change.kind, c.links.membership) {
        let by = api.collection(m.by);
        let listed = match by {
            Some(by) => Some(cx.listings.live(api, by)?),
            None => None,
        };
        let listed = listed.as_ref().map(Listing::items).unwrap_or_default();
        let holders: Vec<String> = listed
            .iter()
            .filter(|v| strings(v.get(m.key)).iter().any(|n| n == change.name))
            .filter_map(|v| by.and_then(|by| by.key_of(v)))
            .map(|name| format!("`{}`", printable(&name)))
            .collect();
        if !holders.is_empty() {
            st.notes.push(format!(
                "{label}: {} of {} lists it, and {} (the update stays planned)",
                holders.join(", "),
                diff::tenant_subject(api.name, Some(m.by)),
                m.note
            ));
        }
    }
    Ok(())
}
