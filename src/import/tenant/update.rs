//! An update of a tenant-level object against what the tenant holds.

use super::cx::{strings, ApiCx, ApiState};
use super::write::{CollectionWrites, Draft, Step, Stop, Writing};
use crate::import::tenant_text::{a, frozen_note};
use crate::import::Kind;
use crate::json::Value;
use crate::text::printable;
use std::collections::BTreeSet;

/// For an update, the body the tenant's object would send now, which the
/// plan prints the change against. An update that cannot be sent, or that
/// would change nothing, is not planned.
pub(super) fn against_current(
    cx: &ApiCx,
    st: &mut ApiState,
    col: &mut CollectionWrites,
    w: &Writing,
    draft: &mut Draft,
) -> Step<Option<Value>> {
    let kept_files = draft.kept_files;
    let body = &mut draft.body;
    let c = w.c;
    let change = w.change;
    let wanted = w.wanted;
    let label = &w.label;
    // An update changes only the fields the collection allows, and
    // never adds or removes the name of a locked object.
    let mut before = None;
    let said = st.notes.len();
    if let (Kind::Update, Some(current)) = (change.kind, change.current) {
        let old = c.sent_for(true, &c.sendable_one(current.clone()));
        // A value the update request marks read-only inside a key
        // it sends: the update would carry the changed value.
        let fixed = c.fixed_differences(
            &c.sendable_one(wanted.clone()),
            &c.sendable_one(current.clone()),
        );
        if !fixed.is_empty() {
            st.notes.push(format!(
                "{label}: differs in `{}`, which the update request of {} cannot change; \
                 the update is not planned (delete it and create it again by hand to \
                 change that)",
                fixed.join("`, `"),
                a(c.noun)
            ));
            return Err(Stop::Skip);
        }
        // A key the update must hold a value for, where the
        // snapshot has none: the API has no request that takes
        // the value away again.
        let unset: Vec<&str> = c
            .update_needs
            .iter()
            .copied()
            .filter(|key| matches!(wanted.get(key), None | Some(Value::Null)))
            .collect();
        if !unset.is_empty() {
            st.notes.push(format!(
                "{label}: the snapshot holds no value for `{}`, and the update request \
                 of {} needs one (the API lists nothing there for a setting that was \
                 never made and cannot take a value away); not planned",
                unset.join("`, `"),
                a(c.noun)
            ));
            return Err(Stop::Skip);
        }
        // A key a create sends and an update does not cannot be
        // changed on an object that exists.
        if let Some(changeable) = c.update_sends {
            let created = c.sent(&c.sendable_one(wanted.clone()));
            let existing = c.sent(&c.sendable_one(current.clone()));
            let keys: BTreeSet<&String> = [&created, &existing]
                .into_iter()
                .filter_map(Value::as_object)
                .flat_map(|fields| fields.keys())
                .collect();
            let fixed: Vec<&str> = keys
                .into_iter()
                .filter(|key| !changeable.contains(&key.as_str()))
                .filter(|key| created.get(key.as_str()) != existing.get(key.as_str()))
                .map(String::as_str)
                .collect();
            if !fixed.is_empty() {
                st.notes.push(format!(
                    "{label}: differs in `{}`, which the update request of {} does not \
                     take; that part is left as it is",
                    fixed.join("`, `"),
                    a(c.noun)
                ));
            }
        }
        if c.updates.is_some() {
            *body = only_allowed(cx, st, w, current, &old);
        }
        // A part that was left as it is has its own note.
        if old == *body && st.notes.len() > said {
            return Err(Stop::Skip);
        }
        let again = cx
            .pushed
            .iter()
            .any(|(of, name, ..)| std::ptr::eq(*of, c) && name == change.name);
        if old == *body && !again && kept_files {
            col.names.insert(change.name.to_string());
            return Err(Stop::Skip);
        }
        if old == *body && !again {
            st.notes.push(format!(
                "{label}: differs only in fields a write does not send; not planned"
            ));
            return Err(Stop::Skip);
        }
        before = Some(old);
    }
    Ok(before)
}

/// The body of an update of a collection that changes only some fields:
/// the tenant's object with the allowed fields of the snapshot's, where a
/// list of names keeps the locked and the unknown names as the tenant has
/// them. Notes what is left as it is.
fn only_allowed(cx: &ApiCx, st: &mut ApiState, w: &Writing, current: &Value, old: &Value) -> Value {
    let c = w.c;
    let allowed = c.updates.unwrap_or_default();
    let wanted = w.wanted;
    let label = &w.label;
    let mut new = old.clone();
    let mut kept: Vec<&str> = Vec::new();
    let fields = new.as_object_mut().expect("a listed object");
    for key in allowed {
        match (wanted.get(key), current.get(key)) {
            (Some(value), _) => {
                fields.insert(key.to_string(), value.clone());
            }
            (None, Some(Value::Array(_))) => {
                fields.insert(key.to_string(), Value::Array(Vec::new()));
            }
            (None, Some(Value::String(_))) => {
                fields.insert(key.to_string(), Value::from(""));
            }
            (None, _) => {
                fields.remove(*key);
            }
        }
    }
    for (field, to) in c.names.iter().filter(|(f, _)| allowed.contains(f)) {
        let frozen = &cx.locked[to];
        // A name the tenant does not list, now or after
        // this plan, is of an object scmuggler knows
        // nothing about, so it stays as the tenant has it.
        let known = st.after.get(to);
        let unknown = |n: &String| !known.is_some_and(|names| names.contains(n));
        let now = strings(current.get(field));
        let want = strings(wanted.get(field));
        let moved = |name: &String| now.contains(name) != want.contains(name);
        let differing = || now.iter().chain(&want).filter(|n| moved(n));
        if differing().any(|n| frozen.contains(n)) {
            st.notes.push(frozen_note(label, field, to));
        }
        let mut strangers: Vec<String> = differing()
            .filter(|n| !frozen.contains(*n) && unknown(n))
            .map(|n| format!("`{}`", printable(n)))
            .collect();
        strangers.sort();
        strangers.dedup();
        if !strangers.is_empty() {
            st.notes.push(format!(
                "{label}: its `{field}` differ in {}, which the {to} the tenant \
                 lists do not hold, so scmuggler neither attaches nor detaches \
                 it; that part is left as it is",
                strangers.join(", ")
            ));
        }
        let stays = |n: &String| frozen.contains(n) || unknown(n);
        let mut list: Vec<String> = now
            .iter()
            .filter(|n| stays(n) || want.contains(n))
            .cloned()
            .collect();
        let added = want.iter().filter(|n| !now.contains(n) && !stays(n));
        list.extend(added.cloned());
        let had = current.get(field).is_some();
        match list.is_empty() && !had {
            true => {
                fields.remove(*field);
            }
            false => {
                let list = list.iter().map(|n| Value::from(n.as_str())).collect();
                fields.insert(field.to_string(), Value::Array(list));
            }
        }
    }
    let sendable = c.sent_for(true, &c.sendable_one(wanted.clone()));
    for (key, value) in sendable.as_object().into_iter().flatten() {
        if !allowed.contains(&key.as_str()) && old.get(key) != Some(value) {
            kept.push(key);
        }
    }
    if !kept.is_empty() {
        st.notes.push(format!(
            "{label}: differs in `{}`, which scmuggler never changes on {} (it \
             is not moved or renamed); that part is left as it is",
            kept.join("`, `"),
            a(c.noun)
        ));
    }
    new
}
