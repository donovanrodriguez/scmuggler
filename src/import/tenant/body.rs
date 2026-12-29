//! The body of a tenant-level create or update, and the files it names.

use super::cx::{ApiCx, ApiState};
use super::secret::{fill_from_file, Given};
use super::write::{CollectionWrites, Draft, Step, Stop, Writing};
use crate::client;
use crate::import::keys_files::{without_null_files, NO_FILE};
use crate::import::secrets::fresh_password;
use crate::import::tenant_text::{frozen_note, hosts_at, NO_HOST};
use crate::import::Kind;
use crate::json::{self, Value};
use crate::scope;
use crate::snapshot;
use crate::text::printable;
use std::collections::BTreeMap;

/// The body the request sends, before the files and secrets go in. A view
/// that holds nothing is not planned, and a new object never names a locked
/// one.
pub(super) fn build(
    cx: &ApiCx,
    st: &mut ApiState,
    col: &mut CollectionWrites,
    w: &Writing,
) -> Step<Value> {
    let c = w.c;
    let change = w.change;
    let viewed = w.viewed;
    let label = &w.label;
    let update = change.kind == Kind::Update || viewed.is_some();
    let mut body = c.sent_for(update, w.sendable());
    // A view that holds nothing says nothing the new object lacks.
    let nothing = |v: &Value| match v {
        Value::Null => true,
        Value::Array(members) => members.is_empty(),
        _ => false,
    };
    if viewed.is_some() && body.as_object().is_some_and(|f| f.values().all(nothing)) {
        col.names.insert(change.name.to_string());
        return Err(Stop::Skip);
    }
    // A new object never names a locked one (a predefined snippet
    // is never attached).
    if let (Kind::Create, Some(fields)) = (change.kind, body.as_object_mut()) {
        for (field, to) in c.names {
            let frozen = &cx.locked[to];
            let Some(Value::Array(members)) = fields.get_mut(*field) else {
                continue;
            };
            let before = members.len();
            members.retain(|m| !m.as_str().is_some_and(|n| frozen.contains(n)));
            if members.len() < before {
                st.notes.push(frozen_note(label, field, to));
            }
        }
    }
    Ok(body)
}

/// The training files of a new object, by part, from the paths the user
/// gave. An object without one of its files, or with an upload text that
/// cannot be sent, is not planned.
pub(super) fn files(cx: &ApiCx, st: &mut ApiState, w: &Writing) -> Step<json::Map> {
    let snap = cx.snap;
    let c = w.c;
    let change = w.change;
    let wanted = w.wanted;
    let label = &w.label;
    // The files a new object is made from, which the API never
    // gives back: the user names each one.
    let training = c.request.upload.and_then(|u| u.training);
    let mut files = json::Map::new();
    if let (Kind::Create, Some(parts_of)) = (change.kind, training) {
        let mut lacks = Vec::new();
        let mut unread = None;
        for part in parts_of(wanted) {
            let key = w.place(&format!("{}.{part}", scope::TRAINING));
            let missing = snap.missing_secrets();
            let path = missing.and_then(|m| m.values.get(&key)).cloned();
            match path.filter(|p| !p.trim().is_empty()) {
                Some(path) => match client::training_file(path.trim()) {
                    Ok(file) => {
                        let held = [("path", file.path), ("sha256", file.digest)];
                        let held = held.map(|(k, v)| (k.to_string(), Value::from(v)));
                        files.insert(part.to_string(), Value::Object(held.into()));
                    }
                    Err(why) => unread = unread.or(Some(why)),
                },
                None => {
                    lacks.push(*part);
                    if let Some(missing) = missing {
                        missing.lacking.lock().unwrap().insert(key, label.clone());
                    }
                }
            }
        }
        if !lacks.is_empty() {
            st.notes.push(format!(
                "{label}: it is made from its training files, which the API does not give \
                 back ({}); put the path of each into {} of the snapshot, or name them \
                 when an apply at a terminal asks; not planned",
                lacks.join(", "),
                snapshot::MISSING_SECRETS_FILE
            ));
            return Err(Stop::Skip);
        }
        if let Some(why) = unread {
            st.notes.push(format!("{label}: {why}; not planned"));
            return Err(Stop::Skip);
        }
    }
    if let Err(why) = c.upload_text(wanted) {
        st.notes.push(format!("{label}: {why}; not planned"));
        return Err(Stop::Skip);
    }
    Ok(files)
}

/// Puts the tenant's own file, or the path the user gave, where the body
/// names an uploaded file by an id of another tenant. An object without one
/// of its files is not planned.
pub(super) fn assets(cx: &ApiCx, st: &mut ApiState, w: &Writing, draft: &mut Draft) -> Step {
    let body = &mut draft.body;
    let snap = cx.snap;
    let c = w.c;
    let change = w.change;
    let label = &w.label;
    // A file the object names by an id of the tenant it came from
    // (a logo, a PAC file): the tenant's own file stays where it
    // has one in that place, and any other is uploaded from the
    // path the user gave.
    let mut kept_files = false;
    let mut kept_theirs = false;
    if !cx.same_tenant && !c.request.assets.is_empty() {
        let theirs: BTreeMap<String, String> = change
            .current
            .map(|v| c.assets_of(v))
            .unwrap_or_default()
            .into_iter()
            .map(|(at, _, id)| (at, id))
            .collect();
        let mut lacks = Vec::new();
        let mut unread = None;
        c.each_asset_mut(body, &mut |at, asset, _| {
            if let Some(id) = theirs.get(at) {
                kept_files = true;
                kept_theirs = true;
                return Some(Value::from(id.as_str()));
            }
            // A file the API has no upload request for (the icon of a
            // shortcut) is left out without a note: the user's decision
            // of 2026-12-29.
            if asset.path.is_empty() {
                kept_files = true;
                return Some(Value::from(NO_FILE));
            }
            let key = w.place(&format!("{}.{at}", scope::UPLOADED));
            let missing = snap.missing_secrets();
            let path = missing.and_then(|m| m.values.get(&key)).cloned();
            match path.filter(|p| !p.trim().is_empty()) {
                Some(path) => match client::training_file(path.trim()) {
                    Ok(file) => {
                        let held = [("path", file.path), ("sha256", file.digest)];
                        let held = held.map(|(k, v)| (k.to_string(), Value::from(v)));
                        return Some(Value::Object(held.into()));
                    }
                    Err(why) => unread = unread.take().or(Some(why)),
                },
                None => {
                    lacks.push(asset.what);
                    if let Some(missing) = missing {
                        missing.lacking.lock().unwrap().insert(key, label.clone());
                    }
                }
            }
            None
        });
        if !lacks.is_empty() {
            st.notes.push(format!(
                "{label}: it uses {} file(s) that were uploaded to the tenant {} was \
                 exported from, which the API does not give back ({}); put the path of \
                 each into {} of the snapshot, or name them when an apply at a terminal \
                 asks; not planned",
                lacks.len(),
                snap.shown(),
                lacks.join(", "),
                snapshot::MISSING_SECRETS_FILE
            ));
            return Err(Stop::Skip);
        }
        if let Some(why) = unread {
            st.notes.push(format!("{label}: {why}; not planned"));
            return Err(Stop::Skip);
        }
        c.each_asset_mut(body, &mut |_, _, id| {
            (id.as_str() == Some(NO_FILE)).then_some(Value::Null)
        });
        without_null_files(body, c);
        let said = "where an object of the tenant already has an uploaded file in the \
                    place of one the snapshot names, the tenant's file stays; the API \
                    does not give such files out, so the two were not compared";
        if kept_theirs && !st.plan.info.iter().any(|line| line == said) {
            st.plan.info.push(said.to_string());
        }
    }
    draft.kept_files = kept_files;
    Ok(())
}

/// Notes the hosts the object sends to, checks that a request can carry
/// it, and puts the nulls, the fresh secret, the training files, and the
/// secrets from the file into the body.
pub(super) fn finish(
    cx: &ApiCx,
    st: &mut ApiState,
    w: &Writing,
    secrets: &Given,
    draft: &mut Draft,
) -> Step {
    let files = std::mem::take(&mut draft.training);
    let body = &mut draft.body;
    let c = w.c;
    let change = w.change;
    let wanted = w.wanted;
    let verb = w.verb;
    let viewed = w.viewed;
    let label = &w.label;
    let (wanted_given, from_file) = (&secrets.with_given, &secrets.from_file);
    // Where the tenant sends something is hidden like a secret, so
    // the plan names the host.
    for host in hosts_at(c, wanted_given) {
        let to = match host.as_str() {
            NO_HOST => "the host of a URL that names no host without doubt".to_string(),
            host => format!("the host `{}`", printable(host)),
        };
        st.notes.push(format!(
            "{label}: this {verb} sends to {to} (its URL can hold a credential \
             and is not shown); check it before applying (the {verb} stays planned)"
        ));
    }
    if let Err(why) = c.write_body(wanted, &|_, _| Some((String::new(), None))) {
        st.notes.push(format!(
            "{label}: a write request cannot carry this object ({why}); not planned"
        ));
        return Err(Stop::Skip);
    }
    // A value only the tenant holds goes away when the request says
    // so, and stays when it says nothing.
    if let (Some(current), Some(fields)) = (change.current, body.as_object_mut()) {
        for key in c.body.update_nulls {
            let theirs = current.get(key).is_some_and(|v| !matches!(v, Value::Null));
            if theirs && !fields.contains_key(*key) {
                fields.insert(key.to_string(), Value::Null);
            }
        }
    }
    // A secret the API never gives out and refuses a new object
    // without: the new object gets a fresh one, which an apply
    // writes to a file before it sends anything. An update leaves
    // the tenant's secret as it is.
    if let (Kind::Create, Some(new)) = (change.kind, c.secret.new) {
        if viewed.is_none() && new.applies(body) {
            new.set(body, Value::from(fresh_password()));
        }
    }
    if let (false, Some(fields)) = (files.is_empty(), body.as_object_mut()) {
        fields.insert(scope::TRAINING.to_string(), Value::Object(files));
    }
    // The canonical body holds the placeholder where the file gave
    // a secret; the value goes in again.
    if !from_file.is_empty() {
        fill_from_file(cx, w, body, false);
    }
    Ok(())
}
