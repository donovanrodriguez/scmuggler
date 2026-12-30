//! The secrets of a tenant-level write: what keeps an object from being
//! written, and the values the file of missing secrets gives.

use super::cx::{ApiCx, ApiState};
use super::write::{Step, Stop, Writing};
use crate::import::Kind;
use crate::json::Value;
use crate::scope::TenantCollection;
use crate::snapshot;
use std::borrow::Cow;
use std::collections::BTreeSet;

/// What the file of missing secrets gave for one object.
pub(super) struct Given<'r> {
    /// The snapshot's object with the values from the file in place: the
    /// snapshot's own object when there is no such file.
    pub(super) with_given: Cow<'r, Value>,
    /// The secret paths that got a value from the file.
    pub(super) from_file: BTreeSet<String>,
}

/// Fills in the secrets the file of missing secrets gives, and leaves the
/// object out when a write of it would be incomplete or would remove a
/// secret of the tenant.
pub(super) fn fill_in<'r>(cx: &ApiCx, st: &mut ApiState, w: &Writing<'_, 'r>) -> Step<Given<'r>> {
    let c = w.c;
    let change = w.change;
    let wanted = w.wanted;
    let label = &w.label;
    // An object that uses a secret scmuggler can make anew lists
    // `null` for it, which a write may carry: a new object gets a
    // fresh secret, and an update keeps the tenant's. That holds
    // only when both sides use that secret and no other (seen
    // live for the pre-shared key alone); a profile with a
    // certificate, one that changes its kind, and one with a
    // second secret are objects with a secret like any other.
    let both_use = c.secret.new.is_some_and(|new| {
        new.applies(wanted) && change.current.is_none_or(|current| new.applies(current))
    });
    let creates = change.kind == Kind::Create;
    let (with_given, from_file) = match cx.snap.missing_secrets() {
        None => (Cow::Borrowed(wanted), BTreeSet::new()),
        Some(_) => {
            let mut with_given = wanted.clone();
            let from_file = fill_from_file(cx, w, &mut with_given, true);
            (Cow::Owned(with_given), from_file)
        }
    };
    let wanted_given: &Value = &with_given;
    if blocks(c, both_use, creates, wanted_given) {
        st.notes.push(format!(
            "{label}: it holds a secret that the snapshot does not have in a form that \
             can be sent, so a write would be incomplete; not planned (create or change \
             it by hand)"
        ));
        st.plan.held.extend(st.notes.last().cloned());
        return Err(Stop::Skip);
    }
    // A new object goes out with `null` where the API listed no
    // secret. The API also lists `null` for a secret it hides, so
    // the plan says that such a field is not carried.
    if !both_use && c.secret.new.is_none() {
        let nulls = std::cell::Cell::new(0usize);
        snapshot::has_secret_value_where(wanted_given, c.secret.paths, &|at| {
            nulls.set(nulls.get() + usize::from(matches!(at, Value::Null)));
            false
        });
        let nulls = nulls.get();
        if nulls > 0 && !creates {
            st.notes.push(format!(
                "{label}: the API lists `null` at {nulls} secret field(s) of it, also \
                 for a secret it does not give out, and the update sends that back; if \
                 it uses one, check it after applying (the update stays planned)"
            ));
        }
        if nulls > 0 && creates {
            st.notes.push(format!(
                "{label}: the snapshot holds no value at {nulls} secret field(s) of it \
                 (the API lists `null` there, also for a secret it does not give out), \
                 so it is created without them; if the source uses one, set it by hand"
            ));
        }
    }
    // An update that carries a secret from the file for every
    // secret place the tenant's object holds removes none of them.
    let mut theirs = BTreeSet::new();
    if let Some(current) = change.current {
        let mut probe = current.clone();
        snapshot::each_secret_mut(&mut probe, c.secret.paths, &[], &mut |path, value| {
            if value.as_str() == Some(snapshot::SECRET_PLACEHOLDER) {
                theirs.insert(path.to_string());
            }
            None
        });
    }
    let keeps = !from_file.is_empty() && theirs.is_subset(&from_file);
    if change.kind == Kind::Update
        && !keeps
        && change
            .current
            .is_some_and(|v| blocks(c, both_use, creates, v))
    {
        st.notes.push(format!(
            "{label}: the tenant's object holds a secret and the snapshot's does not, so \
             an update would remove it; not planned (change it by hand)"
        ));
        return Err(Stop::Skip);
    }
    Ok(Given {
        with_given,
        from_file,
    })
}

/// Whether a secret of `v` keeps the object from being written. `both_use`
/// says that both sides use the secret scmuggler can make anew and no other.
fn blocks(c: &TenantCollection, both_use: bool, creates: bool, v: &Value) -> bool {
    (match (both_use, creates) {
        (true, _) => c.secret_blocks(v, creates),
        // A `null` of a new object is a secret it does not use,
        // unless the collection is known to list a secret it
        // holds as `null` (the one with `new_secret`).
        (false, true) if c.secret.new.is_none() => c.new_object_lacks_secret(v),
        (false, true) => c.has_secret_but_plain(v),
        // An update of an object that is read right before it is
        // sent (`body_etag`) puts back a `null` the API listed.
        (false, false) if c.secret.new.is_none() && c.request.body_etag.is_some() => {
            c.new_object_lacks_secret(v)
        }
        (false, false) => c.has_secret_but_plain(v),
    }) || c.holds_never_kept(v)
}

/// A secret the snapshot holds only as the placeholder comes from the file
/// of missing secrets, by its place. A place without a value is recorded
/// when `record` is set. Returns the paths that got a value.
pub(super) fn fill_from_file(
    cx: &ApiCx,
    w: &Writing,
    v: &mut Value,
    record: bool,
) -> BTreeSet<String> {
    let snap = cx.snap;
    let c = w.c;
    let label = &w.label;
    let mut filled = BTreeSet::new();
    let Some(file) = snap.missing_secrets() else {
        return filled;
    };
    snapshot::each_secret_mut(v, c.secret.paths, &[], &mut |path, value| {
        let unread = value.as_str() == Some(snapshot::SECRET_PLACEHOLDER);
        if !unread || !c.may_be_given(path) {
            return None;
        }
        let key = w.place(path);
        match file.values.get(&key).filter(|text| !text.is_empty()) {
            Some(text) => {
                filled.insert(path.to_string());
                if record {
                    file.filled.lock().unwrap().insert(key, label.clone());
                }
                Some(Value::from(snapshot::plain(text)))
            }
            None => {
                if record {
                    file.lacking.lock().unwrap().insert(key, label.clone());
                }
                None
            }
        }
    });
    filled
}

/// An update whose body differs from what the tenant holds only in secrets
/// the tenant keeps to itself is sent only for a value of the file of
/// missing secrets that differs from the one recorded for the tenant. A
/// secret that someone changed in the product is not overwritten with an
/// older value of the file: where nothing is recorded, the value is noted
/// for the record and the update is left out.
pub(super) fn due(
    cx: &ApiCx,
    st: &mut ApiState,
    w: &Writing,
    given: &Given,
    before: Option<&Value>,
    body: &Value,
) -> Step<()> {
    use crate::diff::FileSecrets;
    use crate::import::{unsent_note, Unsent};
    let Some(old) = before else {
        return Ok(());
    };
    let unseen = snapshot::Unseen::OnFirst;
    let paths = w.c.secret.paths;
    if old == body || !snapshot::differ_at_most_in_unseen_secrets(old, body, paths, unseen) {
        return Ok(());
    }
    let file = cx.snap.missing_secrets();
    let record = file.and_then(|file| Some((file, file.sent.as_ref()?)));
    let states = record.map(|(file, sent)| {
        let places = given.from_file.iter().map(|path| w.place(path));
        places
            .filter_map(|place| {
                let state = sent.state(&place, file.values.get(&place)?);
                Some((place, state))
            })
            .collect::<Vec<_>>()
    });
    let why = match states.filter(|s| !s.is_empty()).map(FileSecrets::of) {
        Some(FileSecrets::Changed) => return Ok(()),
        Some(FileSecrets::Unrecorded(places)) => {
            cx.snap.note_baseline(&places, &w.label);
            Unsent::Noted
        }
        Some(FileSecrets::Settled) => Unsent::Settled,
        None => Unsent::NoValue,
    };
    st.notes.push(unsent_note(&w.label, why));
    Err(Stop::Skip)
}
