//! The creates and updates of one tenant-level collection.

use super::changes::TenantChange;
use super::cx::{ApiCx, ApiState};
use super::order::write_order;
use super::{body, guard, reference, secret, update};
use crate::error::Result;
use crate::import::{Kind, Op};
use crate::json::{self, Value};
use crate::scope::{self, TenantApi, TenantCollection};
use std::cell::OnceCell;
use std::collections::BTreeSet;

/// Why the planning of one change ends before its operation is planned.
pub(super) enum Stop {
    /// The change is left out or done with: what a `continue` of the loop
    /// over the changes was.
    Skip,
    /// The plan cannot be made.
    Fail(crate::error::Error),
}

impl From<crate::error::Error> for Stop {
    fn from(error: crate::error::Error) -> Self {
        Stop::Fail(error)
    }
}

/// What one step of the plan of a change gives.
pub(super) type Step<T = ()> = std::result::Result<T, Stop>;

/// The outcome of the steps of one change: a change that was skipped is
/// done with, and only a failure ends the plan.
pub(super) fn settled(steps: Step) -> Result<()> {
    match steps {
        Ok(()) | Err(Stop::Skip) => Ok(()),
        Err(Stop::Fail(error)) => Err(error),
    }
}

/// The create or update that is planned, with what every step reads.
pub(super) struct Writing<'c, 'r> {
    pub(super) api: &'static TenantApi,
    pub(super) c: &'static TenantCollection,
    pub(super) change: &'c TenantChange<'r>,
    /// The snapshot's object.
    pub(super) wanted: &'r Value,
    /// The snapshot's object as a request can carry it, once a step asked
    /// for it (see `sendable`).
    sendable: OnceCell<Value>,
    /// The object as a note or a problem names it.
    pub(super) label: String,
    /// `create` or `update`, for a note.
    pub(super) verb: &'static str,
    /// True for a snippet definition of the setup API.
    pub(super) snippets: bool,
    /// An object the tenant's view lacks is written by an update of the
    /// object it is a view of, which this plan may create: that collection.
    pub(super) viewed: Option<&'static str>,
}

impl<'c, 'r> Writing<'c, 'r> {
    /// What the steps need to know about the write of `change`.
    fn of(cx: &ApiCx, c: &'static TenantCollection, change: &'c TenantChange<'r>) -> Self {
        let api = cx.api;
        let wanted = change
            .wanted
            .expect("a create or update has the wanted object");
        let label = cx.label(c, change.name);
        let verb = match change.kind {
            Kind::Create => "create",
            _ => "update",
        };
        let snippets = api.name == scope::SETUP.name && c.name == scope::SETUP_SNIPPETS;
        let viewed = c.links.view_of.filter(|_| change.kind == Kind::Create);
        Writing {
            api,
            c,
            change,
            wanted,
            sendable: OnceCell::new(),
            label,
            verb,
            snippets,
            viewed,
        }
    }

    /// The snapshot's object as a request can carry it
    /// (`TenantCollection::sendable_one`), made once for all the steps.
    pub(super) fn sendable(&self) -> &Value {
        let made = || self.c.sendable_one(self.wanted.clone());
        self.sendable.get_or_init(made)
    }

    /// The key of a value of this object in the file of missing secrets.
    pub(super) fn place(&self, path: &str) -> String {
        let (api, c, change) = (self.api, self.c, self.change);
        crate::diff::tenant_place(api.name, c.name, change.name, path)
    }
}

/// The request of a write as far as the steps built it.
pub(super) struct Draft {
    /// The body the request sends.
    pub(super) body: Value,
    /// The training files of a new object, by part, until they are in the
    /// body.
    pub(super) training: json::Map,
    /// True when a file of the tenant stayed or a file was left out.
    pub(super) kept_files: bool,
}

/// What the writes of one collection add to while they are planned.
pub(super) struct CollectionWrites<'r> {
    pub(super) c: &'static TenantCollection,
    /// What the tenant holds of the collection and what this plan wrote of
    /// it so far, without what the plan deletes.
    pub(super) names: BTreeSet<String>,
    /// The names of the objects whose parents form a loop.
    pub(super) looping: BTreeSet<&'r str>,
    /// The folders this plan creates, trimmed and in lower case.
    pub(super) planned_folders: BTreeSet<String>,
    /// The snippets this plan creates, trimmed and in lower case.
    pub(super) planned_snippets: BTreeSet<String>,
}

impl CollectionWrites<'_> {
    /// Records the object of a write as one the collection holds after the
    /// plan, and a new folder or snippet under the name later creates are
    /// checked against.
    fn hold(&mut self, w: &Writing) {
        let name = w.change.name;
        self.names.insert(name.to_string());
        if w.viewed.is_some() {
            return;
        }
        if w.c.identity.is_folders {
            self.planned_folders
                .insert(name.trim().to_ascii_lowercase());
        }
        if w.snippets {
            self.planned_snippets.insert(name.trim().to_lowercase());
        }
    }
}

/// Plans the creates and updates of `c`, each object after the ones it
/// names, and records what the collection will hold after the plan.
pub(super) fn plan_writes<'c, 'r>(
    cx: &ApiCx,
    st: &mut ApiState<'_, 'c, 'r>,
    changes: &'c [TenantChange<'r>],
    c: &'static TenantCollection,
) -> Result<()> {
    let mut names = cx.held[c.name].clone().unwrap_or_default();
    let deleted = changes
        .iter()
        .filter(|ch| std::ptr::eq(ch.c, c) && ch.kind == Kind::Delete && c.allow.deletes);
    for change in deleted {
        names.remove(change.name);
    }
    let (mine, looping) = write_order(c, changes);
    let mut col = CollectionWrites {
        c,
        names,
        looping,
        planned_folders: BTreeSet::new(),
        planned_snippets: BTreeSet::new(),
    };
    for change in mine {
        plan_write(cx, st, &mut col, change)?;
    }
    st.after.insert(c.name, col.names);
    Ok(())
}

/// Plans the create or update of one object, or notes why it is left out.
fn plan_write<'c, 'r>(
    cx: &ApiCx,
    st: &mut ApiState<'_, 'c, 'r>,
    col: &mut CollectionWrites<'r>,
    change: &'c TenantChange<'r>,
) -> Result<()> {
    settled(write_steps(cx, st, col, change))
}

/// The steps of `plan_write`, in the order the notes of a plan are written
/// in.
fn write_steps<'c, 'r>(
    cx: &ApiCx,
    st: &mut ApiState<'_, 'c, 'r>,
    col: &mut CollectionWrites<'r>,
    change: &'c TenantChange<'r>,
) -> Step {
    let w = Writing::of(cx, col.c, change);
    guard::writable(cx, st, &w)?;
    guard::twin(cx, st, col, &w)?;
    guard::folder_create(cx, st, col, &w)?;
    guard::snippet_create(cx, st, col, &w)?;
    guard::holder(cx, st, &w)?;
    guard::allowed(st, &w)?;
    let secrets = secret::fill_in(cx, st, &w)?;
    guard::addressable(cx, st, &w)?;
    let body = body::build(cx, st, col, &w)?;
    let training = body::files(cx, st, &w)?;
    let mut draft = Draft {
        body,
        training,
        kept_files: false,
    };
    body::assets(cx, st, &w, &mut draft)?;
    body::finish(cx, st, &w, &secrets, &mut draft)?;
    reference::check(cx, st, col, &w)?;
    let before = update::against_current(cx, st, col, &w, &mut draft)?;
    secret::due(cx, st, &w, &secrets, before.as_ref(), &draft.body)?;
    reference::effects(cx, st, &w, &draft.body)?;
    // A write of an object the tenant lacks cannot stop from here on.
    if before.is_none() {
        col.hold(&w);
    }
    let op = operation(cx, st, &w, draft.body, before)?;
    let twins = twins_of(cx, &w, &op);
    emit(st, &w, op);
    for twin in twins {
        emit(st, &w, twin);
    }
    Ok(())
}

/// The operation of the write: a create, an update of the object this one
/// is a view of, or an update by the id the tenant listed.
fn operation(
    cx: &ApiCx,
    st: &mut ApiState,
    w: &Writing,
    body: Value,
    before: Option<Value>,
) -> Step<Op> {
    let api = cx.api;
    let ids = cx.ids;
    let c = w.c;
    let change = w.change;
    let label = &w.label;
    let op = match (before, w.viewed) {
        (None, None) => Op::Create {
            at: cx.at(c, change, None),
            body,
        },
        // The id is the one of the object this is a view of. When
        // the plan creates that object, the answer to its create
        // gives the id, and the operation holds none until then.
        (None, Some(viewed)) => {
            let latest = ids.revisions(api.name, viewed, change.name).last();
            Op::Update {
                at: cx.at(c, change, None),
                id: latest.map(|l| l.id.clone()).unwrap_or_default(),
                before: Value::Object(json::Map::new()),
                body,
            }
        }
        (Some(before), _) => {
            let latest = ids.revisions(api.name, c.name, change.name).last();
            let Some(id) = latest.map(|l| &l.id).filter(|id| c.usable_id(id)) else {
                st.problems.push(format!(
                    "cannot update {label}: the tenant listed no usable id for it"
                ));
                return Err(Stop::Skip);
            };
            Op::Update {
                at: cx.at(c, change, None),
                id: id.clone(),
                before,
                body,
            }
        }
    };
    Ok(op)
}

/// The same update for every other object the tenant's entry stands for:
/// two objects of one name and content are one entry of a listing, and an
/// update that names its object by id changes one of them.
fn twins_of(cx: &ApiCx, w: &Writing, op: &Op) -> Vec<Op> {
    let c = w.c;
    let Op::Update {
        at,
        id,
        before,
        body,
    } = op
    else {
        return Vec::new();
    };
    if w.viewed.is_some() || c.identity.every_revision_listed || !c.update_names_id() {
        return Vec::new();
    }
    let listed = cx.ids.revisions(cx.api.name, c.name, w.change.name);
    let mut seen = BTreeSet::from([id.as_str()]);
    let others = listed
        .iter()
        .filter(|l| c.usable_id(&l.id) && seen.insert(l.id.as_str()));
    others
        .map(|l| Op::Update {
            at: at.clone(),
            id: l.id.clone(),
            before: before.clone(),
            body: body.clone(),
        })
        .collect()
}

/// Says what the request holds besides the printed body, and puts the
/// operation among the writes, the ranked writes, or the late updates.
fn emit<'c, 'r>(st: &mut ApiState<'_, 'c, 'r>, w: &Writing<'c, 'r>, op: Op) {
    let c = w.c;
    let change = w.change;
    let label = &w.label;
    // What the request holds besides the body the plan prints.
    if matches!(op, Op::Create { .. }) && c.request.whole_schema {
        st.plan.info.push(format!(
            "{label}: the request also carries, as `null`, every other attribute the \
             tenant lists for an object of this family (a lock flag as `false`), \
             because the API refuses a create that lacks one; the body above is what \
             the snapshot holds"
        ));
    }
    // A write of the tenant-level plan is a create or an update, which has
    // a body.
    let renamed = op.body().map(|body| c.renamed_in(body)).unwrap_or_default();
    let renamed: Vec<String> = renamed
        .iter()
        .map(|(path, name)| format!("`{path}` as `{name}`"))
        .collect();
    if !renamed.is_empty() {
        st.plan.info.push(format!(
            "{label}: the request sends {}, the name the request schema has for it; \
             the body above shows the name a listing gives it",
            renamed.join(", ")
        ));
    }
    match (c.after_deletes(), c.plan.ranked) {
        (true, _) => st.plan.late.push(op),
        // Behind the deletes of its own collection, which move the
        // numbers too, and before those of what it names.
        (false, Some(_)) => st.ranked.entry(c.name).or_default().push(op),
        (false, None) => st.plan.writes.push(op),
    }
    st.written.push(change);
}
