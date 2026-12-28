//! The tenant-level part of a plan: the objects of the product APIs of
//! `scope.rs`, planned API by API.

use super::*;

mod body;
mod changes;
mod cx;
mod delete;
mod guard;
mod order;
mod reference;
mod secret;
mod state;
mod update;
mod write;

use changes::*;
use cx::*;
use delete::*;
use order::*;
use secret::{given, Given};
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
    let inputs = Inputs {
        report,
        live,
        tree,
        snap,
        ids,
    };
    let mut out = Outputs {
        notes: &mut *notes,
        problems,
        plan: &mut plan,
    };
    for api in scope::TENANT_APIS.iter().copied() {
        plan_tenant_api(api, &inputs, &mut out)?;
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

/// What the tenant-level plan is made from.
struct Inputs<'a> {
    /// The comparison of the tenant with the snapshot.
    report: &'a diff::Report,
    /// The tenant as it was read.
    live: &'a Snapshot,
    /// The folder tree of the pull.
    tree: &'a Tree,
    /// The snapshot to import.
    snap: &'a Snapshot,
    /// The ids the tenant listed its objects with.
    ids: &'a IdMap,
}

/// What the plan of each API adds to.
struct Outputs<'s> {
    notes: &'s mut Vec<String>,
    problems: &'s mut Vec<String>,
    plan: &'s mut TenantPlan,
}

/// Plans the changes of one API: the changes of the report, what the
/// tenant holds and what is locked, then the writes of each collection in
/// registry order, and then the deletes in reverse order.
fn plan_tenant_api(api: &'static TenantApi, inputs: &Inputs, out: &mut Outputs) -> Result<()> {
    let Inputs {
        report,
        live,
        tree: pulled_tree,
        snap,
        ids,
    } = *inputs;
    let tenant_folder_names = folder_names(api, live, pulled_tree)?;
    // An object of the vendor's that only the tenant changed goes back to
    // what the vendor ships.
    let resets = resets_of(api, report);
    let pushed = pushed_down(api, report, live, snap)?;
    let changes = changes_of(api, report, &resets, &pushed, out);
    let (held, elsewhere) = holdings(api, live, ids, out.plan)?;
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
        notes: out.notes,
        problems: out.problems,
        plan: out.plan,
        after: elsewhere,
        written: Vec::new(),
        ranked: BTreeMap::new(),
    };
    for c in api.collections {
        plan_writes(&cx, &mut st, &changes, c)?;
    }
    plan_deletes(&cx, &mut st, &changes)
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
