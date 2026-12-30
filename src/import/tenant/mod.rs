//! The tenant-level part of a plan: the objects of the product APIs of
//! `scope.rs`, planned API by API.

mod body;
mod changes;
mod cx;
mod delete;
mod guard;
mod order;
mod reference;
mod secret;
mod update;
mod write;

#[cfg(test)]
mod tests;

use crate::diff::{self, Snapshot};
use crate::error::Result;
use crate::folders::Tree;
use crate::import::{at_of, target_label, Op, TenantIds};
use crate::scope::{self, TenantApi};
use crate::snapshot::IdMap;
use crate::text::printable;
use changes::{changes_of, pushed_down, resets_of, secrets_to_resend};
use cx::{find_locked, find_member_locked, folder_names, holdings, ApiCx, ApiState, Listings};
use delete::plan_deletes;
use std::collections::{BTreeMap, BTreeSet};
use write::plan_writes;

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
    /// The notes about work to do in the product by hand (`Quiet::ByHand`).
    pub(super) by_hand: Vec<String>,
    /// The notes about writes that wait for a secret or for an object
    /// they name (`Quiet::HeldBack`).
    pub(super) held: Vec<String>,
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
    compared: bool,
    notes: &mut Vec<String>,
    problems: &mut Vec<String>,
) -> Result<TenantPlan> {
    let mut plan = TenantPlan {
        writes: Vec::new(),
        deletes: Vec::new(),
        late: Vec::new(),
        ids: TenantIds::new(),
        info: Vec::new(),
        by_hand: Vec::new(),
        held: Vec::new(),
    };
    let inputs = Inputs {
        report,
        live,
        tree,
        snap,
        ids,
        compared,
        listings: Listings::new(live, snap),
    };
    let mut out = Outputs {
        notes: &mut *notes,
        problems,
        plan: &mut plan,
    };
    for api in scope::TENANT_APIS.iter().copied() {
        plan_tenant_api(api, &inputs, &mut out)?;
    }
    write_needed_first(&mut plan, &inputs.listings, notes)?;
    Ok(plan)
}

/// Puts the writes of a collection that names objects of another API
/// (`TenantCollection::needs`) behind the writes of that API, and leaves out
/// one that names an object the tenant will not have, because the API
/// refuses it. Nothing is left out when the tenant's objects were not read.
fn write_needed_first(
    plan: &mut TenantPlan,
    listings: &Listings,
    notes: &mut Vec<String>,
) -> Result<()> {
    let of = |op: &Op| {
        let at = at_of(op);
        scope::api(at.tenant.as_ref()?.api)?.collection(at.collection)
    };
    let mut waiting = Vec::new();
    for op in std::mem::take(&mut plan.writes) {
        match of(&op).is_some_and(|c| !c.links.needs.is_empty()) {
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
        for (path, target) in c.links.needs {
            let (home, name) = scope::home_of("", target);
            let Some((api, to)) = scope::api(home).and_then(|a| Some((a, a.collection(name)?)))
            else {
                continue;
            };
            let listed = listings.live(api, to)?;
            let Some(listed) = listed.get() else {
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
    /// True when the comparison looked at the tenant level.
    compared: bool,
    /// The tenant-level listings of both sides, each read once.
    listings: Listings<'a>,
}

/// What the plan of each API adds to.
struct Outputs<'s> {
    notes: &'s mut Vec<String>,
    problems: &'s mut Vec<String>,
    plan: &'s mut TenantPlan,
}

/// The objects of `api` that only the tenant holds and for which the
/// report has the line about the collections the tenant read did not list
/// for them.
fn said_unread(
    api: &TenantApi,
    report: &diff::Report,
) -> BTreeMap<(&'static str, String), Vec<&'static str>> {
    let lines = report.items.iter().filter_map(|item| match item {
        diff::Item::ShippedOnOneSide {
            why:
                diff::OneSided::ParentOnlyUnread {
                    side: diff::Which::A,
                    api: of_api,
                    of,
                    parent,
                    collections,
                },
            ..
        } if *of_api == api.name => Some(((*of, parent.clone()), collections.clone())),
        _ => None,
    });
    lines.collect()
}

/// The objects of `api` that only the tenant holds and that the report
/// left alone for the id of an unread object they hold, with the
/// collection that was not read in whole.
fn left_unread(
    api: &TenantApi,
    report: &diff::Report,
) -> BTreeMap<(&'static str, String), &'static str> {
    let lines = report.items.iter().filter_map(|item| match item {
        diff::Item::ShippedOnOneSide {
            why:
                diff::OneSided::OnlyNamesUnread {
                    side: diff::Which::A,
                    collection,
                    api: of_api,
                    of,
                    key,
                },
            ..
        } if *of_api == api.name => Some(((*of, key.clone()), *collection)),
        _ => None,
    });
    lines.collect()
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
        compared,
        ref listings,
    } = *inputs;
    let tenant_folder_names = folder_names(api, live, pulled_tree, listings)?;
    // An object of the vendor's that only the tenant changed goes back to
    // what the vendor ships.
    let resets = resets_of(api, report);
    let pushed = pushed_down(api, report, listings)?;
    let resend = secrets_to_resend(api, report, listings, (live, snap), compared)?;
    out.notes.extend(resend.notes);
    let changes = changes_of(api, report, &resets, &pushed, &resend.updates, out);
    let (held, elsewhere) = holdings(api, listings, ids, out.plan)?;
    let cx = ApiCx {
        api,
        live,
        snap,
        ids,
        listings,
        same_tenant: snap.manifest().tsg_id == live.manifest().tsg_id,
        tenant_folder_names,
        pushed: &pushed,
        held,
        locked: find_locked(api, listings)?,
        member_locked: find_member_locked(api, snap, listings)?,
        said_unread: said_unread(api, report),
        left_unread: left_unread(api, report),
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
