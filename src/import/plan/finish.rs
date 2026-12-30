//! The end of a pass: the plan fails on its problems, and a rule that is
//! deleted for its place without its create is left alone next time.

use super::pass::{PassInput, PassState, Scope};
use super::sequence::Emitted;
use super::HeldBack;
use crate::client;
use crate::diff::{self, Snapshot};
use crate::error::{bail, Result};
use crate::import::{at_of, listing_of, target_label, ObjectAt, ObjectAtRef, Op, Plan, TenantPlan};
use crate::json::Value;
use crate::text::printable;
use std::collections::BTreeMap;

/// What the phases of a pass hand over to make its plan from.
pub(super) struct Parts {
    /// The comparison the pass planned from.
    pub(super) report: diff::Report,
    /// The tenant-level plan.
    pub(super) tenant: TenantPlan,
    /// The folder and snippet operations in the order they are sent.
    pub(super) emitted: Emitted,
    /// The lines about the content of rules that are created again.
    pub(super) content_info: Vec<String>,
}

/// Puts the operations of a pass together and makes its plan: the writes
/// of the tenant-level plan first and its deletes last, so that a folder
/// object that names a tenant-level one finds it. Fails on the problems of
/// the pass. Next to the plan it gives what the next pass must leave out.
pub(super) fn finish(
    inp: &PassInput,
    scope: &Scope,
    parts: Parts,
    mut st: PassState,
) -> Result<(Plan, HeldBack)> {
    let (live, snap, held_back) = (inp.live, inp.snap, inp.held_back);
    let Parts {
        report,
        tenant,
        emitted,
        mut content_info,
    } = parts;
    let Emitted {
        ops: emitted,
        mut order_info,
    } = emitted;
    let mut ops: Vec<Op> = Vec::new();
    ops.extend(tenant.writes);
    ops.extend(emitted);
    ops.extend(tenant.deletes);
    ops.extend(tenant.late);

    fail_on_problems(&mut st)?;
    lone_recreate_deletes(&ops, held_back, &mut st);
    lone_swap_deletes(&ops, snap, scope, &mut st)?;
    let plan = Plan {
        source: (snap.shown().to_string(), report.b.1.clone()),
        target: (live.shown().to_string(), report.a.1.clone()),
        ops,
        notes: st.notes,
        warnings: report.warnings,
        tenant_ids: tenant.ids,
        sent: Default::default(),
        info: {
            let mut info = tenant.info;
            info.append(&mut order_info);
            info.append(&mut content_info);
            info.extend(rules_left_info(&st.rules_left));
            info
        },
        quiet: st.quiet,
    };
    Ok((plan, st.risky))
}

/// Fails with every problem of the pass. A failed plan prints no notes, so
/// a problem that an object left in place causes says why it was left.
fn fail_on_problems(st: &mut PassState) -> Result<()> {
    for problem in st.problems.iter_mut() {
        for (label, why) in &st.left_in_place {
            if problem.contains(&format!("{label} (")) {
                problem.push_str(&format!(
                    ". {label} {why}: delete {label} in the tenant by hand and run the import \
                     again"
                ));
            }
        }
        for (label, why) in &st.not_updated {
            if problem.contains(&format!("{label} (")) {
                problem.push_str(&format!(
                    ". {label} stays as the tenant has it, because the update of it is not \
                     planned: {why}. Settle that first and run the import again"
                ));
            }
        }
    }
    if !st.problems.is_empty() {
        st.problems.sort();
        st.problems.dedup();
        bail!(
            "the import cannot be planned ({} problem(s)):\n  - {}",
            st.problems.len(),
            st.problems.join("\n  - ")
        );
    }
    Ok(())
}

/// The last word on that rule: in the operations as they will be sent,
/// the delete of a rule for its place is followed at once by its
/// create. Anything else leaves the place alone in the next pass.
fn lone_recreate_deletes(ops: &[Op], held_back: &HeldBack, st: &mut PassState) {
    for (i, op) in ops.iter().enumerate() {
        let Op::Delete { at, .. } = op else { continue };
        if at.tenant.is_some() || !held_back.recreates(ObjectAtRef::of(at)) {
            continue;
        }
        let paired = matches!(ops.get(i + 1), Some(Op::Create { at: new, .. }) if new == at);
        if !paired {
            st.risky.no_recreate.insert(ObjectAt::of(at));
        }
    }
}

/// The same for a rule that changes its rulebase: the tenant's rule is
/// deleted only right before the create of the snapshot's rule in the
/// other rulebase. Whatever keeps that create out of the plan (a rule
/// without content, a body no request can carry, a rulebase this import
/// leaves out) keeps the delete out of the next pass, so the tenant never
/// loses the rule.
fn lone_swap_deletes(ops: &[Op], snap: &Snapshot, scope: &Scope, st: &mut PassState) -> Result<()> {
    for (i, op) in ops.iter().enumerate() {
        let Op::Delete { at, .. } = op else { continue };
        if at.tenant.is_some() || at.container().is_snippet() {
            continue;
        }
        let Some(twin) =
            client::collection_named(at.collection).and_then(|(_, c)| c.other_rulebase())
        else {
            continue;
        };
        let moved = listing_of(snap, &at.folder, twin.name)?
            .unwrap_or_default()
            .iter()
            .any(|v| {
                v.get("name").and_then(Value::as_str) == Some(&at.name)
                    // A copy of a snippet's rule names its snippet.
                    && v.get("snippet").and_then(Value::as_str).is_none()
                    // A rule without a `folder` is the listed folder's own.
                    && v.get("folder").and_then(Value::as_str).unwrap_or(&at.folder) == at.folder
            });
        let paired = matches!(
            ops.get(i + 1),
            Some(Op::Create { at: new, .. })
                if new.folder == at.folder && new.collection == twin.name && new.name == at.name
        );
        if moved && !paired {
            st.risky
                .rules
                .entry(ObjectAtRef::of(at).to_owned(twin.name))
                .or_insert_with(|| {
                    if scope.in_scope.iter().any(|c| c.name == twin.name) {
                        "the snapshot's rule cannot be created as it is (it holds no content, \
                         or something a write request cannot carry), so the tenant would be \
                         without the rule"
                            .to_string()
                    } else {
                        format!(
                            "this import leaves {} out (--collection), so the rule would not \
                             be created there and the tenant would be without the rule (name \
                             both rulebases)",
                            twin.name
                        )
                    }
                });
        }
    }
    Ok(())
}

/// The `note:` line that counts and names the rules a plan leaves out
/// because they name an object it does not write, when there is one.
fn rules_left_info(rules_left: &[String]) -> Option<String> {
    if !rules_left.is_empty() {
        let more = rules_left.len().saturating_sub(3);
        let mut names = rules_left[..rules_left.len().min(3)].join(", ");
        if more > 0 {
            names.push_str(&format!(", and {more} more"));
        }
        return Some(format!(
            "{} rule(s) are left out because they name an object this plan does not \
             write ({names}); the other rules of their rulebases are created without \
             them, so check the rulebase before you push",
            rules_left.len()
        ));
    }
    None
}

/// Says what a request does beyond what its line shows: an update that is a
/// delete and a create, and a delete that takes capacity along.
pub(super) fn note_effects(plan: &mut Plan) {
    let mut told = Vec::new();
    for op in &plan.ops {
        let c = match (at_of(op), op) {
            (at, Op::Update { .. } | Op::Delete { .. }) if at.tenant.is_none() => {
                client::collection_named(at.collection).map(|(_, c)| c)
            }
            _ => None,
        };
        let label = target_label(at_of(op));
        match (c, op) {
            (Some(c), Op::Update { .. }) if c.write.recreated => told.push(format!(
                "the API has no update for {label}, so the settings are deleted and created \
                 again; the tenant is without them in between"
            )),
            (Some(c), Op::Delete { .. }) if c.write.takes_capacity => told.push(format!(
                "the delete of {label} takes the capacity of that region away from the remote \
                 networks in it"
            )),
            _ => {}
        }
    }
    plan.info.extend(told);
}

/// Says which created objects lose entries the API lists and does not
/// take back (`Collection::sent_entries`: the app settings of an agent
/// profile). The body of the create holds none of them, so nothing else
/// in a plan shows that the server sets its defaults there.
pub(super) fn note_left_entries(plan: &mut Plan, snap: &Snapshot) {
    let mut by_collection: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    for op in &plan.ops {
        let Op::Create { at, .. } = op else { continue };
        if at.tenant.is_some() {
            continue;
        }
        let Some((_, c)) = client::collection_named(at.collection) else {
            continue;
        };
        let Some(client::SentEntries { path, names, .. }) = c.write.sent_entries else {
            continue;
        };
        let held = listing_of(snap, &at.folder, at.collection)
            .ok()
            .flatten()
            .and_then(|items| {
                items
                    .iter()
                    .find(|v| v.get("name").and_then(Value::as_str) == Some(at.name.as_str()))
                    .cloned()
            });
        let mut entries = held.as_ref();
        for part in path.split('.') {
            entries = entries.and_then(|v| v.get(part));
        }
        let loses = entries.and_then(Value::as_array).is_some_and(|list| {
            list.iter().any(|e| {
                !e.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|n| names.contains(&n))
            })
        });
        if loses {
            by_collection
                .entry(c.name)
                .or_default()
                .push(printable(&at.name));
        }
    }
    for (name, objects) in by_collection {
        let Some((_, c)) = client::collection_named(name) else {
            continue;
        };
        let Some(client::SentEntries {
            names, noun: what, ..
        }) = c.write.sent_entries
        else {
            continue;
        };
        plan.info.push(format!(
            "note: {} object(s) of {name} are created without the {what} the API lists and does \
             not take back (it takes {} alone); the server sets its defaults for the others, so \
             check them in the tenant ({})",
            objects.len(),
            names.join(", "),
            objects
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
}
