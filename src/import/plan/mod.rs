//! The planner of folder and snippet config: `plan_with` runs passes of
//! `plan_pass` until a pass finds nothing more to hold back.

use crate::client::Collection;
use crate::diff::{self, Snapshot};
use crate::error::Result;
use crate::folders::Tree;
use crate::import::{plan_tenant, AtObject, ObjectAt, ObjectAtRef, Plan};
use crate::snapshot::IdMap;
use std::collections::{BTreeMap, BTreeSet};

mod checks;
mod containers;
mod finish;
mod items;
mod keyed;
mod notes;
mod order;
mod pass;
mod rewrite;
mod sequence;
mod state;

use checks::{check_deletes, planned_writes, rule_deletes, WriteCheck};
use containers::Containers;
use finish::{note_effects, note_left_entries};
use items::{classify, Classified, ItemPlan, ItemPlanner, ReportIndex};
use order::OrderCheck;
use pass::{Pass, PassInput, PassState, Scope};
use sequence::Graph;
use state::{Changes, Listings, Views};

// What the rest of `import` uses of the planner's parts.
pub(super) use state::Kind;

// What only the tests of `import` call from outside the planner.
#[cfg(test)]
pub(super) use containers::attachment_sets_built;
#[cfg(test)]
pub(super) use items::holder_indexes_built;
#[cfg(test)]
pub(super) use items::{body, is_stub};
#[cfg(test)]
pub(super) use notes::{provided_notes, snapshot_lacks};
#[cfg(test)]
pub(super) use order::longest_increasing;
#[cfg(test)]
pub(super) use sequence::{in_dependency_order, order_breaking_loops};
#[cfg(test)]
pub(super) use state::{last_sharing, Sharing};

/// The plan that turns the tenant read into `live` into what `snap` holds.
/// `ids` are the ids the tenant listed its objects with, and `tree` says
/// which tenant folder is below which. Fails when a delete would leave a
/// dangling reference, or when an object to update, delete, or move has no
/// usable id; the error lists every such case.
#[cfg(test)]
pub fn plan(live: &Snapshot, snap: &Snapshot, ids: &IdMap, tree: &Tree) -> Result<Plan> {
    plan_in(live, snap, ids, tree, None)
}

/// As `plan_for` without a selection of snippets.
#[cfg(test)]
pub fn plan_in(
    live: &Snapshot,
    snap: &Snapshot,
    ids: &IdMap,
    tree: &Tree,
    collections: Option<&[&'static Collection]>,
) -> Result<Plan> {
    plan_for(live, snap, ids, tree, collections, &[])
}

/// As `plan`, with operations only for `collections` when it is given
/// (`--collection`). The reference checks still read every collection the
/// tenant side holds. When `snippets` holds a name (`--snippet`), or the
/// snapshot holds snippets and no folder, operations are planned only for
/// those snippets and their definitions (`diff::compare_selected`); the
/// folders the tenant side holds serve the reference checks alone.
#[cfg(test)]
pub fn plan_for(
    live: &Snapshot,
    snap: &Snapshot,
    ids: &IdMap,
    tree: &Tree,
    collections: Option<&[&'static Collection]>,
    snippets: &[String],
) -> Result<Plan> {
    plan_with(
        live,
        snap,
        ids,
        tree,
        (collections, snippets),
        Inherited::Hold,
    )
}

/// What a converted import does with an object that a folder above or a
/// snippet of the tenant provides with other content in the same
/// collection (`Item::Provided`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inherited {
    /// Not created, with a note, and a write that names it is held back,
    /// because it would use the tenant's object (the default).
    Hold,
    /// Created, so it overrides the tenant's object in its folder
    /// (`--override-inherited`).
    Override,
    /// Not created, and a write that names it is planned and uses the
    /// tenant's object (`--use-inherited`). A name that the other
    /// collection of a pair holds is still held back.
    Use,
}

/// As `plan_for`, with what to do about an object a folder above or a
/// snippet of the tenant provides with other content (`Inherited`).
pub fn plan_with(
    live: &Snapshot,
    snap: &Snapshot,
    ids: &IdMap,
    tree: &Tree,
    (collections, snippets): (Option<&[&'static Collection]>, &[String]),
    inherited: Inherited,
) -> Result<Plan> {
    // A rule that changes its rulebase is deleted right before it is
    // created again. When that create may be refused, the pair is held
    // back and the plan is computed once more without it, so everything
    // else in the plan is as if the rule had not changed.
    // The same loop leaves out a write that names an object this plan
    // does not create because its port is taken, and what names that write
    // in turn. Each pass only adds to what is held back, so the loop ends.
    let mut held_back = HeldBack::default();
    loop {
        let scope = (collections, snippets, inherited);
        let (plan, risky) = plan_pass(live, snap, ids, tree, scope, &held_back)?;
        let before = held_back.len();
        held_back.extend(risky);
        if held_back.len() == before {
            let mut plan = plan;
            note_left_entries(&mut plan, snap);
            crate::import::note_replaced_secrets(&mut plan);
            note_effects(&mut plan);
            return Ok(plan);
        }
    }
}

/// A write that is not planned because it names an object this plan does
/// not create.
pub(super) struct Dependent {
    /// The reference field and the name it holds.
    field: &'static str,
    names: String,
    /// Why the named object is not created, as a note says it.
    cause: String,
    /// What the note of the write says about the named object.
    why: DependentWhy,
}

/// What is the matter with the object a held-back write names.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DependentWhy {
    /// This plan does not create it.
    NotCreated,
    /// It is not created because a folder above holds one of its name with
    /// other content or in the other collection of a pair that shares
    /// names: this write would use the tenant's object.
    Shadowed,
    /// The named certificate exists and lacks its private key, which the
    /// field needs: the note says that, and not that nothing creates it.
    Keyless,
}

/// What one pass of the planner found that the next pass must leave out.
#[derive(Default)]
pub(super) struct HeldBack {
    /// The rules whose change of rulebase is not planned, by the collection
    /// the rule would be created in, each with the reason as a note says
    /// it.
    rules: BTreeMap<ObjectAt, String>,
    /// The creates and updates that name an object this plan does not
    /// create because another object holds its value
    /// (`Collection::unique_in_line`), or that name such a write.
    dependents: BTreeMap<ObjectAt, Dependent>,
    /// The creates whose value an object holds that this plan deletes,
    /// where that delete cannot be sent right before the create, and those
    /// objects, which then stay.
    no_swap: BTreeSet<ObjectAt>,
    kept_holders: BTreeSet<ObjectAt>,
    /// The rules of a rulebase without a move request that are deleted and
    /// created again, because that is the only way to give them the place
    /// the snapshot has them in (a created rule lands below the other rules
    /// of its folder).
    recreate: BTreeSet<ObjectAt>,
    /// Of those, the ones whose create may be refused, which therefore
    /// stay as they are.
    no_recreate: BTreeSet<ObjectAt>,
}

impl HeldBack {
    fn len(&self) -> usize {
        self.rules.len()
            + self.dependents.len()
            + self.no_swap.len()
            + self.kept_holders.len()
            + self.recreate.len()
            + self.no_recreate.len()
    }

    /// True when the rule is deleted and created again by this pass.
    fn recreates(&self, rule: ObjectAtRef) -> bool {
        // A place in which one rule cannot be created again does not
        // reach the snapshot's order, so none of its rules is deleted.
        // The rules of a place are next to each other in the set, from
        // the empty name on.
        let first = ObjectAtRef::new(rule.container, rule.collection, "");
        let from = (
            std::ops::Bound::Included(first.key()),
            std::ops::Bound::Unbounded,
        );
        let next = self.no_recreate.range::<dyn AtObject + '_, _>(from).next();
        let place_left = next.is_some_and(|left| {
            left.container.as_ref() == rule.container && left.collection == rule.collection
        });
        self.recreate.contains(rule.key()) && !place_left
    }

    fn extend(&mut self, more: HeldBack) {
        self.rules.extend(more.rules);
        for (key, dependent) in more.dependents {
            self.dependents.entry(key).or_insert(dependent);
        }
        self.no_swap.extend(more.no_swap);
        self.kept_holders.extend(more.kept_holders);
        self.recreate.extend(more.recreate);
        self.no_recreate.extend(more.no_recreate);
    }
}

/// One pass of `plan_in`. It also gives the rulebase changes found to be
/// risky in this pass, which the next pass holds back.
fn plan_pass(
    live: &Snapshot,
    snap: &Snapshot,
    ids: &IdMap,
    tree: &Tree,
    (collections, snippets, inherited): (Option<&[&'static Collection]>, &[String], Inherited),
    held_back: &HeldBack,
) -> Result<(Plan, HeldBack)> {
    // The certificates that got a private key from a file in this run.
    let keys_from_files = snap
        .missing_secrets()
        .map(diff::MissingSecrets::keys_from_files)
        .unwrap_or_default();
    let inp = PassInput {
        live,
        snap,
        ids,
        tree,
        inherited,
        held_back,
        keys_from_files,
    };
    let mut st = PassState::default();
    let scope = Scope::of(snap, collections);
    let mut report =
        diff::compare_selected(live, snap, &[], snippets, &scope.in_scope, scope.whole)?;
    let content_info = rewrite::rewrite(&mut report, &inp, &mut st)?;
    // Tenant-level objects are in no folder. They are planned first,
    // because a folder or a snippet that this plan creates can then hold
    // the objects the snapshot has in it.
    let mut tenant_notes: Vec<String> = Vec::new();
    let mut tenant_problems: Vec<String> = Vec::new();
    let mut tenant = plan_tenant(
        &report,
        (live, inp.tree),
        snap,
        inp.ids,
        diff::compares_tenant_level(live, snap, snippets, scope.whole),
        &mut tenant_notes,
        &mut tenant_problems,
    )?;
    for note in std::mem::take(&mut tenant.by_hand) {
        st.quiet.insert(note, crate::import::Quiet::ByHand);
    }
    for note in std::mem::take(&mut tenant.held) {
        st.quiet.insert(note, crate::import::Quiet::HeldBack);
    }
    let cx = Containers::build(&inp, scope.converted, &tenant)?;
    let pass = Pass {
        inp: &inp,
        scope: &scope,
        cx: &cx,
    };
    let tree = &cx.tree;
    let Classified {
        one_sided,
        reordered,
        unplanned,
        notes,
        quiet,
    } = classify(&report, pass);
    st.quiet.extend(quiet);
    st.notes.extend(notes);
    let index = ReportIndex::of(&report);
    let (items, unplanned) =
        ItemPlanner::new(pass, &index, &one_sided, unplanned).plan_items(&report, &mut st)?;
    let ItemPlan { planned, pending } = items;
    notes::copies_and_counts(unplanned, snap, &mut st);

    notes::unread_for_deletes(live, tree, &pending, &mut st.notes);

    // The tenant's listings now, and as they will be once the plan ran. A
    // place the tenant did not list is in neither map.
    let changes = Changes::of(&pending);
    let listings = Listings::build(&inp, &scope, &cx, &changes, &mut st)?;
    let views = Views::of(&listings);
    let after = views.after;

    notes::stub_rules(live, &pending, after, &cx, &mut st.notes)?;

    let rule_deletes = rule_deletes(&pending);
    let writes = planned_writes(&pending);
    let check = WriteCheck {
        pass,
        views: &views,
        rule_deletes: &rule_deletes,
        writes: &writes,
    };
    let snapshot_names = check.check_writes(&report, &pending, &mut st)?;
    check.held_back_chain(&pending, &snapshot_names, &mut st)?;
    check_deletes(pass, &views, &pending, &changes, &mut st);

    let ordering = OrderCheck {
        pass,
        views: &views,
        changes: &changes,
        planned: &planned,
        reordered: reordered.into_iter().collect(),
    };
    let order = ordering.plan_moves(&mut st)?;
    ordering.check_order(&order, &mut st)?;
    let moves = order.moves;

    let mut graph = Graph::build(&cx, &views, &pending);
    let sequence = graph.break_loops(&mut st);
    // Tenant-level objects are in no folder. Their writes come first and
    // their deletes last, so that a folder object that names one finds it.
    st.notes.append(&mut tenant_notes);
    st.problems.append(&mut tenant_problems);
    let pairs = graph.pair_deletes(pass, &mut st);
    let emitted = graph.emit(sequence, &pairs, moves, snap, &mut st);
    let parts = finish::Parts {
        report,
        tenant,
        emitted,
        content_info,
    };
    finish::finish(&inp, &scope, parts, st)
}

#[cfg(test)]
mod revrf;

#[cfg(test)]
mod rev5c;

#[cfg(test)]
mod revkeys {
    use super::HeldBack;
    use crate::import::{ContainerKey, ContainerRef, ObjectAt, ObjectAtRef};

    /// `HeldBack::recreates` as it was over the tuples of folder,
    /// collection, and name.
    fn recreates_by_scan(held: &HeldBack, folder: &str, collection: &str, name: &str) -> bool {
        let is = |o: &ObjectAt| {
            o.container.as_str() == folder && o.collection == collection && o.name == name
        };
        let place_left = held
            .no_recreate
            .iter()
            .any(|o| o.container.as_str() == folder && o.collection == collection);
        held.recreate.iter().any(is) && !place_left
    }

    #[test]
    fn revkeys_a_rule_is_created_again_as_the_scan_of_the_tuples_said() {
        let folders = ["All", "Al", "All ", "\u{0}snippet\u{0}All", "\u{e9}", ""];
        let collections = ["nat-rules", "nat-rules-post", "pbf-rules"];
        let names = ["", "r", "r2", "R", "\u{65e5}"];
        let mut all = Vec::new();
        for folder in folders {
            for collection in collections {
                for name in names {
                    all.push(ObjectAt::new(
                        ContainerKey::folder(folder),
                        collection,
                        name,
                    ));
                }
            }
        }
        // Several fillings: every third rule is created again, and of the
        // places of every seventh one a rule cannot be.
        for (step, left) in [(1, usize::MAX), (2, 7), (3, 11), (5, 13)] {
            let mut held = HeldBack::default();
            held.recreate.extend(all.iter().step_by(step).cloned());
            if left != usize::MAX {
                held.no_recreate
                    .extend(all.iter().skip(1).step_by(left).cloned());
            }
            let mut yes = 0;
            for folder in folders {
                for collection in collections {
                    for name in names {
                        let (f, c, n) =
                            (folder.to_string(), collection.to_string(), name.to_string());
                        let asked = ObjectAtRef::new(ContainerRef::of(&f), &c, &n);
                        let wanted = recreates_by_scan(&held, folder, collection, name);
                        assert_eq!(held.recreates(asked), wanted, "{asked:?}");
                        yes += usize::from(wanted);
                    }
                }
            }
            assert!(yes > 0);
            // A rule of the twin rulebase, or of a longer name, is no hit.
            let miss = ObjectAtRef::new(ContainerRef::of("All"), "nat-rules-pos", "r");
            assert!(!held.recreates(miss));
            let miss = ObjectAtRef::new(ContainerRef::of("All"), "nat-rules", "r3");
            assert!(!held.recreates(miss));
        }
    }
}
