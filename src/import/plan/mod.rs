//! The planner of folder and snippet config: `plan_with` runs passes of
//! `plan_pass` until a pass finds nothing more to hold back.

use super::*;

mod checks;
mod containers;
mod finish;
mod items;
mod notes;
mod order;
mod pass;
mod report;
mod sequence;
mod state;

use checks::*;
use containers::*;
use items::*;
use order::*;
use pass::*;
use sequence::*;
use state::*;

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
    /// The named object is not created because a folder above holds one of
    /// its name with other content or in the other collection of a pair
    /// that shares names: this write would use the tenant's object.
    shadowed: bool,
    /// The named certificate exists and lacks its private key, which the
    /// field needs: the note says that, and not that nothing creates it.
    keyless: bool,
}

/// What one pass of the planner found that the next pass must leave out.
#[derive(Default)]
pub(super) struct HeldBack {
    /// The rules whose change of rulebase is not planned, by the collection
    /// the rule would be created in, each with the reason as a note says
    /// it.
    rules: BTreeMap<Held, String>,
    /// The creates and updates that name an object this plan does not
    /// create because another object holds its value
    /// (`Collection::unique_in_line`), or that name such a write.
    dependents: BTreeMap<Held, Dependent>,
    /// The creates whose value an object holds that this plan deletes,
    /// where that delete cannot be sent right before the create, and those
    /// objects, which then stay.
    no_swap: BTreeSet<Held>,
    kept_holders: BTreeSet<Held>,
    /// The rules of a rulebase without a move request that are deleted and
    /// created again, because that is the only way to give them the place
    /// the snapshot has them in (a created rule lands below the other rules
    /// of its folder).
    recreate: BTreeSet<Held>,
    /// Of those, the ones whose create may be refused, which therefore
    /// stay as they are.
    no_recreate: BTreeSet<Held>,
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
    fn recreates(&self, folder: &str, collection: &str, name: &str) -> bool {
        let found = |set: &BTreeSet<Held>| {
            set.iter()
                .any(|(f, c, n)| f == folder && *c == collection && n == name)
        };
        // A place in which one rule cannot be created again does not
        // reach the snapshot's order, so none of its rules is deleted.
        let place_left = self
            .no_recreate
            .iter()
            .any(|(f, c, _)| f == folder && *c == collection);
        found(&self.recreate) && !place_left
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
    // A rule that is deleted and created again for its place (an earlier
    // pass found that the order cannot be reached otherwise) is a delete
    // of the tenant's rule and a create of the snapshot's, whether or not
    // its content differs.
    // The rules that are created again with other content than the
    // tenant's rule has, each with the difference: a create shows no
    // body in the short plan, and no plan shows what the tenant's rule
    // loses.
    let mut content_info = report::split_recreated(&mut report, &inp)?;
    // An object a folder above provides with other content overrides that
    // object when it is created; only `--override-inherited` asks for that.
    // A rule the tenant holds with the same text that names an object the
    // tenant holds with other content is provided only when the tenant's
    // objects are accepted; otherwise it is a rule to plan like any other.
    let rules_below = report::apply_inherited(&mut report, inp.inherited);
    let provided_notes = provided_notes(&report, snap.shown(), inherited);
    // A converted snapshot only creates: an object the tenant already holds
    // with other content is not updated, because a whole-object PUT would
    // drop every field the converted config does not have. It gets one note
    // at the folder that defines it (a copy a lower folder lists gets none),
    // and with no update planned, a rule of the tenant is not moved either.
    let left_as_is = report::drop_converted_updates(&mut report, snap);
    st.notes = left_as_is;
    st.notes.extend(rules_below);
    for (note, same) in provided_notes {
        if same {
            st.quiet.insert(note.clone(), Quiet::AlreadyThere);
        }
        st.notes.push(note);
    }
    report::refuse_nul_folders(live, snap)?;
    // Tenant-level objects are in no folder. They are planned first,
    // because a folder or a snippet that this plan creates can then hold
    // the objects the snapshot has in it.
    let mut tenant_notes: Vec<String> = Vec::new();
    let mut tenant_problems: Vec<String> = Vec::new();
    let tenant = plan_tenant(
        &report,
        (live, inp.tree),
        snap,
        inp.ids,
        &mut tenant_notes,
        &mut tenant_problems,
    )?;
    let cx = Containers::build(&inp, scope.converted, &tenant)?;
    let pass = Pass {
        inp: &inp,
        scope: &scope,
        cx: &cx,
    };
    let tree = &cx.tree;
    let mut found = Found::default();
    report::classify(&report, pass, &mut found, &mut st);
    let indexes = Indexes::of(&report);
    ItemPlanner::new(pass, &indexes).plan_items(&report, &mut found, &mut st)?;
    let Found {
        planned,
        pending,
        unordered,
        reordered,
        seen,
        ..
    } = found;
    notes::copies_and_counts(seen, snap, &mut st);

    notes::unread_for_deletes(live, tree, &pending, &mut st.notes);

    // The tenant's listings now, and as they will be once the plan ran. A
    // place the tenant did not list is in neither map.
    let changes = Changes::of(&pending);
    let listings = Listings::build(&inp, &scope, &cx, &changes, &mut st)?;
    let views = Views::of(&listings);
    let after = views.after;

    notes::stub_rules(live, &pending, after, &cx, &mut st.notes)?;

    let rule_deletes = rule_deletes(&pending);
    let check = WriteCheck {
        pass,
        views: &views,
        rule_deletes: &rule_deletes,
    };
    let snapshot_names = check_writes(&check, &report, &pending, &mut st)?;
    held_back_chain(&check, &pending, &snapshot_names, &mut st)?;
    check_deletes(pass, &views, &pending, &changes, &mut st);

    let ordering = OrderCheck {
        pass,
        views: &views,
        changes: &changes,
        planned: &planned,
        unordered: &unordered,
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
    let mut ops: Vec<Op> = Vec::new();
    ops.extend(tenant.writes);
    let mut order_info = graph.emit(sequence, &pairs, moves, snap, &mut ops, &mut st);
    ops.extend(tenant.deletes);
    ops.extend(tenant.late);

    finish::fail_on_problems(&mut st)?;
    finish::lone_recreate_deletes(&ops, held_back, &mut st);
    let plan = Plan {
        source: (snap.shown().to_string(), report.b.1.clone()),
        target: (live.shown().to_string(), report.a.1.clone()),
        ops,
        notes: st.notes,
        warnings: report.warnings,
        tenant_ids: tenant.ids,
        info: {
            let mut info = tenant.info;
            info.append(&mut order_info);
            info.append(&mut content_info);
            if !st.rules_left.is_empty() {
                let more = st.rules_left.len().saturating_sub(3);
                let mut names = st.rules_left[..st.rules_left.len().min(3)].join(", ");
                if more > 0 {
                    names.push_str(&format!(", and {more} more"));
                }
                info.push(format!(
                    "{} rule(s) are left out because they name an object this plan does not \
                     write ({names}); the other rules of their rulebases are created without \
                     them, so check the rulebase before you push",
                    st.rules_left.len()
                ));
            }
            info
        },
        quiet: st.quiet,
    };
    Ok((plan, st.risky))
}
