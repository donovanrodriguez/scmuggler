//! The order of the operations of a pass: what each write and delete
//! waits for, the loops that are broken, the deletes that are sent right
//! before a create, and the operations as they are sent.

use super::containers::Containers;
use super::pass::{Pass, PassState};
use super::state::{has_listing, named, HolderSwap, Kind, Pending, Views};
use crate::client::{Address, Reference};
use crate::diff::Snapshot;
use crate::import::{
    at_of, collection_named, home_of, references, shown_left_out, target_label, without_entries,
    ContainerRef, LeftOut, ObjectAt, ObjectAtRef, Op, Place,
};
use crate::json::Value;
use crate::snapshot::ObjectKey;
use std::collections::{BTreeMap, BTreeSet};

/// The references behind each dependency, by the pair of indexes.
type Why = BTreeMap<(usize, usize), Vec<(&'static Reference, String)>>;

/// The writes and the deletes of a pass with what each waits for. A write
/// waits for the creates it names, and a delete for the deletes that name
/// it.
pub(super) struct Graph<'p> {
    /// The creates and updates, by rank.
    writes: Vec<&'p Pending>,
    /// The deletes, by rank in reverse.
    deletes: Vec<&'p Pending>,
    write_deps: Vec<BTreeSet<usize>>,
    delete_deps: Vec<BTreeSet<usize>>,
    /// The dependencies that come from a reference two objects cannot both
    /// satisfy in a loop. A peer reference (`Reference::peer`) is not one.
    write_hard: BTreeSet<(usize, usize)>,
    delete_hard: BTreeSet<(usize, usize)>,
    /// The references behind each dependency.
    write_why: Why,
    delete_why: Why,
    /// The dependencies that come from the order of creates and never go.
    write_fixed: BTreeSet<(usize, usize)>,
}

/// The order of the writes and of the deletes after the loops were broken.
pub(super) struct Sequence {
    write_order: Vec<usize>,
    /// The entries each reduced create leaves out, and the creates its
    /// completing update waits for.
    reduced_creates: BTreeMap<usize, BTreeSet<(&'static str, String)>>,
    completes_after: BTreeMap<usize, BTreeSet<usize>>,
    delete_order: Vec<usize>,
    /// The entries an update takes out before a delete, and the deletes
    /// that no longer wait for it.
    reduced_deletes: BTreeMap<usize, BTreeSet<(&'static str, String)>>,
    deletes_freed: BTreeMap<usize, BTreeSet<usize>>,
}

/// The deletes that are sent right before a create.
pub(super) struct Pairs<'p> {
    /// The delete that goes right before the create of a rule, by the
    /// collection, folder, and name of that create.
    delete_of: BTreeMap<ObjectAtRef<'p>, usize>,
    /// The delete of the holder of a value, by the create that needs it.
    holder_delete: BTreeMap<usize, usize>,
    /// The creates whose holder cannot be deleted first, and those holders.
    not_swapped: BTreeSet<usize>,
    kept_holders: BTreeSet<usize>,
}

/// What the operations of one kind wait for.
struct Waits {
    /// For each operation, the operations it waits for (a write) or that
    /// wait for it (a delete).
    deps: Vec<BTreeSet<usize>>,
    hard: BTreeSet<(usize, usize)>,
    why: Why,
}

impl Waits {
    fn none(len: usize) -> Waits {
        Waits {
            deps: vec![BTreeSet::new(); len],
            hard: BTreeSet::new(),
            why: BTreeMap::new(),
        }
    }
}

/// A write waits for the creates it names. A member names the object of
/// that name which the referrer's own folder lists, so the same names
/// in two folders that do not see each other give no dependency.
fn writes_wait_for_creates(cx: &Containers, views: &Views, writes: &[&Pending]) -> Waits {
    let after_names = &views.after_names;
    let mut waits = Waits::none(writes.len());
    let creates_at = index_of(writes, Some(Kind::Create));
    for (i, write) in writes.iter().enumerate() {
        let at = at_of(&write.op);
        for (reference, name) in references(at.collection, &write.value) {
            let mut needed: Vec<usize> = Vec::new();
            for t in reference.to {
                if has_listing(after_names, at.container(), t) {
                    for key in named(after_names, at.container(), t, name) {
                        needed.extend(creates_at.get(&(*t, *key)).filter(|&&j| j != i));
                    }
                } else {
                    needed.extend(unlisted(
                        cx,
                        writes,
                        Kind::Create,
                        (t, name),
                        at.container(),
                        i,
                    ));
                }
            }
            for j in needed {
                waits.deps[i].insert(j);
                let why = waits.why.entry((i, j)).or_default();
                why.push((reference, name.to_string()));
                if !reference.peer {
                    waits.hard.insert((i, j));
                }
            }
        }
    }
    waits
}

/// In a rulebase without a move request a rule gets its place when it
/// is created, so each create there also waits for the create before it
/// in the snapshot's order (`writes` is sorted by rank, which holds that
/// order). A create that waits for an object it names then holds back
/// the rules after it too. The result is the dependencies this adds,
/// which never go.
fn creates_wait_in_order(
    cx: &Containers,
    writes: &[&Pending],
    waits: &mut Waits,
) -> BTreeSet<(usize, usize)> {
    let mut fixed = BTreeSet::new();
    let mut last_create: BTreeMap<(&'static str, &str), usize> = BTreeMap::new();
    for (i, write) in writes.iter().enumerate() {
        let at = at_of(&write.op);
        let c = collection_named(at.collection).1;
        let in_order = c.keeps_creation_order() || (c.is_ordered() && cx.is_fresh(at.container()));
        if write.kind != Kind::Create || !in_order || at.tenant.is_some() {
            continue;
        }
        if let Some(before) = last_create.insert((at.collection, at.folder.as_str()), i) {
            waits.deps[i].insert(before);
            waits.hard.insert((i, before));
            fixed.insert((i, before));
        }
    }
    fixed
}

/// A delete waits for the deletes that name it.
fn deletes_wait_for_referrers(cx: &Containers, views: &Views, deletes: &[&Pending]) -> Waits {
    let before_names = &views.before_names;
    let mut waits = Waits::none(deletes.len());
    let deletes_at = index_of(deletes, None);
    for (j, delete) in deletes.iter().enumerate() {
        let at = at_of(&delete.op);
        for (reference, name) in references(at.collection, &delete.value) {
            let mut waiting: Vec<usize> = Vec::new();
            for t in reference.to {
                if has_listing(before_names, at.container(), t) {
                    for key in named(before_names, at.container(), t, name) {
                        waiting.extend(deletes_at.get(&(*t, *key)).filter(|&&i| i != j));
                    }
                } else {
                    waiting.extend(unlisted(
                        cx,
                        deletes,
                        Kind::Delete,
                        (t, name),
                        at.container(),
                        j,
                    ));
                }
            }
            for i in waiting {
                waits.deps[i].insert(j);
                let why = waits.why.entry((i, j)).or_default();
                why.push((reference, name.to_string()));
                if !reference.peer {
                    waits.hard.insert((i, j));
                }
            }
        }
    }
    waits
}

impl<'p> Graph<'p> {
    /// Sorts the pending operations and finds what each waits for.
    pub(super) fn build(cx: &Containers, views: &Views, pending: &'p [Pending]) -> Graph<'p> {
        let (mut writes, mut deletes): (Vec<&Pending>, Vec<&Pending>) =
            pending.iter().partition(|p| p.kind != Kind::Delete);
        writes.sort_by(|a, b| a.rank.cmp(&b.rank));
        deletes.sort_by(|a, b| b.rank.cmp(&a.rank));
        let mut for_writes = writes_wait_for_creates(cx, views, &writes);
        let write_fixed = creates_wait_in_order(cx, &writes, &mut for_writes);
        let for_deletes = deletes_wait_for_referrers(cx, views, &deletes);
        Graph {
            writes,
            deletes,
            write_deps: for_writes.deps,
            delete_deps: for_deletes.deps,
            write_hard: for_writes.hard,
            delete_hard: for_deletes.hard,
            write_why: for_writes.why,
            delete_why: for_deletes.why,
            write_fixed,
        }
    }

    /// A loop is broken where one of its objects can be written without the
    /// entries that name the next one (`Reference::deferrable`). A create is
    /// then sent without them and completed by an update after the creates
    /// it names; a delete is preceded by an update that takes them out.
    /// Returns the order of the writes and of the deletes, and adds a note
    /// or a problem for each loop that is left.
    pub(super) fn break_loops(&mut self, st: &mut PassState) -> Sequence {
        let Graph {
            writes,
            deletes,
            write_deps,
            delete_deps,
            write_hard,
            delete_hard,
            write_why,
            delete_why,
            write_fixed,
        } = self;
        let by_request = |p: &Pending| {
            let at = at_of(&p.op);
            let c = collection_named(at.collection).1;
            at.tenant.is_none()
                && match c.write.address {
                    Address::Id => true,
                    Address::Name => !at.container().is_snippet(),
                    Address::Whole | Address::Folder => false,
                }
        };
        let (write_order, write_loops, reduced_creates, completes_after) = order_breaking_loops(
            write_deps,
            write_why,
            write_fixed,
            |(waits, _)| waits,
            |i| writes[i].kind == Kind::Create && by_request(writes[i]),
        );
        let (delete_order, delete_loops, reduced_deletes, deletes_freed) = order_breaking_loops(
            delete_deps,
            delete_why,
            &BTreeSet::new(),
            |(_, named_by)| named_by,
            |j| deletes[j].sent.is_some() && by_request(deletes[j]),
        );
        for (verb, group, loops, hard) in [
            ("creates", &writes, write_loops, &write_hard),
            ("deletes", &deletes, delete_loops, &delete_hard),
        ] {
            for members in loops {
                let label = |i: usize| target_label(at_of(&group[i].op));
                let waits = |k: usize| (members[k], members[(k + 1) % members.len()]);
                // Two objects may name each other through a peer reference (a
                // service connection and its backup). No order satisfies both,
                // so such a loop is noted and the plan stands.
                if (0..members.len()).any(|k| hard.contains(&waits(k))) {
                    st.problems.push(format!(
                        "cannot order the {verb}: {} is part of a loop of objects that refer to \
                         each other",
                        label(members[0])
                    ));
                    continue;
                }
                let c = collection_named(at_of(&group[members[0]].op).collection).1;
                let fields: Vec<String> = c
                    .refs
                    .iter()
                    .filter(|r| r.peer)
                    .map(|r| format!("`{}`", r.field))
                    .collect();
                let others: Vec<String> = members[1..].iter().map(|&i| label(i)).collect();
                st.notes.push(format!(
                    "{}: it and {} name each other ({}), so no order of the {verb} satisfies every \
                     reference; they stay in the plan in the usual order, and the tenant may refuse \
                     one",
                    label(members[0]),
                    others.join(", "),
                    fields.join(", ")
                ));
            }
        }
        Sequence {
            write_order,
            reduced_creates,
            completes_after,
            delete_order,
            reduced_deletes,
            deletes_freed,
        }
    }

    /// Finds the deletes that go right before a create: of a rule that
    /// changes its rulebase or is created again for its place, and of the
    /// holder of a value a create needs.
    pub(super) fn pair_deletes(&self, pass: Pass, st: &mut PassState) -> Pairs<'p> {
        let (held_back, cx) = (pass.inp.held_back, pass.cx);
        let (writes, deletes, delete_deps) = (&self.writes, &self.deletes, &self.delete_deps);
        // A rule name is unique over both rulebases of a folder: the create of
        // a rule in one is refused while the other still holds a rule of that
        // name (seen live, HTTP 400 `is already in use`). A rule that changes
        // its rulebase is therefore deleted right before it is created, so no
        // other write can fail between the two. Nothing names a rule, so that
        // delete waits for nothing.
        // A rule is deleted for its place only together with its create. When
        // anything kept that create out of this pass (it names an object the
        // plan does not write, its rulebase is not known, a body no request
        // carries), the rule stays: the next pass leaves its place alone.
        for delete in deletes.iter() {
            let at = at_of(&delete.op);
            if !held_back.recreates(ObjectAtRef::of(at)) {
                continue;
            }
            let created = writes.iter().any(|w| {
                let new = at_of(&w.op);
                w.kind == Kind::Create
                    && new.collection == at.collection
                    && new.folder == at.folder
                    && new.name == at.name
            });
            if !created {
                st.risky.no_recreate.insert(ObjectAt::of(at));
            }
        }
        let mut delete_of: BTreeMap<ObjectAtRef, usize> = BTreeMap::new();
        for (i, delete) in deletes.iter().enumerate() {
            let at = at_of(&delete.op);
            let twin = collection_named(at.collection).1.other_rulebase();
            if let Some(twin) = twin.filter(|_| !at.container().is_snippet()) {
                delete_of.insert(ObjectAtRef::new(at.container(), twin.name, &at.name), i);
            }
            // A rule that is created again for its place is deleted right
            // before that create.
            if held_back.recreates(ObjectAtRef::of(at)) {
                delete_of.insert(ObjectAtRef::of(at), i);
            }
        }
        // A create whose value an object holds that this plan deletes: that
        // delete goes right before the create when it waits for no other
        // delete. Otherwise neither is planned.
        let mut holder_delete: BTreeMap<usize, usize> = BTreeMap::new();
        let mut not_swapped: BTreeSet<usize> = BTreeSet::new();
        let mut kept_holders: BTreeSet<usize> = BTreeSet::new();
        for (i, write) in writes.iter().enumerate() {
            let Some(HolderSwap {
                home,
                held_as,
                note,
            }) = &write.after_delete
            else {
                continue;
            };
            let collection = at_of(&write.op).collection;
            let old = deletes.iter().position(|d| {
                let at = at_of(&d.op);
                at.collection == collection
                    && at.container() == home.as_ref()
                    && at.name == *held_as
            });
            // An object that this plan only updates names the holder until
            // its update, which comes after the create, so the API would
            // refuse a delete that is sent before the create.
            let named_until_updated = writes.iter().any(|w| match &w.op {
                Op::Update { at, before, .. } => {
                    cx.can_name(at.container(), home.as_ref())
                        && references(at.collection, before)
                            .iter()
                            .any(|(r, n)| r.to.contains(&collection) && n == held_as)
                }
                _ => false,
            });
            match old.filter(|&old| delete_deps[old].is_empty() && !named_until_updated) {
                Some(old) => {
                    holder_delete.insert(i, old);
                }
                None => {
                    st.notes.push(note.clone());
                    not_swapped.insert(i);
                    kept_holders.extend(old);
                    // The next pass leaves both out from the start, so that
                    // what names the create is left out with it.
                    let at = at_of(&write.op);
                    st.risky.no_swap.insert(ObjectAt::of(at));
                    if old.is_some() {
                        st.risky.kept_holders.insert(ObjectAt::new(
                            home.clone(),
                            at.collection,
                            held_as.as_str(),
                        ));
                    }
                }
            }
        }
        Pairs {
            delete_of,
            holder_delete,
            not_swapped,
            kept_holders,
        }
    }

    /// The folder and snippet operations in the order they are sent: the
    /// writes with the deletes brought forward and the updates that
    /// complete a reduced create, the moves, the updates that free a
    /// delete, and the deletes. With them come the `note:` lines about
    /// rules that are created again.
    pub(super) fn emit(
        &self,
        sequence: Sequence,
        pairs: &Pairs,
        moves: Vec<Op>,
        snap: &Snapshot,
        st: &mut PassState,
    ) -> Emitted {
        let mut ops: Vec<Op> = Vec::new();
        let mut early = Early::default();
        self.emit_writes(&sequence, pairs, &mut early, &mut ops, st);
        // Planned operations, so a `note:` line and no `?` note.
        let mut order_info: Vec<String> = Vec::new();
        for (place, count) in &early.recreated {
            let (folder, collection) = (&place.container, place.collection);
            order_info.push(format!(
                "{}/{collection}: {count} rule(s) are deleted and created again to put the rules \
                 in the order of {} (the API has no working move request for this rulebase, and a \
                 created rule lands below the other rules of its folder); each is deleted right \
                 before it is created, and if a create fails, the tenant is without that rule \
                 until the import runs again",
                folder.as_ref().shown(),
                snap.shown()
            ));
        }
        ops.extend(moves);
        self.emit_freeing_updates(&sequence, &mut ops, st);
        let last = sequence
            .delete_order
            .into_iter()
            .filter(|i| !early.brought_forward.contains(i) && !pairs.kept_holders.contains(i));
        ops.extend(last.map(|i| self.deletes[i].op.clone()));
        Emitted { ops, order_info }
    }

    /// Adds the writes in their order, each after the deletes that go right
    /// before it, and each update that completes a reduced create right
    /// after the last create it waited for.
    fn emit_writes(
        &self,
        sequence: &Sequence,
        pairs: &Pairs,
        early: &mut Early,
        ops: &mut Vec<Op>,
        st: &mut PassState,
    ) {
        let writes = &self.writes;
        let (reduced_creates, completes_after) =
            (&sequence.reduced_creates, &sequence.completes_after);
        let mut completions: Vec<(BTreeSet<usize>, Op)> = Vec::new();
        for &i in &sequence.write_order {
            if pairs.not_swapped.contains(&i) {
                continue;
            }
            self.emit_deletes_before(i, pairs, early, ops, st);
            match (&writes[i].op, reduced_creates.get(&i)) {
                (Op::Create { at, body }, Some(gone)) => {
                    let left_out = grouped(gone);
                    let others: Vec<String> = completes_after[&i]
                        .iter()
                        .map(|&j| target_label(at_of(&writes[j].op)))
                        .collect();
                    st.notes.push(format!(
                        "{}: it and {} name each other, and the API refuses a create that names \
                         an object the tenant does not have yet, so it is created without its {} \
                         and an update adds them once the creates of the loop were sent; if the \
                         run stops between the two, the tenant holds it without those entries",
                        target_label(at),
                        others.join(", "),
                        shown_left_out(&left_out)
                    ));
                    let before = reduced_body(body, &left_out);
                    ops.push(Op::Create {
                        at: at.clone(),
                        body: before.clone(),
                    });
                    let complete = Op::Complete {
                        at: at.clone(),
                        left_out,
                        before,
                        body: body.clone(),
                    };
                    completions.push((completes_after[&i].clone(), complete));
                }
                _ => ops.push(writes[i].op.clone()),
            }
            // The update that completes a reduced create comes right after the
            // last create it waited for.
            for (waits_for, _) in completions.iter_mut() {
                waits_for.remove(&i);
            }
            let (ready, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut completions)
                .into_iter()
                .partition(|(waits_for, _)| waits_for.is_empty());
            completions = waiting;
            ops.extend(ready.into_iter().map(|(_, op)| op));
        }
        ops.extend(completions.into_iter().map(|(_, op)| op));
    }

    /// Adds the deletes that go right before the write `i`: of the holder
    /// of a value it needs, and of the rule it creates again or in the
    /// other rulebase.
    fn emit_deletes_before(
        &self,
        i: usize,
        pairs: &Pairs,
        early: &mut Early,
        ops: &mut Vec<Op>,
        st: &mut PassState,
    ) {
        let (writes, deletes) = (&self.writes, &self.deletes);
        let Early {
            recreated,
            brought_forward,
        } = early;
        let at = at_of(&writes[i].op);
        if let Some(&old) = pairs.holder_delete.get(&i) {
            // Two creates may need the port of one holder (siblings share
            // it once the holder is gone); the delete goes before the first.
            let first = brought_forward.insert(old);
            let when = match first {
                true => "right before this one is created",
                false => "before an earlier create of this plan that needs the value too",
            };
            st.notes.push(format!(
                "{}: {} holds a value this object needs, and the API takes that value once \
                 along a folder's line, so that object is deleted {when}; if the create fails, \
                 the tenant is without either until the import runs again",
                target_label(at),
                target_label(at_of(&deletes[old].op))
            ));
            if first {
                ops.push(deletes[old].op.clone());
            }
        }
        let old = pairs.delete_of.get(&ObjectAtRef::of(at));
        if let Some(&old) = old.filter(|_| writes[i].kind == Kind::Create) {
            let from = at_of(&deletes[old].op).collection;
            if from == at.collection {
                *recreated
                    .entry(Place::new(at.container().to_key(), at.collection))
                    .or_default() += 1;
                ops.push(deletes[old].op.clone());
                brought_forward.insert(old);
            } else {
                st.notes.push(format!(
                    "{}: the tenant holds this rule in {from}, and the API refuses a rule under a \
                     name the other rulebase holds, so the rule is deleted before it is created \
                     here; if that create fails, the tenant is without the rule until the import \
                     runs again",
                    target_label(at)
                ));
                ops.push(deletes[old].op.clone());
                brought_forward.insert(old);
            }
        }
    }

    /// Adds the updates that take the entries of a loop out of an object
    /// before the deletes: a delete that an object of its loop names is
    /// refused (seen live), so that object is first updated to a form
    /// without those entries.
    fn emit_freeing_updates(&self, sequence: &Sequence, ops: &mut Vec<Op>, st: &mut PassState) {
        let deletes = &self.deletes;
        for (&j, gone) in &sequence.reduced_deletes {
            let (Op::Delete { at, id }, Some(full)) = (&deletes[j].op, &deletes[j].sent) else {
                continue;
            };
            let left_out = grouped(gone);
            let others: Vec<String> = sequence.deletes_freed[&j]
                .iter()
                .map(|&i| target_label(at_of(&deletes[i].op)))
                .collect();
            st.notes.push(format!(
                "{}: it and {} name each other, and the API refuses the delete of an object that \
                 another one names, so an update takes its {} out before the deletes",
                target_label(at),
                others.join(", "),
                shown_left_out(&left_out)
            ));
            ops.push(Op::Update {
                at: at.clone(),
                id: id.clone(),
                before: full.clone(),
                body: reduced_body(full, &left_out),
            });
        }
    }
}

/// The operations of the folders and snippets as they are sent.
pub(super) struct Emitted {
    pub(super) ops: Vec<Op>,
    /// The `note:` lines about rules that are deleted and created again.
    pub(super) order_info: Vec<String>,
}

/// What the writes bring forward.
#[derive(Default)]
struct Early {
    /// How many rules of each place are deleted and created again.
    recreated: BTreeMap<Place, usize>,
    /// The deletes that were sent before a create.
    brought_forward: BTreeSet<usize>,
}

/// Where the tenant did not list the named collection for the referrer's
/// folder, a member is taken to name the pending object of that name in a
/// folder the referrer's folder sees, as the delete check does: the indexes
/// in `group` of the operations of `kind` on such an object, without the
/// referrer itself.
fn unlisted(
    cx: &Containers,
    group: &[&Pending],
    kind: Kind,
    (collection, name): (&str, &str),
    folder: ContainerRef,
    referrer: usize,
) -> Vec<usize> {
    group
        .iter()
        .enumerate()
        .filter(|(k, p)| {
            let at = at_of(&p.op);
            *k != referrer
                && p.kind == kind
                && at.collection == collection
                && at.name == name
                && cx.can_name(folder, home_of(&p.key))
        })
        .map(|(k, _)| k)
        .collect()
}

/// The entries a reduced write leaves out, by reference path.
fn grouped(gone: &BTreeSet<(&'static str, String)>) -> Vec<LeftOut> {
    let mut by_field: Vec<LeftOut> = Vec::new();
    for (field, name) in gone {
        match by_field.iter_mut().find(|(f, _)| f == field) {
            Some((_, names)) => names.push(name.clone()),
            None => by_field.push((field, vec![name.clone()])),
        }
    }
    by_field
}

/// The body of a write without the entries it leaves out.
fn reduced_body(full: &Value, left_out: &[LeftOut]) -> Value {
    let mut body = full.clone();
    for (field, names) in left_out {
        let names: BTreeSet<&str> = names.iter().map(String::as_str).collect();
        without_entries(&mut body, field, &names);
    }
    body
}

/// Indexes `0..deps.len()` in an order that puts every index after the ones
/// in its `deps`, taking the lowest index that is ready each time. When the
/// dependencies form a loop, one index on the loop goes next, and the loop
/// is returned in the second list with that index first: the first index
/// met twice when following the lowest unfinished dependency from the
/// lowest index left, and after it the indexes the walk went through until
/// it came back, each one a dependency of the one before. An index that
/// only waits for a loop is therefore never part of what is reported.
pub(in crate::import) fn in_dependency_order(
    deps: &[BTreeSet<usize>],
) -> (Vec<usize>, Vec<Vec<usize>>) {
    let mut waiting: Vec<usize> = deps.iter().map(BTreeSet::len).collect();
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); deps.len()];
    for (i, needed) in deps.iter().enumerate() {
        for &d in needed {
            dependents[d].push(i);
        }
    }
    let mut ready: BTreeSet<usize> = (0..deps.len()).filter(|&i| waiting[i] == 0).collect();
    let mut done = vec![false; deps.len()];
    let mut order = Vec::with_capacity(deps.len());
    let mut forced = Vec::new();
    let mut lowest = 0;
    while order.len() < deps.len() {
        let next = ready.pop_first().unwrap_or_else(|| {
            while done[lowest] {
                lowest += 1;
            }
            let mut walked: Vec<usize> = Vec::new();
            let mut at = lowest;
            while !walked.contains(&at) {
                walked.push(at);
                at = *deps[at]
                    .iter()
                    .find(|&&d| !done[d])
                    .expect("an index that is not ready waits for one that is not done");
            }
            let start = walked.iter().position(|&w| w == at).unwrap_or(0);
            forced.push(walked[start..].to_vec());
            at
        });
        done[next] = true;
        order.push(next);
        for &d in &dependents[next] {
            waiting[d] -= 1;
            if waiting[d] == 0 && !done[d] {
                ready.insert(d);
            }
        }
    }
    (order, forced)
}

/// `deps` ordered as `in_dependency_order` does, after breaking every loop
/// that can be broken. `why` gives for a dependency the references that
/// cause it, each with the name it holds, and `holder` the index of the
/// object that holds those references (the one a reduced write is for). A
/// dependency can go when `reducible(holder)` and every reference behind it
/// is deferrable; `fixed` are dependencies that never go. A loop is broken
/// at the first dependency on it that can go: the references behind it are
/// recorded for the holder in the third value, and every dependency that
/// rests on recorded references alone goes with it. The fourth value lists,
/// per holder, the indexes it no longer waits for.
#[allow(clippy::type_complexity)]
pub(in crate::import) fn order_breaking_loops(
    deps: &mut [BTreeSet<usize>],
    why: &BTreeMap<(usize, usize), Vec<(&'static Reference, String)>>,
    fixed: &BTreeSet<(usize, usize)>,
    holder: impl Fn((usize, usize)) -> usize,
    reducible: impl Fn(usize) -> bool,
) -> (
    Vec<usize>,
    Vec<Vec<usize>>,
    BTreeMap<usize, BTreeSet<(&'static str, String)>>,
    BTreeMap<usize, BTreeSet<usize>>,
) {
    let mut left_out: BTreeMap<usize, BTreeSet<(&'static str, String)>> = BTreeMap::new();
    let mut freed: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let can_go = |edge: (usize, usize)| {
        !fixed.contains(&edge)
            && reducible(holder(edge))
            && why
                .get(&edge)
                .is_some_and(|refs| !refs.is_empty() && refs.iter().all(|(r, _)| r.deferrable))
    };
    loop {
        let (order, loops) = in_dependency_order(deps);
        let broken = loops.iter().find_map(|members| {
            (0..members.len())
                .map(|k| (members[k], members[(k + 1) % members.len()]))
                .find(|&edge| can_go(edge))
        });
        let Some(edge) = broken else {
            return (order, loops, left_out, freed);
        };
        let at = holder(edge);
        let gone = left_out.entry(at).or_default();
        gone.extend(why[&edge].iter().map(|(r, name)| (r.field, name.clone())));
        for (&(waits, waited), refs) in why {
            let other = (waits, waited);
            let rests_on_gone = holder(other) == at
                && !fixed.contains(&other)
                && refs
                    .iter()
                    .all(|(r, name)| gone.contains(&(r.field, name.clone())));
            if rests_on_gone && deps[waits].remove(&waited) {
                let named = if waits == at { waited } else { waits };
                freed.entry(at).or_default().insert(named);
            }
        }
    }
}

/// Where each pending operation of `kind` (or of any kind) sits in `group`,
/// by collection and object.
pub(super) fn index_of<'p>(
    group: &[&'p Pending],
    kind: Option<Kind>,
) -> BTreeMap<(&'static str, &'p ObjectKey), usize> {
    group
        .iter()
        .enumerate()
        .filter(|(_, p)| match kind {
            Some(kind) => p.kind == kind,
            None => true,
        })
        .map(|(i, p)| ((at_of(&p.op).collection, &p.key), i))
        .collect()
}
