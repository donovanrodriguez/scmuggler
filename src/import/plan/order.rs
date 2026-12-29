//! Rule order: the moves a pass plans, and the check that the planned
//! operations leave the rules in the order of the snapshot.

use super::items::{body, comparable, is_stub};
use super::pass::{Pass, PassState};
use super::state::{key_in, listed, Changes, Kind, Listing, Pending, Views};
use crate::client::{self, Address, Collection};
use crate::diff::{self, Snapshot};
use crate::error::Result;
use crate::import::{
    home_of, id_key, listing_of, Anchor, ContainerRef, ObjectAt, Op, Place, PlaceRef, Target,
};
use crate::json::{self, Value};
use crate::snapshot::{IdLookup, ObjectKey};
use crate::text::printable;
use std::collections::{BTreeMap, BTreeSet};

/// What the order phases read.
pub(super) struct OrderCheck<'c, 'a, 'p> {
    pub(super) pass: Pass<'c, 'a>,
    pub(super) views: &'c Views<'c>,
    pub(super) changes: &'c Changes<'p>,
    /// What each planned change means for the tenant, by collection and
    /// object.
    pub(super) planned: &'c BTreeMap<(&'static str, ObjectKey), Kind>,
    /// The places whose rule order a side did not record.
    pub(super) unordered: &'c BTreeSet<Place>,
    /// The places where the comparison found the order changed.
    pub(super) reordered: BTreeSet<Place>,
}

/// The rule order a pass plans.
#[derive(Default)]
pub(super) struct OrderPlan {
    /// The moves, in the order they are sent.
    pub(super) moves: Vec<Op>,
    /// The order the moves give a container's own named rules, for each
    /// place whose moves were computed, and whether each rule stays where it
    /// is. The markers of the snippets attached to a folder are in it too:
    /// they never move, and a rule can be put right below one.
    pub(super) arranged: BTreeMap<Place, Vec<(ObjectKey, bool)>>,
    /// The places where a converted import leaves rules of the tenant out of
    /// the snapshot's order; they have their own note.
    pub(super) held_places: BTreeSet<Place>,
    /// The created rules of each place whose rulebase has no move request,
    /// in the order their creates are sent.
    pub(super) appended: BTreeMap<Place, Vec<ObjectKey>>,
}

/// The own rules of a place in the order the snapshot has them, the indexes
/// of the ones that stay where they are, and the markers among them.
struct Arrangement {
    desired: Vec<ObjectKey>,
    stays: BTreeSet<usize>,
    markers: BTreeSet<ObjectKey>,
}

/// The rules of one place as the order check compares them.
struct PlaceRules<'t> {
    /// The snapshot's listing, each rule with its key.
    wanted: &'t [(ObjectKey, &'t Value)],
    /// The rules the tenant lists now.
    in_tenant: &'t BTreeSet<&'t RuleToken>,
    /// The rules the tenant holds once the plan ran.
    kept: &'t BTreeSet<&'t RuleToken>,
    /// The tenant's listing after the planned moves and creates.
    moved: &'t [RuleToken],
}

impl OrderCheck<'_, '_, '_> {
    /// Rule order. Only the rules a folder or a snippet defines itself are
    /// moved there.
    pub(super) fn plan_moves(&self, st: &mut PassState) -> Result<OrderPlan> {
        let cx = self.pass.cx;
        let mut order = OrderPlan::default();
        let containers = cx.containers.iter().map(|c| c.as_ref());
        for container in containers.filter(|c| cx.compared(*c)) {
            for c in client::default_collections().filter(|c| c.is_ordered()) {
                self.arrange_place(container, c, &mut order, st)?;
            }
        }
        Ok(order)
    }

    /// Plans the moves of one rulebase of one container, or records the
    /// creates of a rulebase that has no move request.
    fn arrange_place(
        &self,
        container: ContainerRef,
        c: &'static Collection,
        order: &mut OrderPlan,
        st: &mut PassState,
    ) -> Result<()> {
        let (live, snap) = (self.pass.inp.live, self.pass.inp.snap);
        let (pass, cx) = (self.pass, self.pass.cx);
        let (before, created) = (self.views.before, &self.changes.created);
        let (planned, unordered) = (self.planned, self.unordered);
        let OrderPlan {
            moves,
            arranged,
            held_places,
            appended,
        } = order;
        let in_snippet = container.is_snippet();
        let shown = container.shown();
        if in_snippet
            && !pass
                .scope
                .of_snippets
                .iter()
                .any(|held| held.name == c.name)
        {
            return Ok(());
        }
        let place = Place::new(container.to_key(), c.name);
        // A snippet's rule file is always in the listed order.
        let recorded = in_snippet
            || (live.manifest().keeps_order_of(c.name) && snap.manifest().keeps_order_of(c.name));
        if !recorded || unordered.contains(&place) {
            let new_rules = created
                .get(&PlaceRef::new(container, c.name))
                .map_or(0, Vec::len);
            if new_rules > 0 {
                let side = match snap.manifest().keeps_order_of(c.name) {
                    true => live.shown(),
                    false => snap.shown(),
                };
                st.notes.push(format!(
                    "{shown}/{}: {side} does not record rule order, so the {new_rules} \
                     created rule(s) are not moved into place",
                    c.name
                ));
            }
            return Ok(());
        }
        if !c.is_movable() || cx.is_fresh(container) {
            let mut new_rules: Vec<&Pending> = created
                .get(&PlaceRef::new(container, c.name))
                .cloned()
                .unwrap_or_default();
            new_rules.sort_by(|a, b| a.rank.cmp(&b.rank));
            let keys = new_rules.iter().map(|p| p.key.clone()).collect();
            appended.insert(place, keys);
            return Ok(());
        }
        let (true, Some(wanted)) = (
            before.contains_key(&place),
            listing_of(snap, container.as_str(), c.name)?,
        ) else {
            return Ok(());
        };
        let mut arrangement = self.arrangement(container, c, &wanted);
        // A converted snapshot describes only what it converted, so an
        // import of one moves only the rules it creates; a rule the
        // tenant had before the plan stays where it is.
        let mut held_in_place = 0;
        if snap.manifest().converted_from.is_some() {
            for (i, key) in arrangement.desired.iter().enumerate() {
                let created = planned.get(&(c.name, key.clone())) == Some(&Kind::Create);
                if !created && arrangement.stays.insert(i) {
                    held_in_place += 1;
                }
            }
        }
        if held_in_place > 0 {
            held_places.insert(place.clone());
            st.notes.push(format!(
                "{shown}/{}: {held_in_place} rule(s) the tenant already has are not in the \
                 order of {}; an import of a converted snapshot moves only the rules it \
                 creates, so they stay where they are",
                c.name,
                snap.shown()
            ));
        }
        arranged.insert(
            place.clone(),
            arrangement
                .desired
                .iter()
                .enumerate()
                .map(|(i, k)| (k.clone(), arrangement.stays.contains(&i)))
                .collect(),
        );
        self.emit_moves(container, c, &arrangement, moves, st);
        Ok(())
    }

    /// Arranges the own named rules of a place: which of them stay where
    /// they are and which are moved to reach the order of `wanted`.
    fn arrangement(
        &self,
        container: ContainerRef,
        c: &'static Collection,
        wanted: &[Value],
    ) -> Arrangement {
        let (live, snap, ids) = (self.pass.inp.live, self.pass.inp.snap, self.pass.inp.ids);
        let (before, after) = (self.views.before, self.views.after);
        let in_snippet = container.is_snippet();
        // A snippet marker on either side is no rule and never moves.
        let live_marker =
            |v: &Value| !in_snippet && live.manifest().is_marker(v, container.as_str());
        let snap_marker =
            |v: &Value| !in_snippet && snap.manifest().is_marker(v, container.as_str());
        let in_tenant: BTreeSet<ObjectKey> = listed(before, container, c.name)
            .iter()
            .filter(|(_, v)| live_marker(v))
            .map(|(k, _)| k.clone())
            .collect();
        let mut markers = in_tenant.clone();
        let in_snapshot: BTreeSet<ObjectKey> = wanted
            .iter()
            .filter(|v| snap_marker(v))
            .map(|v| key_in(c.name, v, container))
            .collect();
        markers.extend(in_snapshot.iter().cloned());
        let own = |key: &ObjectKey| {
            home_of(key) == container
                && key.snippet.is_none()
                && key.name.is_some()
                && !markers.contains(key)
        };
        // A marker of this folder that both sides hold, with an id the
        // tenant listed, is a fixed point that a rule can be put below.
        let fixed = |key: &ObjectKey| {
            home_of(key) == container
                && in_tenant.contains(key)
                && in_snapshot.contains(key)
                && ids.marker(c.name, key).is_some_and(client::is_uuid)
        };
        let remaining: BTreeSet<ObjectKey> = listed(after, container, c.name)
            .iter()
            .map(|(k, _)| k.clone())
            .collect();
        let arrange = |with_markers: bool| -> (Vec<ObjectKey>, Vec<ObjectKey>) {
            let keep = |k: &ObjectKey| own(k) || (with_markers && fixed(k));
            let current = listed(before, container, c.name)
                .iter()
                .map(|(k, _)| k.clone())
                .filter(|k| keep(k))
                .collect();
            let desired = wanted
                .iter()
                .map(|v| key_in(c.name, v, container))
                .filter(|k| (own(k) && remaining.contains(k)) || (with_markers && fixed(k)))
                .collect();
            (current, desired)
        };
        let (mut current, mut desired) = arrange(true);
        // Markers that sit in another order on the two sides cannot be
        // put right, so the rules are then arranged without them.
        let only_fixed = |keys: &[ObjectKey]| {
            keys.iter()
                .filter(|k| fixed(k))
                .cloned()
                .collect::<Vec<_>>()
        };
        if only_fixed(&current) != only_fixed(&desired) {
            (current, desired) = arrange(false);
        }
        let current_at: BTreeMap<&ObjectKey, usize> =
            current.iter().enumerate().map(|(i, k)| (k, i)).collect();
        let desired_at: BTreeMap<&ObjectKey, usize> =
            desired.iter().enumerate().map(|(i, k)| (k, i)).collect();
        let is_fixed = |k: &ObjectKey| markers.contains(k);
        // A rule can stay only on the side of each marker it is on.
        let beside = |k: &ObjectKey| {
            desired.iter().filter(|m| is_fixed(m)).all(|m| {
                match (current_at.get(k), current_at.get(m)) {
                    (Some(at), Some(marker)) => (at < marker) == (desired_at[k] < desired_at[m]),
                    _ => false,
                }
            })
        };
        let existing: Vec<(usize, usize)> = desired
            .iter()
            .enumerate()
            .filter(|(_, k)| is_fixed(k) || beside(k))
            .filter_map(|(i, k)| Some((i, *current_at.get(k)?)))
            .collect();
        let positions: Vec<usize> = existing.iter().map(|(_, at)| *at).collect();
        let stays: BTreeSet<usize> = longest_increasing(&positions)
            .into_iter()
            .map(|i| existing[i].0)
            .chain(
                desired
                    .iter()
                    .enumerate()
                    .filter(|(_, k)| is_fixed(k))
                    .map(|(i, _)| i),
            )
            .collect();
        Arrangement {
            desired,
            stays,
            markers,
        }
    }

    /// Adds one move for every rule of the arrangement that does not stay,
    /// to the top or to right below the rule above it.
    fn emit_moves(
        &self,
        container: ContainerRef,
        c: &'static Collection,
        arrangement: &Arrangement,
        moves: &mut Vec<Op>,
        st: &mut PassState,
    ) {
        let ids = self.pass.inp.ids;
        let (before, after, planned) = (self.views.before, self.views.after, self.planned);
        let (desired, stays) = (&arrangement.desired, &arrangement.stays);
        let is_fixed = |k: &ObjectKey| arrangement.markers.contains(k);
        let shown = container.shown();
        let name_of = |k: &ObjectKey| k.name.clone().unwrap_or_default();
        let mut same_id: Vec<String> = Vec::new();
        let mut id_of = |k: &ObjectKey| -> Option<Option<String>> {
            if is_fixed(k) {
                return Some(ids.marker(c.name, k).map(str::to_string));
            }
            if planned.get(&(c.name, k.clone())) == Some(&Kind::Create) {
                return Some(None);
            }
            match ids.get(c.name, &id_key(k)) {
                IdLookup::Known(id) if client::is_uuid(id) => Some(Some(id.to_string())),
                _ => {
                    st.problems.push(format!(
                        "cannot move {shown}/{}/{}: the tenant listed no usable id for it",
                        c.name,
                        printable(&name_of(k))
                    ));
                    None
                }
            }
        };
        let moves_before = moves.len();
        for (i, key) in desired.iter().enumerate() {
            if stays.contains(&i) {
                continue;
            }
            let Some(id) = id_of(key) else { continue };
            let to = match i.checked_sub(1) {
                None => Anchor::Top,
                Some(above) => {
                    let Some(id) = id_of(&desired[above]) else {
                        continue;
                    };
                    Anchor::After {
                        name: name_of(&desired[above]),
                        id,
                    }
                }
            };
            if let (
                Some(moved),
                Anchor::After {
                    id: Some(anchor), ..
                },
            ) = (&id, &to)
            {
                if moved.eq_ignore_ascii_case(anchor) {
                    same_id.push(format!(
                        "cannot move {shown}/{}/{}: the tenant listed the same id for it and \
                         for the rule above it",
                        c.name,
                        printable(&name_of(key))
                    ));
                    continue;
                }
            }
            moves.push(Op::Move {
                at: Target {
                    collection: c.name,
                    folder: container.as_str().to_string(),
                    name: name_of(key),
                    tenant: None,
                },
                id,
                to,
            });
        }
        st.problems.append(&mut same_id);
        let unnamed = |state: &BTreeMap<Place, Listing>| {
            listed(state, container, c.name)
                .iter()
                .any(|(k, _)| home_of(k) == container && k.snippet.is_none() && k.name.is_none())
        };
        if moves.len() > moves_before && (unnamed(before) || unnamed(after)) {
            st.notes.push(format!(
                "{shown}/{}: holds a rule without a name, which cannot be moved, so its \
                 place among the moved rules is not restored",
                c.name
            ));
        }
    }

    /// A difference in rule order that the moves do not remove must not
    /// vanish: the last line of the plan would say that the tenant matches
    /// the snapshot, or a created rule would end on the wrong side of a rule
    /// that is never moved. The planned moves are applied to the tenant's
    /// listing, and the result is compared with the snapshot's listing over
    /// the rules both hold once the plan ran, the created ones included.
    pub(super) fn check_order(&self, order: &OrderPlan, st: &mut PassState) -> Result<()> {
        for folder in self.pass.cx.containers.iter().map(|c| c.as_ref()) {
            for c in client::default_collections().filter(|c| c.is_ordered()) {
                self.check_place(folder, c, order, st)?;
            }
        }
        Ok(())
    }

    /// Applies the planned moves and creates to the listing of one place
    /// and compares the result with the snapshot. A difference is reached
    /// by creating rules again where that is possible, and noted otherwise.
    fn check_place(
        &self,
        folder: ContainerRef,
        c: &'static Collection,
        order: &OrderPlan,
        st: &mut PassState,
    ) -> Result<()> {
        let inp = self.pass.inp;
        let (live, snap, held_back) = (inp.live, inp.snap, inp.held_back);
        let (scope, cx, tree) = (self.pass.scope, self.pass.cx, &self.pass.cx.tree);
        let (before, after) = (self.views.before, self.views.after);
        let (unordered, reordered) = (self.unordered, &self.reordered);
        let (arranged, appended, held_places) =
            (&order.arranged, &order.appended, &order.held_places);
        let below =
            |folder: &str, defining: &str| folder != defining && tree.sees(folder, defining);
        let in_snippet = folder.is_snippet();
        if in_snippet && !scope.of_snippets.iter().any(|held| held.name == c.name) {
            return Ok(());
        }
        let collection = c.name;
        let place = Place::new(folder.to_key(), collection);
        let changed = reordered.contains(&place);
        let recorded = (in_snippet
            || (live.manifest().keeps_order_of(collection)
                && snap.manifest().keeps_order_of(collection)))
            && !unordered.contains(&place);
        if !changed && !(recorded && cx.compared(folder)) {
            return Ok(());
        }
        let tokens = |state: &BTreeMap<Place, Listing>| -> Vec<RuleToken> {
            listed(state, folder, collection)
                .iter()
                .map(|(key, value)| rule_token(c, key, value))
                .collect()
        };
        let now = tokens(before);
        let kept = tokens(after);
        let snapshot_listing = listing_of(snap, folder.as_str(), collection)?.unwrap_or_default();
        let wanted_keys = self.snapshot_rules(folder, c, &snapshot_listing);
        let wanted: Vec<RuleToken> = wanted_keys
            .iter()
            .map(|(key, value)| rule_token(c, key, value))
            .collect();
        let in_tenant: BTreeSet<&RuleToken> = now.iter().collect();
        let kept: BTreeSet<&RuleToken> = kept.iter().collect();
        let in_snapshot: BTreeSet<&RuleToken> = wanted.iter().collect();
        let moved = after_moves(now.clone(), collection, arranged, &below);
        let moved: Vec<RuleToken> = after_appends(moved, collection, appended, &below)
            .into_iter()
            .filter(|t| kept.contains(t))
            .collect();
        // A place the plan leaves as it is was compared by `diff`.
        let touched = kept.iter().any(|t| !in_tenant.contains(t))
            || !moved.iter().eq(now.iter().filter(|t| kept.contains(t)));
        if !changed && !touched {
            return Ok(());
        }
        let left = moved.iter().filter(|t| in_snapshot.contains(t));
        let right = wanted.iter().filter(|t| kept.contains(t));
        let differs = !left.eq(right) && !held_places.contains(&place);
        // A rulebase without a move request gets its order by deleting
        // the rules that are in the way and creating them again, in the
        // snapshot's order: a created rule lands below the other rules
        // of its folder. The rules that already are where the snapshot
        // has them (from the top of the folder's own rules down to the
        // first that is not) stay. A converted import never deletes,
        // an entry the server names cannot be created, and an object
        // that is written by name is left as it is.
        let by_recreating = differs
            && !in_snippet
            && c.keeps_creation_order()
            && c.write.address == Address::Id
            && !c.shape.server_named
            && snap.manifest().converted_from.is_none();
        if by_recreating {
            let rules = PlaceRules {
                wanted: &wanted_keys,
                in_tenant: &in_tenant,
                kept: &kept,
                moved: &moved,
            };
            if let Some(new) = self.rules_to_recreate(folder, c, &rules, appended.get(&place)) {
                st.risky.recreate.extend(new);
                return Ok(());
            }
        }
        if differs {
            // The order is out of reach here (a marker or another item
            // that never moves is in the way), so no rule of the place
            // is deleted for it: the next pass leaves them all.
            for held in &held_back.recreate {
                if held.container.as_ref() == folder
                    && held.collection == collection
                    && held_back.recreates(held.as_ref())
                {
                    st.risky.no_recreate.insert(held.clone());
                }
            }
            st.notes.push(order_note(c, folder, snap));
        }
        Ok(())
    }

    /// The snapshot's listing of a place, each rule with its key. In a
    /// collection whose entries the server names, the entries `diff` paired
    /// by content stand for the tenant's.
    fn snapshot_rules<'v>(
        &self,
        folder: ContainerRef,
        c: &'static Collection,
        snapshot_listing: &'v [Value],
    ) -> Vec<(ObjectKey, &'v Value)> {
        let before = self.views.before;
        let collection = c.name;
        let mut wanted_keys: Vec<(ObjectKey, &Value)> = snapshot_listing
            .iter()
            .map(|value| (key_in(c.name, value, folder), value))
            .collect();
        // The entries `diff` paired by content stand for the tenant's.
        if c.shape.server_named {
            let tenant: Vec<(ObjectKey, &Value)> = listed(before, folder, collection)
                .iter()
                .map(|(k, v)| (k.clone(), &**v))
                .collect();
            let pairs = diff::pair_by_content(&tenant, &wanted_keys);
            for (key, _) in &mut wanted_keys {
                if let Some(partner) = pairs.get(key) {
                    *key = partner.clone();
                }
            }
        }
        wanted_keys
    }

    /// The rules of a place to delete and create again so that the place
    /// gets the snapshot's order: the own rules of the folder from the
    /// first that is not where the snapshot has it, without the ones an
    /// earlier pass found already. `None` when a rule in the way cannot be
    /// sent again, or when there is no new rule to create again.
    fn rules_to_recreate(
        &self,
        folder: ContainerRef,
        c: &'static Collection,
        rules: &PlaceRules,
        appended: Option<&Vec<ObjectKey>>,
    ) -> Option<Vec<ObjectAt>> {
        let inp = self.pass.inp;
        let (snap, ids, held_back) = (inp.snap, inp.ids, inp.held_back);
        let before = self.views.before;
        let collection = c.name;
        let (wanted_keys, in_tenant, kept, moved) =
            (rules.wanted, rules.in_tenant, rules.kept, rules.moved);
        let created_here: BTreeSet<&ObjectKey> = appended.into_iter().flatten().collect();
        let tenant_values: BTreeMap<&ObjectKey, &Value> = listed(before, folder, collection)
            .iter()
            .map(|(k, v)| (k, &**v))
            .collect();
        let mut last: Option<usize> = None;
        let mut broken = false;
        let mut again: Vec<ObjectAt> = Vec::new();
        let mut possible = true;
        for (key, value) in wanted_keys {
            let token = rule_token(c, key, value);
            let own = home_of(key) == folder
                && key.snippet.is_none()
                && !snap.manifest().is_marker(value, folder.as_str());
            if !own || !kept.contains(&token) {
                continue;
            }
            let existing = in_tenant.contains(&token) && !created_here.contains(key);
            let at = moved.iter().position(|t| *t == token);
            if !broken && existing && at.is_some() && at > last {
                last = at;
                continue;
            }
            broken = true;
            if !existing {
                continue;
            }
            // Only a named rule with content and a usable id can
            // be deleted and sent again.
            let id_known = matches!(
                ids.get(collection, &id_key(key)),
                IdLookup::Known(id) if client::is_uuid(id)
            );
            let sendable = tenant_values.contains_key(key)
                && !is_stub(c, value)
                && body(c, value)
                    .is_some_and(|b| client::write_refusal_in(c, folder.container(), &b).is_none());
            match (&key.name, id_known && sendable) {
                (Some(name), true) => {
                    again.push(ObjectAt::new(folder.to_key(), collection, name.as_str()));
                }
                _ => possible = false,
            }
        }
        let new: Vec<ObjectAt> = again
            .into_iter()
            .filter(|h| !held_back.recreate.contains(h))
            .collect();
        (possible && !new.is_empty()).then_some(new)
    }
}

/// The note for a place whose order differs from the snapshot in a way the
/// plan does not change.
fn order_note(c: &'static Collection, folder: ContainerRef, snap: &Snapshot) -> String {
    let collection = c.name;
    match (c.is_movable(), c.rulebase().is_some()) {
        (true, _) => format!(
            "{}/{collection}: the order of the rules differs in a way the planned \
                 moves do not change (a rule is moved only in the folder that defines \
                 it, and a rule without a name, a snippet rule, a snippet marker, or a \
                 rule of a folder the plan does not cover is never moved); that order \
                 is left as it is",
            folder.shown()
        ),
        // An ordered collection that is no rulebase (the
        // mobile-agent profiles, traffic steering rules).
        (false, false) => format!(
            "{}/{collection}: the order of the entries differs from {}, and \
                 scmuggler sends no move request for this collection, so the order is \
                 left as it is (reorder them by hand)",
            folder.shown(),
            snap.shown()
        ),
        (false, true) => format!(
            "{}/{collection}: the order of the rules differs from {}, and the API \
                 has no working move request for this rulebase; a rule gets its place \
                 only when it is created, below the other rules of its folder, and \
                 deleting and creating rules again does not give this order here (a \
                 rule without a name or content, a snippet marker, a rule whose create \
                 may be refused, or a rule the plan does not cover is in the way), so \
                 the order is left as it is",
            folder.shown(),
            snap.shown()
        ),
    }
}

/// Indexes into `positions` of one longest strictly increasing run, the
/// first one found. The rules at those indexes are already in the right
/// order relative to each other and do not move.
pub(in crate::import) fn longest_increasing(positions: &[usize]) -> BTreeSet<usize> {
    let mut length = vec![1usize; positions.len()];
    let mut previous: Vec<Option<usize>> = vec![None; positions.len()];
    for i in 0..positions.len() {
        for j in 0..i {
            if positions[j] < positions[i] && length[j] + 1 > length[i] {
                length[i] = length[j] + 1;
                previous[i] = Some(j);
            }
        }
    }
    let mut kept = BTreeSet::new();
    let mut at = (0..positions.len()).max_by_key(|&i| (length[i], std::cmp::Reverse(i)));
    while let Some(i) = at {
        kept.insert(i);
        at = previous[i];
    }
    kept
}

/// A rule in a listing: its key, and for a rule without a name also the
/// content a write would send, because every such rule of a folder has the
/// same key.
pub(super) type RuleToken = (ObjectKey, Option<String>);

pub(super) fn rule_token(c: &Collection, key: &ObjectKey, value: &Value) -> RuleToken {
    let content = match key.name {
        Some(_) => None,
        None => Some(json::to_string(&comparable(c, value))),
    };
    (key.clone(), content)
}

/// The listing as the planned moves are expected to leave it. `arranged`
/// gives, per folder, its own named rules in the wanted order and whether
/// each one stays. A rule that does not stay goes right below the item
/// above it in that order. The first one goes to the top, which is the
/// place of the first item of that folder in the listing (seen live: below
/// the inherited rules, and above the marker of a snippet attached to the
/// folder itself), or, when the listing has no item of the folder, right
/// above the first rule of a folder `below` it, which was not seen. A
/// marker in `arranged` never moves, and a rule can be put right below it.
/// A created rule is not in `list` yet and is put in the same way.
pub(super) fn after_moves(
    mut list: Vec<RuleToken>,
    collection: &str,
    arranged: &BTreeMap<Place, Vec<(ObjectKey, bool)>>,
    below: &dyn Fn(&str, &str) -> bool,
) -> Vec<RuleToken> {
    for (place, order) in arranged.iter().filter(|(p, _)| p.collection == collection) {
        let folder = place.container.as_str();
        let mut above: Option<RuleToken> = None;
        for (key, stays) in order {
            let token = (key.clone(), None);
            if !stays {
                list.retain(|t| *t != token);
                let at = match &above {
                    Some(above) => list.iter().position(|t| t == above).map(|i| i + 1),
                    None => list
                        .iter()
                        .position(|t| t.0.folder == folder)
                        .or_else(|| list.iter().position(|t| below(&t.0.folder, folder))),
                };
                list.insert(at.unwrap_or(list.len()), token.clone());
            }
            above = Some(token);
        }
    }
    list
}

/// The listing after the creates of a rulebase without a move request.
/// `appended` gives, per folder, its created rules in the order they are
/// sent. Each one lands right below the last rule of its folder in the
/// listing (seen live for NAT, PBF, and DoS protection rules), which can be
/// the marker of a snippet attached to the folder (seen live for a NAT
/// rule), or, when the listing has none, right above the first rule of a
/// folder `below` it.
pub(super) fn after_appends(
    mut list: Vec<RuleToken>,
    collection: &str,
    appended: &BTreeMap<Place, Vec<ObjectKey>>,
    below: &dyn Fn(&str, &str) -> bool,
) -> Vec<RuleToken> {
    for (place, keys) in appended.iter().filter(|(p, _)| p.collection == collection) {
        let folder = place.container.as_str();
        for key in keys {
            // A rule that is deleted and created again leaves its place.
            list.retain(|t| *t != (key.clone(), None));
            let own = list.iter().rposition(|t| t.0.folder == folder);
            let at = match own {
                Some(last) => last + 1,
                None => list
                    .iter()
                    .position(|t| below(&t.0.folder, folder))
                    .unwrap_or(list.len()),
            };
            list.insert(at, (key.clone(), None));
        }
    }
    list
}
