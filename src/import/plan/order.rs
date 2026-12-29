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
    /// The rules this plan creates in the place, when it has no move
    /// request.
    created: Option<&'t Vec<ObjectKey>>,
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
        let planned = self.planned;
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
        // A place whose order the comparison could not compare is one of
        // these: it says so only when a manifest does not record the order.
        if !recorded {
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
        let reordered = &self.reordered;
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
        let recorded = in_snippet
            || (live.manifest().keeps_order_of(collection)
                && snap.manifest().keeps_order_of(collection));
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
        let mut line = Line::new(now.clone(), GAP);
        line.apply_moves(collection, arranged, &below);
        line.apply_appends(collection, appended, &below);
        let moved: Vec<RuleToken> = line
            .into_list()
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
                created: appended.get(&place),
            };
            if let Some(new) = self.rules_to_recreate(folder, c, &rules) {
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
    ) -> Option<Vec<ObjectAt>> {
        let inp = self.pass.inp;
        let (snap, ids, held_back) = (inp.snap, inp.ids, inp.held_back);
        let before = self.views.before;
        let collection = c.name;
        let (wanted_keys, in_tenant, kept, moved) =
            (rules.wanted, rules.in_tenant, rules.kept, rules.moved);
        let created_here: BTreeSet<&ObjectKey> = rules.created.into_iter().flatten().collect();
        let tenant_values: BTreeMap<&ObjectKey, &Value> = listed(before, folder, collection)
            .iter()
            .map(|(k, v)| (k, &**v))
            .collect();
        // Where the listing after the plan first has each rule.
        let mut moved_at: BTreeMap<&RuleToken, usize> = BTreeMap::new();
        for (i, token) in moved.iter().enumerate() {
            moved_at.entry(token).or_insert(i);
        }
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
            let at = moved_at.get(&token).copied();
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
///
/// The run is the one a scan of every pair finds
/// (`longest_increasing_by_scan`): it ends at the first index a longest
/// run can end at, and each member is preceded by the first index that
/// can come before it. The indexes are kept in piles by the length of
/// the longest run that ends at them. Within a pile the positions never
/// grow, so both the pile of an index and the member before it are found
/// by a binary search.
pub(in crate::import) fn longest_increasing(positions: &[usize]) -> BTreeSet<usize> {
    let mut piles: Vec<Vec<usize>> = Vec::new();
    let mut previous: Vec<Option<usize>> = vec![None; positions.len()];
    for (i, &position) in positions.iter().enumerate() {
        let last_of = |pile: &Vec<usize>| pile.last().map_or(position, |&j| positions[j]);
        let pile = piles.partition_point(|pile| last_of(pile) < position);
        if let Some(below) = pile.checked_sub(1).map(|k| &piles[k]) {
            let first = below.partition_point(|&j| positions[j] >= position);
            previous[i] = below.get(first).copied();
        }
        match piles.get_mut(pile) {
            Some(held) => held.push(i),
            None => piles.push(vec![i]),
        }
    }
    let mut kept = BTreeSet::new();
    let mut at = piles.last().and_then(|pile| pile.first().copied());
    while let Some(i) = at {
        kept.insert(i);
        at = previous[i];
    }
    kept
}

/// `longest_increasing` as a scan of every pair of positions, which it
/// was until the piles: the reference its result is compared with.
#[cfg(test)]
pub(in crate::import) fn longest_increasing_by_scan(positions: &[usize]) -> BTreeSet<usize> {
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

/// The distance between the labels of two neighbors of a fresh `Line`.
const GAP: u128 = 1 << 96;

/// A rule listing that the planned moves and creates are applied to. Each
/// rule has a label that grows down the listing, and the rules are indexed
/// by token and by folder, so taking a rule out, finding the rule above,
/// and finding the first or last rule of a folder cost a lookup and not a
/// walk over the listing.
struct Line {
    /// The distance between the labels of neighbors after a relabeling, at
    /// least 2, so that a label is free between two neighbors.
    gap: u128,
    /// The rules by label, which is never 0.
    rules: BTreeMap<u128, RuleToken>,
    /// The labels of each token. A listing can hold a token twice (a rule
    /// named like a marker of its folder, two equal rules without a name).
    by_token: BTreeMap<RuleToken, BTreeSet<u128>>,
    /// The labels of the rules of each folder; no set is empty.
    by_folder: BTreeMap<String, BTreeSet<u128>>,
}

impl Line {
    fn new(list: Vec<RuleToken>, gap: u128) -> Line {
        // A gap of 1 leaves no label between two rules, and an insert
        // would space the labels out for ever.
        assert!(gap >= 2, "a line needs a gap of at least 2");
        let mut line = Line {
            gap,
            rules: BTreeMap::new(),
            by_token: BTreeMap::new(),
            by_folder: BTreeMap::new(),
        };
        line.fill(list);
        line
    }

    /// Gives the rules evenly spaced labels in the order of `list`.
    fn fill(&mut self, list: Vec<RuleToken>) {
        self.rules.clear();
        self.by_token.clear();
        self.by_folder.clear();
        let mut label = 0;
        for token in list {
            label += self.gap;
            self.put(label, token);
        }
    }

    fn put(&mut self, label: u128, token: RuleToken) {
        let folder = token.0.folder.as_str();
        match self.by_folder.get_mut(folder) {
            Some(labels) => {
                labels.insert(label);
            }
            None => {
                self.by_folder
                    .insert(folder.to_string(), BTreeSet::from([label]));
            }
        }
        self.by_token
            .entry(token.clone())
            .or_default()
            .insert(label);
        self.rules.insert(label, token);
    }

    fn into_list(self) -> Vec<RuleToken> {
        self.rules.into_values().collect()
    }

    /// Takes every rule with this token out.
    fn take_out(&mut self, token: &RuleToken) {
        let Some(labels) = self.by_token.remove(token) else {
            return;
        };
        let folder = token.0.folder.as_str();
        let mut emptied = false;
        if let Some(of_folder) = self.by_folder.get_mut(folder) {
            for label in &labels {
                of_folder.remove(label);
            }
            emptied = of_folder.is_empty();
        }
        if emptied {
            self.by_folder.remove(folder);
        }
        for label in labels {
            self.rules.remove(&label);
        }
    }

    /// The label of the first rule with this token.
    fn first_of(&self, token: &RuleToken) -> Option<u128> {
        self.by_token.get(token)?.first().copied()
    }

    /// The label of the rule right above the one at `label`.
    fn above(&self, label: u128) -> Option<u128> {
        self.rules.range(..label).next_back().map(|(l, _)| *l)
    }

    fn last(&self) -> Option<u128> {
        self.rules.keys().next_back().copied()
    }

    /// The label of the first rule of a folder below `folder`.
    fn first_below(&self, folder: &str, below: &dyn Fn(&str, &str) -> bool) -> Option<u128> {
        self.by_folder
            .iter()
            .filter(|(of, _)| below(of, folder))
            .filter_map(|(_, labels)| labels.first().copied())
            .min()
    }

    /// Puts a rule right below the one at `above`, or first without one.
    fn insert_below(&mut self, above: Option<u128>, token: RuleToken) {
        let mut above = above;
        loop {
            let from = above.unwrap_or(0);
            let next = self.rules.range(from + 1..).next().map(|(l, _)| *l);
            let label = match next {
                None => from.checked_add(self.gap),
                // A small step from the rule above leaves room for the
                // rules that are then put below this one, one by one.
                Some(next) if next - from >= 2 => Some(from + ((next - from) >> 16).max(1)),
                Some(_) => None,
            };
            if let Some(label) = label {
                self.put(label, token);
                return;
            }
            // No label is free there: space the labels out again.
            let rank = self.rules.range(..=from).count() as u128;
            let list = std::mem::take(&mut self.rules).into_values().collect();
            self.fill(list);
            above = (rank > 0).then_some(rank * self.gap);
        }
    }

    /// Changes the listing into what the planned moves are expected to
    /// leave. `arranged`
    /// gives, per folder, its own named rules in the wanted order and whether
    /// each one stays. A rule that does not stay goes right below the item
    /// above it in that order. The first one goes to the top, which is the
    /// place of the first item of that folder in the listing (seen live: below
    /// the inherited rules, and above the marker of a snippet attached to the
    /// folder itself), or, when the listing has no item of the folder, right
    /// above the first rule of a folder `below` it, which was not seen. A
    /// marker in `arranged` never moves, and a rule can be put right below it.
    /// A created rule is not in the listing yet and is put in the same way.
    fn apply_moves(
        &mut self,
        collection: &str,
        arranged: &BTreeMap<Place, Vec<(ObjectKey, bool)>>,
        below: &dyn Fn(&str, &str) -> bool,
    ) {
        for (place, order) in arranged.iter().filter(|(p, _)| p.collection == collection) {
            let folder = place.container.as_str();
            let mut above: Option<RuleToken> = None;
            for (key, stays) in order {
                let token = (key.clone(), None);
                if !stays {
                    self.take_out(&token);
                    // Right below the rule above; without that rule in
                    // the listing, at the end.
                    let at = match &above {
                        Some(above) => self.first_of(above).or_else(|| self.last()),
                        None => {
                            let first = self.by_folder.get(folder).and_then(|l| l.first());
                            match first.copied().or_else(|| self.first_below(folder, below)) {
                                Some(first) => self.above(first),
                                None => self.last(),
                            }
                        }
                    };
                    self.insert_below(at, token.clone());
                }
                above = Some(token);
            }
        }
    }

    /// Changes the listing into what the creates of a rulebase without a move
    /// request leave.
    /// `appended` gives, per folder, its created rules in the order they are
    /// sent. Each one lands right below the last rule of its folder in the
    /// listing (seen live for NAT, PBF, and DoS protection rules), which can be
    /// the marker of a snippet attached to the folder (seen live for a NAT
    /// rule), or, when the listing has none, right above the first rule of a
    /// folder `below` it.
    fn apply_appends(
        &mut self,
        collection: &str,
        appended: &BTreeMap<Place, Vec<ObjectKey>>,
        below: &dyn Fn(&str, &str) -> bool,
    ) {
        for (place, keys) in appended.iter().filter(|(p, _)| p.collection == collection) {
            let folder = place.container.as_str();
            for key in keys {
                let token = (key.clone(), None);
                // A rule that is deleted and created again leaves its
                // place.
                self.take_out(&token);
                let own = self.by_folder.get(folder).and_then(|l| l.last());
                let at = match own.copied() {
                    Some(last) => Some(last),
                    None => match self.first_below(folder, below) {
                        Some(first) => self.above(first),
                        None => self.last(),
                    },
                };
                self.insert_below(at, token);
            }
        }
    }
}

#[cfg(test)]
mod line {
    use super::{Line, RuleToken, GAP};
    use crate::import::{ContainerKey, Place};
    use crate::snapshot::ObjectKey;
    use std::collections::BTreeMap;

    /// `Line::apply_moves` as it was: a scan of the listing for every rule.
    fn moves_by_scan(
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

    /// `Line::apply_appends` as it was.
    fn appends_by_scan(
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

    /// xorshift64*, seeded with a constant, so every run draws the same
    /// cases.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % n
        }
    }

    /// `Top` holds `Mid`, which holds `Low`; `Side` is below `Top` too.
    const FOLDERS: [&str; 5] = ["Top", "Mid", "Low", "Side", "Elsewhere"];

    fn below(folder: &str, defining: &str) -> bool {
        matches!(
            (folder, defining),
            ("Mid" | "Low" | "Side", "Top") | ("Low", "Mid")
        )
    }

    /// A rule of a small pool of names, so that a listing holds rules of
    /// folders above and below, snippet rules, markers under the name of a
    /// rule, and rules without a name.
    fn token(rng: &mut Rng) -> RuleToken {
        let folder = FOLDERS[rng.below(FOLDERS.len())].to_string();
        let name = match rng.below(8) {
            0 => None,
            _ => Some(format!("r{}", rng.below(7))),
        };
        let snippet = match rng.below(6) {
            0 => Some("snip".to_string()),
            _ => None,
        };
        // A rule without a name carries its content.
        let content = match (&name, rng.below(3)) {
            (None, 0) => Some("{}".to_string()),
            (None, 1) => Some("{\"a\":1}".to_string()),
            _ => None,
        };
        let key = ObjectKey {
            name,
            folder,
            snippet,
        };
        (key, content)
    }

    /// The places of two collections, each with rules that are in the
    /// listing or not (created), sometimes one of them twice.
    fn places(rng: &mut Rng, list: &[RuleToken]) -> BTreeMap<Place, Vec<(ObjectKey, bool)>> {
        let mut places = BTreeMap::new();
        for _ in 0..rng.below(4) {
            let folder = FOLDERS[rng.below(FOLDERS.len())];
            let collection = ["nat-rules", "pbf-rules"][rng.below(5) / 4];
            let mut order = Vec::new();
            for _ in 0..rng.below(7) {
                let key = match (rng.below(3), list.is_empty()) {
                    (0, _) | (_, true) => {
                        let mut key = token(rng).0;
                        if rng.below(4) > 0 {
                            key.folder = folder.to_string();
                        }
                        key
                    }
                    _ => list[rng.below(list.len())].0.clone(),
                };
                order.push((key, rng.below(3) == 0));
            }
            places.insert(Place::new(ContainerKey::folder(folder), collection), order);
        }
        places
    }

    /// The property behind the index: for every listing and every set of
    /// planned moves and creates, the indexed listing ends as the scans
    /// left it. A gap of 4 or 2 leaves room for few rules between two, so
    /// the labels are spaced out again many times in those runs.
    #[test]
    fn the_indexed_listing_ends_as_the_scans_of_the_listing_left_it() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let (mut moved_some, mut appended_some) = (0, 0);
        for case in 0..6000 {
            let list: Vec<RuleToken> = (0..rng.below(14)).map(|_| token(&mut rng)).collect();
            let arranged = places(&mut rng, &list);
            let appended: BTreeMap<Place, Vec<ObjectKey>> = places(&mut rng, &list)
                .into_iter()
                .map(|(place, order)| (place, order.into_iter().map(|(k, _)| k).collect()))
                .collect();
            let moved = moves_by_scan(list.clone(), "nat-rules", &arranged, &below);
            let wanted = appends_by_scan(moved.clone(), "nat-rules", &appended, &below);
            moved_some += usize::from(moved != list);
            appended_some += usize::from(wanted != moved);
            for gap in [GAP, 4, 2] {
                let mut line = Line::new(list.clone(), gap);
                line.apply_moves("nat-rules", &arranged, &below);
                line.apply_appends("nat-rules", &appended, &below);
                assert_eq!(line.into_list(), wanted, "case {case}, gap {gap}");
                // Each step alone, too.
                let mut line = Line::new(list.clone(), gap);
                line.apply_moves("nat-rules", &arranged, &below);
                assert_eq!(line.into_list(), moved, "moves of case {case}, gap {gap}");
                let mut line = Line::new(list.clone(), gap);
                line.apply_appends("nat-rules", &appended, &below);
                let alone = appends_by_scan(list.clone(), "nat-rules", &appended, &below);
                assert_eq!(line.into_list(), alone, "creates of case {case}, gap {gap}");
            }
        }
        // The cases are no empty ones.
        assert!(
            moved_some > 2000 && appended_some > 2000,
            "{moved_some} {appended_some}"
        );
    }

    /// A long rulebase: the created rules of one folder land below its
    /// last rule one by one, and the labels never run out.
    #[test]
    fn many_creates_in_one_folder_land_in_the_order_they_are_sent() {
        let key = |name: String, folder: &str| ObjectKey {
            name: Some(name),
            folder: folder.to_string(),
            snippet: None,
        };
        let list: Vec<RuleToken> = vec![
            (key("above".to_string(), "Top"), None),
            (key("own".to_string(), "Mid"), None),
            (key("lower".to_string(), "Low"), None),
        ];
        let keys: Vec<ObjectKey> = (0..3000).map(|n| key(format!("n{n}"), "Mid")).collect();
        let place = Place::new(ContainerKey::folder("Mid"), "nat-rules");
        let appended: BTreeMap<Place, Vec<ObjectKey>> = [(place, keys.clone())].into();
        let mut line = Line::new(list.clone(), GAP);
        line.apply_appends("nat-rules", &appended, &below);
        let mut wanted = vec![list[0].clone(), list[1].clone()];
        wanted.extend(keys.into_iter().map(|k| (k, None)));
        wanted.push(list[2].clone());
        assert_eq!(line.into_list(), wanted);
    }
}

#[cfg(test)]
mod runs {
    use super::{longest_increasing, longest_increasing_by_scan};

    /// The piles give the run the scan of every pair gave, member for
    /// member: for every list of up to seven positions out of five values,
    /// repeated values included, and for longer generated lists.
    #[test]
    fn the_piles_keep_the_run_the_scan_of_every_pair_kept() {
        let mut checked = 0;
        for len in 0..=7u32 {
            for code in 0..5usize.pow(len) {
                let mut rest = code;
                let positions: Vec<usize> = (0..len)
                    .map(|_| {
                        let digit = rest % 5;
                        rest /= 5;
                        digit
                    })
                    .collect();
                assert_eq!(
                    longest_increasing(&positions),
                    longest_increasing_by_scan(&positions),
                    "{positions:?}"
                );
                checked += 1;
            }
        }
        assert_eq!(checked, (0..=7).map(|n| 5usize.pow(n)).sum::<usize>());
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut below = |n: usize| {
            seed ^= seed >> 12;
            seed ^= seed << 25;
            seed ^= seed >> 27;
            (seed.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % n
        };
        for round in 0..400 {
            let len = 1 + below(120);
            // Few values give many ties, many values almost none.
            let values = [2, 3, 8, len, 4 * len][round % 5];
            let mut positions: Vec<usize> = (0..len).map(|_| below(values)).collect();
            if round % 7 == 0 {
                // A permutation, which is what a rulebase gives.
                positions = (0..len).collect();
                for i in (1..len).rev() {
                    positions.swap(i, below(i + 1));
                }
            }
            assert_eq!(
                longest_increasing(&positions),
                longest_increasing_by_scan(&positions),
                "{positions:?}"
            );
        }
    }
}
