//! The item loop of a pass: one pending operation, or one note, for each
//! object the comparison reports as added, changed, or deleted.

use super::containers::holds_snippet;
use super::notes::not_compared_kind;
use super::pass::{Pass, PassState};
use super::state::{key_in, HolderSwap, Kind, Pending, Rank};
use super::DependentWhy;
use crate::client::{self, Address, Collection, FolderIn, Writes};
use crate::diff::{self, Item, SharedItems, Snapshot, Which};
use crate::error::Result;
use crate::import::{
    collection_named, fresh_password, home_key, id_key, listing_of, snippet_key, target_label,
    ContainerKey, ContainerRef, ObjectAt, ObjectAtRef, Op, Place, Quiet, Target,
};
use crate::json::Value;
use crate::snapshot::{self, IdLookup, ObjectKey};
use crate::text::printable;
use std::cell::RefCell;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::sync::Arc;

/// Fields a snapshot keeps that the API's request schema does not have (see
/// "Strip keys" in CLAUDE.md). They are left out of a write body.
use crate::diff::NOT_WRITTEN;

/// The names of the own objects of a container in a collection of a
/// side, read once per pass: asking the listing again for every item
/// made a plan of many addresses quadratic.
type OwnNames = std::collections::HashMap<OwnNamesOf, BTreeSet<String>>;

/// Which listing the own names were read from.
#[derive(PartialEq, Eq, Hash)]
struct OwnNamesOf {
    /// True for the tenant side, false for the snapshot.
    live: bool,
    /// The container the listing was asked for.
    container: ContainerKey,
    collection: String,
    /// The folder or snippet name the own objects carry.
    owner: String,
}

/// What the first walk of the report finds in the items that are no object
/// to plan.
#[derive(Default)]
pub(super) struct Classified<'r> {
    /// The folders only one side has, whose objects are not planned.
    pub(super) one_sided: BTreeSet<&'r str>,
    /// The places where the comparison found the order changed.
    pub(super) reordered: Vec<Place>,
    /// The changes that are not planned, of which the walk counts those
    /// of a snippet that is not written.
    pub(super) unplanned: Unplanned<'r>,
    /// The notes of the walk, in the order of the report.
    pub(super) notes: Vec<String>,
    /// The notes among them whose kind is known, each with it.
    pub(super) quiet: Vec<(String, Quiet)>,
}

/// What the item loop plans.
#[derive(Default)]
pub(super) struct ItemPlan {
    /// What each change means for the tenant, by collection and object.
    pub(super) planned: BTreeMap<(&'static str, ObjectKey), Kind>,
    /// The operations before the plan is put in order.
    pub(super) pending: Vec<Pending>,
}

/// Listings of the two sides that the item loop reads when it first asks
/// for them and keeps for the rest of the pass.
#[derive(Default)]
struct ListingCache {
    /// The names of the own objects of a container in a collection of a
    /// side.
    own_names: OwnNames,
    /// The keys the snapshot holds in the other rulebase file of a place,
    /// each with whether that copy has a `position`.
    other_rulebase: BTreeMap<Place, BTreeMap<ObjectKey, bool>>,
    /// Where the snapshot's listing of a place has each object.
    snapshot_order: BTreeMap<Place, BTreeMap<ObjectKey, usize>>,
    /// Where the tenant's listing of a place holds each value the API
    /// takes once along a folder's line. Behind a `RefCell`, because the
    /// checks that ask it only read the planner.
    holders: RefCell<BTreeMap<Place, Rc<Holders>>>,
}

/// The objects of one listing of the tenant by the values they hold under
/// the keys of `Collection::unique_in_line`.
struct Holders {
    items: SharedItems,
    /// By key and value, the indexes of the objects that hold the value,
    /// in the order of the listing.
    at: BTreeMap<&'static str, BTreeMap<String, Vec<usize>>>,
}

impl Holders {
    fn of(c: &Collection, items: SharedItems) -> Holders {
        #[cfg(test)]
        HOLDERS_BUILT.with(|n| n.set(n.get() + 1));
        let mut at: BTreeMap<&'static str, BTreeMap<String, Vec<usize>>> = BTreeMap::new();
        for key in c.shape.unique_in_line {
            let by_value = at.entry(*key).or_default();
            for (i, v) in items.iter().enumerate() {
                if let Some(value) = v.get(key).and_then(Value::as_str) {
                    match by_value.get_mut(value) {
                        Some(holders) => holders.push(i),
                        None => {
                            by_value.insert(value.to_string(), vec![i]);
                        }
                    }
                }
            }
        }
        Holders { items, at }
    }

    /// The first object of the listing that holds `wanted` under `key` and
    /// is not the object called `name`.
    fn other(&self, c: &Collection, key: &str, wanted: &str, name: &str) -> Option<&Value> {
        let other = |v: &&Value| c.key_of(v).is_some_and(|other| other != name);
        let holders = self.at.get(key).and_then(|by_value| by_value.get(wanted));
        let mut holders = holders.into_iter().flatten().map(|i| &self.items[*i]);
        let found = holders.find(other);
        // Every test that plans checks the index against the walk of the
        // listing it replaced.
        #[cfg(test)]
        {
            let holds = |v: &&Value| v.get(key).and_then(Value::as_str) == Some(wanted);
            let walked = self.items.iter().find(|v| holds(v) && other(v));
            assert_eq!(
                found.map(std::ptr::from_ref),
                walked.map(std::ptr::from_ref)
            );
        }
        found
    }
}

#[cfg(test)]
thread_local! {
    static HOLDERS_BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many indexes of held values the passes on this thread built since
/// the last call.
#[cfg(test)]
pub(in crate::import) fn holder_indexes_built() -> usize {
    HOLDERS_BUILT.with(std::cell::Cell::take)
}

/// Changes the item loop does not plan where it meets them.
#[derive(Default)]
pub(super) struct Unplanned<'r> {
    /// Changes seen in the listing of the folder that defines the object.
    pub(super) at_home: BTreeSet<(&'static str, ObjectKey)>,
    /// Changes seen only in the copy a folder below it lists.
    pub(super) away: Vec<(&'static str, &'r ObjectKey)>,
    /// Changes seen only in the copy a folder lists of a snippet's object.
    pub(super) snippet_away: Vec<(&'static str, ObjectKey)>,
    /// Differences in the objects of each snippet that is not written, an
    /// order change included.
    pub(super) snippet_changes: BTreeMap<(&'r str, &'static str), usize>,
    /// Changes to objects without a name, by place.
    pub(super) nameless: BTreeMap<Place, usize>,
}

/// Indexes of the report that the item loop asks for every item.
pub(super) struct ReportIndex<'r> {
    /// The places of a collection whose new entries the server names where
    /// the snapshot holds an entry the tenant lacks.
    unmatched_entries: BTreeSet<(&'r str, &'r str)>,
    /// The own objects of a folder that the comparison reports as deleted.
    doomed: BTreeSet<ObjectAtRef<'r>>,
    /// Own folder objects this plan updates, with the snapshot's value.
    updated_to: BTreeMap<ObjectAtRef<'r>, &'r Value>,
}

impl<'r> ReportIndex<'r> {
    /// Reads the indexes from the report.
    pub(super) fn of(report: &'r diff::Report) -> ReportIndex<'r> {
        // The places of a collection whose new entries the server names where
        // the snapshot holds an entry the tenant lacks. `diff` has paired the
        // entries that differ only in their name already, so an entry the
        // tenant holds there may still be one made by hand after the note.
        let unmatched_entries: BTreeSet<(&str, &str)> = report
            .items
            .iter()
            .filter_map(|item| match item {
                Item::Added { place, .. }
                    if client::collection_named(place.collection)
                        .is_some_and(|(_, c)| c.shape.server_named) =>
                {
                    Some((place.folder.as_str(), place.collection))
                }
                _ => None,
            })
            .collect();
        // The own objects of a folder that the comparison reports as deleted.
        let doomed: BTreeSet<ObjectAtRef> = report
            .items
            .iter()
            .filter_map(|item| match item {
                Item::Deleted { place, key, .. }
                    if place.scope == diff::Scope::Folder
                        && key.object.folder == place.folder
                        && key.object.snippet.is_none() =>
                {
                    Some(ObjectAtRef::new(
                        ContainerRef::of(&place.folder),
                        place.collection,
                        key.object.name.as_deref()?,
                    ))
                }
                _ => None,
            })
            .collect();
        // Own folder objects this plan updates, with the snapshot's value: an
        // update that moves a unique value (a port) away frees it, though only
        // once it is sent.
        let updated_to: BTreeMap<ObjectAtRef, &Value> = report
            .items
            .iter()
            .filter_map(|item| match item {
                Item::Modified {
                    place, key, after, ..
                } if place.scope == diff::Scope::Folder
                    && key.object.folder == place.folder
                    && key.object.snippet.is_none() =>
                {
                    Some((
                        ObjectAtRef::new(
                            ContainerRef::of(&place.folder),
                            place.collection,
                            key.object.name.as_deref()?,
                        ),
                        after,
                    ))
                }
                _ => None,
            })
            .collect();
        ReportIndex {
            unmatched_entries,
            doomed,
            updated_to,
        }
    }
}

/// What the item loop reads.
pub(super) struct ItemPlanner<'c, 'a, 'r> {
    pass: Pass<'c, 'a>,
    index: &'c ReportIndex<'r>,
    /// The folders only one side has, whose objects are not planned.
    one_sided: &'c BTreeSet<&'r str>,
    cache: ListingCache,
    /// The changes that are counted or noted and not planned.
    unplanned: Unplanned<'r>,
    plan: ItemPlan,
}

/// The note of an update that is not planned because the two objects
/// differ only in what a write of the collection leaves out.
fn unsent_fields_note(c: &Collection, label: &str) -> String {
    let empties = c
        .write
        .unsent_when_empty
        .iter()
        .chain(c.write.unsent_empty_objects)
        .map(|k| format!("{k} (when empty)"))
        .chain(
            c.write
                .unsent_when_false
                .iter()
                .map(|k| format!("{k} (when false)")),
        );
    let left_out: Vec<String> = NOT_WRITTEN
        .iter()
        .chain(snapshot::STRIP_KEYS)
        .chain(c.canon.strip)
        .chain(c.write.server_kept)
        .map(|k| k.to_string())
        .chain(empties)
        .chain(
            c.write
                .unsent_defaults
                .iter()
                .map(|(k, text)| format!("{k} (when it is `{text}`)")),
        )
        .chain(
            c.write
                .unsent_words
                .iter()
                .map(|(k, word)| format!("{k} (when it is `{word}` alone)")),
        )
        .chain(c.write.sent_entries.map(
            |client::SentEntries {
                 path,
                 names,
                 noun: what,
             }| { format!("the {what} under {path} but {}", names.join(", ")) },
        ))
        .chain((!c.write.only_sends.is_empty()).then(|| {
            let sent: Vec<&str> = c.write.only_sends.iter().map(|(k, _)| *k).collect();
            format!("every field but {}", sent.join(", "))
        }))
        .collect();
    format!(
        "{label}: differs only in fields a write does not send ({}){}; not \
         planned",
        left_out.join(", "),
        match c.canon.sets.is_empty() {
            true => "",
            false => " or in the order of set members",
        }
    )
}

impl<'c, 'a, 'r> ItemPlanner<'c, 'a, 'r> {
    /// A planner over the index of one report. `unplanned` holds what the
    /// first walk of the report counted already.
    pub(super) fn new(
        pass: Pass<'c, 'a>,
        index: &'c ReportIndex<'r>,
        one_sided: &'c BTreeSet<&'r str>,
        unplanned: Unplanned<'r>,
    ) -> Self {
        ItemPlanner {
            pass,
            index,
            one_sided,
            cache: ListingCache::default(),
            unplanned,
            plan: ItemPlan::default(),
        }
    }

    /// Plans every added, changed, or deleted object of the report. Returns
    /// the planned operations and the changes that were only counted.
    pub(super) fn plan_items(
        mut self,
        report: &'r diff::Report,
        st: &mut PassState,
    ) -> Result<(ItemPlan, Unplanned<'r>)> {
        for item in &report.items {
            self.plan_item(item, st)?;
        }
        Ok((self.plan, self.unplanned))
    }

    /// Plans one item of the report: a pending operation, a note, a count,
    /// or nothing.
    fn plan_item(&mut self, item: &'r Item, st: &mut PassState) -> Result<()> {
        let Some(l) = self.locate(item, st) else {
            return Ok(());
        };
        if self.snippet_copy(&l, st) || self.inherited_copy(&l, st) {
            return Ok(());
        }
        self.unplanned
            .at_home
            .insert((l.place.collection, l.object.clone()));
        let s = self.subject(l);
        if let Some(note) = self.registry_refusal(&s) {
            st.note_once(note);
            return Ok(());
        }
        if self.marker(&s, st)?
            || self.shared_name_swap(&s, st)?
            || self.rulebase_change(&s, st)?
            || self.held_back(&s, st)
        {
            return Ok(());
        }
        self.write(s, st)
    }

    /// Finds where an item is planned: the container, the key there, and the
    /// name. `None` for an item that is not planned as an object, which is
    /// counted or reported here where that is due.
    fn locate(&mut self, item: &'r Item, st: &mut PassState) -> Option<Located<'r>> {
        let cx = self.pass.cx;
        let one_sided = self.one_sided;
        let at_home = &mut self.unplanned.at_home;
        let snippet_changes = &mut self.unplanned.snippet_changes;
        let nameless = &mut self.unplanned.nameless;
        let (place, key, kind, change) = match item {
            Item::Added {
                place, key, value, ..
            } => (place, key, Kind::Create, Change::Added { value }),
            Item::Modified {
                place,
                key,
                before,
                after,
            } => (place, key, Kind::Update, Change::Modified { before, after }),
            Item::Deleted {
                place, key, value, ..
            } => (place, key, Kind::Delete, Change::Deleted { value }),
            _ => return None,
        };
        let in_snippet = place.scope == diff::Scope::Snippet;
        // Tenant-level objects are planned in `plan_tenant`.
        if place.scope == diff::Scope::Tenant {
            return None;
        }
        // No name of SCM holds a NUL character, and the planner keeps the
        // objects of a snippet under a key that starts with one.
        let nul = |text: Option<&str>| text.is_some_and(|t| t.contains('\u{0}'));
        if nul(Some(&key.object.folder)) || nul(key.object.snippet.as_deref()) {
            st.problems.push(format!(
                "an object of {} in {} has a NUL character in its `folder` or `snippet` value, \
                 which no name of SCM has",
                place.collection,
                match in_snippet {
                    true => format!("snippet {}", printable(&place.folder)),
                    false => format!("folder {}", printable(&place.folder)),
                }
            ));
            return None;
        }
        if in_snippet && !cx.written_snippet(&place.folder) {
            let subject = (place.folder.as_str(), place.collection);
            *snippet_changes.entry(subject).or_default() += 1;
            at_home.insert((
                place.collection,
                ObjectKey {
                    name: key.object.name.clone(),
                    folder: snippet_key(&place.folder),
                    snippet: None,
                },
            ));
            return None;
        }
        if !in_snippet && one_sided.contains(place.folder.as_str()) {
            return None;
        }
        // The container the object is planned in, and its key there.
        let folder_key = match in_snippet {
            true => ContainerKey::snippet(&place.folder),
            false => ContainerKey::folder(place.folder.as_str()),
        };
        let object = match in_snippet {
            true => ObjectKey {
                name: key.object.name.clone(),
                folder: folder_key.as_str().to_string(),
                snippet: None,
            },
            false => key.object.clone(),
        };
        let Some(name) = key.object.name.clone().filter(|_| key.content.is_none()) else {
            *nameless
                .entry(Place::new(folder_key.clone(), place.collection))
                .or_default() += 1;
            return None;
        };
        Some(Located {
            change,
            place,
            key,
            kind,
            in_snippet,
            folder_key,
            object,
            name,
        })
    }

    /// The write part of a located object that is planned where it is: its
    /// collection, the target of its operation, and how a note names it.
    fn subject(&self, loc: Located<'r>) -> Subject<'r> {
        let (c_index, c) = collection_named(loc.place.collection);
        let at = Target {
            collection: c.name,
            folder: loc.folder_key.as_str().to_string(),
            name: loc.name.clone(),
            tenant: None,
        };
        let label = target_label(&at);
        // Some collections know a folder only by the name the folders
        // listing gives it (`Prisma Access` for `Shared`): a create with the
        // config name is refused and one with the listed name is accepted
        // (seen live). The body of a write there carries the listed name,
        // and the plan prints it that way.
        let sent_folder = match c.list.listed_folder_name && !loc.in_snippet {
            true => self
                .pass
                .inp
                .live
                .manifest()
                .folder(&loc.place.folder)
                .and_then(|f| f.listed_as.clone()),
            false => None,
        };
        Subject {
            loc,
            c_index,
            c,
            at,
            label,
            sent_folder,
        }
    }

    /// Handles the copy a folder lists of a snippet's object. True when the
    /// item is such a copy, which is planned where the snippet holds it.
    fn snippet_copy(&mut self, s: &Located<'r>, st: &mut PassState) -> bool {
        let change = s.change;
        let place = s.place;
        let in_snippet = s.in_snippet;
        let object = &s.object;
        let name = &s.name;
        let live = self.pass.inp.live;
        let snap = self.pass.inp.snap;
        let cx = self.pass.cx;
        let snippet_away = &mut self.unplanned.snippet_away;
        // The copy a folder lists of a snippet's object. The object is
        // compared, and planned or noted, where the snippet holds it.
        if let Some(snippet) = object.snippet.as_deref().filter(|_| !in_snippet) {
            // A new folder lists what it inherits, which is no change.
            if cx.is_new_folder(&place.folder) && !cx.has_attached_final(&place.folder, snippet) {
                return true;
            }
            let at_snippet = holds_snippet(snap, snippet)
                && (holds_snippet(live, snippet) || cx.new_snippets.contains(snippet));
            if !at_snippet {
                st.note_once(format!(
                    "{}/{} (snippet {}): defined in a snippet whose objects this import does \
                     not compare; not planned",
                    place.collection,
                    printable(name),
                    printable(snippet)
                ));
                return true;
            }
            // The folder lists the snippet's objects on one side only when
            // the snippet is attached on one side only.
            let wanted = cx.attached_in_snapshot(&place.folder, snippet);
            let will = cx.will_be_attached(&place.folder, snippet);
            if wanted != will {
                let (with, without) = match wanted {
                    true => (snap.shown(), "the tenant after this plan"),
                    false => ("the tenant after this plan", snap.shown()),
                };
                st.note_once(format!(
                    "{} (snippet {}): {with} has this snippet attached to the folder or to one \
                     above it and {without} does not, so the folder's copies of the snippet's \
                     objects differ; nothing is planned for them",
                    printable(&place.folder),
                    printable(snippet)
                ));
                return true;
            }
            // The plan attaches or detaches the snippet as the snapshot
            // has it, and the copies come and go with that.
            if cx.was_attached(&place.folder, snippet) != will {
                return true;
            }
            let unsent_only = match change {
                Change::Modified { before, after } => {
                    let c = collection_named(place.collection).1;
                    comparable(c, before) == comparable(c, after)
                }
                Change::Added { .. } | Change::Deleted { .. } => false,
            };
            if !unsent_only {
                snippet_away.push((place.collection, home_key(object.clone())));
            }
            return true;
        }
        false
    }

    /// Handles the copy a folder lists of an object a folder above defines.
    /// True when the item is such a copy.
    fn inherited_copy(&mut self, s: &Located<'r>, st: &mut PassState) -> bool {
        let change = s.change;
        let place = s.place;
        let key = s.key;
        let kind = s.kind;
        let in_snippet = s.in_snippet;
        let object = &s.object;
        let name = &s.name;
        let snap = self.pass.inp.snap;
        let cx = self.pass.cx;
        let tree = &self.pass.cx.tree;
        let away = &mut self.unplanned.away;
        // A new folder lists what it inherits, which is no change.
        if !in_snippet && object.folder != place.folder && cx.is_new_folder(&place.folder) {
            return true;
        }
        if !in_snippet && key.object.folder != place.folder {
            if !cx.compared(ContainerRef::of(&key.object.folder)) {
                st.note_once(format!(
                    "{}/{} (folder {}): defined in a folder this import does not cover; \
                     not planned",
                    place.collection,
                    printable(name),
                    printable(&key.object.folder)
                ));
            } else if kind == Kind::Create && !tree.sees(&place.folder, &key.object.folder) {
                st.note_once(format!(
                    "{}/{} (folder {}): {} lists it in folder {}, which is not below {} in the \
                     tenant, so {} will not have it",
                    place.collection,
                    printable(name),
                    printable(&key.object.folder),
                    snap.shown(),
                    printable(&place.folder),
                    printable(&key.object.folder),
                    printable(&place.folder)
                ));
            } else {
                let unsent_only = match change {
                    Change::Modified { before, after } => {
                        let c = collection_named(place.collection).1;
                        comparable(c, before) == comparable(c, after)
                    }
                    Change::Added { .. } | Change::Deleted { .. } => false,
                };
                if !unsent_only {
                    away.push((place.collection, &key.object));
                }
            }
            return true;
        }
        false
    }

    /// The note for an object the registry says is not written this way: a
    /// collection that is never written, a request the API or scmuggler does
    /// not have, or a name no request can carry. `None` when it can be planned.
    fn registry_refusal(&self, s: &Subject) -> Option<String> {
        let kind = s.loc.kind;
        let in_snippet = s.loc.in_snippet;
        let name = &s.loc.name;
        let c = s.c;
        let label = &s.label;
        let live = self.pass.inp.live;
        let snap = self.pass.inp.snap;
        if let Writes::Never(why) = c.write.writes {
            return Some(format!(
                "{label}: scmuggler never writes {} ({why}); not planned",
                c.name
            ));
        }
        // A settings object the API can only replace is neither created
        // nor deleted.
        if c.write.address == Address::Whole && kind != Kind::Update {
            return Some(format!(
                "{label}: only {} holds it, and the API has no request that creates or deletes \
                 it; not planned",
                match kind {
                    Kind::Create => snap.shown(),
                    _ => live.shown(),
                }
            ));
        }
        // Settings that their folder names have no request for a snippet.
        if c.write.address == Address::Folder && in_snippet {
            return Some(format!(
                "{label}: the API changes {} by the folder that holds them, and scmuggler has \
                 no request for those of a snippet; not planned",
                c.name
            ));
        }
        // An object that is written by name has no request for a snippet
        // (none was ever sent), also not the delete by id.
        if c.write.address == Address::Name && in_snippet && kind == Kind::Delete {
            return Some(format!(
                "{label}: scmuggler has no delete request for an object of {} in a snippet; \
                 not planned",
                c.name
            ));
        }
        // The path of such a collection answers HTTP 404 in this tenant
        // (`ScmClient::serves`), so a write to it would stop an apply.
        if kind != Kind::Delete && live.does_not_serve(c.name) {
            return Some(format!(
                "{label}: the tenant does not serve {} (its path answers HTTP 404), so the \
                 object cannot be written there; not planned",
                c.name
            ));
        }
        if let (Kind::Create, Some(why)) = (kind, c.write.no_create) {
            return Some(format!(
                "{label}: the tenant holds no such object, and {why}; not planned"
            ));
        }
        if let (Kind::Delete, Some(why)) = (kind, c.write.no_delete) {
            return Some(format!(
                "{label}: the snapshot holds no such object, and {why}; not planned"
            ));
        }
        // A name that differs from another only in whitespace at an end
        // reads as that other in a plan line.
        if kind == Kind::Create
            && c.write.address == Address::Name
            && client::is_usable_name(name)
            && name != name.trim()
        {
            return Some(format!(
                "{label}: its name begins or ends with whitespace, and a request for {} names \
                 its object by name; not planned",
                c.name
            ));
        }
        if c.write.address == Address::Name && !client::is_usable_name(name) {
            return Some(format!(
                "{label}: its name is empty, and a request for {} names its object by name; \
                 not planned",
                c.name
            ));
        }
        None
    }

    /// Handles a snippet marker, which comes and goes with the attachment of
    /// its snippet and is never written. True when the item is one.
    fn marker(&self, s: &Subject, st: &mut PassState) -> Result<bool> {
        let change = s.loc.change;
        let place = s.loc.place;
        let kind = s.loc.kind;
        let in_snippet = s.loc.in_snippet;
        let name = &s.loc.name;
        let c = s.c;
        let label = &s.label;
        let live = self.pass.inp.live;
        let snap = self.pass.inp.snap;
        let cx = self.pass.cx;
        // A marker stands for the rules of a snippet attached to the folder.
        let marker = c.is_ordered()
            && !in_snippet
            && match change {
                Change::Added { value } => snap.manifest().is_marker(value, &place.folder),
                Change::Deleted { value } => live.manifest().is_marker(value, &place.folder),
                Change::Modified { before, after } => {
                    live.manifest().is_marker(before, &place.folder)
                        || snap.manifest().is_marker(after, &place.folder)
                }
            };
        // A marker comes and goes with the attachment of its snippet. When
        // this plan attaches or detaches that snippet as the snapshot has
        // it, the marker follows and there is nothing to say.
        let follows = match (kind, cx.attached_after.get(place.folder.as_str())) {
            (Kind::Create, Some(snippets)) => snippets.contains(name),
            (Kind::Delete, Some(snippets)) => !snippets.contains(name),
            _ => false,
        };
        if marker && follows {
            // A marker that comes with a new folder is the first item of
            // that folder (the order check knows it). One that comes to a
            // folder the tenant has gets a place this plan cannot know or
            // change, because it has no id before the folder is written.
            let arrives = kind == Kind::Create
                && !cx.is_new_folder(&place.folder)
                && !cx.has_attached_before(&place.folder, name.as_str());
            let own_rules = || -> Result<bool> {
                let wanted = listing_of(snap, &place.folder, c.name)?.unwrap_or_default();
                Ok(wanted.iter().any(|v| {
                    v.get("folder").and_then(Value::as_str) == Some(place.folder.as_str())
                        && v.get("snippet").is_none()
                        && !snap.manifest().is_marker(v, &place.folder)
                }))
            };
            if arrives && own_rules()? {
                st.note_once(format!(
                    "{}/{}: this plan attaches the snippet {} to the folder, and where the API \
                     puts the marker of a newly attached snippet among the rules of the folder \
                     was never seen, so the rules are not arranged around it; run the import \
                     again after this plan was applied",
                    printable(&place.folder),
                    c.name,
                    printable(name)
                ));
            }
            return Ok(true);
        }
        if marker {
            st.note_once(format!(
                "{label}: marks where the rules of the snippet {} sit in this rulebase, and it \
                 comes and goes with the attachment of that snippet, which this plan does not \
                 change, so it is not {}",
                printable(name),
                match kind {
                    Kind::Create => "created",
                    Kind::Update => "updated",
                    Kind::Delete => "deleted",
                }
            ));
            return Ok(true);
        }
        Ok(false)
    }

    /// The own objects of this container that a side lists in a
    /// collection under this name. A snippet's own listing holds them
    /// with `snippet` and no `folder`.
    fn own(&mut self, s: &Located, side: &Snapshot, collection: &str) -> Result<bool> {
        let place = s.place;
        let in_snippet = s.in_snippet;
        let folder_key = &s.folder_key;
        let name = &s.name;
        let live = self.pass.inp.live;
        let own_names = &mut self.cache.own_names;
        let cached = OwnNamesOf {
            live: std::ptr::eq(side, live),
            container: folder_key.clone(),
            collection: collection.to_string(),
            owner: place.folder.clone(),
        };
        if let Some(names) = own_names.get(&cached) {
            return Ok(names.contains(name.as_str()));
        }
        let listing = listing_of(side, folder_key.as_str(), collection)?.unwrap_or_default();
        let (here, elsewhere) = match in_snippet {
            true => ("snippet", "folder"),
            false => ("folder", "snippet"),
        };
        let names: BTreeSet<String> = listing
            .iter()
            .filter(|v| {
                v.get(here).and_then(Value::as_str) == Some(place.folder.as_str())
                    && v.get(elsewhere).is_none()
                    && !side.manifest().is_marker(v, &place.folder)
            })
            .filter_map(|v| v.get("name").and_then(Value::as_str).map(str::to_string))
            .collect();
        let found = names.contains(name.as_str());
        own_names.insert(cached, names);
        Ok(found)
    }

    /// Leaves an object alone that the snapshot holds in one collection and
    /// the tenant in another that shares its names. True when it is one.
    fn shared_name_swap(&mut self, s: &Subject, st: &mut PassState) -> Result<bool> {
        let kind = s.loc.kind;
        let folder_key = &s.loc.folder_key;
        let name = &s.loc.name;
        let c = s.c;
        let live = self.pass.inp.live;
        let snap = self.pass.inp.snap;
        let mut own = |side: &Snapshot, collection: &str| self.own(&s.loc, side, collection);
        // An object that the snapshot holds in one collection and the
        // tenant in another collection that shares its names (an address
        // that became an address group) can be neither created, while the
        // old object exists, nor swapped in one request. Both are left.
        // The API was asked for a folder; a snippet is taken to behave the
        // same.
        if kind != Kind::Update {
            let shared = client::SHARED_NAMES.iter().filter(|g| g.contains(&c.name));
            let mut swapped: Option<(&str, &str)> = None;
            for other in shared.flat_map(|g| g.iter()).filter(|o| **o != c.name) {
                // (the collection the tenant holds it in, the one wanted)
                let (held, wanted) = match kind {
                    Kind::Create => (*other, c.name),
                    _ => (c.name, *other),
                };
                if own(live, held)? && own(snap, wanted)? && !own(live, wanted)? {
                    swapped = Some((held, wanted));
                }
            }
            if let Some((held, wanted)) = swapped {
                let shown = folder_key.as_ref().shown();
                let name = printable(name);
                st.note_once(format!(
                    "{shown}/{wanted}/{name}: the tenant holds an object of this name in {held}, \
                     and the API refuses a create under a name that {held} still holds (seen \
                     live: `is already in use`); nothing is planned for either. Delete the \
                     object in the tenant by hand, after removing whatever names it there, and \
                     run the import again"
                ));
                st.left_in_place.insert(
                    format!("{shown}/{held}/{name}"),
                    format!(
                        "is left in place because the snapshot holds an object of that name in \
                         {wanted}, and the API refuses that create while the old object exists"
                    ),
                );
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Leaves out the create or delete of a rule whose other rulebase stands
    /// in the way. True when the item is left out.
    fn rulebase_change(&mut self, s: &Subject, st: &mut PassState) -> Result<bool> {
        let kind = s.loc.kind;
        let in_snippet = s.loc.in_snippet;
        let folder_key = &s.loc.folder_key;
        let name = &s.loc.name;
        let c = s.c;
        let label = &s.label;
        let live = self.pass.inp.live;
        let held_back = self.pass.inp.held_back;
        let scope = self.pass.scope;
        let mut own = |side: &Snapshot, collection: &str| self.own(&s.loc, side, collection);
        // A rule name is unique over both rulebases of a folder (seen
        // live). A snippet has one list of rules per path.
        if let Some(other) = c.other_rulebase().filter(|_| !in_snippet) {
            let (created_in, deleted_from) = match kind {
                Kind::Create => (c.name, other.name),
                _ => (other.name, c.name),
            };
            let pair = ObjectAtRef::new(folder_key.as_ref(), created_in, name);
            let held = held_back.rules.get(pair.key());
            if let Some(why) = held.filter(|_| kind != Kind::Update) {
                st.note_once(format!(
                    "{}/{created_in}/{}: the tenant holds this rule in {deleted_from}, and it \
                     would be deleted there before it is created here; {why}. Neither the \
                     delete nor the create is planned",
                    folder_key.as_ref().shown(),
                    printable(name)
                ));
                return Ok(true);
            }
            // The rule the tenant holds in the other rulebase stays when
            // that rulebase is not part of this import.
            let left_out = !scope.in_scope.iter().any(|s| s.name == other.name);
            if kind == Kind::Create && left_out && own(live, other.name)? {
                st.note_once(format!(
                    "{label}: the tenant holds a rule of this name in {}, which this import \
                     leaves out (--collection), and the API refuses a rule under a name the \
                     other rulebase holds; not planned (name both rulebases)",
                    other.name
                ));
                return Ok(true);
            }
            // A converted import never deletes, so the rule the tenant holds
            // in the other rulebase stays and the create would be refused.
            if kind == Kind::Create && scope.converted && own(live, other.name)? {
                st.note_once(format!(
                    "{label}: the tenant holds a rule of this name in {}, and the API refuses a \
                     rule under a name the other rulebase holds; an import of a converted \
                     snapshot never deletes, so this create is not planned (rename or delete \
                     the tenant's rule by hand)",
                    other.name
                ));
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Leaves out what an earlier pass held back: the holder of a value that
    /// stays, and a write that names an object this plan does not create.
    /// True when the item is left out.
    fn held_back(&self, s: &Subject, st: &mut PassState) -> bool {
        let kind = s.loc.kind;
        let folder_key = &s.loc.folder_key;
        let name = &s.loc.name;
        let c = s.c;
        let label = &s.label;
        let held_back = self.pass.inp.held_back;
        let this = ObjectAt::new(folder_key.clone(), c.name, name.as_str());
        // The holder of a value whose delete an earlier pass could not send
        // right before the create that needs the value: it stays, and the
        // note of that create says so.
        if kind == Kind::Delete && held_back.kept_holders.contains(&this) {
            return true;
        }
        // A write that names an object this plan does not create would be
        // refused (seen live), so it is left out with it.
        if let Some(d) = held_back
            .dependents
            .get(&this)
            .filter(|_| kind != Kind::Delete)
        {
            if kind == Kind::Create && c.rulebase().is_some() {
                st.rules_left.push(label.clone());
            }
            match d.why {
                DependentWhy::Shadowed => {
                    st.note_held(format!(
                        "{label}: its `{}` names `{}`, which {}; creating this would make it use \
                     the tenant's object, so this {} is not planned either",
                        d.field,
                        printable(&d.names),
                        d.cause,
                        match kind {
                            Kind::Create => "create",
                            _ => "update",
                        }
                    ));
                    let names = format!(
                        "its `{}` names `{}`, which {}",
                        d.field,
                        printable(&d.names),
                        d.cause
                    );
                    match kind {
                        Kind::Create => st.not_created.insert(this, names),
                        _ => st.not_updated.insert(label.clone(), names),
                    };
                }
                DependentWhy::Keyless => {
                    let names = format!(
                        "its `{}` names `{}`, which the tenant will hold without its private key",
                        d.field,
                        printable(&d.names)
                    );
                    st.note_held(format!(
                        "{label}: {names}, and the field needs the key ({}), so this {} is not \
                     planned either",
                        d.cause,
                        match kind {
                            Kind::Create => "create",
                            _ => "update",
                        }
                    ));
                    match kind {
                        Kind::Create => st.not_created.insert(this, names),
                        _ => st.not_updated.insert(label.clone(), names),
                    };
                }
                DependentWhy::NotCreated => {
                    let names = format!(
                        "its `{}` names `{}`, which this plan does not create",
                        d.field,
                        printable(&d.names)
                    );
                    st.note_held(format!(
                "{label}: {names} ({}); the API refuses a write that names an object the tenant \
                 does not have, so this {} is not planned either",
                d.cause,
                match kind {
                    Kind::Create => "create",
                    _ => "update",
                }
            ));
                    if kind == Kind::Create {
                        st.not_created.insert(this, names);
                    } else {
                        st.not_updated
                            .insert(label.clone(), format!("{names} ({})", d.cause));
                    }
                }
            }
            return true;
        }
        false
    }

    /// Builds the operation of an object that is planned and adds it to the
    /// pending operations, or notes why it is not planned.
    fn write(&mut self, s: Subject<'r>, st: &mut PassState) -> Result<()> {
        let mut sent_old: Option<Value> = None;
        let mut after_delete: Option<HolderSwap> = None;
        let (draft, value) = match s.loc.change {
            Change::Added { value } => {
                let Some((draft, holder)) = self.create(&s, value, st)? else {
                    return Ok(());
                };
                after_delete = holder;
                (draft, value)
            }
            Change::Modified { before, after } => {
                let Some(draft) = self.update(&s, before, after, st)? else {
                    return Ok(());
                };
                (draft, after)
            }
            Change::Deleted { value } => {
                let Some((draft, sent)) = self.delete(&s, value, st) else {
                    return Ok(());
                };
                sent_old = sent;
                (draft, value)
            }
        };
        self.push(s, draft, value, (sent_old, after_delete))
    }

    /// The id an update or a delete names its object by, or a problem. Only
    /// a collection that is addressed by id needs one.
    fn id(&self, s: &Subject, problems: &mut Vec<String>, verb: &str) -> Option<String> {
        let object = &s.loc.object;
        let c = s.c;
        let label = &s.label;
        let ids = self.pass.inp.ids;
        match ids.get(c.name, &id_key(object)) {
            _ if c.write.address != Address::Id && !(c.write.delete_by_id && verb == "delete") => {
                Some(String::new())
            }
            IdLookup::Known(id) if !client::is_uuid(id) => {
                problems.push(format!(
                    "cannot {verb} {label}: the id the tenant listed for it is not a UUID"
                ));
                None
            }
            IdLookup::Known(id) => Some(id.to_string()),
            IdLookup::Unknown => {
                problems.push(format!(
                    "cannot {verb} {label}: the tenant listed it without an id"
                ));
                None
            }
            IdLookup::Ambiguous => {
                problems.push(format!(
                    "cannot {verb} {label}: the tenant listed more than one id for it"
                ));
                None
            }
        }
    }

    /// Builds the create of an added object. `None` when it is not planned,
    /// with a note. Next to the operation it gives the holder of a value
    /// the object needs, when the delete of that holder goes first.
    fn create(
        &mut self,
        s: &Subject,
        value: &Value,
        st: &mut PassState,
    ) -> Result<Option<(Draft, Option<HolderSwap>)>> {
        if !self.creatable(s, value, st)? {
            return Ok(None);
        }
        let Some(after_delete) = self.unique_value(s, value, st)? else {
            return Ok(None);
        };
        let this = ObjectAt::new(s.loc.folder_key.clone(), s.c.name, s.loc.name.as_str());
        let c = s.c;
        let label = &s.label;
        let as_sent = |body: Value| s.as_sent(body);
        let unwritable = |body: &Value| s.unwritable(body);
        let Some(mut body) = body(c, value) else {
            st.note_once(format!(
                "{label}: an object of the predefined catalog (`snippet: {}`), which \
                 scmuggler never writes; not planned",
                crate::scope::PREDEFINED_SNIPPET
            ));
            return Ok(None);
        };
        // A secret the API never gives out (the password of a
        // local user): a new object gets a fresh one, which an
        // apply writes to a file before it sends anything.
        // Whatever the snapshot holds there is never used: a text
        // in the form of a made password that someone typed into
        // a file is no password of this run.
        if let (Some(key), Some(fields)) = (c.secret.new_secret, body.as_object_mut()) {
            fields.insert(key.to_string(), Value::from(fresh_password()));
        }
        // What the server assigns to an object of its own tenant is
        // no part of a new object.
        if let Some(fields) = body.as_object_mut() {
            for key in c.write.server_kept {
                fields.remove(*key);
            }
        }
        if let Some(note) = unwritable(&body) {
            st.note_unwritable(c.holds_unsendable_secret(&body), note);
            // What names it is left out too, and says why.
            let why = match c.holds_unsendable_secret(&body) {
                true => "it holds a secret the snapshot does not have in a form that can be sent",
                false => "a write request cannot carry it",
            };
            st.not_created.insert(this, why.to_string());
            return Ok(None);
        }
        s.note_hosts("create", None, &body, st);
        let body = as_sent(body);
        Ok(Some((Draft::Create { body }, after_delete)))
    }

    /// The checks of a create that need no listing of the tenant: a rule
    /// without content, a rule whose rulebase the snapshot does not say, and
    /// an entry the server names. False when the create is not planned.
    fn creatable(&mut self, s: &Subject, value: &Value, st: &mut PassState) -> Result<bool> {
        let place = s.loc.place;
        let key = s.loc.key;
        let in_snippet = s.loc.in_snippet;
        let c = s.c;
        let label = &s.label;
        let snap = self.pass.inp.snap;
        let other_rulebase = &mut self.cache.other_rulebase;
        let stub_note = |verb: &str| s.stub_note(verb);
        if is_stub(c, value) {
            st.note_once(stub_note("created"));
            return Ok(false);
        }
        // A snapshot that an older version converted can hold
        // config in a place no request stores (the decryption
        // exclusions inside the decryption settings). The create
        // goes out without it, and the plan says so.
        if snap.manifest().converted_from.is_some() {
            for key in c.canon.strip.iter().filter(|k| k.contains('.')) {
                if snapshot::holds_strip_key(value, key) {
                    st.note_once(format!(
                        "{label}: its `{key}` is not written, because a request does \
                         not store it. This snapshot was converted by an older \
                         version of scmuggler; convert the Panorama config again to \
                         get that config as objects of its own"
                    ));
                }
            }
        }
        // A snippet has one list of rules per rulebase path.
        if let Some((own, other)) = rulebases(c).filter(|_| !in_snippet) {
            let marked = value.get("position").and_then(Value::as_str);
            if marked.is_some_and(|p| p != own) {
                st.note_once(format!(
                    "{label}: the snapshot holds this rule with `position: {}` in the \
                     file of the {own} rulebase (an export from before roadmap item 9 \
                     wrote a merged listing into both files), so it is not created",
                    printable(marked.unwrap_or_default())
                ));
                return Ok(false);
            }
            // A rule is in one rulebase, so a copy without a
            // `position` says nothing when the snapshot holds the
            // rule in both files, whatever its manifest records.
            // A copy that is marked for its own file is created.
            let there = Place::new(ContainerKey::folder(place.folder.as_str()), other);
            let keys = match other_rulebase.entry(there) {
                Entry::Occupied(read) => read.into_mut(),
                Entry::Vacant(unread) => unread.insert(
                    snap.shared_listing(&place.folder, other)?
                        .unwrap_or_default()
                        .iter()
                        .map(|v| {
                            let key = ObjectKey::keyed(other, v, &place.folder);
                            (key, v.get("position").is_some())
                        })
                        .collect(),
                ),
            };
            let twin = keys.get(&key.object).copied();
            if let (None, Some(twin_marked)) = (marked, twin) {
                st.note_once(match twin_marked {
                    false => format!(
                        "{label}: {} holds this rule in both rulebase files (an export \
                         from before the review fixes of roadmap item 9 wrote an \
                         unmarked rule of a merged listing into both), so its rulebase \
                         is not known; it is not created",
                        snap.shown()
                    ),
                    true => format!(
                        "{label}: {} holds this rule in both rulebase files, and only \
                         the copy in the {other} file has a `position`, so this copy is \
                         not created",
                        snap.shown()
                    ),
                });
                return Ok(false);
            }
        }
        if c.shape.server_named {
            st.note_once(format!(
                "{label}: the API gives a new entry of this collection a name of its \
                 own, so a create would add an entry under another name with every \
                 run; not planned (create it by hand; an entry the tenant holds with \
                 the same content under any name counts as this one)"
            ));
            return Ok(false);
        }
        Ok(true)
    }

    /// The index of the values the tenant's listing of `container` holds
    /// in the collection, built when a pass first asks for it.
    fn holders(
        &self,
        container: &ContainerKey,
        c: &'static Collection,
        items: SharedItems,
    ) -> Rc<Holders> {
        let mut kept = self.cache.holders.borrow_mut();
        let place = Place::new(container.clone(), c.name);
        Rc::clone(
            kept.entry(place)
                .or_insert_with(|| Rc::new(Holders::of(c, items))),
        )
    }

    /// Gives what the tenant lists in the collection for the object's line,
    /// for a collection with a value the API takes once along a line. A
    /// folder this plan creates starts with what the first folder above it
    /// that the tenant has lists.
    fn line_listing(&self, s: &Subject, st: &mut PassState) -> Result<Option<Rc<Holders>>> {
        let folder_key = &s.loc.folder_key;
        let c = s.c;
        let live = self.pass.inp.live;
        let cx = self.pass.cx;
        Ok(match c.shape.unique_in_line.is_empty() {
            true => None,
            false => {
                let mut listed_in = folder_key.clone();
                let mut steps = 0;
                while let Some((_, parent)) = cx
                    .new_folders
                    .iter()
                    .find(|(n, _)| n == listed_in.as_str())
                    .filter(|_| steps <= cx.new_folders.len())
                {
                    listed_in = ContainerKey::folder(parent.as_str());
                    steps += 1;
                }
                // The import pull reads that folder. A side that
                // lacks its listing cannot say whether the value is
                // taken, and the create must not pass as checked.
                let listing = listing_of(live, listed_in.as_str(), c.name)?;
                // A snippet has no line above it, and one the
                // plan creates holds nothing.
                if listing.is_none() && !listed_in.as_ref().is_snippet() {
                    st.note_once(format!(
                        "{}/{}: {} holds no listing of it, so whether an object there \
                         already holds the `{}` of a {} this plan creates below it was \
                         not checked (the API takes that value once along a folder's \
                         line); the creates stay planned",
                        listed_in.as_ref().shown(),
                        c.name,
                        live.shown(),
                        c.shape.unique_in_line.join("`, `"),
                        c.name
                    ));
                }
                Some(self.holders(&listed_in, c, listing.unwrap_or_default()))
            }
        })
    }

    /// A value the API takes once along a folder's line (the
    /// port of an interface): a create is refused while another
    /// object the folder lists holds it (seen live).
    /// `None` when the create is not planned for that; else the holder whose
    /// delete this plan sends right before the create, when there is one.
    fn unique_value(
        &self,
        s: &Subject,
        value: &Value,
        st: &mut PassState,
    ) -> Result<Option<Option<HolderSwap>>> {
        let place = s.loc.place;
        let folder_key = &s.loc.folder_key;
        let name = &s.loc.name;
        let c = s.c;
        let label = &s.label;
        let held_back = self.pass.inp.held_back;
        let doomed = &self.index.doomed;
        let updated_to = &self.index.updated_to;
        let tenant_listing = self.line_listing(s, st)?;
        let mut after_delete: Option<HolderSwap> = None;
        let mut swapped: Option<(ContainerKey, String)> = None;
        let mut holds = String::new();
        let taken = c.shape.unique_in_line.iter().find_map(|key| {
            let wanted = value.get(key).and_then(Value::as_str)?;
            let holder = tenant_listing.as_ref()?.other(c, key, wanted, name)?;
            let place = match (holder.get("snippet"), holder.get("folder")) {
                (Some(Value::String(snippet)), _) => {
                    format!("snippet {}", printable(snippet))
                }
                (_, Some(Value::String(folder))) => format!("folder {}", printable(folder)),
                _ => format!("folder {}", printable(&place.folder)),
            };
            // The holder may be an object this plan deletes.
            let home = match (holder.get("snippet"), holder.get("folder")) {
                (None, Some(Value::String(folder))) => Some(folder.as_str()),
                _ => None,
            };
            let held_as = c.key_of(holder).unwrap_or_default();
            let mut freed = "";
            if let Some(home) = home {
                let at = ObjectAtRef::new(ContainerRef::of(home), c.name, &held_as);
                if doomed.contains(&at) {
                    swapped = Some((ContainerKey::folder(home), held_as.clone()));
                }
                let moves_off = updated_to
                    .get(&at)
                    .is_some_and(|after| after.get(key).and_then(Value::as_str) != Some(wanted));
                if moves_off {
                    freed = "; this plan updates that object to another value, but \
                             that update is not sent before this create, so run the \
                             import again once it has applied";
                }
            }
            let holder = format!("the tenant's {}/{} ({place})", c.name, printable(&held_as));
            holds = format!("{holder} holds its `{key}` `{}`", printable(wanted));
            Some(format!(
                "{label}: {holder} holds the `{key}` `{}`, and the API takes that value \
                 once along a folder's line (seen live: `is already in use`); not \
                 planned. What names this object through a reference field is left out \
                 of the plan too, each with its own note. To reconcile the names, use \
                 the tenant's name in the snapshot, or rename the tenant's object{freed}",
                printable(wanted)
            ))
        });
        let this = ObjectAt::new(folder_key.clone(), c.name, name.as_str());
        let swapped = swapped.filter(|_| !held_back.no_swap.contains(&this));
        match (taken, swapped) {
            (Some(note), Some((home, held_as))) => {
                after_delete = Some(HolderSwap {
                    home,
                    held_as,
                    note,
                });
            }
            (Some(note), None) => {
                st.note_once(note);
                st.not_created.insert(this, holds);
                return Ok(None);
            }
            (None, _) => {}
        }
        Ok(Some(after_delete))
    }

    /// Builds the update of a changed object. `None` when it is not planned,
    /// with a note.
    fn update(
        &self,
        s: &Subject,
        before: &Value,
        after: &Value,
        st: &mut PassState,
    ) -> Result<Option<Draft>> {
        let Some((old, new)) = self.update_bodies(s, before, after, st) else {
            return Ok(None);
        };
        if self.value_taken(s, before, after, st)? {
            return Ok(None);
        }
        let c = s.c;
        let label = &s.label;
        let id = |problems: &mut Vec<String>, verb: &str| self.id(s, problems, verb);
        let as_sent = |body: Value| s.as_sent(body);
        let Some(id) = id(&mut st.problems, "update") else {
            return Ok(None);
        };
        // The key is left out of the body when the snapshot's list is
        // empty. The API stored an empty list for such a PUT, but it
        // was never seen to clear a list that holds entries.
        for key in c.write.unsent_when_empty {
            let listed = |v: &Value| match v.get(key) {
                Some(Value::Array(entries)) => Some(entries.is_empty()),
                _ => None,
            };
            if listed(before) == Some(false) && listed(after) != Some(false) {
                st.note_once(format!(
                    "{label}: the snapshot's `{key}` is empty or absent and the \
                     tenant's is not; the update leaves the key out, because the API \
                     refuses an empty list there, and expects that to clear the list, \
                     which was never seen against a tenant (check the tenant afterwards)"
                ));
            }
        }
        // A key the request sends that the tenant holds and the
        // snapshot lacks is left out of the request. What the API
        // does with the tenant's value then was never seen.
        for (key, _) in c.write.only_sends {
            if old.get(key).is_some() && new.get(key).is_none() {
                st.note_once(format!(
                    "{label}: the snapshot has no `{key}` and the tenant has one; the \
                     update leaves the key out, and whether the API then clears it or \
                     refuses the request was never seen against a tenant (check the \
                     tenant afterwards)"
                ));
            }
        }
        s.note_hosts("update", Some(&old), &new, st);
        let draft = Draft::Update {
            id,
            before: as_sent(old),
            body: as_sent(new),
        };
        Ok(Some(draft))
    }

    /// Whether an update that only replaces a secret the tenant keeps to
    /// itself is due: the file of missing secrets gives a value for
    /// every secret of the tenant's object (`covered`) and one of those
    /// values differs from the one recorded for the tenant. Otherwise
    /// the object gets a note, and a place without a record has the
    /// file's value noted for the record, which sends nothing.
    fn file_secret_is_due(
        &self,
        s: &Subject,
        after: &Value,
        covered: bool,
        st: &mut PassState,
    ) -> bool {
        use crate::import::{unsent_note, Unsent};
        let snap = self.pass.inp.snap;
        let states = match covered {
            true => snap.file_secrets_sent(s.c.name, &s.loc.place.folder, after),
            false => None,
        };
        let why = match states.filter(|s| !s.is_empty()).map(diff::FileSecrets::of) {
            Some(diff::FileSecrets::Changed) => return true,
            Some(diff::FileSecrets::Unrecorded(places)) => {
                snap.note_baseline(&places, &s.label);
                Unsent::Noted
            }
            Some(diff::FileSecrets::Settled) => Unsent::Settled,
            None => Unsent::NoValue,
        };
        // The first time a value of the file is noted and not sent is
        // worth a look; after that the note asks nothing.
        let quiet = !matches!(why, Unsent::Noted);
        let note = unsent_note(&s.label, why);
        if quiet {
            st.quiet.insert(note.clone(), Quiet::NotCompared);
        }
        st.note_once(note);
        false
    }

    /// The bodies of an update as the tenant has the object and as the
    /// snapshot has it. `None` when the update is not planned: a rule without
    /// content, a difference no write sends, a body no request carries, a
    /// secret the update would remove, or a collection without an update.
    fn update_bodies(
        &self,
        s: &Subject,
        before: &Value,
        after: &Value,
        st: &mut PassState,
    ) -> Option<(Value, Value)> {
        let c = s.c;
        let label = &s.label;
        let stub_note = |verb: &str| s.stub_note(verb);
        let unwritable = |body: &Value| s.unwritable(body);
        if is_stub(c, after) {
            st.note_once(stub_note("updated"));
            return None;
        }
        let (Some(old), Some(mut new)) = (body(c, before), body(c, after)) else {
            st.note_once(format!(
                "{label}: an object of the predefined catalog (`snippet: {}`), which \
                 scmuggler never writes; not planned",
                crate::scope::PREDEFINED_SNIPPET
            ));
            return None;
        };
        // A key the server assigns and an update must carry (seen
        // live for the SPN names of a bandwidth allocation) goes
        // out as the tenant has it, whatever the snapshot holds.
        if let Some(fields) = new.as_object_mut() {
            for key in c.write.server_kept {
                match old.get(key) {
                    Some(theirs) => fields.insert(key.to_string(), theirs.clone()),
                    None => fields.remove(*key),
                };
            }
        }
        if old == new {
            // A pair the comparison handed on only for a secret of the
            // file is no difference when no write sends that secret.
            if !diff::seen_to_differ(s.loc.place, before, after) {
                return None;
            }
            st.note_once(unsent_fields_note(c, label));
            return None;
        }
        // An update is a PUT of the whole object, so a body without
        // the secret would remove the one the tenant holds.
        // An import of a certificate leaves the key as it is.
        // An update that carries a secret for every secret place of
        // the tenant's object (from the file of missing secrets)
        // removes none of them.
        // Only a secret the user gave in the file counts. A text the
        // snapshot itself holds at a secret place never replaces a
        // secret the tenant keeps to itself (the password of a user).
        let carried = |old: &Value| {
            let snap = self.pass.inp.snap;
            let listed = &s.loc.place.folder;
            let mut given = new.clone();
            snapshot::each_secret_mut(&mut given, c.secret.paths, &[], &mut |path, value| {
                let from_file = snap.secret_from_file(c.name, listed, after, path);
                (snapshot::is_sendable_secret(value) && !from_file)
                    .then(|| Value::from(snapshot::SECRET_PLACEHOLDER))
            });
            let blocked = |v: &Value| c.holds_unsendable_secret(v);
            snapshot::carries_secrets_of(old, &given, c.secret.paths, &blocked)
        };
        // The tenant's stored form of a secret says nothing about a value
        // of the file, so the record decides there too.
        let mut unseen = old.clone();
        snapshot::each_secret_mut(&mut unseen, c.secret.paths, &[], &mut |path, value| {
            let (snap, listed) = (self.pass.inp.snap, &s.loc.place.folder);
            let from_file = snap.secret_from_file(c.name, listed, after, path);
            (snapshot::is_stored_secret(value) && from_file)
                .then(|| Value::from(snapshot::SECRET_PLACEHOLDER))
        });
        if snapshot::differ_at_most_in_unseen_secrets(
            &unseen,
            &new,
            c.secret.paths,
            snapshot::Unseen::OnFirst,
        ) {
            // The tenant never gives such a secret back, so the only
            // thing that tells a value the user changed in the file is
            // the record. The note of an update that goes on from here
            // is written from the finished plan.
            let covered = c.secret.keyed.is_none() && carried(&old);
            if !self.file_secret_is_due(s, after, covered, st) {
                return None;
            }
        }
        if let Some(note) = unwritable(&new) {
            st.note_unwritable(c.holds_unsendable_secret(&new), note);
            return None;
        }
        if c.secret.keyed.is_none() && c.holds_unsendable_secret(&old) && !carried(&old) {
            st.note_once(format!(
                "{label}: the tenant's object holds a secret and the snapshot's does \
                 not, so an update would remove it; not planned (change it by hand)"
            ));
            return None;
        }
        if let Some(why) = c.write.no_update {
            // The change is work for a person, so the note shows it.
            let (was, wanted) = snapshot::shown_pair(&old, &new);
            let change = crate::linediff::unified(
                &crate::yaml::emit(&was),
                &crate::yaml::emit(&wanted),
                crate::import::CONTEXT_LINES,
            );
            let change: Vec<String> = change
                .lines()
                .map(|l| format!("  {}", printable(l)))
                .collect();
            let note = format!(
                "{label}: it differs, and {why}; not planned\n{}",
                change.join("\n")
            );
            st.quiet.insert(note.clone(), Quiet::ByHand);
            st.note_once(note);
            return None;
        }
        Some((old, new))
    }

    /// True when the update gives the object a value that another object of
    /// its line holds, which the API takes once; the update is then noted and
    /// not planned.
    fn value_taken(
        &self,
        s: &Subject,
        before: &Value,
        after: &Value,
        st: &mut PassState,
    ) -> Result<bool> {
        let place = s.loc.place;
        let in_snippet = s.loc.in_snippet;
        let folder_key = &s.loc.folder_key;
        let name = &s.loc.name;
        let c = s.c;
        let label = &s.label;
        let live = self.pass.inp.live;
        // The value the API takes once along a folder's line: an
        // update onto a value another object of the line holds is
        // taken to be refused as a create is (the create was seen).
        if !in_snippet && !c.shape.unique_in_line.is_empty() {
            let listing = listing_of(live, folder_key.as_str(), c.name)?.unwrap_or_default();
            let listing = self.holders(folder_key, c, listing);
            let taken = c.shape.unique_in_line.iter().find_map(|key| {
                let wanted = after.get(key).and_then(Value::as_str)?;
                if before.get(key).and_then(Value::as_str) == Some(wanted) {
                    return None;
                }
                let holder = listing.other(c, key, wanted, name)?;
                let held_as = c.key_of(holder).unwrap_or_default();
                let place = match holder.get("folder") {
                    Some(Value::String(folder)) => printable(folder),
                    _ => printable(&place.folder),
                };
                Some((key, wanted.to_string(), held_as, place))
            });
            if let Some((key, wanted, held_as, home)) = taken {
                st.note_once(format!(
                    "{label}: the snapshot gives it the `{key}` `{}`, which the \
                     tenant's {}/{} (folder {home}) holds, and the API takes that value \
                     once along a folder's line; the update is not planned (free the \
                     value in the tenant first, or run the import again once this \
                     plan has freed it)",
                    printable(&wanted),
                    c.name,
                    printable(&held_as)
                ));
                st.not_updated.insert(
                    label.clone(),
                    format!(
                        "its `{key}` `{}` is held by {}/{}",
                        printable(&wanted),
                        c.name,
                        printable(&held_as)
                    ),
                );
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Builds the delete of an object the snapshot lacks. `None` when it is
    /// not planned. Next to the operation it gives the object as an update
    /// would send it, for a collection whose delete loops can be broken.
    fn delete(
        &self,
        s: &Subject,
        value: &Value,
        st: &mut PassState,
    ) -> Option<(Draft, Option<Value>)> {
        let mut sent_old: Option<Value> = None;
        let place = s.loc.place;
        let c = s.c;
        let label = &s.label;
        let sent_folder = &s.sent_folder;
        let snap = self.pass.inp.snap;
        let unmatched_entries = &self.index.unmatched_entries;
        let id = |problems: &mut Vec<String>, verb: &str| self.id(s, problems, verb);
        let as_sent = |body: Value| s.as_sent(body);
        let unwritable = |body: &Value| s.unwritable(body);
        if c.shape.server_named
            && unmatched_entries.contains(&(place.folder.as_str(), place.collection))
        {
            st.note_once(format!(
                "{label}: {} does not hold this entry, but it holds one here that the \
                 tenant lacks, and the API names a new entry itself, so this may be that \
                 entry made by hand; not deleted (delete it by hand if it is not wanted)",
                snap.shown()
            ));
            return None;
        }
        let id = id(&mut st.problems, "delete")?;
        // A snapshot from before such settings were stored as a
        // folder's own object may lack settings the tenant had
        // then, so their absence says nothing.
        if c.write.address == Address::Folder
            && snap.manifest().converted_from.is_none()
            && !snapshot::stores_own_settings(&snap.manifest().tool_version)
        {
            st.note_once(format!(
                "{label}: {} was written by a version that did not store a folder's \
                 own settings of this kind, so it does not say whether they are to go; \
                 not deleted (export again, or delete them by hand)",
                snap.shown()
            ));
            return None;
        }
        // Settings that their folder names are deleted by that
        // folder's name, the listed one where the collection
        // knows the folder by it. The operation carries it in
        // place of an id.
        let id = match (c.write.address, &sent_folder) {
            (Address::Folder, Some(listed)) => listed.clone(),
            _ => id,
        };
        if c.refs.iter().any(|r| r.deferrable) {
            sent_old = body(c, value)
                .filter(|old| c.write.writes == Writes::Allowed && unwritable(old).is_none())
                .map(as_sent);
        }
        Some((Draft::Delete { id }, sent_old))
    }

    /// Gives a drafted operation its target, ranks it, and adds it to the
    /// pending ones.
    fn push(
        &mut self,
        s: Subject,
        draft: Draft,
        value: &Value,
        (sent_old, after_delete): (Option<Value>, Option<HolderSwap>),
    ) -> Result<()> {
        let Subject {
            loc,
            c_index,
            c,
            at,
            ..
        } = s;
        let Located {
            kind,
            folder_key,
            object,
            name,
            ..
        } = loc;
        let (snap, cx) = (self.pass.inp.snap, self.pass.cx);
        let (planned, pending) = (&mut self.plan.planned, &mut self.plan.pending);
        let snapshot_order = &mut self.cache.snapshot_order;
        // A rulebase without a move request keeps its rules in the order
        // they were created, so the creates follow the snapshot's order.
        // So do the creates in a container that is new.
        let in_order =
            c.keeps_creation_order() || (c.is_ordered() && cx.is_fresh(folder_key.as_ref()));
        let listed_at = match (kind, in_order) {
            (Kind::Create, true) => {
                let there = Place::new(folder_key.clone(), c.name);
                let order = match snapshot_order.entry(there) {
                    Entry::Occupied(read) => read.into_mut(),
                    Entry::Vacant(unread) => {
                        let keys =
                            listing_of(snap, folder_key.as_str(), c.name)?.unwrap_or_default();
                        let keys = keys.iter().enumerate();
                        unread.insert(
                            keys.map(|(i, v)| (key_in(c.name, v, folder_key.as_ref()), i))
                                .collect(),
                        )
                    }
                };
                order.get(&object).copied().unwrap_or(usize::MAX)
            }
            _ => 0,
        };
        planned.insert((c.name, object.clone()), kind);
        pending.push(Pending {
            rank: Rank {
                collection: c_index,
                container: cx.folder_index(folder_key.as_ref()),
                listed_at,
                name,
            },
            kind,
            key: object,
            op: draft.on(at),
            value: Arc::new(value.clone()),
            sent: sent_old,
            after_delete,
        });
        Ok(())
    }
}

/// What the comparison says about an object that is planned: it is only in
/// the snapshot, on both sides with other content, or only in the tenant.
#[derive(Clone, Copy)]
enum Change<'r> {
    Added { value: &'r Value },
    Modified { before: &'r Value, after: &'r Value },
    Deleted { value: &'r Value },
}

/// One added, changed, or deleted object at the container it is planned in.
struct Located<'r> {
    /// What the comparison found, with the values of the sides.
    change: Change<'r>,
    place: &'r diff::Place,
    key: &'r diff::Key,
    kind: Kind,
    in_snippet: bool,
    /// The container the object is planned in, and its key there.
    folder_key: ContainerKey,
    object: ObjectKey,
    name: String,
}

/// A located object that is planned where it is, with what a write of it
/// needs. It is made only after the copies are sorted out.
struct Subject<'r> {
    loc: Located<'r>,
    /// The rank of the collection, and the collection.
    c_index: usize,
    c: &'static Collection,
    /// The target of the operation, and how a note names it.
    at: Target,
    label: String,
    /// The folder name a write carries where the collection knows the
    /// folder by the name the folders listing gives it.
    sent_folder: Option<String>,
}

/// A planned operation before it has its target.
enum Draft {
    Create {
        body: Value,
    },
    Update {
        id: String,
        before: Value,
        body: Value,
    },
    Delete {
        id: String,
    },
}

impl Draft {
    /// The operation on `at`.
    fn on(self, at: Target) -> Op {
        match self {
            Draft::Create { body } => Op::Create { at, body },
            Draft::Update { id, before, body } => Op::Update {
                at,
                id,
                before,
                body,
            },
            Draft::Delete { id } => Op::Delete { at, id },
        }
    }
}

impl Subject<'_> {
    /// The note for a rule the snapshot holds without its content.
    fn stub_note(&self, verb: &str) -> String {
        let (label, c) = (&self.label, self.c);
        format!(
            "{label}: the snapshot holds this rule without its content (no `{}`), so it \
                 is not {verb}",
            c.shape.content_key.unwrap_or_default()
        )
    }

    /// The plan prints the body the request carries, so a collection
    /// that takes the folder in the query or nowhere has none in it.
    fn as_sent(&self, mut body: Value) -> Value {
        let (c, sent_folder) = (self.c, &self.sent_folder);
        if let Some(fields) = body.as_object_mut() {
            match (c.write.folder_in, &sent_folder) {
                (FolderIn::Body, Some(listed)) => {
                    fields.insert("folder".to_string(), Value::from(listed.as_str()));
                }
                (FolderIn::Body, None) => {}
                (FolderIn::Query | FolderIn::Nowhere, _) => {
                    fields.remove("folder");
                }
            }
        }
        body
    }

    /// Notes the host of every URL of `body` that a plan prints as a
    /// secret: where it points decides what the object does. An update
    /// names only a URL the tenant's object (`old`) does not hold there.
    fn note_hosts(&self, verb: &str, old: Option<&Value>, body: &Value, st: &mut PassState) {
        let secrets = self.c.secret.paths;
        let theirs = old.map(|old| snapshot::hidden_urls(old, secrets));
        // What the note says of each URL: its host, or that no host can
        // be named. Nothing of the user info.
        let mut targets = BTreeSet::new();
        for (place, url) in snapshot::hidden_urls(body, secrets) {
            if theirs.as_ref().and_then(|t| t.get(&place)) == Some(&url) {
                continue;
            }
            targets.insert(match crate::scope::url_host(&url) {
                None => "of a URL that names no host without doubt (read the URL in the \
                         snapshot)"
                    .to_string(),
                Some(host) => format!("`{}`", printable(host)),
            });
        }
        for target in targets {
            st.note_once(format!(
                "{}: this {verb} sends to the host {target} (its URL can hold a credential \
                 and is not shown); check it before applying (the {verb} stays planned)",
                self.label
            ));
        }
    }

    /// The note for a body no write request can carry, if it is one.
    fn unwritable(&self, body: &Value) -> Option<String> {
        let (c, at, label) = (self.c, &self.at, &self.label);
        if c.holds_unsendable_secret(body) {
            return Some(format!(
                "{label}: it holds a secret that the snapshot does not have in a form that \
                     can be sent, so a write would be incomplete; not planned (create or change \
                     it by hand)"
            ));
        }
        client::write_refusal_in(c, at.container().container(), body).map(|why| {
            format!("{label}: a write request cannot carry this object ({why}); not planned")
        })
    }
}

/// The value as a write sends it: in today's canonical form, also when the
/// snapshot was written before an export stripped or sorted a field, and
/// without the fields the request schema does not have.
pub(in crate::import) fn body(c: &Collection, value: &Value) -> Option<Value> {
    // `canonicalize` leaves out an object of the predefined catalog in a
    // collection that drops such objects, which no write may carry.
    let mut body = snapshot::canonicalize_keeping(vec![value.clone()], c, true).pop()?;
    if let Some(fields) = body.as_object_mut() {
        for key in NOT_WRITTEN {
            fields.remove(*key);
        }
    }
    c.drop_unsent(&mut body);
    c.keep_sent(&mut body);
    Some(body)
}

/// `body`, or the object as it is for a comparison when no write can carry
/// it.
pub(super) fn comparable(c: &Collection, value: &Value) -> Value {
    body(c, value).unwrap_or_else(|| value.clone())
}

/// For a rule collection, the rulebase it holds and the name of the
/// collection that holds the other one.
pub(super) fn rulebases(c: &Collection) -> Option<(&'static str, &'static str)> {
    Some((c.rulebase()?.as_str(), c.other_rulebase()?.name))
}

/// A rule held without its content: it lacks the key every rule of its
/// rulebase carries (`Collection::content_key`, `action` for security
/// rules; three rulebases name no such key). Writing one would replace the
/// rule with an empty one. A snapshot from before item 9.5 holds snippet
/// markers this way, and a web security rule has no `action` either.
pub(in crate::import) fn is_stub(c: &Collection, value: &Value) -> bool {
    c.shape
        .content_key
        .is_some_and(|key| value.get(key).is_none())
}

/// How many objects of its own the snapshot holds in the one collection
/// that `item` says was not compared: the own objects of the folder, or
/// the objects of a tenant-level collection. A listing that cannot be
/// read counts as one object, so that the place is named.
fn held_unwritten(snap: &Snapshot, item: &Item) -> usize {
    let counted = match item {
        Item::NotCompared {
            folder,
            collection: Some(collection),
            ..
        } => snap.shared_listing(folder, collection).map(|items| {
            let own = |v: &&Value| {
                v.get("snippet").is_none()
                    && v.get("folder").and_then(Value::as_str).unwrap_or(folder) == folder
            };
            items.map_or(0, |items| items.iter().filter(own).count())
        }),
        Item::TenantNotCompared {
            api,
            collection: Some(collection),
            ..
        } => {
            let Some(api) = crate::scope::api(api) else {
                return 0;
            };
            let Some(c) = api.collection(collection) else {
                return 0;
            };
            snap.shared_tenant_listing(api, c)
                .map(|items| items.map_or(0, |items| items.len()))
        }
        _ => Ok(0),
    };
    counted.unwrap_or(1)
}

/// The first walk of the report, for the items that are no object to plan:
/// what was not compared becomes a note, a changed order and a folder only
/// one side has are recorded, and the changes of a snippet that is not
/// written are counted. It changes nothing: the caller takes the notes.
pub(super) fn classify<'r>(report: &'r diff::Report, pass: Pass) -> Classified<'r> {
    let (live, snap, cx) = (pass.inp.live, pass.inp.snap, pass.cx);
    let mut classified = Classified::default();
    let Classified {
        one_sided,
        reordered,
        unplanned,
        notes,
        quiet,
    } = &mut classified;
    let snippet_changes = &mut unplanned.snippet_changes;
    let shown = |side: &Which| match side {
        Which::A => live.shown(),
        Which::B => snap.shown(),
    };
    for item in &report.items {
        match item {
            Item::NotHeld { .. }
            | Item::NotServed { .. }
            | Item::NotCompared { .. }
            | Item::SnippetNotCompared { .. }
            | Item::TenantNotCompared { .. }
            | Item::PredefinedNotCompared { .. }
            | Item::ShippedOnOneSide { .. } => {
                let texts = not_compared_texts(item, &shown);
                let why = match item {
                    Item::NotCompared { why, .. }
                    | Item::SnippetNotCompared { why, .. }
                    | Item::TenantNotCompared { why, .. } => Some(why),
                    _ => None,
                };
                let kind = why.and_then(not_compared_kind).map(|kind| match kind {
                    // What the snapshot holds there is config that this
                    // import does not write, so the place is always named.
                    Quiet::TenantLacks => match held_unwritten(snap, item) {
                        0 => Quiet::TenantLacks,
                        objects => Quiet::TenantLacksHeld(objects),
                    },
                    kind => kind,
                });
                for text in texts {
                    if let Some(kind) = kind {
                        quiet.push((text.clone(), kind));
                    }
                    notes.push(text);
                }
            }
            Item::OrderChanged { place, .. } if place.scope == diff::Scope::Snippet => {
                if cx.written_snippet(&place.folder) {
                    reordered.push(Place::new(
                        ContainerKey::snippet(&place.folder),
                        place.collection,
                    ));
                    continue;
                }
                let subject = (place.folder.as_str(), place.collection);
                *snippet_changes.entry(subject).or_default() += 1;
            }
            Item::OrderChanged { place, .. } => {
                reordered.push(Place::new(
                    ContainerKey::folder(place.folder.as_str()),
                    place.collection,
                ));
            }
            // A folder this plan creates gets the objects the snapshot
            // holds in it.
            Item::FolderOnlyIn {
                folder,
                side: Which::B,
            } if cx.is_new_folder(folder) => {}
            Item::FolderOnlyIn { folder, side } => {
                one_sided.insert(folder);
                notes.push(match side {
                    Which::A => format!(
                        "folder {}: in the tenant and not in {}; its objects are left alone",
                        printable(folder),
                        snap.shown()
                    ),
                    Which::B => format!(
                        "folder {}: in {} and not in the tenant, and this plan does not create \
                         it, so nothing is planned for its objects (create the folder, or \
                         import it into another one with --map-folder)",
                        printable(folder),
                        snap.shown()
                    ),
                });
            }
            _ => {}
        }
    }
    classified
}

/// The notes for an item that says what the comparison left out.
fn not_compared_texts<'s>(item: &Item, shown: &dyn Fn(&Which) -> &'s str) -> Vec<String> {
    match item {
        Item::NotHeld { collection } => {
            vec![format!("{collection}: {}", diff::NOT_HELD)]
        }
        Item::NotServed { collection } => {
            vec![format!("{collection}: {}", diff::not_served(collection))]
        }
        Item::NotCompared {
            folder,
            collection,
            why,
        } => {
            let subject = match collection {
                None => printable(folder),
                Some(c) => format!("{}/{c}", printable(folder)),
            };
            vec![format!("{subject}: {}", diff::why_not_compared(why, shown))]
        }
        Item::SnippetNotCompared {
            snippet,
            collection,
            why,
        } => vec![format!(
            "{}: {}",
            diff::snippet_subject(snippet, *collection, why),
            diff::why_not_compared(why, shown)
        )],
        Item::TenantNotCompared {
            api,
            collection,
            why,
        } => vec![format!(
            "{}: {}",
            diff::tenant_subject(api, *collection),
            diff::why_not_compared(why, shown)
        )],
        Item::PredefinedNotCompared { .. } => diff::predefined_not_compared(item, shown)
            .into_iter()
            .collect(),
        _ => diff::shipped_on_one_side(item, shown).into_iter().collect(),
    }
}
