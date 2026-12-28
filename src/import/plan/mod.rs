//! The planner of folder and snippet config: `plan_with` runs passes of
//! `plan_pass` until a pass finds nothing more to hold back.

use super::*;

mod checks;
mod containers;
mod finish;
mod notes;
mod order;
mod pass;
mod report;
mod sequence;
mod state;

use checks::*;
use containers::*;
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
    let shown = |side: &Which| match side {
        Which::A => live.shown(),
        Which::B => snap.shown(),
    };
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
    let tree = &cx.tree;
    let mut one_sided: BTreeSet<&str> = BTreeSet::new();
    let mut unordered: BTreeSet<Place> = BTreeSet::new();
    let mut reordered: Vec<(String, &'static str)> = Vec::new();
    // Differences in the objects of each snippet that is not written, an
    // order change included.
    let mut snippet_changes: BTreeMap<(&str, &'static str), usize> = BTreeMap::new();
    for item in &report.items {
        match item {
            Item::NotHeld { .. }
            | Item::NotServed { .. }
            | Item::NotCompared { .. }
            | Item::SnippetNotCompared { .. }
            | Item::TenantNotCompared { .. }
            | Item::PredefinedNotCompared { .. }
            | Item::ShippedOnOneSide { .. } => {
                let texts: Vec<String> = match item {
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
                        if let (Some(c), diff::Why::OrderNotRecorded(_)) = (collection, why) {
                            unordered.insert((folder.clone(), c));
                        }
                        vec![format!(
                            "{subject}: {}",
                            diff::why_not_compared(why, &shown)
                        )]
                    }
                    Item::SnippetNotCompared {
                        snippet,
                        collection,
                        why,
                    } => vec![format!(
                        "{}: {}",
                        diff::snippet_subject(snippet, *collection, why),
                        diff::why_not_compared(why, &shown)
                    )],
                    Item::TenantNotCompared {
                        api,
                        collection,
                        why,
                    } => vec![format!(
                        "{}: {}",
                        diff::tenant_subject(api, *collection),
                        diff::why_not_compared(why, &shown)
                    )],
                    Item::PredefinedNotCompared { .. } => {
                        diff::predefined_not_compared(item, &shown)
                            .into_iter()
                            .collect()
                    }
                    _ => diff::shipped_on_one_side(item, &shown)
                        .into_iter()
                        .collect(),
                };
                let why = match item {
                    Item::NotCompared { why, .. }
                    | Item::SnippetNotCompared { why, .. }
                    | Item::TenantNotCompared { why, .. } => Some(why),
                    _ => None,
                };
                for text in texts {
                    if why.is_some_and(snapshot_lacks) {
                        st.quiet.insert(text.clone(), Quiet::NotCompared);
                    }
                    st.notes.push(text);
                }
            }
            Item::OrderChanged { place, .. } if place.scope == diff::Scope::Snippet => {
                if cx.written_snippet(&place.folder) {
                    reordered.push((snippet_key(&place.folder), place.collection));
                    continue;
                }
                let subject = (place.folder.as_str(), place.collection);
                *snippet_changes.entry(subject).or_default() += 1;
            }
            Item::OrderChanged { place, .. } => {
                reordered.push((place.folder.clone(), place.collection));
            }
            // A folder this plan creates gets the objects the snapshot
            // holds in it.
            Item::FolderOnlyIn {
                folder,
                side: Which::B,
            } if cx.is_new_folder(folder) => {}
            Item::FolderOnlyIn { folder, side } => {
                one_sided.insert(folder);
                st.notes.push(match side {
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

    // What each change means for the tenant, by collection and object.
    let mut planned: BTreeMap<(&'static str, ObjectKey), Kind> = BTreeMap::new();
    let mut pending: Vec<Pending> = Vec::new();
    let mut nameless: BTreeMap<Place, usize> = BTreeMap::new();
    // The names of the own objects of a container in a collection of a
    // side, read once per pass: asking the listing again for every item
    // made a plan of many addresses quadratic.
    type OwnNames = std::collections::HashMap<(bool, String, String, String), BTreeSet<String>>;
    let own_names: std::cell::RefCell<OwnNames> = Default::default();
    // Changes seen in the listing of the folder that defines the object, and
    // changes seen only in the copy a folder below it lists.
    let mut at_home: BTreeSet<(&'static str, ObjectKey)> = BTreeSet::new();
    let mut away: Vec<(&'static str, &ObjectKey)> = Vec::new();
    // Changes seen only in the copy a folder lists of a snippet's object.
    let mut snippet_away: Vec<(&'static str, ObjectKey)> = Vec::new();
    let mut other_rulebase: BTreeMap<Place, BTreeMap<ObjectKey, bool>> = BTreeMap::new();
    let mut snapshot_order: BTreeMap<Place, BTreeMap<ObjectKey, usize>> = BTreeMap::new();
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
                    .is_some_and(|(_, c)| c.server_named) =>
            {
                Some((place.folder.as_str(), place.collection))
            }
            _ => None,
        })
        .collect();
    // The own objects of a folder that the comparison reports as deleted.
    let doomed: BTreeSet<(&'static str, &str, &str)> = report
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Deleted { place, key, .. }
                if place.scope == diff::Scope::Folder
                    && key.object.folder == place.folder
                    && key.object.snippet.is_none() =>
            {
                Some((
                    place.collection,
                    place.folder.as_str(),
                    key.object.name.as_deref()?,
                ))
            }
            _ => None,
        })
        .collect();
    // Own folder objects this plan updates, with the snapshot's value: an
    // update that moves a unique value (a port) away frees it, though only
    // once it is sent.
    let updated_to: BTreeMap<(&'static str, &str, &str), &Value> = report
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
                    (
                        place.collection,
                        place.folder.as_str(),
                        key.object.name.as_deref()?,
                    ),
                    after,
                ))
            }
            _ => None,
        })
        .collect();
    for item in &report.items {
        let (place, key, kind) = match item {
            Item::Added { place, key, .. } => (place, key, Kind::Create),
            Item::Modified { place, key, .. } => (place, key, Kind::Update),
            Item::Deleted { place, key, .. } => (place, key, Kind::Delete),
            _ => continue,
        };
        let in_snippet = place.scope == diff::Scope::Snippet;
        // Tenant-level objects are planned in `plan_tenant`.
        if place.scope == diff::Scope::Tenant {
            continue;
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
            continue;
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
            continue;
        }
        if !in_snippet && one_sided.contains(place.folder.as_str()) {
            continue;
        }
        // The container the object is planned in, and its key there.
        let folder_key = match in_snippet {
            true => snippet_key(&place.folder),
            false => place.folder.clone(),
        };
        let object = match in_snippet {
            true => ObjectKey {
                name: key.object.name.clone(),
                folder: folder_key.clone(),
                snippet: None,
            },
            false => key.object.clone(),
        };
        let Some(name) = key.object.name.clone().filter(|_| key.content.is_none()) else {
            *nameless
                .entry((folder_key.clone(), place.collection))
                .or_default() += 1;
            continue;
        };
        // The copy a folder lists of a snippet's object. The object is
        // compared, and planned or noted, where the snippet holds it.
        if let Some(snippet) = object.snippet.as_deref().filter(|_| !in_snippet) {
            // A new folder lists what it inherits, which is no change.
            if cx.is_new_folder(&place.folder)
                && !cx.attached_final(&place.folder).contains(snippet)
            {
                continue;
            }
            let at_snippet = holds_snippet(snap, snippet)
                && (holds_snippet(live, snippet) || cx.new_snippets.contains(snippet));
            if !at_snippet {
                st.note_once(format!(
                    "{}/{} (snippet {}): defined in a snippet whose objects this import does \
                     not compare; not planned",
                    place.collection,
                    printable(&name),
                    printable(snippet)
                ));
                continue;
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
                continue;
            }
            // The plan attaches or detaches the snippet as the snapshot
            // has it, and the copies come and go with that.
            if cx.was_attached(&place.folder, snippet) != will {
                continue;
            }
            let unsent_only = match item {
                Item::Modified { before, after, .. } => {
                    let c = collection_named(place.collection).1;
                    comparable(c, before) == comparable(c, after)
                }
                _ => false,
            };
            if !unsent_only {
                snippet_away.push((place.collection, home_key(object.clone())));
            }
            continue;
        }
        // A new folder lists what it inherits, which is no change.
        if !in_snippet && object.folder != place.folder && cx.is_new_folder(&place.folder) {
            continue;
        }
        if !in_snippet && key.object.folder != place.folder {
            if !cx.compared(&key.object.folder) {
                st.note_once(format!(
                    "{}/{} (folder {}): defined in a folder this import does not cover; \
                     not planned",
                    place.collection,
                    printable(&name),
                    printable(&key.object.folder)
                ));
            } else if kind == Kind::Create && !tree.sees(&place.folder, &key.object.folder) {
                st.note_once(format!(
                    "{}/{} (folder {}): {} lists it in folder {}, which is not below {} in the \
                     tenant, so {} will not have it",
                    place.collection,
                    printable(&name),
                    printable(&key.object.folder),
                    snap.shown(),
                    printable(&place.folder),
                    printable(&key.object.folder),
                    printable(&place.folder)
                ));
            } else {
                let unsent_only = match item {
                    Item::Modified { before, after, .. } => {
                        let c = collection_named(place.collection).1;
                        comparable(c, before) == comparable(c, after)
                    }
                    _ => false,
                };
                if !unsent_only {
                    away.push((place.collection, &key.object));
                }
            }
            continue;
        }
        at_home.insert((place.collection, object.clone()));
        let (c_index, c) = collection_named(place.collection);
        let at = Target {
            collection: c.name,
            folder: folder_key.clone(),
            name: name.clone(),
            tenant: None,
        };
        let label = target_label(&at);
        // Only a collection that is addressed by id needs one.
        let id = |problems: &mut Vec<String>, verb: &str| match ids.get(c.name, &id_key(&object)) {
            _ if c.address != Address::Id && !(c.delete_by_id && verb == "delete") => {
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
        };
        let stub_note = |verb: &str| {
            format!(
                "{label}: the snapshot holds this rule without its content (no `{}`), so it \
                 is not {verb}",
                c.content_key.unwrap_or_default()
            )
        };
        if let Writes::Never(why) = c.writes {
            st.note_once(format!(
                "{label}: scmuggler never writes {} ({why}); not planned",
                c.name
            ));
            continue;
        }
        // A settings object the API can only replace is neither created
        // nor deleted.
        if c.address == Address::Whole && kind != Kind::Update {
            st.note_once(format!(
                "{label}: only {} holds it, and the API has no request that creates or deletes \
                 it; not planned",
                match kind {
                    Kind::Create => snap.shown(),
                    _ => live.shown(),
                }
            ));
            continue;
        }
        // Settings that their folder names have no request for a snippet.
        if c.address == Address::Folder && in_snippet {
            st.note_once(format!(
                "{label}: the API changes {} by the folder that holds them, and scmuggler has \
                 no request for those of a snippet; not planned",
                c.name
            ));
            continue;
        }
        // An object that is written by name has no request for a snippet
        // (none was ever sent), also not the delete by id.
        if c.address == Address::Name && in_snippet && kind == Kind::Delete {
            st.note_once(format!(
                "{label}: scmuggler has no delete request for an object of {} in a snippet; \
                 not planned",
                c.name
            ));
            continue;
        }
        // The path of such a collection answers HTTP 404 in this tenant
        // (`ScmClient::serves`), so a write to it would stop an apply.
        if kind != Kind::Delete && live.does_not_serve(c.name) {
            st.note_once(format!(
                "{label}: the tenant does not serve {} (its path answers HTTP 404), so the \
                 object cannot be written there; not planned",
                c.name
            ));
            continue;
        }
        if let (Kind::Create, Some(why)) = (kind, c.no_create) {
            st.note_once(format!(
                "{label}: the tenant holds no such object, and {why}; not planned"
            ));
            continue;
        }
        if let (Kind::Delete, Some(why)) = (kind, c.no_delete) {
            st.note_once(format!(
                "{label}: the snapshot holds no such object, and {why}; not planned"
            ));
            continue;
        }
        // A name that differs from another only in whitespace at an end
        // reads as that other in a plan line.
        if kind == Kind::Create
            && c.address == Address::Name
            && client::is_usable_name(&name)
            && name != name.trim()
        {
            st.note_once(format!(
                "{label}: its name begins or ends with whitespace, and a request for {} names \
                 its object by name; not planned",
                c.name
            ));
            continue;
        }
        if c.address == Address::Name && !client::is_usable_name(&name) {
            st.note_once(format!(
                "{label}: its name is empty, and a request for {} names its object by name; \
                 not planned",
                c.name
            ));
            continue;
        }
        // A marker stands for the rules of a snippet attached to the folder.
        let marker = c.ordered
            && !in_snippet
            && match item {
                Item::Added { value, .. } => snap.manifest().is_marker(value, &place.folder),
                Item::Deleted { value, .. } => live.manifest().is_marker(value, &place.folder),
                Item::Modified { before, after, .. } => {
                    live.manifest().is_marker(before, &place.folder)
                        || snap.manifest().is_marker(after, &place.folder)
                }
                _ => false,
            };
        // A marker comes and goes with the attachment of its snippet. When
        // this plan attaches or detaches that snippet as the snapshot has
        // it, the marker follows and there is nothing to say.
        let follows = match (kind, cx.attached_after.get(place.folder.as_str())) {
            (Kind::Create, Some(snippets)) => snippets.contains(&name),
            (Kind::Delete, Some(snippets)) => !snippets.contains(&name),
            _ => false,
        };
        if marker && follows {
            // A marker that comes with a new folder is the first item of
            // that folder (the order check knows it). One that comes to a
            // folder the tenant has gets a place this plan cannot know or
            // change, because it has no id before the folder is written.
            let arrives = kind == Kind::Create
                && !cx.is_new_folder(&place.folder)
                && !cx.attached_before(&place.folder).contains(name.as_str());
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
                    printable(&name)
                ));
            }
            continue;
        }
        if marker {
            st.note_once(format!(
                "{label}: marks where the rules of the snippet {} sit in this rulebase, and it \
                 comes and goes with the attachment of that snippet, which this plan does not \
                 change, so it is not {}",
                printable(&name),
                match kind {
                    Kind::Create => "created",
                    Kind::Update => "updated",
                    Kind::Delete => "deleted",
                }
            ));
            continue;
        }
        // The own objects of this container that a side lists in a
        // collection under this name. A snippet's own listing holds them
        // with `snippet` and no `folder`.
        let own = |side: &Snapshot, collection: &str| -> Result<bool> {
            let cached = (
                std::ptr::eq(side, live),
                folder_key.clone(),
                collection.to_string(),
                place.folder.clone(),
            );
            if let Some(names) = own_names.borrow().get(&cached) {
                return Ok(names.contains(name.as_str()));
            }
            let listing = listing_of(side, &folder_key, collection)?.unwrap_or_default();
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
            own_names.borrow_mut().insert(cached, names);
            Ok(found)
        };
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
                let shown = shown_container(&folder_key);
                let name = printable(&name);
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
                continue;
            }
        }
        // A rule name is unique over both rulebases of a folder (seen
        // live). A snippet has one list of rules per path.
        if let Some(other) = c.other_rulebase().filter(|_| !in_snippet) {
            let (created_in, deleted_from) = match kind {
                Kind::Create => (c.name, other.name),
                _ => (other.name, c.name),
            };
            let pair = (folder_key.clone(), created_in, name.clone());
            if let Some(why) = held_back.rules.get(&pair).filter(|_| kind != Kind::Update) {
                st.note_once(format!(
                    "{}/{created_in}/{}: the tenant holds this rule in {deleted_from}, and it \
                     would be deleted there before it is created here; the create names an \
                     object the tenant will not have after this plan ({why}), so the tenant may \
                     refuse it and would then be without the rule. Neither the delete nor the \
                     create is planned",
                    shown_container(&folder_key),
                    printable(&name)
                ));
                continue;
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
                continue;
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
                continue;
            }
        }
        // Some collections know a folder only by the name the folders
        // listing gives it (`Prisma Access` for `Shared`): a create with the
        // config name is refused and one with the listed name is accepted
        // (seen live). The body of a write there carries the listed name,
        // and the plan prints it that way.
        let sent_folder = match c.listed_folder_name && !in_snippet {
            true => live
                .manifest()
                .folder(&place.folder)
                .and_then(|f| f.listed_as.clone()),
            false => None,
        };
        // The plan prints the body the request carries, so a collection
        // that takes the folder in the query or nowhere has none in it.
        let as_sent = |mut body: Value| {
            if let Some(fields) = body.as_object_mut() {
                match (c.folder_in, &sent_folder) {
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
        };
        let unwritable = |body: &Value| {
            if c.holds_unsendable_secret(body) {
                return Some(format!(
                    "{label}: it holds a secret that the snapshot does not have in a form that \
                     can be sent, so a write would be incomplete; not planned (create or change \
                     it by hand)"
                ));
            }
            client::write_refusal_in(c, container_of(&at.folder), body).map(|why| {
                format!("{label}: a write request cannot carry this object ({why}); not planned")
            })
        };
        let this = (folder_key.clone(), c.name, name.clone());
        // The holder of a value whose delete an earlier pass could not send
        // right before the create that needs the value: it stays, and the
        // note of that create says so.
        if kind == Kind::Delete && held_back.kept_holders.contains(&this) {
            continue;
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
            if d.shadowed {
                st.note_once(format!(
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
                continue;
            }
            if d.keyless {
                let names = format!(
                    "its `{}` names `{}`, which the tenant will hold without its private key",
                    d.field,
                    printable(&d.names)
                );
                st.note_once(format!(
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
                continue;
            }
            let names = format!(
                "its `{}` names `{}`, which this plan does not create",
                d.field,
                printable(&d.names)
            );
            st.note_once(format!(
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
            continue;
        }
        let mut sent_old: Option<Value> = None;
        let mut after_delete: Option<(String, String, String)> = None;
        let (op, value) = match item {
            Item::Added { value, .. } => {
                if is_stub(c, value) {
                    st.note_once(stub_note("created"));
                    continue;
                }
                // A snapshot that an older version converted can hold
                // config in a place no request stores (the decryption
                // exclusions inside the decryption settings). The create
                // goes out without it, and the plan says so.
                if snap.manifest().converted_from.is_some() {
                    for key in c.strip.iter().filter(|k| k.contains('.')) {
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
                        continue;
                    }
                    // A rule is in one rulebase, so a copy without a
                    // `position` says nothing when the snapshot holds the
                    // rule in both files, whatever its manifest records.
                    // A copy that is marked for its own file is created.
                    let there = (place.folder.clone(), other);
                    if !other_rulebase.contains_key(&there) {
                        let keys = snap
                            .listing(&place.folder, other)?
                            .unwrap_or_default()
                            .iter()
                            .map(|v| {
                                let key = ObjectKey::keyed(other, v, &place.folder);
                                (key, v.get("position").is_some())
                            })
                            .collect();
                        other_rulebase.insert(there.clone(), keys);
                    }
                    let twin = other_rulebase[&there].get(&key.object).copied();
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
                        continue;
                    }
                }
                if c.server_named {
                    st.note_once(format!(
                        "{label}: the API gives a new entry of this collection a name of its \
                         own, so a create would add an entry under another name with every \
                         run; not planned (create it by hand; an entry the tenant holds with \
                         the same content under any name counts as this one)"
                    ));
                    continue;
                }
                // A value the API takes once along a folder's line (the
                // port of an interface): a create is refused while another
                // object the folder lists holds it (seen live).
                // A folder this plan creates starts with what the first
                // folder above it that the tenant has lists.
                let tenant_listing = match c.unique_in_line.is_empty() {
                    true => Vec::new(),
                    false => {
                        let mut listed_in = folder_key.clone();
                        let mut steps = 0;
                        while let Some((_, parent)) = cx
                            .new_folders
                            .iter()
                            .find(|(n, _)| *n == listed_in)
                            .filter(|_| steps <= cx.new_folders.len())
                        {
                            listed_in = parent.clone();
                            steps += 1;
                        }
                        // The import pull reads that folder. A side that
                        // lacks its listing cannot say whether the value is
                        // taken, and the create must not pass as checked.
                        let listing = listing_of(live, &listed_in, c.name)?;
                        // A snippet has no line above it, and one the
                        // plan creates holds nothing.
                        if listing.is_none() && snippet_of(&listed_in).is_none() {
                            st.note_once(format!(
                                "{}/{}: {} holds no listing of it, so whether an object there \
                                 already holds the `{}` of a {} this plan creates below it was \
                                 not checked (the API takes that value once along a folder's \
                                 line); the creates stay planned",
                                shown_container(&listed_in),
                                c.name,
                                live.shown(),
                                c.unique_in_line.join("`, `"),
                                c.name
                            ));
                        }
                        listing.unwrap_or_default()
                    }
                };
                let mut swapped: Option<(String, String)> = None;
                let mut holds = String::new();
                let taken = c.unique_in_line.iter().find_map(|key| {
                    let wanted = value.get(key).and_then(Value::as_str)?;
                    let holder = tenant_listing.iter().find(|v| {
                        v.get(key).and_then(Value::as_str) == Some(wanted)
                            && c.key_of(v).is_some_and(|other| other != name)
                    })?;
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
                        let at = (c.name, home, held_as.as_str());
                        if doomed.contains(&at) {
                            swapped = Some((home.to_string(), held_as.clone()));
                        }
                        let moves_off = updated_to.get(&at).is_some_and(|after| {
                            after.get(key).and_then(Value::as_str) != Some(wanted)
                        });
                        if moves_off {
                            freed = "; this plan updates that object to another value, but \
                                     that update is not sent before this create, so run the \
                                     import again once it has applied";
                        }
                    }
                    let holder =
                        format!("the tenant's {}/{} ({place})", c.name, printable(&held_as));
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
                let this = (folder_key.clone(), c.name, name.clone());
                let swapped = swapped.filter(|_| !held_back.no_swap.contains(&this));
                match (taken, swapped) {
                    (Some(note), Some((home, held_as))) => {
                        after_delete = Some((home, held_as, note));
                    }
                    (Some(note), None) => {
                        st.note_once(note);
                        st.not_created.insert(this, holds);
                        continue;
                    }
                    (None, _) => {}
                }
                let Some(mut body) = body(c, value) else {
                    st.note_once(format!(
                        "{label}: an object of the predefined catalog (`snippet: {}`), which \
                         scmuggler never writes; not planned",
                        crate::scope::PREDEFINED_SNIPPET
                    ));
                    continue;
                };
                // A secret the API never gives out (the password of a
                // local user): a new object gets a fresh one, which an
                // apply writes to a file before it sends anything.
                // Whatever the snapshot holds there is never used: a text
                // in the form of a made password that someone typed into
                // a file is no password of this run.
                if let (Some(key), Some(fields)) = (c.new_secret, body.as_object_mut()) {
                    fields.insert(key.to_string(), Value::from(fresh_password()));
                }
                // What the server assigns to an object of its own tenant is
                // no part of a new object.
                if let Some(fields) = body.as_object_mut() {
                    for key in c.server_kept {
                        fields.remove(*key);
                    }
                }
                if let Some(note) = unwritable(&body) {
                    st.note_once(note);
                    // What names it is left out too, and says why.
                    let why = match c.holds_unsendable_secret(&body) {
                        true => "it holds a secret the snapshot does not have in a form that can be sent",
                        false => "a write request cannot carry it",
                    };
                    st.not_created.insert(this, why.to_string());
                    continue;
                }
                let body = as_sent(body);
                (Op::Create { at, body }, value)
            }
            Item::Modified { before, after, .. } => {
                if is_stub(c, after) {
                    st.note_once(stub_note("updated"));
                    continue;
                }
                let (Some(old), Some(mut new)) = (body(c, before), body(c, after)) else {
                    st.note_once(format!(
                        "{label}: an object of the predefined catalog (`snippet: {}`), which \
                         scmuggler never writes; not planned",
                        crate::scope::PREDEFINED_SNIPPET
                    ));
                    continue;
                };
                // A key the server assigns and an update must carry (seen
                // live for the SPN names of a bandwidth allocation) goes
                // out as the tenant has it, whatever the snapshot holds.
                if let Some(fields) = new.as_object_mut() {
                    for key in c.server_kept {
                        match old.get(key) {
                            Some(theirs) => fields.insert(key.to_string(), theirs.clone()),
                            None => fields.remove(*key),
                        };
                    }
                }
                if old == new {
                    let empties = c
                        .unsent_when_empty
                        .iter()
                        .map(|k| format!("{k} (when empty)"));
                    let left_out: Vec<String> = NOT_WRITTEN
                        .iter()
                        .chain(snapshot::STRIP_KEYS)
                        .chain(c.strip)
                        .chain(c.server_kept)
                        .map(|k| k.to_string())
                        .chain(empties)
                        .chain(
                            c.unsent_words
                                .iter()
                                .map(|(k, word)| format!("{k} (when it is `{word}` alone)")),
                        )
                        .chain(c.sent_entries.map(|(path, names, what)| {
                            format!("the {what} under {path} but {}", names.join(", "))
                        }))
                        .chain((!c.only_sends.is_empty()).then(|| {
                            let sent: Vec<&str> = c.only_sends.iter().map(|(k, _)| *k).collect();
                            format!("every field but {}", sent.join(", "))
                        }))
                        .collect();
                    st.note_once(format!(
                        "{label}: differs only in fields a write does not send ({}){}; not \
                         planned",
                        left_out.join(", "),
                        match c.sets.is_empty() {
                            true => "",
                            false => " or in the order of set members",
                        }
                    ));
                    continue;
                }
                if let Some(note) = unwritable(&new) {
                    st.note_once(note);
                    continue;
                }
                // An update is a PUT of the whole object, so a body without
                // the secret would remove the one the tenant holds.
                // An import of a certificate leaves the key as it is.
                if c.keyed.is_none() && c.holds_unsendable_secret(&old) {
                    st.note_once(format!(
                        "{label}: the tenant's object holds a secret and the snapshot's does \
                         not, so an update would remove it; not planned (change it by hand)"
                    ));
                    continue;
                }
                if let Some(why) = c.no_update {
                    st.note_once(format!("{label}: it differs, and {why}; not planned"));
                    continue;
                }
                // The value the API takes once along a folder's line: an
                // update onto a value another object of the line holds is
                // taken to be refused as a create is (the create was seen).
                if !in_snippet && !c.unique_in_line.is_empty() {
                    let listing = listing_of(live, &folder_key, c.name)?.unwrap_or_default();
                    let taken = c.unique_in_line.iter().find_map(|key| {
                        let wanted = after.get(key).and_then(Value::as_str)?;
                        if before.get(key).and_then(Value::as_str) == Some(wanted) {
                            return None;
                        }
                        let holder = listing.iter().find(|v| {
                            v.get(key).and_then(Value::as_str) == Some(wanted)
                                && c.key_of(v).is_some_and(|other| other != name)
                        })?;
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
                        continue;
                    }
                }
                let Some(id) = id(&mut st.problems, "update") else {
                    continue;
                };
                // The key is left out of the body when the snapshot's list is
                // empty. The API stored an empty list for such a PUT, but it
                // was never seen to clear a list that holds entries.
                for key in c.unsent_when_empty {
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
                for (key, _) in c.only_sends {
                    if old.get(key).is_some() && new.get(key).is_none() {
                        st.note_once(format!(
                            "{label}: the snapshot has no `{key}` and the tenant has one; the \
                             update leaves the key out, and whether the API then clears it or \
                             refuses the request was never seen against a tenant (check the \
                             tenant afterwards)"
                        ));
                    }
                }
                let op = Op::Update {
                    at,
                    id,
                    before: as_sent(old),
                    body: as_sent(new),
                };
                (op, after)
            }
            Item::Deleted { value, .. } => {
                if c.server_named
                    && unmatched_entries.contains(&(place.folder.as_str(), place.collection))
                {
                    st.note_once(format!(
                        "{label}: {} does not hold this entry, but it holds one here that the \
                         tenant lacks, and the API names a new entry itself, so this may be that \
                         entry made by hand; not deleted (delete it by hand if it is not wanted)",
                        snap.shown()
                    ));
                    continue;
                }
                let Some(id) = id(&mut st.problems, "delete") else {
                    continue;
                };
                // A snapshot from before such settings were stored as a
                // folder's own object may lack settings the tenant had
                // then, so their absence says nothing.
                if c.address == Address::Folder
                    && snap.manifest().converted_from.is_none()
                    && !snapshot::stores_own_settings(&snap.manifest().tool_version)
                {
                    st.note_once(format!(
                        "{label}: {} was written by a version that did not store a folder's \
                         own settings of this kind, so it does not say whether they are to go; \
                         not deleted (export again, or delete them by hand)",
                        snap.shown()
                    ));
                    continue;
                }
                // Settings that their folder names are deleted by that
                // folder's name, the listed one where the collection
                // knows the folder by it. The operation carries it in
                // place of an id.
                let id = match (c.address, &sent_folder) {
                    (Address::Folder, Some(listed)) => listed.clone(),
                    _ => id,
                };
                if c.refs.iter().any(|r| r.deferrable) {
                    sent_old = body(c, value)
                        .filter(|old| c.writes == Writes::Allowed && unwritable(old).is_none())
                        .map(as_sent);
                }
                (Op::Delete { at, id }, value)
            }
            _ => unreachable!("only adds, changes, and deletes reach this point"),
        };
        // A rulebase without a move request keeps its rules in the order
        // they were created, so the creates follow the snapshot's order.
        // So do the creates in a container that is new.
        let in_order = c.keeps_creation_order() || (c.ordered && cx.is_fresh(&folder_key));
        let listed_at = match (kind, in_order) {
            (Kind::Create, true) => {
                let there = (folder_key.clone(), c.name);
                if !snapshot_order.contains_key(&there) {
                    let keys = listing_of(snap, &folder_key, c.name)?.unwrap_or_default();
                    let keys = keys
                        .iter()
                        .enumerate()
                        .map(|(i, v)| (key_in(c.name, v, &folder_key), i))
                        .collect();
                    snapshot_order.insert(there.clone(), keys);
                }
                let at = snapshot_order[&there].get(&object);
                at.copied().unwrap_or(usize::MAX)
            }
            _ => 0,
        };
        planned.insert((c.name, object.clone()), kind);
        pending.push(Pending {
            rank: (c_index, cx.folder_index(&folder_key), listed_at, name),
            kind,
            key: object,
            op,
            value: value.clone(),
            sent: sent_old,
            after_delete,
        });
    }
    for (collection, key) in away {
        if at_home.contains(&(collection, key.clone())) {
            continue;
        }
        let text = format!(
            "{collection}/{} (folder {}): the listing of a folder below {} differs between the \
             tenant and {}, but the listing of {} itself does not; not planned",
            printable(key.name.as_deref().unwrap_or_default()),
            printable(&key.folder),
            printable(&key.folder),
            snap.shown(),
            printable(&key.folder)
        );
        if st.noted.insert(text.clone()) {
            st.notes.push(text);
        }
    }
    for (collection, key) in snippet_away {
        if at_home.contains(&(collection, key.clone())) {
            continue;
        }
        let text = format!(
            "{collection}/{} ({}): the copy a folder lists of this snippet object differs \
             between the tenant and {}, but the listing of the snippet itself does not; not \
             planned",
            printable(key.name.as_deref().unwrap_or_default()),
            shown_container(&key.folder),
            snap.shown()
        );
        if st.noted.insert(text.clone()) {
            st.notes.push(text);
        }
    }
    for ((snippet, collection), count) in &snippet_changes {
        st.notes.push(format!(
            "snippet {}/{collection}: {count} difference(s) between the tenant and {}; \
             scmuggler writes only into a snippet that is not predefined or read-only and \
             whose definition it read from the tenant, so nothing is planned for them",
            printable(snippet),
            snap.shown()
        ));
    }
    for ((folder, collection), count) in &nameless {
        st.notes.push(format!(
            "{}/{collection}: {count} change(s) to objects without a name, which cannot be \
             addressed; not planned",
            shown_container(folder)
        ));
    }

    notes::unread_for_deletes(live, tree, &pending, &mut st.notes);

    // The tenant's listings now, and as they will be once the plan ran. A
    // place the tenant did not list is in neither map.
    let changes = Changes::of(&pending);
    let listings = Listings::build(&inp, &scope, &cx, &changes, &mut st)?;
    let views = Views::of(&listings);
    let after = views.after;

    notes::stub_rules(live, &pending, after, &cx, &mut st.notes)?;

    let rule_deletes = rule_deletes(&pending);
    let pass = Pass {
        inp: &inp,
        scope: &scope,
        cx: &cx,
    };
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
