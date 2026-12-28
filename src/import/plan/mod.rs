//! The planner of folder and snippet config: `plan_with` runs passes of
//! `plan_pass` until a pass finds nothing more to hold back.

use super::*;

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
    let mut risky = HeldBack::default();
    // The certificates that got a private key from a file in this run.
    let keys_from_files = snap
        .missing_secrets()
        .map(diff::MissingSecrets::keys_from_files)
        .unwrap_or_default();
    // The creates of this pass that are not planned because another object
    // holds their value or because they name such a create, each with the
    // reason as a note says it. What names one of them is held back.
    let mut not_created: BTreeMap<Held, String> = BTreeMap::new();
    // The tenant side can hold more collections than the snapshot, read
    // for the reference check; only what the snapshot holds is compared.
    let held = snap.collections();
    let in_scope: Vec<&'static Collection> = match collections {
        Some(named) => named.to_vec(),
        None => client::all_collections()
            .filter(|c| held.contains(&c.name))
            .collect(),
    };
    let whole = collections.is_none_or(client::covers_default);
    // The collections of a snippet that are compared and planned.
    let of_snippets: Vec<&'static Collection> = client::snippet_collections(&in_scope);
    let mut report = diff::compare_selected(live, snap, &[], snippets, &in_scope, whole)?;
    // A rule that is deleted and created again for its place (an earlier
    // pass found that the order cannot be reached otherwise) is a delete
    // of the tenant's rule and a create of the snapshot's, whether or not
    // its content differs.
    // The rules that are created again with other content than the
    // tenant's rule has, each with the difference: a create shows no
    // body in the short plan, and no plan shows what the tenant's rule
    // loses.
    let mut content_info: Vec<String> = Vec::new();
    for (folder, collection, name) in &held_back.recreate {
        if !held_back.recreates(folder, collection, name) {
            continue;
        }
        let home = |place: &diff::Place, key: &diff::Key| {
            place.scope == diff::Scope::Folder
                && place.folder == *folder
                && place.collection == *collection
                && key.object.folder == *folder
                && key.object.snippet.is_none()
                && key.object.name.as_deref() == Some(name.as_str())
                && !key.marker
        };
        let at = report.items.iter().position(|item| match item {
            Item::Added { place, key, .. }
            | Item::Deleted { place, key, .. }
            | Item::Modified { place, key, .. } => home(place, key),
            _ => false,
        });
        let pair = |place: diff::Place, key: diff::Key, old: Value, new: Value| {
            [
                Item::Deleted {
                    place: place.clone(),
                    key: key.clone(),
                    value: old,
                    position: None,
                },
                Item::Added {
                    place,
                    key,
                    value: new,
                    position: None,
                },
            ]
        };
        match at.map(|i| (i, report.items[i].clone())) {
            Some((
                i,
                Item::Modified {
                    place,
                    key,
                    before,
                    after,
                },
            )) => {
                let c = collection_named(collection).1;
                let (old, new) = (comparable(c, &before), comparable(c, &after));
                let (old, new) = snapshot::shown_pair(&old, &new);
                let text = linediff::unified(&yaml::emit(&old), &yaml::emit(&new), CONTEXT_LINES);
                let lines: Vec<String> = text
                    .lines()
                    .map(|l| format!("  {}", printable(l)))
                    .collect();
                content_info.push(format!(
                    "{}/{collection}/{}: this rule is deleted and created again for its place, \
                     and its content changes too:\n{}",
                    shown_container(folder),
                    printable(name),
                    lines.join("\n")
                ));
                report.items.splice(i..=i, pair(place, key, before, after));
            }
            // An add or a delete of that rule is planned as it is.
            Some(_) => {}
            None => {
                let own = |side: &Snapshot| -> Result<Option<Value>> {
                    Ok(side
                        .listing(folder, collection)?
                        .unwrap_or_default()
                        .into_iter()
                        .find(|v| {
                            v.get("name").and_then(Value::as_str) == Some(name.as_str())
                                && v.get("folder").and_then(Value::as_str) == Some(folder.as_str())
                                && v.get("snippet").is_none()
                                && !side.manifest().is_marker(v, folder)
                        }))
                };
                if let (Some(old), Some(new)) = (own(live)?, own(snap)?) {
                    let place = diff::Place {
                        folder: folder.clone(),
                        collection,
                        scope: diff::Scope::Folder,
                    };
                    let key = diff::Key {
                        object: ObjectKey::keyed(collection, &new, folder),
                        content: None,
                        marker: false,
                    };
                    report.items.extend(pair(place, key, old, new));
                }
            }
        }
    }
    // An object a folder above provides with other content overrides that
    // object when it is created; only `--override-inherited` asks for that.
    // A rule the tenant holds with the same text that names an object the
    // tenant holds with other content is provided only when the tenant's
    // objects are accepted; otherwise it is a rule to plan like any other.
    let mut rules_below: Vec<String> = Vec::new();
    for item in &mut report.items {
        let Item::Provided {
            place,
            key,
            value,
            by,
            locked,
            same,
            names_other,
            ..
        } = item
        else {
            continue;
        };
        let Some(objects) = names_other else {
            continue;
        };
        // `--use-inherited` does not accept a name the partner collection
        // holds, so a rule that names one is planned like any other.
        let accepted = inherited == Inherited::Use && !objects.iter().any(|o| o.partner());
        if accepted && objects.is_empty() {
            *same = true;
            *names_other = None;
        } else if !accepted {
            if inherited == Inherited::Override {
                rules_below.push(format!(
                    "{}/{}: the rule `{}` is created in this folder (--override-inherited) \
                     although {} holds a rule of that name with the same content, {}; the \
                     tenant evaluates that rule above this folder's own rules, so it still \
                     matches first, and whether the API takes a rule of a name that a snippet \
                     or a folder above holds was not tried",
                    printable(&place.folder),
                    place.collection,
                    printable(key.object.name.as_deref().unwrap_or_default()),
                    diff::provided_by(by, *locked),
                    diff::names_other_text(objects)
                ));
            }
            *item = Item::Added {
                place: place.clone(),
                key: key.clone(),
                value: value.clone(),
                position: None,
            };
        }
    }
    if inherited == Inherited::Override {
        for item in &mut report.items {
            if let Item::Provided {
                place,
                key,
                value,
                by,
                locked,
                by_collection,
                same: false,
                ..
            } = item
            {
                if *by_collection == place.collection {
                    let rule =
                        client::collection_named(place.collection).is_some_and(|(_, c)| c.ordered);
                    let single = client::collection_named(place.collection)
                        .is_some_and(|(_, c)| c.identity == client::Identity::Single);
                    if single {
                        let secret = client::collection_named(place.collection)
                            .is_some_and(|(_, c)| c.holds_unsendable_secret(by));
                        rules_below.push(format!(
                            "{}/{}: the converted settings object is created in this folder \
                             (--override-inherited) and takes the place of the settings the \
                             folder gets from {} today{}, as a whole:\n{}",
                            printable(&place.folder),
                            place.collection,
                            diff::provided_by(by, *locked),
                            match secret {
                                true =>
                                    ", which hold a secret that the converted settings do not \
                                     have",
                                false => "",
                            },
                            diff::provided_diff(place.collection, value, by).trim_end()
                        ));
                    }
                    if rule && key.object.folder == place.folder && key.object.snippet.is_none() {
                        rules_below.push(format!(
                            "{}/{}: the rule `{}` is created in this folder \
                             (--override-inherited) although {} holds a rule of that name with \
                             other content; the tenant evaluates that rule above this folder's \
                             own rules, so it still matches first, and whether the API takes a \
                             rule of a name that a snippet or a folder above holds was not tried",
                            printable(&place.folder),
                            place.collection,
                            printable(key.object.name.as_deref().unwrap_or_default()),
                            diff::provided_by(by, *locked)
                        ));
                    }
                    *item = Item::Added {
                        place: place.clone(),
                        key: key.clone(),
                        value: value.clone(),
                        position: None,
                    };
                }
            }
        }
    }
    let provided_notes = provided_notes(&report, snap.shown(), inherited);
    // A converted snapshot only creates: an object the tenant already holds
    // with other content is not updated, because a whole-object PUT would
    // drop every field the converted config does not have. It gets one note
    // at the folder that defines it (a copy a lower folder lists gets none),
    // and with no update planned, a rule of the tenant is not moved either.
    let mut left_as_is: Vec<String> = Vec::new();
    if snap.manifest().converted_from.is_some() {
        report.items.retain(|item| {
            let Item::Modified { place, key, .. } = item else {
                return true;
            };
            if place.scope == diff::Scope::Tenant {
                return true;
            }
            let home = key.object.folder == place.folder && key.object.snippet.is_none();
            if home {
                left_as_is.push(format!(
                    "{}/{}/{}: the tenant has this object with other content than {}; an \
                     import of a converted snapshot only creates, so it is left as it is",
                    printable(&place.folder),
                    place.collection,
                    printable(key.object.name.as_deref().unwrap_or("(no name)")),
                    snap.shown()
                ));
            }
            false
        });
    }
    let shown = |side: &Which| match side {
        Which::A => live.shown(),
        Which::B => snap.shown(),
    };
    let mut notes: Vec<String> = left_as_is;
    notes.extend(rules_below);
    let mut quiet: BTreeMap<String, Quiet> = BTreeMap::new();
    for (note, same) in provided_notes {
        if same {
            quiet.insert(note.clone(), Quiet::AlreadyThere);
        }
        notes.push(note);
    }
    let mut problems: Vec<String> = Vec::new();
    for side in [live, snap] {
        if side
            .manifest()
            .folders
            .iter()
            .any(|f| snippet_of(&f.name).is_some())
        {
            bail!(
                "{} lists a folder whose name starts with a NUL character, which no folder of \
                 SCM has; the import cannot be planned",
                side.shown()
            );
        }
    }
    // Tenant-level objects are in no folder. They are planned first,
    // because a folder or a snippet that this plan creates can then hold
    // the objects the snapshot has in it.
    let mut tenant_notes: Vec<String> = Vec::new();
    let mut tenant_problems: Vec<String> = Vec::new();
    let tenant = plan_tenant(
        &report,
        (live, tree),
        snap,
        ids,
        &mut tenant_notes,
        &mut tenant_problems,
    )?;
    let created_in = |collection: &str| -> Vec<&Target> {
        let creates = tenant.writes.iter().filter_map(|op| match op {
            Op::Create { at, .. } => Some(at),
            _ => None,
        });
        creates
            .filter(|at| at.collection == collection)
            .filter(|at| {
                at.tenant
                    .as_ref()
                    .is_some_and(|t| t.api == scope::SETUP.name)
            })
            .collect()
    };
    let new_snippets: BTreeSet<&str> = created_in(scope::SETUP_SNIPPETS)
        .iter()
        .map(|at| at.name.as_str())
        .collect();
    // The folders the plan creates that the snapshot holds config of,
    // parents first, each with its parent's config name.
    let config_name = |listed: &str| -> String {
        let entries = live.manifest().folders.iter();
        let found = entries
            .into_iter()
            .find(|f| f.listed_as.as_deref() == Some(listed));
        found.map_or(listed, |f| f.name.as_str()).to_string()
    };
    let folder_definitions = match scope::SETUP.collection(scope::SETUP_FOLDERS) {
        Some(c) => snap.tenant_listing(&scope::SETUP, c)?.unwrap_or_default(),
        None => Vec::new(),
    };
    let mut definitions: BTreeMap<&str, &Value> = BTreeMap::new();
    for v in &folder_definitions {
        if let Some(name) = v.get("name").and_then(Value::as_str) {
            definitions.entry(name).or_insert(v);
        }
    }
    let definition = |name: &str| definitions.get(name).copied();
    // A tenant folder by its config or its listed name.
    let tenant_folder = |name: &str| {
        let entries = live.manifest().folders.iter();
        entries
            .into_iter()
            .any(|f| f.name == name || f.listed_as.as_deref() == Some(name))
    };
    let mut new_folders: Vec<(String, String)> = Vec::new();
    // A converted snapshot also defines folders it holds no config of (the
    // parents `convert --create-parents` adds), which pass on what the
    // tenant lists above them to the converted folders below.
    let converted = snap.manifest().converted_from.is_some();
    for at in created_in(scope::SETUP_FOLDERS) {
        let parent = definition(&at.name)
            .and_then(|v| v.get("parent"))
            .and_then(Value::as_str);
        let held = converted || snap.manifest().folder(&at.name).is_some();
        // A definition that is its own parent, or that names a folder the
        // tenant has, is a plan problem of the tenant-level plan; it must not
        // replace the tenant's place of that folder in the tree.
        if let (Some(parent), true) = (parent, held) {
            let parent = config_name(parent);
            if parent != at.name && !tenant_folder(&at.name) {
                new_folders.push((at.name.clone(), parent));
            }
        }
    }
    let is_new_folder = |name: &str| new_folders.iter().any(|(n, _)| n == name);
    // The snippets each folder has attached once the plan ran, for the
    // folders whose definition this plan writes.
    let mut attached_after: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for op in &tenant.writes {
        let (at, body) = match op {
            Op::Create { at, body } | Op::Update { at, body, .. } => (at, body),
            _ => continue,
        };
        let setup = at
            .tenant
            .as_ref()
            .is_some_and(|t| t.api == scope::SETUP.name);
        if setup && at.collection == scope::SETUP_FOLDERS {
            let names = body.get("snippets").and_then(Value::as_array);
            let names = names.into_iter().flatten().filter_map(Value::as_str);
            attached_after.insert(config_name(&at.name), names.map(str::to_string).collect());
        }
    }
    let extended = new_folders
        .iter()
        .fold(tree.clone(), |tree, (name, parent)| tree.with(name, parent));
    let tree = &extended;
    // A snippet is written when the tenant has it and it is not predefined
    // or read-only, or when this plan creates it.
    let snippets_of = scope::SETUP.collection(scope::SETUP_SNIPPETS);
    let live_definitions = live.snippet_definitions()?;
    let writable_snippet = |name: &str| -> bool {
        let (Some(defined), Some(c)) = (&live_definitions, snippets_of) else {
            return false;
        };
        let lower = name.trim().to_lowercase();
        if client::is_locked_snippet_name(name) || name.trim() != name {
            return false;
        }
        // A locked snippet whose name differs only in letter case or in
        // surrounding whitespace locks this name too.
        let alike = |v: &&Value| {
            c.name_of(v)
                .is_some_and(|n| n.trim().to_lowercase() == lower)
        };
        if defined.iter().filter(alike).any(|v| c.is_locked(v)) {
            return false;
        }
        let named = |v: &&Value| c.name_of(v) == Some(name);
        match defined.iter().find(named) {
            Some(definition) => !c.is_locked(definition),
            None => new_snippets.contains(name),
        }
    };
    let holds_snippet = |side: &Snapshot, name: &str| {
        let data = side.manifest().snippets.as_ref();
        data.is_some_and(|s| s.entry(name).is_some())
    };
    // The snippets whose objects this plan may write: the snapshot holds
    // them, and the tenant holds them or gets them from this plan.
    let snippet_names: Vec<String> = snap
        .manifest()
        .snippets
        .iter()
        .flat_map(|s| &s.exported)
        .map(|e| e.name.clone())
        .filter(|n| {
            writable_snippet(n) && (holds_snippet(live, n) || new_snippets.contains(n.as_str()))
        })
        .collect();
    let written_snippet = |name: &str| snippet_names.iter().any(|n| n == name);
    // The snippets attached to each folder in the tenant now, and once the
    // plan ran: a folder whose definition the plan writes has the list of
    // that write, and every other folder keeps what it has.
    let attached_before = |folder: &str| -> BTreeSet<&str> {
        let data = live.manifest().snippets.as_ref();
        let names = data.and_then(|s| s.attached.get(folder));
        names.into_iter().flatten().map(String::as_str).collect()
    };
    let attached_final = |folder: &str| -> BTreeSet<&str> {
        match attached_after.get(folder) {
            Some(names) => names.iter().map(String::as_str).collect(),
            None => attached_before(folder),
        }
    };
    // Whether a folder lists the objects of a snippet: the snippet is
    // attached to it or to a folder above it.
    let was_attached = |folder: &str, snippet: &str| {
        let line = tree.lineage(folder);
        line.iter().any(|f| attached_before(f).contains(snippet))
    };
    let will_be_attached = |folder: &str, snippet: &str| {
        let line = tree.lineage(folder);
        line.iter().any(|f| attached_final(f).contains(snippet))
    };
    let attached_in_snapshot = |folder: &str, snippet: &str| {
        let data = snap.manifest().snippets.as_ref();
        tree.lineage(folder).iter().any(|f| {
            let names = data.and_then(|s| s.attached.get(*f));
            names.is_some_and(|names| names.iter().any(|n| n == snippet))
        })
    };
    // True when `folder` lists the objects of `container`, a folder name or
    // a snippet key, now or once the plan ran.
    let lists = |folder: &str, container: &str| match snippet_of(container) {
        Some(snippet) => was_attached(folder, snippet) || will_be_attached(folder, snippet),
        None => tree.sees(folder, container),
    };
    let tenant_folders: Vec<&str> = live
        .manifest()
        .folders
        .iter()
        .map(|f| f.name.as_str())
        .chain(new_folders.iter().map(|(name, _)| name.as_str()))
        .collect();
    // True when an object of the container `from` can name an object of
    // the container `to`. A snippet's object takes effect in every folder
    // that lists it, so it can name what such a folder lists, and what a
    // folder below one defines.
    let can_name = |from: &str, to: &str| match snippet_of(from) {
        None => lists(from, to),
        Some(_) if from == to => true,
        Some(_) => tenant_folders.iter().any(|f| {
            lists(f, from) && (lists(f, to) || (snippet_of(to).is_none() && tree.sees(to, f)))
        }),
    };
    // A folder or snippet this plan creates holds no rule yet. A created
    // rule lands below the last item of its container (seen live), so the
    // rules of such a container are created in the snapshot's order and
    // need no move. A marker of a new folder has no id a move could name.
    let is_fresh = |container: &str| match snippet_of(container) {
        Some(snippet) => new_snippets.contains(snippet),
        None => is_new_folder(container),
    };
    let live_folders = live.manifest().folders.len();
    let folder_index = |name: &str| -> usize {
        if let Some(snippet) = snippet_of(name) {
            let at = snippet_names.iter().position(|n| n == snippet);
            return at.unwrap_or(usize::MAX);
        }
        let known = live.manifest().folders.iter().position(|f| f.name == name);
        let new = new_folders.iter().position(|(n, _)| n == name);
        let at = known.or(new.map(|at| live_folders + at));
        at.map_or(usize::MAX, |at| snippet_names.len() + at)
    };
    let compared = |folder: &str| match snippet_of(folder) {
        Some(snippet) => written_snippet(snippet),
        None => {
            (live.manifest().folder(folder).is_some() || is_new_folder(folder))
                && snap.manifest().folder(folder).is_some()
        }
    };
    // The folders of the tenant once the plan ran, and after them the
    // snippets this plan may write.
    let mut containers: Vec<String> = live
        .manifest()
        .folders
        .iter()
        .map(|f| f.name.clone())
        .collect();
    containers.extend(new_folders.iter().map(|(name, _)| name.clone()));
    containers.extend(snippet_names.iter().map(|n| snippet_key(n)));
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
                        quiet.insert(text.clone(), Quiet::NotCompared);
                    }
                    notes.push(text);
                }
            }
            Item::OrderChanged { place, .. } if place.scope == diff::Scope::Snippet => {
                if written_snippet(&place.folder) {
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
            } if is_new_folder(folder) => {}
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

    // What each change means for the tenant, by collection and object.
    let mut planned: BTreeMap<(&'static str, ObjectKey), Kind> = BTreeMap::new();
    let mut pending: Vec<Pending> = Vec::new();
    let mut noted: BTreeSet<String> = BTreeSet::new();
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
    // The objects left where they are because they change between two
    // collections that share their names, by label, each with the reason.
    let mut left_in_place: BTreeMap<String, String> = BTreeMap::new();
    // The objects whose update is left out because it names an object this
    // plan does not create, each with the reason. Such an object keeps
    // naming what it names in the tenant, which can block a delete.
    let mut not_updated: BTreeMap<String, String> = BTreeMap::new();
    // The rules that are left out because they name an object the plan
    // does not write. The rules below one are still created, so the plan
    // says it once more in a line of its own.
    let mut rules_left: Vec<String> = Vec::new();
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
            problems.push(format!(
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
        if in_snippet && !written_snippet(&place.folder) {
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
        let mut note_once = |text: String| {
            if noted.insert(text.clone()) {
                notes.push(text);
            }
        };
        // The copy a folder lists of a snippet's object. The object is
        // compared, and planned or noted, where the snippet holds it.
        if let Some(snippet) = object.snippet.as_deref().filter(|_| !in_snippet) {
            // A new folder lists what it inherits, which is no change.
            if is_new_folder(&place.folder) && !attached_final(&place.folder).contains(snippet) {
                continue;
            }
            let at_snippet = holds_snippet(snap, snippet)
                && (holds_snippet(live, snippet) || new_snippets.contains(snippet));
            if !at_snippet {
                note_once(format!(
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
            let wanted = attached_in_snapshot(&place.folder, snippet);
            let will = will_be_attached(&place.folder, snippet);
            if wanted != will {
                let (with, without) = match wanted {
                    true => (snap.shown(), "the tenant after this plan"),
                    false => ("the tenant after this plan", snap.shown()),
                };
                note_once(format!(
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
            if was_attached(&place.folder, snippet) != will {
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
        if !in_snippet && object.folder != place.folder && is_new_folder(&place.folder) {
            continue;
        }
        if !in_snippet && key.object.folder != place.folder {
            if !compared(&key.object.folder) {
                note_once(format!(
                    "{}/{} (folder {}): defined in a folder this import does not cover; \
                     not planned",
                    place.collection,
                    printable(&name),
                    printable(&key.object.folder)
                ));
            } else if kind == Kind::Create && !tree.sees(&place.folder, &key.object.folder) {
                note_once(format!(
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
            note_once(format!(
                "{label}: scmuggler never writes {} ({why}); not planned",
                c.name
            ));
            continue;
        }
        // A settings object the API can only replace is neither created
        // nor deleted.
        if c.address == Address::Whole && kind != Kind::Update {
            note_once(format!(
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
            note_once(format!(
                "{label}: the API changes {} by the folder that holds them, and scmuggler has \
                 no request for those of a snippet; not planned",
                c.name
            ));
            continue;
        }
        // An object that is written by name has no request for a snippet
        // (none was ever sent), also not the delete by id.
        if c.address == Address::Name && in_snippet && kind == Kind::Delete {
            note_once(format!(
                "{label}: scmuggler has no delete request for an object of {} in a snippet; \
                 not planned",
                c.name
            ));
            continue;
        }
        // The path of such a collection answers HTTP 404 in this tenant
        // (`ScmClient::serves`), so a write to it would stop an apply.
        if kind != Kind::Delete && live.does_not_serve(c.name) {
            note_once(format!(
                "{label}: the tenant does not serve {} (its path answers HTTP 404), so the \
                 object cannot be written there; not planned",
                c.name
            ));
            continue;
        }
        if let (Kind::Create, Some(why)) = (kind, c.no_create) {
            note_once(format!(
                "{label}: the tenant holds no such object, and {why}; not planned"
            ));
            continue;
        }
        if let (Kind::Delete, Some(why)) = (kind, c.no_delete) {
            note_once(format!(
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
            note_once(format!(
                "{label}: its name begins or ends with whitespace, and a request for {} names \
                 its object by name; not planned",
                c.name
            ));
            continue;
        }
        if c.address == Address::Name && !client::is_usable_name(&name) {
            note_once(format!(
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
        let follows = match (kind, attached_after.get(place.folder.as_str())) {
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
                && !is_new_folder(&place.folder)
                && !attached_before(&place.folder).contains(name.as_str());
            let own_rules = || -> Result<bool> {
                let wanted = listing_of(snap, &place.folder, c.name)?.unwrap_or_default();
                Ok(wanted.iter().any(|v| {
                    v.get("folder").and_then(Value::as_str) == Some(place.folder.as_str())
                        && v.get("snippet").is_none()
                        && !snap.manifest().is_marker(v, &place.folder)
                }))
            };
            if arrives && own_rules()? {
                note_once(format!(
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
            note_once(format!(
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
                note_once(format!(
                    "{shown}/{wanted}/{name}: the tenant holds an object of this name in {held}, \
                     and the API refuses a create under a name that {held} still holds (seen \
                     live: `is already in use`); nothing is planned for either. Delete the \
                     object in the tenant by hand, after removing whatever names it there, and \
                     run the import again"
                ));
                left_in_place.insert(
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
                note_once(format!(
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
            let left_out = !in_scope.iter().any(|s| s.name == other.name);
            if kind == Kind::Create && left_out && own(live, other.name)? {
                note_once(format!(
                    "{label}: the tenant holds a rule of this name in {}, which this import \
                     leaves out (--collection), and the API refuses a rule under a name the \
                     other rulebase holds; not planned (name both rulebases)",
                    other.name
                ));
                continue;
            }
            // A converted import never deletes, so the rule the tenant holds
            // in the other rulebase stays and the create would be refused.
            if kind == Kind::Create && converted && own(live, other.name)? {
                note_once(format!(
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
                rules_left.push(label.clone());
            }
            if d.shadowed {
                note_once(format!(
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
                    Kind::Create => not_created.insert(this, names),
                    _ => not_updated.insert(label.clone(), names),
                };
                continue;
            }
            if d.keyless {
                let names = format!(
                    "its `{}` names `{}`, which the tenant will hold without its private key",
                    d.field,
                    printable(&d.names)
                );
                note_once(format!(
                    "{label}: {names}, and the field needs the key ({}), so this {} is not \
                     planned either",
                    d.cause,
                    match kind {
                        Kind::Create => "create",
                        _ => "update",
                    }
                ));
                match kind {
                    Kind::Create => not_created.insert(this, names),
                    _ => not_updated.insert(label.clone(), names),
                };
                continue;
            }
            let names = format!(
                "its `{}` names `{}`, which this plan does not create",
                d.field,
                printable(&d.names)
            );
            note_once(format!(
                "{label}: {names} ({}); the API refuses a write that names an object the tenant \
                 does not have, so this {} is not planned either",
                d.cause,
                match kind {
                    Kind::Create => "create",
                    _ => "update",
                }
            ));
            if kind == Kind::Create {
                not_created.insert(this, names);
            } else {
                not_updated.insert(label.clone(), format!("{names} ({})", d.cause));
            }
            continue;
        }
        let mut sent_old: Option<Value> = None;
        let mut after_delete: Option<(String, String, String)> = None;
        let (op, value) = match item {
            Item::Added { value, .. } => {
                if is_stub(c, value) {
                    note_once(stub_note("created"));
                    continue;
                }
                // A snapshot that an older version converted can hold
                // config in a place no request stores (the decryption
                // exclusions inside the decryption settings). The create
                // goes out without it, and the plan says so.
                if snap.manifest().converted_from.is_some() {
                    for key in c.strip.iter().filter(|k| k.contains('.')) {
                        if snapshot::holds_strip_key(value, key) {
                            note_once(format!(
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
                        note_once(format!(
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
                        note_once(match twin_marked {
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
                    note_once(format!(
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
                        while let Some((_, parent)) = new_folders
                            .iter()
                            .find(|(n, _)| *n == listed_in)
                            .filter(|_| steps <= new_folders.len())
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
                            note_once(format!(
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
                        note_once(note);
                        not_created.insert(this, holds);
                        continue;
                    }
                    (None, _) => {}
                }
                let Some(mut body) = body(c, value) else {
                    note_once(format!(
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
                    note_once(note);
                    // What names it is left out too, and says why.
                    let why = match c.holds_unsendable_secret(&body) {
                        true => "it holds a secret the snapshot does not have in a form that can be sent",
                        false => "a write request cannot carry it",
                    };
                    not_created.insert(this, why.to_string());
                    continue;
                }
                let body = as_sent(body);
                (Op::Create { at, body }, value)
            }
            Item::Modified { before, after, .. } => {
                if is_stub(c, after) {
                    note_once(stub_note("updated"));
                    continue;
                }
                let (Some(old), Some(mut new)) = (body(c, before), body(c, after)) else {
                    note_once(format!(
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
                    note_once(format!(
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
                    note_once(note);
                    continue;
                }
                // An update is a PUT of the whole object, so a body without
                // the secret would remove the one the tenant holds.
                // An import of a certificate leaves the key as it is.
                if c.keyed.is_none() && c.holds_unsendable_secret(&old) {
                    note_once(format!(
                        "{label}: the tenant's object holds a secret and the snapshot's does \
                         not, so an update would remove it; not planned (change it by hand)"
                    ));
                    continue;
                }
                if let Some(why) = c.no_update {
                    note_once(format!("{label}: it differs, and {why}; not planned"));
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
                        note_once(format!(
                            "{label}: the snapshot gives it the `{key}` `{}`, which the \
                             tenant's {}/{} (folder {home}) holds, and the API takes that value \
                             once along a folder's line; the update is not planned (free the \
                             value in the tenant first, or run the import again once this \
                             plan has freed it)",
                            printable(&wanted),
                            c.name,
                            printable(&held_as)
                        ));
                        not_updated.insert(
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
                let Some(id) = id(&mut problems, "update") else {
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
                        note_once(format!(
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
                        note_once(format!(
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
                    note_once(format!(
                        "{label}: {} does not hold this entry, but it holds one here that the \
                         tenant lacks, and the API names a new entry itself, so this may be that \
                         entry made by hand; not deleted (delete it by hand if it is not wanted)",
                        snap.shown()
                    ));
                    continue;
                }
                let Some(id) = id(&mut problems, "delete") else {
                    continue;
                };
                // A snapshot from before such settings were stored as a
                // folder's own object may lack settings the tenant had
                // then, so their absence says nothing.
                if c.address == Address::Folder
                    && snap.manifest().converted_from.is_none()
                    && !snapshot::stores_own_settings(&snap.manifest().tool_version)
                {
                    note_once(format!(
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
        let in_order = c.keeps_creation_order() || (c.ordered && is_fresh(&folder_key));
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
            rank: (c_index, folder_index(&folder_key), listed_at, name),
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
        if noted.insert(text.clone()) {
            notes.push(text);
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
        if noted.insert(text.clone()) {
            notes.push(text);
        }
    }
    for ((snippet, collection), count) in &snippet_changes {
        notes.push(format!(
            "snippet {}/{collection}: {count} difference(s) between the tenant and {}; \
             scmuggler writes only into a snippet that is not predefined or read-only and \
             whose definition it read from the tenant, so nothing is planned for them",
            printable(snippet),
            snap.shown()
        ));
    }
    for ((folder, collection), count) in &nameless {
        notes.push(format!(
            "{}/{collection}: {count} change(s) to objects without a name, which cannot be \
             addressed; not planned",
            shown_container(folder)
        ));
    }

    // Tenant data that could not be read may hold a referrer of an object
    // the plan deletes.
    let deleting = pending.iter().filter(|p| p.kind == Kind::Delete).count();
    if deleting > 0 {
        let unchecked =
            format!("so references from it to the {deleting} object(s) to delete were not checked");
        // An object of a collection that is stored under one folder (an
        // auto VPN cluster under `All`) can name an object of a folder
        // below it. A tenant side that was read for some folders only does
        // not hold such a folder, so those references were not looked at.
        let mut unread: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for c in client::all_collections().filter(|c| !c.refs.is_empty()) {
            for folder in c.bound_to {
                if tree.holds(folder) && live.manifest().folder(folder).is_none() {
                    unread.entry(folder).or_default().push(c.name);
                }
            }
        }
        for (folder, collections) in unread {
            notes.push(format!(
                "{}: {} was not read for this folder, which this import does not cover, and \
                 the collections that exist only there ({}) can name objects of the folders \
                 below it, {unchecked}",
                printable(folder),
                live.shown(),
                collections.join(", ")
            ));
        }
        for folder in &live.manifest().skipped_folders {
            notes.push(format!(
                "{}: {} refused every request for this folder, {unchecked}",
                printable(folder),
                live.shown()
            ));
        }
        for folder in &live.manifest().folders {
            // A collection the tenant was found not to serve at all holds
            // no object anywhere, so nothing of it names a deleted object.
            let unlisted: Vec<&String> = folder
                .unavailable
                .iter()
                .filter(|c| !live.does_not_serve(c))
                .collect();
            if unlisted.len() > MANY_UNAVAILABLE {
                notes.push(format!(
                    "{}: {} did not list {} collections for this folder ({}, and others), \
                     {unchecked}",
                    printable(&folder.name),
                    live.shown(),
                    unlisted.len(),
                    printable(unlisted[0]),
                ));
                continue;
            }
            for collection in unlisted {
                notes.push(format!(
                    "{}/{}: {} did not list it, {unchecked}",
                    printable(&folder.name),
                    printable(collection),
                    live.shown()
                ));
            }
        }
        for snippet in live.manifest().snippets.iter().flat_map(|s| &s.skipped) {
            notes.push(format!(
                "snippet {}: {} did not list it, {unchecked}",
                printable(snippet),
                live.shown()
            ));
        }
        // A folder that has a snippet attached lists the snippet's objects,
        // so an object of it, or of a folder below it, can name one the
        // plan deletes in that snippet. The import pull reads such a
        // folder; this is the second line for a side that lacks one.
        let mut gone_in: BTreeMap<&str, usize> = BTreeMap::new();
        for p in pending.iter().filter(|p| p.kind == Kind::Delete) {
            if let Some(snippet) = snippet_of(&at_of(&p.op).folder) {
                *gone_in.entry(snippet).or_default() += 1;
            }
        }
        let m = live.manifest();
        for (folder, names) in m.snippets.iter().flat_map(|s| &s.attached) {
            if m.folder(folder).is_some() || m.skipped_folders.contains(folder) {
                continue;
            }
            for (snippet, count) in &gone_in {
                if names.iter().any(|n| n == snippet) {
                    notes.push(format!(
                        "{}: {} did not read this folder, which has snippet {} attached, so \
                         references from it and from the folders below it to the {count} \
                         object(s) to delete in that snippet were not checked",
                        printable(folder),
                        live.shown(),
                        printable(snippet)
                    ));
                }
            }
        }
        // A tenant side that was read for some snippets alone holds no other
        // snippet, and an object of one that a folder has attached next to
        // them can name an object to delete.
        let data = live.manifest().snippets.as_ref();
        let unread: BTreeSet<&str> = data
            .filter(|_| !live.manifest().snippet_filter.is_empty())
            .into_iter()
            .flat_map(|s| {
                let attached = s.attached.values().flatten();
                attached.filter(|n| s.entry(n).is_none() && !s.skipped.contains(n))
            })
            .map(String::as_str)
            .collect();
        if !unread.is_empty() {
            let names: Vec<String> = unread.iter().map(|n| printable(n)).collect();
            let listed = match names.len() {
                0..=5 => names.join(", "),
                n => format!("{}, and {} more", names[..3].join(", "), n - 3),
            };
            notes.push(format!(
                "snippets {listed}: {} was read only for the snippets this import is limited \
                 to, {unchecked}",
                live.shown()
            ));
        }
        // A tenant side that left out what SCM ships with did not read the
        // predefined snippets, so their rules were not looked at. Their
        // other objects are in the folder listings and were checked.
        let unread: BTreeSet<&str> = data
            .into_iter()
            .flat_map(|s| {
                let attached = s.attached.values().flatten();
                attached.filter(|n| s.entry(n).is_none() && !s.skipped.contains(n))
            })
            .filter(|n| {
                let left_out = live.manifest().without_predefined.as_ref();
                left_out.is_some_and(|locked| locked.contains(n))
            })
            .map(String::as_str)
            .collect();
        if !unread.is_empty() {
            let names: Vec<String> = unread.iter().map(|n| printable(n)).collect();
            let listed = match names.len() {
                0..=5 => names.join(", "),
                n => format!("{}, and {} more", names[..3].join(", "), n - 3),
            };
            notes.push(format!(
                "predefined snippets {listed}: {} was read without what SCM ships with, so the \
                 rules of these snippets were not read and references from them to the \
                 object(s) to delete were not checked (--with-predefined reads them)",
                live.shown()
            ));
        }
    }

    // The tenant's listings now, and as they will be once the plan ran. A
    // place the tenant did not list is in neither map.
    let mut before: BTreeMap<Place, Listing> = BTreeMap::new();
    for folder in &live.manifest().folders {
        for c in client::all_collections() {
            let Some(items) = live.listing(&folder.name, c.name)? else {
                continue;
            };
            let nul = |v: &Value, key: &str| {
                let text = v.get(key).and_then(Value::as_str);
                text.is_some_and(|t| t.contains('\u{0}'))
            };
            if items.iter().any(|v| nul(v, "folder") || nul(v, "snippet")) {
                problems.push(format!(
                    "an object of {} in folder {} has a NUL character in its `folder` or \
                     `snippet` value, which no name of SCM has",
                    c.name,
                    printable(&folder.name)
                ));
                continue;
            }
            let listing = items
                .into_iter()
                .map(|v| (key_in(c.name, &v, &folder.name), v))
                .collect();
            before.insert((folder.name.clone(), c.name), listing);
        }
    }
    // The snippets the tenant listed, each under its own key. One that
    // this plan creates has every collection, and none holds an object.
    for entry in live.manifest().snippets.iter().flat_map(|s| &s.exported) {
        let container = snippet_key(&entry.name);
        for c in live.snippet_collections() {
            let items = live
                .snippet_listing(&entry.name, c.name)?
                .unwrap_or_default();
            let listing = items
                .into_iter()
                .map(|v| (key_in(c.name, &v, &container), v))
                .collect();
            before.insert((container.clone(), c.name), listing);
        }
    }
    for name in snippet_names.iter().filter(|n| !holds_snippet(live, n)) {
        for c in &of_snippets {
            before.insert((snippet_key(name), c.name), Vec::new());
        }
    }
    // A folder this plan creates lists what its parent lists, and the
    // objects of the snippets attached to it.
    for (name, parent) in &new_folders {
        for c in client::all_collections().filter(|c| c.bound_to.is_empty()) {
            let Some(mut listing) = before.get(&(parent.clone(), c.name)).cloned() else {
                continue;
            };
            for snippet in attached_final(name) {
                let own = before.get(&(snippet_key(snippet), c.name));
                listing.extend(own.into_iter().flatten().cloned());
            }
            // The markers of the snippets attached to the new folder come
            // with it, below what it inherits.
            if c.ordered {
                let wanted = snap.listing(name, c.name)?.unwrap_or_default();
                let own = wanted.into_iter().filter(|v| {
                    snap.manifest().is_marker(v, name)
                        && v.get("folder").and_then(Value::as_str) == Some(name.as_str())
                });
                listing.extend(own.map(|v| (key_in(c.name, &v, name), v)));
            }
            before.insert((name.clone(), c.name), listing);
        }
    }
    // An object is listed in its folder and in every folder below it, so a
    // delete or update changes each listing that holds the object, also in
    // a folder or collection the snapshot has no data for, and a create
    // shows up in the object's folder and in the tenant folders below it.
    let mut after = before.clone();
    let updated: BTreeMap<(&'static str, &ObjectKey), &Value> = pending
        .iter()
        .filter(|p| p.kind == Kind::Update)
        .map(|p| ((at_of(&p.op).collection, &p.key), &p.value))
        .collect();
    let deleted: BTreeSet<(&'static str, &ObjectKey)> = pending
        .iter()
        .filter(|p| p.kind == Kind::Delete)
        .map(|p| (at_of(&p.op).collection, &p.key))
        .collect();
    let mut created: BTreeMap<(&str, &'static str), Vec<&Pending>> = BTreeMap::new();
    for p in pending.iter().filter(|p| p.kind == Kind::Create) {
        let at = at_of(&p.op);
        created
            .entry((at.folder.as_str(), at.collection))
            .or_default()
            .push(p);
    }
    // A folder lists its own object alone where it has one under the name
    // of an object of a folder above (seen live). When the plan deletes
    // such an override, the folders that listed it list the object above
    // again, which is found once the deletes are taken out.
    let mut overrides: Vec<(Place, String, String)> = Vec::new();
    for ((folder, collection), listing) in after.iter_mut() {
        if snippet_of(folder).is_none() {
            for (k, _) in listing.iter() {
                let own = k.snippet.is_none() && snippet_of(&k.folder).is_none();
                if let (true, true, Some(name)) =
                    (own, deleted.contains(&(*collection, k)), k.name.as_ref())
                {
                    overrides.push((
                        (folder.clone(), *collection),
                        k.folder.clone(),
                        name.clone(),
                    ));
                }
            }
        }
        listing.retain(|(k, _)| !deleted.contains(&(*collection, k)));
        for (k, v) in listing.iter_mut() {
            if let Some(new) = updated.get(&(*collection, &*k)) {
                *v = (*new).clone();
            }
        }
    }
    let mut back: Vec<(Place, ObjectKey, Value)> = Vec::new();
    for (place, home, name) in overrides {
        let here = after.get(&place);
        if here.is_some_and(|l| l.iter().any(|(k, _)| k.name.as_deref() == Some(&name))) {
            continue;
        }
        let above = tree.lineage(&home).into_iter().skip(1).find_map(|above| {
            let listing = after.get(&(above.to_string(), place.1))?;
            listing
                .iter()
                .find(|(k, _)| {
                    k.name.as_deref() == Some(name.as_str())
                        && k.snippet.is_none()
                        && k.folder == above
                })
                .cloned()
        });
        if let Some((key, value)) = above {
            back.push((place, key, value));
        }
    }
    for (place, key, value) in back {
        // The copy that comes back is no difference the plan leaves.
        let text = format!(
            "{}/{} (folder {}): the listing of a folder below {} differs between the \
             tenant and {}, but the listing of {} itself does not; not planned",
            place.1,
            printable(key.name.as_deref().unwrap_or_default()),
            printable(&key.folder),
            printable(&key.folder),
            snap.shown(),
            printable(&key.folder)
        );
        notes.retain(|n| *n != text);
        if let Some(listing) = after.get_mut(&place) {
            listing.push((key, value));
        }
    }
    // What each snippet holds of the objects the tenant has now.
    let snippet_state: BTreeMap<Place, Listing> = after
        .iter()
        .filter(|((container, _), _)| snippet_of(container).is_some())
        .map(|(place, listing)| (place.clone(), listing.clone()))
        .collect();
    // The copies a folder no longer lists because the plan detaches their
    // snippet from it or from a folder above it.
    let mut gone: BTreeSet<(String, &'static str, ObjectKey)> = BTreeSet::new();
    for ((folder, collection), listing) in after.iter_mut() {
        if snippet_of(folder).is_none() {
            let line = tree.lineage(folder);
            let was: BTreeSet<&str> = line.iter().flat_map(|f| attached_before(f)).collect();
            let will: BTreeSet<&str> = line.iter().flat_map(|f| attached_final(f)).collect();
            listing.retain(|(k, _)| {
                let from = snippet_of(&k.folder);
                let detached = from.is_some_and(|s| was.contains(s) && !will.contains(s));
                if detached {
                    gone.insert((folder.clone(), *collection, k.clone()));
                }
                !detached
            });
            // A snippet the plan attaches brings the objects it holds.
            for snippet in will.difference(&was) {
                let own = snippet_state.get(&(snippet_key(snippet), *collection));
                for (k, v) in own.into_iter().flatten() {
                    if !listing.iter().any(|(listed, _)| listed == k) {
                        listing.push((k.clone(), v.clone()));
                    }
                }
            }
        }
        for defining in tree.lineage(folder) {
            for p in created.get(&(defining, *collection)).into_iter().flatten() {
                listing.push((p.key.clone(), p.value.clone()));
            }
            // The folder also lists the objects of the snippets attached
            // to it or to a folder above it.
            for snippet in attached_final(defining) {
                let container = snippet_key(snippet);
                let new = created.get(&(container.as_str(), *collection));
                for p in new.into_iter().flatten() {
                    listing.push((p.key.clone(), p.value.clone()));
                }
            }
        }
    }
    let before_names = names_of(&before);
    let after_names = names_of(&after);

    // A rule the tenant lists without its content can name an object the
    // plan deletes, and the check below cannot see that. A rule names only
    // objects its own folder sees, and nothing names a rule.
    let nameable: Vec<&Pending> = pending
        .iter()
        .filter(|p| p.kind == Kind::Delete && !collection_named(at_of(&p.op).collection).1.ordered)
        .collect();
    if !nameable.is_empty() {
        let mut stubs: BTreeMap<(&str, &'static str), BTreeSet<&ObjectKey>> = BTreeMap::new();
        let folders = after.iter().filter(|((f, _), _)| snippet_of(f).is_none());
        for ((listed_in, collection), listing) in folders {
            let c = collection_named(collection).1;
            let stub = |v: &Value| is_stub(c, v) && !live.manifest().is_marker(v, listed_in);
            for (key, _) in listing.iter().filter(|(_, v)| stub(v)) {
                stubs
                    .entry((key.folder.as_str(), *collection))
                    .or_default()
                    .insert(key);
            }
        }
        for ((folder, collection), rules) in &stubs {
            let in_reach = nameable
                .iter()
                .filter(|p| can_name(folder, &p.key.folder))
                .count();
            if in_reach > 0 {
                let key = collection_named(collection).1.content_key;
                notes.push(format!(
                    "{}/{collection}: {} listed {} rule(s) of this folder without content (no \
                     `{}`), so references from them to the {in_reach} object(s) to delete \
                     that they can name were not checked",
                    printable(folder),
                    live.shown(),
                    rules.len(),
                    key.unwrap_or_default()
                ));
            }
        }
        // The same holds for a snippet rule the tenant listed without
        // content. A web security rule has no `action` by its schema.
        let attached = live.manifest().snippets.iter().flat_map(|s| &s.attached);
        let names: BTreeSet<&String> = attached.flat_map(|(_, names)| names).collect();
        for name in names {
            let web = |v: &Value| v.get("policy_type").and_then(Value::as_str) == Some("Internet");
            for (c, rules) in live.snippet_rules(name)?.unwrap_or_default() {
                let empty = rules.iter().filter(|v| is_stub(c, v) && !web(v)).count();
                if empty > 0 {
                    notes.push(format!(
                        "snippet {}/{}: {} listed {empty} rule(s) of this snippet without \
                         content (no `{}`), so references from them to the {} object(s) to \
                         delete were not checked",
                        printable(name),
                        c.name,
                        live.shown(),
                        c.content_key.unwrap_or_default(),
                        nameable.len()
                    ));
                }
            }
        }
    }

    // A write that names an object the snapshot holds and the tenant will
    // not have (a snippet object, or one from a folder the import does not
    // cover) is planned, with a note. A member that names no object in the
    // snapshot either is a literal such as `any` or an address.
    let mut snapshot_names: BTreeMap<(&str, &'static str), Option<BTreeSet<String>>> =
        BTreeMap::new();
    // The rules of folders that the plan deletes, by collection, folder,
    // and name.
    let rule_deletes: BTreeSet<(&'static str, &str, &str)> = pending
        .iter()
        .filter(|p| p.kind == Kind::Delete)
        .map(|p| at_of(&p.op))
        .filter(|at| at.tenant.is_none() && snippet_of(&at.folder).is_none())
        .filter(|at| collection_named(at.collection).1.rulebase().is_some())
        .map(|at| (at.collection, at.folder.as_str(), at.name.as_str()))
        .collect();
    // The objects a converted snapshot holds that are not created because a
    // folder above holds one of their name with other content, or in the
    // other collection of a pair that shares names. A write that names one
    // would use the tenant's object, so it is held back with it.
    let mut shadowed: BTreeMap<&str, Vec<(&str, &'static str, String)>> = BTreeMap::new();
    // With `--use-inherited`: the same objects, which a write names on
    // purpose, each with where the tenant's object comes from and how it
    // differs, for one note per write that uses it.
    let mut used: BTreeMap<&str, Vec<(&str, &'static str, String, String)>> = BTreeMap::new();
    for item in &report.items {
        let Item::Provided {
            place,
            key,
            value,
            by,
            by_collection,
            same: false,
            locked,
            ..
        } = item
        else {
            continue;
        };
        let Some(name) = key.object.name.as_deref() else {
            continue;
        };
        if key.object.folder != place.folder || key.object.snippet.is_some() {
            continue;
        }
        let same_collection = *by_collection == place.collection;
        // With `--use-inherited` a write names the tenant's object on
        // purpose; a name the other collection of a pair holds is still
        // held back, because the write would name another kind of object.
        if same_collection && inherited == Inherited::Use {
            used.entry(name).or_default().push((
                place.folder.as_str(),
                place.collection,
                diff::provided_by(by, *locked),
                diff::provided_diff(place.collection, value, by),
            ));
            continue;
        }
        let cause = match same_collection {
            true => "a folder above holds with other content".to_string(),
            false => format!("a folder above holds as an object of {by_collection}"),
        };
        shadowed
            .entry(name)
            .or_default()
            .push((place.folder.as_str(), place.collection, cause));
    }
    for p in pending.iter().filter(|p| p.kind != Kind::Delete) {
        let at = at_of(&p.op);
        for (reference, name) in references(at.collection, &p.value) {
            let shadow = shadowed
                .get(name)
                .into_iter()
                .flatten()
                .find(|(home, c, _)| reference.to.contains(c) && can_name(&at.folder, home));
            let uses = used
                .get(name)
                .into_iter()
                .flatten()
                .find(|(home, c, ..)| reference.to.contains(c) && can_name(&at.folder, home));
            if let Some((_, c, provider, diff)) = uses {
                notes.push(format!(
                    "{}: its `{}` names `{}`, which {provider} holds with other content than the \
                     converted {c} object; this write uses the tenant's object (--use-inherited). \
                     `-` is the converted object, `+` the tenant's:\n{}",
                    target_label(at),
                    reference.field,
                    printable(name),
                    diff.trim_end()
                ));
            }
            if let Some((_, _, cause)) = shadow {
                risky
                    .dependents
                    .entry((at.folder.clone(), at.collection, at.name.clone()))
                    .or_insert(Dependent {
                        field: reference.field,
                        names: name.to_string(),
                        cause: cause.clone(),
                        shadowed: true,
                        keyless: false,
                    });
                continue;
            }
            // A field that uses a certificate with its private key, and a
            // certificate the tenant will hold without one: the API
            // refuses that write (seen live for an inbound inspection
            // rule), so it is left out until the certificate has its key.
            let needs_key = client::KEY_USERS
                .iter()
                .any(|(c, field)| *c == at.collection && *field == reference.field);
            if needs_key {
                let mut keyless = false;
                for t in reference.to {
                    let Some(keyed) = collection_named(t).1.keyed else {
                        continue;
                    };
                    let of = |side: &Snapshot| -> Result<Option<Value>> {
                        // The folder's own certificate of the name is the
                        // one a name resolves to there, before a copy from
                        // a folder above or a snippet.
                        let own = |v: &Value| {
                            v.get("snippet").is_none()
                                && v.get("folder").and_then(Value::as_str) == Some(&at.folder)
                        };
                        Ok(listing_of(side, &at.folder, t)?.and_then(|items| {
                            let named =
                                |v: &&Value| v.get("name").and_then(Value::as_str) == Some(name);
                            items
                                .iter()
                                .filter(named)
                                .find(|v| own(v))
                                .or_else(|| items.iter().find(named))
                                .cloned()
                        }))
                    };
                    // The tenant did not list this collection for the
                    // folder (a folder the plan creates, a refusal):
                    // nothing is known about the certificate there.
                    if listing_of(live, &at.folder, t)?.is_none() {
                        continue;
                    }
                    // The key export never gives the key of a CA (seen
                    // live), so a CA the tenant holds may have one.
                    let ca = |v: &Value| {
                        matches!(v.get("ca"), Some(Value::Bool(true)))
                            || v.get("ca").and_then(Value::as_str) == Some("true")
                    };
                    // A key the user gave from a file in this run counts
                    // like a key of the snapshot.
                    let home = |v: &Value| match v.get("snippet").and_then(Value::as_str) {
                        Some(snippet) => snippet_key(snippet),
                        None => v
                            .get("folder")
                            .and_then(Value::as_str)
                            .unwrap_or(&at.folder)
                            .to_string(),
                    };
                    let from_file =
                        |v: &Value| keys_from_files.contains(&(home(v), name.to_string()));
                    let has_key = |v: &Value| {
                        v.get(keyed.key).is_some_and(|k| k.as_str().is_some()) || from_file(v)
                    };
                    keyless |= match (of(live)?, of(snap)?) {
                        // The snapshot's certificate of the name is another
                        // object than the one the tenant lists there (an
                        // override of a copy from above): the plan creates
                        // it, with the key the snapshot or a file gives.
                        (Some(theirs), Some(ours)) if home(&theirs) != home(&ours) => {
                            !has_key(&ours)
                        }
                        // The tenant's read says that a certificate has no
                        // key only when it asked for the keys.
                        (Some(theirs), ours) => {
                            // A key of the snapshot is added by this plan.
                            // The name resolves to the snapshot's
                            // certificate once the plan is applied, and
                            // to the tenant's where the snapshot has none.
                            let given = match &ours {
                                Some(ours) => has_key(ours),
                                None => from_file(&theirs),
                            };
                            theirs.get(keyed.key) == Some(&Value::Null) && !ca(&theirs) && !given
                        }
                        // The plan creates it from the snapshot, without a
                        // key when the snapshot holds none.
                        (None, Some(ours)) => !has_key(&ours),
                        (None, None) => false,
                    };
                }
                if keyless {
                    risky
                        .dependents
                        .entry((at.folder.clone(), at.collection, at.name.clone()))
                        .or_insert(Dependent {
                            field: reference.field,
                            names: name.to_string(),
                            cause: KEYLESS_CAUSE.to_string(),
                            shadowed: false,
                            keyless: true,
                        });
                    continue;
                }
            }
            let mut in_snapshot = false;
            let mut tenant_read = true;
            // A collection neither side holds (one that is read on request
            // only) says nothing about the name.
            let held = |t: &&&str| live.manifest().may_hold(t) || snap.manifest().may_hold(t);
            for t in reference.to.iter().filter(held) {
                let place = (at.folder.as_str(), *t);
                if let std::collections::btree_map::Entry::Vacant(e) = snapshot_names.entry(place) {
                    e.insert(listing_of(snap, &at.folder, t)?.map(|items| {
                        items
                            .iter()
                            .filter_map(|v| v.get("name").and_then(Value::as_str))
                            .map(str::to_string)
                            .collect()
                    }));
                }
                in_snapshot |= snapshot_names[&place]
                    .as_ref()
                    .is_some_and(|names| names.contains(name));
                // A tenant that does not serve the collection holds no
                // object of it, which is as good as a listing.
                tenant_read &= has_listing(&before_names, &at.folder, t) || live.does_not_serve(t);
            }
            let resolves = reference
                .to
                .iter()
                .any(|t| !named(&after_names, &at.folder, t, name).is_empty());
            // The named object is one this plan decided not to create.
            // The tenant would refuse this write, so the next pass leaves
            // it out as well. That holds also where the tenant did not list
            // one of the collections the reference can name: the name is
            // the one of the object that was left out, and no listing that
            // was read resolves it.
            let cause = not_created.iter().find(|((home, collection, held), _)| {
                held == name && reference.to.contains(collection) && can_name(&at.folder, home)
            });
            // A field that holds only object names and a few words: a
            // member that is neither, anywhere, is a name the API refuses.
            let nowhere = !in_snapshot
                && reference.to.iter().any(|t| held(&t))
                && !reference.words.is_empty()
                && !reference.words.contains(&name);
            if (in_snapshot || nowhere) && (tenant_read || cause.is_some()) && !resolves {
                let twin = collection_named(at.collection).1.other_rulebase();
                let leaves = twin.filter(|twin| {
                    p.kind == Kind::Create
                        && rule_deletes.contains(&(twin.name, at.folder.as_str(), at.name.as_str()))
                });
                if leaves.is_some() {
                    risky.rules.insert(
                        (at.folder.clone(), at.collection, at.name.clone()),
                        format!("`{}` names `{}`", reference.field, printable(name)),
                    );
                }
                // A rule that would be deleted and created again for its
                // place stays as it is when its create may be refused.
                let again = p.kind == Kind::Create
                    && held_back.recreates(&at.folder, at.collection, &at.name);
                if again {
                    risky
                        .no_recreate
                        .insert((at.folder.clone(), at.collection, at.name.clone()));
                    continue;
                }
                // The API refuses a write that names an object the tenant
                // does not have (seen live), and an apply stops there. So
                // whatever the reason the snapshot's object is not written
                // (a secret that cannot be sent, a collection that is never
                // written, a create an earlier rule left out), the write
                // that names it is left out of the next pass too.
                // A field the API was seen not to check (the zones of a
                // rule) holds a write back only behind a recorded cause.
                if leaves.is_none() && (cause.is_some() || !reference.unchecked) {
                    let cause = match cause {
                        Some((_, cause)) => cause.clone(),
                        None if nowhere => NOWHERE_CAUSE.to_string(),
                        None => NOT_WRITTEN_CAUSE.to_string(),
                    };
                    risky
                        .dependents
                        .entry((at.folder.clone(), at.collection, at.name.clone()))
                        .or_insert(Dependent {
                            field: reference.field,
                            names: name.to_string(),
                            cause,
                            shadowed: false,
                            keyless: false,
                        });
                }
                notes.push(format!(
                    "{}: its `{}` names `{}`, which the tenant will not have after this plan \
                     (the snapshot's object of that name is not written); the {} stays in the \
                     plan, and the tenant may refuse it",
                    target_label(at),
                    reference.field,
                    printable(name),
                    if p.kind == Kind::Create {
                        "create"
                    } else {
                        "update"
                    }
                ));
            }
        }
    }

    // What names a held-back create is held back in the next pass, and so
    // on down a chain. Each next level is found here from the writes of
    // this pass, so that one more pass, and not one per level, plans
    // without them: a write is held back when every object its name
    // resolves to is a create held back so far, as the next pass would
    // find once that create is gone.
    {
        let cause_of = |d: &Dependent| match d.shadowed {
            true => format!(
                "its `{}` names `{}`, which {}",
                d.field,
                printable(&d.names),
                d.cause
            ),
            false => format!(
                "its `{}` names `{}`, which this plan does not create",
                d.field,
                printable(&d.names)
            ),
        };
        let mut naming: BTreeMap<&str, Vec<(&Pending, &'static Reference)>> = BTreeMap::new();
        for p in pending.iter().filter(|p| p.kind != Kind::Delete) {
            for (reference, name) in references(at_of(&p.op).collection, &p.value) {
                naming.entry(name).or_default().push((p, reference));
            }
        }
        let mut held: BTreeSet<(&'static str, String, String)> = BTreeSet::new();
        let mut work: Vec<(&'static str, String, String, String)> = Vec::new();
        for p in pending.iter().filter(|p| p.kind == Kind::Create) {
            let at = at_of(&p.op);
            let key = (at.folder.clone(), at.collection, at.name.clone());
            if let Some(d) = risky.dependents.get(&key) {
                held.insert((at.collection, at.folder.clone(), at.name.clone()));
                work.push((
                    at.collection,
                    at.folder.clone(),
                    at.name.clone(),
                    cause_of(d),
                ));
            }
        }
        while let Some((collection, home, name, cause)) = work.pop() {
            for (p, reference) in naming.get(name.as_str()).into_iter().flatten() {
                let at = at_of(&p.op);
                let key = (at.folder.clone(), at.collection, at.name.clone());
                if risky.dependents.contains_key(&key) || risky.rules.contains_key(&key) {
                    continue;
                }
                if !reference.to.contains(&collection) || !can_name(&at.folder, &home) {
                    continue;
                }
                let twin = collection_named(at.collection).1.other_rulebase();
                let swaps = twin.is_some_and(|twin| {
                    p.kind == Kind::Create
                        && rule_deletes.contains(&(twin.name, at.folder.as_str(), at.name.as_str()))
                });
                if swaps {
                    continue;
                }
                if p.kind == Kind::Create
                    && held_back.recreates(&at.folder, at.collection, &at.name)
                {
                    risky
                        .no_recreate
                        .insert((at.folder.clone(), at.collection, at.name.clone()));
                    continue;
                }
                let only_held = reference.to.iter().all(|t| {
                    named(&after_names, &at.folder, t, &name).iter().all(|k| {
                        k.snippet.is_none() && held.contains(&(*t, k.folder.clone(), name.clone()))
                    })
                });
                let in_snapshot = match snapshot_names.get(&(at.folder.as_str(), collection)) {
                    Some(names) => names.as_ref().is_some_and(|n| n.contains(&name)),
                    None => listing_of(snap, &at.folder, collection)?.is_some_and(|items| {
                        items
                            .iter()
                            .any(|v| v.get("name").and_then(Value::as_str) == Some(name.as_str()))
                    }),
                };
                if !only_held || !in_snapshot {
                    continue;
                }
                let d = Dependent {
                    field: reference.field,
                    names: name.clone(),
                    cause: cause.clone(),
                    shadowed: false,
                    keyless: false,
                };
                if p.kind == Kind::Create
                    && held.insert((at.collection, at.folder.clone(), at.name.clone()))
                {
                    work.push((
                        at.collection,
                        at.folder.clone(),
                        at.name.clone(),
                        cause_of(&d),
                    ));
                }
                risky.dependents.insert(key, d);
            }
        }
    }

    // A delete must not leave a remaining object that names the deleted
    // one. An inherited object is listed in every folder that sees it, so
    // the folder a referrer is listed in says which object its member
    // names. Where the tenant did not list the collection of a deleted
    // object for the referrer's folder, the member is taken to name that
    // object when the folder is the object's own or below it.
    let mut deletes_named: BTreeMap<(&'static str, &str), Vec<&Pending>> = BTreeMap::new();
    for p in pending.iter().filter(|p| p.kind == Kind::Delete) {
        let at = at_of(&p.op);
        deletes_named
            .entry((at.collection, at.name.as_str()))
            .or_default()
            .push(p);
    }
    let listed_folders: BTreeSet<&str> = after.keys().map(|(folder, _)| folder.as_str()).collect();
    // The folders each snippet is attached to once the plan ran.
    let mut attached_in: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let attaching = live
        .manifest()
        .snippets
        .iter()
        .flat_map(|s| s.attached.keys());
    let attaching: BTreeSet<&str> = attaching
        .chain(attached_after.keys())
        .map(String::as_str)
        .collect();
    for folder in attaching {
        for name in attached_final(folder) {
            attached_in.entry(name).or_default().push(folder);
        }
    }
    let mut candidates: Vec<(&str, &'static str, String, &Value)> = Vec::new();
    for ((folder, collection), listing) in &after {
        for (referrer, value) in listing {
            let label = format!(
                "{}/{}/{}",
                shown_container(&referrer.folder),
                collection,
                printable(referrer.name.as_deref().unwrap_or("(no name)"))
            );
            candidates.push((folder, collection, label.clone(), value));
            // The objects and rules of a snippet take effect in the folder
            // the snippet is attached to and in every folder below it, so
            // they are referrers in each of those folders' listings.
            if let Some(snippet) = snippet_of(folder) {
                for attached_to in attached_in.get(snippet).into_iter().flatten() {
                    for lower in listed_folders.iter().filter(|f| tree.sees(f, attached_to)) {
                        candidates.push((lower, collection, label.clone(), value));
                    }
                }
                continue;
            }
            // A collection that is bound to a folder is listed there only,
            // and some of them are not listed by folder at all (the auto
            // VPN clusters are stored under `All`). Its objects can name
            // an object of a folder below, so they are referrers there too.
            if collection_named(collection).1.bound_to.is_empty() {
                continue;
            }
            for lower in listed_folders
                .iter()
                .filter(|f| **f != folder.as_str() && tree.sees(f, folder))
            {
                candidates.push((lower, collection, label.clone(), value));
            }
        }
    }
    // The objects scoped to a device are in no snapshot, but they stay in
    // the tenant and can name what the plan deletes. Their name and their
    // device can be a serial number, so the label names neither.
    for (folder, collection, items) in live.device_scoped() {
        let label = format!(
            "{DEVICE_REFERRER} ({}/{collection}, {} such object(s))",
            shown_container(folder),
            items.len()
        );
        for value in items {
            candidates.push((folder.as_str(), collection, label.clone(), value));
        }
    }
    let mut referrers: BTreeMap<(&'static str, &ObjectKey), BTreeSet<String>> = BTreeMap::new();
    // The same for the copies of a snippet's objects that a folder loses
    // when the plan detaches the snippet.
    let mut detached_referrers: BTreeMap<(&'static str, &ObjectKey), BTreeSet<String>> =
        BTreeMap::new();
    for (folder, collection, label, value) in candidates {
        for (reference, name) in references(collection, value) {
            let mut left: Vec<(&'static str, &ObjectKey)> = Vec::new();
            let mut lost: Vec<(&'static str, &ObjectKey)> = Vec::new();
            for t in reference.to {
                if has_listing(&before_names, folder, t) {
                    let listed = named(&before_names, folder, t, name).iter();
                    for hit in listed.map(|key| (*t, *key)) {
                        if deleted.contains(&hit) {
                            left.push(hit);
                        } else if gone.contains(&(folder.to_string(), hit.0, hit.1.clone())) {
                            lost.push(hit);
                        }
                    }
                } else {
                    left.extend(
                        deletes_named
                            .get(&(*t, name))
                            .into_iter()
                            .flatten()
                            .filter(|p| can_name(folder, &p.key.folder))
                            .map(|p| (*t, &p.key)),
                    );
                }
            }
            let still_resolves = reference
                .to
                .iter()
                .any(|t| !named(&after_names, folder, t, name).is_empty());
            if still_resolves {
                continue;
            }
            let label = format!("{label} ({})", reference.field);
            for hit in left {
                referrers.entry(hit).or_default().insert(label.clone());
            }
            for hit in lost {
                let found = detached_referrers.entry(hit).or_default();
                found.insert(label.clone());
            }
        }
    }
    // What to do about a referrer: one the snapshot's source holds is
    // changed there, one scoped to a device only in the tenant.
    let remedy = |found: &BTreeSet<String>, keep: &str| {
        let device = found
            .iter()
            .filter(|l| l.starts_with(DEVICE_REFERRER))
            .count();
        if device == 0 && keep == DETACH_KEEP {
            format!("{keep} or remove the reference in the snapshot's source")
        } else if device == 0 {
            format!("remove the reference in the snapshot's source or {keep}")
        } else if device == found.len() {
            format!(
                "the tenant has an object scoped to a device that names it, which no snapshot \
                 holds; change that object in the tenant first or {keep}"
            )
        } else {
            format!(
                "remove the reference in the snapshot's source, change the object scoped to a \
                 device in the tenant first, or {keep}"
            )
        }
    };
    let shown_referrers = |found: &BTreeSet<String>| {
        let mut names: Vec<String> = found.iter().take(REFERRERS_SHOWN).cloned().collect();
        if found.len() > REFERRERS_SHOWN {
            names.push(format!("{} more", found.len() - REFERRERS_SHOWN));
        }
        names.join(", ")
    };
    for ((collection, key), found) in &detached_referrers {
        problems.push(format!(
            "cannot detach {}: its {collection}/{} is still referenced by {}, which the plan \
             leaves in place; {}",
            shown_container(&key.folder),
            printable(key.name.as_deref().unwrap_or_default()),
            shown_referrers(found),
            remedy(found, DETACH_KEEP)
        ));
    }
    for p in pending.iter().filter(|p| p.kind == Kind::Delete) {
        let at = at_of(&p.op);
        let Some(found) = referrers.get(&(at.collection, &p.key)) else {
            continue;
        };
        problems.push(format!(
            "cannot delete {}: still referenced by {}, which the plan leaves in place; {}",
            target_label(at),
            shown_referrers(found),
            remedy(found, "keep the object")
        ));
    }

    // Rule order. Only the rules a folder or a snippet defines itself are
    // moved there.
    let mut moves: Vec<Op> = Vec::new();
    // The order the moves give a container's own named rules, for each
    // place whose moves were computed, and whether each rule stays where it
    // is. The markers of the snippets attached to a folder are in it too:
    // they never move, and a rule can be put right below one.
    let mut arranged: BTreeMap<Place, Vec<(ObjectKey, bool)>> = BTreeMap::new();
    // The places where a converted import leaves rules of the tenant out of
    // the snapshot's order; they have their own note.
    let mut held_places: BTreeSet<(String, &'static str)> = BTreeSet::new();
    // The created rules of each place whose rulebase has no move request,
    // in the order their creates are sent.
    let mut appended: BTreeMap<Place, Vec<ObjectKey>> = BTreeMap::new();
    for container in containers.iter().filter(|c| compared(c)) {
        let in_snippet = snippet_of(container).is_some();
        let shown = shown_container(container);
        for c in client::default_collections().filter(|c| c.ordered) {
            if in_snippet && !of_snippets.iter().any(|held| held.name == c.name) {
                continue;
            }
            let place = (container.clone(), c.name);
            // A snippet's rule file is always in the listed order.
            let recorded = in_snippet
                || (live.manifest().keeps_order_of(c.name)
                    && snap.manifest().keeps_order_of(c.name));
            if !recorded || unordered.contains(&place) {
                let new_rules = created
                    .get(&(container.as_str(), c.name))
                    .map_or(0, Vec::len);
                if new_rules > 0 {
                    let side = match snap.manifest().keeps_order_of(c.name) {
                        true => live.shown(),
                        false => snap.shown(),
                    };
                    notes.push(format!(
                        "{shown}/{}: {side} does not record rule order, so the {new_rules} \
                         created rule(s) are not moved into place",
                        c.name
                    ));
                }
                continue;
            }
            if !c.movable || is_fresh(container) {
                let mut new_rules: Vec<&Pending> = created
                    .get(&(container.as_str(), c.name))
                    .cloned()
                    .unwrap_or_default();
                new_rules.sort_by(|a, b| a.rank.cmp(&b.rank));
                let keys = new_rules.iter().map(|p| p.key.clone()).collect();
                appended.insert(place, keys);
                continue;
            }
            let (true, Some(wanted)) = (
                before.contains_key(&place),
                listing_of(snap, container, c.name)?,
            ) else {
                continue;
            };
            // A snippet marker on either side is no rule and never moves.
            let live_marker = |v: &Value| !in_snippet && live.manifest().is_marker(v, container);
            let snap_marker = |v: &Value| !in_snippet && snap.manifest().is_marker(v, container);
            let in_tenant: BTreeSet<ObjectKey> = listed(&before, container, c.name)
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
                key.folder == *container
                    && key.snippet.is_none()
                    && key.name.is_some()
                    && !markers.contains(key)
            };
            // A marker of this folder that both sides hold, with an id the
            // tenant listed, is a fixed point that a rule can be put below.
            let fixed = |key: &ObjectKey| {
                key.folder == *container
                    && in_tenant.contains(key)
                    && in_snapshot.contains(key)
                    && ids.marker(c.name, key).is_some_and(client::is_uuid)
            };
            let remaining: BTreeSet<ObjectKey> = listed(&after, container, c.name)
                .iter()
                .map(|(k, _)| k.clone())
                .collect();
            let arrange = |with_markers: bool| -> (Vec<ObjectKey>, Vec<ObjectKey>) {
                let keep = |k: &ObjectKey| own(k) || (with_markers && fixed(k));
                let current = listed(&before, container, c.name)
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
                        (Some(at), Some(marker)) => {
                            (at < marker) == (desired_at[k] < desired_at[m])
                        }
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
            // A converted snapshot describes only what it converted, so an
            // import of one moves only the rules it creates; a rule the
            // tenant had before the plan stays where it is.
            let mut stays = stays;
            let mut held_in_place = 0;
            if snap.manifest().converted_from.is_some() {
                for (i, key) in desired.iter().enumerate() {
                    let created = planned.get(&(c.name, key.clone())) == Some(&Kind::Create);
                    if !created && stays.insert(i) {
                        held_in_place += 1;
                    }
                }
            }
            if held_in_place > 0 {
                held_places.insert((container.clone(), c.name));
                notes.push(format!(
                    "{shown}/{}: {held_in_place} rule(s) the tenant already has are not in the \
                     order of {}; an import of a converted snapshot moves only the rules it \
                     creates, so they stay where they are",
                    c.name,
                    snap.shown()
                ));
            }
            arranged.insert(
                place.clone(),
                desired
                    .iter()
                    .enumerate()
                    .map(|(i, k)| (k.clone(), stays.contains(&i)))
                    .collect(),
            );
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
                        problems.push(format!(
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
                        folder: container.clone(),
                        name: name_of(key),
                        tenant: None,
                    },
                    id,
                    to,
                });
            }
            problems.append(&mut same_id);
            let unnamed = |state: &BTreeMap<Place, Listing>| {
                listed(state, container, c.name)
                    .iter()
                    .any(|(k, _)| k.folder == *container && k.snippet.is_none() && k.name.is_none())
            };
            if moves.len() > moves_before && (unnamed(&before) || unnamed(&after)) {
                notes.push(format!(
                    "{shown}/{}: holds a rule without a name, which cannot be moved, so its \
                     place among the moved rules is not restored",
                    c.name
                ));
            }
        }
    }

    // A difference in rule order that the moves do not remove must not
    // vanish: the last line of the plan would say that the tenant matches
    // the snapshot, or a created rule would end on the wrong side of a rule
    // that is never moved. The planned moves are applied to the tenant's
    // listing, and the result is compared with the snapshot's listing over
    // the rules both hold once the plan ran, the created ones included.
    let reordered: BTreeSet<(String, &'static str)> = reordered.into_iter().collect();
    let below = |folder: &str, defining: &str| folder != defining && tree.sees(folder, defining);
    for folder in containers.iter().map(String::as_str) {
        let in_snippet = snippet_of(folder).is_some();
        for c in client::default_collections().filter(|c| c.ordered) {
            if in_snippet && !of_snippets.iter().any(|held| held.name == c.name) {
                continue;
            }
            let collection = c.name;
            let place = (folder.to_string(), collection);
            let changed = reordered.contains(&place);
            let recorded = (in_snippet
                || (live.manifest().keeps_order_of(collection)
                    && snap.manifest().keeps_order_of(collection)))
                && !unordered.contains(&place);
            if !changed && !(recorded && compared(folder)) {
                continue;
            }
            let tokens = |state: &BTreeMap<Place, Listing>| -> Vec<RuleToken> {
                listed(state, folder, collection)
                    .iter()
                    .map(|(key, value)| rule_token(c, key, value))
                    .collect()
            };
            let now = tokens(&before);
            let kept = tokens(&after);
            let snapshot_listing = listing_of(snap, folder, collection)?.unwrap_or_default();
            let mut wanted_keys: Vec<(ObjectKey, &Value)> = snapshot_listing
                .iter()
                .map(|value| (key_in(c.name, value, folder), value))
                .collect();
            // The entries `diff` paired by content stand for the tenant's.
            if c.server_named {
                let tenant: Vec<(ObjectKey, &Value)> = listed(&before, folder, collection)
                    .iter()
                    .map(|(k, v)| (k.clone(), v))
                    .collect();
                let pairs = diff::pair_by_content(&tenant, &wanted_keys);
                for (key, _) in &mut wanted_keys {
                    if let Some(partner) = pairs.get(key) {
                        *key = partner.clone();
                    }
                }
            }
            let wanted: Vec<RuleToken> = wanted_keys
                .iter()
                .map(|(key, value)| rule_token(c, key, value))
                .collect();
            let in_tenant: BTreeSet<&RuleToken> = now.iter().collect();
            let kept: BTreeSet<&RuleToken> = kept.iter().collect();
            let in_snapshot: BTreeSet<&RuleToken> = wanted.iter().collect();
            let moved = after_moves(now.clone(), collection, &arranged, &below);
            let moved: Vec<RuleToken> = after_appends(moved, collection, &appended, &below)
                .into_iter()
                .filter(|t| kept.contains(t))
                .collect();
            // A place the plan leaves as it is was compared by `diff`.
            let touched = kept.iter().any(|t| !in_tenant.contains(t))
                || !moved.iter().eq(now.iter().filter(|t| kept.contains(t)));
            if !changed && !touched {
                continue;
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
                && c.address == Address::Id
                && !c.server_named
                && snap.manifest().converted_from.is_none();
            if by_recreating {
                let created_here: BTreeSet<&ObjectKey> =
                    appended.get(&place).into_iter().flatten().collect();
                let tenant_values: BTreeMap<&ObjectKey, &Value> =
                    listed(&before, folder, collection)
                        .iter()
                        .map(|(k, v)| (k, v))
                        .collect();
                let mut last: Option<usize> = None;
                let mut broken = false;
                let mut again: Vec<Held> = Vec::new();
                let mut possible = true;
                for (key, value) in &wanted_keys {
                    let token = rule_token(c, key, value);
                    let own = key.folder == folder
                        && key.snippet.is_none()
                        && !snap.manifest().is_marker(value, folder);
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
                        && body(c, value).is_some_and(|b| {
                            client::write_refusal_in(c, container_of(folder), &b).is_none()
                        });
                    match (&key.name, id_known && sendable) {
                        (Some(name), true) => {
                            again.push((folder.to_string(), collection, name.clone()))
                        }
                        _ => possible = false,
                    }
                }
                let new: Vec<Held> = again
                    .into_iter()
                    .filter(|h| !held_back.recreate.contains(h))
                    .collect();
                if possible && !new.is_empty() {
                    risky.recreate.extend(new);
                    continue;
                }
            }
            if differs {
                // The order is out of reach here (a marker or another item
                // that never moves is in the way), so no rule of the place
                // is deleted for it: the next pass leaves them all.
                for held in &held_back.recreate {
                    if held.0 == folder
                        && held.1 == collection
                        && held_back.recreates(&held.0, held.1, &held.2)
                    {
                        risky.no_recreate.insert(held.clone());
                    }
                }
                notes.push(match (c.movable, c.rulebase().is_some()) {
                    (true, _) => format!(
                        "{}/{collection}: the order of the rules differs in a way the planned \
                         moves do not change (a rule is moved only in the folder that defines \
                         it, and a rule without a name, a snippet rule, a snippet marker, or a \
                         rule of a folder the plan does not cover is never moved); that order \
                         is left as it is",
                        shown_container(folder)
                    ),
                    // An ordered collection that is no rulebase (the
                    // mobile-agent profiles, traffic steering rules).
                    (false, false) => format!(
                        "{}/{collection}: the order of the entries differs from {}, and \
                         scmuggler sends no move request for this collection, so the order is \
                         left as it is (reorder them by hand)",
                        shown_container(folder),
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
                        shown_container(folder),
                        snap.shown()
                    ),
                });
            }
        }
    }

    let (mut writes, mut deletes): (Vec<&Pending>, Vec<&Pending>) =
        pending.iter().partition(|p| p.kind != Kind::Delete);
    writes.sort_by(|a, b| a.rank.cmp(&b.rank));
    deletes.sort_by(|a, b| b.rank.cmp(&a.rank));
    // A write waits for the creates it names; a delete waits for the
    // deletes that name it. A member names the object of that name which
    // the referrer's own folder lists, so the same names in two folders
    // that do not see each other give no dependency.
    // Where the tenant did not list the named collection for the
    // referrer's folder, the member is taken to name the pending object of
    // that name in a folder the referrer's folder sees, as the delete check
    // does.
    let unlisted = |group: &[&Pending],
                    kind: Kind,
                    collection: &str,
                    name: &str,
                    folder: &str,
                    referrer: usize|
     -> Vec<usize> {
        group
            .iter()
            .enumerate()
            .filter(|(k, p)| {
                let at = at_of(&p.op);
                *k != referrer
                    && p.kind == kind
                    && at.collection == collection
                    && at.name == name
                    && can_name(folder, &p.key.folder)
            })
            .map(|(k, _)| k)
            .collect()
    };
    let creates_at = index_of(&writes, Some(Kind::Create));
    let deletes_at = index_of(&deletes, None);
    let mut write_deps: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); writes.len()];
    // The dependencies that come from a reference two objects cannot both
    // satisfy in a loop. A peer reference (`Reference::peer`) is not one.
    let mut write_hard: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut delete_hard: BTreeSet<(usize, usize)> = BTreeSet::new();
    // The references behind each dependency, and the dependencies that
    // come from the order of creates and never go.
    let mut write_why: BTreeMap<(usize, usize), Vec<(&'static Reference, String)>> =
        BTreeMap::new();
    let mut delete_why: BTreeMap<(usize, usize), Vec<(&'static Reference, String)>> =
        BTreeMap::new();
    let mut write_fixed: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (i, write) in writes.iter().enumerate() {
        let at = at_of(&write.op);
        for (reference, name) in references(at.collection, &write.value) {
            let mut needed: Vec<usize> = Vec::new();
            for t in reference.to {
                if has_listing(&after_names, &at.folder, t) {
                    for key in named(&after_names, &at.folder, t, name) {
                        needed.extend(creates_at.get(&(*t, *key)).filter(|&&j| j != i));
                    }
                } else {
                    needed.extend(unlisted(&writes, Kind::Create, t, name, &at.folder, i));
                }
            }
            for j in needed {
                write_deps[i].insert(j);
                let why = write_why.entry((i, j)).or_default();
                why.push((reference, name.to_string()));
                if !reference.peer {
                    write_hard.insert((i, j));
                }
            }
        }
    }
    // In a rulebase without a move request a rule gets its place when it
    // is created, so each create there also waits for the create before it
    // in the snapshot's order (`writes` is sorted by rank, which holds that
    // order). A create that waits for an object it names then holds back
    // the rules after it too.
    let mut last_create: BTreeMap<(&'static str, &str), usize> = BTreeMap::new();
    for (i, write) in writes.iter().enumerate() {
        let at = at_of(&write.op);
        let c = collection_named(at.collection).1;
        let in_order = c.keeps_creation_order() || (c.ordered && is_fresh(&at.folder));
        if write.kind != Kind::Create || !in_order || at.tenant.is_some() {
            continue;
        }
        if let Some(before) = last_create.insert((at.collection, at.folder.as_str()), i) {
            write_deps[i].insert(before);
            write_hard.insert((i, before));
            write_fixed.insert((i, before));
        }
    }
    let mut delete_deps: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); deletes.len()];
    for (j, delete) in deletes.iter().enumerate() {
        let at = at_of(&delete.op);
        for (reference, name) in references(at.collection, &delete.value) {
            let mut waiting: Vec<usize> = Vec::new();
            for t in reference.to {
                if has_listing(&before_names, &at.folder, t) {
                    for key in named(&before_names, &at.folder, t, name) {
                        waiting.extend(deletes_at.get(&(*t, *key)).filter(|&&i| i != j));
                    }
                } else {
                    waiting.extend(unlisted(&deletes, Kind::Delete, t, name, &at.folder, j));
                }
            }
            for i in waiting {
                delete_deps[i].insert(j);
                let why = delete_why.entry((i, j)).or_default();
                why.push((reference, name.to_string()));
                if !reference.peer {
                    delete_hard.insert((i, j));
                }
            }
        }
    }
    // A loop is broken where one of its objects can be written without the
    // entries that name the next one (`Reference::deferrable`). A create is
    // then sent without them and completed by an update after the creates
    // it names; a delete is preceded by an update that takes them out.
    let by_request = |p: &Pending| {
        let at = at_of(&p.op);
        let c = collection_named(at.collection).1;
        at.tenant.is_none()
            && match c.address {
                Address::Id => true,
                Address::Name => snippet_of(&at.folder).is_none(),
                Address::Whole | Address::Folder => false,
            }
    };
    let (write_order, write_loops, reduced_creates, completes_after) = order_breaking_loops(
        &mut write_deps,
        &write_why,
        &write_fixed,
        |(waits, _)| waits,
        |i| writes[i].kind == Kind::Create && by_request(writes[i]),
    );
    let (delete_order, delete_loops, reduced_deletes, deletes_freed) = order_breaking_loops(
        &mut delete_deps,
        &delete_why,
        &BTreeSet::new(),
        |(_, named_by)| named_by,
        |j| deletes[j].sent.is_some() && by_request(deletes[j]),
    );
    // The entries a reduced write leaves out, by reference path.
    let grouped = |gone: &BTreeSet<(&'static str, String)>| -> Vec<LeftOut> {
        let mut by_field: Vec<LeftOut> = Vec::new();
        for (field, name) in gone {
            match by_field.iter_mut().find(|(f, _)| f == field) {
                Some((_, names)) => names.push(name.clone()),
                None => by_field.push((field, vec![name.clone()])),
            }
        }
        by_field
    };
    let reduced_body = |full: &Value, left_out: &[LeftOut]| {
        let mut body = full.clone();
        for (field, names) in left_out {
            let names: BTreeSet<&str> = names.iter().map(String::as_str).collect();
            without_entries(&mut body, field, &names);
        }
        body
    };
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
                problems.push(format!(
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
            notes.push(format!(
                "{}: it and {} name each other ({}), so no order of the {verb} satisfies every \
                 reference; they stay in the plan in the usual order, and the tenant may refuse \
                 one",
                label(members[0]),
                others.join(", "),
                fields.join(", ")
            ));
        }
    }
    // Tenant-level objects are in no folder. Their writes come first and
    // their deletes last, so that a folder object that names one finds it.
    notes.append(&mut tenant_notes);
    problems.append(&mut tenant_problems);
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
    for delete in &deletes {
        let at = at_of(&delete.op);
        if !held_back.recreates(&at.folder, at.collection, &at.name) {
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
            risky
                .no_recreate
                .insert((at.folder.clone(), at.collection, at.name.clone()));
        }
    }
    let mut delete_of: BTreeMap<(&'static str, &str, &str), usize> = BTreeMap::new();
    for (i, delete) in deletes.iter().enumerate() {
        let at = at_of(&delete.op);
        let twin = collection_named(at.collection).1.other_rulebase();
        if let Some(twin) = twin.filter(|_| snippet_of(&at.folder).is_none()) {
            delete_of.insert((twin.name, at.folder.as_str(), at.name.as_str()), i);
        }
        // A rule that is created again for its place is deleted right
        // before that create.
        if held_back.recreates(&at.folder, at.collection, &at.name) {
            delete_of.insert((at.collection, at.folder.as_str(), at.name.as_str()), i);
        }
    }
    let mut recreated: BTreeMap<(String, &'static str), usize> = BTreeMap::new();
    // A create whose value an object holds that this plan deletes: that
    // delete goes right before the create when it waits for no other
    // delete. Otherwise neither is planned.
    let mut holder_delete: BTreeMap<usize, usize> = BTreeMap::new();
    let mut not_swapped: BTreeSet<usize> = BTreeSet::new();
    let mut kept_holders: BTreeSet<usize> = BTreeSet::new();
    for (i, write) in writes.iter().enumerate() {
        let Some((home, held_as, note)) = &write.after_delete else {
            continue;
        };
        let collection = at_of(&write.op).collection;
        let old = deletes.iter().position(|d| {
            let at = at_of(&d.op);
            at.collection == collection && at.folder == *home && at.name == *held_as
        });
        // An object that this plan only updates names the holder until
        // its update, which comes after the create, so the API would
        // refuse a delete that is sent before the create.
        let named_until_updated = writes.iter().any(|w| match &w.op {
            Op::Update { at, before, .. } => {
                can_name(&at.folder, home)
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
                notes.push(note.clone());
                not_swapped.insert(i);
                kept_holders.extend(old);
                // The next pass leaves both out from the start, so that
                // what names the create is left out with it.
                let at = at_of(&write.op);
                risky
                    .no_swap
                    .insert((at.folder.clone(), at.collection, at.name.clone()));
                if old.is_some() {
                    risky
                        .kept_holders
                        .insert((home.clone(), at.collection, held_as.clone()));
                }
            }
        }
    }
    let mut ops: Vec<Op> = Vec::new();
    let mut brought_forward: BTreeSet<usize> = BTreeSet::new();
    let mut completions: Vec<(BTreeSet<usize>, Op)> = Vec::new();
    ops.extend(tenant.writes);
    for i in write_order {
        if not_swapped.contains(&i) {
            continue;
        }
        let at = at_of(&writes[i].op);
        if let Some(&old) = holder_delete.get(&i) {
            // Two creates may need the port of one holder (siblings share
            // it once the holder is gone); the delete goes before the first.
            let first = brought_forward.insert(old);
            let when = match first {
                true => "right before this one is created",
                false => "before an earlier create of this plan that needs the value too",
            };
            notes.push(format!(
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
        let old = delete_of.get(&(at.collection, at.folder.as_str(), at.name.as_str()));
        if let Some(&old) = old.filter(|_| writes[i].kind == Kind::Create) {
            let from = at_of(&deletes[old].op).collection;
            if from == at.collection {
                *recreated
                    .entry((at.folder.clone(), at.collection))
                    .or_default() += 1;
                ops.push(deletes[old].op.clone());
                brought_forward.insert(old);
            } else {
                notes.push(format!(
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
        match (&writes[i].op, reduced_creates.get(&i)) {
            (Op::Create { at, body }, Some(gone)) => {
                let left_out = grouped(gone);
                let others: Vec<String> = completes_after[&i]
                    .iter()
                    .map(|&j| target_label(at_of(&writes[j].op)))
                    .collect();
                notes.push(format!(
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
    // Planned operations, so a `note:` line and no `?` note.
    let mut order_info: Vec<String> = Vec::new();
    for ((folder, collection), count) in &recreated {
        order_info.push(format!(
            "{}/{collection}: {count} rule(s) are deleted and created again to put the rules \
             in the order of {} (the API has no working move request for this rulebase, and a \
             created rule lands below the other rules of its folder); each is deleted right \
             before it is created, and if a create fails, the tenant is without that rule \
             until the import runs again",
            shown_container(folder),
            snap.shown()
        ));
    }
    ops.extend(completions.into_iter().map(|(_, op)| op));
    ops.extend(moves);
    // A delete that an object of its loop names is refused (seen live), so
    // that object is first updated to a form without those entries.
    for (&j, gone) in &reduced_deletes {
        let (Op::Delete { at, id }, Some(full)) = (&deletes[j].op, &deletes[j].sent) else {
            continue;
        };
        let left_out = grouped(gone);
        let others: Vec<String> = deletes_freed[&j]
            .iter()
            .map(|&i| target_label(at_of(&deletes[i].op)))
            .collect();
        notes.push(format!(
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
    let last = delete_order
        .into_iter()
        .filter(|i| !brought_forward.contains(i) && !kept_holders.contains(i));
    ops.extend(last.map(|i| deletes[i].op.clone()));
    ops.extend(tenant.deletes);
    ops.extend(tenant.late);

    // A failed plan prints no notes, so a problem that an object left in
    // place causes says why it was left.
    for problem in problems.iter_mut() {
        for (label, why) in &left_in_place {
            if problem.contains(&format!("{label} (")) {
                problem.push_str(&format!(
                    ". {label} {why}: delete {label} in the tenant by hand and run the import \
                     again"
                ));
            }
        }
        for (label, why) in &not_updated {
            if problem.contains(&format!("{label} (")) {
                problem.push_str(&format!(
                    ". {label} stays as the tenant has it, because the update of it is not \
                     planned: {why}. Settle that first and run the import again"
                ));
            }
        }
    }
    if !problems.is_empty() {
        problems.sort();
        problems.dedup();
        bail!(
            "the import cannot be planned ({} problem(s)):\n  - {}",
            problems.len(),
            problems.join("\n  - ")
        );
    }

    // The last word on that rule: in the operations as they will be sent,
    // the delete of a rule for its place is followed at once by its
    // create. Anything else leaves the place alone in the next pass.
    for (i, op) in ops.iter().enumerate() {
        let Op::Delete { at, .. } = op else { continue };
        if at.tenant.is_some() || !held_back.recreates(&at.folder, at.collection, &at.name) {
            continue;
        }
        let paired = matches!(ops.get(i + 1), Some(Op::Create { at: new, .. }) if new == at);
        if !paired {
            risky
                .no_recreate
                .insert((at.folder.clone(), at.collection, at.name.clone()));
        }
    }
    let plan = Plan {
        source: (snap.shown().to_string(), report.b.1.clone()),
        target: (live.shown().to_string(), report.a.1.clone()),
        ops,
        notes,
        warnings: report.warnings,
        tenant_ids: tenant.ids,
        info: {
            let mut info = tenant.info;
            info.append(&mut order_info);
            info.append(&mut content_info);
            if !rules_left.is_empty() {
                let more = rules_left.len().saturating_sub(3);
                let mut names = rules_left[..rules_left.len().min(3)].join(", ");
                if more > 0 {
                    names.push_str(&format!(", and {more} more"));
                }
                info.push(format!(
                    "{} rule(s) are left out because they name an object this plan does not \
                     write ({names}); the other rules of their rulebases are created without \
                     them, so check the rulebase before you push",
                    rules_left.len()
                ));
            }
            info
        },
        quiet,
    };
    Ok((plan, risky))
}
