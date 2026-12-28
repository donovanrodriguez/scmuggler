//! The comparison of a pass, rewritten before the objects are planned:
//! rules that are created again for their place, objects a folder above
//! provides, and the updates a converted import never sends.

use super::*;

/// Turns each rule that an earlier pass found must be deleted and created
/// again for its place into a delete and an add of the report. Returns one
/// line per such rule whose content changes too, with the difference.
pub(super) fn split_recreated(report: &mut diff::Report, inp: &PassInput) -> Result<Vec<String>> {
    let (live, snap, held_back) = (inp.live, inp.snap, inp.held_back);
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
    Ok(content_info)
}

/// Turns the provided items that are planned after all back into adds: a
/// rule that names an object the tenant holds otherwise, and with
/// `--override-inherited` every object of other content. Returns the notes
/// about what such a create overrides.
pub(super) fn apply_inherited(report: &mut diff::Report, inherited: Inherited) -> Vec<String> {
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
    rules_below
}

/// Drops every folder and snippet update of a converted snapshot, which only
/// creates, and returns one note per object at the folder that defines it.
pub(super) fn drop_converted_updates(report: &mut diff::Report, snap: &Snapshot) -> Vec<String> {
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
    left_as_is
}

/// Fails when a side lists a folder whose name would read as the key of a
/// snippet.
pub(super) fn refuse_nul_folders(live: &Snapshot, snap: &Snapshot) -> Result<()> {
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
    Ok(())
}

/// The first walk of the report, for the items that are no object to plan:
/// what was not compared becomes a note, a changed order and a folder only
/// one side has are recorded, and the changes of a snippet that is not
/// written are counted.
pub(super) fn classify<'r>(
    report: &'r diff::Report,
    pass: Pass,
    found: &mut Found<'r>,
    st: &mut PassState,
) {
    let (live, snap, cx) = (pass.inp.live, pass.inp.snap, pass.cx);
    let Found {
        one_sided,
        unordered,
        reordered,
        seen,
        ..
    } = found;
    let snippet_changes = &mut seen.snippet_changes;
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
}
