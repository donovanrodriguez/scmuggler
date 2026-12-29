//! The comparison of a pass, rewritten before the objects are planned:
//! rules that are created again for their place, objects a folder above
//! provides, and the updates a converted import never sends.

use super::items::comparable;
use super::notes::provided_notes;
use super::pass::{PassInput, PassState};
use super::Inherited;
use crate::client;
use crate::diff::{self, Item, Snapshot};
use crate::error::{bail, Result};
use crate::import::{collection_named, ContainerRef, Quiet, CONTEXT_LINES};
use crate::json::Value;
use crate::linediff;
use crate::snapshot::{self, ObjectKey};
use crate::text::printable;
use crate::yaml;

/// Rewrites the comparison of a pass before its objects are planned, and
/// writes the first notes of the pass. Returns the `note:` lines about
/// rules that are created again with other content.
pub(super) fn rewrite(
    report: &mut diff::Report,
    inp: &PassInput,
    st: &mut PassState,
) -> Result<Vec<String>> {
    let (live, snap) = (inp.live, inp.snap);
    // A rule that is deleted and created again for its place (an earlier
    // pass found that the order cannot be reached otherwise) is a delete
    // of the tenant's rule and a create of the snapshot's, whether or not
    // its content differs.
    // The rules that are created again with other content than the
    // tenant's rule has, each with the difference: a create shows no
    // body in the short plan, and no plan shows what the tenant's rule
    // loses.
    let content_info = split_recreated(report, inp)?;
    // An object a folder above provides with other content overrides that
    // object when it is created; only `--override-inherited` asks for that.
    // A rule the tenant holds with the same text that names an object the
    // tenant holds with other content is provided only when the tenant's
    // objects are accepted; otherwise it is a rule to plan like any other.
    let rules_below = apply_inherited(report, inp.inherited);
    let provided_notes = provided_notes(report, snap.shown(), inp.inherited);
    // A converted snapshot only creates: an object the tenant already holds
    // with other content is not updated, because a whole-object PUT would
    // drop every field the converted config does not have. It gets one note
    // at the folder that defines it (a copy a lower folder lists gets none),
    // and with no update planned, a rule of the tenant is not moved either.
    let left_as_is = drop_converted_updates(report, snap);
    st.notes = left_as_is;
    st.notes.extend(rules_below);
    for (note, same) in provided_notes {
        if same {
            st.quiet.insert(note.clone(), Quiet::AlreadyThere);
        }
        st.notes.push(note);
    }
    refuse_nul_folders(live, snap)?;
    Ok(content_info)
}

/// Turns each rule that an earlier pass found must be deleted and created
/// again for its place into a delete and an add of the report. Returns one
/// line per such rule whose content changes too, with the difference.
fn split_recreated(report: &mut diff::Report, inp: &PassInput) -> Result<Vec<String>> {
    let (live, snap, held_back) = (inp.live, inp.snap, inp.held_back);
    let mut content_info: Vec<String> = Vec::new();
    for rule in &held_back.recreate {
        if !held_back.recreates(rule.as_ref()) {
            continue;
        }
        // Only the rules of folders are created again for their place.
        let (folder, collection, name) = (rule.container.as_str(), &rule.collection, &rule.name);
        let home = |place: &diff::Place, key: &diff::Key| {
            place.scope == diff::Scope::Folder
                && place.folder == folder
                && place.collection == *collection
                && key.object.folder == folder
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
                    rule.container.as_ref().shown(),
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
                        .shared_listing(folder, collection)?
                        .unwrap_or_default()
                        .iter()
                        .find(|v| {
                            v.get("name").and_then(Value::as_str) == Some(name.as_str())
                                && v.get("folder").and_then(Value::as_str) == Some(folder)
                                && v.get("snippet").is_none()
                                && !side.manifest().is_marker(v, folder)
                        })
                        .cloned())
                };
                if let (Some(old), Some(new)) = (own(live)?, own(snap)?) {
                    let place = diff::Place {
                        folder: folder.to_string(),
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
fn apply_inherited(report: &mut diff::Report, inherited: Inherited) -> Vec<String> {
    let mut rules_below: Vec<String> = Vec::new();
    plan_rules_on_other_objects(report, inherited, &mut rules_below);
    if inherited == Inherited::Override {
        override_other_content(report, &mut rules_below);
    }
    rules_below
}

/// A rule the tenant holds with the same text that names an object the
/// tenant holds otherwise is taken as provided only when the tenant's
/// objects are accepted (`--use-inherited`); any other is an add again.
fn plan_rules_on_other_objects(
    report: &mut diff::Report,
    inherited: Inherited,
    rules_below: &mut Vec<String>,
) {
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
}

/// With `--override-inherited`, every provided object of other content in
/// its own collection is an add again, with a note for a settings object
/// and for a rule.
fn override_other_content(report: &mut diff::Report, rules_below: &mut Vec<String>) {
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
                    client::collection_named(place.collection).is_some_and(|(_, c)| c.is_ordered());
                let single = client::collection_named(place.collection)
                    .is_some_and(|(_, c)| c.shape.identity == client::Identity::Single);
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

/// Drops every folder and snippet update of a converted snapshot, which only
/// creates, and returns one note per object at the folder that defines it.
fn drop_converted_updates(report: &mut diff::Report, snap: &Snapshot) -> Vec<String> {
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
fn refuse_nul_folders(live: &Snapshot, snap: &Snapshot) -> Result<()> {
    for side in [live, snap] {
        if side
            .manifest()
            .folders
            .iter()
            .any(|f| ContainerRef::of(&f.name).is_snippet())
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
