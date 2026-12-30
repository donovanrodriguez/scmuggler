use super::*;

/// `items_a` and `items_b`, the objects of the tenant-level collection `c`
/// on the two sides, without what either side left out or holds as
/// shipped content. An object a side ships itself is counted in its
/// `LeftOut`. An object a side holds as its own whose key the other side
/// left out, or holds locked, or that belongs to a parent the other side
/// left out or locks, is not compared and gets a line of its own: the lock
/// differs between the sides, and comparing it would make it an add or a
/// delete. When a side does not record what it left out of `c` (`Recorded::
/// Unknown`), no object that only the other side holds is compared, and
/// one line says so.
#[allow(clippy::too_many_arguments)]
fn split_shipped(
    a: &Snapshot,
    b: &Snapshot,
    api: &TenantApi,
    c: &TenantCollection,
    items: [Vec<Value>; 2],
    shipped: &Shipped,
    left_out: &mut [LeftOut; 2],
    report: &mut Vec<Item>,
) -> Result<[Vec<Value>; 2]> {
    let sides = [a, b];
    let parent = c.within.and_then(|within| api.collection(within.parent));
    let mut locked_parents: [BTreeSet<String>; 2] = Default::default();
    if let Some(parent) = parent {
        for (side, set) in sides.iter().zip(&mut locked_parents) {
            *set = side.locked_parents(api, parent)?;
        }
    }
    let recorded = [a.recorded(api.name, c.name), b.recorded(api.name, c.name)];
    // The keys and parents no side compares.
    let mut keys: BTreeSet<String> = BTreeSet::new();
    for ((held, parents), rec) in items.iter().zip(&locked_parents).zip(&recorded) {
        let own = held.iter().filter(|v| c.ships(v, parents));
        keys.extend(own.filter_map(|v| c.key_of(v)));
        keys.extend(rec.iter().flatten().cloned());
    }
    let definitions = scope::SETUP.collection(scope::SETUP_SNIPPETS);
    if definitions.is_some_and(|d| std::ptr::eq(d, c)) {
        keys.extend(shipped.names().map(str::to_string));
    }
    let mut parents: BTreeSet<String> = locked_parents.iter().flatten().cloned().collect();
    if let Some(parent) = parent {
        for side in sides {
            parents.extend(side.recorded(api.name, parent.name).unwrap_or_default());
        }
    }
    let held_keys: [BTreeSet<String>; 2] = [0, 1].map(|i| {
        let named = items[i].iter().filter_map(|v| c.key_of(v));
        named.collect()
    });
    let subject = |key: &str| {
        format!(
            "{}/{}",
            tenant_subject(api.name, Some(c.name)),
            printable(key)
        )
    };
    let [items_a, items_b] = items;
    let mut kept: [Vec<Value>; 2] = [Vec::new(), Vec::new()];
    for (i, held) in [items_a, items_b].into_iter().enumerate() {
        let (side, other) = ([Which::A, Which::B][i], 1 - i);
        let mut unrecorded = 0;
        for v in held {
            if c.ships(&v, &locked_parents[i]) {
                left_out[i].tenant_objects += 1;
                continue;
            }
            let key = c.key_of(&v);
            let below = c.within.and_then(|within| v.get(within.key)?.as_str());
            let named_out = key.as_ref().is_some_and(|k| keys.contains(k));
            if named_out || below.is_some_and(|p| parents.contains(p)) {
                report.push(Item::ShippedOnOneSide {
                    subject: subject(key.as_deref().unwrap_or("?")),
                    why: OneSided::Locked { holder: side },
                });
                continue;
            }
            let only_here = key.as_ref().is_some_and(|k| !held_keys[other].contains(k));
            if recorded[other].is_err() && only_here {
                unrecorded += 1;
                continue;
            }
            kept[i].push(v);
        }
        if let (Err(why), true) = (&recorded[other], unrecorded > 0) {
            report.push(Item::ShippedOnOneSide {
                subject: tenant_subject(api.name, Some(c.name)),
                why: OneSided::Unrecorded {
                    side: [Which::A, Which::B][other],
                    count: unrecorded,
                    why: why.clone(),
                },
            });
        }
    }
    Ok(kept)
}

/// Compares the folders named in `only`, or every folder either side lists.
#[cfg(test)]
pub fn compare(a: &Snapshot, b: &Snapshot, only: &[String]) -> Result<Report> {
    compare_in(a, b, only, None)
}

/// As `compare`, limited to `collections` when it is given. Snippet rules
/// are compared when a rule collection is among them. Tenant-level config,
/// which is in no collection, is compared unless the selection is narrower
/// than the default set, as an export decides it. A selected collection
/// that neither side holds gets one `NotHeld` item, so a narrow comparison
/// of nothing does not end in `no differences`.
#[cfg(test)]
pub fn compare_in(
    a: &Snapshot,
    b: &Snapshot,
    only: &[String],
    collections: Option<&[&'static Collection]>,
) -> Result<Report> {
    compare_with(a, b, only, &[], collections)
}

/// As `compare_in`, limited to the snippets `snippets` names when it is not
/// empty (see `compare_selected`).
pub fn compare_with(
    a: &Snapshot,
    b: &Snapshot,
    only: &[String],
    snippets: &[String],
    collections: Option<&[&'static Collection]>,
) -> Result<Report> {
    let every: Vec<&'static Collection> = client::all_collections().collect();
    let whole = collections.is_none_or(client::covers_default);
    compare_selected(a, b, only, snippets, collections.unwrap_or(&every), whole)
}

/// Compares the collections `in_scope`, and tenant-level config when
/// `whole` is set and no folder is named. Without `whole`, a collection in
/// scope that neither side holds gets a `NotHeld` item. Inside a snippet
/// the collections of `in_scope` that exist in one are compared
/// (`client::snippet_collections`).
/// With a selection of snippets: when `snippets` holds
/// a name, or a side holds snippets and no folder (an export limited with
/// `--snippet` alone, whose names then are the selection), the comparison
/// covers those snippets, their definitions when `whole` is set, and the
/// folders `only` names: no folder when `only` is empty, and nothing else
/// of the tenant level. What the selection leaves out gets no line. A
/// selected snippet neither side holds gets a `?` line.
pub fn compare_selected(
    a: &Snapshot,
    b: &Snapshot,
    only: &[String],
    snippets: &[String],
    in_scope: &[&'static Collection],
    whole: bool,
) -> Result<Report> {
    let of_snippets = client::snippet_collections(in_scope);
    let (man_a, man_b) = (&a.manifest, &b.manifest);
    let implied: BTreeSet<String> = [a, b]
        .into_iter()
        .filter(|side| side.snippets_alone())
        .flat_map(|side| side.manifest.snippet_filter.iter().cloned())
        .collect();
    let chosen: Option<BTreeSet<String>> = match (snippets, implied.is_empty()) {
        ([], true) => None,
        ([], false) => Some(implied),
        (named, _) => Some(named.iter().cloned().collect()),
    };
    // A selection that only follows from a side of snippets alone does not
    // drop the folders a side was limited to with `--folder`: that side
    // holds them, and the other side must say why it does not.
    let folders = match (&chosen, only) {
        (Some(_), []) if !snippets.is_empty() => Vec::new(),
        (Some(_), []) => {
            let mut names: Vec<&str> = Vec::new();
            for m in [man_a, man_b].into_iter().filter(|m| !m.filter.is_empty()) {
                for entry in &m.folders {
                    if !names.contains(&entry.name.as_str()) {
                        names.push(&entry.name);
                    }
                }
            }
            names
        }
        _ => folders_to_diff(man_a, man_b, only)?,
    };
    let folders: Vec<&str> = folders
        .into_iter()
        .filter(|f| {
            let only_read = |side: &Snapshot, other: &Manifest| {
                side.lookup_only.contains(*f) && other.folder(f).is_none()
            };
            !only_read(a, man_b) && !only_read(b, man_a)
        })
        .collect();
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    // When a side left out what SCM ships with, that content is taken out
    // of both sides, so it is never an add or a delete.
    let (shipped, mut left_out) = match Snapshot::shipped_between(a, b)? {
        Some((shipped, left_out)) => (Some(shipped), left_out),
        None => (None, [LeftOut::default(), LeftOut::default()]),
    };
    if !whole {
        for c in in_scope {
            if !man_a.may_hold(c.name) && !man_b.may_hold(c.name) {
                items.push(Item::NotHeld { collection: c.name });
            } else if !c.list.bound_to.is_empty()
                && !folders.iter().any(|f| c.serves(f))
                && (chosen.is_none() || of_snippets.is_empty())
            {
                items.push(Item::NotServed { collection: c.name });
            }
        }
    }
    // A marker and a rule can share a name. Both sides must know their
    // markers for a marker key to pair with the same item on the other side.
    let flag_markers = man_a.snippets.is_some() && man_b.snippets.is_some();
    for folder in folders.iter().copied() {
        let (entry_a, entry_b) = (man_a.folder(folder), man_b.folder(folder));
        let one_sided = match (entry_a, entry_b) {
            (Some(_), None) => Some((Which::A, b, Which::B)),
            (None, Some(_)) => Some((Which::B, a, Which::A)),
            _ => None,
        };
        if let Some((has, lacks, lacks_side)) = one_sided {
            let why = match lacks.why_absent(folder) {
                Absent::Skipped => Some(Why::FolderSkipped(lacks_side)),
                Absent::NotSelected => Some(Why::FolderNotSelected(lacks_side)),
                Absent::SnippetsAlone => Some(Why::FolderInNoSnippetExport(lacks_side)),
                Absent::BeforeDiscovery => Some(Why::FolderBeforeDiscovery(lacks_side)),
                Absent::NotInTenant => None,
            };
            if let Some(why) = why {
                items.push(Item::NotCompared {
                    folder: folder.to_string(),
                    collection: None,
                    why,
                });
                continue;
            }
            items.push(Item::FolderOnlyIn {
                folder: folder.to_string(),
                side: has,
            });
        }
        for &c in in_scope {
            let place = Place {
                folder: folder.to_string(),
                collection: c.name,
                scope: Scope::Folder,
            };
            // A folder only one side lists gets no note per collection.
            let lacking = |items: &mut Vec<Item>, no: NoData, side: Which| {
                if one_sided.is_none() {
                    items.push(Item::NotCompared {
                        folder: folder.to_string(),
                        collection: Some(c.name),
                        why: Why::Collection(no, side),
                    });
                }
            };
            let [out_a, out_b] = &mut left_out;
            let have_a = a.have(
                folder,
                c,
                flag_markers,
                shipped.as_ref().map(|s| (s, out_a)),
                &mut warnings,
            )?;
            let have_b = b.have(
                folder,
                c,
                flag_markers,
                shipped.as_ref().map(|s| (s, out_b)),
                &mut warnings,
            )?;
            // A bound collection of a renamed folder is not compared. Data
            // that either side holds of it must not vanish without a line.
            let moved = match (&have_a, &have_b) {
                (Have::Moved(holds), other) => Some((Which::A, *holds, other)),
                (other, Have::Moved(holds)) => Some((Which::B, *holds, other)),
                _ => None,
            };
            if let Some((side, holds, other)) = moved {
                let other_holds = match other {
                    Have::Items(loaded) => !loaded.objects.is_empty(),
                    Have::Moved(holds) => *holds,
                    _ => false,
                };
                if (holds || other_holds) && one_sided.is_none() {
                    items.push(Item::NotCompared {
                        folder: folder.to_string(),
                        collection: Some(c.name),
                        why: Why::FolderRenamed(side, c.list.bound_to),
                    });
                }
                continue;
            }
            let (mut la, mut lb) = match (have_a, have_b) {
                (Have::Items(la), Have::Items(lb)) => (la, lb),
                (Have::Moved(_), _) | (_, Have::Moved(_)) => continue,
                (Have::Unserved, _) | (_, Have::Unserved) => continue,
                (Have::Not(_), Have::Not(_)) => continue,
                // A snapshot of a tenant that does not serve a collection
                // records it as refused for every folder. Against a side
                // that holds nothing there, there is nothing to say.
                (Have::Not(NoData::Refused), Have::Items(held))
                | (Have::Items(held), Have::Not(NoData::Refused))
                    if c.list.unserved && held.order.is_empty() =>
                {
                    continue
                }
                (Have::Not(no), Have::Items(_)) => {
                    lacking(&mut items, no, Which::A);
                    continue;
                }
                (Have::Items(_), Have::Not(no)) => {
                    lacking(&mut items, no, Which::B);
                    continue;
                }
            };
            if c.shape.server_named {
                pair_server_names(&la, &mut lb);
            }
            // Each side's one entry is the same entry under another name.
            if c.shape.one_entry {
                if let ([one], [other]) = (la.order.as_slice(), lb.order.as_slice()) {
                    if one != other {
                        let renamed = BTreeMap::from([(other.clone(), one.clone())]);
                        rename_entries(&mut lb, &renamed);
                    }
                }
            }
            if c.is_ordered() {
                pair_copies(&mut la, &mut lb);
            }
            let recorded = |s: &Snapshot| c.is_ordered() && s.manifest.keeps_order_of(c.name);
            let kept = (recorded(a), recorded(b));
            diff_collection_with(&place, &la, &lb, kept, Some(b), &mut items);
            if !c.is_ordered() {
                continue;
            }
            match (recorded(a), recorded(b)) {
                (true, true) => diff_order(&place, &la, &lb, &mut items),
                (in_a, in_b) if la.shared_with(&lb).len() >= 2 => {
                    let side = match (in_a, in_b) {
                        (false, true) => Some(Which::A),
                        (true, false) => Some(Which::B),
                        _ => None,
                    };
                    items.push(Item::NotCompared {
                        folder: folder.to_string(),
                        collection: Some(c.name),
                        why: Why::OrderNotRecorded(side),
                    });
                }
                _ => {}
            }
        }
    }
    if !of_snippets.is_empty() {
        compare_snippets(
            a,
            b,
            &folders,
            !only.is_empty(),
            chosen.as_ref(),
            &of_snippets,
            shipped.as_ref().map(|s| (s, &mut left_out)),
            &mut items,
            &mut warnings,
        )?;
    }
    // Tenant-level config belongs to no folder and no collection, so a
    // comparison limited to some of either leaves it out. A selection of
    // snippets takes the definitions of those snippets along.
    let tenant_shipped = shipped.as_ref().map(|s| (s, &mut left_out));
    match &chosen {
        Some(names) if whole => {
            compare_definitions(a, b, names, tenant_shipped, &mut items, &mut warnings)?
        }
        Some(_) => {}
        None if only.is_empty() && whole => {
            compare_tenant(a, b, tenant_shipped, &mut items, &mut warnings)?
        }
        None => {}
    }
    // What was taken out of a side that holds predefined content gets one
    // line. A side that left it out itself (a tenant read that way keeps
    // the full listings in memory) gets none.
    // A snippet a side holds as its own and only the other side counts as
    // shipped gets a line whatever the sides hold.
    for (side, out) in [(Which::A, &left_out[0]), (Which::B, &left_out[1])] {
        for name in &out.foreign {
            items.push(Item::ShippedOnOneSide {
                subject: format!("snippet {}", printable(name)),
                why: OneSided::Snippet { holder: side },
            });
        }
    }
    for (side, other, out) in [(Which::A, b, &left_out[1]), (Which::B, a, &left_out[0])] {
        let holder_kept = other.manifest.without_predefined.is_none();
        let n = out.folder_objects + out.snippets.len() + out.tenant_objects;
        if holder_kept && n > 0 {
            items.push(Item::PredefinedNotCompared {
                side,
                folder_objects: out.folder_objects,
                snippets: out.snippets.len(),
                tenant_objects: out.tenant_objects,
            });
        }
    }
    let converted = |m: &Manifest| m.converted_from.is_some();
    match (converted(man_a), converted(man_b)) {
        (true, false) => {
            items = only_converted(
                without_providers(provided_above(items, Which::A, a, b)?),
                Which::A,
            )
        }
        (false, true) => {
            items = only_converted(
                without_providers(provided_above(items, Which::B, a, b)?),
                Which::B,
            )
        }
        _ => {}
    }
    Ok(Report {
        a: (a.shown.clone(), man_a.tsg_id.clone()),
        b: (b.shown.clone(), man_b.tsg_id.clone()),
        items,
        warnings,
    })
}

pub(super) fn other_side(w: Which) -> Which {
    match w {
        Which::A => Which::B,
        Which::B => Which::A,
    }
}

/// The source a converted snapshot comes from, as a `?` line names it.
pub(super) fn converted_source() -> &'static str {
    "a Panorama config"
}

/// The items of a comparison with a converted snapshot on side `conv`: an
/// object only the other side holds is no difference of the converted
/// config, which describes only what it holds. Such objects are counted per
/// place and become one `?` line each, so `import` never plans their delete.
fn only_converted(items: Vec<Item>, conv: Which) -> Vec<Item> {
    let mut kept = Vec::new();
    let mut dropped: BTreeMap<(Scope, String, &'static str), usize> = BTreeMap::new();
    for item in items {
        let place = match (&item, conv) {
            (Item::Added { place, .. }, Which::A) | (Item::Deleted { place, .. }, Which::B) => {
                place.clone()
            }
            _ => {
                kept.push(item);
                continue;
            }
        };
        *dropped
            .entry((place.scope, place.folder, place.collection))
            .or_default() += 1;
    }
    for ((scope, folder, collection), n) in dropped {
        let why = Why::OnlyInOther(conv, n);
        // A converted snapshot holds no snippet data, so only folder and
        // tenant places come here; any other place still drops its items.
        kept.push(match scope {
            Scope::Tenant => Item::TenantNotCompared {
                api: folder,
                collection: Some(collection),
                why,
            },
            _ => Item::NotCompared {
                folder,
                collection: Some(collection),
                why,
            },
        });
    }
    kept
}

/// Compares the rules of the snippets in scope (see `snippets_in_scope`),
/// by name. Rules a side does not hold are never reported as added or
/// deleted: a side written before snippet rules were exported gets one
/// `SnippetNotCompared` item for all of them, and a snippet one side holds
/// and the other skipped or does not name gets one of its own.
#[allow(clippy::too_many_arguments)]
fn compare_snippets(
    a: &Snapshot,
    b: &Snapshot,
    folders: &[&str],
    marked_only: bool,
    chosen: Option<&BTreeSet<String>>,
    of_snippets: &[&'static Collection],
    mut shipped: Option<(&Shipped, &mut [LeftOut; 2])>,
    items: &mut Vec<Item>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    // With a selection, the snippets that follow the compared folders and
    // the selected ones; without folders, the selected ones alone.
    let mut names = match (chosen, folders) {
        (Some(_), []) => BTreeSet::new(),
        _ => {
            let mut names = a.snippets_in_scope(folders, marked_only)?;
            names.extend(b.snippets_in_scope(folders, marked_only)?);
            names
        }
    };
    names.extend(chosen.into_iter().flatten().cloned());
    let on_neither_side = |name: &String| Item::SnippetNotCompared {
        snippet: Some(name.clone()),
        collection: None,
        why: Why::SnippetOnNeitherSide,
    };
    let lacking = match (&a.manifest.snippets, &b.manifest.snippets) {
        (Some(_), Some(_)) => None,
        (None, None) => {
            items.extend(chosen.into_iter().flatten().map(on_neither_side));
            return Ok(());
        }
        (None, Some(_)) => Some(Which::A),
        (Some(_), None) => Some(Which::B),
    };
    if let Some(side) = lacking {
        // A manifest that lists its collections and no rulebase among them
        // comes from an export limited with `--collection`, not from the
        // time before snippet rules were exported.
        let listed = match side {
            Which::A => &a.manifest.collections,
            Which::B => &b.manifest.collections,
        };
        let is_rulebase =
            |name: &String| client::collection_named(name).is_some_and(|(_, c)| c.is_ordered());
        let converted = match side {
            Which::A => a.manifest.converted_from.is_some(),
            Which::B => b.manifest.converted_from.is_some(),
        };
        let why = match (
            converted,
            !listed.is_empty() && !listed.iter().any(is_rulebase),
        ) {
            (true, _) => Why::SnippetsNotConverted(side),
            (false, true) => Why::SnippetsNotSelected(side),
            (false, false) => Why::SnippetsNotExported(side),
        };
        if !names.is_empty() {
            items.push(Item::SnippetNotCompared {
                snippet: None,
                collection: None,
                why,
            });
        }
        return Ok(());
    }
    // A rule collection only one side's snippets hold is never compared.
    let (held_a, held_b) = (a.snippet_collections(), b.snippet_collections());
    let holds = |held: &[&Collection], c: &Collection| held.iter().any(|h| h.name == c.name);
    let mut both: Vec<&'static Collection> = Vec::new();
    let mut lacking: Vec<(&'static Collection, Which)> = Vec::new();
    for &c in of_snippets {
        match (holds(&held_a, c), holds(&held_b, c)) {
            (true, true) => both.push(c),
            (false, true) => lacking.push((c, Which::A)),
            (true, false) => lacking.push((c, Which::B)),
            (false, false) => {}
        }
    }
    // A snapshot from before item 20 holds only the rules of its snippets,
    // so it lacks more than a hundred collections. Those get one line.
    for side in [Which::A, Which::B] {
        let mine: Vec<&'static Collection> = lacking
            .iter()
            .filter(|(_, s)| *s == side)
            .map(|(c, _)| *c)
            .collect();
        if names.is_empty() {
            continue;
        }
        if mine.len() > MANY_COLLECTIONS {
            let other = match side {
                Which::A => held_b.len(),
                Which::B => held_a.len(),
            };
            items.push(Item::SnippetNotCompared {
                snippet: None,
                collection: None,
                why: Why::SnippetCollectionsNotExported(side, mine.len(), other),
            });
            continue;
        }
        for c in mine {
            items.push(Item::SnippetNotCompared {
                snippet: None,
                collection: Some(c.name),
                why: Why::SnippetCollectionNotExported(side),
            });
        }
    }
    for name in names {
        let not_compared = |why: Why| Item::SnippetNotCompared {
            snippet: Some(name.clone()),
            collection: None,
            why,
        };
        let states = (a.snippet_state(&name)?, b.snippet_state(&name)?);
        // A snippet SCM ships with is not compared when a side left that
        // content out: the side that holds it is counted.
        if let Some((_, left_out)) = shipped.as_mut().filter(|(s, _)| s.snippet(&name)) {
            let held = [
                matches!(states.0, SnippetState::Held(_)),
                matches!(states.1, SnippetState::Held(_)),
            ];
            for (out, _) in left_out.iter_mut().zip(held).filter(|(_, held)| *held) {
                match out.own.snippet(&name) {
                    true => out.snippets.insert(name.clone()),
                    false => out.foreign.insert(name.clone()),
                };
            }
            if held.contains(&true) {
                continue;
            }
        }
        let (rules_a, rules_b) = match states {
            (SnippetState::Held(rules_a), SnippetState::Held(rules_b)) => (rules_a, rules_b),
            (SnippetState::Held(_), SnippetState::Skipped) => {
                items.push(not_compared(Why::SnippetSkipped(Which::B)));
                continue;
            }
            (SnippetState::Skipped, SnippetState::Held(_)) => {
                items.push(not_compared(Why::SnippetSkipped(Which::A)));
                continue;
            }
            // A snippet the other side's tenant does not have is a real
            // difference: its objects are compared with nothing.
            (SnippetState::Held(rules), SnippetState::Absent) if b.lacks_snippet(&name)? => {
                (rules, SharedRules::new())
            }
            (SnippetState::Absent, SnippetState::Held(rules)) if a.lacks_snippet(&name)? => {
                (SharedRules::new(), rules)
            }
            (SnippetState::Held(_), SnippetState::Absent) => {
                items.push(not_compared(match b.covers_snippet(&name) {
                    true => Why::SnippetNotHeld(Which::B),
                    false => Why::SnippetNotSelected(Which::B),
                }));
                continue;
            }
            (SnippetState::Absent, SnippetState::Held(_)) => {
                items.push(not_compared(match a.covers_snippet(&name) {
                    true => Why::SnippetNotHeld(Which::A),
                    false => Why::SnippetNotSelected(Which::A),
                }));
                continue;
            }
            _ => {
                if chosen.is_some_and(|names| names.contains(&name)) {
                    items.push(on_neither_side(&name));
                }
                continue;
            }
        };
        let of = |rules: &SharedRules, c: &Collection| -> SharedItems {
            let found = rules.iter().find(|(held, _)| held.name == c.name);
            found.map(|(_, items)| items.clone()).unwrap_or_default()
        };
        for c in &both {
            let place = Place {
                folder: name.clone(),
                collection: c.name,
                scope: Scope::Snippet,
            };
            let mut la = a.load_kept(&of(&rules_a, c), None, &place, false, warnings)?;
            let mut lb = b.load_kept(&of(&rules_b, c), None, &place, false, warnings)?;
            if !c.is_ordered() {
                diff_collection_with(&place, &la, &lb, (false, false), Some(b), items);
                continue;
            }
            pair_copies(&mut la, &mut lb);
            diff_collection_with(&place, &la, &lb, (true, true), Some(b), items);
            diff_order(&place, &la, &lb, items);
        }
    }
    Ok(())
}

/// Compares the definitions of the snippets `names` holds, which is the
/// tenant-level part of a comparison limited to some snippets. A side
/// without the definitions gets one `?` line when the other side defines
/// one of those snippets.
fn compare_definitions(
    a: &Snapshot,
    b: &Snapshot,
    names: &BTreeSet<String>,
    shipped: Option<(&Shipped, &mut [LeftOut; 2])>,
    items: &mut Vec<Item>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let api = &scope::SETUP;
    let Some(c) = api.collection(scope::SETUP_SNIPPETS) else {
        return Ok(());
    };
    let selected = |found: Vec<Value>| -> Vec<Value> {
        let named = |v: &Value| {
            c.name_of(v)
                .is_some_and(|n| names.contains(n) && a.covers_snippet(n) && b.covers_snippet(n))
        };
        found.into_iter().filter(named).collect()
    };
    let lack = |have: &TenantHave, side: Which| match have {
        TenantHave::NoTenantData => (None, Why::TenantNotExported(side)),
        TenantHave::ApiNotExported => (None, Why::TenantApiNotExported(side)),
        TenantHave::Not(no) => (Some(c.name), Why::Collection(*no, side)),
        TenantHave::Items(_) => (Some(c.name), Why::Collection(NoData::NotExported, side)),
    };
    let (items_a, items_b) = match (a.tenant_have(api, c)?, b.tenant_have(api, c)?) {
        (TenantHave::Items(items_a), TenantHave::Items(items_b)) => (items_a, items_b),
        (have_a, have_b) => {
            let one_sided = match (have_a, have_b) {
                (TenantHave::Items(held), other) => Some((held, other, Which::B)),
                (other, TenantHave::Items(held)) => Some((held, other, Which::A)),
                _ => None,
            };
            if let Some((held, other, side)) = one_sided {
                if !selected(held).is_empty() {
                    let (collection, why) = lack(&other, side);
                    items.push(Item::TenantNotCompared {
                        api: api.name.to_string(),
                        collection,
                        why,
                    });
                }
            }
            return Ok(());
        }
    };
    let place = Place {
        folder: api.name.to_string(),
        collection: c.name,
        scope: Scope::Tenant,
    };
    let (mut items_a, mut items_b) = (selected(items_a), selected(items_b));
    if let Some((shipped, left_out)) = shipped {
        [items_a, items_b] =
            split_shipped(a, b, api, c, [items_a, items_b], shipped, left_out, items)?;
    }
    let la = a.load(items_a, &place, false, warnings)?;
    let lb = b.load(items_b, &place, false, warnings)?;
    diff_collection(&place, &la, &lb, (false, false), items);
    Ok(())
}

/// The object every place has one of (`standing`) and an ordinary object
/// are never one object, whatever their names: a change between the two
/// is the delete of the one and the add of the other.
fn apart_by_standing(c: &TenantCollection, item: Item) -> Vec<Item> {
    match item {
        Item::Modified {
            place,
            key,
            before,
            after,
        } if c.stands(&before) != c.stands(&after) => vec![
            Item::Deleted {
                place: place.clone(),
                key: key.clone(),
                value: before,
                position: None,
            },
            Item::Added {
                place,
                key,
                value: after,
                position: None,
            },
        ],
        other => vec![other],
    }
}

/// The parents that only the side that did not read below them holds: by
/// that side, the collection of the parent, and its name, the collections
/// that were not read for it.
type OnlyUnread = BTreeMap<(usize, &'static str, String), Vec<&'static str>>;

/// Takes out of both sides the objects below a parent that a side did not
/// read `c` for (`Snapshot::unread_parents`), so that they are never an
/// add, a delete, or a change, and reports one line per parent for what
/// the other side holds there. A parent that the other side lacks goes
/// into `only`.
fn split_unread(
    (a, b): (&Snapshot, &Snapshot),
    api: &TenantApi,
    c: &TenantCollection,
    items: [Vec<Value>; 2],
    partly: Option<&PartlyRead>,
    report: &mut Vec<Item>,
    only: &mut OnlyUnread,
) -> [Vec<Value>; 2] {
    let unread = [
        a.unread_parents(api.name, c.name),
        b.unread_parents(api.name, c.name),
    ];
    let Some(within) = c.within.filter(|_| unread.iter().any(|u| !u.is_empty())) else {
        return items;
    };
    let below = |v: &Value, parent: &str| v.get(within.key).and_then(Value::as_str) == Some(parent);
    for (i, side) in [Which::A, Which::B].into_iter().enumerate() {
        for parent in unread[i] {
            let count = items[1 - i].iter().filter(|v| below(v, parent)).count();
            if count > 0 {
                report.push(Item::ShippedOnOneSide {
                    subject: tenant_subject(api.name, Some(c.name)),
                    why: OneSided::ParentUnread {
                        side,
                        parent: parent.clone(),
                        count,
                    },
                });
                continue;
            }
            // The side holds the parent and nothing of what belongs to it
            // here, and the other side has no such parent to compare with.
            let holds = |i: usize| partly.is_some_and(|p| p.holds(i, within.parent, parent));
            if holds(i) && !holds(1 - i) {
                let key = (i, within.parent, parent.clone());
                only.entry(key).or_default().push(c.name);
            }
        }
    }
    let unread = |v: &Value| unread.iter().any(|u| u.iter().any(|p| below(v, p)));
    items.map(|held| held.into_iter().filter(|v| !unread(v)).collect())
}

/// One line for each parent that only the side that did not read below it
/// holds, with every collection that was not read for it.
fn only_unread_lines(api: &TenantApi, only: OnlyUnread, report: &mut Vec<Item>) {
    for ((i, of, parent), collections) in only {
        let side = [Which::A, Which::B][i];
        report.push(Item::ShippedOnOneSide {
            subject: format!(
                "{}/{}",
                tenant_subject(api.name, Some(of)),
                printable(&parent)
            ),
            why: OneSided::ParentOnlyUnread {
                side,
                api: api.name,
                of,
                parent,
                collections,
            },
        });
    }
}

/// The objects a value of a reference can mean, by collection.
type Points<'n> = [(&'static str, &'n str)];

/// What the sides hold of an API of which a side did not read a collection
/// for some parents (`Snapshot::unread_parents`).
struct PartlyRead {
    /// The collections each side read for some parents only.
    partly: [BTreeSet<&'static str>; 2],
    /// The keys of the objects each side holds, by collection.
    keys: [BTreeMap<&'static str, BTreeSet<String>>; 2],
    /// By the side that did not read: the objects the other side holds
    /// below the parents it did not read, by collection and key.
    hidden: [BTreeSet<(&'static str, String)>; 2],
}

impl PartlyRead {
    /// `None` when both sides read every collection of `api` in whole.
    fn of(
        a: &Snapshot,
        b: &Snapshot,
        api: &TenantApi,
        held: &[(&'static TenantCollection, TenantHave, TenantHave)],
    ) -> Option<PartlyRead> {
        let sides = [a, b];
        let unread = |i: usize, c: &TenantCollection| sides[i].unread_parents(api.name, c.name);
        let any = |c: &&TenantCollection| (0..2).any(|i| !unread(i, c).is_empty());
        api.collections.iter().find(any)?;
        let mut found = PartlyRead {
            partly: Default::default(),
            keys: Default::default(),
            hidden: Default::default(),
        };
        for (c, have_a, have_b) in held {
            let items = [have_a, have_b].map(|have| match have {
                TenantHave::Items(items) => items.as_slice(),
                _ => &[],
            });
            for i in 0..2 {
                let keys = items[i].iter().filter_map(|v| c.key_of(v)).collect();
                found.keys[i].insert(c.name, keys);
                let parents = unread(i, c);
                if parents.is_empty() {
                    continue;
                }
                found.partly[i].insert(c.name);
                let below = |v: &&Value| {
                    c.parent_of(v)
                        .is_some_and(|p| parents.iter().any(|u| u == p))
                };
                let hidden = items[1 - i].iter().filter(below);
                found.hidden[i].extend(hidden.filter_map(|v| Some((c.name, c.key_of(v)?))));
            }
        }
        Some(found)
    }

    /// True when side `i` holds the object `key` of `collection`.
    fn holds(&self, i: usize, collection: &str, key: &str) -> bool {
        self.keys[i]
            .get(collection)
            .is_some_and(|keys| keys.contains(key))
    }

    /// What `v` of `c` names of the collections side `i` read in part, as
    /// `pick` accepts it: the collection of the first such value. `pick`
    /// gets the value as `v` holds it and every object it can mean.
    fn names_partly(
        &self,
        i: usize,
        c: &TenantCollection,
        v: &Value,
        pick: &dyn Fn(&str, &Points) -> bool,
    ) -> Option<&'static str> {
        let partly = |points: &Points| {
            let found = points.iter().find(|(to, _)| self.partly[i].contains(to));
            found.map(|(to, _)| *to)
        };
        let by_ref = c.referenced(v).into_iter().find_map(|(r, n)| {
            let points = r.points(n);
            partly(&points).filter(|_| pick(n, &points))
        });
        by_ref.or_else(|| {
            c.named(v).into_iter().find_map(|(_, to, n)| {
                let points = [(to, n)];
                partly(&points).filter(|_| pick(n, &points))
            })
        })
    }

    /// The collection that side `i` read in part and of which its object
    /// `mine` of `c` holds an id where a name belongs: the id of an object
    /// whose listing was refused stays an id (`scope::looks_listed`), and
    /// the side holds no object under it. A name the side read is none,
    /// whether or not anything has that name.
    fn holds_id_of(&self, i: usize, c: &TenantCollection, mine: &Value) -> Option<&'static str> {
        self.names_partly(i, c, mine, &|held, points| {
            scope::looks_listed(held) && points.iter().all(|(to, n)| !self.holds(i, to, n))
        })
    }

    /// True when `theirs` of `c` names an object of `collection` below a
    /// parent that side `i` did not read.
    fn names_hidden(
        &self,
        i: usize,
        c: &TenantCollection,
        theirs: &Value,
        collection: &str,
    ) -> bool {
        let hidden = |points: &Points| {
            let mut of_it = points.iter().filter(|(to, _)| *to == collection);
            of_it.any(|(to, n)| self.hidden[i].contains(&(*to, n.to_string())))
        };
        self.names_partly(i, c, theirs, &|_, points| hidden(points))
            .is_some()
    }

    /// The reason an object of `c` that only side `i` holds is no object
    /// to write or delete: it holds an id of a collection the side read
    /// in part.
    fn only_names(
        &self,
        api: &TenantApi,
        c: &TenantCollection,
        i: usize,
        value: &Value,
    ) -> Option<OneSided> {
        let collection = self.holds_id_of(i, c, value)?;
        Some(OneSided::OnlyNamesUnread {
            side: [Which::A, Which::B][i],
            collection,
            api: api.name,
            of: c.name,
            key: c.key_of(value).unwrap_or_default(),
        })
    }

    /// Turns what follows from a listing a side did not read into a line
    /// that says so. A change is none when one side holds the id of an
    /// object it did not read where the other side names an object below
    /// the parent that was not read: the two may well be one object. An
    /// object that only the side with the id holds is no add or delete,
    /// because a write of it would carry the id where a name belongs.
    /// Every other difference is a real one and stays: a side that holds
    /// no such id read every name it holds.
    fn not_a_change(&self, api: &TenantApi, c: &TenantCollection, item: Item) -> Item {
        let subject = |v: &Value| {
            let key = c.key_of(v).unwrap_or_else(|| "?".to_string());
            let collection = tenant_subject(api.name, Some(c.name));
            format!("{collection}/{}", printable(&key))
        };
        let (subject, why) = match &item {
            Item::Modified { before, after, .. } => {
                let sides = [(0, Which::A, before, after), (1, Which::B, after, before)];
                let found = sides.into_iter().find_map(|(i, side, mine, theirs)| {
                    let collection = self.holds_id_of(i, c, mine)?;
                    let hidden = self.names_hidden(i, c, theirs, collection);
                    hidden.then_some(OneSided::NamesUnread { side, collection })
                });
                (subject(before), found)
            }
            Item::Added { value, .. } => (subject(value), self.only_names(api, c, 1, value)),
            Item::Deleted { value, .. } => (subject(value), self.only_names(api, c, 0, value)),
            _ => return item,
        };
        match why {
            Some(why) => Item::ShippedOnOneSide { subject, why },
            None => item,
        }
    }
}

/// Compares the collections of every tenant-level API by object name. Data
/// a side does not hold is never reported as added or deleted: a side
/// without any tenant-level data, or without this API, gets one
/// `TenantNotCompared` item for the API when the other side holds
/// something of it, and a collection only one side holds gets one of its
/// own. Nothing is reported for data both sides lack.
fn compare_tenant(
    a: &Snapshot,
    b: &Snapshot,
    mut shipped: Option<(&Shipped, &mut [LeftOut; 2])>,
    items: &mut Vec<Item>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    for api in scope::TENANT_APIS {
        let mut held: Vec<(&'static TenantCollection, TenantHave, TenantHave)> = Vec::new();
        for c in api.collections {
            held.push((c, a.tenant_have(api, c)?, b.tenant_have(api, c)?));
        }
        // The first collection says whether a side has the API at all.
        let whole = |have: &TenantHave, side: Which| match have {
            TenantHave::NoTenantData => Some(Why::TenantNotExported(side)),
            TenantHave::ApiNotExported => Some(Why::TenantApiNotExported(side)),
            _ => None,
        };
        let holds = |pick: &dyn Fn(&(&TenantCollection, TenantHave, TenantHave)) -> bool| {
            held.iter().any(pick)
        };
        let Some((_, first_a, first_b)) = held.first() else {
            continue;
        };
        let lacking = match (whole(first_a, Which::A), whole(first_b, Which::B)) {
            (Some(_), Some(_)) => continue,
            (Some(why), None) => Some((why, holds(&|h| matches!(h.2, TenantHave::Items(_))))),
            (None, Some(why)) => Some((why, holds(&|h| matches!(h.1, TenantHave::Items(_))))),
            (None, None) => None,
        };
        if let Some((why, other_holds)) = lacking {
            if other_holds {
                items.push(Item::TenantNotCompared {
                    api: api.name.to_string(),
                    collection: None,
                    why,
                });
            }
            continue;
        }
        let partly = PartlyRead::of(a, b, api, &held);
        let mut only = OnlyUnread::new();
        for (c, have_a, have_b) in held {
            let lack = |have: &TenantHave| match have {
                TenantHave::Not(no) => *no,
                _ => NoData::NotExported,
            };
            let (items_a, items_b) = match (have_a, have_b) {
                (TenantHave::Items(items_a), TenantHave::Items(items_b)) => (items_a, items_b),
                (TenantHave::Items(_), other) => {
                    items.push(Item::TenantNotCompared {
                        api: api.name.to_string(),
                        collection: Some(c.name),
                        why: Why::Collection(lack(&other), Which::B),
                    });
                    continue;
                }
                (other, TenantHave::Items(_)) => {
                    items.push(Item::TenantNotCompared {
                        api: api.name.to_string(),
                        collection: Some(c.name),
                        why: Why::Collection(lack(&other), Which::A),
                    });
                    continue;
                }
                _ => continue,
            };
            // Two older snapshots hold the same part and are compared.
            let old = |side: &Snapshot| {
                !snapshot::written_since(&side.manifest.tool_version, c.notes.whole_since)
            };
            if c.notes.whole_since > (0, 0) && old(a) != old(b) {
                items.push(Item::TenantNotCompared {
                    api: api.name.to_string(),
                    collection: Some(c.name),
                    why: Why::TenantOlderForm(if old(a) { Which::A } else { Which::B }),
                });
                continue;
            }
            let place = Place {
                folder: api.name.to_string(),
                collection: c.name,
                scope: Scope::Tenant,
            };
            // A side that was limited with `--snippet` defines only the
            // snippets it names, so no other definition is compared.
            let definitions = scope::SETUP.collection(scope::SETUP_SNIPPETS);
            let (items_a, items_b) = match definitions.is_some_and(|d| std::ptr::eq(d, c)) {
                false => (items_a, items_b),
                true => {
                    let covered = |v: &Value| {
                        c.name_of(v)
                            .is_none_or(|n| a.covers_snippet(n) && b.covers_snippet(n))
                    };
                    let keep = |found: Vec<Value>| found.into_iter().filter(covered).collect();
                    (keep(items_a), keep(items_b))
                }
            };
            let (items_a, items_b) = match shipped.as_mut() {
                None => (items_a, items_b),
                Some((shipped, left_out)) => {
                    let [items_a, items_b] =
                        split_shipped(a, b, api, c, [items_a, items_b], shipped, left_out, items)?;
                    (items_a, items_b)
                }
            };
            let found = [items_a, items_b];
            let [items_a, items_b] =
                split_unread((a, b), api, c, found, partly.as_ref(), items, &mut only);
            let items_b = match a.manifest.tsg_id == b.manifest.tsg_id {
                true => items_b,
                false => same_but_files(c, &items_a, items_b),
            };
            let la = a.load(items_a, &place, false, warnings)?;
            let lb = b.load(items_b, &place, false, warnings)?;
            let first = items.len();
            diff_collection(&place, &la, &lb, (false, false), items);
            if let Some(partly) = &partly {
                let found = items.split_off(first);
                items.extend(found.into_iter().map(|i| partly.not_a_change(api, c, i)));
            }
            if c.plan.standing.is_some() {
                let found = items.split_off(first);
                items.extend(
                    found
                        .into_iter()
                        .flat_map(|item| apart_by_standing(c, item)),
                );
            }
        }
        only_unread_lines(api, only, items);
    }
    // Files of an API this version does not know are not read, and that
    // must not look like agreement.
    let mut unknown: Vec<(&str, Which)> = Vec::new();
    for (snapshot, side) in [(a, Which::A), (b, Which::B)] {
        for entry in snapshot.manifest.tenant.iter().flatten() {
            let known = scope::api(&entry.api).is_some();
            if !known && entry.has_dir() && !unknown.iter().any(|(api, _)| *api == entry.api) {
                unknown.push((&entry.api, side));
            }
        }
    }
    for (api, side) in unknown {
        items.push(Item::TenantNotCompared {
            api: api.to_string(),
            collection: None,
            why: Why::TenantApiUnknown(side),
        });
    }
    Ok(())
}

/// Folder names to compare, each once: those of `a` in manifest order, then
/// the ones only `b` lists. With `only`, the names it holds are kept. A name
/// in `only` may also be a folder's `listed_as` name. A name neither
/// manifest lists is an error, with its own wording when an export skipped
/// that folder.
fn folders_to_diff<'a>(a: &'a Manifest, b: &'a Manifest, only: &[String]) -> Result<Vec<&'a str>> {
    let mut names: Vec<&str> = Vec::new();
    for entry in a.folders.iter().chain(&b.folders) {
        if !names.contains(&entry.name.as_str()) {
            names.push(&entry.name);
        }
    }
    if only.is_empty() {
        return Ok(names);
    }
    let mut wanted: Vec<&str> = Vec::new();
    for o in only {
        if let Some(name) = names.iter().find(|n| *n == o) {
            wanted.push(name);
            continue;
        }
        let by_listed_name = a
            .folders
            .iter()
            .chain(&b.folders)
            .find(|e| e.listed_as.as_deref() == Some(o.as_str()));
        if let Some(entry) = by_listed_name {
            wanted.push(&entry.name);
            continue;
        }
        if a.skipped_folders
            .iter()
            .chain(&b.skipped_folders)
            .any(|s| s == o)
        {
            bail!(
                "--folder `{}` was skipped by the export (the API listed no collection for \
                 it), so neither side has anything to compare",
                printable(o)
            );
        }
        let known: Vec<String> = names.iter().map(|n| printable(n)).collect();
        bail!(
            "--folder `{}` is on neither side; names are case-sensitive. Folders: {}",
            printable(o),
            known.join(", ")
        );
    }
    names.retain(|n| wanted.contains(n));
    Ok(names)
}

/// Identifies an object within one collection: its name, defining folder,
/// and snippet. An object without a string `name` has nothing else to go
/// by, so its key also holds its whole content as compact JSON and which
/// copy of that content it is (0 for the first). Such an object pairs only
/// with an identical one on the other side, whatever the order of the two
/// files, and never collides with another object.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub object: ObjectKey,
    pub content: Option<(String, usize)>,
    /// True for a snippet marker in a rulebase when both sides record
    /// their snippets, so that a rule with the marker's name has another
    /// key.
    pub marker: bool,
}

impl Key {
    /// Object name, qualified when it is defined outside the listed folder.
    pub fn label(&self, listed_folder: &str) -> String {
        let mut quals = Vec::new();
        if self.object.folder != listed_folder {
            quals.push(format!("folder {}", self.object.folder));
        }
        if let Some(s) = &self.object.snippet {
            quals.push(format!("snippet {s}"));
        }
        let name = self.object.name.as_deref().unwrap_or("(no name)");
        let label = if quals.is_empty() {
            name.to_string()
        } else {
            format!("{name} ({})", quals.join(", "))
        };
        printable(&label)
    }

    /// The key as compact JSON with sorted keys. `folder` is left out when it
    /// is the listed folder. Unlike `label`, no two keys give the same text.
    fn as_json(&self, listed_folder: &str) -> String {
        let quote = |s: &str| json::to_string(&Value::from(s));
        let mut fields = Vec::new();
        if let Some((content, copy)) = &self.content {
            fields.push(format!("\"content\":{content}"));
            if *copy > 0 {
                fields.push(format!("\"copy\":{copy}"));
            }
        }
        if self.object.folder != listed_folder {
            fields.push(format!("\"folder\":{}", quote(&self.object.folder)));
        }
        if self.marker {
            fields.push("\"marker\":true".to_string());
        }
        let name = self
            .object
            .name
            .as_deref()
            .map_or("null".to_string(), quote);
        fields.push(format!("\"name\":{name}"));
        if let Some(s) = &self.object.snippet {
            fields.push(format!("\"snippet\":{}", quote(s)));
        }
        format!("{{{}}}", fields.join(","))
    }
}

/// One collection: its objects by key, and the keys in file order.
/// One object of a loaded file: the item of a listing its side keeps, or
/// a value of its own. Loading a listing therefore copies no object.
pub(super) enum Held {
    Kept(SharedItems, usize),
    Own(Value),
}

impl std::ops::Deref for Held {
    type Target = Value;

    fn deref(&self) -> &Value {
        match self {
            Held::Kept(items, at) => &items[*at],
            Held::Own(value) => value,
        }
    }
}

impl Held {
    /// The object to change, as a copy of its own from here on.
    fn to_mut(&mut self) -> &mut Value {
        if let Held::Kept(items, at) = self {
            *self = Held::Own(items[*at].clone());
        }
        match self {
            Held::Own(value) => value,
            Held::Kept(..) => unreachable!("made its own above"),
        }
    }
}

#[derive(Default)]
pub(super) struct Loaded {
    pub(super) objects: BTreeMap<Key, Held>,
    pub(super) order: Vec<Key>,
    /// The indexes of `order` sorted by their key (equal keys in file
    /// order), built at the first `position` and dropped by whatever
    /// changes `order` afterwards.
    sorted: std::cell::OnceCell<Vec<usize>>,
}

#[cfg(test)]
thread_local! {
    /// How often this thread built the position index of a `Loaded`.
    pub(super) static POSITION_INDEXES: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

impl Loaded {
    /// The keys `other` holds too, in this file's order.
    fn shared_with(&self, other: &Loaded) -> Vec<&Key> {
        self.order
            .iter()
            .filter(|k| other.objects.contains_key(k))
            .collect()
    }

    /// Where `key` sits in this file, for the line of an added or deleted
    /// rule: its 1-based position and the rule right above it.
    pub(super) fn position(&self, key: &Key, folder: &str) -> Option<Position> {
        let at = self.index_of(key)?;
        Some(Position {
            index: at + 1,
            of: self.order.len(),
            after: at.checked_sub(1).map(|i| self.order[i].label(folder)),
        })
    }
}

impl Loaded {
    /// The first index of `key` in `order`, by a search of the sorted
    /// indexes and not of the file.
    fn index_of(&self, key: &Key) -> Option<usize> {
        let sorted = self.sorted.get_or_init(|| {
            #[cfg(test)]
            POSITION_INDEXES.with(|n| n.set(n.get() + 1));
            let mut sorted: Vec<usize> = (0..self.order.len()).collect();
            // Stable, so of two equal keys the first in the file is first.
            sorted.sort_by(|&i, &j| self.order[i].cmp(&self.order[j]));
            sorted
        });
        let from = sorted.partition_point(|&i| self.order[i] < *key);
        let at = *sorted.get(from)?;
        (self.order[at] == *key).then_some(at)
    }
}

/// What identical nameless objects have in common: everything in the key
/// but the copy number.
type Twin = (ObjectKey, Option<String>);

pub(super) fn twin(key: &Key) -> Twin {
    let content = key.content.as_ref().map(|(text, _)| text.clone());
    (key.object.clone(), content)
}

impl Loaded {
    /// Gives each nameless object the copy number in `numbers`, or the next
    /// free one from `next` where that holds `None`.
    fn renumber(&mut self, numbers: Vec<Option<usize>>, mut next: BTreeMap<Twin, usize>) {
        let mut objects = BTreeMap::new();
        for (key, number) in self.order.iter_mut().zip(numbers) {
            let value = self.objects.remove(key);
            let kind = twin(key);
            if let Some((_, copy)) = &mut key.content {
                *copy = number.unwrap_or_else(|| {
                    let free = next.entry(kind).or_default();
                    *free += 1;
                    *free - 1
                });
            }
            objects.extend(value.map(|v| (key.clone(), v)));
        }
        self.objects = objects;
        self.sorted = std::cell::OnceCell::new();
    }
}

/// Renumbers the copies of identical nameless rules in a rulebase. `have`
/// numbers them in file order, which pairs the first copy of one side with
/// the first of the other even when that one was deleted or added. Here
/// the copies that a shortest edit script leaves in place are paired, so a
/// deleted or added copy is reported at its own place and the rest do not
/// look moved. Copies left over on both sides still pair, as a move.
fn pair_copies(a: &mut Loaded, b: &mut Loaded) {
    let has_copies = |l: &Loaded| {
        l.order
            .iter()
            .any(|k| matches!(k.content, Some((_, copy)) if copy > 0))
    };
    if !has_copies(a) && !has_copies(b) {
        return;
    }
    let twins = |l: &Loaded| l.order.iter().map(twin).collect::<Vec<Twin>>();
    let (ta, tb) = (twins(a), twins(b));
    let mut numbers_a = vec![None; ta.len()];
    let mut numbers_b = vec![None; tb.len()];
    let mut next: BTreeMap<Twin, usize> = BTreeMap::new();
    let (mut i, mut j) = (0, 0);
    for op in linediff::edit_script(&ta, &tb) {
        match op {
            linediff::Op::Equal => {
                let free = next.entry(ta[i].clone()).or_default();
                numbers_a[i] = Some(*free);
                numbers_b[j] = Some(*free);
                *free += 1;
                i += 1;
                j += 1;
            }
            linediff::Op::Delete => i += 1,
            linediff::Op::Insert => j += 1,
        }
    }
    a.renumber(numbers_a, next.clone());
    b.renumber(numbers_b, next);
}

/// Pairs the entries of a collection whose new entries the server names
/// itself (`Collection::server_named`). An entry whose key only `b` holds
/// and one whose key only `a` holds are one entry when they are equal
/// without `name`, because the same entry gets another name in each tenant
/// and when it is made again by hand. Entries pair in the order given, the
/// first free partner first. The result maps each paired key of `b` to its
/// partner in `a`. The import planner uses it for the order check too.
pub fn pair_by_content<K: Ord + Clone>(a: &[(K, &Value)], b: &[(K, &Value)]) -> BTreeMap<K, K> {
    let without_name = |v: &Value| {
        let mut v = v.clone();
        if let Some(fields) = v.as_object_mut() {
            fields.remove("name");
        }
        v
    };
    let in_a: BTreeSet<&K> = a.iter().map(|(k, _)| k).collect();
    let in_b: BTreeSet<&K> = b.iter().map(|(k, _)| k).collect();
    let mut free: Vec<(&K, Value)> = a
        .iter()
        .filter(|(k, _)| !in_b.contains(k))
        .map(|(k, v)| (k, without_name(v)))
        .collect();
    let mut pairs = BTreeMap::new();
    for (k, v) in b.iter().filter(|(k, _)| !in_a.contains(k)) {
        let v = without_name(v);
        if let Some(at) = free.iter().position(|(_, other)| *other == v) {
            let (partner, _) = free.remove(at);
            pairs.insert(k.clone(), partner.clone());
        }
    }
    pairs
}

/// Gives each entry of `b` that `pair_by_content` pairs with an entry of
/// `a` the key and the name of that entry, so the pair is no difference and
/// keeps its place for the order comparison.
fn pair_server_names(a: &Loaded, b: &mut Loaded) {
    let side = |l: &Loaded| -> Vec<(Key, Value)> {
        l.order
            .iter()
            .filter_map(|k| l.objects.get(k).map(|v| (k.clone(), Value::clone(v))))
            .collect()
    };
    let (sa, sb) = (side(a), side(b));
    let ra: Vec<(Key, &Value)> = sa.iter().map(|(k, v)| (k.clone(), v)).collect();
    let rb: Vec<(Key, &Value)> = sb.iter().map(|(k, v)| (k.clone(), v)).collect();
    let renamed = pair_by_content(&ra, &rb);
    rename_entries(b, &renamed);
}

/// Gives each entry of `b` that `renamed` names the key and the name it maps
/// to.
pub(super) fn rename_entries(b: &mut Loaded, renamed: &BTreeMap<Key, Key>) {
    for (old, new) in renamed {
        let Some(mut value) = b.objects.remove(old) else {
            continue;
        };
        if let (Some(fields), Some(name)) = (value.to_mut().as_object_mut(), &new.object.name) {
            fields.insert("name".to_string(), Value::from(name.as_str()));
        }
        b.objects.insert(new.clone(), value);
    }
    for k in &mut b.order {
        if let Some(new) = renamed.get(k) {
            *k = new.clone();
        }
    }
    b.sorted = std::cell::OnceCell::new();
}

/// The rules of both sides as text, one per line from top to bottom. A line
/// is the rule's label. Two different keys can print the same label (a rule
/// without a name and a rule named `(no name)`, for example); those lines
/// also carry the key as JSON, so a swap of two such rules is visible. A
/// rule whose label equals such a longer line gets its key appended too, and
/// so on until no two rules share a line.
fn order_lines(folder: &str, a: &Loaded, b: &Loaded) -> (Vec<String>, Vec<String>) {
    let keys: BTreeSet<&Key> = a.order.iter().chain(&b.order).collect();
    let line = |k: &Key, with_key: bool| {
        let label = k.label(folder);
        if with_key {
            format!(
                "{label} {}\n",
                printable(&snapshot::masked_text(&k.as_json(folder)))
            )
        } else {
            label + "\n"
        }
    };
    let mut with_key: BTreeSet<&Key> = BTreeSet::new();
    loop {
        let mut by_line: BTreeMap<String, Vec<&Key>> = BTreeMap::new();
        for k in &keys {
            by_line
                .entry(line(k, with_key.contains(k)))
                .or_default()
                .push(k);
        }
        let before = with_key.len();
        with_key.extend(by_line.into_values().filter(|ks| ks.len() > 1).flatten());
        if with_key.len() == before {
            break;
        }
    }
    let lines = |side: &Loaded| -> Vec<String> {
        side.order
            .iter()
            .map(|k| line(k, with_key.contains(k)))
            .collect()
    };
    (lines(a), lines(b))
}

/// Records a change of order in an ordered collection (a rulebase). The
/// order changed when the objects both sides hold are not in the same
/// sequence, so an added or deleted rule alone is not an order change. The
/// place of an added or deleted rule is on its own `Added` or `Deleted`
/// item.
fn diff_order(place: &Place, a: &Loaded, b: &Loaded, items: &mut Vec<Item>) {
    if a.shared_with(b) == b.shared_with(a) {
        return;
    }
    let (before, after) = order_lines(place.listed(), a, b);
    items.push(Item::OrderChanged {
        place: place.clone(),
        before,
        after,
    });
}

/// The items of the second side, where an object that differs from the
/// first side's object of its key only in the ids of uploaded files
/// (`scope::Asset`) is that object. Each tenant gives an uploaded file an
/// id of its own and never gives the file back, so between two tenants
/// such ids say nothing: a file in the same place on both sides is no
/// difference. A place that only one side fills is one.
pub(super) fn same_but_files(
    c: &TenantCollection,
    first: &[Value],
    second: Vec<Value>,
) -> Vec<Value> {
    if c.request.assets.is_empty() {
        return second;
    }
    let by_key: BTreeMap<String, &Value> = first
        .iter()
        .filter_map(|v| Some((c.key_of(v)?, v)))
        .collect();
    let places =
        |v: &Value| -> Vec<String> { c.assets_of(v).into_iter().map(|(at, ..)| at).collect() };
    second
        .into_iter()
        .map(|item| {
            let twin = c.key_of(&item).and_then(|key| by_key.get(&key).copied());
            match twin {
                Some(twin)
                    if *twin != item
                        && !c.holds_no_id_at_a_file(twin)
                        && !c.holds_no_id_at_a_file(&item)
                        && places(twin) == places(&item)
                        && c.without_assets(twin) == c.without_assets(&item) =>
                {
                    twin.clone()
                }
                _ => item,
            }
        })
        .collect()
}

/// The secret paths of the collection of `place`. Whatever a printed
/// object holds there is masked, whatever its form.
pub(super) fn secret_paths(place: &Place) -> &'static [&'static str] {
    match place.scope {
        Scope::Tenant => place
            .tenant_collection()
            .map_or(&[][..], |c| c.secret.paths),
        _ => client::collection_named(place.collection).map_or(&[][..], |(_, c)| c.secret.paths),
    }
}

/// True when two objects of one key differ. The keys only an export adds
/// to an object with a private key (`client::Keyed`) are no part of the
/// comparison: no listing holds them, and the API encrypts a key anew for
/// every export.
pub(super) fn differ(place: &Place, a: &Value, b: &Value) -> bool {
    if a == b {
        return false;
    }
    // What the server adds on its own to an object of folder config does
    // not make two objects differ.
    match (
        without_server_added(place, a),
        without_server_added(place, b),
    ) {
        (Some(a), Some(b)) => differ_as_listed(place, &a, &b),
        _ => differ_as_listed(place, a, b),
    }
}

/// `value` without what the server adds on its own to an object that was
/// written without it: the registry's `Collection::drop_server_added`
/// (a `false` flag, an empty object, a default written out) and the
/// top-level `override: true` of an object that a folder above also
/// defines. An object with these and one without them are the same
/// object. `None` for a tenant-level place and an unknown collection,
/// which have no such rule.
fn without_server_added(place: &Place, value: &Value) -> Option<Value> {
    if matches!(place.scope, Scope::Tenant) {
        return None;
    }
    let (_, c) = client::collection_named(place.collection)?;
    let mut value = value.clone();
    c.drop_server_added(&mut value);
    if let Some(fields) = value.as_object_mut() {
        if fields.get(OVERRIDE_MARK) == Some(&Value::Bool(true)) {
            fields.remove(OVERRIDE_MARK);
        }
    }
    Some(value)
}

/// `differ` for two objects as they are.
fn differ_as_listed(place: &Place, a: &Value, b: &Value) -> bool {
    if a == b {
        return false;
    }
    // A secret a converted snapshot holds as plain text cannot be compared
    // with what a tenant lists in its place, so the secret fields are no
    // part of the comparison of such a pair.
    // The same holds for a text an export kept against a snapshot from
    // before such texts were kept. Two plain texts are compared.
    let plain = |v: &Value| snapshot::plain_outside_secrets(v, &[]);
    if plain(a) || plain(b) {
        let secrets = secret_paths(place);
        if snapshot::secrets_seen_to_differ(a, b, secrets, snapshot::Unseen::AgainstPlain) {
            return true;
        }
        let (mut a, mut b) = (a.clone(), b.clone());
        snapshot::hide_secret_values(&mut a, secrets);
        snapshot::hide_secret_values(&mut b, secrets);
        if plain(&a) || plain(&b) {
            return true;
        }
        return differ_as_listed(place, &a, &b);
    }
    let keyed = match place.scope {
        Scope::Tenant => None,
        _ => client::collection_named(place.collection).and_then(|(_, c)| c.secret.keyed),
    };
    match keyed {
        // A `null` under the key is how the tenant side of an import says
        // that the object was asked and has no key.
        Some(keyed) => {
            let lost = matches!(a.get(keyed.key), Some(Value::Null)) && b.get(keyed.key).is_some();
            lost || keyed.as_listed(a) != keyed.as_listed(b)
        }
        None => true,
    }
}

/// Added and modified objects in key order, then the deleted ones.
/// `recorded` says which sides keep rule order, so that a place in the file
/// means a place in the rulebase.
fn diff_collection(
    place: &Place,
    a: &Loaded,
    b: &Loaded,
    recorded: (bool, bool),
    items: &mut Vec<Item>,
) {
    diff_collection_with(place, a, b, recorded, None, items)
}

/// `diff_collection` for folder and snippet config of the side `second`
/// that `b` was loaded from: a pair whose second object holds a secret
/// from the file of missing secrets is handed on as modified also when
/// nothing shows a difference, so that an import can decide whether to
/// send that secret.
fn diff_collection_with(
    place: &Place,
    a: &Loaded,
    b: &Loaded,
    recorded: (bool, bool),
    second: Option<&Snapshot>,
    items: &mut Vec<Item>,
) {
    // Only where the first side keeps a secret to itself: a side that
    // lists the secret was compared.
    let from_file = |va: &Value, vb: &Value| {
        second.is_some_and(|s| s.holds_secret_from_file(place.collection, place.listed(), vb))
            && snapshot::secret_values(va, secret_paths(place))
                .iter()
                .any(|v| v.as_str() == Some(snapshot::SECRET_PLACEHOLDER))
    };
    let position = |side: &Loaded, recorded: bool, k: &Key| {
        recorded.then(|| side.position(k, place.listed())).flatten()
    };
    for (k, vb) in &b.objects {
        match a.objects.get(k) {
            None => items.push(Item::Added {
                place: place.clone(),
                key: k.clone(),
                value: Value::clone(vb),
                position: position(b, recorded.1, k),
            }),
            Some(va) if differ(place, va, vb) || from_file(va, vb) => items.push(Item::Modified {
                place: place.clone(),
                key: k.clone(),
                before: Value::clone(va),
                after: Value::clone(vb),
            }),
            _ => {}
        }
    }
    for (k, va) in &a.objects {
        if !b.objects.contains_key(k) {
            items.push(Item::Deleted {
                place: place.clone(),
                key: k.clone(),
                value: Value::clone(va),
                position: position(a, recorded.0, k),
            });
        }
    }
}

/// The position index of a `Loaded` after its keys changed.
#[cfg(test)]
mod reveff_index {
    use super::*;
    use crate::json::json;

    fn loaded(side: &Snapshot, items: Vec<Value>) -> Loaded {
        let place = Place {
            folder: "Shared".to_string(),
            collection: "security-rules",
            scope: Scope::Folder,
        };
        side.load(items, &place, false, &mut Vec::new()).unwrap()
    }

    fn side() -> Snapshot {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/snap_a");
        Snapshot::open(&dir).unwrap()
    }

    fn same_as_a_scan(l: &Loaded, keys: &[Key]) {
        for key in keys {
            let scanned = l.order.iter().position(|k| k == key).map(|i| i + 1);
            let found = l.position(key, "Shared").map(|p| p.index);
            assert_eq!(found, scanned, "{key:?}");
        }
    }

    /// The copies of identical nameless rules get new numbers after the
    /// index of their file was built; the places must follow.
    #[test]
    fn reveff_new_copy_numbers_drop_the_position_index() {
        let side = side();
        let (x, y) = (json!({"action": "allow"}), json!({"action": "deny"}));
        let mut a = loaded(&side, vec![x.clone(), y.clone(), x.clone()]);
        let mut b = loaded(&side, vec![y, x]);
        let before: Vec<Key> = a.order.clone();
        same_as_a_scan(&a, &before);
        same_as_a_scan(&b, &before);
        pair_copies(&mut a, &mut b);
        assert_ne!(a.order, before, "the copies were renumbered");
        let keys: Vec<Key> = before
            .iter()
            .chain(&a.order)
            .chain(&b.order)
            .cloned()
            .collect();
        same_as_a_scan(&a, &keys);
        same_as_a_scan(&b, &keys);
        for key in &a.order {
            assert!(a.position(key, "Shared").is_some(), "{key:?}");
        }
    }

    /// A renamed entry whose new key sorts elsewhere than its old one.
    #[test]
    fn reveff_a_renamed_entry_drops_the_position_index() {
        let side = side();
        let rule = |name: &str| json!({"name": name, "action": "allow"});
        let mut l = loaded(&side, vec![rule("c"), rule("a"), rule("b")]);
        let before: Vec<Key> = l.order.clone();
        same_as_a_scan(&l, &before);
        let mut new = before[1].clone();
        new.object.name = Some("zz".to_string());
        rename_entries(&mut l, &BTreeMap::from([(before[1].clone(), new.clone())]));
        assert_eq!(l.position(&new, "Shared").map(|p| p.index), Some(2));
        assert_eq!(l.position(&before[1], "Shared"), None);
        let keys: Vec<Key> = before.iter().chain([&new]).cloned().collect();
        same_as_a_scan(&l, &keys);
    }
}
