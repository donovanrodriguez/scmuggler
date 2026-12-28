//! The tenant-level part of a plan: the objects of the product APIs of
//! `scope.rs`, planned API by API.

use super::*;

/// The tenant-level part of a plan.
pub(super) struct TenantPlan {
    /// Creates and updates, each collection after the ones it refers to.
    pub(super) writes: Vec<Op>,
    /// Deletes, each collection before the ones it refers to.
    pub(super) deletes: Vec<Op>,
    /// Updates that are sent after every delete of the plan
    /// (`TenantCollection::after_deletes`).
    pub(super) late: Vec<Op>,
    pub(super) ids: TenantIds,
    /// See `Plan::info`.
    pub(super) info: Vec<String>,
}

/// Plans the tenant-level changes of `report` (see `scope.rs`).
///
/// An added object is created, a changed one is updated by the id of its
/// current revision, and a deleted one is deleted. Where the API keeps
/// every revision of an object, a delete removes each stored revision with
/// one operation, lowest revision first, so that a run that stops half way
/// leaves the current revision in place.
///
/// A create or update that names an object the tenant will not have after
/// the plan is not planned, because the API drops a reference it cannot
/// resolve (seen live). A delete of an object that an object the plan
/// leaves or writes still names is a problem, as for folder objects. A
/// delete that only stored older revisions of a remaining object block is
/// left out with a note: the API refuses it (seen live), and scmuggler does
/// not delete single revisions of an object it keeps.
pub(super) fn plan_tenant(
    report: &diff::Report,
    (live, tree): (&Snapshot, &Tree),
    snap: &Snapshot,
    ids: &IdMap,
    notes: &mut Vec<String>,
    problems: &mut Vec<String>,
) -> Result<TenantPlan> {
    let mut plan = TenantPlan {
        writes: Vec::new(),
        deletes: Vec::new(),
        late: Vec::new(),
        ids: TenantIds::new(),
        info: Vec::new(),
    };
    for api in scope::TENANT_APIS.iter().copied() {
        plan_tenant_api(
            api,
            report,
            (live, tree),
            snap,
            ids,
            notes,
            problems,
            &mut plan,
        )?;
    }
    write_needed_first(&mut plan, live, notes)?;
    Ok(plan)
}

/// Puts the writes of a collection that names objects of another API
/// (`TenantCollection::needs`) behind the writes of that API, and leaves out
/// one that names an object the tenant will not have, because the API
/// refuses it. Nothing is left out when the tenant's objects were not read.
fn write_needed_first(
    plan: &mut TenantPlan,
    live: &Snapshot,
    notes: &mut Vec<String>,
) -> Result<()> {
    let of = |op: &Op| {
        let at = at_of(op);
        scope::api(at.tenant.as_ref()?.api)?.collection(at.collection)
    };
    let mut waiting = Vec::new();
    for op in std::mem::take(&mut plan.writes) {
        match of(&op).is_some_and(|c| !c.needs.is_empty()) {
            true => waiting.push(op),
            false => plan.writes.push(op),
        }
    }
    for op in waiting {
        let Some(c) = of(&op) else { continue };
        let (Op::Create { body, .. } | Op::Update { body, .. }) = &op else {
            plan.writes.push(op);
            continue;
        };
        let mut lacks = None;
        for (path, target) in c.needs {
            let (home, name) = scope::home_of("", target);
            let Some((api, to)) = scope::api(home).and_then(|a| Some((a, a.collection(name)?)))
            else {
                continue;
            };
            let Some(listed) = live.tenant_listing(api, to)? else {
                continue;
            };
            let mut there: BTreeSet<String> = listed.iter().filter_map(|v| to.key_of(v)).collect();
            for planned in &plan.writes {
                let at = at_of(planned);
                if at.tenant.as_ref().is_some_and(|t| t.api == home) && at.collection == name {
                    there.insert(at.name.clone());
                }
            }
            // The lab's own profile holds a predefined name in lower case.
            let there: BTreeSet<String> = there.iter().map(|n| n.to_lowercase()).collect();
            let named = scope::texts_at(body, path);
            lacks = lacks.or(named
                .into_iter()
                .find(|n| !there.contains(&n.to_lowercase()))
                .map(|n| (n.to_string(), home, name)));
        }
        match lacks {
            None => plan.writes.push(op),
            Some((name, home, of)) => notes.push(format!(
                "{}: names `{}` of {}, which the tenant will not have after this plan; not \
                 planned",
                target_label(at_of(&op)),
                printable(&name),
                diff::tenant_subject(home, Some(of))
            )),
        }
    }
    Ok(())
}

/// A change to one named tenant-level object.
struct TenantChange<'r> {
    c: &'static TenantCollection,
    name: &'r str,
    kind: Kind,
    /// The snapshot's object for a create or update.
    wanted: Option<&'r Value>,
    /// The tenant's object for an update or delete.
    current: Option<&'r Value>,
}

#[allow(clippy::too_many_arguments)]
fn plan_tenant_api(
    api: &'static TenantApi,
    report: &diff::Report,
    (live, pulled_tree): (&Snapshot, &Tree),
    snap: &Snapshot,
    ids: &IdMap,
    notes: &mut Vec<String>,
    problems: &mut Vec<String>,
    plan: &mut TenantPlan,
) -> Result<()> {
    let live_tree = match api.name == scope::SETUP.name {
        true => live.folder_tree()?,
        false => None,
    };
    let mut tenant_folder_names: BTreeSet<String> = ["All".to_string()].into();
    let setup = api.name == scope::SETUP.name;
    let folders_of = scope::SETUP.collections.iter().find(|c| c.is_folders);
    if let (true, Some(c)) = (setup, folders_of) {
        for item in live.tenant_listing(&scope::SETUP, c)?.unwrap_or_default() {
            tenant_folder_names.extend(c.name_of(&item).map(str::to_string));
        }
    }
    let pulled = setup.then_some(pulled_tree);
    for tree in live_tree.iter().chain(pulled) {
        let names = tree.names();
        let listed = crate::folders::SHARED_LISTED_AS;
        if names.contains("Shared") || names.contains(listed) {
            tenant_folder_names.extend(["Shared".to_string(), listed.to_string()]);
        }
        tenant_folder_names.extend(names.into_iter().map(str::to_string));
    }
    for f in &live.manifest().folders {
        tenant_folder_names.insert(f.name.clone());
        tenant_folder_names.extend(f.listed_as.clone());
    }
    let label = |c: &TenantCollection, name: &str| {
        format!(
            "{}/{}",
            diff::tenant_subject(api.name, Some(c.name)),
            printable(name)
        )
    };
    let at = |c: &'static TenantCollection, change: &TenantChange, revision: Option<u64>| {
        let object = change.wanted.or(change.current);
        Target {
            collection: c.name,
            folder: String::new(),
            name: change.name.to_string(),
            tenant: Some(TenantAt {
                api: api.name,
                revision,
                within: object.and_then(|v| c.parent_of(v)).map(str::to_string),
            }),
        }
    };
    // An object of the vendor's that only the tenant changed goes back to
    // what the vendor ships.
    let resets: Vec<Option<Value>> = report
        .items
        .iter()
        .map(|item| match item {
            Item::Deleted { place, value, .. }
                if place.scope == diff::Scope::Tenant && place.folder == api.name =>
            {
                place.tenant_collection()?.reset.map(|reset| reset(value))
            }
            _ => None,
        })
        .collect();
    let pushed = pushed_down(api, report, live, snap)?;
    let mut changes: Vec<TenantChange> = Vec::new();
    let mut nameless: BTreeMap<&'static str, usize> = BTreeMap::new();
    for (item, reset) in report.items.iter().zip(&resets) {
        let (place, key, kind, current, wanted) = match item {
            Item::Added {
                place, key, value, ..
            } => (place, key, Kind::Create, None, Some(value)),
            Item::Deleted {
                place, key, value, ..
            } if reset.is_some() => (place, key, Kind::Update, Some(value), reset.as_ref()),
            Item::Modified {
                place,
                key,
                before,
                after,
            } => (place, key, Kind::Update, Some(before), Some(after)),
            Item::Deleted {
                place, key, value, ..
            } => (place, key, Kind::Delete, Some(value), None),
            _ => continue,
        };
        if place.scope != diff::Scope::Tenant || place.folder != api.name {
            continue;
        }
        let Some(c) = place.tenant_collection() else {
            continue;
        };
        if let (Some(name), Some(_)) = (&key.object.name, &key.content) {
            notes.push(format!(
                "{}/{}: listed more than once with other content, so its copies are matched by \
                 their content; scmuggler never writes them; not planned",
                diff::tenant_subject(api.name, Some(c.name)),
                printable(name)
            ));
            continue;
        }
        match key.object.name.as_deref().filter(|_| key.content.is_none()) {
            Some(name) => changes.push(TenantChange {
                c,
                name,
                kind,
                wanted,
                current,
            }),
            None => *nameless.entry(c.name).or_default() += 1,
        }
    }
    // The object every tenant has one of (the baseline rule of a policy) is
    // the same one under another name: it is changed and never created.
    for c in api
        .collections
        .iter()
        .filter(|c| c.standing.is_some() && !c.server_made)
    {
        let of = |changes: &[TenantChange], kind: Kind| {
            changes.iter().position(|ch| {
                let object = ch.wanted.or(ch.current);
                std::ptr::eq(ch.c, c) && ch.kind == kind && object.is_some_and(|v| c.stands(v))
            })
        };
        let Some(create) = of(&changes, Kind::Create) else {
            continue;
        };
        let wanted = changes.remove(create);
        match of(&changes, Kind::Delete) {
            Some(theirs) => {
                changes[theirs].kind = Kind::Update;
                changes[theirs].wanted = wanted.wanted;
            }
            None => notes.push(format!(
                "{}: the tenant lists no baseline of its own to change, and the API creates \
                 none; not planned",
                label(c, wanted.name)
            )),
        }
    }
    for (c, name, wanted, current) in &pushed {
        changes.push(TenantChange {
            c,
            name,
            kind: Kind::Update,
            wanted: Some(wanted),
            current: Some(current),
        });
    }
    if let Some((c, ..)) = pushed.first() {
        plan.info.push(format!(
            "{}: a request puts an object at its number and moves the ones below it, so {} \
             object(s) below the first change are sent again as they are",
            diff::tenant_subject(api.name, Some(c.name)),
            pushed.len()
        ));
    }
    for (collection, count) in &nameless {
        notes.push(format!(
            "{}: {count} change(s) to objects without a name, which cannot be addressed; not \
             planned",
            diff::tenant_subject(api.name, Some(collection))
        ));
    }

    // What the tenant holds now, by collection: `None` when it listed none.
    let mut held: BTreeMap<&'static str, Option<BTreeSet<String>>> = BTreeMap::new();
    for c in api.collections {
        let names = match c.lookup {
            // Such a collection has no file; the pull recorded its names.
            true => Some(
                ids.tenant_objects(api.name, c.name)
                    .map(|(name, _)| name.to_string())
                    .collect(),
            ),
            false => live
                .tenant_listing(api, c)?
                .map(|items| items.iter().filter_map(|v| c.key_of(v)).collect()),
        };
        held.insert(c.name, names);
        for (name, revisions) in ids.tenant_objects(api.name, c.name) {
            if let Some(latest) = revisions.last() {
                let known = (latest.id.clone(), latest.revision);
                plan.ids.insert((api.name, c.name, name.to_string()), known);
            }
        }
    }
    // What this API's objects name in an API that was planned before it.
    let mut elsewhere: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    let targets = api.collections.iter().flat_map(|c| c.refs);
    for to in targets
        .flat_map(|r| r.targets())
        .filter(|to| to.contains(':'))
    {
        let (home, of) = scope::home_of(api.name, to);
        let listed: BTreeSet<String> = ids
            .tenant_objects(home, of)
            .map(|(name, _)| name.to_string())
            .collect();
        let mut names = listed.clone();
        for op in &plan.writes {
            let target = at_of(op);
            if target.tenant.as_ref().is_some_and(|t| t.api == home) && target.collection == of {
                names.insert(target.name.clone());
            }
        }
        held.insert(to, Some(listed));
        elsewhere.insert(to, names);
    }
    let usable = |c: &TenantCollection, name: &str| {
        let revisions = ids.revisions(api.name, c.name, name);
        !revisions.is_empty() && revisions.iter().all(|l| c.usable_id(&l.id))
    };
    // A write that would carry ids of the tenant the snapshot was exported
    // from is planned only into that tenant.
    let same_tenant = snap.manifest().tsg_id == live.manifest().tsg_id;

    // The objects of each collection that are never written (see
    // `TenantCollection::locked`), on either side.
    let mut locked: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    for c in api.collections {
        let mut names = BTreeSet::new();
        for side in [live, snap] {
            for item in side.tenant_listing(api, c)?.unwrap_or_default() {
                if let (true, Some(name)) = (c.is_locked(&item), c.key_of(&item)) {
                    names.insert(name);
                }
            }
        }
        locked.insert(c.name, names);
    }
    // The objects that are never written because of what they hold (see
    // `TenantCollection::member_lock`), on either side.
    let mut member_locked: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    for c in api.collections {
        let Some(lock) = c.member_lock else { continue };
        let Some(of) = api.collection(lock.of) else {
            continue;
        };
        let mut names = BTreeSet::new();
        // A member is looked up on both sides, the tenant first: a snapshot
        // without predefined content does not hold the members that are
        // shipped content (the browser's catalog applications), and the
        // tenant side holds its full listing. A member such a snapshot
        // names that neither side holds counts as one of the lock's kind,
        // so the object is not written on a guess.
        let listed = live.tenant_listing(api, of)?;
        // The tenant's members were not listed in this run (the listing
        // was refused or left out).
        let unlisted = listed.is_none();
        let mut members = listed.unwrap_or_default();
        members.extend(snap.tenant_listing(api, of)?.unwrap_or_default());
        // By key once: the listing can hold tens of thousands of members.
        let mut by_key: BTreeMap<String, &Value> = BTreeMap::new();
        for member in &members {
            if let Some(key) = of.key_of(member) {
                by_key.entry(key).or_insert(member);
            }
        }
        let guess = snap.manifest().without_predefined.is_some();
        // A member no side holds: for an object of the tenant it locks (no
        // value locks) when the tenant's members were not listed, because
        // a delete names no member and nothing else would hold it back. For
        // an object of the snapshot it is shipped content when the
        // snapshot is without predefined content, and else a missing
        // reference, which the reference check notes.
        let field_of = |unresolved_locks: bool| {
            let by_key = &by_key;
            move |_: &str, name: &str, field: &str| -> Option<String> {
                match by_key.get(name) {
                    Some(found) => found.get(field)?.as_str().map(str::to_string),
                    None if unresolved_locks => None,
                    None => lock.open.first().map(|v| v.to_string()),
                }
            }
        };
        for (side, unresolved_locks) in [(live, unlisted), (snap, guess)] {
            let field_of = field_of(unresolved_locks);
            for item in side.tenant_listing(api, c)?.unwrap_or_default() {
                if let (true, Some(name)) = (c.locked_by_members(&item, &field_of), c.key_of(&item))
                {
                    names.insert(name);
                }
            }
        }
        member_locked.insert(c.name, names);
    }
    let held_back = |c: &TenantCollection, name: &str| -> Option<&'static str> {
        let locked = member_locked.get(c.name).is_some_and(|n| n.contains(name));
        c.member_lock.filter(|_| locked).map(|lock| lock.why)
    };
    let strings = |v: Option<&Value>| -> Vec<String> {
        let members = v.and_then(Value::as_array).map(Vec::as_slice);
        let members = members.unwrap_or_default().iter();
        members
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect()
    };

    // Writes, collection by collection, so that a reference is checked
    // against what the earlier collections will hold after the plan.
    let mut after: BTreeMap<&'static str, BTreeSet<String>> = elsewhere;
    let mut written: Vec<&TenantChange> = Vec::new();
    let mut ranked: BTreeMap<&'static str, Vec<Op>> = BTreeMap::new();
    for c in api.collections {
        let mut names = held[c.name].clone().unwrap_or_default();
        let deleted = changes
            .iter()
            .filter(|ch| std::ptr::eq(ch.c, c) && ch.kind == Kind::Delete && c.deletes);
        for change in deleted {
            names.remove(change.name);
        }
        let mut mine: Vec<&TenantChange> = changes
            .iter()
            .filter(|ch| std::ptr::eq(ch.c, c) && ch.kind != Kind::Delete)
            .collect();
        // An object is written after the one it names as its parent. The
        // depths are found once per object, and a loop of parents (which
        // the checks below refuse) ends the walk.
        let parents: BTreeMap<&str, &str> = match c.parent_key {
            Some(key) => mine
                .iter()
                .filter_map(|ch| Some((ch.name, ch.wanted?.get(key)?.as_str()?)))
                .collect(),
            None => BTreeMap::new(),
        };
        let mut depths: BTreeMap<&str, usize> = BTreeMap::new();
        let mut looping: BTreeSet<&str> = BTreeSet::new();
        for ch in &mine {
            let mut path: Vec<&str> = Vec::new();
            let mut on_path: BTreeSet<&str> = BTreeSet::new();
            let mut at = ch.name;
            let mut base = 0;
            loop {
                if let Some(&known) = depths.get(at) {
                    base = known + 1;
                    break;
                }
                if !on_path.insert(at) {
                    let from = path.iter().position(|n| *n == at).unwrap_or(0);
                    looping.extend(path[from..].iter().copied());
                    break;
                }
                path.push(at);
                match parents.get(at) {
                    Some(parent) => at = parent,
                    None => break,
                }
            }
            for (k, name) in path.iter().rev().enumerate() {
                depths.entry(name).or_insert(base + k);
            }
        }
        let mut order: Vec<(usize, &TenantChange)> = mine
            .iter()
            .map(|ch| (depths.get(ch.name).copied().unwrap_or(0), *ch))
            .collect();
        let later = |ch: &TenantChange| {
            let flagged = |key| ch.wanted.and_then(|v| v.get(key)) == Some(&Value::Bool(true));
            c.first.is_some_and(|key| !flagged(key))
        };
        // An object that names others of its own collection comes after
        // them, at any depth. A loop ends the walk; the checks below leave
        // what it cannot order out.
        let mut own: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for ch in mine.iter().filter(|_| c.parent_key.is_none()) {
            let named = ch.wanted.map(|v| c.referenced(v)).unwrap_or_default();
            let names = named.into_iter().flat_map(|(r, name)| r.points(name));
            let names: Vec<&str> = names
                .filter(|(to, name)| *to == c.name && *name != ch.name)
                .map(|(_, name)| name)
                .collect();
            if !names.is_empty() {
                own.insert(ch.name, names);
            }
        }
        let mut own_depth: BTreeMap<&str, usize> = BTreeMap::new();
        for _ in 0..own.len() {
            let mut moved = false;
            for (name, named) in &own {
                let below = named.iter().map(|n| own_depth.get(n).copied().unwrap_or(0));
                let depth = 1 + below.max().unwrap_or(0);
                if depth <= own.len() && own_depth.get(name) != Some(&depth) {
                    own_depth.insert(name, depth);
                    moved = true;
                }
            }
            if !moved {
                break;
            }
        }
        // One that takes a member another object gives up comes after it.
        let gains = |ch: &TenantChange| {
            let Some((key, current)) = c.exclusive.zip(ch.current) else {
                return false;
            };
            let had = strings(current.get(key));
            strings(ch.wanted.and_then(|v| v.get(key)))
                .iter()
                .any(|m| !had.contains(m))
        };
        order.sort_by_key(|(depth, ch)| {
            let own = own_depth.get(ch.name).copied().unwrap_or(0);
            let rank = c.ranked.and_then(|key| ch.wanted?.get(key)?.as_u64());
            (*depth, gains(ch), later(ch), own, rank, ch.name)
        });
        mine = order.into_iter().map(|(_, ch)| ch).collect();
        let mut planned_folders: BTreeSet<String> = BTreeSet::new();
        let mut planned_snippets: BTreeSet<String> = BTreeSet::new();
        for change in mine {
            let wanted = change
                .wanted
                .expect("a create or update has the wanted object");
            let label = label(c, change.name);
            let verb = match change.kind {
                Kind::Create => "create",
                _ => "update",
            };
            // The tenant's copy may be locked although the comparison took
            // it out as shipped content, so `current` is empty for it.
            let locked_here = locked.get(c.name).is_some_and(|n| n.contains(change.name));
            if c.is_locked(wanted) || change.current.is_some_and(|v| c.is_locked(v)) || locked_here
            {
                notes.push(format!(
                    "{label}: a predefined or default {}, which scmuggler never {}; not planned",
                    c.noun,
                    match change.kind {
                        Kind::Create => "creates",
                        _ => "changes",
                    }
                ));
                continue;
            }
            if let Some(why) = held_back(c, change.name) {
                notes.push(format!("{label}: {why}; not planned"));
                continue;
            }
            // A folder definition that is its own parent, is part of a loop
            // of parents, or has the config or listed name of a folder the
            // tenant has (`Shared` and `Prisma Access` name one folder),
            // trimmed and in any letter case. A limited pull lists only the
            // folders it read, so the tenant's tree, which comes from the
            // whole folders listing, counts, and so does the root `All`.
            if c.is_folders && change.kind == Kind::Create {
                if change.name.trim() != change.name {
                    notes.push(format!(
                        "{label}: its name begins or ends with whitespace, and whether SCM \
                         keeps it apart from the name without it was never seen; not planned \
                         (rename it in the snapshot's source)"
                    ));
                    continue;
                }
                let parent = c.parent_key.and_then(|k| wanted.get(k)?.as_str());
                let known = tenant_folder_names
                    .iter()
                    .any(|n| n.trim().eq_ignore_ascii_case(change.name.trim()));
                let why = if parent == Some(change.name) {
                    Some("it names itself as its parent")
                } else if looping.contains(change.name) {
                    Some("its parents form a loop")
                } else if known {
                    Some("the tenant has a folder of this name (by its config or its listed name)")
                } else if planned_folders.contains(&change.name.trim().to_ascii_lowercase()) {
                    Some("this plan creates another folder of this name in another letter case")
                } else {
                    None
                };
                if let Some(why) = why {
                    problems.push(format!(
                        "cannot create {label}: {why}; fix the folder definitions of {}",
                        snap.shown()
                    ));
                    continue;
                }
            }
            // A snippet under a name scmuggler treats as locked, or under the
            // name of a locked snippet in another letter case: whether SCM
            // keeps such names apart was never seen.
            let snippets = api.name == scope::SETUP.name && c.name == scope::SETUP_SNIPPETS;
            if snippets && change.kind == Kind::Create {
                if change.name.trim() != change.name {
                    notes.push(format!(
                        "{label}: its name begins or ends with whitespace, and whether SCM \
                         keeps it apart from the name without it was never seen; not planned \
                         (rename it in the snapshot's source)"
                    ));
                    continue;
                }
                let lower = change.name.trim().to_lowercase();
                let pseudo = client::is_locked_snippet_name(change.name);
                let alike = locked
                    .get(c.name)
                    .is_some_and(|n| n.iter().any(|n| n.trim().to_lowercase() == lower));
                let theirs = held.get(c.name).and_then(Option::as_ref).and_then(|n| {
                    n.iter()
                        .find(|n| *n != change.name && n.trim().to_lowercase() == lower)
                });
                if let Some(theirs) = theirs.filter(|_| !pseudo && !alike) {
                    notes.push(format!(
                        "{label}: the tenant has the snippet `{}`, whose name differs only in \
                         letter case or surrounding whitespace, and whether SCM keeps the two \
                         apart was never seen; not planned (rename it in the snapshot's source)",
                        printable(theirs)
                    ));
                    continue;
                }
                if pseudo || alike {
                    notes.push(format!(
                        "{label}: its name is, in some letter case, the name of a predefined or \
                         read-only snippet, which scmuggler never creates or writes into; not \
                         planned (rename it in the snapshot's source)"
                    ));
                    continue;
                }
                if planned_snippets.contains(&lower) {
                    problems.push(format!(
                        "cannot create {label}: this plan creates another snippet of this name in \
                         another letter case; fix the snippet definitions of {}",
                        snap.shown()
                    ));
                    continue;
                }
            }
            // The object of the collection this object belongs to, or is
            // another view of.
            let holds = |collection: &str, name: &str, sets: &BTreeMap<_, BTreeSet<String>>| {
                sets.get(collection).is_some_and(|n| n.contains(name))
            };
            let in_tenant = |collection: &str, name: &str| {
                held.get(collection)
                    .and_then(Option::as_ref)
                    .is_some_and(|n| n.contains(name))
            };
            // Why the object `name` of `collection`, which this one needs
            // the id of, cannot be used by a write of this plan.
            let unusable_holder = |collection: &'static str, name: &str| -> Option<String> {
                let subject = diff::tenant_subject(api.name, Some(collection));
                if !holds(collection, name, &after) {
                    return Some(format!(
                        "the tenant will not have `{}` of {subject} after this plan",
                        printable(name)
                    ));
                }
                let answers = api
                    .collection(collection)
                    .is_some_and(|holder| holder.create_reply != scope::Reply::Ignored);
                match in_tenant(collection, name) {
                    true if !usable_in(api, ids, collection, name) => Some(format!(
                        "the tenant listed no usable id for `{}` of {subject}",
                        printable(name)
                    )),
                    false if !answers => Some(format!(
                        "this plan creates `{}` of {subject}, and the answer to that create \
                         gives no id; run the import again after this plan was applied",
                        printable(name)
                    )),
                    _ => None,
                }
            };
            if let Some(within) = c.within {
                let Some(parent) = c.parent_of(wanted) else {
                    notes.push(format!(
                        "{label}: it has no `{}`, which says what it belongs to; not planned",
                        within.key
                    ));
                    continue;
                };
                if locked[within.parent].contains(parent) {
                    notes.push(format!(
                        "{label}: it belongs to a predefined or default object of {}, whose \
                         content scmuggler never {}; not planned",
                        diff::tenant_subject(api.name, Some(within.parent)),
                        match change.kind {
                            Kind::Create => "adds to",
                            _ => "changes",
                        }
                    ));
                    continue;
                }
                if let Some(why) = unusable_holder(within.parent, parent) {
                    notes.push(format!(
                        "{label}: it belongs to an object the request must name by its id, and \
                         {why}; not planned"
                    ));
                    continue;
                }
            }
            // An object the tenant's view lacks is written by an update of
            // the object it is a view of, which this plan may create.
            let viewed = c.view_of.filter(|_| change.kind == Kind::Create);
            if let Some(viewed) = viewed {
                if let Some(why) = unusable_holder(viewed, change.name) {
                    notes.push(format!(
                        "{label}: it is written with an update of the object of that name, and \
                         {why}; not planned"
                    ));
                    continue;
                }
            }
            let allowed = match change.kind {
                Kind::Create => c.creates || (viewed.is_some() && c.changes),
                _ => c.changes,
            };
            if !allowed {
                notes.push(format!(
                    "{label}: scmuggler never {} {}{}; not planned",
                    match change.kind {
                        Kind::Create => "creates",
                        _ => "changes",
                    },
                    a(c.noun),
                    because(c)
                ));
                continue;
            }
            // An object that uses a secret scmuggler can make anew lists
            // `null` for it, which a write may carry: a new object gets a
            // fresh secret, and an update keeps the tenant's. That holds
            // only when both sides use that secret and no other (seen
            // live for the pre-shared key alone); a profile with a
            // certificate, one that changes its kind, and one with a
            // second secret are objects with a secret like any other.
            let both_use = c.new_secret.is_some_and(|new| {
                new.applies(wanted) && change.current.is_none_or(|current| new.applies(current))
            });
            let creates = change.kind == Kind::Create;
            let blocks = |v: &Value| {
                (match (both_use, creates) {
                    (true, _) => c.secret_blocks(v, creates),
                    // A `null` of a new object is a secret it does not use,
                    // unless the collection is known to list a secret it
                    // holds as `null` (the one with `new_secret`).
                    (false, true) if c.new_secret.is_none() => c.new_object_lacks_secret(v),
                    (false, true) => c.has_secret_but_plain(v),
                    // An update of an object that is read right before it is
                    // sent (`body_etag`) puts back a `null` the API listed.
                    (false, false) if c.new_secret.is_none() && c.body_etag.is_some() => {
                        c.new_object_lacks_secret(v)
                    }
                    (false, false) => c.has_secret_but_plain(v),
                }) || c.holds_never_kept(v)
            };
            // A secret the snapshot holds only as the placeholder comes
            // from the file of missing secrets, by its place. A place
            // without a value is recorded, and the object is left out.
            let place =
                |path: &str| format!("tenant {}/{}/{}/{path}", api.name, c.name, change.name);
            let given = |v: &mut Value, record: bool| -> BTreeSet<String> {
                let mut filled = BTreeSet::new();
                let Some(file) = snap.missing_secrets() else {
                    return filled;
                };
                snapshot::each_secret_mut(v, c.secrets, &[], &mut |path, value| {
                    let unread = value.as_str() == Some(snapshot::SECRET_PLACEHOLDER);
                    if !unread || !c.may_be_given(path) {
                        return None;
                    }
                    let key = place(path);
                    match file.values.get(&key).filter(|text| !text.is_empty()) {
                        Some(text) => {
                            filled.insert(path.to_string());
                            if record {
                                file.filled.lock().unwrap().insert(key, label.clone());
                            }
                            Some(Value::from(snapshot::plain(text)))
                        }
                        None => {
                            if record {
                                file.lacking.lock().unwrap().insert(key, label.clone());
                            }
                            None
                        }
                    }
                });
                filled
            };
            let mut with_given = wanted.clone();
            let from_file = given(&mut with_given, true);
            let wanted_given = &with_given;
            if blocks(wanted_given) {
                notes.push(format!(
                    "{label}: it holds a secret that the snapshot does not have in a form that \
                     can be sent, so a write would be incomplete; not planned (create or change \
                     it by hand)"
                ));
                continue;
            }
            // A new object goes out with `null` where the API listed no
            // secret. The API also lists `null` for a secret it hides, so
            // the plan says that such a field is not carried.
            if !both_use && c.new_secret.is_none() {
                let nulls = std::cell::Cell::new(0usize);
                snapshot::has_secret_value_where(wanted_given, c.secrets, &|at| {
                    nulls.set(nulls.get() + usize::from(matches!(at, Value::Null)));
                    false
                });
                let nulls = nulls.get();
                if nulls > 0 && !creates {
                    notes.push(format!(
                        "{label}: the API lists `null` at {nulls} secret field(s) of it, also \
                         for a secret it does not give out, and the update sends that back; if \
                         it uses one, check it after applying (the update stays planned)"
                    ));
                }
                if nulls > 0 && creates {
                    notes.push(format!(
                        "{label}: the snapshot holds no value at {nulls} secret field(s) of it \
                         (the API lists `null` there, also for a secret it does not give out), \
                         so it is created without them; if the source uses one, set it by hand"
                    ));
                }
            }
            // An update that carries a secret from the file for every
            // secret place the tenant's object holds removes none of them.
            let mut theirs = BTreeSet::new();
            if let Some(current) = change.current {
                let mut probe = current.clone();
                snapshot::each_secret_mut(&mut probe, c.secrets, &[], &mut |path, value| {
                    if value.as_str() == Some(snapshot::SECRET_PLACEHOLDER) {
                        theirs.insert(path.to_string());
                    }
                    None
                });
            }
            let keeps = !from_file.is_empty() && theirs.is_subset(&from_file);
            if change.kind == Kind::Update && !keeps && change.current.is_some_and(blocks) {
                notes.push(format!(
                    "{label}: the tenant's object holds a secret and the snapshot's does not, so \
                     an update would remove it; not planned (change it by hand)"
                ));
                continue;
            }
            if !c.name_ok(change.name) {
                notes.push(unaddressable(&label, c));
                continue;
            }
            if two_of_a_name(live, api, change)? {
                notes.push(by_name_note(&label, c));
                continue;
            }
            // A path at the place of a file's id is the planner's own form
            // for a file the user named, so a snapshot never brings one.
            if c.holds_no_id_at_a_file(wanted) {
                notes.push(format!(
                    "{label}: it holds something that is no id where it names an uploaded \
                     file, which no export writes; not planned (correct the snapshot)"
                ));
                continue;
            }
            if !same_tenant && c.holds_ids(&c.without_assets(wanted)) {
                notes.push(format!(
                    "{label}: it names other objects by their ids in the tenant {} was exported \
                     from (tsg {}), which mean nothing in tsg {}; not planned (create or change \
                     it by hand)",
                    snap.shown(),
                    printable(&snap.manifest().tsg_id),
                    printable(&live.manifest().tsg_id)
                ));
                continue;
            }
            // A converted snapshot defines what it converted, which says
            // nothing about the rest of a definition the tenant already has
            // (the labels and snippets of a folder, for example).
            if change.kind == Kind::Update && snap.manifest().converted_from.is_some() {
                // A converted folder must sit below the parent the
                // conversion gives it, converted or not. Below another
                // parent it is another folder of the tenant that only has
                // the device group's name (`Mobile Users`, a branch folder
                // someone made): its objects would not see what the
                // converted folders above define, and the device group's
                // rules would land in a folder that serves something else.
                let parent = |v: Option<&Value>| {
                    v.and_then(|v| v.get("parent"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                };
                let (want, have) = (parent(change.wanted), parent(change.current));
                if c.is_folders && want.is_some() && want != have {
                    problems.push(format!(
                        "{label}: the tenant has this folder below `{}`, and {} puts it below \
                         `{}`, so it is another folder that only has this name; nothing is \
                         planned (give the device group another folder name with \
                         --map-device-group, or move the folder in SCM)",
                        printable(have.as_deref().unwrap_or_default()),
                        snap.shown(),
                        printable(want.as_deref().unwrap_or_default())
                    ));
                    continue;
                }
                notes.push(format!(
                    "{label}: differs from {}, which was converted from a Panorama config; an \
                     import of a converted snapshot only creates tenant-level objects, so it is \
                     left as it is",
                    snap.shown()
                ));
                continue;
            }
            if change.kind == Kind::Create
                && snap.was_renamed(change.name)
                && c.parent_key.is_some()
            {
                notes.push(format!(
                    "{label}: the tenant has no {} of this name, which --map-folder gave it; \
                     scmuggler does not create the target of a --map-folder; not planned",
                    c.noun
                ));
                continue;
            }
            // The target of a --map-folder is the tenant's own folder. The
            // snapshot's folder of another name says nothing about its
            // description, labels, or snippets.
            if change.kind == Kind::Update && c.is_folders && snap.was_renamed(change.name) {
                notes.push(format!(
                    "{label}: its definition differs from the one of the folder --map-folder \
                     gave this name; scmuggler never changes the definition of the target of a \
                     --map-folder, so it is left as it is"
                ));
                continue;
            }
            let update = change.kind == Kind::Update || viewed.is_some();
            let mut body = c.sent_for(update, &c.sendable_one(wanted.clone()));
            // A view that holds nothing says nothing the new object lacks.
            let nothing = |v: &Value| match v {
                Value::Null => true,
                Value::Array(members) => members.is_empty(),
                _ => false,
            };
            if viewed.is_some() && body.as_object().is_some_and(|f| f.values().all(nothing)) {
                names.insert(change.name.to_string());
                continue;
            }
            // A new object never names a locked one (a predefined snippet
            // is never attached).
            if let (Kind::Create, Some(fields)) = (change.kind, body.as_object_mut()) {
                for (field, to) in c.names {
                    let frozen = &locked[to];
                    let Some(Value::Array(members)) = fields.get_mut(*field) else {
                        continue;
                    };
                    let before = members.len();
                    members.retain(|m| !m.as_str().is_some_and(|n| frozen.contains(n)));
                    if members.len() < before {
                        notes.push(frozen_note(&label, field, to));
                    }
                }
            }
            // The files a new object is made from, which the API never
            // gives back: the user names each one.
            let training = c.upload.and_then(|u| u.training);
            let mut files = json::Map::new();
            if let (Kind::Create, Some(parts_of)) = (change.kind, training) {
                let mut lacks = Vec::new();
                let mut unread = None;
                for part in parts_of(wanted) {
                    let key = place(&format!("{}.{part}", scope::TRAINING));
                    let given = snap.missing_secrets();
                    let path = given.and_then(|g| g.values.get(&key)).cloned();
                    match path.filter(|p| !p.trim().is_empty()) {
                        Some(path) => match client::training_file(path.trim()) {
                            Ok(file) => {
                                let held = [("path", file.path), ("sha256", file.digest)];
                                let held = held.map(|(k, v)| (k.to_string(), Value::from(v)));
                                files.insert(part.to_string(), Value::Object(held.into()));
                            }
                            Err(why) => unread = unread.or(Some(why)),
                        },
                        None => {
                            lacks.push(*part);
                            if let Some(given) = given {
                                given.lacking.lock().unwrap().insert(key, label.clone());
                            }
                        }
                    }
                }
                if !lacks.is_empty() {
                    notes.push(format!(
                        "{label}: it is made from its training files, which the API does not give \
                         back ({}); put the path of each into {} of the snapshot, or name them \
                         when an apply at a terminal asks; not planned",
                        lacks.join(", "),
                        snapshot::MISSING_SECRETS_FILE
                    ));
                    continue;
                }
                if let Some(why) = unread {
                    notes.push(format!("{label}: {why}; not planned"));
                    continue;
                }
            }
            if let Err(why) = c.upload_text(wanted) {
                notes.push(format!("{label}: {why}; not planned"));
                continue;
            }
            // A file the object names by an id of the tenant it came from
            // (a logo, a PAC file): the tenant's own file stays where it
            // has one in that place, and any other is uploaded from the
            // path the user gave.
            let mut kept_files = false;
            let mut kept_theirs = false;
            let mut left_out: Vec<&str> = Vec::new();
            if !same_tenant && !c.assets.is_empty() {
                let theirs: BTreeMap<String, String> = change
                    .current
                    .map(|v| c.assets_of(v))
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(at, _, id)| (at, id))
                    .collect();
                let mut lacks = Vec::new();
                let mut unread = None;
                c.each_asset_mut(&mut body, &mut |at, asset, _| {
                    if let Some(id) = theirs.get(at) {
                        kept_files = true;
                        kept_theirs = true;
                        return Some(Value::from(id.as_str()));
                    }
                    // A file the API has no upload request for is left
                    // out, and the plan says so.
                    if asset.path.is_empty() {
                        kept_files = true;
                        left_out.push(asset.what);
                        return Some(Value::from(NO_FILE));
                    }
                    let key = place(&format!("{}.{at}", scope::UPLOADED));
                    let given = snap.missing_secrets();
                    let path = given.and_then(|g| g.values.get(&key)).cloned();
                    match path.filter(|p| !p.trim().is_empty()) {
                        Some(path) => match client::training_file(path.trim()) {
                            Ok(file) => {
                                let held = [("path", file.path), ("sha256", file.digest)];
                                let held = held.map(|(k, v)| (k.to_string(), Value::from(v)));
                                return Some(Value::Object(held.into()));
                            }
                            Err(why) => unread = unread.take().or(Some(why)),
                        },
                        None => {
                            lacks.push(asset.what);
                            if let Some(given) = given {
                                given.lacking.lock().unwrap().insert(key, label.clone());
                            }
                        }
                    }
                    None
                });
                if !lacks.is_empty() {
                    notes.push(format!(
                        "{label}: it uses {} file(s) that were uploaded to the tenant {} was \
                         exported from, which the API does not give back ({}); put the path of \
                         each into {} of the snapshot, or name them when an apply at a terminal \
                         asks; not planned",
                        lacks.len(),
                        snap.shown(),
                        lacks.join(", "),
                        snapshot::MISSING_SECRETS_FILE
                    ));
                    continue;
                }
                if let Some(why) = unread {
                    notes.push(format!("{label}: {why}; not planned"));
                    continue;
                }
                c.each_asset_mut(&mut body, &mut |_, _, id| {
                    (id.as_str() == Some(NO_FILE)).then_some(Value::Null)
                });
                without_null_files(&mut body, c);
                let said = "where an object of the tenant already has an uploaded file in the \
                            place of one the snapshot names, the tenant's file stays; the API \
                            does not give such files out, so the two were not compared";
                if kept_theirs && !plan.info.iter().any(|line| line == said) {
                    plan.info.push(said.to_string());
                }
            }
            // Where the tenant sends something is hidden like a secret, so
            // the plan names the host.
            for host in hosts_at(c, wanted_given) {
                notes.push(format!(
                    "{label}: this {verb} sends to the host `{}` (its URL can hold a credential \
                     and is not shown); check it before applying (the {verb} stays planned)",
                    printable(&host)
                ));
            }
            if let Err(why) = c.write_body(wanted, &|_, _| Some((String::new(), None))) {
                notes.push(format!(
                    "{label}: a write request cannot carry this object ({why}); not planned"
                ));
                continue;
            }
            // A value only the tenant holds goes away when the request says
            // so, and stays when it says nothing.
            if let (Some(current), Some(fields)) = (change.current, body.as_object_mut()) {
                for key in c.update_nulls {
                    let theirs = current.get(key).is_some_and(|v| !matches!(v, Value::Null));
                    if theirs && !fields.contains_key(*key) {
                        fields.insert(key.to_string(), Value::Null);
                    }
                }
            }
            // A secret the API never gives out and refuses a new object
            // without: the new object gets a fresh one, which an apply
            // writes to a file before it sends anything. An update leaves
            // the tenant's secret as it is.
            if let (Kind::Create, Some(new)) = (change.kind, c.new_secret) {
                if viewed.is_none() && new.applies(&body) {
                    new.set(&mut body, Value::from(fresh_password()));
                }
            }
            if let (false, Some(fields)) = (files.is_empty(), body.as_object_mut()) {
                fields.insert(scope::TRAINING.to_string(), Value::Object(files));
            }
            // The canonical body holds the placeholder where the file gave
            // a secret; the value goes in again.
            if !from_file.is_empty() {
                given(&mut body, false);
            }
            // A name that two of the collections a reference can point
            // into hold does not say which object is meant.
            let twice = c.referenced(wanted).into_iter().find(|(reference, name)| {
                let points = reference.points(name);
                let homes = points.iter().filter(|(to, name)| holds(to, name, &after));
                homes.count() > 1
            });
            if let Some((reference, name)) = twice {
                let all: Vec<String> = reference
                    .targets()
                    .map(|to| diff::tenant_subject(api.name, Some(to)))
                    .collect();
                notes.push(format!(
                    "{label}: names `{}`, and more than one of {} will hold an object of that \
                     name after this plan, so the name does not say which is meant; the {verb} \
                     is not planned",
                    printable(name),
                    all.join(", ")
                ));
                continue;
            }
            let missing = c.referenced(wanted).into_iter().find(|(reference, name)| {
                // The parent of a folder has a check of its own below.
                if reference.to == c.name && c.parent_key.is_some() {
                    return false;
                }
                // `names` holds what the tenant has and what this plan
                // wrote so far of the object's own collection.
                let home =
                    reference
                        .points(name)
                        .into_iter()
                        .find(|(to, name)| match *to == c.name {
                            true => names.contains(*name),
                            false => holds(to, name, &after),
                        });
                match home {
                    // An id no listing had goes back to its own tenant.
                    None => !(same_tenant && scope::looks_listed(name)),
                    Some((to, name)) => in_tenant(to, name) && !usable_in(api, ids, to, name),
                }
            });
            if let Some((reference, name)) = missing {
                notes.push(format!(
                    "{label}: names `{}` of {}, which the tenant will not have with a usable id \
                     after this plan, and the API drops a reference it cannot resolve; the \
                     {verb} is not planned",
                    printable(name),
                    diff::tenant_subject(api.name, Some(reference.to))
                ));
                continue;
            }
            let parent = c
                .parent_key
                .filter(|_| change.kind == Kind::Create)
                .and_then(|key| wanted.get(key))
                .and_then(Value::as_str);
            if let Some(parent) = parent.filter(|p| !names.contains(*p)) {
                notes.push(format!(
                    "{label}: its parent `{}` is not in the tenant and is not created by this \
                     plan; not planned",
                    printable(parent)
                ));
                continue;
            }
            // An update changes only the fields the collection allows, and
            // never adds or removes the name of a locked object.
            let mut before = None;
            let said = notes.len();
            if let (Kind::Update, Some(current)) = (change.kind, change.current) {
                let old = c.sent_for(true, &c.sendable_one(current.clone()));
                // A value the update request marks read-only inside a key
                // it sends: the update would carry the changed value.
                let fixed = c.fixed_differences(
                    &c.sendable_one(wanted.clone()),
                    &c.sendable_one(current.clone()),
                );
                if !fixed.is_empty() {
                    notes.push(format!(
                        "{label}: differs in `{}`, which the update request of {} cannot change; \
                         the update is not planned (delete it and create it again by hand to \
                         change that)",
                        fixed.join("`, `"),
                        a(c.noun)
                    ));
                    continue;
                }
                // A key the update must hold a value for, where the
                // snapshot has none: the API has no request that takes
                // the value away again.
                let unset: Vec<&str> = c
                    .update_needs
                    .iter()
                    .copied()
                    .filter(|key| matches!(wanted.get(key), None | Some(Value::Null)))
                    .collect();
                if !unset.is_empty() {
                    notes.push(format!(
                        "{label}: the snapshot holds no value for `{}`, and the update request \
                         of {} needs one (the API lists nothing there for a setting that was \
                         never made and cannot take a value away); not planned",
                        unset.join("`, `"),
                        a(c.noun)
                    ));
                    continue;
                }
                // A key a create sends and an update does not cannot be
                // changed on an object that exists.
                if let Some(changeable) = c.update_sends {
                    let created = c.sent(&c.sendable_one(wanted.clone()));
                    let existing = c.sent(&c.sendable_one(current.clone()));
                    let keys: BTreeSet<&String> = [&created, &existing]
                        .into_iter()
                        .filter_map(Value::as_object)
                        .flat_map(|fields| fields.keys())
                        .collect();
                    let fixed: Vec<&str> = keys
                        .into_iter()
                        .filter(|key| !changeable.contains(&key.as_str()))
                        .filter(|key| created.get(key.as_str()) != existing.get(key.as_str()))
                        .map(String::as_str)
                        .collect();
                    if !fixed.is_empty() {
                        notes.push(format!(
                            "{label}: differs in `{}`, which the update request of {} does not \
                             take; that part is left as it is",
                            fixed.join("`, `"),
                            a(c.noun)
                        ));
                    }
                }
                if let Some(allowed) = c.updates {
                    let mut new = old.clone();
                    let mut kept: Vec<&str> = Vec::new();
                    let fields = new.as_object_mut().expect("a listed object");
                    for key in allowed {
                        match (wanted.get(key), current.get(key)) {
                            (Some(value), _) => {
                                fields.insert(key.to_string(), value.clone());
                            }
                            (None, Some(Value::Array(_))) => {
                                fields.insert(key.to_string(), Value::Array(Vec::new()));
                            }
                            (None, Some(Value::String(_))) => {
                                fields.insert(key.to_string(), Value::from(""));
                            }
                            (None, _) => {
                                fields.remove(*key);
                            }
                        }
                    }
                    for (field, to) in c.names.iter().filter(|(f, _)| allowed.contains(f)) {
                        let frozen = &locked[to];
                        // A name the tenant does not list, now or after
                        // this plan, is of an object scmuggler knows
                        // nothing about, so it stays as the tenant has it.
                        let known = after.get(to);
                        let unknown = |n: &String| !known.is_some_and(|names| names.contains(n));
                        let now = strings(current.get(field));
                        let want = strings(wanted.get(field));
                        let moved = |name: &String| now.contains(name) != want.contains(name);
                        let differing = || now.iter().chain(&want).filter(|n| moved(n));
                        if differing().any(|n| frozen.contains(n)) {
                            notes.push(frozen_note(&label, field, to));
                        }
                        let mut strangers: Vec<String> = differing()
                            .filter(|n| !frozen.contains(*n) && unknown(n))
                            .map(|n| format!("`{}`", printable(n)))
                            .collect();
                        strangers.sort();
                        strangers.dedup();
                        if !strangers.is_empty() {
                            notes.push(format!(
                                "{label}: its `{field}` differ in {}, which the {to} the tenant \
                                 lists do not hold, so scmuggler neither attaches nor detaches \
                                 it; that part is left as it is",
                                strangers.join(", ")
                            ));
                        }
                        let stays = |n: &String| frozen.contains(n) || unknown(n);
                        let mut list: Vec<String> = now
                            .iter()
                            .filter(|n| stays(n) || want.contains(n))
                            .cloned()
                            .collect();
                        let added = want.iter().filter(|n| !now.contains(n) && !stays(n));
                        list.extend(added.cloned());
                        let had = current.get(field).is_some();
                        match list.is_empty() && !had {
                            true => {
                                fields.remove(*field);
                            }
                            false => {
                                let list = list.iter().map(|n| Value::from(n.as_str())).collect();
                                fields.insert(field.to_string(), Value::Array(list));
                            }
                        }
                    }
                    let sendable = c.sent_for(true, &c.sendable_one(wanted.clone()));
                    for (key, value) in sendable.as_object().into_iter().flatten() {
                        if !allowed.contains(&key.as_str()) && old.get(key) != Some(value) {
                            kept.push(key);
                        }
                    }
                    if !kept.is_empty() {
                        notes.push(format!(
                            "{label}: differs in `{}`, which scmuggler never changes on {} (it \
                             is not moved or renamed); that part is left as it is",
                            kept.join("`, `"),
                            a(c.noun)
                        ));
                    }
                    body = new;
                }
                // A part that was left as it is has its own note.
                if old == body && notes.len() > said {
                    continue;
                }
                let again = pushed
                    .iter()
                    .any(|(of, name, ..)| std::ptr::eq(*of, c) && name == change.name);
                if old == body && !again && kept_files {
                    names.insert(change.name.to_string());
                    continue;
                }
                if old == body && !again {
                    notes.push(format!(
                        "{label}: differs only in fields a write does not send; not planned"
                    ));
                    continue;
                }
                before = Some(old);
            }
            // A name the tenant's object already carries stays, known or
            // not; the check is for what this write would add.
            let carried = |field: &str, name: &str| {
                let now = change.current.and_then(|v| v.get(field));
                strings(now).iter().any(|n| n == name)
            };
            let unknown = c.named(&body).into_iter().find(|(field, to, name)| {
                !after.get(to).is_some_and(|n| n.contains(*name)) && !carried(field, name)
            });
            if let Some((field, to, name)) = unknown {
                notes.push(format!(
                    "{label}: its `{field}` name `{}` of {}, which the tenant will not have \
                     after this plan; the {verb} is not planned",
                    printable(name),
                    diff::tenant_subject(api.name, Some(to))
                ));
                continue;
            }
            let granted = c.granted(&body);
            if !granted.is_empty() {
                let shown: Vec<String> = granted
                    .iter()
                    .map(|g| format!("`{}`", printable(g)))
                    .collect();
                notes.push(format!(
                    "{label}: this {verb} grants {}, which control who can manage access to the \
                     tenant; check it before applying (the {verb} stays planned)",
                    shown.join(", ")
                ));
            }
            if !c.opens.is_empty() {
                notes.push(format!(
                    "{label}: this {verb} changes {}; check it before applying (the {verb} stays \
                     planned)",
                    c.opens
                ));
            }
            if change.kind == Kind::Create && !c.side_effect.is_empty() {
                notes.push(format!(
                    "{label}: this create {} (the create stays planned)",
                    c.side_effect
                ));
            }
            // An object that an object of another collection lists: the
            // update request may not carry that membership.
            if let (Kind::Update, Some(m)) = (change.kind, c.membership) {
                let by = api.collection(m.by);
                let listed = match by {
                    Some(by) => live.tenant_listing(api, by)?.unwrap_or_default(),
                    None => Vec::new(),
                };
                let holders: Vec<String> = listed
                    .iter()
                    .filter(|v| strings(v.get(m.key)).iter().any(|n| n == change.name))
                    .filter_map(|v| by.and_then(|by| by.key_of(v)))
                    .map(|name| format!("`{}`", printable(&name)))
                    .collect();
                if !holders.is_empty() {
                    notes.push(format!(
                        "{label}: {} of {} lists it, and {} (the update stays planned)",
                        holders.join(", "),
                        diff::tenant_subject(api.name, Some(m.by)),
                        m.note
                    ));
                }
            }
            let op = match (before, viewed) {
                (None, None) => {
                    names.insert(change.name.to_string());
                    if c.is_folders {
                        planned_folders.insert(change.name.trim().to_ascii_lowercase());
                    }
                    if snippets {
                        planned_snippets.insert(change.name.trim().to_lowercase());
                    }
                    Op::Create {
                        at: at(c, change, None),
                        body: body.clone(),
                    }
                }
                // The id is the one of the object this is a view of. When
                // the plan creates that object, the answer to its create
                // gives the id, and the operation holds none until then.
                (None, Some(viewed)) => {
                    names.insert(change.name.to_string());
                    let latest = ids.revisions(api.name, viewed, change.name).last();
                    Op::Update {
                        at: at(c, change, None),
                        id: latest.map(|l| l.id.clone()).unwrap_or_default(),
                        before: Value::Object(json::Map::new()),
                        body: body.clone(),
                    }
                }
                (Some(before), _) => {
                    let latest = ids.revisions(api.name, c.name, change.name).last();
                    let Some(id) = latest.map(|l| &l.id).filter(|id| c.usable_id(id)) else {
                        problems.push(format!(
                            "cannot update {label}: the tenant listed no usable id for it"
                        ));
                        continue;
                    };
                    Op::Update {
                        at: at(c, change, None),
                        id: id.clone(),
                        before,
                        body: body.clone(),
                    }
                }
            };
            if !left_out.is_empty() {
                let files = left_out.len();
                left_out.dedup();
                plan.info.push(format!(
                    "{label} is written without {} file(s) the tenant {} was exported from \
                     holds ({}): the API has no upload request for them, so add them in the \
                     product",
                    files,
                    snap.shown(),
                    left_out.join(", ")
                ));
            }
            // What the request holds besides the body the plan prints.
            if matches!(op, Op::Create { .. }) && c.whole_schema {
                plan.info.push(format!(
                    "{label}: the request also carries, as `null`, every other attribute the \
                     tenant lists for an object of this family (a lock flag as `false`), \
                     because the API refuses a create that lacks one; the body above is what \
                     the snapshot holds"
                ));
            }
            let renamed: Vec<String> = c
                .renamed_in(&body)
                .iter()
                .map(|(path, name)| format!("`{path}` as `{name}`"))
                .collect();
            if !renamed.is_empty() {
                plan.info.push(format!(
                    "{label}: the request sends {}, the name the request schema has for it; \
                     the body above shows the name a listing gives it",
                    renamed.join(", ")
                ));
            }
            match (c.after_deletes, c.ranked) {
                (true, _) => plan.late.push(op),
                // Behind the deletes of its own collection, which move the
                // numbers too, and before those of what it names.
                (false, Some(_)) => ranked.entry(c.name).or_default().push(op),
                (false, None) => plan.writes.push(op),
            }
            written.push(change);
        }
        after.insert(c.name, names);
    }

    // Deletes, the last collection first.
    let first_delete = plan.deletes.len();
    let deleting: BTreeSet<(&'static str, &str)> = changes
        .iter()
        .filter(|ch| ch.kind == Kind::Delete)
        .map(|ch| (ch.c.name, ch.name))
        .collect();
    // The objects the snapshot lacks that stay in the tenant all the same,
    // because the tool never deletes them. What belongs to such an object
    // (`within`) stays with it: the snapshot says nothing about the parent,
    // so its lack of the children is no statement about them either.
    let mut staying: BTreeSet<(&'static str, &str)> = changes
        .iter()
        .filter(|ch| ch.kind == Kind::Delete && ch.c.view_of.is_none())
        .filter(|ch| {
            !ch.c.deletes
                || ch
                    .current
                    .is_some_and(|v| ch.c.is_locked(v) || ch.c.stands(v))
                || held_back(ch.c, ch.name).is_some()
                || !ch.c.name_ok(ch.name)
        })
        .map(|ch| (ch.c.name, ch.name))
        .collect();
    for ch in changes.iter().filter(|ch| ch.kind == Kind::Delete) {
        if two_of_a_name(live, api, ch)? {
            staying.insert((ch.c.name, ch.name));
        }
    }
    // What belongs to a staying or locked object, and the view of a staying
    // object, stay too. Parents rank before their children, so one walk in
    // registry order reaches every level.
    for c in api.collections {
        for ch in changes
            .iter()
            .filter(|ch| std::ptr::eq(ch.c, c) && ch.kind == Kind::Delete)
        {
            let by_parent = c.within.is_some_and(|w| {
                ch.current.and_then(|v| c.parent_of(v)).is_some_and(|p| {
                    staying.contains(&(w.parent, p)) || locked[w.parent].contains(p)
                })
            });
            let by_view = c.view_of.is_some_and(|of| staying.contains(&(of, ch.name)));
            if by_parent || by_view {
                staying.insert((c.name, ch.name));
            }
        }
    }
    for c in api.collections.iter().rev() {
        let mut mine: Vec<&TenantChange> = changes
            .iter()
            .filter(|ch| std::ptr::eq(ch.c, c) && ch.kind == Kind::Delete)
            .collect();
        mine.sort_by_key(|ch| ch.name);
        let deletes_before = plan.deletes.len();
        let mut left_with: BTreeMap<&str, usize> = BTreeMap::new();
        for change in mine {
            let label = label(c, change.name);
            if let Some(why) = held_back(c, change.name) {
                notes.push(format!(
                    "{label}: in the tenant and not in {}; {why}, so it is left alone",
                    snap.shown()
                ));
                continue;
            }
            // A view goes with the object it is a view of, which has a
            // change of its own.
            if c.view_of.is_some() {
                continue;
            }
            // What goes with the object it is told by needs no line.
            let goes_along = c.names.iter().any(|(field, to)| {
                let parent = change.current.and_then(|v| v.get(field)?.as_str());
                (c.key_also.contains(field) || c.name_key == *field)
                    && parent.is_some_and(|p| {
                        deleting.contains(&(*to, p)) && !staying.contains(&(*to, p))
                    })
            });
            if !c.deletes && goes_along {
                continue;
            }
            if !c.deletes {
                notes.push(format!(
                    "{label}: in the tenant and not in {}; scmuggler never deletes {}{}, so it \
                     is left alone",
                    snap.shown(),
                    a(c.noun),
                    because(c)
                ));
                continue;
            }
            if change
                .current
                .is_some_and(|v| c.is_locked(v) || c.stands(v))
            {
                notes.push(format!(
                    "{label}: in the tenant and not in {}; a predefined or default {}, which \
                     scmuggler never deletes, so it is left alone",
                    snap.shown(),
                    c.noun
                ));
                continue;
            }
            if !c.name_ok(change.name) {
                notes.push(unaddressable(&label, c));
                continue;
            }
            if two_of_a_name(live, api, change)? {
                notes.push(by_name_note(&label, c));
                continue;
            }
            if let Some(within) = c.within {
                let parent = change.current.and_then(|v| c.parent_of(v));
                if let Some(p) = parent.filter(|p| staying.contains(&(within.parent, *p))) {
                    *left_with.entry(p).or_default() += 1;
                    continue;
                }
                if parent.is_some_and(|p| locked[within.parent].contains(p)) {
                    notes.push(format!(
                        "{label}: in the tenant and not in {}; it belongs to a predefined or \
                         default object of {}, whose content scmuggler never changes, so it is \
                         left alone",
                        snap.shown(),
                        diff::tenant_subject(api.name, Some(within.parent))
                    ));
                    continue;
                }
                if !parent.is_some_and(|p| usable_in(api, ids, within.parent, p)) {
                    problems.push(format!(
                        "cannot delete {label}: the tenant listed no usable id for the object \
                         of {} it belongs to",
                        diff::tenant_subject(api.name, Some(within.parent))
                    ));
                    continue;
                }
            }
            let own_ids: Vec<&str> = ids
                .revisions(api.name, c.name, change.name)
                .iter()
                .map(|l| l.id.as_str())
                .filter(|id| !id.is_empty())
                .collect();
            // Objects the plan writes or leaves as they are that name this one.
            let mut named_by: Vec<String> = Vec::new();
            // Stored revisions of remaining objects that name it.
            let mut revisions_naming: Vec<String> = Vec::new();
            let mut unread: Vec<&'static str> = Vec::new();
            for referrer in api.collections {
                let by_name = referrer.names.iter().any(|(_, to)| *to == c.name);
                let by_id = referrer.id_links.iter().any(|l| l.to.contains(&c.name));
                if !referrer.refs.iter().any(|r| r.names(c.name)) && !by_name && !by_id {
                    continue;
                }
                // The API takes a deleted object out of an order that is
                // written after the deletes.
                if referrer.after_deletes {
                    continue;
                }
                let links_it = |v: &Value| {
                    referrer
                        .linked_ids(v)
                        .iter()
                        .any(|(to, id)| to.contains(&c.name) && own_ids.contains(&id.as_str()))
                };
                let Some(items) = live.tenant_listing(api, referrer)? else {
                    unread.push(referrer.name);
                    continue;
                };
                let names_it = |v: &Value| {
                    let by_ref = referrer
                        .referenced(v)
                        .iter()
                        .any(|(r, n)| r.points(n).contains(&(c.name, change.name)));
                    let by_name = referrer
                        .named(v)
                        .iter()
                        .any(|(_, to, n)| *to == c.name && *n == change.name);
                    by_ref || by_name
                };
                for item in &items {
                    let Some(name) = referrer.key_of(item) else {
                        continue;
                    };
                    let name = name.as_str();
                    let key = (referrer.name, name);
                    // What cannot be deleted by itself goes with the object
                    // it is told by (a value of a tag, a rule instance).
                    let part_of = !referrer.deletes
                        && referrer.names.iter().any(|(field, to)| {
                            *to == c.name
                                && (referrer.key_also.contains(field)
                                    || referrer.name_key == *field)
                                && item.get(field).and_then(Value::as_str) == Some(change.name)
                        });
                    if part_of {
                        continue;
                    }
                    if deleting.contains(&key) && !staying.contains(&key) {
                        continue;
                    }
                    // A write that names an object the plan deletes is never
                    // planned, so a written referrer no longer names it.
                    // The same goes for a write of another view of it.
                    let rewritten = written.iter().any(|w| {
                        let view = [w.c.reuse, w.c.view_of].contains(&Some(referrer.name));
                        (std::ptr::eq(w.c, referrer) || view) && w.name == name
                    });
                    if !rewritten && names_it(item) {
                        named_by.push(label_of(api, referrer, name));
                        continue;
                    }
                    // An id survives a rewrite when the new body holds it.
                    let rewrite = written
                        .iter()
                        .find(|w| std::ptr::eq(w.c, referrer) && w.name == name)
                        .and_then(|w| w.wanted);
                    if rewrite.map_or(links_it(item), links_it) {
                        named_by.push(format!("{} (by id)", label_of(api, referrer, name)));
                        continue;
                    }
                    for stored in ids.revisions(api.name, referrer.name, name) {
                        if stored
                            .names
                            .iter()
                            .any(|(to, n)| *to == c.name && n == change.name)
                        {
                            revisions_naming.push(match stored.revision {
                                Some(r) => {
                                    format!("revision {r} of {}", label_of(api, referrer, name))
                                }
                                None => label_of(api, referrer, name),
                            });
                        }
                    }
                }
            }
            let shown = |found: &[String]| {
                let mut names: Vec<String> = found.iter().take(REFERRERS_SHOWN).cloned().collect();
                if found.len() > REFERRERS_SHOWN {
                    names.push(format!("{} more", found.len() - REFERRERS_SHOWN));
                }
                names.join(", ")
            };
            if !named_by.is_empty() {
                problems.push(format!(
                    "cannot delete {label}: still named by {}, which the plan leaves in place; \
                     remove the reference in the snapshot's source or keep the object",
                    shown(&named_by)
                ));
                continue;
            }
            if !revisions_naming.is_empty() {
                notes.push(format!(
                    "{label}: still named by {}; the API keeps every revision of an object and \
                     refuses this delete while one of them names it, so it is not planned",
                    shown(&revisions_naming)
                ));
                staying.insert((c.name, change.name));
                continue;
            }
            for referrer in unread {
                notes.push(format!(
                    "{}: {} did not list it, so references from it to {label} were not checked",
                    diff::tenant_subject(api.name, Some(referrer)),
                    live.shown()
                ));
            }
            if !usable(c, change.name) {
                problems.push(format!(
                    "cannot delete {label}: the tenant listed no usable id for it"
                ));
                continue;
            }
            let stored = ids.revisions(api.name, c.name, change.name);
            // Without revisions, two entries are copies of one object (a
            // subnet listed once per segment), and one delete removes it.
            let stored = match c.every_revision_listed {
                true => stored,
                false => &stored[stored.len().saturating_sub(1)..],
            };
            for stored in stored {
                let revision = match c.every_revision_listed {
                    true => stored.revision,
                    false => None,
                };
                plan.deletes.push(Op::Delete {
                    at: at(c, change, revision),
                    id: stored.id.clone(),
                });
            }
            if !c.side_effect.is_empty() {
                notes.push(format!(
                    "{label}: this delete {} (the delete stays planned)",
                    c.side_effect
                ));
            }
        }
        let subject = diff::tenant_subject(api.name, Some(c.name));
        if let Some(within) = c.within {
            for (parent, count) in &left_with {
                notes.push(format!(
                    "{subject}: {count} object(s) of {} are in the tenant and not in {}; that \
                     object is not in the snapshot either and scmuggler never deletes it, so what \
                     belongs to it is left alone",
                    printable(&label_of(
                        api,
                        api.collection(within.parent).unwrap_or(c),
                        parent
                    )),
                    snap.shown()
                ));
            }
        }
        let deleted = plan.deletes.len() - deletes_before;
        plan.deletes
            .extend(ranked.remove(c.name).unwrap_or_default());
        if deleted > 1 && !c.many_deletes.is_empty() {
            notes.push(format!(
                "{subject}: {deleted} deletes are planned, and {} (the deletes stay planned)",
                c.many_deletes
            ));
        }
        let created = plan.writes.iter().any(|op| {
            let here = at_of(op);
            let api_here = here.tenant.as_ref().is_some_and(|t| t.api == api.name);
            matches!(op, Op::Create { .. }) && api_here && here.collection == c.name
        });
        if created && deleted > 0 && !c.no_rename.is_empty() {
            notes.push(format!(
                "{subject}: this plan creates and deletes objects, and {} (both stay planned)",
                c.no_rename
            ));
        }
    }

    // A view whose lists keep the objects they name from being deleted
    // (`blocks_deletes`). An update of such a view is among the writes, so
    // it is sent before the deletes. A view that goes with its object has
    // no update: when the plan deletes objects its lists name, one update
    // takes those names out, right before the deletes of this API.
    let planned: BTreeSet<(&'static str, String)> = plan.deletes[first_delete..]
        .iter()
        .filter(|op| matches!(op, Op::Delete { .. }))
        .map(at_of)
        .map(|at| (at.collection, at.name.clone()))
        .collect();
    let mut releases: Vec<Op> = Vec::new();
    for change in changes.iter().filter(|ch| ch.kind == Kind::Delete) {
        let c = change.c;
        let (true, Some(_), Some(current)) = (c.blocks_deletes, c.view_of, change.current) else {
            continue;
        };
        let old = c.sent_for(true, &c.sendable_one(current.clone()));
        let gone = |r: &'static scope::IdRef, name: &str| {
            r.targets()
                .any(|t| planned.contains(&(t, name.to_string())))
        };
        let Some(body) = c.without_listed(&old, &gone) else {
            continue;
        };
        let label = label(c, change.name);
        let latest = ids.revisions(api.name, c.name, change.name).last();
        let Some(id) = latest.map(|l| &l.id).filter(|id| c.usable_id(id)) else {
            problems.push(format!(
                "cannot update {label}: the tenant listed no usable id for it, and its lists \
                 name objects this plan deletes"
            ));
            continue;
        };
        plan.info.push(format!(
            "{label}: it is updated before the deletes although it goes with its {}: the API \
             refuses the delete of an object that this list names (seen live), so the names \
             of the objects this plan deletes are taken out of it first",
            c.view_of.unwrap_or_default()
        ));
        releases.push(Op::Update {
            at: at(c, change, None),
            id: id.clone(),
            before: old,
            body,
        });
    }
    plan.deletes.splice(first_delete..first_delete, releases);
    Ok(())
}

/// True when the tenant listed the object with ids that can be sent.
fn usable_in(api: &TenantApi, ids: &IdMap, collection: &str, name: &str) -> bool {
    let (home, collection) = scope::home_of(api.name, collection);
    let Some(api) = scope::api(home) else {
        return false;
    };
    let Some(c) = api.collection(collection) else {
        return false;
    };
    let listed = ids.revisions(api.name, collection, name);
    // Where a listing holds one entry per object, two ids under one name
    // are two objects (two entries of the browser's catalog), and a
    // reference by that name cannot say which one is meant.
    let ids_of: BTreeSet<&str> = listed.iter().map(|l| l.id.as_str()).collect();
    if !c.every_revision_listed && ids_of.len() > 1 {
        return false;
    }
    listed.last().is_some_and(|l| c.usable_id(&l.id))
}

/// The objects of a collection that is written by number (`ranked`) which
/// both sides hold alike and which the changes above them move: collection,
/// name, and the object of each side.
type Pushed = (&'static TenantCollection, String, Value, Value);

fn pushed_down(
    api: &'static TenantApi,
    report: &diff::Report,
    live: &Snapshot,
    snap: &Snapshot,
) -> Result<Vec<Pushed>> {
    let mut pushed = Vec::new();
    for c in api.collections {
        let Some(key) = c.ranked else { continue };
        let rank = |v: &Value| v.get(key).and_then(Value::as_u64);
        let mut first: Option<u64> = None;
        let mut changed: BTreeSet<&str> = BTreeSet::new();
        for item in &report.items {
            let (place, name, sides) = match item {
                Item::Added {
                    place, key, value, ..
                }
                | Item::Deleted {
                    place, key, value, ..
                } => (place, &key.object.name, [Some(value), None]),
                Item::Modified {
                    place,
                    key,
                    before,
                    after,
                } => (place, &key.object.name, [Some(before), Some(after)]),
                _ => continue,
            };
            let here = place.scope == diff::Scope::Tenant && place.folder == api.name;
            if !here || place.collection != c.name {
                continue;
            }
            changed.extend(name.as_deref());
            let ranks: Vec<Option<u64>> = sides.iter().map(|v| v.and_then(rank)).collect();
            if ranks[0] != ranks[1] {
                first = ranks.into_iter().flatten().chain(first).min();
            }
        }
        let Some(first) = first else { continue };
        let theirs = live.tenant_listing(api, c)?.unwrap_or_default();
        for ours in snap.tenant_listing(api, c)?.unwrap_or_default() {
            let Some(name) = c.key_of(&ours) else {
                continue;
            };
            if changed.contains(name.as_str()) || rank(&ours).is_none_or(|n| n < first) {
                continue;
            }
            let held = theirs.iter().find(|v| c.key_of(v).as_ref() == Some(&name));
            if let Some(held) = held {
                pushed.push((c, name, ours, held.clone()));
            }
        }
    }
    Ok(pushed)
}

/// Whether a request for this change would name one of several objects of
/// one name, or put such a name into its body, where it says nothing about
/// which of them is meant (`TenantCollection::number_copies`).
fn two_of_a_name(live: &Snapshot, api: &TenantApi, change: &TenantChange) -> Result<bool> {
    let c = change.c;
    let sides = [change.wanted, change.current];
    let mut sides = sides.into_iter().flatten();
    let numbered = |v: &Value| v.get(scope::COPY).is_some();
    let to_copy = |v: &Value| {
        c.id_names.iter().any(|n| {
            let name = v.get(n.into).and_then(Value::as_str);
            name.is_some_and(|name| scope::without_copy(name) != name)
        })
    };
    if change.wanted.is_some_and(to_copy) {
        return Ok(true);
    }
    if !c.addressed_by_name() {
        return Ok(false);
    }
    if sides.any(numbered) {
        return Ok(true);
    }
    let listed = live.tenant_listing(api, c)?.unwrap_or_default();
    Ok(listed.iter().any(|v| {
        let key = c.key_of(v);
        numbered(v) && key.is_some_and(|key| scope::without_copy(&key) == change.name)
    }))
}
