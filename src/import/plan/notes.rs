//! Notes of a pass that follow from the planned operations as a whole.

use super::*;

/// Adds the notes about tenant data that was not read and may name an
/// object the plan deletes. Nothing is added for a plan without a delete.
pub(super) fn unread_for_deletes(
    live: &Snapshot,
    tree: &Tree,
    pending: &[Pending],
    notes: &mut Vec<String>,
) {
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
}

/// Adds the notes about rules the tenant listed without content, which can
/// name an object the plan deletes without the delete check seeing it.
pub(super) fn stub_rules(
    live: &Snapshot,
    pending: &[Pending],
    after: &BTreeMap<Place, Listing>,
    cx: &Containers,
    notes: &mut Vec<String>,
) -> Result<()> {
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
                .filter(|p| cx.can_name(folder, &p.key.folder))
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
    Ok(())
}

/// Adds the notes about changes the item loop only saw: a copy that differs
/// while its home listing does not, the differences of a snippet that is
/// not written, and the changes to objects without a name.
pub(super) fn copies_and_counts(seen: Seen, snap: &Snapshot, st: &mut PassState) {
    let Seen {
        at_home,
        away,
        snippet_away,
        snippet_changes,
        nameless,
    } = seen;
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
}
