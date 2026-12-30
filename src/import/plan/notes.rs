//! Notes of a pass that follow from the planned operations as a whole.

use super::containers::Containers;
use super::items::{is_stub, Unplanned};
use super::pass::PassState;
use super::state::{Kind, Listing, Pending};
use super::Inherited;
use crate::client;
use crate::diff::{self, Item, Snapshot, Which};
use crate::error::Result;
use crate::folders::Tree;
use crate::import::{at_of, collection_named, home_of, Place, PlaceRef, Quiet};
use crate::json::Value;
use crate::snapshot::ObjectKey;
use crate::text::printable;
use std::collections::{BTreeMap, BTreeSet};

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
        unread_bound_folders(live, tree, &unchecked, notes);
        refused_folders(live, &unchecked, notes);
        unlisted_collections(live, &unchecked, notes);
        unlisted_snippets(live, &unchecked, notes);
        unread_folders_of_snippets(live, pending, notes);
        snippets_outside_the_filter(live, &unchecked, notes);
        unread_predefined_snippets(live, notes);
    }
}

/// An object of a collection that is stored under one folder (an auto VPN
/// cluster under `All`) can name an object of a folder below it. A tenant
/// side that was read for some folders only does not hold such a folder,
/// so those references were not looked at.
fn unread_bound_folders(live: &Snapshot, tree: &Tree, unchecked: &str, notes: &mut Vec<String>) {
    let mut unread: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for c in client::all_collections().filter(|c| !c.refs.is_empty()) {
        for folder in c.list.bound_to {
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
}

/// The folders the tenant refused every request for.
fn refused_folders(live: &Snapshot, unchecked: &str, notes: &mut Vec<String>) {
    for folder in &live.manifest().skipped_folders {
        notes.push(format!(
            "{}: {} refused every request for this folder, {unchecked}",
            printable(folder),
            live.shown()
        ));
    }
}

/// The collections the tenant did not list for a folder it has.
fn unlisted_collections(live: &Snapshot, unchecked: &str, notes: &mut Vec<String>) {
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
}

/// The snippets the tenant refused to list.
fn unlisted_snippets(live: &Snapshot, unchecked: &str, notes: &mut Vec<String>) {
    for snippet in live.manifest().snippets.iter().flat_map(|s| &s.skipped) {
        notes.push(format!(
            "snippet {}: {} did not list it, {unchecked}",
            printable(snippet),
            live.shown()
        ));
    }
}

/// A folder that has a snippet attached lists the snippet's objects, so an
/// object of it, or of a folder below it, can name one the plan deletes in
/// that snippet. The import pull reads such a folder; this is the second
/// line for a side that lacks one.
fn unread_folders_of_snippets(live: &Snapshot, pending: &[Pending], notes: &mut Vec<String>) {
    let mut gone_in: BTreeMap<&str, usize> = BTreeMap::new();
    for p in pending.iter().filter(|p| p.kind == Kind::Delete) {
        if let Some(snippet) = at_of(&p.op).container().snippet() {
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
                    printable(folder.as_str()),
                    live.shown(),
                    printable(snippet)
                ));
            }
        }
    }
}

/// A tenant side that was read for some snippets alone holds no other
/// snippet, and an object of one that a folder has attached next to them
/// can name an object to delete.
fn snippets_outside_the_filter(live: &Snapshot, unchecked: &str, notes: &mut Vec<String>) {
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
}

/// A tenant side that left out what SCM ships with did not read the
/// predefined snippets, so their rules were not looked at. Their other
/// objects are in the folder listings and were checked.
fn unread_predefined_snippets(live: &Snapshot, notes: &mut Vec<String>) {
    let data = live.manifest().snippets.as_ref();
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
        .filter(|p| {
            p.kind == Kind::Delete && !collection_named(at_of(&p.op).collection).1.is_ordered()
        })
        .collect();
    if !nameable.is_empty() {
        let mut stubs: BTreeMap<PlaceRef, BTreeSet<&ObjectKey>> = BTreeMap::new();
        let folders = after
            .iter()
            .filter(|(p, _)| !p.container.as_ref().is_snippet());
        for (place, listing) in folders {
            let (listed_in, collection) = (place.container.as_str(), &place.collection);
            let c = collection_named(collection).1;
            let stub = |v: &Value| is_stub(c, v) && !live.manifest().is_marker(v, listed_in);
            for (key, _) in listing.iter().filter(|(_, v)| stub(v)) {
                stubs
                    .entry(PlaceRef::new(home_of(key), collection))
                    .or_default()
                    .insert(key);
            }
        }
        for (place, rules) in &stubs {
            let (folder, collection) = (place.container, place.collection);
            let in_reach = nameable
                .iter()
                .filter(|p| cx.can_name(folder, home_of(&p.key)))
                .count();
            if in_reach > 0 {
                let key = collection_named(collection).1.shape.content_key;
                notes.push(format!(
                    "{}/{collection}: {} listed {} rule(s) of this folder without content (no \
                     `{}`), so references from them to the {in_reach} object(s) to delete \
                     that they can name were not checked",
                    printable(folder.as_str()),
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
                        c.shape.content_key.unwrap_or_default(),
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
pub(super) fn copies_and_counts(unplanned: Unplanned, snap: &Snapshot, st: &mut PassState) {
    let Unplanned {
        at_home,
        away,
        snippet_away,
        snippet_changes,
        nameless,
    } = unplanned;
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
        st.note_once(text);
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
            home_of(&key).shown(),
            snap.shown()
        );
        st.note_once(text);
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
    for (place, count) in &nameless {
        let (folder, collection) = (&place.container, place.collection);
        st.notes.push(format!(
            "{}/{collection}: {count} change(s) to objects without a name, which cannot be \
             addressed; not planned",
            folder.as_ref().shown()
        ));
    }
}

/// A folder with more unavailable collections than this gets one note for
/// all of them when the plan deletes something.
pub(super) const MANY_UNAVAILABLE: usize = 3;

/// True when `why` says that the snapshot of an import (side B) does not
/// hold the data, so nothing of the snapshot was left out of the plan. Any
/// other reason (the tenant did not list something, a folder was skipped or
/// renamed, rule order was not recorded) may leave part of the snapshot
/// unwritten and stays a note the short plan shows.
pub(in crate::import) fn snapshot_lacks(why: &diff::Why) -> bool {
    use diff::Why;
    match why {
        Why::OnlyInOther(..) => true,
        // A file that may be lost (`NoFile`) is no data the snapshot is known
        // not to hold, so its note is shown.
        Why::Collection(diff::NoData::Refused | diff::NoData::NotExported, side) => {
            *side == Which::B
        }
        Why::FolderNotSelected(side)
        | Why::FolderInNoSnippetExport(side)
        | Why::FolderBeforeDiscovery(side)
        | Why::SnippetsNotExported(side)
        | Why::SnippetsNotConverted(side)
        | Why::SnippetsNotSelected(side)
        | Why::SnippetNotHeld(side)
        | Why::SnippetNotSelected(side)
        | Why::SnippetCollectionNotExported(side)
        | Why::SnippetCollectionsNotExported(side, ..)
        | Why::TenantNotExported(side)
        | Why::TenantApiNotExported(side) => *side == Which::B,
        // Shown: a new export brings these objects over.
        Why::TenantOlderForm(_) => false,
        _ => false,
    }
}

/// The kind of a note about something that was not compared for `why`,
/// when the short plan does not list it among the other notes: data the
/// snapshot does not hold is counted, and data the tenant does not have or
/// did not list has a heading of its own.
pub(in crate::import) fn not_compared_kind(why: &diff::Why) -> Option<Quiet> {
    use diff::Why;
    if snapshot_lacks(why) {
        return Some(Quiet::NotCompared);
    }
    match why {
        Why::FolderSkipped(Which::A)
        | Why::SnippetSkipped(Which::A)
        | Why::Collection(diff::NoData::Refused, Which::A) => Some(Quiet::TenantLacks),
        _ => None,
    }
}

/// The names of the provided objects of one place and kind, and the
/// collections that provide them.
pub(super) type ProvidedNames<'a> = (Vec<String>, BTreeSet<&'a str>);

/// What the provided objects of one note have in common. The notes of a
/// place come in the order of the variants.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ProvidedKind {
    /// Objects with the same content.
    Same,
    /// Objects with other content in the same collection.
    Other,
    /// Objects whose name the other collection of a pair holds.
    Partner,
    /// As `Same`, from a predefined or read-only snippet.
    SameLocked,
    /// As `Other`, from a predefined or read-only snippet.
    OtherLocked,
    /// Rules a snippet holds with the same content.
    SnippetRules,
    /// As `SnippetRules`, of a predefined or read-only snippet.
    SnippetRulesLocked,
    /// Rules a folder above holds with the same content.
    RulesAbove,
    /// Rules of a folder above that are marked as locked, which only a
    /// snippet is. No comparison was seen to report one; it gets the text
    /// of `Partner`, as it always did.
    RulesAboveLocked,
}

impl ProvidedKind {
    /// The kind of the objects of a collection that is no rulebase.
    fn of_objects(same: bool, same_collection: bool, locked: bool) -> ProvidedKind {
        match (same, same_collection, locked) {
            (true, _, false) => ProvidedKind::Same,
            (true, _, true) => ProvidedKind::SameLocked,
            (false, true, true) => ProvidedKind::OtherLocked,
            (false, true, false) => ProvidedKind::Other,
            (false, false, _) => ProvidedKind::Partner,
        }
    }

    /// The kind of rules with the same content: a rule is evaluated where
    /// the snippet's marker is and nothing names it, so its notes speak of
    /// the policy and not of an override. A rule of a folder above is no
    /// rule of a snippet.
    fn of_same_rules(above: bool, locked: bool) -> ProvidedKind {
        match (above, locked) {
            (true, false) => ProvidedKind::RulesAbove,
            (true, true) => ProvidedKind::RulesAboveLocked,
            (false, false) => ProvidedKind::SnippetRules,
            (false, true) => ProvidedKind::SnippetRulesLocked,
        }
    }

    /// True for the kinds the short plan only counts.
    fn quiet(self) -> bool {
        matches!(
            self,
            ProvidedKind::Same | ProvidedKind::SnippetRules | ProvidedKind::RulesAbove
        )
    }
}

/// The fields of an `Item::Provided` that its notes read.
struct ProvidedItem<'r> {
    place: &'r diff::Place,
    key: &'r diff::Key,
    value: &'r Value,
    by: &'r Value,
    same: bool,
    locked: bool,
    also: &'r [Value],
}

/// One note per folder, collection, and kind for the objects of a
/// converted snapshot that the tenant already lists in their folder,
/// defined in a folder above or in a snippet (`Item::Provided`), with the
/// count and the first names. The copies a lower folder lists get none.
pub(in crate::import) fn provided_notes(
    report: &diff::Report,
    shown: &str,
    inherited: Inherited,
) -> Vec<(String, bool)> {
    // (folder, collection, kind) to names.
    let mut found: BTreeMap<(&str, &str, ProvidedKind), ProvidedNames> = BTreeMap::new();
    let mut settings = Vec::new();
    for item in &report.items {
        let Item::Provided {
            place,
            key,
            value,
            by_collection,
            same,
            locked,
            by,
            also,
            names_other,
            ..
        } = item
        else {
            continue;
        };
        if key.object.folder != place.folder || key.object.snippet.is_some() {
            continue;
        }
        let provided = ProvidedItem {
            place,
            key,
            value,
            by,
            same: *same,
            locked: *locked,
            also,
        };
        // Nothing names a settings object, so its note stands alone: it
        // says where the tenant's object comes from and, for other
        // content, shows what stays in effect.
        let single = client::collection_named(place.collection)
            .is_some_and(|(_, c)| c.shape.identity == client::Identity::Single);
        if single {
            settings.push(provided_settings_note(&provided));
            continue;
        }
        let rule = client::collection_named(place.collection).is_some_and(|(_, c)| c.is_ordered());
        // Nothing names a rule, so one with other content gets a note of
        // its own that says where the tenant's rule is and shows it.
        if let (true, Some(objects)) = (rule, names_other) {
            let note = rule_on_tenant_objects_note(report, &provided, objects);
            settings.push((note, false));
            continue;
        }
        if rule && !*same {
            settings.push((rule_of_other_content_note(&provided), false));
            continue;
        }
        // A rule that is left here has the same content.
        let kind = match rule {
            true => ProvidedKind::of_same_rules(by["snippet"] == Value::Null, *locked),
            false => ProvidedKind::of_objects(*same, *by_collection == place.collection, *locked),
        };
        let entry = found
            .entry((place.folder.as_str(), place.collection, kind))
            .or_default();
        entry.0.push(key.object.name.clone().unwrap_or_default());
        entry.1.insert(by_collection);
    }
    let mut notes = settings;
    for ((folder, collection, kind), (names, partners)) in found {
        let n = names.len();
        let mut shown_names: Vec<String> = names
            .iter()
            .take(3)
            .map(|n| format!("`{}`", printable(n)))
            .collect();
        if n > 3 {
            shown_names.push(format!("and {} more", n - 3));
        }
        let names = shown_names.join(", ");
        let subject = format!(
            "{}/{collection}: {n} object(s) ({names})",
            printable(folder)
        );
        let text = match kind {
            ProvidedKind::SnippetRules => snippet_rules_note(&subject, false),
            ProvidedKind::SnippetRulesLocked => snippet_rules_note(&subject, true),
            ProvidedKind::RulesAbove => rules_above_note(&subject),
            ProvidedKind::Same => same_objects_note(&subject, false),
            ProvidedKind::SameLocked => same_objects_note(&subject, true),
            ProvidedKind::Other => other_objects_note(&subject, false, inherited),
            ProvidedKind::OtherLocked => other_objects_note(&subject, true, inherited),
            ProvidedKind::Partner | ProvidedKind::RulesAboveLocked => {
                partner_names_note(&subject, partners, shown)
            }
        };
        notes.push((text, kind.quiet()));
    }
    notes
}

/// The note of a provided settings object, and whether the short plan only
/// counts it: where the tenant's object comes from and, for other content,
/// what stays in effect.
fn provided_settings_note(item: &ProvidedItem) -> (String, bool) {
    let ProvidedItem {
        place,
        same,
        locked,
        value,
        by,
        also,
        ..
    } = item;
    let subject = format!("{}/{}", printable(&place.folder), place.collection);
    let from = diff::provided_by(by, *locked);
    let more = match also.len() {
        0 => String::new(),
        n => format!(" (the folder lists {n} more from above)"),
    };
    let text = match same {
        true => format!(
            "{subject}: the tenant already gives this folder a settings object with \
             the same content, from {from}{more}; not created, so the folder keeps \
             inheriting it"
        ),
        false => format!(
            "{subject}: the tenant gives this folder a settings object with other \
             content, from {from}{more}; the converted one is not created, so the \
             tenant's stays in effect (--override-inherited creates the converted one \
             in this folder). The converted settings (-) against the tenant's (+):\n{}",
            diff::provided_diff(place.collection, value, by).trim_end()
        ),
    };
    (text, *same && !*locked)
}

/// The note of a rule the tenant holds with the same text that names
/// objects the tenant holds otherwise, with how each such object differs.
fn rule_on_tenant_objects_note(
    report: &diff::Report,
    item: &ProvidedItem,
    objects: &[diff::OtherObject],
) -> String {
    let ProvidedItem {
        place,
        key,
        locked,
        by,
        ..
    } = item;
    let text = format!(
        "{}/{}: the rule `{}`, which {} already holds with the same content, {}; the \
         tenant's rule uses the tenant's objects, as --use-inherited asks, and the \
         converted rule is not created",
        printable(&place.folder),
        place.collection,
        printable(key.object.name.as_deref().unwrap_or_default()),
        diff::provided_by(by, *locked),
        diff::names_other_text(objects)
    );
    // The rule is no write, so no note of a write shows how the
    // tenant's object differs: this one does.
    let mut text = text;
    for o in objects.iter().filter(|o| !o.partner()) {
        let found = report.items.iter().find_map(|i| match i {
            Item::Provided {
                place: at,
                key,
                value,
                by,
                locked,
                ..
            } if at.folder == place.folder
                && at.collection == o.collection
                && key.object.name.as_deref() == Some(o.name.as_str()) =>
            {
                Some((value, by, *locked))
            }
            _ => None,
        });
        if let Some((value, by, locked)) = found {
            text.push_str(&format!(
                ". The converted `{}` (-) against the tenant's (+), from {}:\n{}",
                printable(&o.name),
                diff::provided_by(by, locked),
                diff::provided_diff(o.collection, value, by).trim_end()
            ));
        }
    }
    text
}

/// The note of a rule a snippet or a folder above holds with other content.
fn rule_of_other_content_note(item: &ProvidedItem) -> String {
    let ProvidedItem {
        place,
        key,
        locked,
        value,
        by,
        ..
    } = item;
    let from = diff::provided_by(by, *locked);
    format!(
        "{}/{}: the rule `{}`, which {from} holds with other content; the tenant \
         evaluates that rule above this folder's own rules, and the converted rule is \
         not created, so its policy is not in the tenant (--override-inherited creates \
         it in this folder, below that rule, which still matches first; whether the API \
         takes a rule of a name that a snippet or a folder above holds was not tried). \
         The converted rule (-) against the tenant's (+):\n{}",
        printable(&place.folder),
        place.collection,
        printable(key.object.name.as_deref().unwrap_or_default()),
        diff::provided_diff(place.collection, value, by).trim_end()
    )
}

/// The note for the rules of a place that a folder above already holds
/// with the same content.
fn rules_above_note(subject: &str) -> String {
    format!(
        "{subject} that a folder above already holds with the same content, above this \
         folder's own rules and in the same order, so the tenant already evaluates them \
         there; not created"
    )
}

/// The note for the rules of a place that a snippet already holds with the
/// same content; `locked` for a predefined or read-only snippet.
fn snippet_rules_note(subject: &str, locked: bool) -> String {
    format!(
        "{subject} that a snippet attached to this folder or a folder above already holds \
         with the same content, above this folder's own rules and in the same order, so \
         the tenant already evaluates them there; not created{}",
        match locked {
            true =>
                ", and that snippet is predefined or read-only, so its rules can change \
                       with content updates",
            false => "",
        }
    )
}

/// The note for the objects of a place that the tenant already has with
/// the same content; `locked` when they come from a predefined or
/// read-only snippet.
fn same_objects_note(subject: &str, locked: bool) -> String {
    match locked {
        false => format!(
            "{subject} that the tenant already has in this folder, defined in a folder \
             above or in a snippet, with the same content; not created"
        ),
        true => format!(
            "{subject} that the tenant already has in this folder from a predefined or \
             read-only snippet with the same content; not created, and that content can \
             change with content updates"
        ),
    }
}

/// The note for the objects of a place that the tenant has with other
/// content; `locked` when they come from a predefined or read-only snippet.
fn other_objects_note(subject: &str, locked: bool, inherited: Inherited) -> String {
    match (locked, inherited == Inherited::Use) {
        (false, true) => format!(
            "{subject} that the tenant has in this folder from a folder above or a snippet \
             with other content; not created, and what names them uses the tenant's object \
             (--use-inherited)"
        ),
        (false, false) => format!(
            "{subject} that the tenant has in this folder from a folder above or a snippet \
             with other content; creating them here would override those, so they are not \
             created (--override-inherited creates them, --use-inherited plans what names \
             them with the tenant's object), and what names them is held back"
        ),
        (true, true) => format!(
            "{subject} that the tenant has in this folder from a predefined or read-only \
             snippet with other content; not created, and what names them uses the tenant's \
             object (--use-inherited), whose content can change with content updates"
        ),
        (true, false) => format!(
            "{subject} that the tenant has in this folder from a predefined or read-only \
             snippet with other content, which can change with content updates; creating \
             them here would override those, so they are not created (--override-inherited \
             creates them, --use-inherited plans what names them with the tenant's object), \
             and what names them is held back"
        ),
    }
}

/// The note for the objects of a place whose name the tenant lists there
/// in the other collection of a pair that shares names.
fn partner_names_note(subject: &str, partners: BTreeSet<&str>, shown: &str) -> String {
    let partners: Vec<&str> = partners.into_iter().collect();
    format!(
        "{subject} whose name the tenant lists in this folder in {} from a folder \
         above or a snippet; the API refuses a name that the other collection holds \
         in the same folder, and across folders this was not tried, so {shown} \
         gets no create for them, and what names them is held back",
        partners.join(", ")
    )
}

#[cfg(test)]
mod revkeys {
    use super::ProvidedKind;

    /// The number each kind had before it had a name.
    fn number(kind: ProvidedKind) -> u8 {
        match kind {
            ProvidedKind::Same => 0,
            ProvidedKind::Other => 1,
            ProvidedKind::Partner => 2,
            ProvidedKind::SameLocked => 3,
            ProvidedKind::OtherLocked => 4,
            ProvidedKind::SnippetRules => 10,
            ProvidedKind::SnippetRulesLocked => 13,
            ProvidedKind::RulesAbove => 20,
            ProvidedKind::RulesAboveLocked => 23,
        }
    }

    const ALL: [ProvidedKind; 9] = [
        ProvidedKind::Same,
        ProvidedKind::Other,
        ProvidedKind::Partner,
        ProvidedKind::SameLocked,
        ProvidedKind::OtherLocked,
        ProvidedKind::SnippetRules,
        ProvidedKind::SnippetRulesLocked,
        ProvidedKind::RulesAbove,
        ProvidedKind::RulesAboveLocked,
    ];

    #[test]
    fn revkeys_the_kinds_sort_as_their_numbers_did() {
        for a in ALL {
            for b in ALL {
                assert_eq!(a.cmp(&b), number(a).cmp(&number(b)));
                assert_eq!(a.partial_cmp(&b), number(a).partial_cmp(&number(b)));
                assert_eq!(a == b, number(a) == number(b));
            }
        }
    }

    #[test]
    fn revkeys_the_kind_of_objects_and_rules_is_the_number_the_arithmetic_gave() {
        for same in [false, true] {
            for same_collection in [false, true] {
                for locked in [false, true] {
                    let old = match (same, same_collection, locked) {
                        (true, _, false) => 0,
                        (true, _, true) => 3,
                        (false, true, true) => 4,
                        (false, true, false) => 1,
                        (false, false, _) => 2,
                    };
                    let kind = ProvidedKind::of_objects(same, same_collection, locked);
                    assert_eq!(number(kind), old);
                    // A rule reaches the kinds only with the same content.
                    if same {
                        for above in [false, true] {
                            let old_rule = match above {
                                true => old + 20,
                                false => old + 10,
                            };
                            let kind = ProvidedKind::of_same_rules(above, locked);
                            assert_eq!(number(kind), old_rule);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn revkeys_the_quiet_kinds_are_the_numbers_0_10_and_20() {
        for kind in ALL {
            let old = matches!(number(kind), 0 | 10 | 20);
            assert_eq!(kind.quiet(), old);
        }
    }
}
