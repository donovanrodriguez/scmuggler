//! Import: plan the changes that make a target tenant match a snapshot.
//!
//! The plan is computed from `diff::compare(live target, snapshot)`: an
//! object only the snapshot holds is created, a changed one is updated, one
//! only the tenant holds is deleted, and rules are moved until each rulebase
//! is in the snapshot's order. Without `--apply` the plan is printed and
//! nothing is written to the tenant. With `--apply` the same plan is printed
//! first, then confirmed (`--yes`, or an answer typed at a terminal), and
//! then sent one operation at a time in plan order. The first operation
//! that fails ends the run, and a report says what was applied, what
//! failed, and what was never sent. scmuggler never pushes config.
//!
//! Rules the planner keeps:
//! - Data a side does not have (a `?` line of `diff`) never becomes an
//!   operation.
//! - An object is planned only in the folder or snippet that defines it.
//!   The copies a descendant folder inherits, the copies a folder lists of a
//!   snippet's objects, and objects without a name are not planned there.
//! - The objects and rules of a snippet are written when the snippet is not
//!   predefined or read-only and the tenant's snippet definitions were read.
//!   The marker a rulebase holds for an attached snippet is never written
//!   or moved; a rule can be moved to right below one.
//! - A folder or snippet the tenant lacks is created first, a folder after
//!   its parent, and the objects in it follow. A folder or a snippet is
//!   never deleted, moved, or renamed, and a predefined snippet or a
//!   default folder is never changed.
//! - Creates and updates come first, each after the creates it refers to,
//!   then the moves, then the deletes, each before the deletes it refers
//!   to.
//! - A delete that would leave a remaining object with a reference to
//!   nothing makes the whole plan fail.

use crate::client::{
    self, Address, ClientError, Collection, Container, FolderIn, MoveTo, Reference, ScmClient,
    WriteOutcome, Writes,
};
use crate::diff::{self, Item, Snapshot, Which};
use crate::error::{bail, Context, Result};
use crate::export::{self, Purpose};
use crate::folders::Tree;
use crate::json::{self, Value};
use crate::linediff;
use crate::scope::{self, Effect, TenantApi, TenantCollection};
use crate::snapshot::{self, IdLookup, IdMap, Manifest, ObjectKey};
use crate::text::printable;
use crate::yaml;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};
use std::path::Path;

/// Unchanged lines printed around each change of an update.
const CONTEXT_LINES: usize = 2;

/// Fields a snapshot keeps that the API's request schema does not have (see
/// "Strip keys" in CLAUDE.md). They are left out of a write body.
use diff::NOT_WRITTEN;

/// The folder or snippet a write names. For a folder it is the name in
/// the planned body, which is the folder's listed name for a collection
/// that knows it by that name, and otherwise the target folder.
fn sent_to<'a>(at: &'a Target, body: &'a Value) -> Container<'a> {
    match snippet_of(&at.folder) {
        Some(snippet) => Container::Snippet(snippet),
        None => Container::Folder(
            body.get("folder")
                .and_then(Value::as_str)
                .unwrap_or(&at.folder),
        ),
    }
}

/// What `Target::folder` and the planner's listings hold for a snippet in
/// place of a folder name: this prefix and the snippet's name. No folder
/// name starts with a NUL character (`plan_in` refuses one that does), so
/// a snippet never takes the place of a folder.
const SNIPPET_KEY: &str = "\u{0}snippet\u{0}";

/// The key of the snippet `name` among the planner's containers.
pub fn snippet_key(name: &str) -> String {
    format!("{SNIPPET_KEY}{name}")
}

/// The snippet a container key stands for, or `None` for a folder name.
pub fn snippet_of(container: &str) -> Option<&str> {
    container.strip_prefix(SNIPPET_KEY)
}

fn container_of(key: &str) -> Container<'_> {
    match snippet_of(key) {
        Some(snippet) => Container::Snippet(snippet),
        None => Container::Folder(key),
    }
}

/// A container as a plan prints it: the folder's name, or `snippet <name>`.
fn shown_container(key: &str) -> String {
    match snippet_of(key) {
        Some(snippet) => format!("snippet {}", printable(snippet)),
        None => printable(key),
    }
}

/// The key an object has in every listing the planner holds. A folder
/// lists the objects of an attached snippet with the folder's name and a
/// `snippet` field; here such a copy gets the key of the snippet's own
/// object, so a planned change to that object reaches every listing that
/// shows it.
fn home_key(mut key: ObjectKey) -> ObjectKey {
    if let Some(snippet) = key.snippet.take() {
        key.folder = snippet_key(&snippet);
    }
    key
}

/// The key the `IdMap` has for an object of the planner's listings.
fn id_key(key: &ObjectKey) -> ObjectKey {
    match snippet_of(&key.folder) {
        Some(snippet) => ObjectKey {
            name: key.name.clone(),
            folder: String::new(),
            snippet: Some(snippet.to_string()),
        },
        None => key.clone(),
    }
}

/// A folder with more unavailable collections than this gets one note for
/// all of them when the plan deletes something.
const MANY_UNAVAILABLE: usize = 3;

/// The start of the label of a referrer scoped to a device.
const DEVICE_REFERRER: &str = "an object scoped to a device";

/// The remedy of a refused detach that keeps the attachment.
const DETACH_KEEP: &str = "keep the snippet attached";

/// Referrers named in one refusal before the rest are counted.
const REFERRERS_SHOWN: usize = 5;

/// `tag` names tags in every collection that has such an array of strings.
static TAG: Reference = Reference {
    field: "tag",
    to: &["tags"],
    peer: false,
    deferrable: false,
    unchecked: false,
    words: &[],
};

/// A string value that starts with `$` is the name of a variable (seen
/// live: an address with `fqdn: $name` is accepted when the variable
/// exists, refused as an invalid reference when it does not, and the delete
/// of a variable in use is refused). Any field of any object can hold one.
static VARIABLE: Reference = Reference {
    field: "a value that starts with `$`",
    to: &["variables"],
    peer: false,
    deferrable: false,
    unchecked: false,
    words: &[],
};

/// The collection whose objects `VARIABLE` names.
const VARIABLES: &str = "variables";

/// Every string in `value` that can be the name of a variable. The top
/// level `name`, `folder`, and `snippet` of an object say what and where
/// it is and are left out.
fn variables_in<'v>(value: &'v Value, top: bool, found: &mut Vec<&'v str>) {
    match value {
        Value::String(s) if s.len() > 1 && s.starts_with('$') => found.push(s),
        Value::Array(members) => {
            for member in members {
                variables_in(member, false, found);
            }
        }
        Value::Object(fields) => {
            let own = |key: &str| top && matches!(key, "name" | "folder" | "snippet");
            for (_, child) in fields.iter().filter(|(key, _)| !own(key)) {
                variables_in(child, false, found);
            }
        }
        _ => {}
    }
}

/// The strings at `path` in `value`: the keys from the object down, joined
/// with `.`, where an array on the way adds no part. The value there is a
/// string or an array of strings; anything else gives nothing.
fn strings_at<'v>(value: &'v Value, path: &str, found: &mut Vec<&'v str>) {
    let (key, rest) = match path.split_once('.') {
        Some((key, rest)) => (key, Some(rest)),
        None => (path, None),
    };
    match value {
        Value::Array(members) => {
            for member in members {
                strings_at(member, path, found);
            }
        }
        Value::Object(_) => match (value.get(key), rest) {
            (Some(Value::String(s)), None) => found.push(s),
            (Some(Value::Array(members)), None) => {
                found.extend(members.iter().filter_map(Value::as_str));
            }
            (Some(child), Some(rest)) => strings_at(child, rest, found),
            _ => {}
        },
        _ => {}
    }
}

/// The names `value`, an object of `collection`, refers to, each with the
/// reference that holds it: the collection's own `refs` and `tag`.
pub(crate) fn references<'v>(
    collection: &str,
    value: &'v Value,
) -> Vec<(&'static Reference, &'v str)> {
    let own: &'static [Reference] = match client::collection_named(collection) {
        Some((_, c)) => c.refs,
        None => &[],
    };
    let mut found = Vec::new();
    for reference in own.iter().chain([&TAG]) {
        let mut names = Vec::new();
        strings_at(value, reference.field, &mut names);
        found.extend(names.into_iter().map(|name| (reference, name)));
    }
    // What a variable's own value names is not known, so it is not followed.
    if collection != VARIABLES {
        let mut names = Vec::new();
        variables_in(value, true, &mut names);
        names.sort_unstable();
        names.dedup();
        found.extend(names.into_iter().map(|name| (&VARIABLE, name)));
    }
    found
}

/// An object of the target tenant that an operation acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub collection: &'static str,
    /// Empty for a tenant-level object, which is in no folder.
    pub folder: String,
    pub name: String,
    /// Set for an object of a tenant-level API.
    pub tenant: Option<TenantAt>,
}

/// Where a tenant-level object is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantAt {
    pub api: &'static str,
    /// For the delete of one stored revision of an object whose API keeps
    /// every revision: the revision this operation deletes.
    pub revision: Option<u64>,
    /// For an object that belongs to an object of another collection
    /// (`TenantCollection::within`): the name of that object, whose id the
    /// request path holds.
    pub within: Option<String>,
}

/// Where a moved rule goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Anchor {
    Top,
    /// Right below this rule of the same folder and rulebase. `id` is
    /// `None` when the plan creates that rule, so the id is known only
    /// after the create.
    After {
        name: String,
        id: Option<String>,
    },
}

/// One write the plan holds. The ids are the target tenant's.
#[derive(Debug, Clone, PartialEq)]
pub enum Op {
    Create {
        at: Target,
        body: Value,
    },
    Update {
        at: Target,
        id: String,
        before: Value,
        body: Value,
    },
    /// `id` is `None` when the plan creates the rule.
    Move {
        at: Target,
        id: Option<String>,
        to: Anchor,
    },
    Delete {
        at: Target,
        id: String,
    },
    /// The update that completes an object this plan created without some
    /// entries, because those entries name objects that did not exist yet
    /// (`Reference::deferrable`). Its id comes from the create answer.
    Complete {
        at: Target,
        /// The reference paths and the names whose entries the create
        /// left out.
        left_out: Vec<LeftOut>,
        /// The body the create sent.
        before: Value,
        body: Value,
    },
}

/// A reference path and the names whose entries a write leaves out there.
pub type LeftOut = (&'static str, Vec<String>);

/// `left_out` as a plan line says it.
fn shown_left_out(left_out: &[LeftOut]) -> String {
    let parts: Vec<String> = left_out
        .iter()
        .map(|(field, names)| {
            let names: Vec<String> = names.iter().map(|n| printable(n)).collect();
            format!("{field} entries that name {}", names.join(", "))
        })
        .collect();
    parts.join(" and ")
}

/// Takes out of `value` the entries at `path` that name one of `names`.
/// An entry is the innermost array member on the path (the static route
/// that holds a next hop), a member of the array of names the path ends in,
/// or, on a path without an array, the field itself. A key whose array
/// loses its last member is removed with it.
fn without_entries(value: &mut Value, path: &str, names: &BTreeSet<&str>) {
    // True when `value` is, or is inside, the entry to take out and no
    // array on the way has taken it out yet.
    fn walk(value: &mut Value, path: &str, names: &BTreeSet<&str>) -> bool {
        let (key, rest) = match path.split_once('.') {
            Some((key, rest)) => (key, Some(rest)),
            None => (path, None),
        };
        let Some(fields) = value.as_object_mut() else {
            return false;
        };
        let emptied = match (fields.get_mut(key), rest) {
            (Some(Value::String(s)), None) => return names.contains(s.as_str()),
            (Some(Value::Array(members)), rest) => {
                let before = members.len();
                match rest {
                    None => members.retain(|m| !m.as_str().is_some_and(|s| names.contains(s))),
                    Some(rest) => members.retain_mut(|m| !walk(m, rest, names)),
                }
                before > 0 && members.is_empty()
            }
            (Some(child), Some(rest)) => return walk(child, rest, names),
            _ => return false,
        };
        if emptied {
            fields.remove(key);
        }
        false
    }
    if walk(value, path, names) {
        let mut at = value;
        let mut parts = path.split('.').peekable();
        while let Some(part) = parts.next() {
            if parts.peek().is_none() {
                if let Some(fields) = at.as_object_mut() {
                    fields.remove(part);
                }
                return;
            }
            match at.get_mut(part) {
                Some(next) => at = next,
                None => return,
            }
        }
    }
}

/// `deps` ordered as `in_dependency_order` does, after breaking every loop
/// that can be broken. `why` gives for a dependency the references that
/// cause it, each with the name it holds, and `holder` the index of the
/// object that holds those references (the one a reduced write is for). A
/// dependency can go when `reducible(holder)` and every reference behind it
/// is deferrable; `fixed` are dependencies that never go. A loop is broken
/// at the first dependency on it that can go: the references behind it are
/// recorded for the holder in the third value, and every dependency that
/// rests on recorded references alone goes with it. The fourth value lists,
/// per holder, the indexes it no longer waits for.
#[allow(clippy::type_complexity)]
fn order_breaking_loops(
    deps: &mut [BTreeSet<usize>],
    why: &BTreeMap<(usize, usize), Vec<(&'static Reference, String)>>,
    fixed: &BTreeSet<(usize, usize)>,
    holder: impl Fn((usize, usize)) -> usize,
    reducible: impl Fn(usize) -> bool,
) -> (
    Vec<usize>,
    Vec<Vec<usize>>,
    BTreeMap<usize, BTreeSet<(&'static str, String)>>,
    BTreeMap<usize, BTreeSet<usize>>,
) {
    let mut left_out: BTreeMap<usize, BTreeSet<(&'static str, String)>> = BTreeMap::new();
    let mut freed: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let can_go = |edge: (usize, usize)| {
        !fixed.contains(&edge)
            && reducible(holder(edge))
            && why
                .get(&edge)
                .is_some_and(|refs| !refs.is_empty() && refs.iter().all(|(r, _)| r.deferrable))
    };
    loop {
        let (order, loops) = in_dependency_order(deps);
        let broken = loops.iter().find_map(|members| {
            (0..members.len())
                .map(|k| (members[k], members[(k + 1) % members.len()]))
                .find(|&edge| can_go(edge))
        });
        let Some(edge) = broken else {
            return (order, loops, left_out, freed);
        };
        let at = holder(edge);
        let gone = left_out.entry(at).or_default();
        gone.extend(why[&edge].iter().map(|(r, name)| (r.field, name.clone())));
        for (&(waits, waited), refs) in why {
            let other = (waits, waited);
            let rests_on_gone = holder(other) == at
                && !fixed.contains(&other)
                && refs
                    .iter()
                    .all(|(r, name)| gone.contains(&(r.field, name.clone())));
            if rests_on_gone && deps[waits].remove(&waited) {
                let named = if waits == at { waited } else { waits };
                freed.entry(at).or_default().insert(named);
            }
        }
    }
}

/// The operations in the order to send them, and what was left out.
#[derive(Debug)]
pub struct Plan {
    /// Display name and `tsg_id` of the snapshot and of the target.
    pub source: (String, String),
    pub target: (String, String),
    pub ops: Vec<Op>,
    /// One line for each thing that was not planned, without the `? `.
    pub notes: Vec<String>,
    pub warnings: Vec<String>,
    /// The id and revision the tenant listed for the current revision of
    /// each tenant-level object. A write that names such an object carries
    /// both, and `execute` replaces an entry with the answer of a create or
    /// update.
    pub tenant_ids: TenantIds,
    /// Lines about what a planned request holds besides the body the plan
    /// prints. Each is printed as a `note:` line; none leaves anything out.
    pub info: Vec<String>,
    /// The notes that ask nothing of the reader, by their text, with what
    /// they are about. The short plan counts them and does not list them.
    pub quiet: BTreeMap<String, Quiet>,
}

/// Why a note of a plan needs no action (`Plan::quiet`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Quiet {
    /// Data the snapshot does not hold, which the comparison left out.
    NotCompared,
    /// Objects the tenant already has with the same content.
    AlreadyThere,
}

/// True when `why` says that the snapshot of an import (side B) does not
/// hold the data, so nothing of the snapshot was left out of the plan. Any
/// other reason (the tenant did not list something, a folder was skipped or
/// renamed, rule order was not recorded) may leave part of the snapshot
/// unwritten and stays a note the short plan shows.
fn snapshot_lacks(why: &diff::Why) -> bool {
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

/// Id and revision of tenant-level objects by API, collection, and name.
pub type TenantIds = BTreeMap<(&'static str, &'static str, String), scope::Known>;

/// The value as a write sends it: in today's canonical form, also when the
/// snapshot was written before an export stripped or sorted a field, and
/// without the fields the request schema does not have.
fn body(c: &Collection, value: &Value) -> Option<Value> {
    // `canonicalize` leaves out an object of the predefined catalog in a
    // collection that drops such objects, which no write may carry.
    let mut body = snapshot::canonicalize_keeping(vec![value.clone()], c, true).pop()?;
    if let Some(fields) = body.as_object_mut() {
        for key in NOT_WRITTEN {
            fields.remove(*key);
        }
    }
    c.drop_refused_empties(&mut body);
    c.keep_sent(&mut body);
    Some(body)
}

/// `body`, or the object as it is for a comparison when no write can carry
/// it.
fn comparable(c: &Collection, value: &Value) -> Value {
    body(c, value).unwrap_or_else(|| value.clone())
}

/// The names of the provided objects of one place and kind, and the
/// collections that provide them.
type ProvidedNames<'a> = (Vec<String>, BTreeSet<&'a str>);

/// One note per folder, collection, and kind for the objects of a
/// converted snapshot that the tenant already lists in their folder,
/// defined in a folder above or in a snippet (`Item::Provided`), with the
/// count and the first names. The copies a lower folder lists get none.
fn provided_notes(report: &diff::Report, shown: &str, inherited: Inherited) -> Vec<(String, bool)> {
    // (folder, collection, kind) to names; kind 0 is the same content, 1
    // other content, and 2 a name the other collection of a pair holds.
    let mut found: BTreeMap<(&str, &str, u8), ProvidedNames> = BTreeMap::new();
    let mut settings = Vec::new();
    for item in &report.items {
        let Item::Provided {
            place,
            key,
            by_collection,
            same,
            locked,
            value,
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
        // Nothing names a settings object, so its note stands alone: it
        // says where the tenant's object comes from and, for other
        // content, shows what stays in effect.
        let single = client::collection_named(place.collection)
            .is_some_and(|(_, c)| c.identity == client::Identity::Single);
        if single {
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
            settings.push((text, *same && !*locked));
            continue;
        }
        let kind = match (*same, *by_collection == place.collection, *locked) {
            (true, _, false) => 0,
            (true, _, true) => 3,
            (false, true, true) => 4,
            (false, true, false) => 1,
            (false, false, _) => 2,
        };
        // A rule is evaluated where the snippet's marker is and nothing
        // names it, so its notes speak of the policy and not of an
        // override (10 and up).
        let rule = client::collection_named(place.collection).is_some_and(|(_, c)| c.ordered);
        // Nothing names a rule, so one with other content gets a note of
        // its own that says where the tenant's rule is and shows it.
        if let (true, Some(objects)) = (rule, names_other) {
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
            settings.push((text, false));
            continue;
        }
        if rule && !*same {
            let from = diff::provided_by(by, *locked);
            let text = format!(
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
            );
            settings.push((text, false));
            continue;
        }
        // A rule of a folder above (20 and up) is no rule of a snippet.
        let kind = match (rule, by["snippet"] == Value::Null) {
            (true, true) => kind + 20,
            (true, false) => kind + 10,
            (false, _) => kind,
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
            10 | 13 => format!(
                "{subject} that a snippet attached to this folder or a folder above already holds \
                 with the same content, above this folder's own rules and in the same order, so \
                 the tenant already evaluates them there; not created{}",
                match kind {
                    13 =>
                        ", and that snippet is predefined or read-only, so its rules can change \
                           with content updates",
                    _ => "",
                }
            ),
            20 => format!(
                "{subject} that a folder above already holds with the same content, above this \
                 folder's own rules and in the same order, so the tenant already evaluates them \
                 there; not created"
            ),
            0 => format!(
                "{subject} that the tenant already has in this folder, defined in a folder \
                 above or in a snippet, with the same content; not created"
            ),
            1 if inherited == Inherited::Use => format!(
                "{subject} that the tenant has in this folder from a folder above or a snippet \
                 with other content; not created, and what names them uses the tenant's object \
                 (--use-inherited)"
            ),
            1 => format!(
                "{subject} that the tenant has in this folder from a folder above or a snippet \
                 with other content; creating them here would override those, so they are not \
                 created (--override-inherited creates them, --use-inherited plans what names \
                 them with the tenant's object), and what names them is held back"
            ),
            3 => format!(
                "{subject} that the tenant already has in this folder from a predefined or \
                 read-only snippet with the same content; not created, and that content can \
                 change with content updates"
            ),
            4 if inherited == Inherited::Use => format!(
                "{subject} that the tenant has in this folder from a predefined or read-only \
                 snippet with other content; not created, and what names them uses the tenant's \
                 object (--use-inherited), whose content can change with content updates"
            ),
            4 => format!(
                "{subject} that the tenant has in this folder from a predefined or read-only \
                 snippet with other content, which can change with content updates; creating \
                 them here would override those, so they are not created (--override-inherited \
                 creates them, --use-inherited plans what names them with the tenant's object), \
                 and what names them is held back"
            ),
            _ => {
                let partners: Vec<&str> = partners.into_iter().collect();
                format!(
                    "{subject} whose name the tenant lists in this folder in {} from a folder \
                     above or a snippet; the API refuses a name that the other collection holds \
                     in the same folder, and across folders this was not tried, so {shown} \
                     gets no create for them, and what names them is held back",
                    partners.join(", ")
                )
            }
        };
        notes.push((text, kind == 0 || kind == 10 || kind == 20));
    }
    notes
}

/// For a rule collection, the rulebase it holds and the name of the
/// collection that holds the other one.
fn rulebases(c: &Collection) -> Option<(&'static str, &'static str)> {
    Some((c.rulebase()?.as_str(), c.other_rulebase()?.name))
}

/// A rule held without its content: it lacks the key every rule of its
/// rulebase carries (`Collection::content_key`, `action` for security
/// rules; three rulebases name no such key). Writing one would replace the
/// rule with an empty one. A snapshot from before item 9.5 holds snippet
/// markers this way, and a web security rule has no `action` either.
fn is_stub(c: &Collection, value: &Value) -> bool {
    c.content_key.is_some_and(|key| value.get(key).is_none())
}

fn collection_named(name: &str) -> (usize, &'static Collection) {
    client::collection_named(name).expect("a diff names only collections of the registry")
}

type Place = (String, &'static str);
type Listing = Vec<(ObjectKey, Value)>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Create,
    Update,
    Delete,
}

/// An operation before the plan is put in order.
struct Pending {
    /// Collection index, folder index, and name: the order when no
    /// reference says otherwise.
    /// Collection rank, folder index, place in the snapshot's rulebase (for
    /// a create in a rulebase without a move request, else 0), and name.
    rank: (usize, usize, usize, String),
    kind: Kind,
    key: ObjectKey,
    op: Op,
    /// For a create or update the snapshot's object, for a delete the
    /// tenant's. Its references decide the order.
    value: Value,
    /// For a delete in a collection with a deferrable reference: the
    /// tenant's object as an update would send it, when an update can
    /// carry it. A loop of deletes is broken by sending it without the
    /// entries that form the loop.
    sent: Option<Value>,
    /// For a create whose value another object of the tenant holds
    /// (`Collection::unique_in_line`) while this plan deletes that object:
    /// the folder and name of that object, whose delete is sent right
    /// before this create, and the note for the case that it cannot be.
    after_delete: Option<(String, String, String)>,
}

fn at_of(op: &Op) -> &Target {
    match op {
        Op::Create { at, .. }
        | Op::Update { at, .. }
        | Op::Move { at, .. }
        | Op::Delete { at, .. }
        | Op::Complete { at, .. } => at,
    }
}

fn target_label(at: &Target) -> String {
    if let Some(tenant) = &at.tenant {
        let subject = diff::tenant_subject(tenant.api, Some(at.collection));
        let name = shortened(&at.name);
        return match tenant.revision {
            Some(revision) => format!("{subject}/{} (revision {revision})", printable(&name)),
            None => format!("{subject}/{}", printable(&name)),
        };
    }
    format!(
        "{}/{}/{}",
        shown_container(&at.folder),
        at.collection,
        printable(&at.name)
    )
}

/// Where a move to the top goes, as a plan line says it.
fn top_of(at: &Target) -> &'static str {
    match snippet_of(&at.folder) {
        Some(_) => "to the top of the snippet's rules",
        None => "to the top of the folder's rules",
    }
}

/// Indexes `0..deps.len()` in an order that puts every index after the ones
/// in its `deps`, taking the lowest index that is ready each time. When the
/// dependencies form a loop, one index on the loop goes next, and the loop
/// is returned in the second list with that index first: the first index
/// met twice when following the lowest unfinished dependency from the
/// lowest index left, and after it the indexes the walk went through until
/// it came back, each one a dependency of the one before. An index that
/// only waits for a loop is therefore never part of what is reported.
fn in_dependency_order(deps: &[BTreeSet<usize>]) -> (Vec<usize>, Vec<Vec<usize>>) {
    let mut waiting: Vec<usize> = deps.iter().map(BTreeSet::len).collect();
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); deps.len()];
    for (i, needed) in deps.iter().enumerate() {
        for &d in needed {
            dependents[d].push(i);
        }
    }
    let mut ready: BTreeSet<usize> = (0..deps.len()).filter(|&i| waiting[i] == 0).collect();
    let mut done = vec![false; deps.len()];
    let mut order = Vec::with_capacity(deps.len());
    let mut forced = Vec::new();
    let mut lowest = 0;
    while order.len() < deps.len() {
        let next = ready.pop_first().unwrap_or_else(|| {
            while done[lowest] {
                lowest += 1;
            }
            let mut walked: Vec<usize> = Vec::new();
            let mut at = lowest;
            while !walked.contains(&at) {
                walked.push(at);
                at = *deps[at]
                    .iter()
                    .find(|&&d| !done[d])
                    .expect("an index that is not ready waits for one that is not done");
            }
            let start = walked.iter().position(|&w| w == at).unwrap_or(0);
            forced.push(walked[start..].to_vec());
            at
        });
        done[next] = true;
        order.push(next);
        for &d in &dependents[next] {
            waiting[d] -= 1;
            if waiting[d] == 0 && !done[d] {
                ready.insert(d);
            }
        }
    }
    (order, forced)
}

/// Indexes into `positions` of one longest strictly increasing run, the
/// first one found. The rules at those indexes are already in the right
/// order relative to each other and do not move.
fn longest_increasing(positions: &[usize]) -> BTreeSet<usize> {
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
type RuleToken = (ObjectKey, Option<String>);

fn rule_token(c: &Collection, key: &ObjectKey, value: &Value) -> RuleToken {
    let content = match key.name {
        Some(_) => None,
        None => Some(json::to_string(&comparable(c, value))),
    };
    (key.clone(), content)
}

/// The listing as the planned moves are expected to leave it. `arranged`
/// gives, per folder, its own named rules in the wanted order and whether
/// each one stays. A rule that does not stay goes right below the item
/// above it in that order. The first one goes to the top, which is the
/// place of the first item of that folder in the listing (seen live: below
/// the inherited rules, and above the marker of a snippet attached to the
/// folder itself), or, when the listing has no item of the folder, right
/// above the first rule of a folder `below` it, which was not seen. A
/// marker in `arranged` never moves, and a rule can be put right below it.
/// A created rule is not in `list` yet and is put in the same way.
fn after_moves(
    mut list: Vec<RuleToken>,
    collection: &str,
    arranged: &BTreeMap<Place, Vec<(ObjectKey, bool)>>,
    below: &dyn Fn(&str, &str) -> bool,
) -> Vec<RuleToken> {
    for ((folder, _), order) in arranged.iter().filter(|((_, c), _)| *c == collection) {
        let mut above: Option<RuleToken> = None;
        for (key, stays) in order {
            let token = (key.clone(), None);
            if !stays {
                list.retain(|t| *t != token);
                let at = match &above {
                    Some(above) => list.iter().position(|t| t == above).map(|i| i + 1),
                    None => list
                        .iter()
                        .position(|t| t.0.folder == *folder)
                        .or_else(|| list.iter().position(|t| below(&t.0.folder, folder))),
                };
                list.insert(at.unwrap_or(list.len()), token.clone());
            }
            above = Some(token);
        }
    }
    list
}

/// The listing after the creates of a rulebase without a move request.
/// `appended` gives, per folder, its created rules in the order they are
/// sent. Each one lands right below the last rule of its folder in the
/// listing (seen live for NAT, PBF, and DoS protection rules), which can be
/// the marker of a snippet attached to the folder (seen live for a NAT
/// rule), or, when the listing has none, right above the first rule of a
/// folder `below` it.
fn after_appends(
    mut list: Vec<RuleToken>,
    collection: &str,
    appended: &BTreeMap<Place, Vec<ObjectKey>>,
    below: &dyn Fn(&str, &str) -> bool,
) -> Vec<RuleToken> {
    for ((folder, _), keys) in appended.iter().filter(|((_, c), _)| *c == collection) {
        for key in keys {
            // A rule that is deleted and created again leaves its place.
            list.retain(|t| *t != (key.clone(), None));
            let own = list.iter().rposition(|t| t.0.folder == *folder);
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

/// What a side holds of one collection of a container (a folder name or a
/// snippet key), or `None` when it holds no data for it.
fn listing_of(side: &Snapshot, container: &str, collection: &str) -> Result<Option<Vec<Value>>> {
    match snippet_of(container) {
        Some(snippet) => side.snippet_listing(snippet, collection),
        None => side.listing(container, collection),
    }
}

/// The key of `value` in the planner's listing of `container`.
fn key_in(collection: &str, value: &Value, container: &str) -> ObjectKey {
    home_key(ObjectKey::keyed(collection, value, container))
}

/// The listing of one collection of a folder; empty when there is none.
fn listed<'a>(
    state: &'a BTreeMap<Place, Listing>,
    folder: &str,
    collection: &'static str,
) -> &'a [(ObjectKey, Value)] {
    state
        .get(&(folder.to_string(), collection))
        .map_or(&[], Vec::as_slice)
}

/// The named objects of every listing, by folder, collection, and name. A
/// place the tenant did not list has no entry.
type Names<'a> = BTreeMap<&'a str, BTreeMap<&'static str, BTreeMap<&'a str, Vec<&'a ObjectKey>>>>;

fn names_of(state: &BTreeMap<Place, Listing>) -> Names<'_> {
    let mut names = Names::new();
    for ((folder, collection), listing) in state {
        let here = names
            .entry(folder.as_str())
            .or_default()
            .entry(*collection)
            .or_default();
        for (key, _) in listing {
            if let Some(name) = key.name.as_deref() {
                here.entry(name).or_default().push(key);
            }
        }
    }
    names
}

/// True when the tenant listed `collection` for `folder`.
fn has_listing(names: &Names, folder: &str, collection: &str) -> bool {
    names
        .get(folder)
        .is_some_and(|here| here.contains_key(collection))
}

/// The objects called `name` that `folder` lists in `collection`.
fn named<'n, 'a>(
    names: &'n Names<'a>,
    folder: &str,
    collection: &str,
    name: &str,
) -> &'n [&'a ObjectKey] {
    names
        .get(folder)
        .and_then(|here| here.get(collection))
        .and_then(|here| here.get(name))
        .map_or(&[], Vec::as_slice)
}

/// Where each pending operation of `kind` (or of any kind) sits in `group`,
/// by collection and object.
fn index_of<'p>(
    group: &[&'p Pending],
    kind: Option<Kind>,
) -> BTreeMap<(&'static str, &'p ObjectKey), usize> {
    group
        .iter()
        .enumerate()
        .filter(|(_, p)| match kind {
            Some(kind) => p.kind == kind,
            None => true,
        })
        .map(|(i, p)| ((at_of(&p.op).collection, &p.key), i))
        .collect()
}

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

/// An object of a container: the container key, the collection, and the
/// name.
type Held = (String, &'static str, String);

/// A write that is not planned because it names an object this plan does
/// not create.
struct Dependent {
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
struct HeldBack {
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

/// For a run that stopped at `failure`: the sentence about a rule that
/// changes its rulebase and may now be in neither. Such a rule is deleted
/// right before it is created again (`plan_in`).
fn missing_rule(plan: &Plan, failure: &Failure) -> Option<String> {
    let pair = |delete: &Op, create: &Op| -> Option<(String, String, &'static str, &'static str)> {
        let (Op::Delete { at: old, .. }, Op::Create { at: new, .. }) = (delete, create) else {
            return None;
        };
        let c = client::collection_named(old.collection)?.1;
        // The other rulebase of the path, or the same collection for a
        // rule that is created again for its place.
        let twin = match old.collection == new.collection && c.keeps_creation_order() {
            true => c,
            false => c.other_rulebase()?,
        };
        let same = twin.name == new.collection
            && old.tenant.is_none()
            && new.tenant.is_none()
            && old.folder == new.folder
            && old.name == new.name;
        same.then(|| {
            (
                target_label(old),
                target_label(new),
                old.collection,
                new.collection,
            )
        })
    };
    let at = failure.index;
    let as_create = at
        .checked_sub(1)
        .and_then(|k| pair(plan.ops.get(k)?, plan.ops.get(at)?));
    let as_delete = plan
        .ops
        .get(at)
        .zip(plan.ops.get(at + 1))
        .and_then(|(d, c)| pair(d, c));
    match (failure.outcome, as_create, as_delete) {
        (WriteOutcome::NotApplied, Some((_, new, from, _)), _) => Some(format!(
            "The rule {new} is now missing from the tenant: it was deleted from {from} and was \
             not created again. Run the import again to create it.\n"
        )),
        (WriteOutcome::Unknown, Some((_, new, from, _)), _) => Some(format!(
            "The rule {new} may be missing from the tenant: it was deleted from {from}, and the \
             outcome of its create is unknown. Check the tenant, and run the import again.\n"
        )),
        (WriteOutcome::Unknown, None, Some((old, _, _, to))) => Some(format!(
            "The rule {old} may be missing from the tenant: the outcome of its delete is \
             unknown, and it was not created in {to}. Check the tenant, and run the import \
             again.\n"
        )),
        _ => port_holder(plan, failure),
    }
}

/// True when operation `index` is the second half of something the
/// operation before it began, so a stop that was asked for waits one more
/// operation: the create of a rule or of a port's new holder right after
/// the delete that made room for it, and the update that completes an
/// object that was created without some of its entries.
fn completes_a_pair(plan: &Plan, index: usize) -> bool {
    let not_sent = Failure {
        index,
        outcome: WriteOutcome::NotApplied,
        message: String::new(),
    };
    matches!(plan.ops.get(index), Some(Op::Complete { .. }))
        || missing_rule(plan, &not_sent).is_some()
        || port_holder(plan, &not_sent).is_some()
}

/// For a run that stopped at `failure`: the holder of a value the API takes
/// once along a folder's line (a port) that the run deleted right before the
/// create that needed the value, when that create did not go through. The
/// planner puts such a delete right before its create, and no other delete
/// precedes a create in a collection with such a value.
fn port_holder(plan: &Plan, failure: &Failure) -> Option<String> {
    let pair = |delete: &Op, create: &Op| -> Option<(String, String)> {
        let (Op::Delete { at: old, .. }, Op::Create { at: new, .. }) = (delete, create) else {
            return None;
        };
        let unique = client::collection_named(old.collection)
            .is_some_and(|(_, c)| !c.unique_in_line.is_empty());
        let same = unique
            && old.collection == new.collection
            && old.tenant.is_none()
            && new.tenant.is_none();
        same.then(|| (target_label(old), target_label(new)))
    };
    let at = failure.index;
    let as_create = at
        .checked_sub(1)
        .and_then(|k| pair(plan.ops.get(k)?, plan.ops.get(at)?));
    let as_delete = plan
        .ops
        .get(at)
        .zip(plan.ops.get(at + 1))
        .and_then(|(d, c)| pair(d, c));
    match (failure.outcome, as_create, as_delete) {
        (WriteOutcome::NotApplied, Some((old, new)), _) => Some(format!(
            "{old} was deleted to free a value {new} needs, and {new} was not created, so the \
             tenant is now missing both. Run the import again to create {new}.\n"
        )),
        (WriteOutcome::Unknown, Some((old, new)), _) => Some(format!(
            "{old} was deleted to free a value {new} needs, and the outcome of that create is \
             unknown, so the tenant may be missing both. Check the tenant, and run the import \
             again.\n"
        )),
        (WriteOutcome::Unknown, None, Some((old, new))) => Some(format!(
            "{old} may be missing from the tenant: the outcome of its delete is unknown, and \
             {new}, which needs its value, was not created. Check the tenant, and run the \
             import again.\n"
        )),
        _ => None,
    }
}

/// For a run that stopped at `failure`: one sentence for each object that
/// was created without the entries a later update adds (`Op::Complete`)
/// when that update did not go through.
fn incomplete_objects(plan: &Plan, applied: &Applied, failure: &Failure) -> String {
    let mut out = String::new();
    for (index, op) in plan.ops.iter().enumerate() {
        let Op::Complete { at, left_out, .. } = op else {
            continue;
        };
        let created = plan.ops[..applied.applied.min(index)]
            .iter()
            .any(|earlier| matches!(earlier, Op::Create { at: same, .. } if same == at));
        if !created || index < failure.index {
            continue;
        }
        let what = format!(
            "{} was created without its {}",
            target_label(at),
            shown_left_out(left_out)
        );
        out.push_str(&match (index == failure.index, failure.outcome) {
            (true, WriteOutcome::Applied) => continue,
            (true, WriteOutcome::Unknown) => format!(
                "{what}, and the outcome of the update that adds them is unknown. Check the \
                 tenant, and run the import again.\n"
            ),
            (true, WriteOutcome::NotApplied) => format!(
                "{what}, and the update that adds them failed. Run the import again to add \
                 them (an import of a converted snapshot never updates an object the tenant \
                 has; add them by hand there).\n"
            ),
            (false, _) => format!(
                "{what}, and the update that adds them was not sent. Run the import again to \
                 add them (an import of a converted snapshot never updates an object the tenant \
                 has; add them by hand there).\n"
            ),
        });
    }
    out
}

/// The tenant-level part of a plan.
struct TenantPlan {
    /// Creates and updates, each collection after the ones it refers to.
    writes: Vec<Op>,
    /// Deletes, each collection before the ones it refers to.
    deletes: Vec<Op>,
    /// Updates that are sent after every delete of the plan
    /// (`TenantCollection::after_deletes`).
    late: Vec<Op>,
    ids: TenantIds,
    /// See `Plan::info`.
    info: Vec<String>,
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
fn plan_tenant(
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

/// `body` of a tenant-level write with every value at a secret path in a
/// form that is printed masked, a number or a flag included.
fn covered(at: &Target, body: &Value) -> Value {
    let tenant = at.tenant.as_ref();
    let c = tenant.and_then(|t| scope::api(t.api)?.collection(at.collection));
    match c {
        Some(c) => snapshot::disguised(body, c.secrets),
        None => body.clone(),
    }
}

/// The hosts of the URLs that `v` holds at a `not_given` path: they are
/// hidden like secrets, and where they point decides what a write does.
fn hosts_at(c: &TenantCollection, v: &Value) -> BTreeSet<String> {
    let mut hosts = BTreeSet::new();
    snapshot::each_secret_mut(&mut v.clone(), c.not_given, &[], &mut |_, value| {
        if let Some(url) = snapshot::plain_text(value) {
            hosts.insert(scope::url_host(&url).to_string());
        }
        None
    });
    // Any URL in the plain form is hidden, whoever wrote it there.
    c.each_secret_url(&mut v.clone(), &mut |url| {
        if let Some(url) = snapshot::plain_text(&Value::from(url)) {
            hosts.insert(scope::url_host(&url).to_string());
        }
        None
    });
    hosts
}

/// The note for a list of names that differs in a locked object.
fn frozen_note(label: &str, field: &str, to: &str) -> String {
    format!(
        "{label}: its `{field}` differ in a predefined {}, which scmuggler never attaches or \
         detaches; that part is left as it is",
        to.trim_end_matches('s')
    )
}

fn label_of(api: &TenantApi, c: &TenantCollection, name: &str) -> String {
    format!(
        "{}/{}",
        diff::tenant_subject(api.name, Some(c.name)),
        printable(&shortened(name))
    )
}

/// How many characters of a tenant-level object's name a plan or progress
/// line shows.
const LABEL_CHARS: usize = 80;

/// The name of a tenant-level object as a line shows it. The name of a
/// red teaming prompt is its whole text, so a name longer than
/// `LABEL_CHARS` characters is cut there and ends in three dots; the part
/// in parentheses that `TenantCollection::key_of` adds stays. Only the
/// label is cut: the object is still keyed by its whole name.
fn shortened(name: &str) -> String {
    let (text, also) = match name.rfind(" (") {
        Some(at) if name.ends_with(')') => name.split_at(at),
        _ => (name, ""),
    };
    match text.char_indices().nth(LABEL_CHARS) {
        Some((cut, _)) => format!("{}...{also}", &text[..cut]),
        None => name.to_string(),
    }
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

fn by_name_note(label: &str, c: &TenantCollection) -> String {
    format!(
        "{label}: the tenant or the snapshot holds more than one object of a name this request \
         gives, and a request for {} names it by that name alone; not planned (give each a name \
         of its own, or change it by hand)",
        a(c.noun)
    )
}

/// The note for an object whose name a request cannot carry.
fn unaddressable(label: &str, c: &TenantCollection) -> String {
    format!(
        "{label}: its name cannot address {} in a request (it is empty, or `.` or `..`, \
         which a path cannot hold); not planned",
        a(c.noun)
    )
}

/// `noun` with its indefinite article.
fn a(noun: &str) -> String {
    let vowel = noun
        .chars()
        .next()
        .is_some_and(|first| "aeiouAEIOU".contains(first));
    match vowel {
        true => format!("an {noun}"),
        false => format!("a {noun}"),
    }
}

/// The reason a note gives for a write a collection never takes, as a
/// clause that starts with ` (`, or nothing.
fn because(c: &TenantCollection) -> String {
    match c.reason {
        "" => String::new(),
        reason => format!(" ({reason})"),
    }
}

/// What the line of a create or update adds about the folder, for a
/// collection whose request does not carry it in the body. The printed body
/// is the one that is sent, so it holds no `folder` there.
fn folder_place(at: &Target) -> &'static str {
    if at.tenant.is_some() {
        return "";
    }
    match client::collection_named(at.collection).map(|(_, c)| c.folder_in) {
        Some(FolderIn::Query) => " (folder sent in the query)",
        Some(FolderIn::Nowhere) => " (the request names no folder)",
        _ => "",
    }
}

/// The last lines of a plan in either form: the `note:` lines and the line
/// with the counts.
fn render_tail(plan: &Plan) -> String {
    let mut out = String::new();
    let counts = counts_of(&plan.ops);
    for line in &plan.info {
        out.push_str(&format!("note: {line}\n"));
    }
    if let Some(apis) = tenant_apis_of(&plan.ops, Effect::AtOnce) {
        out.push_str(&format!(
            "note: the operations on {apis} are not candidate config; each one is in effect as \
             soon as it is applied\n"
        ));
    }
    if let Some(apis) = tenant_apis_of(&plan.ops, Effect::Unknown) {
        out.push_str(&format!(
            "note: it is not known whether the operations on {apis} are candidate config that \
             needs a push; each one may be in effect as soon as it is applied\n"
        ));
    }
    if let Some(apis) = tenant_apis_of(&plan.ops, Effect::Access) {
        out.push_str(&format!(
            "note: the operations on {apis} change who can do what in the tenant; each one may \
             be in effect as soon as it is applied, and it is not known whether it needs a \
             push\n"
        ));
    }
    if let Some(apis) = tenant_apis_of(&plan.ops, Effect::Candidate) {
        out.push_str(&format!(
            "note: the operations on {apis} change a draft; they are not in effect until \
             someone publishes the draft, which scmuggler never does\n"
        ));
    }
    let left_out = plan.notes.len();
    match (plan.ops.is_empty(), left_out) {
        (true, 0) => out.push_str("nothing to do: the tenant matches the snapshot\n"),
        (true, n) => out.push_str(&format!(
            "nothing to do in what was planned; {n} marked `?` not planned\n"
        )),
        (false, n) => {
            out.push_str(&format!(
                "plan: {} to create, {} to update, {} to move, {} to delete",
                counts[0], counts[1], counts[2], counts[3]
            ));
            if n > 0 {
                out.push_str(&format!("; {n} marked `?` not planned"));
            }
            out.push('\n');
        }
    }
    out
}

/// The plan as text. The same plan always gives the same bytes. Everything
/// that comes from a snapshot or a tenant goes through `printable`.
pub fn render(plan: &Plan) -> String {
    let completed = completed_of(plan);
    let mut out = format!(
        "import {} (tsg {}) into {} (tsg {})\n",
        plan.source.0,
        printable(&plan.source.1),
        plan.target.0,
        printable(&plan.target.1)
    );
    let indented = |text: &str, sign: &str| -> String {
        text.lines()
            .map(|l| format!("  {sign}{}\n", printable(l)))
            .collect()
    };
    let mut counts = [0usize; 4];
    for op in &plan.ops {
        let label = target_label(at_of(op));
        match op {
            Op::Create { at, body } => {
                counts[0] += 1;
                // A create whose object a later update completes says what
                // it leaves out.
                let reduced =
                    completed
                        .iter()
                        .find(|(same, _)| *same == at)
                        .map(|(_, left_out)| {
                            format!(" (without {}; completed below)", shown_left_out(left_out))
                        });
                out.push_str(&format!(
                    "create {label}{}{}\n",
                    folder_place(at),
                    reduced.unwrap_or_default()
                ));
                out.push_str(&indented(
                    &yaml::emit(&snapshot::masked(&covered(at, body))),
                    "+",
                ));
            }
            Op::Complete {
                at,
                left_out,
                before,
                body,
            } => {
                counts[1] += 1;
                out.push_str(&format!(
                    "update {label}{} (adds the {})\n",
                    folder_place(at),
                    shown_left_out(left_out)
                ));
                let (before, body) = snapshot::shown_pair(before, body);
                let text =
                    linediff::unified(&yaml::emit(&before), &yaml::emit(&body), CONTEXT_LINES);
                out.push_str(&indented(&text, ""));
            }
            Op::Update {
                at, before, body, ..
            } => {
                counts[1] += 1;
                out.push_str(&format!("update {label}{}\n", folder_place(at)));
                let (before, body) = snapshot::shown_pair(&covered(at, before), &covered(at, body));
                let text =
                    linediff::unified(&yaml::emit(&before), &yaml::emit(&body), CONTEXT_LINES);
                out.push_str(&indented(&text, ""));
            }
            Op::Move { to, .. } => {
                counts[2] += 1;
                let place = match to {
                    Anchor::Top => top_of(at_of(op)).to_string(),
                    Anchor::After { name, .. } => format!("after {}", printable(name)),
                };
                out.push_str(&format!("move   {label}: {place}\n"));
            }
            Op::Delete { .. } => {
                counts[3] += 1;
                out.push_str(&format!("delete {label}\n"));
            }
        }
    }
    for note in &plan.notes {
        out.push_str(&format!("? {note}\n"));
    }
    out.push_str(&render_tail(plan));
    out
}

/// The tenant-level APIs with `effect` that the operations write to, as
/// `tenant <api>` joined with commas, or `None` when there is no such
/// operation.
fn tenant_apis_of(ops: &[Op], effect: Effect) -> Option<String> {
    let apis: BTreeSet<&str> = ops
        .iter()
        .filter_map(|op| at_of(op).tenant.as_ref())
        .map(|t| t.api)
        .filter(|name| scope::api(name).is_some_and(|api| api.effect == effect))
        .collect();
    let shown: Vec<String> = apis
        .iter()
        .map(|api| diff::tenant_subject(api, None))
        .collect();
    (!shown.is_empty()).then(|| shown.join(", "))
}

/// Splits each `--map-folder` value at its first `=` into the snapshot's
/// folder name and the tenant's.
fn parse_renames(values: &[String]) -> Result<Vec<(String, String)>> {
    values
        .iter()
        .map(|value| match value.split_once('=') {
            Some((from, to)) if !from.is_empty() && !to.is_empty() => {
                Ok((from.to_string(), to.to_string()))
            }
            _ => bail!(
                "--map-folder `{}` must have the form <folder in the snapshot>=<folder in the \
                 tenant>",
                printable(value)
            ),
        })
        .collect()
}

/// How `--apply` is confirmed.
pub enum Consent<'a> {
    /// `--yes` was given.
    Yes,
    /// `--yes` was given at a terminal: the plan is not confirmed again,
    /// and what an apply needs from the user (the key file of a
    /// certificate) is still asked for at this input.
    YesAsking(&'a mut dyn BufRead),
    /// The answer is read from this input, a terminal in `main`.
    Ask(&'a mut dyn BufRead),
    /// There is no `--yes` and no terminal to ask at.
    Unavailable,
}

/// What `run` does with the plan.
pub enum Mode<'a> {
    /// Print it and send nothing but list requests.
    DryRun,
    /// Print it, confirm, and send it.
    Apply(Consent<'a>),
}

/// The heading an operation or a note is listed under in the short forms:
/// its folder, its snippet, or the tenant-level API.
/// The first part tells a folder, a snippet, and an API apart, so a folder
/// whose name reads like the heading of a snippet keeps its own group.
fn group_of(at: &Target) -> (u8, String) {
    match (&at.tenant, snippet_of(&at.folder)) {
        (Some(tenant), _) => (2, diff::tenant_subject(tenant.api, None)),
        (None, Some(_)) => (1, shown_container(&at.folder)),
        (None, None) => (0, shown_container(&at.folder)),
    }
}

/// An operation without its folder, for a line below `group_of`.
fn within_group(op: &Op) -> String {
    let at = at_of(op);
    let name = match &at.tenant {
        Some(tenant) => {
            let name = printable(&shortened(&at.name));
            match tenant.revision {
                Some(revision) => format!("{name} (revision {revision})"),
                None => name,
            }
        }
        None => printable(&at.name),
    };
    let object = format!("{}/{name}", at.collection);
    match op {
        Op::Create { .. } => format!("create  {object}"),
        Op::Update { .. } | Op::Complete { .. } => format!("update  {object}"),
        Op::Move { to, .. } => match to {
            Anchor::Top => format!("move    {object}: {}", top_of(at)),
            Anchor::After { name, .. } => format!("move    {object}: after {}", printable(name)),
        },
        Op::Delete { .. } => format!("delete  {object}"),
    }
}

/// Values in the order they first appear, each with the items that have it.
fn grouped<T, K: PartialEq>(items: impl Iterator<Item = (K, T)>) -> Vec<(K, Vec<T>)> {
    let mut groups: Vec<(K, Vec<T>)> = Vec::new();
    for (key, item) in items {
        match groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, list)) => list.push(item),
            None => groups.push((key, vec![item])),
        }
    }
    groups
}

/// The counts of a plan's operations as its last line gives them.
fn counts_of(ops: &[Op]) -> [usize; 4] {
    let mut counts = [0usize; 4];
    for op in ops {
        counts[match op {
            Op::Create { .. } => 0,
            Op::Update { .. } | Op::Complete { .. } => 1,
            Op::Move { .. } => 2,
            Op::Delete { .. } => 3,
        }] += 1;
    }
    counts
}

/// The objects a later update of the plan completes, each with what its
/// create leaves out. Usually none, so a create is checked against a short
/// list and not against every operation.
fn completed_of(plan: &Plan) -> Vec<(&Target, &[LeftOut])> {
    plan.ops
        .iter()
        .filter_map(|op| match op {
            Op::Complete { at, left_out, .. } => Some((at, left_out.as_slice())),
            _ => None,
        })
        .collect()
}

/// The plan in its short form, which `import` prints unless `-v` is given:
/// the operations under their folder, one line each and without the body
/// of a create, then the notes that may need a look, those with the same
/// reason as one entry, and a count of the notes that need none. It holds
/// every operation of `render` and no other. The operations of a folder
/// are in the order they are sent; the order across folders is in the full
/// form. An update keeps its diff, because it changes what the tenant has.
pub fn render_brief(plan: &Plan) -> String {
    let completed = completed_of(plan);
    let mut out = format!(
        "import {} (tsg {}) into {} (tsg {})\n",
        plan.source.0,
        printable(&plan.source.1),
        plan.target.0,
        printable(&plan.target.1)
    );
    let counts = counts_of(&plan.ops);
    if !plan.ops.is_empty() {
        out.push_str(&format!(
            "\nPlanned: {} to create, {} to update, {} to move, {} to delete\n",
            counts[0], counts[1], counts[2], counts[3]
        ));
    }
    for ((_, group), ops) in grouped(plan.ops.iter().map(|op| (group_of(at_of(op)), op))) {
        out.push_str(&format!("\n  {group}\n"));
        for op in ops {
            let suffix = match op {
                Op::Create { at, .. } => {
                    completed
                        .iter()
                        .find(|(same, _)| *same == at)
                        .map(|(_, left_out)| {
                            format!(" (without {}; completed below)", shown_left_out(left_out))
                        })
                }
                Op::Complete { left_out, .. } => {
                    Some(format!(" (adds the {})", shown_left_out(left_out)))
                }
                _ => None,
            };
            out.push_str(&format!(
                "    {}{}\n",
                within_group(op),
                suffix.unwrap_or_default()
            ));
            let (before, body) = match op {
                Op::Update { before, body, .. } | Op::Complete { before, body, .. } => {
                    (before, body)
                }
                _ => continue,
            };
            let (before, body) = snapshot::shown_pair(before, body);
            let text = linediff::unified(&yaml::emit(&before), &yaml::emit(&body), CONTEXT_LINES);
            for line in text.lines() {
                out.push_str(&format!("      {}\n", printable(line)));
            }
        }
    }
    let loud: Vec<&String> = plan
        .notes
        .iter()
        .filter(|n| !plan.quiet.contains_key(*n))
        .collect();
    if !loud.is_empty() {
        out.push_str(&format!("\nNotes worth a look ({}):\n", loud.len()));
        // A note is `subject: reason`, and its first line is what the short
        // form shows. Notes with one reason are one entry.
        let split = |note: &'_ String| -> (String, String, bool) {
            let mut lines = note.lines();
            let first = lines.next().unwrap_or_default();
            let more = lines.next().is_some();
            match first.split_once(": ") {
                Some((subject, reason)) => (reason.to_string(), subject.to_string(), more),
                None => (first.to_string(), String::new(), more),
            }
        };
        let parts = loud.iter().map(|n| {
            let (reason, subject, more) = split(n);
            ((reason, more), subject)
        });
        for ((reason, more), subjects) in grouped(parts) {
            let detail = match more {
                true => " (-v shows the difference)",
                false => "",
            };
            match subjects.as_slice() {
                [one] if one.is_empty() => out.push_str(&format!("  ? {reason}{detail}\n")),
                [one] => out.push_str(&format!("  ? {one}: {reason}{detail}\n")),
                many => {
                    // Every subject is named: a note can be about a planned
                    // write, and none may drop out of the short form.
                    out.push_str(&format!("  ? {} times: {reason}{detail}\n", many.len()));
                    out.push_str(&format!("      at {}\n", many.join(", ")));
                }
            }
        }
    }
    let count = |kind: Quiet| {
        plan.notes
            .iter()
            .filter(|n| plan.quiet.get(*n) == Some(&kind))
            .count()
    };
    let (skipped, there) = (count(Quiet::NotCompared), count(Quiet::AlreadyThere));
    if skipped + there > 0 {
        out.push_str(&format!(
            "\nNotes that need nothing done ({}; -v lists them):\n",
            skipped + there
        ));
        if there > 0 {
            out.push_str(&format!(
                "  {there} note(s) about objects the tenant already has with the same content\n"
            ));
        }
        if skipped > 0 {
            out.push_str(&format!(
                "  {skipped} note(s) about data of the tenant that the snapshot does not hold, \
                 which was not compared\n"
            ));
        }
    }
    let tail = render_tail(plan);
    if !tail.is_empty() {
        out.push('\n');
        out.push_str(&tail);
    }
    out
}

/// What an applied plan did, by folder and collection, for the closing
/// report of the short form.
fn done_table(ops: &[Op]) -> String {
    let mut out = String::new();
    for ((_, group), ops) in grouped(ops.iter().map(|op| (group_of(at_of(op)), op))) {
        out.push_str(&format!("  {group}\n"));
        let by_collection = grouped(ops.iter().map(|op| (at_of(op).collection, *op)));
        let width = by_collection
            .iter()
            .map(|(c, _)| c.len())
            .max()
            .unwrap_or(0);
        for (collection, ops) in by_collection {
            let owned: Vec<Op> = ops.into_iter().cloned().collect();
            let counts = counts_of(&owned);
            let words = ["created", "updated", "moved", "deleted"];
            let parts: Vec<String> = counts
                .iter()
                .zip(words)
                .filter(|(n, _)| **n > 0)
                .map(|(n, word)| format!("{n} {word}"))
                .collect();
            out.push_str(&format!("    {collection:<width$}  {}\n", parts.join(", ")));
        }
    }
    out
}

/// The closing report in its short form: the report of `report`, with a
/// table of what was applied by folder and collection.
pub fn report_brief(plan: &Plan, applied: &Applied) -> String {
    let full = report(plan, applied);
    let done = &plan.ops[..applied.applied.min(plan.ops.len())];
    if done.is_empty() {
        return format!("\n{full}");
    }
    let table = done_table(done);
    match &applied.failure {
        None => {
            let (first, rest) = full.split_once(". ").unwrap_or((full.as_str(), ""));
            format!("\n{first} to {}:\n\n{table}\n{rest}", plan.target.0)
        }
        Some(_) => format!("\n{full}\nApplied before the stop:\n\n{table}"),
    }
}

/// One line for an operation in the progress lines and the report.
fn describe(op: &Op) -> String {
    let label = target_label(at_of(op));
    match op {
        Op::Create { .. } => format!("create {label}"),
        Op::Update { .. } | Op::Complete { .. } => format!("update {label}"),
        Op::Move { to, .. } => match to {
            Anchor::Top => format!("move {label}: {}", top_of(at_of(op))),
            Anchor::After { name, .. } => format!("move {label}: after {}", printable(name)),
        },
        Op::Delete { .. } => format!("delete {label}"),
    }
}

/// Why an operation of an applied plan stopped the run.
#[derive(Debug)]
pub struct Failure {
    /// Index into `Plan::ops` of the operation that failed.
    pub index: usize,
    /// What the failed request left behind in the tenant.
    pub outcome: WriteOutcome,
    pub message: String,
}

/// What sending a plan did: the first `applied` operations took effect, and
/// when `failure` is set the operations after the failed one were not sent.
#[derive(Debug)]
pub struct Applied {
    pub applied: usize,
    pub failure: Option<Failure>,
}

/// The id a created rule got, by collection, folder, and name.
type Created = BTreeMap<(&'static str, String, String), String>;

/// Whether a request of the API names an object of `c` by its id.
fn is_named_by_id(api: &scope::TenantApi, c: &scope::TenantCollection) -> bool {
    api.collections.iter().any(|other| {
        let by_ref = |r: &scope::IdRef| r.targets().any(|to| to == c.name);
        other.within.is_some_and(|w| w.parent == c.name) || other.refs.iter().any(by_ref)
    })
}

/// The key of a listed object, whose listing does not say which object it
/// belongs to.
fn within_named(c: &scope::TenantCollection, within: Option<&str>, v: &Value) -> Option<String> {
    let mut v = v.clone();
    if let (Some(at), Some(name), Some(fields)) = (c.within, within, v.as_object_mut()) {
        fields.insert(at.key.to_string(), Value::from(name));
    }
    c.key_of(&v)
}

/// Sends one operation on a tenant-level object. The body gets the id and
/// revision of every object it names from `known`, and the answer of a
/// create or update replaces the entry of the written object there.
fn send_tenant(
    client: &mut ScmClient,
    op: &Op,
    tenant: &TenantAt,
    known: &mut TenantIds,
) -> Result<(), ClientError> {
    let at = at_of(op);
    let found = scope::api(tenant.api).and_then(|api| Some((api, api.collection(at.collection)?)));
    let Some((api, c)) = found else {
        return Err(ClientError::BadArgument(
            "the plan names a tenant-level collection this version does not know".to_string(),
        ));
    };
    let lookup = |known: &TenantIds, collection: &str, name: &str| {
        let (home, collection) = scope::home_of(api.name, collection);
        let home = scope::api(home)?;
        let to = home.collection(collection)?;
        known.get(&(home.name, to.name, name.to_string())).cloned()
    };
    let record = |known: &mut TenantIds, stored: &Value| {
        let key = (api.name, c.name, at.name.clone());
        let revision = c
            .revision_key
            .and_then(|k| stored.get(k))
            .and_then(Value::as_u64);
        // An answer without an id leaves what the tenant listed in place.
        if let Some(id) = stored.get(c.id_key).and_then(Value::as_str) {
            known.insert(key, (id.to_string(), revision));
        }
    };
    // The id of the object this one needs: the one it belongs to, or the
    // one it is a view of. A create of this plan may have given it.
    let id_of = |known: &TenantIds, collection: &str, name: &str| {
        lookup(known, collection, name)
            .map(|(id, _)| id)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| {
                ClientError::BadArgument(format!(
                    "the id of `{}` of {} is not known, and the request needs it",
                    printable(name),
                    diff::tenant_subject(api.name, Some(collection))
                ))
            })
    };
    let parent = match (c.within, &tenant.within) {
        (None, _) => None,
        (Some(within), Some(name)) => Some(id_of(known, within.parent, name)?),
        (Some(within), None) => {
            return Err(ClientError::BadArgument(format!(
                "the plan does not say which object of {} this one belongs to",
                diff::tenant_subject(api.name, Some(within.parent))
            )))
        }
    };
    let parent = parent.as_deref();
    match op {
        Op::Create { body, .. } => {
            let files = body.get(scope::TRAINING).cloned();
            let mut body = c
                .write_body(body, &|collection, name| lookup(known, collection, name))
                .map_err(ClientError::BadArgument)?;
            if let (Some(files), Some(fields)) = (files, body.as_object_mut()) {
                fields.insert(scope::TRAINING.to_string(), files);
            }
            // The server may have made an object of this name together with
            // the one it belongs to: then that one is changed.
            if c.server_made {
                let flagged = |v: &Value| {
                    c.first
                        .is_some_and(|key| v.get(key) == Some(&Value::Bool(true)))
                };
                let listed = client.list_tenant_in(api, c, parent)?;
                let same_flag = flagged(&body)
                    .then(|| listed.iter().find(|v| flagged(v)).cloned())
                    .flatten();
                let same_name = listed.into_iter().find(|v| {
                    let key = within_named(c, tenant.within.as_deref(), v);
                    key.as_deref() == Some(at.name.as_str())
                });
                // The default one is that one under any name.
                if let Some(made) = same_name.or(same_flag) {
                    if c.is_locked(&made) {
                        return Err(ClientError::BadArgument(format!(
                            "the tenant has a predefined or default {} of this name, which \
                             scmuggler never changes",
                            c.noun
                        )));
                    }
                    let id = made
                        .get(c.id_key)
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let body = c.sent_for(true, &body);
                    client.tenant_update_in(api, c, parent, id, &at.name, &body)?;
                    record(known, &made);
                    return Ok(());
                }
            }
            match client.tenant_create_in(api, c, parent, &body)? {
                Some(stored) => record(known, &stored),
                // The answer gave no id, and a later write may need it: the
                // listing has it. A listing that fails is no failure of the
                // create; the write that needs the id then says so.
                None if is_named_by_id(api, c) => {
                    let listed = client.list_tenant_in(api, c, parent).unwrap_or_default();
                    // A copy is listed under the name it shares, so it is
                    // the one of that name whose id was not known before.
                    let base = scope::without_copy(&at.name);
                    let old: BTreeSet<&str> = known
                        .iter()
                        .filter(|((a, of, _), _)| *a == api.name && *of == c.name)
                        .map(|(_, (id, _))| id.as_str())
                        .collect();
                    let mut new = listed.into_iter().filter(|v| {
                        let id = v.get(c.id_key).and_then(Value::as_str);
                        id.is_some_and(|id| !old.contains(id))
                            && within_named(c, tenant.within.as_deref(), v).as_deref() == Some(base)
                    });
                    let made = new.next().filter(|_| new.next().is_none());
                    if let Some(made) = made {
                        record(known, &made);
                    }
                }
                None => {}
            }
            Ok(())
        }
        Op::Update { id, body, .. } => {
            let id = match (id.is_empty(), c.view_of) {
                (true, Some(viewed)) => id_of(known, viewed, &at.name)?,
                _ => id.clone(),
            };
            let body = c
                .fill_refs(body.clone(), &|collection, name| {
                    lookup(known, collection, name)
                })
                .map_err(ClientError::BadArgument)?;
            if let Some(stored) = client.tenant_update_in(api, c, parent, &id, &at.name, &body)? {
                record(known, &stored);
            }
            Ok(())
        }
        Op::Delete { id, .. } => client.tenant_delete_in(api, c, parent, id, &at.name),
        Op::Move { .. } | Op::Complete { .. } => Err(ClientError::BadArgument(
            "a tenant-level object cannot be moved".to_string(),
        )),
    }
}

/// Sends one operation. A move of a created rule, or to below one, takes
/// that rule's id from `created`, where the answer to its create put it.
fn send(
    client: &mut ScmClient,
    op: &Op,
    created: &mut Created,
    known: &mut TenantIds,
) -> Result<(), ClientError> {
    if let Some(tenant) = &at_of(op).tenant {
        return send_tenant(client, op, tenant, known);
    }
    let (_, c) = collection_named(at_of(op).collection);
    let created_id = |created: &Created, at: &Target, name: &str| {
        created
            .get(&(at.collection, at.folder.clone(), name.to_string()))
            .cloned()
            .ok_or_else(|| {
                ClientError::BadArgument(format!(
                    "the answer to the create of rule {} gave no id to move it by",
                    printable(name)
                ))
            })
    };
    match op {
        Op::Create { at, body } => {
            let stored = client.create_in(c, sent_to(at, body), body)?;
            if let Some(id) = stored.get("id").and_then(Value::as_str) {
                created.insert(
                    (at.collection, at.folder.clone(), at.name.clone()),
                    id.to_string(),
                );
            }
            Ok(())
        }
        Op::Update { at, id, body, .. } => match (c.address, sent_to(at, body)) {
            (Address::Id, to) => client.update_in(c, id, to, body),
            (Address::Name, Container::Folder(folder)) => client.update_named(c, folder, body),
            (Address::Whole, Container::Folder(folder)) => client.replace(c, folder, body),
            (Address::Folder, Container::Folder(folder)) => {
                return client.put_in_folder(c, folder, body)
            }
            (_, Container::Snippet(_)) => Err(ClientError::BadArgument(
                "the collection has no update request for a snippet".to_string(),
            )),
        }
        .map(|_| ()),
        Op::Move { at, id, to } => {
            let id = match id {
                Some(id) => id.clone(),
                None => created_id(created, at, &at.name)?,
            };
            let to = match to {
                Anchor::Top => MoveTo::Top,
                Anchor::After { id: Some(id), .. } => MoveTo::After(id.clone()),
                Anchor::After { name, id: None } => MoveTo::After(created_id(created, at, name)?),
            };
            client.move_rule(c, &id, &to)
        }
        Op::Delete { at, id } => match (c.address, container_of(&at.folder)) {
            (Address::Name, Container::Folder(folder)) if !c.delete_by_id => {
                client.delete_named(c, folder, &at.name)
            }
            (Address::Folder, Container::Folder(folder)) => {
                client.delete_in_folder(c, if id.is_empty() { folder } else { id })
            }
            (Address::Name | Address::Folder, Container::Snippet(_)) => {
                Err(ClientError::BadArgument(
                    "the collection has no delete request for a snippet".to_string(),
                ))
            }
            _ => client.delete(c, id),
        },
        Op::Complete { at, body, .. } => match (c.address, sent_to(at, body)) {
            (Address::Id, to) => {
                let key = (at.collection, at.folder.clone(), at.name.clone());
                let id = created.get(&key).cloned().ok_or_else(|| {
                    ClientError::BadArgument(format!(
                        "the answer to the create of {} gave no id to update it by",
                        printable(&at.name)
                    ))
                })?;
                client.update_in(c, &id, to, body)
            }
            (Address::Name, Container::Folder(folder)) => client.update_named(c, folder, body),
            _ => Err(ClientError::BadArgument(
                "the collection has no update request that completes a created object".to_string(),
            )),
        }
        .map(|_| ()),
    }
}

/// Sends the plan's operations in order, each once, and stops at the first
/// one that fails. `progress` gets a `sending` line before each request and
/// an `applied` line after it, so the output of a run that is interrupted
/// ends with the operation whose outcome is unknown. When a line cannot be
/// written the next request is not sent, because the user can no longer see
/// what is being changed.
#[cfg(test)]
pub fn execute(plan: &Plan, client: &mut ScmClient, progress: &mut dyn Write) -> Applied {
    execute_as(plan, client, progress, false)
}

/// `execute`, with the progress of the short form when `brief` is set: one
/// line for each operation, written and flushed before its request without
/// its line end, which follows with `done` once the request was answered.
/// A run that is interrupted so ends with the operation whose outcome is
/// unknown, as in the full form.
pub fn execute_as(
    plan: &Plan,
    client: &mut ScmClient,
    progress: &mut dyn Write,
    brief: bool,
) -> Applied {
    let total = plan.ops.len();
    let mut created = Created::new();
    let mut known = plan.tenant_ids.clone();
    let mut say = |line: String| {
        progress
            .write_all(line.as_bytes())
            .and_then(|()| progress.flush())
    };
    let mut lost: Option<std::io::Error> = None;
    // A Ctrl-C while operations are sent asks for a stop and does not end
    // the process: the run stops before its next operation, and the
    // report says what was applied.
    let _graceful = crate::interrupt::Graceful::begin();
    for (index, op) in plan.ops.iter().enumerate() {
        if client.interrupted() && !completes_a_pair(plan, index) {
            return Applied {
                applied: index,
                failure: Some(Failure {
                    index,
                    outcome: WriteOutcome::NotApplied,
                    message: "request not sent: the run was interrupted (Ctrl-C)".to_string(),
                }),
            };
        }
        let name = describe(op);
        let announced = match lost.take() {
            Some(e) => Err(e),
            None if brief && index == 0 => say(format!(
                "\nApplying {total} operation(s):\n  {:>w$}/{total}  {name} ...",
                1,
                w = total.to_string().len()
            )),
            None if brief => say(format!(
                "  {:>w$}/{total}  {name} ...",
                index + 1,
                w = total.to_string().len()
            )),
            None => say(format!("sending {name} ({} of {total})\n", index + 1)),
        };
        if let Err(e) = announced {
            return Applied {
                applied: index,
                failure: Some(Failure {
                    index,
                    outcome: WriteOutcome::NotApplied,
                    message: format!(
                        "request not sent: the progress output could not be written ({e})"
                    ),
                }),
            };
        }
        if let Err(e) = send(client, op, &mut created, &mut known) {
            let outcome = e.write_outcome();
            if brief {
                // The line of this operation is still open.
                let _ = say(" stopped\n".to_string());
            }
            return Applied {
                applied: index + usize::from(outcome == WriteOutcome::Applied),
                failure: Some(Failure {
                    index,
                    outcome,
                    message: e.to_string(),
                }),
            };
        }
        lost = match brief {
            true => say(" done\n".to_string()).err(),
            false => say(format!("applied {name}\n")).err(),
        };
    }
    Applied {
        applied: total,
        failure: None,
    }
}

/// What became of the operation that stopped the run.
fn state_of(outcome: WriteOutcome) -> &'static str {
    match outcome {
        WriteOutcome::NotApplied => "1 failed and was not applied",
        WriteOutcome::Applied => "the last of them was accepted but its answer could not be read",
        WriteOutcome::Unknown => "the outcome of 1 is unknown",
    }
}

/// The closing lines of an applied plan: how many operations took effect,
/// which one failed and how, and every operation that was never sent.
pub fn report(plan: &Plan, applied: &Applied) -> String {
    let total = plan.ops.len();
    // The writes of an API without candidate config need no push. The
    // applied ones are in effect, and one whose outcome is unknown may be.
    // For an API where that was never verified the report says so.
    let sent = &plan.ops[..applied.applied.min(total)];
    let open = applied
        .failure
        .as_ref()
        .filter(|f| f.outcome == WriteOutcome::Unknown)
        .and_then(|f| plan.ops.get(f.index))
        .map(std::slice::from_ref)
        .unwrap_or_default();
    let mut pushed = "Nothing was pushed: scmuggler never pushes config, so review and push the \
                      changes in SCM."
        .to_string();
    if let Some(apis) = tenant_apis_of(sent, Effect::AtOnce) {
        pushed.push_str(&format!(
            " The changes to {apis} need no push and are already in effect."
        ));
    }
    if let Some(api) = tenant_apis_of(open, Effect::AtOnce) {
        pushed.push_str(&format!(
            " The change to {api} whose outcome is unknown needs no push and may already be in \
             effect."
        ));
    }
    if let Some(apis) = tenant_apis_of(sent, Effect::Unknown) {
        pushed.push_str(&format!(
            " The changes to {apis} may already be in effect, and it is not known whether they \
             need a push."
        ));
    }
    if let Some(api) = tenant_apis_of(open, Effect::Unknown) {
        pushed.push_str(&format!(
            " The change to {api} whose outcome is unknown may already be in effect, and it is \
             not known whether it needs a push."
        ));
    }
    if let Some(apis) = tenant_apis_of(sent, Effect::Access) {
        pushed.push_str(&format!(
            " The changes to {apis} change who can do what in the tenant and may already be in \
             effect."
        ));
    }
    if let Some(api) = tenant_apis_of(open, Effect::Access) {
        pushed.push_str(&format!(
            " The change to {api} whose outcome is unknown changes who can do what in the \
             tenant and may already be in effect."
        ));
    }
    if let Some(apis) = tenant_apis_of(sent, Effect::Candidate) {
        pushed.push_str(&format!(
            " The changes to {apis} are in a draft and are not in effect until the draft is \
             published; scmuggler never publishes it, so review and publish it there."
        ));
    }
    if let Some(api) = tenant_apis_of(open, Effect::Candidate) {
        pushed.push_str(&format!(
            " The change to {api} whose outcome is unknown may be in its draft, which is not \
             in effect until it is published."
        ));
    }
    pushed.push('\n');
    let pushed = pushed.as_str();
    let Some(failure) = &applied.failure else {
        return format!("applied all {total} operation(s). {pushed}");
    };
    let failed = plan
        .ops
        .get(failure.index)
        .map(describe)
        .unwrap_or_default();
    let word = match failure.outcome {
        WriteOutcome::NotApplied => "FAILED",
        WriteOutcome::Applied => "UNREAD",
        WriteOutcome::Unknown => "UNKNOWN",
    };
    let state = state_of(failure.outcome);
    let mut out = format!("{word} {failed}: {}\n", printable(&failure.message));
    let unsent = &plan.ops[(failure.index + 1).min(total)..];
    out.push_str(&format!(
        "applied {} of {total} operation(s); {state}; {} not sent\n",
        applied.applied,
        unsent.len()
    ));
    for op in unsent {
        out.push_str(&format!("not sent: {}\n", describe(op)));
    }
    if let Some(missing) = missing_rule(plan, failure) {
        out.push_str(&missing);
    }
    out.push_str(&incomplete_objects(plan, applied, failure));
    if applied.applied > 0 || failure.outcome == WriteOutcome::Unknown {
        out.push_str(pushed);
    }
    out
}

/// The report for stderr when stdout can no longer be written: the progress
/// lines may be lost with it, so the applied operations are named again.
fn unseen_report(plan: &Plan, applied: &Applied, report: &str) -> String {
    let mut out = String::from("the output could not be written; the report follows here\n");
    for op in plan.ops.iter().take(applied.applied) {
        out.push_str(&format!("applied: {}\n", describe(op)));
    }
    out.push_str(report);
    out
}

/// Asks for a `y` on `notices` and reads the answer from `input`.
fn confirmed(plan: &Plan, input: &mut dyn BufRead, notices: &mut dyn Write) -> Result<bool> {
    let mut at_once = match tenant_apis_of(&plan.ops, Effect::AtOnce) {
        Some(apis) => {
            format!(" The operations on {apis} take effect as soon as they are applied.")
        }
        None => String::new(),
    };
    if let Some(apis) = tenant_apis_of(&plan.ops, Effect::Unknown) {
        at_once.push_str(&format!(
            " The operations on {apis} may take effect as soon as they are applied."
        ));
    }
    if let Some(apis) = tenant_apis_of(&plan.ops, Effect::Access) {
        at_once.push_str(&format!(
            " The operations on {apis} change who can do what in the tenant and may take \
             effect as soon as they are applied."
        ));
    }
    if let Some(apis) = tenant_apis_of(&plan.ops, Effect::Candidate) {
        at_once.push_str(&format!(
            " The operations on {apis} change a draft that takes effect when it is published."
        ));
    }
    write!(
        notices,
        "Apply these {} operation(s) to {} (tsg {})?{at_once} [y/N] ",
        plan.ops.len(),
        plan.target.0,
        printable(&plan.target.1)
    )
    .and_then(|()| notices.flush())
    .context("write the confirmation prompt; nothing was sent to the tenant")?;
    let mut answer = String::new();
    input
        .read_line(&mut answer)
        .context("read the confirmation; nothing was sent to the tenant")?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// The collections an import reads from the tenant: the ones the snapshot
/// holds (`held`), and every collection whose objects can name an object of
/// a collection the plan may delete from. Those are the held ones, or the
/// ones `--collection` names among them. A snapshot with fewer collections
/// than the tenant (an older one, or one made with `--collection`) would
/// otherwise let a delete pass while an object that was never read still
/// names the deleted one.
fn collections_to_read(
    held: &[&str],
    named: Option<&[&'static Collection]>,
) -> Vec<&'static Collection> {
    let is_held = |c: &&'static Collection| held.contains(&c.name);
    let may_delete: Vec<&'static Collection> = match named {
        Some(named) => named.iter().copied().filter(is_held).collect(),
        None => client::all_collections().filter(is_held).collect(),
    };
    let referrers = client::referrers_of(&may_delete);
    // A create is refused under a name that the other rulebase of its
    // path, or a collection that shares its names, still holds, so those
    // are read too.
    let collides = |c: &&'static Collection| {
        may_delete.iter().any(|m| {
            let twin = m.other_rulebase().is_some_and(|twin| twin.name == c.name);
            let shares = |g: &&&[&str]| g.contains(&m.name) && g.contains(&c.name);
            twin || client::SHARED_NAMES.iter().any(|g| shares(&g))
        })
    };
    client::all_collections()
        .filter(|c| is_held(c) || referrers.iter().any(|r| r.name == c.name) || collides(c))
        .collect()
}

/// What narrows or renames the scope of an import: the `--map-folder`
/// values, the `--collection` names, and the `--snippet` names.
pub struct Limits<'a> {
    pub map_folders: &'a [String],
    pub collections: &'a [String],
    pub snippets: &'a [String],
    /// Read the tenant with what SCM ships with also when the snapshot
    /// left that content out (`--with-predefined`). Without it the tenant
    /// is read as the snapshot was written.
    pub with_predefined: bool,
    /// Create an object of a converted snapshot also when a folder above or
    /// a snippet of the tenant provides one of its name with other content
    /// (`--override-inherited`).
    pub override_inherited: bool,
    /// Plan a write that names such an object, so it uses the tenant's
    /// object, which is not created (`--use-inherited`).
    pub use_inherited: bool,
    /// Print the short forms of the plan, the progress, and the closing
    /// report (`render_brief`, `report_brief`); `-v` turns it off.
    pub brief: bool,
    /// Import only these folders of the snapshot and, unless
    /// `exact_folders` is set, the folders below them (`--folder`,
    /// `--no-children`).
    pub folders: &'a [String],
    pub exact_folders: bool,
}

/// As `run_for` without `--collection`.
#[cfg(test)]
pub fn run(
    tenant_name: &str,
    from: &str,
    map_folders: &[String],
    mode: Mode,
    connect: &mut diff::Connect,
    out: &mut dyn Write,
    notices: &mut dyn Write,
) -> Result<()> {
    let limits = Limits {
        map_folders,
        collections: &[],
        snippets: &[],
        with_predefined: false,
        override_inherited: false,
        use_inherited: false,
        brief: false,
        folders: &[],
        exact_folders: false,
    };
    run_for(tenant_name, from, &limits, mode, connect, out, notices)
}

/// Prints the plan for importing the snapshot in `from` into the tenant
/// `tenant_name`, and with `Mode::Apply` confirms and sends it. The snapshot
/// is opened before `connect` runs, so a bad path costs no token request,
/// and an `--apply` that cannot be confirmed fails before that. Until the
/// plan is printed and confirmed only list requests are sent. Warnings of
/// the comparison go to `notices`.
#[cfg(test)]
pub fn run_for(
    tenant_name: &str,
    from: &str,
    limits: &Limits,
    mode: Mode,
    connect: &mut diff::Connect,
    out: &mut dyn Write,
    notices: &mut dyn Write,
) -> Result<()> {
    run_saving(tenant_name, from, limits, mode, None, connect, out, notices)
}

/// `run_for`, which for a dry run with `plan_out` also writes the plan to
/// that file once it was printed (`import --plan-out`), for `run_saved`.
#[allow(clippy::too_many_arguments)]
pub fn run_saving(
    tenant_name: &str,
    from: &str,
    limits: &Limits,
    mut mode: Mode,
    plan_out: Option<&Path>,
    connect: &mut diff::Connect,
    out: &mut dyn Write,
    notices: &mut dyn Write,
) -> Result<()> {
    if plan_out.is_some() && !matches!(mode, Mode::DryRun) {
        bail!("--plan-out saves the plan of a dry run and cannot be given with --apply");
    }
    if matches!(mode, Mode::Apply(Consent::Unavailable)) {
        bail!(
            "--apply needs a confirmation: pass --yes, or run it with stdin, stdout, and \
             stderr on a terminal to be asked. Nothing was sent to the tenant"
        );
    }
    let renames = parse_renames(limits.map_folders)?;
    let named = match limits.collections {
        [] => None,
        names => Some(client::select_collections(names).map_err(crate::error::Error::msg)?),
    };
    let (snap, with_children) =
        Snapshot::open(Path::new(from))?.only_folders(limits.folders, limits.exact_folders)?;
    if !with_children {
        writeln!(
            notices,
            "note: {} does not record which folder is below which, so only the named folders \
             are imported",
            snap.shown()
        )?;
    }
    let snap = snap.renamed(&renames)?;
    if let Some(path) = plan_out {
        crate::planfile::prepare(path)?;
    }
    if let (false, Some(named)) = (limits.snippets.is_empty(), &named) {
        if client::snippet_collections(named).is_empty() {
            bail!("{}", diff::NO_SNIPPET_COLLECTION);
        }
    }
    let held_snippets = snap.manifest().snippets.iter().flat_map(|s| &s.exported);
    let held_snippets: Vec<&str> = held_snippets.map(|e| e.name.as_str()).collect();
    if let Some(unknown) = limits
        .snippets
        .iter()
        .find(|name| !held_snippets.contains(&name.as_str()))
    {
        let all: Vec<String> = held_snippets.iter().map(|n| printable(n)).collect();
        bail!(
            "--snippet `{}` is not a snippet that {} holds; names are case-sensitive. \
             Snippets: {}",
            printable(unknown),
            snap.shown(),
            match all.is_empty() {
                true => "(none)".to_string(),
                false => all.join(", "),
            }
        );
    }
    // The tenant is read for the snippets that were named, or else for the
    // ones the snapshot is limited to.
    let limited: &[String] = match limits.snippets {
        [] => &snap.manifest().snippet_filter,
        named => named,
    };
    // The tenant is read for every collection the snapshot holds, also
    // with `--collection`, because an object of another collection can
    // refer to one the plan deletes.
    // A converted snapshot only creates, in its own folders, and holds no
    // snippet. Nothing of it can be deleted or changed, so the folders
    // below its folders are not read for references to what goes, and of a
    // snippet only the rules are read, which say whether a converted rule
    // is already there (`diff::rule_provider`).
    let converted = snap.manifest().converted_from.is_some();
    let collections = collections_to_read(&snap.collections(), named.as_deref());
    let snippet_rules = converted.then(|| {
        client::snippet_collections(&collections)
            .into_iter()
            .filter(|c| c.rulebase().is_some())
            .collect()
    });
    let reading = export::Wanted {
        collections,
        tenant_level: named.as_deref().is_none_or(client::covers_default),
        snippets: snippet_rules,
        tenant_with_folders: snap.limited_with_tenant(),
        only_snippets: Vec::new(),
        parents: snap.defined_parents()?,
        exact_folders: converted,
        predefined: limits.with_predefined || snap.manifest().without_predefined.is_none(),
    }
    .with_snippets(limited);
    let (client, tsg_id) = connect(tenant_name)?;
    // A snapshot with stored secrets is compared with the tenant's stored
    // secrets, and only its import may send that form.
    let keeps_secrets = snap.keeps_secrets();
    let mut client = client.with_stored_secrets(keeps_secrets);
    // A tenant-level API the snapshot does not hold has nothing to compare
    // and nothing to plan, and its listing can be long (the application
    // catalog of the browser), so it is not read, also when `--tenant-api`
    // names it.
    // The subscription still decides whether a product it holds is asked.
    if let Some(entries) = &snap.manifest().tenant {
        client = client.with_compared_apis(entries.iter().map(|e| e.api.clone()).collect());
    }
    // With `--snippet` the folders are chosen by the pull: the ones that
    // list the objects of the named snippets.
    let wanted = match limits.snippets {
        [] => snap.limited_to().map(|(_, folders)| folders),
        _ => None,
    }
    .unwrap_or_default();
    let mut pulled = export::pull(&mut client, &tsg_id, &wanted, &reading, Purpose::Import)
        .with_context(|| format!("read tenant {}", printable(tenant_name)))?;
    let ids = std::mem::take(&mut pulled.ids);
    let tree = std::mem::take(&mut pulled.tree);
    let tenant_secrets = pulled.manifest.tenant_secrets && snap.manifest().tenant_secrets;
    let mut live = Snapshot::pulled(&format!("tenant:{tenant_name}"), pulled)
        .asked_for_folders(!wanted.is_empty())
        .secrets_as(keeps_secrets)
        .tenant_secrets_as(false)
        .tenant_secrets_sent(tenant_secrets);
    // A tenant stores another tenant's stored secret as the literal
    // secret, or refuses it (seen live), so such a secret is never sent:
    // both sides hand it out as the placeholder, and the snapshot side
    // takes the value the user wrote into the snapshot's file of missing
    // secrets where there is one.
    let foreign = snap.manifest().tsg_id != tsg_id;
    let mut values = read_missing_secrets(&snap)?;
    if let Mode::Apply(Consent::Ask(input)) | Mode::Apply(Consent::YesAsking(input)) = &mut mode {
        ask_for_training_files(&snap, &live, &mut **input, &mut values, notices)?;
        if foreign {
            ask_for_uploaded_files(&snap, &live, &mut **input, &mut values, notices)?;
        }
    }
    let given = std::sync::Arc::new(diff::MissingSecrets {
        values,
        foreign,
        records: true,
        ..Default::default()
    });
    if foreign {
        live = live.with_missing_secrets(std::sync::Arc::new(diff::MissingSecrets {
            foreign,
            ..Default::default()
        }));
    }
    let snap = snap
        .with_config_names(&listed_names(&renames, live.manifest()))?
        .tenant_secrets_as(false)
        .tenant_secrets_sent(tenant_secrets)
        .with_missing_secrets(given.clone());
    // A target given by its config name is defined under its listed name.
    let listed: Vec<(String, String)> = renames
        .iter()
        .filter_map(|(_, to)| {
            let entry = live.manifest().folder(to)?;
            Some((to.clone(), entry.listed_as.clone()?))
        })
        .collect();
    let snap = snap.with_listed_definitions(&listed)?;
    // `--tenant-api` limits the tenant side through its client; the snapshot
    // drops the other APIs the same way, so they get no note.
    let snap = snap.with_tenant_apis(client.tenant_apis());
    let scope = (named.as_deref(), limits.snippets);
    let over = match (limits.override_inherited, limits.use_inherited) {
        (true, true) => bail!("--override-inherited and --use-inherited cannot be given together"),
        (true, false) => Inherited::Override,
        (false, true) => Inherited::Use,
        (false, false) => Inherited::Hold,
    };
    let mut plan = match plan_with(&live, &snap, &ids, &tree, scope, over) {
        Ok(plan) => plan,
        Err(e) => {
            // A plan can fail for a secret that is missing, so the places
            // go into the file all the same.
            let _ = write_missing_template(&snap, &given, None, notices);
            return Err(e);
        }
    };
    // A plan that deletes something checks the references from the rules
    // of the locked snippets too, which a tenant read without predefined
    // content did not read: they are read now and the plan is made again.
    let deletes = plan.ops.iter().any(|op| matches!(op, Op::Delete { .. }));
    let unread = unread_locked_snippets(live.manifest());
    if deletes && !unread.is_empty() {
        let rulebases: Vec<&'static Collection> = client::snippet_collections(&reading.collections)
            .into_iter()
            .filter(|c| c.rulebase().is_some())
            .collect();
        let mut read = Vec::new();
        for name in unread {
            let rules = export::read_snippet_rules(&mut client, &name, &rulebases)
                .with_context(|| format!("read tenant {}", printable(tenant_name)))?;
            read.push((name, rules));
        }
        live = live.with_snippet_rules(read);
        plan = plan_with(&live, &snap, &ids, &tree, scope, over)?;
    }
    // Private keys the snapshot does not hold: at a terminal, from the files
    // the user names when asked.
    let asked = match &mut mode {
        Mode::Apply(Consent::Ask(input)) | Mode::Apply(Consent::YesAsking(input)) => {
            Some(&mut **input)
        }
        _ => None,
    };
    let supplied =
        supply_keys(&mut plan, &snap, asked, notices).context("nothing was sent to the tenant")?;
    if supplied > 0 {
        plan = with_keys_given(plan, &given, || {
            plan_with(&live, &snap, &ids, &tree, scope, over)
        })?;
    }
    // A key the user gave in this run, and what `convert` read from a
    // Panorama config, is sent also for a snapshot that says nothing of
    // secrets: a converted side hands out only what `convert` writes.
    let converted = snap.manifest().converted_from.is_some();
    let from_file = !given.filled.lock().unwrap().is_empty();
    if supplied > 0 || ((converted || from_file) && plan.ops.iter().any(sends_stored_secret)) {
        client = client.with_stored_secrets(true);
    }
    note_missing_secrets(&mut plan, &snap, &given, notices)?;
    note_stored_secrets(&mut plan);
    note_keys(&mut plan);
    note_new_passwords(&mut plan);
    for w in &plan.warnings {
        let _ = writeln!(notices, "warning: {w}");
    }
    if let (Some(path), Mode::DryRun) = (plan_out, &mode) {
        print_plan(&plan, limits.brief, out).context("write the plan")?;
        crate::planfile::write(path, &plan, now_secs(), &client.plan_key())?;
        let _ = writeln!(
            notices,
            "plan written to {}; `scmuggler import --tenant {} --apply-plan {}` sends exactly \
             these operations, within {} hours and without reading the tenant again",
            printable(&path.display().to_string()),
            printable(tenant_name),
            printable(&path.display().to_string()),
            crate::planfile::MAX_AGE_SECS / 3600
        );
        return Ok(());
    }
    finish(&plan, mode, &mut client, limits.brief, None, out, notices)
}

/// True when `v` holds a string in the form a tenant stores a secret in.
fn holds_tenant_stored(v: &Value) -> bool {
    match v {
        Value::String(_) => snapshot::is_stored_secret(v),
        Value::Array(members) => members.iter().any(holds_tenant_stored),
        Value::Object(map) => map.values().any(holds_tenant_stored),
        _ => false,
    }
}

/// The values of the snapshot's file of missing secrets, by place: a
/// mapping of texts. No file is no value. An error names the file and
/// never quotes it.
fn read_missing_secrets(snap: &Snapshot) -> Result<BTreeMap<String, String>> {
    let Some(path) = snap
        .dir()
        .map(|dir| dir.join(snapshot::MISSING_SECRETS_FILE))
    else {
        return Ok(BTreeMap::new());
    };
    let shown = printable(&path.display().to_string());
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(e).with_context(|| format!("read {shown}")),
    };
    if !meta.is_file() || meta.len() > (1 << 20) {
        bail!("{shown} is no regular file of at most 1 MiB");
    }
    // The file holds secrets as text, like the config file.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            bail!("{shown} holds secrets and can be read by others; run `chmod 600` on it");
        }
    }
    let text = std::fs::read_to_string(&path).with_context(|| format!("read {shown}"))?;
    if text.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    let parsed = yaml::parse(&text).with_context(|| format!("parse {shown}"))?;
    let Some(fields) = parsed.as_object() else {
        bail!("{shown} is no mapping of places to secrets");
    };
    let mut values = BTreeMap::new();
    for (place, value) in fields.iter() {
        let Some(value) = value.as_str() else {
            bail!("{shown} holds a value that is no text (write each secret in double quotes)");
        };
        values.insert(place.clone(), value.to_string());
    }
    Ok(values)
}

/// Says which secrets came from the file of missing secrets and which
/// are still needed, and writes the places that are needed into the file.
/// Only the objects of this plan count: a secret of an object the tenant
/// already has as the snapshot has it is neither needed nor sent.
fn note_missing_secrets(
    plan: &mut Plan,
    snap: &Snapshot,
    given: &diff::MissingSecrets,
    notices: &mut dyn Write,
) -> Result<()> {
    // Each place carries the label of its object as the plan shows it.
    let sent: BTreeSet<String> = plan
        .ops
        .iter()
        .filter(|op| {
            matches!(
                op,
                Op::Create { .. } | Op::Update { .. } | Op::Complete { .. }
            )
        })
        .flat_map(|op| {
            // A long name is cut in a plan line and whole in the label
            // its place was recorded with.
            let at = at_of(op);
            let whole = at.tenant.as_ref().map(|tenant| {
                format!(
                    "{}/{}",
                    diff::tenant_subject(tenant.api, Some(at.collection)),
                    printable(&at.name)
                )
            });
            [Some(target_label(at)), whole].into_iter().flatten()
        })
        .collect();
    // The objects that get a secret from the file, by name: whoever made
    // the snapshot directory could have put the file there.
    let objects: BTreeSet<String> = given
        .filled
        .lock()
        .unwrap()
        .values()
        .filter(|label| sent.contains(*label))
        .cloned()
        .collect();
    if !objects.is_empty() {
        let more = objects.len().saturating_sub(5);
        let mut names: Vec<String> = objects.iter().take(5).cloned().collect();
        if more > 0 {
            names.push(format!("and {more} more"));
        }
        plan.info.push(format!(
            "{} object(s) are written with a secret from {} of the snapshot, which someone \
             wrote by hand ({}); the plan shows `{}` in its place",
            objects.len(),
            snapshot::MISSING_SECRETS_FILE,
            names.join(", "),
            snapshot::SECRET_SHOWN
        ));
    }
    for op in &plan.ops {
        let (Op::Create { at, body } | Op::Update { at, body, .. }) = op else {
            continue;
        };
        let Some(c) = at
            .tenant
            .as_ref()
            .and_then(|t| scope::api(t.api).and_then(|api| api.collection(at.collection)))
        else {
            continue;
        };
        c.each_asset_mut(&mut body.clone(), &mut |_, asset, named| {
            if let Some(path) = named.get("path").and_then(Value::as_str) {
                plan.info.push(format!(
                    "the file {} is read from this computer and uploaded as the {} of {}",
                    printable(path),
                    asset.what,
                    target_label(at)
                ));
            }
            None
        });
    }
    // The same goes for a file that is read and sent.
    for op in &plan.ops {
        let Op::Create { at, body } = op else {
            continue;
        };
        for path in body
            .get(scope::TRAINING)
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|files| files.values())
            .filter_map(|file| file.get("path")?.as_str())
        {
            plan.info.push(format!(
                "the file {} is read from this computer and sent with the create of {}",
                printable(path),
                target_label(at)
            ));
        }
    }
    // An object that is left out for its secret has a note that starts
    // with its label.
    let labels: BTreeMap<String, String> = given.lacking.lock().unwrap().clone();
    let needed = |key: &str| {
        labels.get(key).is_some_and(|label| {
            plan.notes.iter().any(|note| {
                note.strip_prefix(label.as_str())
                    .is_some_and(|r| r.starts_with(": "))
            })
        })
    };
    let count = write_missing_template(snap, given, Some(&needed), notices)?;
    // A training file has a note of its own, which says what to do.
    if let Some(count) = count.filter(|count| *count > 0) {
        // A converted snapshot is of no tenant: its missing secrets are
        // the ones the conversion could not read.
        let converted = snap.manifest().converted_from.is_some();
        let why = match (converted, given.foreign) {
            (true, _) => {
                "the conversion could not read them (they are not under the default master key)"
            }
            (false, true) => {
                "another tenant stored them, and a tenant does not take a secret another \
                 tenant stored"
            }
            (false, false) => "the snapshot does not hold them in a form a request can carry",
        };
        let file = snap
            .dir()
            .map(|dir| {
                dir.join(snapshot::MISSING_SECRETS_FILE)
                    .display()
                    .to_string()
            })
            .unwrap_or_default();
        plan.info.push(format!(
            "{count} secret(s) of the snapshot cannot be sent ({why}), so their objects are \
             left out, each with a `?` note; write each secret into {} and run the import again",
            printable(&file)
        ));
    }
    Ok(())
}

/// Writes the places that still need a secret into the snapshot's file of
/// missing secrets, each with an empty value, next to the values the file
/// holds, and says so. `needed` limits the places; without it every
/// recorded place counts. Gives the number of places, or `None` when
/// there is none or the snapshot has no directory.
fn write_missing_template(
    snap: &Snapshot,
    given: &diff::MissingSecrets,
    needed: Option<&dyn Fn(&str) -> bool>,
    notices: &mut dyn Write,
) -> Result<Option<usize>> {
    let lacking: Vec<String> = given
        .lacking
        .lock()
        .unwrap()
        .keys()
        .filter(|key| needed.is_none_or(|needed| needed(key)))
        .cloned()
        .collect();
    let Some(dir) = snap.dir().filter(|_| !lacking.is_empty()) else {
        return Ok(None);
    };
    let path = dir.join(snapshot::MISSING_SECRETS_FILE);
    let shown = printable(&path.display().to_string());
    let mut fields = crate::json::Map::new();
    for (place, value) in &given.values {
        fields.insert(place.clone(), Value::from(value.as_str()));
    }
    let mut added = 0;
    for place in &lacking {
        if !given.values.contains_key(place) {
            fields.insert(place.clone(), Value::from(""));
            added += 1;
        }
    }
    if added > 0 {
        write_private(&path, &yaml::emit(&Value::Object(fields)))
            .with_context(|| format!("write {shown}"))?;
    }
    let _ = writeln!(
        notices,
        "note: {} value(s) are needed; {shown} lists their places with an empty value each",
        lacking.len()
    );
    let files = [scope::TRAINING, scope::UPLOADED].map(|key| format!("/{key}."));
    let is_file = |p: &&String| files.iter().any(|f| p.contains(f));
    Ok(Some(lacking.iter().filter(|p| !is_file(p)).count()))
}

/// Writes `text` to `path` as a file only the user can read: into a new
/// file next to it, which then takes its place, so a run that stops half
/// way loses no value the file held, and nothing is written through a
/// link. Whatever is at `path` must be a regular file.
fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.is_file() {
            return Err(std::io::Error::other("the path is no regular file"));
        }
    }
    let mut partial = path.as_os_str().to_owned();
    partial.push(format!(".partial-{}", std::process::id()));
    let partial = std::path::PathBuf::from(partial);
    let _ = std::fs::remove_file(&partial);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let written = options
        .open(&partial)
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .and_then(|()| std::fs::rename(&partial, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&partial);
    }
    written
}

/// True for an operation whose body carries a secret in its stored form.
fn sends_stored_secret(op: &Op) -> bool {
    match op {
        Op::Create { body, .. } | Op::Update { body, .. } | Op::Complete { body, .. } => {
            snapshot::holds_stored_secret(body)
        }
        _ => false,
    }
}

/// Says in the plan how many operations send a stored secret, and that
/// another tenant stored them when the snapshot is not of the target.
fn note_stored_secrets(plan: &mut Plan) {
    // A key the user gave from a file in this run is no secret of the
    // snapshot; its passphrase is in the runtime form.
    let from_a_file = |op: &Op| match op {
        Op::Create { at, body } if at.tenant.is_none() => client::collection_named(at.collection)
            .and_then(|(_, c)| c.keyed)
            .and_then(|k| body.get(k.passphrase))
            .is_some_and(|p| snapshot::supplied_text(p).is_some()),
        _ => false,
    };
    let sending = plan
        .ops
        .iter()
        .filter(|op| sends_stored_secret(op) && !from_a_file(op))
        .count();
    if sending == 0 {
        return;
    }
    plan.info.push(format!(
        "{sending} operation(s) send a secret in the form the snapshot holds it; the plan \
         shows `{}` in its place",
        snapshot::SECRET_SHOWN
    ));
    // Only a secret in the form SCM stored it is one another tenant
    // stored; plain text and a private key are no such secret.
    let stored = plan.ops.iter().any(|op| match op {
        Op::Create { body, .. } | Op::Update { body, .. } | Op::Complete { body, .. } => {
            holds_tenant_stored(body)
        }
        _ => false,
    });
    if stored && plan.source.1 != plan.target.1 {
        plan.info.push(
            "the snapshot's secrets were stored by another tenant, and a tenant does not take \
             a secret another tenant stored; check each of these objects after the import"
                .to_string(),
        );
    }
}

/// The names of the objects of a keyed collection that the snapshot uses
/// through a field that needs the private key (`client::KEY_USERS`), in
/// any folder or snippet it holds.
fn names_used_with_key(snap: &Snapshot) -> Result<BTreeSet<String>> {
    let mut used = BTreeSet::new();
    let manifest = snap.manifest();
    let mut containers: Vec<String> = manifest.folders.iter().map(|f| f.name.clone()).collect();
    if let Some(snippets) = &manifest.snippets {
        containers.extend(snippets.exported.iter().map(|e| snippet_key(&e.name)));
    }
    for container in &containers {
        for (collection, field) in client::KEY_USERS {
            let stored = client::collection_named(collection)
                .and_then(|(_, c)| c.snippet_collection())
                .map_or(*collection, |c| c.name);
            let name = match snippet_of(container) {
                Some(_) => stored,
                None => collection,
            };
            let Some(items) = listing_of(snap, container, name).unwrap_or(None) else {
                continue;
            };
            for item in &items {
                let mut found = Vec::new();
                strings_at(item, field, &mut found);
                used.extend(found.into_iter().map(str::to_string));
            }
        }
    }
    Ok(used)
}

/// The text of a key file: a regular file of at most 1 MiB, checked and
/// read through one handle, so that a FIFO or a device is never read and a
/// file that grows is not read past the limit.
fn read_key_file(path: &Path) -> Result<String> {
    use std::io::Read;
    const LIMIT: u64 = 1024 * 1024;
    let file = client::open_waiting_for_nobody(path)?;
    if !file.metadata()?.is_file() {
        bail!("it is no regular file");
    }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        bail!("it is larger than 1 MiB");
    }
    String::from_utf8(bytes).map_err(|_| crate::error::Error::msg("it is no text file"))
}

/// Reads one line from `input` without its line end.
fn read_line(input: &mut dyn BufRead) -> Result<String> {
    let mut line = String::new();
    input.read_line(&mut line).context("read the answer")?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

/// Reads a passphrase from the terminal with the echo off where `stty`
/// can turn it off (Unix). A test build leaves the terminal alone.
fn read_passphrase(input: &mut dyn BufRead, notices: &mut dyn Write) -> Result<String> {
    // A fixed path, so that no `stty` planted in `PATH` is run.
    let stty = ["/usr/bin/stty", "/bin/stty"]
        .into_iter()
        .find(|path| Path::new(path).is_file());
    let quiet = !cfg!(test)
        && stty.is_some_and(|stty| {
            std::process::Command::new(stty)
                .arg("-echo")
                .status()
                .is_ok_and(|s| s.success())
        });
    if !quiet {
        write!(notices, "(it will be shown as you type) ")
            .and_then(|()| notices.flush())
            .context("write the question")?;
    }
    let line = read_line(input);
    if let (true, Some(stty)) = (quiet, stty) {
        let _ = std::process::Command::new(stty).arg("echo").status();
        let _ = writeln!(notices);
    }
    line
}

/// `body` with the private key of the file at `path` and a passphrase for
/// it: one in the runtime form around a passphrase scmuggler makes for an
/// unencrypted key, or around the one the user types for an encrypted key.
/// An error says what is wrong with the file or the passphrase and quotes
/// neither.
fn key_from_file(
    path: &Path,
    keyed: client::Keyed,
    collection: &str,
    container: &str,
    body: &Value,
    input: &mut dyn BufRead,
    notices: &mut dyn Write,
) -> Result<Value> {
    let shown = printable(&path.display().to_string());
    let text = read_key_file(path).with_context(|| format!("cannot read {shown}"))?;
    let Some(key) = snapshot::key_block_in(&text) else {
        bail!("{shown} holds no PEM private key block");
    };
    if key.starts_with("-----BEGIN OPENSSH") {
        bail!("{shown} holds a key in the OpenSSH form; convert it to PEM (PKCS#8) first");
    }
    // The older PEM form says in a header that the key is encrypted.
    let encrypted =
        key.starts_with("-----BEGIN ENCRYPTED") || key.contains("Proc-Type: 4,ENCRYPTED");
    let passphrase = match encrypted {
        false => snapshot::key_passphrase(&crate::export::random_bytes()?),
        true => {
            write!(notices, "Passphrase of the key in {shown}: ")
                .and_then(|()| notices.flush())
                .context("write the question")?;
            let typed = read_passphrase(input, notices)?;
            if typed.is_empty() || typed.len() > 31 {
                bail!(
                    "the API takes a passphrase of 1 to 31 bytes; encrypt the key under such \
                     a passphrase, or give it unencrypted"
                );
            }
            typed
        }
    };
    let mut with_key = body.clone();
    if let Some(fields) = with_key.as_object_mut() {
        fields.insert(keyed.key.to_string(), Value::from(key));
        fields.insert(
            keyed.passphrase.to_string(),
            Value::from(snapshot::supplied(&passphrase)),
        );
    }
    // What the client would refuse must not reach a printed plan.
    let refused = client::collection_named(collection)
        .and_then(|(_, c)| client::write_refusal_in(c, container_of(container), &with_key));
    if refused.is_some() {
        bail!("the key in {shown} cannot be sent: it is no complete PEM private key of at most 64 KiB");
    }
    Ok(with_key)
}

/// Asks for the training files of each object the tenant lacks and the
/// snapshot gives no file for (`scope::Upload::training`), in order, and
/// puts the paths next to the values of the file of missing secrets. An
/// empty answer leaves the object out, with a note in the plan.
fn ask_for_training_files(
    snap: &Snapshot,
    live: &Snapshot,
    input: &mut dyn BufRead,
    values: &mut BTreeMap<String, String>,
    notices: &mut dyn Write,
) -> Result<()> {
    for api in scope::TENANT_APIS {
        for c in api.collections {
            let Some(parts_of) = c.upload.and_then(|u| u.training) else {
                continue;
            };
            let (Some(wanted), Some(held)) =
                (snap.tenant_listing(api, c)?, live.tenant_listing(api, c)?)
            else {
                continue;
            };
            let held: BTreeSet<String> = held.iter().filter_map(|v| c.key_of(v)).collect();
            for object in &wanted {
                let Some(name) = c.key_of(object).filter(|n| !held.contains(n)) else {
                    continue;
                };
                if c.is_locked(object) {
                    continue;
                }
                for part in parts_of(object) {
                    let place = format!(
                        "tenant {}/{}/{name}/{}.{part}",
                        api.name,
                        c.name,
                        scope::TRAINING
                    );
                    if values.get(&place).is_some_and(|v| !v.trim().is_empty()) {
                        continue;
                    }
                    loop {
                        write!(
                            notices,
                            "Path of the training file ({part}) of {} {} (empty to leave it out): ",
                            c.noun,
                            printable(&name)
                        )
                        .and_then(|()| notices.flush())
                        .context("write the question")?;
                        let answer = read_line(input)?;
                        let typed = answer.trim().trim_matches(['"', '\'']);
                        if typed.is_empty() {
                            break;
                        }
                        let path = typed_path(typed).display().to_string();
                        match client::training_file(&path) {
                            Ok(file) => {
                                values.insert(place, file.path);
                                break;
                            }
                            Err(why) => writeln!(notices, "{why}").context("write the answer")?,
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Asks for each file an object of the snapshot names by an id of the
/// tenant it came from (`scope::Asset`), where the tenant has no file in
/// that place and the file of missing secrets gives none, and puts the
/// paths next to its values. An empty answer leaves the object out, with a
/// note in the plan.
fn ask_for_uploaded_files(
    snap: &Snapshot,
    live: &Snapshot,
    input: &mut dyn BufRead,
    values: &mut BTreeMap<String, String>,
    notices: &mut dyn Write,
) -> Result<()> {
    for api in scope::TENANT_APIS {
        for c in api.collections.iter().filter(|c| !c.assets.is_empty()) {
            let (Some(wanted), Some(held)) =
                (snap.tenant_listing(api, c)?, live.tenant_listing(api, c)?)
            else {
                continue;
            };
            let held: BTreeMap<String, &Value> = held
                .iter()
                .filter_map(|v| Some((c.key_of(v)?, v)))
                .collect();
            for object in &wanted {
                let Some(name) = c.key_of(object) else {
                    continue;
                };
                // A rule that names other things by an id of its tenant is
                // not written, with or without its files.
                if c.is_locked(object)
                    || c.holds_ids(&c.without_assets(object))
                    || c.holds_no_id_at_a_file(object)
                {
                    continue;
                }
                // The object every tenant has one of (a baseline rule) is
                // the tenant's, under the name it has there.
                let standing = held.iter().find(|(_, v)| c.stands(v));
                let name = match (c.stands(object), standing) {
                    (true, Some((theirs, _))) => theirs.clone(),
                    // The tenant has none to change, and none is created.
                    (true, None) => continue,
                    (false, _) => name,
                };
                let theirs: BTreeSet<String> = held
                    .get(&name)
                    .map(|v| c.assets_of(v))
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(at, ..)| at)
                    .collect();
                for (at, asset, _) in c.assets_of(object) {
                    if asset.path.is_empty() {
                        continue;
                    }
                    let place = format!(
                        "tenant {}/{}/{name}/{}.{at}",
                        api.name,
                        c.name,
                        scope::UPLOADED
                    );
                    // Two files of one kind in a rule are told apart by
                    // the member of the list each belongs to.
                    let member = match at.contains('[') {
                        true => format!(", at {}", printable(&at)),
                        false => String::new(),
                    };
                    let readable = |v: &String| client::training_file(v.trim()).is_ok();
                    let given = values.get(&place).is_some_and(readable);
                    if given || theirs.contains(&at) {
                        continue;
                    }
                    loop {
                        write!(
                            notices,
                            "Path of the {} of {} {}{member} (empty to leave it out): ",
                            asset.what,
                            c.noun,
                            printable(&name)
                        )
                        .and_then(|()| notices.flush())
                        .context("write the question")?;
                        let answer = read_line(input)?;
                        let typed = answer.trim().trim_matches(['"', '\'']);
                        if typed.is_empty() {
                            break;
                        }
                        let path = typed_path(typed).display().to_string();
                        match client::training_file(&path) {
                            Ok(file) => {
                                values.insert(place, file.path);
                                break;
                            }
                            Err(why) => writeln!(notices, "{why}").context("write the answer")?,
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// What stands in a planned body for a file that is left out, until the
/// key that holds it is taken away.
const NO_FILE: &str = "\u{0}no file";

/// Takes the keys that name a file and hold `null` out of `v`: the files
/// the planner left out. A body is built from an object as a listing gave
/// it, where a key without a file is not there.
fn without_null_files(v: &mut Value, c: &scope::TenantCollection) {
    match v {
        Value::Object(fields) => {
            fields.retain(|key, child| {
                !(matches!(child, Value::Null) && c.assets.iter().any(|a| a.key == key))
            });
            fields
                .values_mut()
                .for_each(|child| without_null_files(child, c));
        }
        Value::Array(members) => members.iter_mut().for_each(|m| without_null_files(m, c)),
        _ => {}
    }
}

/// A path as someone types it, with `~/` for the home directory.
fn typed_path(typed: &str) -> std::path::PathBuf {
    match (typed.strip_prefix("~/"), std::env::var_os("HOME")) {
        (Some(rest), Some(home)) => Path::new(&home).join(rest),
        _ => std::path::PathBuf::from(typed),
    }
}

/// Puts the private key of a file into each certificate the plan creates
/// without one and that the snapshot uses with its key, in plan order,
/// from the file the user names when asked at a terminal. The export of
/// the API never holds the key of a CA certificate (seen live), and a
/// converted Panorama config holds none at all. An unencrypted key is sent
/// under a passphrase scmuggler makes; for an encrypted one the user gives
/// the passphrase. Without a terminal nothing is asked. Returns how many
/// certificates got a key.
fn supply_keys<'x>(
    plan: &mut Plan,
    snap: &Snapshot,
    asked: Option<&mut (dyn BufRead + 'x)>,
    notices: &mut dyn Write,
) -> Result<usize> {
    let Some(input) = asked else {
        return Ok(0);
    };
    let keyed = |at: &Target| match at.tenant {
        Some(_) => None,
        None => client::collection_named(at.collection).and_then(|(_, c)| c.keyed),
    };
    let bare: Vec<usize> = plan
        .ops
        .iter()
        .enumerate()
        .filter_map(|(i, op)| match op {
            Op::Create { at, body } | Op::Update { at, body, .. } => keyed(at)
                .filter(|k| !body.get(k.key).is_some_and(|k| k.as_str().is_some()))
                .map(|_| i),
            _ => None,
        })
        .collect();
    if bare.is_empty() {
        return Ok(0);
    }
    let used = names_used_with_key(snap)?;
    let mut supplied = 0;
    for i in bare {
        let (Op::Create { at, .. } | Op::Update { at, .. }) = &plan.ops[i] else {
            continue;
        };
        let Some(keyed) = keyed(at) else { continue };
        if !used.contains(&at.name) {
            continue;
        }
        let label = target_label(at);
        let (collection, container) = (at.collection, at.folder.clone());
        let mut first = true;
        // Asked again after a path or passphrase that does not work, so
        // that a typing mistake does not cost the read of the tenant.
        let with_key = loop {
            let question = match first {
                true => format!(
                    "{label} is used with its private key, and the snapshot holds no key for \
                     it. Path of a PEM file with the key (empty to write it without a key): "
                ),
                false => "Path of a PEM file with the key (empty to go on without): ".to_string(),
            };
            first = false;
            write!(notices, "{question}")
                .and_then(|()| notices.flush())
                .context("write the question")?;
            let answer = read_line(input)?;
            let typed = answer.trim().trim_matches(['"', '\'']);
            if typed.is_empty() {
                break None;
            }
            let path = typed_path(typed);
            let (Op::Create { body, .. } | Op::Update { body, .. }) = &plan.ops[i] else {
                break None;
            };
            match key_from_file(&path, keyed, collection, &container, body, input, notices) {
                Ok(with_key) => break Some(with_key),
                Err(why) => writeln!(notices, "{why:#}").context("write the answer")?,
            }
        };
        if let (Some(with_key), Op::Create { body, .. } | Op::Update { body, .. }) =
            (with_key, &mut plan.ops[i])
        {
            *body = with_key;
            supplied += 1;
        }
    }
    Ok(supplied)
}

/// The plan made again now that `plan` holds private keys from files: the
/// certificates with such a key are recorded in `given`, so `replan`
/// leaves in what uses them, and the bodies with the keys go into the new
/// plan. Without this what uses such a certificate waited for a second
/// run.
fn with_keys_given(
    plan: Plan,
    given: &diff::MissingSecrets,
    replan: impl FnOnce() -> Result<Plan>,
) -> Result<Plan> {
    let mut bodies = BTreeMap::new();
    for op in plan.ops {
        let (Op::Create { at, body } | Op::Update { at, body, .. }) = op else {
            continue;
        };
        let keyed = match at.tenant {
            Some(_) => None,
            None => client::collection_named(at.collection).and_then(|(_, c)| c.keyed),
        };
        let from_file = keyed.is_some_and(|k| {
            body.get(k.passphrase)
                .is_some_and(|v| snapshot::supplied_text(v).is_some())
        });
        if from_file {
            given.key_from_file(&at.folder, &at.name);
            bodies.insert((at.folder, at.collection, at.name), body);
        }
    }
    let mut plan = replan()?;
    for op in &mut plan.ops {
        let (Op::Create { at, body } | Op::Update { at, body, .. }) = op else {
            continue;
        };
        if let Some(with_key) = bodies.remove(&(at.folder.clone(), at.collection, at.name.clone()))
        {
            *body = with_key;
        }
    }
    if !bodies.is_empty() {
        bail!(
            "the plan changed after the key files were read: {} certificate(s) with a key from \
             a file are no longer written; nothing was sent to the tenant",
            bodies.len()
        );
    }
    Ok(plan)
}

/// A new random password in the form `snapshot::new_password` makes.
fn fresh_password() -> String {
    let mut random = [0u8; 16];
    for half in random.chunks_mut(8) {
        // `random_bytes` falls back to the standard library's seeds and
        // does not fail.
        let bytes = crate::export::random_bytes().unwrap_or_default();
        half.copy_from_slice(&bytes[..8]);
    }
    snapshot::new_password(&random)
}

/// The creates of `plan` that carry a password scmuggler made, as the
/// entries of the passwords file: where the object is, its collection,
/// its name, and the password.
fn new_passwords(plan: &Plan) -> Vec<Value> {
    let mut entries = Vec::new();
    for op in &plan.ops {
        let Op::Create { at, body } = op else {
            continue;
        };
        let password = match &at.tenant {
            Some(tenant) => crate::scope::api(tenant.api)
                .and_then(|api| api.collections.iter().find(|c| c.name == at.collection))
                .and_then(|c| c.new_secret)
                .and_then(|new| new.made(body)),
            None => client::collection_named(at.collection)
                .and_then(|(_, c)| c.new_secret)
                .and_then(|key| body.get(key))
                .filter(|v| snapshot::is_new_password(v)),
        };
        let Some(password) = password else {
            continue;
        };
        let place = match &at.tenant {
            Some(tenant) => format!("tenant {}", tenant.api),
            None => target_place(at),
        };
        let mut entry = crate::json::Map::new();
        entry.insert("place".to_string(), Value::from(place));
        entry.insert("collection".to_string(), Value::from(at.collection));
        entry.insert("name".to_string(), Value::from(at.name.as_str()));
        entry.insert("password".to_string(), password.clone());
        entries.push(Value::Object(entry));
    }
    entries
}

/// `folder <name>` or `snippet <name>` of a target.
fn target_place(at: &Target) -> String {
    // By the container, not by the text of the label: a folder may be
    // named `snippet x`.
    match snippet_of(&at.folder) {
        Some(snippet) => format!("snippet {}", printable(snippet)),
        None => format!("folder {}", printable(&at.folder)),
    }
}

/// Says in the plan how many objects get a new password.
fn note_new_passwords(plan: &mut Plan) {
    let made = new_passwords(plan).len();
    if made > 0 {
        plan.info.push(format!(
            "{made} object(s) are created with a new random password or key (local users, \
             Prisma SD-WAN IPsec profiles), because the API never gives one out; an apply \
             writes them to a file and names it"
        ));
    }
}

/// Where the passwords file of an apply goes: the current directory. A
/// test build writes none unless the test named a directory with
/// `passwords_into`, so tests leave no files behind.
fn passwords_dir() -> Option<std::path::PathBuf> {
    #[cfg(test)]
    {
        TEST_PASSWORDS_DIR.with(|dir| dir.borrow().clone())
    }
    #[cfg(not(test))]
    {
        Some(std::env::current_dir().unwrap_or_else(|_| ".".into()))
    }
}

#[cfg(test)]
thread_local! {
    static TEST_PASSWORDS_DIR: std::cell::RefCell<Option<std::path::PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// Names the directory the passwords file of this thread's imports goes
/// to.
#[cfg(test)]
pub(crate) fn passwords_into(dir: Option<&Path>) {
    TEST_PASSWORDS_DIR.with(|held| *held.borrow_mut() = dir.map(Path::to_path_buf));
}

/// Writes the passwords scmuggler made for the creates of `plan` to a new
/// file with mode 600 and returns its path, or `None` when the plan made
/// none. It is written before the first request, so no password is lost
/// when the run stops; a create that was not applied is then listed too.
fn write_new_passwords(plan: &Plan) -> Result<Option<std::path::PathBuf>> {
    let entries = new_passwords(plan);
    if entries.is_empty() {
        return Ok(None);
    }
    let tenant: String = plan
        .target
        .0
        .chars()
        .map(|c| match c.is_ascii_alphanumeric() || c == '-' {
            true => c,
            false => '_',
        })
        .collect();
    let Some(dir) = passwords_dir() else {
        return Ok(None);
    };
    let text = crate::yaml::emit(&Value::Array(entries));
    for attempt in 0..100u32 {
        let name = match attempt {
            0 => format!("scmuggler-passwords-{tenant}-{}.yaml", now_secs()),
            n => format!("scmuggler-passwords-{tenant}-{}-{n}.yaml", now_secs()),
        };
        let path = dir.join(name);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(mut file) => {
                let written = file
                    .write_all(text.as_bytes())
                    .and_then(|()| file.sync_all());
                if let Err(e) = written {
                    // No part of a file of passwords is left behind.
                    drop(file);
                    let _ = std::fs::remove_file(&path);
                    return Err(e).with_context(|| {
                        format!("write {}", printable(&path.display().to_string()))
                    });
                }
                return Ok(Some(path));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("create {}", printable(&path.display().to_string())))
            }
        }
    }
    bail!(
        "no free name for the passwords file in {}",
        printable(&dir.display().to_string())
    )
}

/// Says what a request does beyond what its line shows: an update that is a
/// delete and a create, and a delete that takes capacity along.
fn note_effects(plan: &mut Plan) {
    let mut told = Vec::new();
    for op in &plan.ops {
        let c = match (at_of(op), op) {
            (at, Op::Update { .. } | Op::Delete { .. }) if at.tenant.is_none() => {
                client::collection_named(at.collection).map(|(_, c)| c)
            }
            _ => None,
        };
        let label = target_label(at_of(op));
        match (c, op) {
            (Some(c), Op::Update { .. }) if c.recreated => told.push(format!(
                "the API has no update for {label}, so the settings are deleted and created \
                 again; the tenant is without them in between"
            )),
            (Some(c), Op::Delete { .. }) if c.takes_capacity => told.push(format!(
                "the delete of {label} takes the capacity of that region away from the remote \
                 networks in it"
            )),
            _ => {}
        }
    }
    plan.info.extend(told);
}

/// Says which created objects lose entries the API lists and does not
/// take back (`Collection::sent_entries`: the app settings of an agent
/// profile). The body of the create holds none of them, so nothing else
/// in a plan shows that the server sets its defaults there.
fn note_left_entries(plan: &mut Plan, snap: &Snapshot) {
    let mut by_collection: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    for op in &plan.ops {
        let Op::Create { at, .. } = op else { continue };
        if at.tenant.is_some() {
            continue;
        }
        let Some((_, c)) = client::collection_named(at.collection) else {
            continue;
        };
        let Some((path, names, _)) = c.sent_entries else {
            continue;
        };
        let held = listing_of(snap, &at.folder, at.collection)
            .ok()
            .flatten()
            .and_then(|items| {
                items
                    .into_iter()
                    .find(|v| v.get("name").and_then(Value::as_str) == Some(at.name.as_str()))
            });
        let mut entries = held.as_ref();
        for part in path.split('.') {
            entries = entries.and_then(|v| v.get(part));
        }
        let loses = entries.and_then(Value::as_array).is_some_and(|list| {
            list.iter().any(|e| {
                !e.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|n| names.contains(&n))
            })
        });
        if loses {
            by_collection
                .entry(c.name)
                .or_default()
                .push(printable(&at.name));
        }
    }
    for (name, objects) in by_collection {
        let Some((_, c)) = client::collection_named(name) else {
            continue;
        };
        let Some((_, names, what)) = c.sent_entries else {
            continue;
        };
        plan.info.push(format!(
            "note: {} object(s) of {name} are created without the {what} the API lists and does \
             not take back (it takes {} alone); the server sets its defaults for the others, so \
             check them in the tenant ({})",
            objects.len(),
            names.join(", "),
            objects
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
}

/// Says in the plan which objects of a collection with private keys
/// (certificates) are created without one, because the snapshot holds
/// none for them, and how many are deleted with their key. A snapshot
/// cannot tell an object without a key from one whose key it never got
/// (an export that kept no secrets, a key the API refused, a converted
/// Panorama config), and a created object is never updated.
fn note_keys(plan: &mut Plan) {
    let keyed = |at: &Target| match at.tenant {
        Some(_) => None,
        None => client::collection_named(at.collection).and_then(|(_, c)| c.keyed),
    };
    // The tenant holds this certificate with its key and would get another
    // one, which that key does not fit: whatever uses the key would break.
    let text = |v: Option<&Value>| v.is_some_and(|v| v.as_str().is_some());
    // The API never gives out the key of a CA certificate, so nothing
    // says whether the tenant holds one for its CA. A tenant makes its own
    // CA certificates (forward trust, cookies), each with a key only the
    // tenant has, and an import under the name keeps that key (seen
    // live): another CA certificate without its key would not fit it.
    let is_ca = |v: &Value| match v.get("ca") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(word)) => !word.trim().eq_ignore_ascii_case("false") && !word.is_empty(),
        Some(_) => true,
    };
    let (mut held, mut held_cas) = (Vec::new(), Vec::new());
    plan.ops.retain(|op| {
        let Op::Update {
            at, before, body, ..
        } = op
        else {
            return true;
        };
        let Some(k) = keyed(at) else { return true };
        let other = before.get(k.public) != body.get(k.public) && !text(body.get(k.key));
        if other && text(before.get(k.key)) {
            held.push(target_label(at));
            return false;
        }
        if other && (is_ca(before) || is_ca(body)) {
            held_cas.push(target_label(at));
            return false;
        }
        true
    });
    for label in held {
        plan.notes.push(format!(
            "{label}: the snapshot holds another certificate without its private key, and the \
             tenant's has one, which would not fit; not planned (an apply at a terminal asks for \
             the key file of a certificate that is used with its key)"
        ));
    }
    for label in held_cas {
        plan.notes.push(format!(
            "{label}: the snapshot holds another CA certificate under this name and no private \
             key for it (the API never gives out the key of a CA). A tenant makes its own CA \
             certificates, and a key it holds for this one would not fit the other, so the \
             tenant keeps its certificate and what trusted the other CA has to trust this one. \
             To replace it all the same, import the CA in SCM, with its key where it signs; \
             not planned"
        ));
    }
    let (mut bare, mut renewed, mut replaced, mut deleted) =
        (Vec::new(), Vec::new(), Vec::new(), 0);
    for op in &plan.ops {
        match op {
            Op::Create { at, body } => {
                if keyed(at).is_some_and(|k| body.get(k.key).is_none()) {
                    bare.push(printable(&at.name));
                }
            }
            Op::Update {
                at, before, body, ..
            } => {
                let without = |k: client::Keyed| {
                    !body.get(k.key).is_some_and(|k| k.as_str().is_some())
                        && before.get(k.public) != body.get(k.public)
                };
                let Some(k) = keyed(at) else { continue };
                if before.get(k.public) != body.get(k.public) {
                    replaced.push(target_label(at));
                }
                if without(k) {
                    renewed.push(printable(&at.name));
                }
            }
            Op::Delete { at, .. } if keyed(at).is_some() => deleted += 1,
            _ => {}
        }
    }
    if !bare.is_empty() {
        let more = bare.len().saturating_sub(5);
        let mut names = bare[..bare.len().min(5)].join(", ");
        if more > 0 {
            names.push_str(&format!(", and {more} more"));
        }
        plan.info.push(format!(
            "{} certificate(s) are created without a private key, because the snapshot holds \
             none for them ({names}); the API never gives out the key of a CA certificate. \
             An apply from a snapshot at a terminal asks for the key file of each one that \
             something uses with its key, also with --yes; a run without a terminal cannot \
             ask and creates them without their keys. A later import that has the key adds it",
            bare.len()
        ));
    }
    if !replaced.is_empty() {
        plan.info.push(format!(
            "{} certificate(s) are replaced by another certificate under the same name, and \
             everything that names one uses the new certificate from then on: {}",
            replaced.len(),
            replaced.join(", ")
        ));
    }
    if !renewed.is_empty() {
        plan.info.push(format!(
            "{} certificate(s) are replaced by another certificate, and the snapshot holds no \
             private key for them ({}); a key the tenant holds for one (a CA's cannot be read) \
             does not fit the new certificate",
            renewed.len(),
            renewed[..renewed.len().min(5)].join(", ")
        ));
    }
    if deleted > 0 {
        plan.info.push(format!(
            "{deleted} certificate(s) are deleted, and a private key goes with its certificate"
        ));
    }
}

/// Why a write is held back when the object it names is in the snapshot
/// and is not written for a reason its own note gives.
const KEYLESS_CAUSE: &str = "the API refuses such a write; give the key file when an apply at a \
                             terminal asks for it, or import the certificate with its key by \
                             hand, and run the import again";
const NOWHERE_CAUSE: &str = "no object of that name is in the snapshot or in the tenant, and the \
                             field takes nothing else but a few fixed words";
const NOT_WRITTEN_CAUSE: &str = "the snapshot's object of that name is not written by this plan";

/// Seconds since the Unix epoch.
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn print_plan(plan: &Plan, brief: bool, out: &mut dyn Write) -> std::io::Result<()> {
    let text = match brief {
        true => render_brief(plan),
        false => render(plan),
    };
    out.write_all(text.as_bytes()).and_then(|()| out.flush())
}

/// Sends the plan of the file `path` to the tenant `tenant_name`
/// (`import --apply-plan`): the operations a dry run with `--plan-out`
/// printed, in that order, without reading the tenant again. The file must
/// be for this tenant (by `tsg_id`) and at most `planfile::MAX_AGE_SECS`
/// old, and the plan is printed and confirmed as for `--apply`. The checks
/// of the planner are not run again, so a change made in the tenant since
/// the plan was made is not seen: a write that no longer fits is refused by
/// the API and stops the run, and an update overwrites such a change.
pub fn run_saved(
    tenant_name: &str,
    path: &Path,
    consent: Consent,
    brief: bool,
    connect: &mut diff::Connect,
    out: &mut dyn Write,
    notices: &mut dyn Write,
) -> Result<()> {
    if matches!(consent, Consent::Unavailable) {
        bail!(
            "--apply-plan needs a confirmation: pass --yes, or run it with stdin, stdout, and \
             stderr on a terminal to be asked. Nothing was sent to the tenant"
        );
    }
    let text = crate::planfile::read(path)?;
    let shown = printable(&path.display().to_string());
    let in_file = || format!("--apply-plan {shown}");
    // The time in the file is not verified yet; it only saves the token
    // request for a file that is too old either way.
    let claimed = crate::planfile::claimed_time(&text).with_context(in_file)?;
    if let Some(why) = crate::planfile::too_old(claimed, now_secs()) {
        bail!("{why}. Nothing was sent to the tenant");
    }
    let (client, tsg_id) = connect(tenant_name)?;
    let saved = crate::planfile::decode(&text, &client.plan_key()).with_context(in_file)?;
    // The file is signed, so a stored secret in it was planned from a
    // snapshot that holds secrets.
    let mut client = client.with_stored_secrets(saved.plan.ops.iter().any(sends_stored_secret));
    if let Some(why) = crate::planfile::too_old(saved.planned_at, now_secs()) {
        bail!("{why}. Nothing was sent to the tenant");
    }
    let mut plan = saved.plan;
    if plan.target.1 != tsg_id {
        bail!(
            "the plan was made for {} (tsg {}), and tenant {} has tsg {}. Nothing was sent to \
             the tenant",
            printable(&plan.target.0),
            printable(&plan.target.1),
            printable(tenant_name),
            printable(&tsg_id)
        );
    }
    // A plan from before imports stopped sending another tenant's stored
    // secrets may hold one. A tenant keeps such a text as the secret
    // itself, or refuses it (seen live), so it is never sent.
    let foreign_secret = plan.source.1 != plan.target.1
        && plan.ops.iter().any(|op| match op {
            Op::Create { body, .. } | Op::Update { body, .. } | Op::Complete { body, .. } => {
                holds_tenant_stored(body)
            }
            _ => false,
        });
    if foreign_secret {
        bail!(
            "the plan sends a secret that another tenant stored (tsg {}), which this tenant \
             does not take; make the plan again. Nothing was sent to the tenant",
            printable(&plan.source.1)
        );
    }
    // The plan names the tenant it is sent to, whatever name it was made
    // under.
    plan.target.0 = format!("tenant:{}", printable(tenant_name));
    let age = now_secs().saturating_sub(saved.planned_at) / 60;
    let _ = writeln!(
        notices,
        "note: this plan was made {age} minute(s) ago and is sent as it was saved; the tenant \
         is not read again, so a change made there since is not seen. The plan file is moved \
         to {shown}.sent before the first request, so it is sent once"
    );
    let consume = || crate::planfile::consume(path);
    finish(
        &plan,
        Mode::Apply(consent),
        &mut client,
        brief,
        Some(&consume),
        out,
        notices,
    )
}

/// Prints `plan`, and with `Mode::Apply` confirms and sends it and prints
/// the closing report. `before_send` runs after the confirmation and before
/// the first request, and its failure ends the run with nothing sent.
fn finish(
    plan: &Plan,
    mode: Mode,
    client: &mut ScmClient,
    brief: bool,
    before_send: Option<&dyn Fn() -> Result<()>>,
    out: &mut dyn Write,
    notices: &mut dyn Write,
) -> Result<()> {
    let printed = print_plan(plan, brief, out);
    let consent = match mode {
        Mode::DryRun => {
            return match printed {
                Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => {
                    Err(e).context("write the plan")
                }
                _ => Ok(()),
            }
        }
        Mode::Apply(consent) => consent,
    };
    printed.context("write the plan; nothing was sent to the tenant")?;
    if plan.ops.is_empty() {
        return Ok(());
    }
    let agreed = match consent {
        Consent::Yes => true,
        Consent::YesAsking(_) => true,
        Consent::Ask(input) => confirmed(plan, input, notices)?,
        Consent::Unavailable => false,
    };
    if !agreed {
        bail!("not confirmed; nothing was sent to the tenant");
    }
    // The passwords file comes first: when it cannot be written, a saved
    // plan is not spent, and when the plan cannot be spent, no file of
    // passwords for users that were never created is left.
    let passwords = write_new_passwords(plan).context("nothing was sent to the tenant")?;
    if let Some(ready) = before_send {
        if let Err(e) = ready() {
            if let Some(path) = &passwords {
                let _ = std::fs::remove_file(path);
            }
            return Err(e).context("nothing was sent to the tenant");
        }
    }
    if let Some(path) = &passwords {
        let _ = writeln!(
            notices,
            "note: the new passwords of this plan are in {}{}; it lists every local user the \
             plan creates, also one a stopped run did not reach",
            printable(&path.display().to_string()),
            match cfg!(unix) {
                true => " (mode 600)",
                false => " (protect that file: it was made with the directory's default access)",
            }
        );
    }
    let applied = execute_as(plan, client, out, brief);
    let text = match brief {
        true => report_brief(plan, &applied),
        false => report(plan, &applied),
    };
    if out
        .write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .is_err()
    {
        let _ = notices.write_all(unseen_report(plan, &applied, &text).as_bytes());
    }
    match &applied.failure {
        None => Ok(()),
        Some(failure) => bail!(
            "the import stopped at operation {} of {}: {} applied, {}, {} not sent",
            failure.index + 1,
            plan.ops.len(),
            applied.applied,
            state_of(failure.outcome),
            plan.ops.len().saturating_sub(failure.index + 1)
        ),
    }
}

/// The locked snippets that a tenant read without predefined content has
/// attached to a folder and did not read (nor was refused), sorted.
fn unread_locked_snippets(tenant: &Manifest) -> Vec<String> {
    let (Some(data), Some(locked)) = (&tenant.snippets, &tenant.without_predefined) else {
        return Vec::new();
    };
    let attached = data.attached.values().flatten();
    let unread = attached.filter(|n| data.entry(n).is_none() && !data.skipped.contains(n));
    let names: BTreeSet<&String> = unread.filter(|n| locked.contains(n)).collect();
    names.into_iter().cloned().collect()
}

/// Renames for the `--map-folder` targets that are the name the tenant's
/// folders listing shows for a folder (`Prisma Access`) and not the name
/// its config uses (`Shared`), as `--folder` accepts both.
fn listed_names(renames: &[(String, String)], tenant: &Manifest) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    for (_, to) in renames {
        let by_listed_name = tenant
            .folders
            .iter()
            .find(|f| f.listed_as.as_deref() == Some(to.as_str()));
        if let (None, Some(folder)) = (tenant.folder(to), by_listed_name) {
            if !found.iter().any(|(from, _)| from == to) {
                found.push((to.clone(), folder.name.clone()));
            }
        }
    }
    found
}

#[cfg(test)]
mod tests;
