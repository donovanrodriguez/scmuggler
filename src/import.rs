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
const NOT_WRITTEN: &[&str] = &["override_loc", "override_type"];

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

/// Referrers named in one refusal before the rest are counted.
const REFERRERS_SHOWN: usize = 5;

/// `tag` names tags in every collection that has such an array of strings.
static TAG: Reference = Reference {
    field: "tag",
    to: &["tags"],
    peer: false,
    deferrable: false,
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
fn references<'v>(collection: &str, value: &'v Value) -> Vec<(&'static Reference, &'v str)> {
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
}

/// Id and revision of tenant-level objects by API, collection, and name.
pub type TenantIds = BTreeMap<(&'static str, &'static str, String), scope::Known>;

/// The value as a write sends it: in today's canonical form, also when the
/// snapshot was written before an export stripped or sorted a field, and
/// without the fields the request schema does not have.
fn body(c: &Collection, value: &Value) -> Value {
    let mut body = snapshot::canonicalize(vec![value.clone()], c)
        .pop()
        .expect("canonicalize keeps every item");
    if let Some(fields) = body.as_object_mut() {
        for key in NOT_WRITTEN {
            fields.remove(*key);
        }
    }
    c.drop_refused_empties(&mut body);
    body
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
        None => Some(json::to_string(&body(c, value))),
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
pub fn plan_for(
    live: &Snapshot,
    snap: &Snapshot,
    ids: &IdMap,
    tree: &Tree,
    collections: Option<&[&'static Collection]>,
    snippets: &[String],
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
        let (plan, risky) = plan_pass(live, snap, ids, tree, collections, snippets, &held_back)?;
        let before = held_back.len();
        held_back.extend(risky);
        if held_back.len() == before {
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
}

impl HeldBack {
    fn len(&self) -> usize {
        self.rules.len() + self.dependents.len() + self.no_swap.len() + self.kept_holders.len()
    }

    fn extend(&mut self, more: HeldBack) {
        self.rules.extend(more.rules);
        for (key, dependent) in more.dependents {
            self.dependents.entry(key).or_insert(dependent);
        }
        self.no_swap.extend(more.no_swap);
        self.kept_holders.extend(more.kept_holders);
    }
}

/// One pass of `plan_in`. It also gives the rulebase changes found to be
/// risky in this pass, which the next pass holds back.
fn plan_pass(
    live: &Snapshot,
    snap: &Snapshot,
    ids: &IdMap,
    tree: &Tree,
    collections: Option<&[&'static Collection]>,
    snippets: &[String],
    held_back: &HeldBack,
) -> Result<(Plan, HeldBack)> {
    let mut risky = HeldBack::default();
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
        live,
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
    let definition = |name: &str| {
        let named = |v: &&Value| v.get("name").and_then(Value::as_str) == Some(name);
        folder_definitions.iter().find(named)
    };
    let mut new_folders: Vec<(String, String)> = Vec::new();
    for at in created_in(scope::SETUP_FOLDERS) {
        let parent = definition(&at.name)
            .and_then(|v| v.get("parent"))
            .and_then(Value::as_str);
        if let (Some(parent), true) = (parent, snap.manifest().folder(&at.name).is_some()) {
            new_folders.push((at.name.clone(), config_name(parent)));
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
            Item::NotHeld { collection } => {
                notes.push(format!("{collection}: {}", diff::NOT_HELD));
            }
            Item::NotServed { collection } => {
                notes.push(format!("{collection}: {}", diff::not_served(collection)));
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
                notes.push(format!(
                    "{subject}: {}",
                    diff::why_not_compared(why, &shown)
                ));
            }
            Item::SnippetNotCompared {
                snippet,
                collection,
                why,
            } => {
                notes.push(format!(
                    "{}: {}",
                    diff::snippet_subject(snippet, *collection, why),
                    diff::why_not_compared(why, &shown)
                ));
            }
            Item::TenantNotCompared {
                api,
                collection,
                why,
            } => {
                notes.push(format!(
                    "{}: {}",
                    diff::tenant_subject(api, *collection),
                    diff::why_not_compared(why, &shown)
                ));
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
                    body(c, before) == body(c, after)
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
                        body(c, before) == body(c, after)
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
            _ if c.address != Address::Id => Some(String::new()),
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
            let listing = listing_of(side, &folder_key, collection)?.unwrap_or_default();
            let (here, elsewhere) = match in_snippet {
                true => ("snippet", "folder"),
                false => ("folder", "snippet"),
            };
            Ok(listing.iter().any(|v| {
                v.get("name").and_then(Value::as_str) == Some(name.as_str())
                    && v.get(here).and_then(Value::as_str) == Some(place.folder.as_str())
                    && v.get(elsewhere).is_none()
                    && !side.manifest().is_marker(v, &place.folder)
            }))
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
            if snapshot::has_secret_field(body, c.secrets) {
                return Some(format!(
                    "{label}: it holds a secret, which a snapshot never contains, so a write \
                     would be incomplete; not planned (create or change it by hand)"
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
                        while let Some((_, parent)) =
                            new_folders.iter().find(|(n, _)| *n == listed_in)
                        {
                            listed_in = parent.clone();
                        }
                        listing_of(live, &listed_in, c.name)?.unwrap_or_default()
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
                    if let Some(home) = home {
                        if doomed.contains(&(c.name, home, held_as.as_str())) {
                            swapped = Some((home.to_string(), held_as.clone()));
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
                         the tenant's name in the snapshot, or rename the tenant's object",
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
                let body = body(c, value);
                if let Some(note) = unwritable(&body) {
                    note_once(note);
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
                let (old, new) = (body(c, before), body(c, after));
                if old == new {
                    let empties = c
                        .unsent_when_empty
                        .iter()
                        .map(|k| format!("{k} (when empty)"));
                    let left_out: Vec<String> = NOT_WRITTEN
                        .iter()
                        .chain(snapshot::STRIP_KEYS)
                        .chain(c.strip)
                        .map(|k| k.to_string())
                        .chain(empties)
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
                if snapshot::has_secret_field(&old, c.secrets) {
                    note_once(format!(
                        "{label}: the tenant's object holds a secret and the snapshot's does \
                         not, so an update would remove it; not planned (change it by hand)"
                    ));
                    continue;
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
                if c.refs.iter().any(|r| r.deferrable) {
                    let old = body(c, value);
                    let writable = c.writes == Writes::Allowed && unwritable(&old).is_none();
                    sent_old = writable.then(|| as_sent(old));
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
        for folder in &live.manifest().skipped_folders {
            notes.push(format!(
                "{}: {} refused every request for this folder, {unchecked}",
                printable(folder),
                live.shown()
            ));
        }
        for folder in &live.manifest().folders {
            if folder.unavailable.len() > MANY_UNAVAILABLE {
                notes.push(format!(
                    "{}: {} did not list {} collections for this folder ({}, and others), \
                     {unchecked}",
                    printable(&folder.name),
                    live.shown(),
                    folder.unavailable.len(),
                    printable(&folder.unavailable[0]),
                ));
                continue;
            }
            for collection in &folder.unavailable {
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
    for ((_, collection), listing) in after.iter_mut() {
        listing.retain(|(k, _)| !deleted.contains(&(*collection, k)));
        for (k, v) in listing.iter_mut() {
            if let Some(new) = updated.get(&(*collection, &*k)) {
                *v = (*new).clone();
            }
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
    for p in pending.iter().filter(|p| p.kind != Kind::Delete) {
        let at = at_of(&p.op);
        for (reference, name) in references(at.collection, &p.value) {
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
                tenant_read &= has_listing(&before_names, &at.folder, t);
            }
            let resolves = reference
                .to
                .iter()
                .any(|t| !named(&after_names, &at.folder, t, name).is_empty());
            if in_snapshot && tenant_read && !resolves {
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
                // The named object is one this plan decided not to create.
                // The tenant would refuse this write, so the next pass
                // leaves it out as well.
                let cause = not_created.iter().find(|((home, collection, held), _)| {
                    held == name && reference.to.contains(collection) && can_name(&at.folder, home)
                });
                if let Some((_, cause)) = cause.filter(|_| leaves.is_none()) {
                    risky
                        .dependents
                        .entry((at.folder.clone(), at.collection, at.name.clone()))
                        .or_insert(Dependent {
                            field: reference.field,
                            names: name.to_string(),
                            cause: cause.clone(),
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
             leaves in place; keep the snippet attached or remove the reference in the \
             snapshot's source",
            shown_container(&key.folder),
            printable(key.name.as_deref().unwrap_or_default()),
            shown_referrers(found)
        ));
    }
    for p in pending.iter().filter(|p| p.kind == Kind::Delete) {
        let at = at_of(&p.op);
        let Some(found) = referrers.get(&(at.collection, &p.key)) else {
            continue;
        };
        problems.push(format!(
            "cannot delete {}: still referenced by {}, which the plan leaves in place; \
             remove the reference in the snapshot's source or keep the object",
            target_label(at),
            shown_referrers(found)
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
            if !left.eq(right) && !held_places.contains(&place) {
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
                         only when it is created, below the other rules of its folder, so the \
                         order is left as it is",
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
                Address::Whole => false,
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
    let mut delete_of: BTreeMap<(&'static str, &str, &str), usize> = BTreeMap::new();
    for (i, delete) in deletes.iter().enumerate() {
        let at = at_of(&delete.op);
        let twin = collection_named(at.collection).1.other_rulebase();
        if let Some(twin) = twin.filter(|_| snippet_of(&at.folder).is_none()) {
            delete_of.insert((twin.name, at.folder.as_str(), at.name.as_str()), i);
        }
    }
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
            notes.push(format!(
                "{}: {} holds a value this object needs, and the API takes that value once \
                 along a folder's line, so that object is deleted right before this one is \
                 created; if the create fails, the tenant is without either until the import \
                 runs again",
                target_label(at),
                target_label(at_of(&deletes[old].op))
            ));
            ops.push(deletes[old].op.clone());
            brought_forward.insert(old);
        }
        let old = delete_of.get(&(at.collection, at.folder.as_str(), at.name.as_str()));
        if let Some(&old) = old.filter(|_| writes[i].kind == Kind::Create) {
            let from = at_of(&deletes[old].op).collection;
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

    let plan = Plan {
        source: (snap.shown().to_string(), report.b.1.clone()),
        target: (live.shown().to_string(), report.a.1.clone()),
        ops,
        notes,
        warnings: report.warnings,
        tenant_ids: tenant.ids,
        info: tenant.info,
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
        let twin = client::collection_named(old.collection)?
            .1
            .other_rulebase()?;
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
    let as_delete = pair(plan.ops.get(at)?, plan.ops.get(at + 1)?);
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
    live: &Snapshot,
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
        plan_tenant_api(api, report, live, snap, ids, notes, problems, &mut plan)?;
    }
    Ok(plan)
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
    live: &Snapshot,
    snap: &Snapshot,
    ids: &IdMap,
    notes: &mut Vec<String>,
    problems: &mut Vec<String>,
    plan: &mut TenantPlan,
) -> Result<()> {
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
    let mut changes: Vec<TenantChange> = Vec::new();
    let mut nameless: BTreeMap<&'static str, usize> = BTreeMap::new();
    for item in &report.items {
        let (place, key, kind, current, wanted) = match item {
            Item::Added {
                place, key, value, ..
            } => (place, key, Kind::Create, None, Some(value)),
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
        for side in [live, snap] {
            let members = side.tenant_listing(api, of)?.unwrap_or_default();
            let field_of = |_: &str, name: &str, field: &str| -> Option<String> {
                let found = members
                    .iter()
                    .find(|m| of.key_of(m).as_deref() == Some(name))?;
                found.get(field)?.as_str().map(str::to_string)
            };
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
    let mut after: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    let mut written: Vec<&TenantChange> = Vec::new();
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
        // An object is written after the one it names as its parent.
        let parent_of = |name: &str| -> Option<&str> {
            let key = c.parent_key?;
            let change = mine.iter().find(|ch| ch.name == name)?;
            change.wanted?.get(key)?.as_str()
        };
        let depth = |name: &str| -> usize {
            let (mut at, mut depth) = (name, 0);
            while let Some(parent) = parent_of(at).filter(|_| depth <= mine.len()) {
                at = parent;
                depth += 1;
            }
            depth
        };
        let mut order: Vec<(usize, &TenantChange)> =
            mine.iter().map(|ch| (depth(ch.name), *ch)).collect();
        order.sort_by_key(|(depth, ch)| (*depth, ch.name));
        mine = order.into_iter().map(|(_, ch)| ch).collect();
        for change in mine {
            let wanted = change
                .wanted
                .expect("a create or update has the wanted object");
            let label = label(c, change.name);
            let verb = match change.kind {
                Kind::Create => "create",
                _ => "update",
            };
            if c.is_locked(wanted) || change.current.is_some_and(|v| c.is_locked(v)) {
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
            if c.has_secret(wanted) {
                notes.push(format!(
                    "{label}: it holds a secret, which a snapshot never contains, so a write \
                     would be incomplete; not planned (create or change it by hand)"
                ));
                continue;
            }
            if change.kind == Kind::Update && change.current.is_some_and(|v| c.has_secret(v)) {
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
            if !same_tenant && c.holds_ids(wanted) {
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
            let mut body = c.sent_for(update, &c.canonical_one(wanted.clone()));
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
            if let Err(why) = c.write_body(wanted, &|_, _| Some((String::new(), None))) {
                notes.push(format!(
                    "{label}: a write request cannot carry this object ({why}); not planned"
                ));
                continue;
            }
            // A reference that needs the id of an object this plan creates
            // can be filled only when the answer to that create gives the id.
            let unanswered = c.referenced(wanted).into_iter().find(|(reference, name)| {
                reference.targets().any(|to| {
                    let target = api.collection(to);
                    to != c.name
                        && holds(to, name, &after)
                        && !in_tenant(to, name)
                        && target.is_some_and(|t| t.create_reply == scope::Reply::Ignored)
                })
            });
            if let Some((reference, name)) = unanswered {
                notes.push(format!(
                    "{label}: names `{}` of {}, which this plan creates, and the answer to that \
                     create gives no id to name it by; run the import again after this plan was \
                     applied; the {verb} is not planned",
                    printable(name),
                    diff::tenant_subject(api.name, Some(reference.to))
                ));
                continue;
            }
            // A name that two of the collections a reference can point
            // into hold does not say which object is meant.
            let twice = c.referenced(wanted).into_iter().find(|(reference, name)| {
                let homes = reference.targets().filter(|to| holds(to, name, &after));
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
                // An object that names one of its own collection is ordered
                // by `parent_key`.
                if reference.to == c.name {
                    return false;
                }
                let home = reference.targets().find(|to| holds(to, name, &after));
                match home {
                    None => true,
                    Some(to) => in_tenant(to, name) && !usable_in(api, ids, to, name),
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
                let old = c.sent_for(true, &c.canonical_one(current.clone()));
                // A value the update request marks read-only inside a key
                // it sends: the update would carry the changed value.
                let fixed = c.fixed_differences(
                    &c.canonical_one(wanted.clone()),
                    &c.canonical_one(current.clone()),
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
                // A key a create sends and an update does not cannot be
                // changed on an object that exists.
                if let Some(changeable) = c.update_sends {
                    let created = c.sent(&c.canonical_one(wanted.clone()));
                    let existing = c.sent(&c.canonical_one(current.clone()));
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
                    let sendable = c.sent_for(true, &c.canonical_one(wanted.clone()));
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
                if old == body {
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
            match c.after_deletes {
                true => plan.late.push(op),
                false => plan.writes.push(op),
            }
            written.push(change);
        }
        after.insert(c.name, names);
    }

    // Deletes, the last collection first.
    let deleting: BTreeSet<(&'static str, &str)> = changes
        .iter()
        .filter(|ch| ch.kind == Kind::Delete)
        .map(|ch| (ch.c.name, ch.name))
        .collect();
    // The objects the snapshot lacks that stay in the tenant all the same,
    // because the tool never deletes them. What belongs to such an object
    // (`within`) stays with it: the snapshot says nothing about the parent,
    // so its lack of the children is no statement about them either.
    let staying: BTreeSet<(&'static str, &str)> = changes
        .iter()
        .filter(|ch| ch.kind == Kind::Delete)
        .filter(|ch| {
            !ch.c.deletes
                || ch.current.is_some_and(|v| ch.c.is_locked(v))
                || held_back(ch.c, ch.name).is_some()
                || !ch.c.name_ok(ch.name)
        })
        .map(|ch| (ch.c.name, ch.name))
        .collect();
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
            if change.current.is_some_and(|v| c.is_locked(v)) {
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
                        .any(|(r, n)| r.names(c.name) && *n == change.name);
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
                    if deleting.contains(&(referrer.name, name)) {
                        continue;
                    }
                    // A write that names an object the plan deletes is never
                    // planned, so a written referrer no longer names it.
                    let rewritten = written
                        .iter()
                        .any(|w| std::ptr::eq(w.c, referrer) && w.name == name);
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
    Ok(())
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
    let Some(c) = api.collection(collection) else {
        return false;
    };
    ids.revisions(api.name, collection, name)
        .last()
        .is_some_and(|l| c.usable_id(&l.id))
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

/// The plan as text. The same plan always gives the same bytes. Everything
/// that comes from a snapshot or a tenant goes through `printable`.
pub fn render(plan: &Plan) -> String {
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
                let reduced = plan.ops.iter().find_map(|later| match later {
                    Op::Complete {
                        at: same, left_out, ..
                    } if same == at => Some(format!(
                        " (without {}; completed below)",
                        shown_left_out(left_out)
                    )),
                    _ => None,
                });
                out.push_str(&format!(
                    "create {label}{}{}\n",
                    folder_place(at),
                    reduced.unwrap_or_default()
                ));
                out.push_str(&indented(&yaml::emit(body), "+"));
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
                let text = linediff::unified(&yaml::emit(before), &yaml::emit(body), CONTEXT_LINES);
                out.push_str(&indented(&text, ""));
            }
            Op::Update {
                at, before, body, ..
            } => {
                counts[1] += 1;
                out.push_str(&format!("update {label}{}\n", folder_place(at)));
                let text = linediff::unified(&yaml::emit(before), &yaml::emit(body), CONTEXT_LINES);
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
        let to = api.collection(collection)?;
        known.get(&(api.name, to.name, name.to_string())).cloned()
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
            let body = c
                .write_body(body, &|collection, name| lookup(known, collection, name))
                .map_err(ClientError::BadArgument)?;
            if let Some(stored) = client.tenant_create_in(api, c, parent, &body)? {
                record(known, &stored);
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
            (Address::Name, Container::Folder(folder)) => client.delete_named(c, folder, &at.name),
            (Address::Name, Container::Snippet(_)) => Err(ClientError::BadArgument(
                "the collection has no delete request for a snippet".to_string(),
            )),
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
pub fn execute(plan: &Plan, client: &mut ScmClient, progress: &mut dyn Write) -> Applied {
    let total = plan.ops.len();
    let mut created = Created::new();
    let mut known = plan.tenant_ids.clone();
    let mut say = |line: String| {
        progress
            .write_all(line.as_bytes())
            .and_then(|()| progress.flush())
    };
    let mut lost: Option<std::io::Error> = None;
    for (index, op) in plan.ops.iter().enumerate() {
        let name = describe(op);
        let announced = match lost.take() {
            Some(e) => Err(e),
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
            return Applied {
                applied: index + usize::from(outcome == WriteOutcome::Applied),
                failure: Some(Failure {
                    index,
                    outcome,
                    message: e.to_string(),
                }),
            };
        }
        lost = say(format!("applied {name}\n")).err();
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
    };
    run_for(tenant_name, from, &limits, mode, connect, out, notices)
}

/// Prints the plan for importing the snapshot in `from` into the tenant
/// `tenant_name`, and with `Mode::Apply` confirms and sends it. The snapshot
/// is opened before `connect` runs, so a bad path costs no token request,
/// and an `--apply` that cannot be confirmed fails before that. Until the
/// plan is printed and confirmed only list requests are sent. Warnings of
/// the comparison go to `notices`.
pub fn run_for(
    tenant_name: &str,
    from: &str,
    limits: &Limits,
    mode: Mode,
    connect: &mut diff::Connect,
    out: &mut dyn Write,
    notices: &mut dyn Write,
) -> Result<()> {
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
    let snap = Snapshot::open(Path::new(from))?.renamed(&renames)?;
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
    let reading = export::Wanted {
        collections: collections_to_read(&snap.collections(), named.as_deref()),
        tenant_level: named.as_deref().is_none_or(client::covers_default),
        snippets: None,
        tenant_with_folders: snap.limited_with_tenant(),
        only_snippets: Vec::new(),
    }
    .with_snippets(limited);
    let (mut client, tsg_id) = connect(tenant_name)?;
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
    let live = Snapshot::pulled(&format!("tenant:{tenant_name}"), pulled);
    let snap = snap.with_config_names(&listed_names(&renames, live.manifest()))?;
    // A target given by its config name is defined under its listed name.
    let listed: Vec<(String, String)> = renames
        .iter()
        .filter_map(|(_, to)| {
            let entry = live.manifest().folder(to)?;
            Some((to.clone(), entry.listed_as.clone()?))
        })
        .collect();
    let snap = snap.with_listed_definitions(&listed)?;
    let plan = plan_for(&live, &snap, &ids, &tree, named.as_deref(), limits.snippets)?;
    for w in &plan.warnings {
        let _ = writeln!(notices, "warning: {w}");
    }
    let printed = out
        .write_all(render(&plan).as_bytes())
        .and_then(|()| out.flush());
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
        Consent::Ask(input) => confirmed(&plan, input, notices)?,
        Consent::Unavailable => false,
    };
    if !agreed {
        bail!("not confirmed; nothing was sent to the tenant");
    }
    let applied = execute(&plan, &mut client, out);
    let text = report(&plan, &applied);
    if out
        .write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .is_err()
    {
        let _ = notices.write_all(unseen_report(&plan, &applied, &text).as_bytes());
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
mod tests {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::client::ScmClient;
    use crate::client::EXPORT_PATHS;
    use crate::export::Pulled;
    use crate::http::fake::FakeTransport;
    use crate::http::Method;
    use crate::json::json;
    use crate::scratch::Scratch;
    use crate::snapshot::{self, FolderEntry};

    type Files = Vec<(&'static str, &'static str, Vec<Value>)>;

    fn id(n: u32) -> String {
        format!("{n:08x}-0000-4000-8000-000000000000")
    }

    fn manifest(tsg: &str, folders: &[&str]) -> Manifest {
        let names = |ordered_only: bool| {
            client::default_collections()
                .filter(|c| c.ordered || !ordered_only)
                .map(|c| c.name.to_string())
                .collect()
        };
        Manifest {
            tsg_id: tsg.to_string(),
            exported_at: "2026-12-04T00:00:00Z".to_string(),
            tool_version: "0.1.0".to_string(),
            folders: folders.iter().map(|f| FolderEntry::plain(f)).collect(),
            skipped_folders: Vec::new(),
            filter: Vec::new(),
            ordered_collections: names(true),
            collections: names(false),
            before_discovery: false,
            snippets: None,
            tenant: None,
            converted_from: None,
            snippet_filter: Vec::new(),
        }
    }

    /// A side held in memory, as a pull returns it: every collection of
    /// every folder has a listing (empty unless given), ids are recorded
    /// from the raw items, and the items are canonicalized.
    fn side_with(shown: &str, manifest: Manifest, files: Files) -> (Snapshot, IdMap) {
        side_with_snippets(shown, manifest, files, Vec::new())
    }

    /// As `side_with`, plus the rules of the snippets the manifest names.
    fn side_with_snippets(
        shown: &str,
        manifest: Manifest,
        files: Files,
        snippet_rules: Vec<(&str, Vec<Value>)>,
    ) -> (Snapshot, IdMap) {
        let security = client::SNIPPET_SECURITY_RULES;
        let rules = snippet_rules.into_iter().map(|(n, r)| (n, security, r));
        side_with_snippet_files(shown, manifest, files, rules.collect())
    }

    /// As `side_with_snippets`, with the rule collection of each snippet
    /// file named.
    fn side_with_snippet_files(
        shown: &str,
        manifest: Manifest,
        files: Files,
        snippet_rules: Vec<(&str, &'static str, Vec<Value>)>,
    ) -> (Snapshot, IdMap) {
        let mut ids = IdMap::default();
        let mut canonical = Vec::new();
        for (name, collection, rules) in snippet_rules {
            let c = collection_named(collection).1;
            let dir = snapshot::snippet_dir(name);
            ids.record(c.name, "", &rules);
            canonical.push((dir, c.name, snapshot::canonicalize(rules, c)));
        }
        for folder in &manifest.folders {
            // A collection read on request is held only when the manifest
            // names it.
            for c in client::all_collections().filter(|c| manifest.may_hold(c.name)) {
                if folder.unavailable.iter().any(|u| u == c.name) {
                    continue;
                }
                let items = files
                    .iter()
                    .find(|(f, n, _)| *f == folder.name && *n == c.name)
                    .map(|(_, _, items)| items.clone())
                    .unwrap_or_default();
                // As an export does: a marker's id is kept apart.
                let (markers, others): (Vec<Value>, Vec<Value>) = items
                    .iter()
                    .cloned()
                    .partition(|i| c.ordered && manifest.is_marker(i, &folder.name));
                ids.record(c.name, &folder.name, &others);
                ids.record_markers(c.name, &folder.name, &markers);
                canonical.push((folder.dir.clone(), c.name, snapshot::canonicalize(items, c)));
            }
        }
        let pulled = Pulled {
            manifest,
            files: canonical,
            ids: IdMap::default(),
            tree: Tree::default(),
            warnings: Vec::new(),
            tenant_warnings: Vec::new(),
            refused_parents: Vec::new(),
        };
        (Snapshot::pulled(shown, pulled), ids)
    }

    fn live(folders: &[&str], files: Files) -> (Snapshot, IdMap) {
        side_with("tenant:lab", manifest("tsg-lab", folders), files)
    }

    fn snap(folders: &[&str], files: Files) -> Snapshot {
        side_with("snap", manifest("tsg-src", folders), files).0
    }

    /// The tree most tests mean: each folder of the tenant is the child of
    /// the one listed before it.
    fn chain(live: &Snapshot) -> Tree {
        let names: Vec<&str> = live
            .manifest()
            .folders
            .iter()
            .map(|f| f.name.as_str())
            .collect();
        let pairs: Vec<(&str, &str)> = names.windows(2).map(|w| (w[1], w[0])).collect();
        Tree::from_pairs(&pairs)
    }

    fn planned(live: &(Snapshot, IdMap), snap: &Snapshot) -> Plan {
        plan(&live.0, snap, &live.1, &chain(&live.0)).unwrap()
    }

    fn refused(live: &(Snapshot, IdMap), snap: &Snapshot) -> String {
        plan(&live.0, snap, &live.1, &chain(&live.0))
            .unwrap_err()
            .to_string()
    }

    /// `A` and `B` (and any other name) are children of `All`.
    fn siblings(names: &[&'static str]) -> Tree {
        let pairs: Vec<(&str, &str)> = names.iter().map(|n| (*n, "All")).collect();
        Tree::from_pairs(&pairs)
    }

    fn planned_in(live: &(Snapshot, IdMap), snap: &Snapshot, tree: &Tree) -> Plan {
        plan(&live.0, snap, &live.1, tree).unwrap()
    }

    fn refused_in(live: &(Snapshot, IdMap), snap: &Snapshot, tree: &Tree) -> String {
        plan(&live.0, snap, &live.1, tree).unwrap_err().to_string()
    }

    /// A side whose files are taken as they are, as a snapshot directory
    /// written by an older version is.
    fn raw_side(shown: &str, manifest: Manifest, files: Files) -> Snapshot {
        let mut raw = Vec::new();
        for folder in &manifest.folders {
            for c in client::default_collections() {
                let items = files
                    .iter()
                    .find(|(f, n, _)| *f == folder.name && *n == c.name)
                    .map(|(_, _, items)| items.clone())
                    .unwrap_or_default();
                raw.push((folder.dir.clone(), c.name, items));
            }
        }
        let files = raw;
        Snapshot::pulled(
            shown,
            Pulled {
                manifest,
                files,
                ids: IdMap::default(),
                tree: Tree::default(),
                warnings: Vec::new(),
                tenant_warnings: Vec::new(),
                refused_parents: Vec::new(),
            },
        )
    }

    /// One short line per operation, in plan order.
    fn brief(plan: &Plan) -> Vec<String> {
        plan.ops
            .iter()
            .map(|op| {
                let at = at_of(op);
                let label = format!("{}/{}/{}", at.folder, at.collection, at.name);
                match op {
                    Op::Create { .. } => format!("create {label}"),
                    Op::Update { .. } | Op::Complete { .. } => format!("update {label}"),
                    Op::Delete { .. } => format!("delete {label}"),
                    Op::Move {
                        to: Anchor::Top, ..
                    } => format!("move {label} top"),
                    Op::Move {
                        to: Anchor::After { name, .. },
                        ..
                    } => format!("move {label} after {name}"),
                }
            })
            .collect()
    }

    fn address(n: u32, name: &str, folder: &str, ip: &str) -> Value {
        json!({"id": (id(n)), "name": name, "folder": folder, "ip_netmask": ip})
    }

    fn tag(n: u32, name: &str, folder: &str) -> Value {
        json!({"id": (id(n)), "name": name, "folder": folder, "color": "Red"})
    }

    fn strings(items: &[&str]) -> Value {
        Value::Array(items.iter().map(|m| Value::from(*m)).collect())
    }

    fn group(n: u32, name: &str, folder: &str, members: &[&str]) -> Value {
        let members: Vec<Value> = members.iter().map(|m| Value::from(*m)).collect();
        json!({"id": (id(n)), "name": name, "folder": folder, "static": members})
    }

    fn rule(n: u32, name: &str, folder: &str) -> Value {
        json!({"id": (id(n)), "name": name, "folder": folder, "action": "allow",
               "source": ["any"], "destination": ["any"], "service": ["any"]})
    }

    #[test]
    fn the_same_config_on_both_sides_gives_an_empty_plan() {
        let files: Files = vec![
            (
                "Shared",
                "addresses",
                vec![address(1, "web", "Shared", "10.0.0.1/32")],
            ),
            (
                "Shared",
                "security-rules",
                vec![rule(2, "allow", "Shared"), rule(3, "deny", "Shared")],
            ),
        ];
        let live = live(&["Shared"], files.clone());
        let plan = planned(&live, &snap(&["Shared"], files));
        assert!(plan.ops.is_empty() && plan.notes.is_empty(), "{plan:?}");
        assert_eq!(
            render(&plan),
            "import snap (tsg tsg-src) into tenant:lab (tsg tsg-lab)\n\
             nothing to do: the tenant matches the snapshot\n"
        );
    }

    #[test]
    fn an_add_a_change_and_a_removal_become_create_update_and_delete() {
        let live = live(
            &["Shared"],
            vec![(
                "Shared",
                "addresses",
                vec![
                    address(1, "db", "Shared", "10.0.0.2/32"),
                    address(2, "old", "Shared", "10.0.0.3/32"),
                ],
            )],
        );
        let snap = snap(
            &["Shared"],
            vec![(
                "Shared",
                "addresses",
                vec![
                    address(9, "db", "Shared", "10.0.0.9/32"),
                    address(8, "web", "Shared", "10.0.0.1/32"),
                ],
            )],
        );
        let plan = planned(&live, &snap);
        let at = |name: &str| Target {
            collection: "addresses",
            folder: "Shared".to_string(),
            name: name.to_string(),
            tenant: None,
        };
        assert_eq!(
            plan.ops,
            vec![
                Op::Update {
                    at: at("db"),
                    id: id(1),
                    before: json!({"name": "db", "folder": "Shared", "ip_netmask": "10.0.0.2/32"}),
                    body: json!({"name": "db", "folder": "Shared", "ip_netmask": "10.0.0.9/32"}),
                },
                Op::Create {
                    at: at("web"),
                    body: json!({"name": "web", "folder": "Shared", "ip_netmask": "10.0.0.1/32"}),
                },
                Op::Delete {
                    at: at("old"),
                    id: id(2),
                },
            ]
        );
    }

    #[test]
    fn the_plan_text_is_exact_and_the_same_on_every_run() {
        let build = |reversed: bool| {
            let mut addresses = vec![
                address(1, "db", "Shared", "10.0.0.2/32"),
                address(2, "old", "Shared", "10.0.0.3/32"),
            ];
            let mut wanted = vec![
                address(9, "db", "Shared", "10.0.0.9/32"),
                address(8, "web", "Shared", "10.0.0.1/32"),
            ];
            if reversed {
                addresses.reverse();
                wanted.reverse();
            }
            let live = live(
                &["Shared"],
                vec![
                    ("Shared", "addresses", addresses),
                    (
                        "Shared",
                        "security-rules",
                        vec![rule(3, "a", "Shared"), rule(4, "b", "Shared")],
                    ),
                ],
            );
            let snap = snap(
                &["Shared"],
                vec![
                    ("Shared", "addresses", wanted),
                    (
                        "Shared",
                        "security-rules",
                        vec![rule(4, "b", "Shared"), rule(3, "a", "Shared")],
                    ),
                ],
            );
            render(&planned(&live, &snap))
        };
        let text = build(false);
        assert_eq!(
            text,
            "import snap (tsg tsg-src) into tenant:lab (tsg tsg-lab)\n\
             update Shared/addresses/db\n\
             \x20 @@ -1,3 +1,3 @@\n\
             \x20  folder: Shared\n\
             \x20 -ip_netmask: 10.0.0.2/32\n\
             \x20 +ip_netmask: 10.0.0.9/32\n\
             \x20  name: db\n\
             create Shared/addresses/web\n\
             \x20 +folder: Shared\n\
             \x20 +ip_netmask: 10.0.0.1/32\n\
             \x20 +name: web\n\
             move   Shared/security-rules/a: after b\n\
             delete Shared/addresses/old\n\
             plan: 1 to create, 1 to update, 1 to move, 1 to delete\n"
        );
        assert_eq!(build(false), text);
        assert_eq!(build(true), text);
    }

    /// `tags` comes after `addresses` in `EXPORT_PATHS`, and a group can
    /// hold a group, so the order follows the references and not only the
    /// collection order.
    #[test]
    fn creates_come_after_the_creates_they_refer_to() {
        let live = live(&["Shared"], Vec::new());
        let mut web = address(1, "web", "Shared", "10.0.0.1/32");
        web.as_object_mut()
            .unwrap()
            .insert("tag".to_string(), json!(["prod"]));
        let mut allow = rule(5, "allow", "Shared");
        allow
            .as_object_mut()
            .unwrap()
            .insert("source".to_string(), json!(["outer"]));
        let snap = snap(
            &["Shared"],
            vec![
                ("Shared", "addresses", vec![web]),
                (
                    "Shared",
                    "address-groups",
                    vec![
                        group(2, "inner", "Shared", &["web"]),
                        group(3, "a-outer", "Shared", &["inner"]),
                        group(6, "outer", "Shared", &["a-outer"]),
                    ],
                ),
                ("Shared", "tags", vec![tag(4, "prod", "Shared")]),
                ("Shared", "security-rules", vec![allow]),
            ],
        );
        assert_eq!(
            brief(&planned(&live, &snap)),
            [
                "create Shared/tags/prod",
                "create Shared/addresses/web",
                "create Shared/address-groups/inner",
                "create Shared/address-groups/a-outer",
                "create Shared/address-groups/outer",
                "create Shared/security-rules/allow",
                "move Shared/security-rules/allow top",
            ]
        );
    }

    #[test]
    fn deletes_run_in_reverse_order_referrers_first() {
        let mut web = address(1, "web", "Shared", "10.0.0.1/32");
        web.as_object_mut()
            .unwrap()
            .insert("tag".to_string(), json!(["prod"]));
        let mut allow = rule(5, "allow", "Shared");
        allow
            .as_object_mut()
            .unwrap()
            .insert("source".to_string(), json!(["outer"]));
        let live = live(
            &["Shared"],
            vec![
                ("Shared", "addresses", vec![web]),
                (
                    "Shared",
                    "address-groups",
                    vec![
                        group(2, "inner", "Shared", &["web"]),
                        group(3, "outer", "Shared", &["inner"]),
                    ],
                ),
                ("Shared", "tags", vec![tag(4, "prod", "Shared")]),
                ("Shared", "security-rules", vec![allow]),
            ],
        );
        assert_eq!(
            brief(&planned(&live, &snap(&["Shared"], Vec::new()))),
            [
                "delete Shared/security-rules/allow",
                "delete Shared/address-groups/outer",
                "delete Shared/address-groups/inner",
                "delete Shared/addresses/web",
                "delete Shared/tags/prod",
            ]
        );
    }

    /// An update that drops a reference runs before the delete of what it
    /// referred to, and a create runs before the update that refers to it.
    #[test]
    fn updates_run_before_deletes_and_after_the_creates_they_need() {
        let live = live(
            &["Shared"],
            vec![
                (
                    "Shared",
                    "addresses",
                    vec![address(1, "old", "Shared", "10.0.0.1/32")],
                ),
                (
                    "Shared",
                    "address-groups",
                    vec![group(2, "g", "Shared", &["old"])],
                ),
            ],
        );
        let snap = snap(
            &["Shared"],
            vec![
                (
                    "Shared",
                    "addresses",
                    vec![address(7, "znew", "Shared", "10.0.0.2/32")],
                ),
                (
                    "Shared",
                    "address-groups",
                    vec![group(2, "g", "Shared", &["znew"])],
                ),
            ],
        );
        assert_eq!(
            brief(&planned(&live, &snap)),
            [
                "create Shared/addresses/znew",
                "update Shared/address-groups/g",
                "delete Shared/addresses/old",
            ]
        );
    }

    #[test]
    fn a_delete_of_an_object_a_remaining_object_refers_to_is_refused() {
        let nameless = json!({"folder": "Shared", "static": ["old"]});
        let live = live(
            &["Shared"],
            vec![
                (
                    "Shared",
                    "addresses",
                    vec![
                        address(1, "old", "Shared", "10.0.0.1/32"),
                        address(3, "gone", "Shared", "10.0.0.3/32"),
                    ],
                ),
                (
                    "Shared",
                    "address-groups",
                    vec![group(2, "g", "Shared", &["old"]), nameless.clone()],
                ),
            ],
        );
        let snap = snap(
            &["Shared"],
            vec![(
                "Shared",
                "address-groups",
                vec![group(2, "g", "Shared", &["old"]), nameless],
            )],
        );
        let e = refused(&live, &snap);
        assert_eq!(
            e,
            "the import cannot be planned (1 problem(s)):\n  \
             - cannot delete Shared/addresses/old: still referenced by \
             Shared/address-groups/(no name) (static), Shared/address-groups/g (static), which \
             the plan leaves in place; remove the reference in the snapshot's source or keep \
             the object"
        );
    }

    /// The rule that refers to the address lives in a child folder, where
    /// the address is inherited.
    #[test]
    fn a_reference_from_a_descendant_folder_also_refuses_the_delete() {
        let mut child_rule = rule(2, "allow", "Child");
        child_rule
            .as_object_mut()
            .unwrap()
            .insert("destination".to_string(), json!(["web"]));
        let web = address(1, "web", "All", "10.0.0.1/32");
        let live = live(
            &["All", "Child", "Other"],
            vec![
                ("All", "addresses", vec![web.clone()]),
                ("Child", "addresses", vec![web]),
                ("Child", "security-rules", vec![child_rule.clone()]),
            ],
        );
        let snap = snap(
            &["All", "Child", "Other"],
            vec![("Child", "security-rules", vec![child_rule])],
        );
        let e = refused(&live, &snap);
        assert!(
            e.contains(
                "cannot delete All/addresses/web: still referenced by \
                 Child/security-rules/allow (destination)"
            ),
            "{e}"
        );
        assert!(e.contains("(1 problem(s))"), "{e}");
    }

    /// The child folder's `web` hides the one in `All`. Deleting the
    /// child's leaves the rule with the inherited one, so it is allowed;
    /// deleting both is not.
    #[test]
    fn a_delete_is_allowed_when_the_name_still_resolves_to_another_object() {
        let mut child_rule = rule(3, "allow", "Child");
        child_rule
            .as_object_mut()
            .unwrap()
            .insert("source".to_string(), json!(["web"]));
        let top = address(1, "web", "All", "10.0.0.1/32");
        let local = address(2, "web", "Child", "10.0.0.2/32");
        let live = live(
            &["All", "Child"],
            vec![
                ("All", "addresses", vec![top.clone()]),
                ("Child", "addresses", vec![top.clone(), local]),
                ("Child", "security-rules", vec![child_rule.clone()]),
            ],
        );
        let keep_top = snap(
            &["All", "Child"],
            vec![
                ("All", "addresses", vec![top.clone()]),
                ("Child", "addresses", vec![top]),
                ("Child", "security-rules", vec![child_rule.clone()]),
            ],
        );
        assert_eq!(
            brief(&planned(&live, &keep_top)),
            ["delete Child/addresses/web"]
        );
        let keep_none = snap(
            &["All", "Child"],
            vec![("Child", "security-rules", vec![child_rule])],
        );
        let e = refused(&live, &keep_none);
        assert!(e.contains("(2 problem(s))"), "{e}");
        assert!(e.contains("cannot delete All/addresses/web"), "{e}");
        assert!(e.contains("cannot delete Child/addresses/web"), "{e}");
    }

    /// A service group with the name takes the place of the service, so
    /// the reference still resolves. Whether the API accepts the create
    /// while the service exists was never seen; for an address and an
    /// address group it does not, and the plan leaves those alone.
    #[test]
    fn a_delete_is_allowed_when_a_create_takes_over_the_name() {
        let service = json!({"id": (id(1)), "name": "web", "folder": "Shared",
                             "protocol": {"tcp": {"port": "80"}}});
        let named = |n: u32, name: &str, members: &[&str]| json!({"id": (id(n)), "name": name, "folder": "Shared", "members": (strings(members))});
        let live = live(
            &["Shared"],
            vec![
                ("Shared", "services", vec![service]),
                ("Shared", "service-groups", vec![named(2, "g", &["web"])]),
            ],
        );
        let snap = snap(
            &["Shared"],
            vec![(
                "Shared",
                "service-groups",
                vec![named(2, "g", &["web"]), named(3, "web", &["service-http"])],
            )],
        );
        assert_eq!(
            brief(&planned(&live, &snap)),
            [
                "create Shared/service-groups/web",
                "delete Shared/services/web"
            ]
        );
    }

    #[test]
    fn a_name_in_a_field_that_cannot_refer_to_the_collection_does_not_block() {
        let mut allow = rule(2, "allow", "Shared");
        let fields = allow.as_object_mut().unwrap();
        fields.insert("service".to_string(), json!(["web"]));
        fields.insert("tag".to_string(), json!(["web"]));
        fields.insert("description".to_string(), Value::from("web"));
        let live = live(
            &["Shared"],
            vec![
                (
                    "Shared",
                    "addresses",
                    vec![address(1, "web", "Shared", "10.0.0.1/32")],
                ),
                ("Shared", "security-rules", vec![allow.clone()]),
            ],
        );
        let snap = snap(&["Shared"], vec![("Shared", "security-rules", vec![allow])]);
        assert_eq!(
            brief(&planned(&live, &snap)),
            ["delete Shared/addresses/web"]
        );
    }

    #[test]
    fn every_reference_field_is_followed() {
        let cases: [(&str, &str, &str); 6] = [
            ("address-groups", "static", "addresses"),
            ("service-groups", "members", "services"),
            ("security-rules", "source", "address-groups"),
            ("security-rules-post", "destination", "addresses"),
            ("security-rules", "service", "service-groups"),
            ("services", "tag", "tags"),
        ];
        for (from, field, to) in cases {
            let target = json!({"id": (id(1)), "name": "x", "folder": "Shared"});
            let mut referrer =
                json!({"id": (id(2)), "name": "r", "folder": "Shared", "action": "allow"});
            referrer
                .as_object_mut()
                .unwrap()
                .insert(field.to_string(), json!(["x"]));
            let live = live(
                &["Shared"],
                vec![
                    ("Shared", to, vec![target]),
                    ("Shared", from, vec![referrer.clone()]),
                ],
            );
            let snap = snap(&["Shared"], vec![("Shared", from, vec![referrer])]);
            let e = refused(&live, &snap);
            let expected = format!(
                "cannot delete Shared/{to}/x: still referenced by Shared/{from}/r ({field})"
            );
            assert!(e.contains(&expected), "{from}.{field}: {e}");
        }
    }

    /// A rule name is unique over both rulebases of a folder: the lab
    /// tenant refused the create of a post rule while a pre rule of that
    /// name existed (HTTP 400, `is already in use`). A rule that changes
    /// its rulebase is therefore deleted first, then created and moved.
    #[test]
    fn a_rule_that_changes_its_rulebase_is_deleted_before_it_is_created() {
        for (from, to) in [
            ("security-rules", "security-rules-post"),
            ("security-rules-post", "security-rules"),
            ("nat-rules", "nat-rules-post"),
        ] {
            let moved = rule(1, "moved", "Shared");
            let stays = rule(2, "stays", "Shared");
            let tenant = live(
                &["Shared"],
                vec![
                    ("Shared", from, vec![moved.clone()]),
                    ("Shared", to, vec![stays.clone()]),
                    ("Shared", "tags", vec![tag(3, "old", "Shared")]),
                ],
            );
            let wanted = snap(
                &["Shared"],
                vec![
                    ("Shared", to, vec![stays, moved]),
                    ("Shared", "tags", vec![tag(4, "new", "Shared")]),
                ],
            );
            let mut expected = vec![
                "create Shared/tags/new".to_string(),
                format!("delete Shared/{from}/moved"),
                format!("create Shared/{to}/moved"),
                format!("move Shared/{to}/moved after stays"),
                "delete Shared/tags/old".to_string(),
            ];
            if from.starts_with("nat") {
                expected.remove(3);
            }
            let plan = planned(&tenant, &wanted);
            assert_eq!(brief(&plan), expected, "{from}");
            assert_eq!(
                plan.notes,
                [format!(
                    "Shared/{to}/moved: the tenant holds this rule in {from}, and the API refuses \
                     a rule under a name the other rulebase holds, so the rule is deleted before \
                     it is created here; if that create fails, the tenant is without the rule \
                     until the import runs again"
                )]
            );
        }
    }

    /// The delete sits right before its create, so a write that fails
    /// earlier in the plan cannot leave the tenant without the rule.
    #[test]
    fn the_delete_of_a_rule_that_changes_its_rulebase_is_right_before_its_create() {
        let moved = rule(1, "deny-all", "Shared");
        let tenant = live(
            &["Shared"],
            vec![("Shared", "security-rules", vec![moved.clone()])],
        );
        let wanted = snap(
            &["Shared"],
            vec![
                ("Shared", "security-rules-post", vec![moved]),
                ("Shared", "tags", vec![tag(4, "new", "Shared")]),
            ],
        );
        let plan = planned(&tenant, &wanted);
        let ops = brief(&plan);
        let at = |line: &str| ops.iter().position(|o| o == line).unwrap();
        assert_eq!(
            at("delete Shared/security-rules/deny-all") + 1,
            at("create Shared/security-rules-post/deny-all"),
            "{ops:#?}"
        );
        assert!(render(&plan).contains("deleted before it is created"));
    }

    /// Two rules that swap their rulebases: each delete is right before
    /// its create, so no create meets its own name in the other rulebase.
    #[test]
    fn two_rules_that_swap_their_rulebases_are_each_deleted_right_before_their_create() {
        let (a, b) = (rule(1, "a", "Shared"), rule(2, "b", "Shared"));
        let tenant = live(
            &["Shared"],
            vec![
                ("Shared", "security-rules", vec![a.clone()]),
                ("Shared", "security-rules-post", vec![b.clone()]),
            ],
        );
        let wanted = snap(
            &["Shared"],
            vec![
                ("Shared", "security-rules", vec![b]),
                ("Shared", "security-rules-post", vec![a]),
            ],
        );
        let plan = planned(&tenant, &wanted);
        assert_eq!(
            brief(&plan)[..4],
            [
                "delete Shared/security-rules-post/b",
                "create Shared/security-rules/b",
                "delete Shared/security-rules/a",
                "create Shared/security-rules-post/a",
            ]
        );
        assert_eq!(plan.notes.len(), 2, "{:#?}", plan.notes);
    }

    /// A rule that changes its rulebase and its folder at once is not
    /// deleted first, because the name is in use in another folder.
    /// Whether the API keeps rule names apart per folder was not seen;
    /// this pins what the planner does.
    #[test]
    fn a_rule_that_changes_its_rulebase_and_its_folder_is_deleted_last() {
        let tenant = live(
            &["Shared", "Child"],
            vec![("Shared", "security-rules", vec![rule(1, "moved", "Shared")])],
        );
        let wanted = snap(
            &["Shared", "Child"],
            vec![(
                "Child",
                "security-rules-post",
                vec![rule(1, "moved", "Child")],
            )],
        );
        let plan = planned(&tenant, &wanted);
        let lines = brief(&plan);
        assert_eq!(
            (lines.first(), lines.last()),
            (
                Some(&"create Child/security-rules-post/moved".to_string()),
                Some(&"delete Shared/security-rules/moved".to_string())
            ),
            "{lines:#?}"
        );
        assert!(plan.notes.is_empty(), "{:#?}", plan.notes);
    }

    /// Only the rule that changes its rulebase is deleted early. Another
    /// rule that leaves the same rulebase is deleted at the end, where
    /// every other delete is.
    #[test]
    fn only_the_rule_that_changes_its_rulebase_is_deleted_early() {
        let tenant = live(
            &["Shared"],
            vec![(
                "Shared",
                "security-rules",
                vec![rule(1, "moved", "Shared"), rule(2, "gone", "Shared")],
            )],
        );
        let wanted = snap(
            &["Shared"],
            vec![(
                "Shared",
                "security-rules-post",
                vec![rule(1, "moved", "Shared"), rule(3, "new", "Shared")],
            )],
        );
        let lines = brief(&planned(&tenant, &wanted));
        assert_eq!(
            (
                lines[0].as_str(),
                lines[1].as_str(),
                lines.last().unwrap().as_str()
            ),
            (
                "delete Shared/security-rules/moved",
                "create Shared/security-rules-post/moved",
                "delete Shared/security-rules/gone"
            ),
            "{lines:#?}"
        );
    }

    /// The create of a rule that changes its rulebase names an object the
    /// tenant will not have, so the tenant may refuse it, and the rule
    /// would then be gone. Neither the delete nor the create is planned.
    #[test]
    fn a_rulebase_change_whose_create_may_be_refused_is_not_planned() {
        let mut moved = rule(1, "deny-all", "Shared");
        let tenant = live(
            &["Shared"],
            vec![("Shared", "security-rules", vec![moved.clone()])],
        );
        let fields = moved.as_object_mut().unwrap();
        fields.insert("source".to_string(), json!(["theirs"]));
        let theirs = json!({"id": (id(7)), "name": "theirs", "folder": "Shared",
                            "snippet": "s", "fqdn": "a.example"});
        let wanted = snap(
            &["Shared"],
            vec![
                ("Shared", "addresses", vec![theirs]),
                ("Shared", "security-rules-post", vec![moved]),
            ],
        );
        let plan = planned(&tenant, &wanted);
        assert_eq!(brief(&plan), Vec::<String>::new());
        let about: Vec<&String> = plan
            .notes
            .iter()
            .filter(|n| n.contains("deny-all"))
            .collect();
        assert_eq!(
            about,
            ["Shared/security-rules-post/deny-all: the tenant holds this rule in security-rules, \
              and it would be deleted there before it is created here; the create names an \
              object the tenant will not have after this plan (`source` names `theirs`), so the \
              tenant may refuse it and would then be without the rule. Neither the delete nor \
              the create is planned"]
        );
    }

    /// A rule the snapshot holds without its content in the other
    /// rulebase is not created, so its delete is not moved forward: it
    /// stays where every delete is, with the note about the stub.
    #[test]
    fn a_rulebase_change_to_a_rule_without_content_moves_no_delete_forward() {
        let stub = json!({"id": (id(9)), "name": "deny-all", "folder": "Shared"});
        let tenant = live(
            &["Shared"],
            vec![
                (
                    "Shared",
                    "security-rules",
                    vec![rule(1, "deny-all", "Shared")],
                ),
                ("Shared", "tags", vec![tag(3, "old", "Shared")]),
            ],
        );
        let wanted = snap(
            &["Shared"],
            vec![
                ("Shared", "decryption-rules-post", vec![stub.clone()]),
                ("Shared", "security-rules-post", vec![stub]),
                ("Shared", "tags", vec![tag(4, "new", "Shared")]),
            ],
        );
        let plan = planned(&tenant, &wanted);
        assert_eq!(
            brief(&plan),
            [
                "create Shared/tags/new",
                "delete Shared/security-rules/deny-all",
                "delete Shared/tags/old"
            ]
        );
        assert!(
            plan.notes.iter().all(|n| n.contains("without its content")),
            "{:#?}",
            plan.notes
        );
    }

    /// `--collection security-rules-post` leaves the pre rulebase out of
    /// the plan, so the rule the tenant holds there is not deleted, and the
    /// API would refuse the create. It is noted and not planned.
    #[test]
    fn a_create_under_the_name_of_a_rule_of_the_rulebase_left_out_is_noted() {
        let moved = rule(1, "moved", "Shared");
        let (tenant, ids) = live(
            &["Shared"],
            vec![("Shared", "security-rules", vec![moved.clone()])],
        );
        let wanted = snap(
            &["Shared"],
            vec![(
                "Shared",
                "security-rules-post",
                vec![moved, rule(2, "new", "Shared")],
            )],
        );
        let post = collection_named("security-rules-post").1;
        let plan = plan_in(&tenant, &wanted, &ids, &chain(&tenant), Some(&[post])).unwrap();
        assert_eq!(
            brief(&plan),
            [
                "create Shared/security-rules-post/new",
                "move Shared/security-rules-post/new top"
            ]
        );
        assert_eq!(
            plan.notes,
            [
                "Shared/security-rules-post/moved: the tenant holds a rule of this name in \
              security-rules, which this import leaves out (--collection), and the API refuses \
              a rule under a name the other rulebase holds; not planned (name both rulebases)"
            ]
        );
    }

    /// The tenant is read for the other rulebase of a selected one, and
    /// for the collection that shares its names with a selected one, so
    /// the planner sees a name that is in use there.
    #[test]
    fn the_tenant_is_read_for_the_collections_a_create_can_collide_with() {
        let names = |held: &[&str], named: &[&str]| -> Vec<&'static str> {
            let named: Vec<&'static Collection> =
                named.iter().map(|n| collection_named(n).1).collect();
            collections_to_read(held, Some(&named))
                .iter()
                .map(|c| c.name)
                .collect()
        };
        assert_eq!(
            names(&["nat-rules-post"], &["nat-rules-post"]),
            ["nat-rules", "nat-rules-post"]
        );
        assert!(names(&["address-groups"], &["address-groups"]).contains(&"addresses"));
        assert_eq!(names(&["schedules"], &["schedules"])[0], "schedules");
        assert!(!names(&["schedules"], &["schedules"]).contains(&"addresses"));
    }

    /// The closing report of a run that stopped between the delete and the
    /// create of a rule that changes its rulebase says that the rule is
    /// missing.
    #[test]
    fn the_report_names_a_rule_that_a_stopped_run_left_deleted() {
        let at = |collection: &'static str, name: &str| Target {
            collection,
            folder: "Shared".to_string(),
            name: name.to_string(),
            tenant: None,
        };
        let plan = plan_of(vec![
            Op::Delete {
                at: at("security-rules", "deny\u{1b}all"),
                id: id(1),
            },
            Op::Create {
                at: at("security-rules-post", "deny\u{1b}all"),
                body: json!({"name": "deny\u{1b}all"}),
            },
            Op::Delete {
                at: at("tags", "old"),
                id: id(2),
            },
        ]);
        let stopped = |index: usize, applied: usize, outcome: WriteOutcome| {
            report(
                &plan,
                &Applied {
                    applied,
                    failure: Some(Failure {
                        index,
                        outcome,
                        message: "HTTP 400".to_string(),
                    }),
                },
            )
        };
        let missing = "The rule Shared/security-rules-post/deny\\u{1b}all is now missing from the \
                       tenant: it was deleted from security-rules and was not created again. Run \
                       the import again to create it.\n";
        assert!(stopped(1, 1, WriteOutcome::NotApplied).contains(missing));
        let maybe = "The rule Shared/security-rules-post/deny\\u{1b}all may be missing from the \
                     tenant: it was deleted from security-rules, and the outcome of its create is \
                     unknown. Check the tenant, and run the import again.\n";
        assert!(stopped(1, 1, WriteOutcome::Unknown).contains(maybe));
        let open = "The rule Shared/security-rules/deny\\u{1b}all may be missing from the tenant: \
                    the outcome of its delete is unknown, and it was not created in \
                    security-rules-post. Check the tenant, and run the import again.\n";
        assert!(stopped(0, 0, WriteOutcome::Unknown).contains(open));
        for clean in [
            stopped(0, 0, WriteOutcome::NotApplied),
            stopped(1, 2, WriteOutcome::Applied),
            stopped(2, 2, WriteOutcome::NotApplied),
            report(
                &plan,
                &Applied {
                    applied: 3,
                    failure: None,
                },
            ),
        ] {
            assert!(!clean.contains("missing"), "{clean}");
        }
    }

    /// A literal in one of the web security fields or in
    /// `authentication_enforcement` gives no note and holds nothing back.
    #[test]
    fn a_literal_in_a_web_security_or_enforcement_field_is_no_reference() {
        let web = json!({"id": (id(2)), "name": "web", "folder": "Shared", "action": "allow",
                         "policy_type": "Internet",
                         "block_url_category": ["malware", "any"],
                         "allow_url_category": [{"name": "news", "decryption": "enabled"}],
                         "block_web_application": ["any"],
                         "allow_web_application": [{"name": "ssl", "type": "application"}]});
        let auth = json!({"id": (id(3)), "name": "auth", "folder": "Shared", "source": ["any"],
                          "authentication_enforcement": "default-web-form"});
        let tenant = live(&["Shared"], vec![]);
        let wanted = snap(
            &["Shared"],
            vec![
                ("Shared", "security-rules-post", vec![web]),
                ("Shared", "authentication-rules", vec![auth]),
            ],
        );
        let plan = planned(&tenant, &wanted);
        assert_eq!(
            brief(&plan),
            [
                "create Shared/security-rules-post/web",
                "create Shared/authentication-rules/auth",
                "move Shared/security-rules-post/web top",
                "move Shared/authentication-rules/auth top",
            ]
        );
        assert_eq!(plan.notes, Vec::<String>::new());
    }

    /// The group that is left in place still names its member, so the
    /// delete of the member fails the plan. The problem says why the group
    /// stays, because a failed plan prints no notes.
    #[test]
    fn a_delete_that_a_left_address_or_group_blocks_says_why_it_was_left() {
        let tenant = live(
            &["Shared"],
            vec![
                (
                    "Shared",
                    "addresses",
                    vec![address(2, "y", "Shared", "10.0.0.2/32")],
                ),
                (
                    "Shared",
                    "address-groups",
                    vec![group(3, "x", "Shared", &["y"])],
                ),
            ],
        );
        let wanted = snap(
            &["Shared"],
            vec![(
                "Shared",
                "addresses",
                vec![address(1, "x", "Shared", "10.0.0.1/32")],
            )],
        );
        let e = refused(&tenant, &wanted);
        assert!(
            e.contains(
                "cannot delete Shared/addresses/y: still referenced by \
                 Shared/address-groups/x (static), which the plan leaves in place; remove the \
                 reference in the snapshot's source or keep the object. \
                 Shared/address-groups/x is left in place because the snapshot holds an object \
                 of that name in addresses, and the API refuses that create while the old object \
                 exists: delete Shared/address-groups/x in the tenant by hand and run the import \
                 again"
            ),
            "{e}"
        );
    }

    /// The note escapes the name it prints.
    #[test]
    fn the_note_about_an_address_and_group_swap_escapes_the_name() {
        let evil = "x\u{1b}[31m\u{202e}\ny";
        let a =
            json!({"id": (id(1)), "name": evil, "folder": "Shared", "ip_netmask": "10.0.0.1/32"});
        let g = json!({"id": (id(3)), "name": evil, "folder": "Shared", "static": ["any"]});
        let tenant = live(&["Shared"], vec![("Shared", "addresses", vec![a])]);
        let wanted = snap(&["Shared"], vec![("Shared", "address-groups", vec![g])]);
        let plan = planned(&tenant, &wanted);
        assert!(plan.ops.is_empty());
        assert_eq!(plan.notes.len(), 1);
        assert!(!plan.notes[0]
            .chars()
            .any(crate::text::is_unsafe_for_terminal));
    }

    /// Addresses and address groups share their names: the lab tenant
    /// refused the create of a group while an address of that name existed
    /// (HTTP 400, `is already in use`), and the address cannot be deleted
    /// first while a rule names it. The plan leaves both alone and says so.
    #[test]
    fn an_object_that_changes_between_address_and_group_is_noted_and_left() {
        let named_x = json!({"id": (id(5)), "name": "r", "folder": "Shared", "action": "allow",
                             "source": ["x"], "destination": ["any"], "service": ["any"]});
        let y = address(2, "y", "Shared", "10.0.0.2/32");
        let as_address: Files = vec![
            (
                "Shared",
                "addresses",
                vec![address(1, "x", "Shared", "10.0.0.1/32")],
            ),
            ("Shared", "security-rules", vec![named_x.clone()]),
        ];
        let as_group: Files = vec![
            ("Shared", "addresses", vec![y.clone()]),
            (
                "Shared",
                "address-groups",
                vec![group(3, "x", "Shared", &["y"])],
            ),
            ("Shared", "security-rules", vec![named_x.clone()]),
        ];
        let note = |holds: &str, wanted: &str| {
            format!(
                "Shared/{wanted}/x: the tenant holds an object of this name in {holds}, and the \
                 API refuses a create under a name that {holds} still holds (seen live: `is \
                 already in use`); nothing is planned for either. Delete the object in the \
                 tenant by hand, after removing whatever names it there, and run the import again"
            )
        };
        let plan = planned(
            &live(&["Shared"], as_address.clone()),
            &snap(&["Shared"], as_group.clone()),
        );
        assert_eq!(brief(&plan), ["create Shared/addresses/y"]);
        assert_eq!(plan.notes, [note("addresses", "address-groups")]);

        // The other way round, with the member on both sides.
        let both: Files = vec![
            (
                "Shared",
                "addresses",
                vec![y, address(1, "x", "Shared", "10.0.0.1/32")],
            ),
            ("Shared", "security-rules", vec![named_x]),
        ];
        let plan = planned(&live(&["Shared"], as_group), &snap(&["Shared"], both));
        assert_eq!(brief(&plan), Vec::<String>::new());
        assert_eq!(plan.notes, [note("address-groups", "addresses")]);
    }

    /// The lab tenant refused an authentication rule whose
    /// `authentication_enforcement` named nothing it knew, and said that
    /// the value must be an authentication object, profile, or sequence.
    /// Profiles and sequences are exported, so the field is followed.
    #[test]
    fn an_authentication_rule_keeps_the_profile_or_sequence_it_enforces() {
        for to in ["authentication-profiles", "authentication-sequences"] {
            let target = json!({"id": (id(1)), "name": "x", "folder": "Shared"});
            let referrer = json!({"id": (id(2)), "name": "r", "folder": "Shared",
                                  "source": ["any"], "authentication_enforcement": "x"});
            let live = live(
                &["Shared"],
                vec![
                    ("Shared", to, vec![target]),
                    ("Shared", "authentication-rules", vec![referrer.clone()]),
                ],
            );
            let snap = snap(
                &["Shared"],
                vec![("Shared", "authentication-rules", vec![referrer])],
            );
            let e = refused(&live, &snap);
            let expected = format!(
                "cannot delete Shared/{to}/x: still referenced by Shared/authentication-rules/r \
                 (authentication_enforcement)"
            );
            assert!(e.contains(&expected), "{to}: {e}");
        }
    }

    /// A web security rule (the kind a post rulebase of Prisma Access
    /// holds) names URL categories and applications in fields of its own.
    /// One that carries an `action` is a full rule, so the stub note does
    /// not cover it, and the delete check must follow those fields.
    #[test]
    fn a_web_security_rule_keeps_the_categories_and_applications_it_names() {
        let cases: [(&str, Value, &str); 6] = [
            ("block_url_category", json!(["x"]), "url-categories"),
            ("block_url_category", json!(["x"]), "external-dynamic-lists"),
            (
                "allow_url_category",
                json!([{"name": "x", "decryption": "enabled"}]),
                "url-categories",
            ),
            ("block_web_application", json!(["x"]), "application-groups"),
            (
                "allow_web_application",
                json!([{"name": "x", "type": "group"}]),
                "application-groups",
            ),
            (
                "allow_web_application",
                json!([{"name": "x"}]),
                "application-filters",
            ),
        ];
        for (field, value, to) in cases {
            let target = json!({"id": (id(1)), "name": "x", "folder": "Shared"});
            let mut web = json!({"id": (id(2)), "name": "web", "folder": "Shared",
                                 "action": "allow", "policy_type": "Internet"});
            let fields = web.as_object_mut().unwrap();
            fields.insert(field.to_string(), value);
            let live = live(
                &["Shared"],
                vec![
                    ("Shared", to, vec![target]),
                    ("Shared", "security-rules-post", vec![web.clone()]),
                ],
            );
            let snap = snap(
                &["Shared"],
                vec![("Shared", "security-rules-post", vec![web])],
            );
            let e = refused(&live, &snap);
            let path = match field.starts_with("allow") {
                true => format!("{field}.name"),
                false => field.to_string(),
            };
            let expected = format!(
                "cannot delete Shared/{to}/x: still referenced by Shared/security-rules-post/web \
                 ({path})"
            );
            assert!(e.contains(&expected), "{field}: {e}");
        }
    }

    #[test]
    fn a_long_list_of_referrers_is_cut_and_counted() {
        let groups: Vec<Value> = (0..8)
            .map(|n| group(10 + n, &format!("g{n}"), "Shared", &["web"]))
            .collect();
        let live = live(
            &["Shared"],
            vec![
                (
                    "Shared",
                    "addresses",
                    vec![address(1, "web", "Shared", "10.0.0.1/32")],
                ),
                ("Shared", "address-groups", groups.clone()),
            ],
        );
        let e = refused(
            &live,
            &snap(&["Shared"], vec![("Shared", "address-groups", groups)]),
        );
        assert!(
            e.contains("Shared/address-groups/g4 (static), 3 more, which"),
            "{e}"
        );
        assert!(!e.contains("g5"), "{e}");
    }

    /// An object defined in `All` is listed in every folder below it, and
    /// a change to it shows up in each of those listings.
    #[test]
    fn an_inherited_object_is_planned_once_in_its_defining_folder() {
        let before = address(1, "web", "All", "10.0.0.1/32");
        let after = address(1, "web", "All", "10.0.0.9/32");
        let gone = address(2, "gone", "All", "10.0.0.2/32");
        let new = address(3, "new", "All", "10.0.0.3/32");
        let folders = ["All", "Shared", "Mobile"];
        let in_all = |items: Vec<Value>| -> Files {
            folders
                .iter()
                .map(|f| (*f, "addresses", items.clone()))
                .collect()
        };
        let live = live(&folders, in_all(vec![before, gone]));
        let snap = snap(&folders, in_all(vec![after, new]));
        let plan = planned(&live, &snap);
        assert_eq!(
            brief(&plan),
            [
                "create All/addresses/new",
                "update All/addresses/web",
                "delete All/addresses/gone"
            ]
        );
        assert!(plan.notes.is_empty(), "{:?}", plan.notes);
    }

    /// The snapshot was limited to `Shared`, so `All` is not compared and
    /// its objects must not be written through the `Shared` listing.
    #[test]
    fn an_object_inherited_from_a_folder_outside_the_import_is_noted_and_not_planned() {
        let live = live(
            &["Shared"],
            vec![(
                "Shared",
                "addresses",
                vec![address(1, "web", "All", "10.0.0.1/32")],
            )],
        );
        let mut manifest = manifest("tsg-src", &["Shared"]);
        manifest.filter = vec!["Shared".to_string()];
        let files: Files = vec![(
            "Shared",
            "addresses",
            vec![address(1, "web", "All", "10.0.0.9/32")],
        )];
        let (snap, _) = side_with("snap", manifest, files);
        let plan = planned(&live, &snap);
        assert!(plan.ops.is_empty(), "{:?}", plan.ops);
        assert_eq!(
            plan.notes,
            [
                "addresses/web (folder All): defined in a folder this import does not cover; \
              not planned"
            ]
        );
        assert!(render(&plan)
            .ends_with("nothing to do in what was planned; 1 marked `?` not planned\n"));
    }

    #[test]
    fn an_object_from_a_snippet_is_noted_once_and_not_planned() {
        let predefined = |port: &str| {
            json!({"name": "service-http", "folder": "All", "snippet": "predefined-snippet",
                   "protocol": {"tcp": {"port": port}}})
        };
        let both = |port: &str| -> Files {
            vec![
                ("All", "services", vec![predefined(port)]),
                ("Shared", "services", vec![predefined(port)]),
            ]
        };
        let live = live(&["All", "Shared"], both("80"));
        let plan = planned(&live, &snap(&["All", "Shared"], both("8080")));
        assert!(plan.ops.is_empty(), "{:?}", plan.ops);
        assert_eq!(
            plan.notes,
            [
                "services/service-http (snippet predefined-snippet): defined in a snippet whose objects this import does not compare; not planned"
            ]
        );
    }

    #[test]
    fn an_object_without_a_name_is_noted_and_not_planned() {
        let live = live(
            &["Shared"],
            vec![(
                "Shared",
                "tags",
                vec![json!({"folder": "Shared", "color": "Red"})],
            )],
        );
        let snap = snap(
            &["Shared"],
            vec![(
                "Shared",
                "tags",
                vec![json!({"folder": "Shared", "color": "Blue"})],
            )],
        );
        let plan = planned(&live, &snap);
        assert!(plan.ops.is_empty(), "{:?}", plan.ops);
        assert_eq!(
            plan.notes,
            [
                "Shared/tags: 2 change(s) to objects without a name, which cannot be addressed; \
              not planned"
            ]
        );
    }

    #[test]
    fn an_update_or_delete_without_a_usable_id_is_refused() {
        let no_id = json!({"name": "db", "folder": "Shared", "ip_netmask": "10.0.0.2/32"});
        let (live_side, mut ids) = live(
            &["Shared"],
            vec![(
                "Shared",
                "addresses",
                vec![no_id, address(2, "old", "Shared", "10.0.0.3/32")],
            )],
        );
        ids.record(
            "addresses",
            "Shared",
            &[address(77, "old", "Shared", "10.0.0.3/32")],
        );
        let snap = snap(
            &["Shared"],
            vec![(
                "Shared",
                "addresses",
                vec![address(9, "db", "Shared", "10.0.0.9/32")],
            )],
        );
        let e = plan(&live_side, &snap, &ids, &chain(&live_side))
            .unwrap_err()
            .to_string();
        assert_eq!(
            e,
            "the import cannot be planned (2 problem(s)):\n  \
             - cannot delete Shared/addresses/old: the tenant listed more than one id for it\n  \
             - cannot update Shared/addresses/db: the tenant listed it without an id"
        );
    }

    #[test]
    fn fields_the_api_does_not_take_are_left_out_of_a_body() {
        let with_override = |color: &str, loc: &str| {
            json!({"id": (id(1)), "name": "prod", "folder": "Shared", "color": color,
                   "override_loc": loc, "override_type": "snippet"})
        };
        let live_side = live(
            &["Shared"],
            vec![("Shared", "tags", vec![with_override("Red", "a")])],
        );
        let changed = snap(
            &["Shared"],
            vec![("Shared", "tags", vec![with_override("Blue", "a")])],
        );
        let plan = planned(&live_side, &changed);
        let [Op::Update { before, body, .. }] = plan.ops.as_slice() else {
            panic!("{:?}", plan.ops);
        };
        assert_eq!(
            *before,
            json!({"name": "prod", "folder": "Shared", "color": "Red"})
        );
        assert_eq!(
            *body,
            json!({"name": "prod", "folder": "Shared", "color": "Blue"})
        );

        let only_override = snap(
            &["Shared"],
            vec![("Shared", "tags", vec![with_override("Red", "b")])],
        );
        let plan = planned(&live_side, &only_override);
        assert!(plan.ops.is_empty(), "{:?}", plan.ops);
        assert_eq!(
            plan.notes,
            [
                "Shared/tags/prod: differs only in fields a write does not send (override_loc, \
                 override_type, id, override_id); not planned"
            ]
        );
    }

    /// A rule the source tenant listed without content must not be
    /// written, and it takes no part in the moves.
    #[test]
    fn a_rule_without_content_in_the_snapshot_is_not_created_or_updated() {
        let stub = |n: u32, name: &str| json!({"id": (id(n)), "name": name, "folder": "Shared", "policy_type": "Security"});
        let live = live(
            &["Shared"],
            vec![("Shared", "security-rules", vec![rule(1, "full", "Shared")])],
        );
        let snap = snap(
            &["Shared"],
            vec![(
                "Shared",
                "security-rules",
                vec![stub(2, "new-stub"), stub(1, "full")],
            )],
        );
        let plan = planned(&live, &snap);
        assert!(plan.ops.is_empty(), "{:?}", plan.ops);
        assert_eq!(plan.notes.len(), 2, "{:?}", plan.notes);
        assert!(
            plan.notes[0].starts_with(
                "Shared/security-rules/full: the snapshot holds this rule without its content"
            ),
            "{:?}",
            plan.notes
        );
        assert!(
            plan.notes[0].ends_with("so it is not updated"),
            "{:?}",
            plan.notes
        );
        assert!(
            plan.notes[1].ends_with("so it is not created"),
            "{:?}",
            plan.notes
        );
    }

    #[test]
    fn data_a_side_does_not_have_is_never_planned() {
        let rules = vec![rule(1, "allow", "Shared")];
        let mut refused_rules = manifest("tsg-lab", &["Shared", "Extra"]);
        refused_rules.folders[0].unavailable = vec!["security-rules".to_string()];
        let (live_side, ids) = side_with(
            "tenant:lab",
            refused_rules,
            vec![("Extra", "tags", vec![tag(5, "t", "Extra")])],
        );
        let mut limited = manifest("tsg-src", &["Shared"]);
        limited.filter = vec!["Shared".to_string()];
        let (snap, _) = side_with("snap", limited, vec![("Shared", "security-rules", rules)]);
        let plan = plan(&live_side, &snap, &ids, &chain(&live_side)).unwrap();
        assert!(plan.ops.is_empty(), "{:?}", plan.ops);
        assert_eq!(
            plan.notes,
            [
                "Shared/security-rules: not available in tenant:lab (the API did not list it), \
                 not compared",
                "Extra: not exported to snap (that export was limited with --folder), not compared",
            ]
        );
    }

    #[test]
    fn a_folder_only_one_side_has_is_noted_and_nothing_is_planned_for_it() {
        let live = live(
            &["All", "OnlyLive"],
            vec![("OnlyLive", "tags", vec![tag(1, "t", "OnlyLive")])],
        );
        let snap = snap(
            &["All", "OnlySnap"],
            vec![("OnlySnap", "tags", vec![tag(2, "u", "OnlySnap")])],
        );
        let plan = planned(&live, &snap);
        assert!(plan.ops.is_empty(), "{:?}", plan.ops);
        assert_eq!(
            plan.notes,
            [
                "folder OnlyLive: in the tenant and not in snap; its objects are left alone",
                "folder OnlySnap: in snap and not in the tenant, and this plan does not create \
                 it, so nothing is planned for its objects (create the folder, or import it \
                 into another one with --map-folder)",
            ]
        );
    }

    fn rules_of(names: &[&str]) -> Vec<Value> {
        names
            .iter()
            .map(|n| rule(u32::from(n.as_bytes()[0]), n, "Shared"))
            .collect()
    }

    fn moves(current: &[&str], wanted: &[&str]) -> Vec<String> {
        let live = live(
            &["Shared"],
            vec![("Shared", "security-rules", rules_of(current))],
        );
        let snap = snap(
            &["Shared"],
            vec![("Shared", "security-rules", rules_of(wanted))],
        );
        brief(&planned(&live, &snap))
            .into_iter()
            .map(|line| line.replace("Shared/security-rules/", ""))
            .collect()
    }

    /// Applies the planned operations to a list of rule names, the way the
    /// API is specified to: a create appends, a move puts the rule at the
    /// top or right below its anchor.
    fn replay(current: &[&str], steps: &[String]) -> Vec<String> {
        let mut order: Vec<String> = current.iter().map(|s| s.to_string()).collect();
        for step in steps {
            let words: Vec<&str> = step.split(' ').collect();
            match words.as_slice() {
                ["create", name] => order.push(name.to_string()),
                ["delete", name] => order.retain(|n| n != name),
                ["move", name, "top"] => {
                    order.retain(|n| n != name);
                    order.insert(0, name.to_string());
                }
                ["move", name, "after", anchor] => {
                    order.retain(|n| n != name);
                    let at = order.iter().position(|n| n == anchor).unwrap();
                    order.insert(at + 1, name.to_string());
                }
                other => panic!("unexpected step {other:?}"),
            }
        }
        order
    }

    #[test]
    fn a_reordered_rulebase_is_fixed_with_the_fewest_moves() {
        assert_eq!(moves(&["a", "b", "c"], &["a", "b", "c"]), [""; 0]);
        assert_eq!(
            moves(&["a", "b", "c", "d"], &["d", "a", "b", "c"]),
            ["move d top"]
        );
        assert_eq!(
            moves(&["a", "b", "c", "d"], &["b", "c", "d", "a"]),
            ["move a after d"]
        );
        assert_eq!(
            moves(&["a", "b", "c", "d"], &["b", "a", "d", "c"]),
            ["move a after b", "move c after d"]
        );
    }

    #[test]
    fn a_created_rule_is_moved_to_its_place_and_a_deleted_one_is_ignored() {
        assert_eq!(
            moves(&["a", "x", "b"], &["a", "n", "b"]),
            ["create n", "move n after a", "delete x"]
        );
        assert_eq!(moves(&["a"], &["n", "a"]), ["create n", "move n top"]);
        assert_eq!(moves(&["a"], &["a", "n"]), ["create n", "move n after a"]);
    }

    #[test]
    fn replaying_the_moves_gives_the_wanted_order_for_every_small_rulebase() {
        let names = ["a", "b", "c", "d", "e"];
        let mut orders: Vec<Vec<&str>> = vec![Vec::new()];
        for _ in 0..names.len() {
            let mut longer = Vec::new();
            for order in &orders {
                for name in names {
                    if !order.contains(&name) {
                        let mut next = order.clone();
                        next.push(name);
                        longer.push(next);
                    }
                }
            }
            orders.extend(longer.clone());
            orders.sort();
            orders.dedup();
        }
        let current = ["a", "b", "c", "d"];
        let mut checked = 0;
        for wanted in orders.iter().filter(|o| !o.is_empty()) {
            let steps = moves(&current, wanted);
            assert_eq!(replay(&current, &steps), *wanted, "{steps:?}");
            let shared = wanted.iter().filter(|n| current.contains(n)).count();
            let moved = steps
                .iter()
                .filter(|s| {
                    s.starts_with("move") && current.contains(&s.split(' ').nth(1).unwrap())
                })
                .count();
            assert!(moved < shared.max(1), "{wanted:?}: {steps:?}");
            checked += 1;
        }
        assert!(checked > 300, "{checked}");
    }

    /// Rules a folder inherits are above its own and are moved in the
    /// folder that defines them, never through the child's listing.
    #[test]
    fn only_the_rules_a_folder_defines_are_moved_there() {
        let (a, b) = (rule(1, "a", "All"), rule(2, "b", "All"));
        let (x, y) = (rule(3, "x", "Child"), rule(4, "y", "Child"));
        let live = live(
            &["All", "Child"],
            vec![
                ("All", "security-rules", vec![a.clone(), b.clone()]),
                (
                    "Child",
                    "security-rules",
                    vec![a.clone(), b.clone(), x.clone(), y.clone()],
                ),
            ],
        );
        let snap = snap(
            &["All", "Child"],
            vec![
                ("All", "security-rules", vec![b.clone(), a.clone()]),
                ("Child", "security-rules", vec![b, a, y, x]),
            ],
        );
        let plan = planned(&live, &snap);
        assert_eq!(
            brief(&plan),
            [
                "move All/security-rules/a after b",
                "move Child/security-rules/x after y"
            ]
        );
        assert_eq!(
            plan.ops[0],
            Op::Move {
                at: Target {
                    collection: "security-rules",
                    folder: "All".to_string(),
                    name: "a".to_string(),
                    tenant: None,
                },
                id: Some(id(1)),
                to: Anchor::After {
                    name: "b".to_string(),
                    id: Some(id(2))
                },
            }
        );
    }

    #[test]
    fn a_move_carries_the_ids_the_tenant_listed_and_none_for_a_created_rule() {
        let live = live(
            &["Shared"],
            vec![("Shared", "security-rules-post", rules_of(&["a", "b"]))],
        );
        let snap = snap(
            &["Shared"],
            vec![("Shared", "security-rules-post", rules_of(&["b", "n", "a"]))],
        );
        let plan = planned(&live, &snap);
        let at = |name: &str| Target {
            collection: "security-rules-post",
            folder: "Shared".to_string(),
            name: name.to_string(),
            tenant: None,
        };
        assert_eq!(
            plan.ops[1..],
            [
                Op::Move {
                    at: at("n"),
                    id: None,
                    to: Anchor::After {
                        name: "b".to_string(),
                        id: Some(id(u32::from(b'b')))
                    },
                },
                Op::Move {
                    at: at("a"),
                    id: Some(id(u32::from(b'a'))),
                    to: Anchor::After {
                        name: "n".to_string(),
                        id: None
                    },
                },
            ]
        );
    }

    #[test]
    fn rule_order_is_not_planned_from_a_snapshot_that_does_not_record_it() {
        let live = live(
            &["Shared"],
            vec![("Shared", "security-rules", rules_of(&["a", "b"]))],
        );
        let mut old = manifest("tsg-src", &["Shared"]);
        old.ordered_collections.clear();
        let (snap, _) = side_with(
            "snap",
            old,
            vec![("Shared", "security-rules", rules_of(&["b", "a"]))],
        );
        let plan = planned(&live, &snap);
        assert!(plan.ops.is_empty(), "{:?}", plan.ops);
        assert_eq!(plan.notes.len(), 1, "{:?}", plan.notes);
        assert!(plan.notes[0].starts_with("Shared/security-rules: order not compared"));
    }

    #[test]
    fn dependency_order_takes_the_lowest_ready_index_and_survives_a_loop() {
        let deps = |pairs: &[&[usize]]| -> Vec<BTreeSet<usize>> {
            pairs.iter().map(|d| d.iter().copied().collect()).collect()
        };
        let none: Vec<usize> = Vec::new();
        assert_eq!(
            in_dependency_order(&deps(&[&[], &[], &[]])),
            (vec![0, 1, 2], Vec::new())
        );
        assert_eq!(
            in_dependency_order(&deps(&[&[2], &[], &[1]])),
            (vec![1, 2, 0], Vec::new())
        );
        assert_eq!(
            in_dependency_order(&deps(&[&[1], &[0], &[]])),
            (vec![2, 0, 1], vec![vec![0, 1]])
        );
        // 0 only waits for the loop of 1 and 2, so 1 is the one forced.
        assert_eq!(
            in_dependency_order(&deps(&[&[1], &[2], &[1]])),
            (vec![1, 0, 2], vec![vec![1, 2]])
        );
        // A loop of three, entered from an index outside it.
        assert_eq!(
            in_dependency_order(&deps(&[&[3], &[2], &[3], &[1]])),
            (vec![3, 0, 2, 1], vec![vec![3, 1, 2]])
        );
        assert_eq!(in_dependency_order(&[]), (none, Vec::new()));
    }

    #[test]
    fn longest_increasing_keeps_the_first_longest_run() {
        let kept = |p: &[usize]| longest_increasing(p).into_iter().collect::<Vec<_>>();
        assert_eq!(kept(&[]), [0usize; 0]);
        assert_eq!(kept(&[0, 1, 2]), [0, 1, 2]);
        assert_eq!(kept(&[3, 0, 1, 2]), [1, 2, 3]);
        assert_eq!(kept(&[1, 0, 3, 2]), [0, 2]);
        assert_eq!(kept(&[2, 1, 0]), [0]);
    }

    #[test]
    fn labels_in_the_plan_are_escaped() {
        let live = live(&["Shared"], Vec::new());
        let snap = snap(
            &["Shared"],
            vec![(
                "Shared",
                "tags",
                vec![tag(1, "evil\u{1b}[2J\u{202e}", "Shared")],
            )],
        );
        let text = render(&planned(&live, &snap));
        assert!(
            text.contains("create Shared/tags/evil\\u{1b}[2J\\u{202e}\n"),
            "{text}"
        );
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{202e}'),
            "{text}"
        );
    }

    #[test]
    fn map_folder_values_are_split_at_the_first_equals_sign() {
        let parse =
            |v: &[&str]| parse_renames(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(
            parse(&["Shared=Lab Shared", "a=b=c"]).unwrap(),
            [
                ("Shared".to_string(), "Lab Shared".to_string()),
                ("a".to_string(), "b=c".to_string())
            ]
        );
        for bad in ["Shared", "=x", "x=", ""] {
            let e = parse(&[bad]).unwrap_err().to_string();
            assert!(e.contains("must have the form"), "{bad}: {e}");
        }
    }

    #[test]
    fn a_renamed_folder_is_imported_under_its_new_name() {
        let src = snap(
            &["All", "Source"],
            vec![
                ("All", "tags", vec![tag(1, "top", "All")]),
                (
                    "Source",
                    "tags",
                    vec![tag(1, "top", "All"), tag(2, "prod", "Source")],
                ),
            ],
        );
        let renamed = src
            .renamed(&[("Source".to_string(), "Lab".to_string())])
            .unwrap();
        let live = live(
            &["All", "Lab"],
            vec![
                ("All", "tags", vec![tag(1, "top", "All")]),
                ("Lab", "tags", vec![tag(1, "top", "All")]),
            ],
        );
        let plan = planned(&live, &renamed);
        assert_eq!(
            plan.ops,
            [Op::Create {
                at: Target {
                    collection: "tags",
                    folder: "Lab".to_string(),
                    name: "prod".to_string(),
                    tenant: None,
                },
                body: json!({"name": "prod", "folder": "Lab", "color": "Red"}),
            }]
        );
        assert!(plan.notes.is_empty(), "{:?}", plan.notes);
    }

    #[test]
    fn a_rename_that_cannot_be_applied_is_an_error() {
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        let e = |renames: &[(String, String)]| {
            snap(&["All", "Source"], Vec::new())
                .renamed(renames)
                .err()
                .expect("the rename is refused")
                .to_string()
        };
        assert_eq!(
            e(&[pair("source", "Lab")]),
            "snap has no folder `source` to rename; names are case-sensitive. Folders: All, Source"
        );
        assert_eq!(
            e(&[pair("Source", "All")]),
            "the renames give two folders of snap the name `All`"
        );
        assert_eq!(
            e(&[pair("Source", "a"), pair("Source", "b")]),
            "folder `Source` is renamed twice"
        );
    }

    fn with_field(mut value: Value, field: &str, members: Value) -> Value {
        value
            .as_object_mut()
            .unwrap()
            .insert(field.to_string(), members);
        value
    }

    /// The snapshot's export skipped folder `F`, so `diff` compares nothing
    /// there, but the tenant's `F` was read and its rule names the address.
    #[test]
    fn a_referrer_in_a_folder_the_snapshot_skipped_refuses_the_delete() {
        let web = address(1, "web", "All", "10.0.0.1/32");
        let allow = with_field(rule(2, "allow", "F"), "source", json!(["web"]));
        let live = live(
            &["All", "F"],
            vec![
                ("All", "addresses", vec![web.clone()]),
                ("F", "addresses", vec![web]),
                ("F", "security-rules", vec![allow]),
            ],
        );
        let mut skipped = manifest("tsg-src", &["All"]);
        skipped.skipped_folders = vec!["F".to_string()];
        let (snap, _) = side_with("snap", skipped, Vec::new());
        let e = refused(&live, &snap);
        assert!(
            e.contains(
                "cannot delete All/addresses/web: still referenced by F/security-rules/allow \
                 (source)"
            ),
            "{e}"
        );
    }

    /// The snapshot has no address listing for `F`, so the inherited copy
    /// of the address there is not compared and gets no delete of its own.
    #[test]
    fn a_referrer_next_to_a_collection_the_snapshot_lacks_refuses_the_delete() {
        let web = address(1, "web", "All", "10.0.0.1/32");
        let allow = with_field(rule(2, "allow", "F"), "source", json!(["web"]));
        let live = live(
            &["All", "F"],
            vec![
                ("All", "addresses", vec![web.clone()]),
                ("F", "addresses", vec![web]),
                ("F", "security-rules", vec![allow.clone()]),
            ],
        );
        let mut partial = manifest("tsg-src", &["All", "F"]);
        partial.folders[1].unavailable = vec!["addresses".to_string()];
        let (snap, _) = side_with("snap", partial, vec![("F", "security-rules", vec![allow])]);
        let e = refused(&live, &snap);
        assert!(
            e.contains(
                "cannot delete All/addresses/web: still referenced by F/security-rules/allow \
                 (source)"
            ),
            "{e}"
        );
    }

    /// An update that drops the reference is applied to the inherited copy
    /// in a folder the snapshot does not compare, so the delete is allowed.
    #[test]
    fn an_update_reaches_the_copies_in_folders_that_were_not_compared() {
        let web = address(1, "web", "All", "10.0.0.1/32");
        let before = group(2, "g", "All", &["web"]);
        let after = group(2, "g", "All", &["any"]);
        let live = live(
            &["All", "F"],
            vec![
                ("All", "addresses", vec![web.clone()]),
                ("All", "address-groups", vec![before.clone()]),
                ("F", "addresses", vec![web]),
                ("F", "address-groups", vec![before]),
            ],
        );
        let mut skipped = manifest("tsg-src", &["All"]);
        skipped.skipped_folders = vec!["F".to_string()];
        let (snap, _) = side_with(
            "snap",
            skipped,
            vec![("All", "address-groups", vec![after])],
        );
        assert_eq!(
            brief(&planned(&live, &snap)),
            ["update All/address-groups/g", "delete All/addresses/web"]
        );
    }

    /// A folder or collection the tenant refused cannot be searched for
    /// referrers, so a plan with a delete says so. A plan without one has
    /// nothing to say (see `data_a_side_does_not_have_is_never_planned`).
    #[test]
    fn a_delete_notes_the_tenant_data_the_reference_check_could_not_read() {
        let mut target = manifest("tsg-lab", &["All", "Half"]);
        target.skipped_folders = vec!["Dark".to_string()];
        target.folders[1].unavailable = vec![
            "security-rules".to_string(),
            "security-rules-post".to_string(),
        ];
        let (live_side, ids) = side_with(
            "tenant:lab",
            target,
            vec![(
                "All",
                "tags",
                vec![tag(1, "old", "All"), tag(2, "older", "All")],
            )],
        );
        let mut source = manifest("tsg-src", &["All", "Half"]);
        source.skipped_folders = vec!["Dark".to_string()];
        source.folders[1].unavailable = vec![
            "security-rules".to_string(),
            "security-rules-post".to_string(),
        ];
        let (snap, _) = side_with("snap", source, Vec::new());
        let plan = plan(&live_side, &snap, &ids, &chain(&live_side)).unwrap();
        assert_eq!(
            brief(&plan),
            ["delete All/tags/older", "delete All/tags/old"]
        );
        assert_eq!(
            plan.notes,
            [
                "Dark: tenant:lab refused every request for this folder, so references from it \
                 to the 2 object(s) to delete were not checked",
                "Half/security-rules: tenant:lab did not list it, so references from it to the \
                 2 object(s) to delete were not checked",
                "Half/security-rules-post: tenant:lab did not list it, so references from it to \
                 the 2 object(s) to delete were not checked",
            ]
        );
    }

    /// Nothing refers to anything here, so only the fixed order decides:
    /// `EXPORT_PATHS` order first, then the folder, then the name, and the
    /// reverse for deletes.
    #[test]
    fn unrelated_writes_follow_export_paths_then_folder_then_name_and_deletes_reverse() {
        let files = || -> Files {
            vec![
                (
                    "All",
                    "addresses",
                    vec![address(1, "z", "All", "10.0.0.1/32")],
                ),
                ("All", "tags", vec![tag(2, "b", "All"), tag(3, "a", "All")]),
                ("All", "security-rules", vec![rule(4, "a", "All")]),
                (
                    "Child",
                    "addresses",
                    vec![
                        address(1, "z", "All", "10.0.0.1/32"),
                        address(5, "a", "Child", "10.0.0.2/32"),
                    ],
                ),
                (
                    "Child",
                    "tags",
                    vec![tag(2, "b", "All"), tag(3, "a", "All")],
                ),
                ("Child", "security-rules", vec![rule(4, "a", "All")]),
            ]
        };
        let folders = ["All", "Child"];
        let creates = planned(&live(&folders, Vec::new()), &snap(&folders, files()));
        assert_eq!(
            brief(&creates),
            [
                "create All/addresses/z",
                "create Child/addresses/a",
                "create All/tags/a",
                "create All/tags/b",
                "create All/security-rules/a",
                "move All/security-rules/a top",
            ]
        );
        let deletes = planned(&live(&folders, files()), &snap(&folders, Vec::new()));
        assert_eq!(
            brief(&deletes),
            [
                "delete All/security-rules/a",
                "delete All/tags/b",
                "delete All/tags/a",
                "delete Child/addresses/a",
                "delete All/addresses/z",
            ]
        );
    }

    /// The snapshot's `web` is a snippet object, which is not written, and
    /// the tenant has no object of that name. `10.0.0.9` and `any` name no
    /// object on either side and say nothing.
    #[test]
    fn a_write_that_names_an_object_the_tenant_will_not_have_is_noted() {
        let mut web = address(1, "web", "Shared", "10.0.0.1/32");
        web.as_object_mut()
            .unwrap()
            .insert("snippet".to_string(), Value::from("extra"));
        let g = group(2, "g", "Shared", &["web", "10.0.0.9", "any"]);
        let live = live(&["Shared"], Vec::new());
        let snap = snap(
            &["Shared"],
            vec![
                ("Shared", "addresses", vec![web]),
                ("Shared", "address-groups", vec![g]),
            ],
        );
        let plan = planned(&live, &snap);
        assert_eq!(brief(&plan), ["create Shared/address-groups/g"]);
        assert_eq!(
            plan.notes,
            [
                "addresses/web (snippet extra): defined in a snippet whose objects this import does not compare; not planned",
                "Shared/address-groups/g: its `static` names `web`, which the tenant will not \
                 have after this plan (the snapshot's object of that name is not written); the \
                 create stays in the plan, and the tenant may refuse it",
            ]
        );
    }

    #[test]
    fn creates_that_refer_to_each_other_in_a_loop_are_refused() {
        let live = live(&["Shared"], Vec::new());
        let snap = snap(
            &["Shared"],
            vec![(
                "Shared",
                "address-groups",
                vec![
                    group(1, "a", "Shared", &["b"]),
                    group(2, "b", "Shared", &["a"]),
                    group(3, "c", "Shared", &["any"]),
                ],
            )],
        );
        let e = refused(&live, &snap);
        assert_eq!(
            e,
            "the import cannot be planned (1 problem(s)):\n  \
             - cannot order the creates: Shared/address-groups/a is part of a loop of objects \
             that refer to each other"
        );
    }

    #[test]
    fn warnings_of_the_comparison_are_kept_in_the_plan() {
        let nameless = vec![json!({"folder": "Shared", "color": "Red"})];
        let live = live(&["Shared"], vec![("Shared", "tags", nameless.clone())]);
        let plan = planned(
            &live,
            &snap(&["Shared"], vec![("Shared", "tags", nameless)]),
        );
        assert_eq!(plan.warnings.len(), 2, "{:?}", plan.warnings);
        assert!(
            plan.warnings[0]
                .starts_with("tenant:lab: Shared/tags holds 1 object(s) without a name"),
            "{:?}",
            plan.warnings
        );
        assert!(plan.warnings[1].starts_with("snap: Shared/tags holds 1"));
    }

    /// The rule from the snippet is listed in this folder and names it as
    /// its folder, but it is not the folder's own rule and is never moved.
    #[test]
    fn a_snippet_rule_is_not_moved() {
        let mut s = rule(1, "s", "Shared");
        s.as_object_mut()
            .unwrap()
            .insert("snippet".to_string(), Value::from("extra"));
        let (a, b) = (rule(2, "a", "Shared"), rule(3, "b", "Shared"));
        let live = live(
            &["Shared"],
            vec![(
                "Shared",
                "security-rules",
                vec![s.clone(), a.clone(), b.clone()],
            )],
        );
        let snap = snap(
            &["Shared"],
            vec![("Shared", "security-rules", vec![a, b, s])],
        );
        assert!(planned(&live, &snap).ops.is_empty());
    }

    /// The filtered snapshot still holds the copies its folder inherited
    /// from the source tenant's `All`. Renamed onto `All`, the folder's own
    /// objects could not be told apart from them.
    #[test]
    fn a_rename_onto_the_folder_of_inherited_copies_is_refused() {
        let mut limited = manifest("tsg-src", &["Shared"]);
        limited.filter = vec!["Shared".to_string()];
        let (snap, _) = side_with(
            "snap",
            limited,
            vec![(
                "Shared",
                "addresses",
                vec![
                    address(1, "top", "All", "10.0.0.1/32"),
                    address(2, "local", "Shared", "10.0.0.2/32"),
                ],
            )],
        );
        let e = snap
            .renamed(&[("Shared".to_string(), "All".to_string())])
            .err()
            .expect("the rename is refused")
            .to_string();
        assert_eq!(
            e,
            "cannot rename a folder of snap to `All`: snap holds 1 object(s) inherited from a \
             folder of that name, and they could not be told apart from the renamed folder's \
             own objects; choose another target folder"
        );
    }

    #[test]
    fn two_folders_can_swap_names() {
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        let swapped = snap(
            &["X", "Y"],
            vec![
                ("X", "tags", vec![tag(1, "x", "X")]),
                ("Y", "tags", vec![tag(2, "y", "Y")]),
            ],
        )
        .renamed(&[pair("X", "Y"), pair("Y", "X")])
        .unwrap();
        let live = live(&["X", "Y"], Vec::new());
        assert_eq!(
            brief(&planned(&live, &swapped)),
            ["create X/tags/y", "create Y/tags/x"]
        );
    }

    /// What a fake tenant answers to one pull: the token, the folders
    /// listing, and every collection of every folder in request order.
    fn client(folders: &[(&str, &str)], items: &Files) -> (ScmClient, FakeTransport) {
        let read: Vec<&str> = folders.iter().map(|(name, _)| *name).collect();
        client_reading(folders, &read, items)
    }

    /// A fake tenant that lists `folders` and answers the collection
    /// requests of the folders in `read`, in that order.
    fn client_reading(
        folders: &[(&str, &str)],
        read: &[&str],
        items: &Files,
    ) -> (ScmClient, FakeTransport) {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let listing: Vec<Value> = folders
            .iter()
            .map(
                |(name, parent)| json!({"name": (*name), "parent": (*parent), "type": "container"}),
            )
            .collect();
        let total = listing.len();
        t.respond(
            200,
            &json!({"data": listing, "limit": 200, "offset": 0, "total": total}).to_string(),
        );
        for folder in read {
            for c in EXPORT_PATHS {
                let data = items
                    .iter()
                    .find(|(f, n, _)| f == folder && *n == c.name)
                    .map(|(_, _, items)| items.clone())
                    .unwrap_or_default();
                let total = data.len();
                t.respond(200, &json!({"data": data, "total": total}).to_string());
            }
            // The shaped collections have a queue of their own.
            for c in client::SHAPED_PATHS.iter().filter(|c| c.serves(folder)) {
                let data = items
                    .iter()
                    .find(|(f, n, _)| f == folder && *n == c.name)
                    .map(|(_, _, items)| items.clone())
                    .unwrap_or_default();
                t.respond_shaped_for(c.name, 200, &client::answer_of(c, &data));
            }
        }
        let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        (client, t)
    }

    fn run_with(
        from: &Path,
        map: &[&str],
        apply: bool,
        client: Option<ScmClient>,
    ) -> (Result<()>, String, usize) {
        let mode = if apply {
            Mode::Apply(Consent::Yes)
        } else {
            Mode::DryRun
        };
        run_in(from, map, mode, client)
    }

    fn run_in(
        from: &Path,
        map: &[&str],
        mode: Mode,
        client: Option<ScmClient>,
    ) -> (Result<()>, String, usize) {
        let mut client = client;
        let mut connects = 0;
        let mut connect = |name: &str| -> Result<(ScmClient, String)> {
            connects += 1;
            assert_eq!(name, "lab");
            Ok((
                client.take().expect("one connection"),
                "tsg-lab".to_string(),
            ))
        };
        let map: Vec<String> = map.iter().map(|s| s.to_string()).collect();
        let mut out = Vec::new();
        let mut notices = Vec::new();
        let result = run(
            "lab",
            from.to_str().unwrap(),
            &map,
            mode,
            &mut connect,
            &mut out,
            &mut notices,
        );
        NOTICES.with(|n| *n.borrow_mut() = String::from_utf8(notices).unwrap());
        (result, String::from_utf8(out).unwrap(), connects)
    }

    thread_local! {
        /// What the last `run_with` on this thread wrote to `notices`.
        static NOTICES: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
    }

    const FOLDERS: &[(&str, &str)] = &[("All", ""), ("Shared", "All")];

    fn tenant_items() -> Files {
        vec![
            ("All", "tags", vec![tag(1, "top", "All")]),
            (
                "Shared",
                "tags",
                vec![tag(1, "top", "All"), tag(2, "prod", "Shared")],
            ),
            (
                "Shared",
                "security-rules",
                vec![rule(3, "allow", "Shared"), rule(4, "deny", "Shared")],
            ),
        ]
    }

    #[test]
    fn a_dry_run_against_the_tenant_a_snapshot_came_from_plans_nothing_and_only_reads() {
        let base = Scratch::new("import-same");
        let snap_dir = base.join("snap");
        let (mut exporter, _) = client(FOLDERS, &tenant_items());
        export::export(&mut exporter, "tsg-lab", &snap_dir, &[]).unwrap();

        let (importer, t) = client(FOLDERS, &tenant_items());
        let (result, out, _) = run_with(&snap_dir, &[], false, Some(importer));
        result.unwrap();
        assert_eq!(
            out,
            format!(
                "import {} (tsg tsg-lab) into tenant:lab (tsg tsg-lab)\n\
                 nothing to do: the tenant matches the snapshot\n",
                snap_dir.display()
            )
        );
        let requests = t.requests();
        assert_eq!(requests.len(), 2 + 2 * EXPORT_PATHS.len());
        assert!(requests[1..].iter().all(|r| r.method == Method::Get));
    }

    #[test]
    fn a_dry_run_prints_the_same_plan_on_every_run_and_sends_no_write() {
        let base = Scratch::new("import-plan");
        let snap_dir = base.join("snap");
        let mut source = tenant_items();
        source[1].2 = vec![tag(1, "top", "All"), tag(9, "stage", "Shared")];
        source[2].2 = vec![rule(4, "deny", "Shared"), rule(3, "allow", "Shared")];
        let (mut exporter, _) = client(FOLDERS, &source);
        export::export(&mut exporter, "tsg-src", &snap_dir, &[]).unwrap();

        let text = || {
            let (importer, t) = client(FOLDERS, &tenant_items());
            let (result, out, _) = run_with(&snap_dir, &[], false, Some(importer));
            result.unwrap();
            assert!(t.requests()[1..].iter().all(|r| r.method == Method::Get));
            out
        };
        let out = text();
        let expected = format!(
            "import {} (tsg tsg-src) into tenant:lab (tsg tsg-lab)\n\
             create Shared/tags/stage\n\
             \x20 +color: Red\n\
             \x20 +folder: Shared\n\
             \x20 +name: stage\n\
             move   Shared/security-rules/allow: after deny\n\
             delete Shared/tags/prod\n\
             plan: 1 to create, 0 to update, 1 to move, 1 to delete\n",
            snap_dir.display()
        );
        assert_eq!(out, expected);
        assert_eq!(text(), expected);
    }

    #[test]
    fn a_filtered_snapshot_limits_what_is_read_from_the_tenant() {
        let base = Scratch::new("import-filtered");
        let snap_dir = base.join("snap");
        let (mut exporter, _) = client(&FOLDERS[1..], &tenant_items());
        export::export(&mut exporter, "tsg-lab", &snap_dir, &["Shared".to_string()]).unwrap();

        let (importer, t) = client(&FOLDERS[1..], &tenant_items());
        let (result, out, _) = run_with(&snap_dir, &[], false, Some(importer));
        result.unwrap();
        assert!(
            out.ends_with("nothing to do: the tenant matches the snapshot\n"),
            "{out}"
        );
        assert_eq!(t.requests().len(), 2 + EXPORT_PATHS.len());
    }

    #[test]
    fn map_folder_plans_the_snapshot_folder_into_the_named_tenant_folder() {
        let base = Scratch::new("import-map");
        let snap_dir = base.join("snap");
        let source: Files = vec![("Source", "tags", vec![tag(5, "prod", "Source")])];
        let (mut exporter, _) = client(&[("Source", "")], &source);
        export::export(&mut exporter, "tsg-src", &snap_dir, &[]).unwrap();

        let (importer, _) = client(&[("Lab", "")], &Vec::new());
        let (result, out, _) = run_with(&snap_dir, &["Source=Lab"], false, Some(importer));
        result.unwrap();
        assert!(
            out.contains("create Lab/tags/prod\n  +color: Red\n  +folder: Lab\n"),
            "{out}"
        );
        assert!(
            out.ends_with("plan: 1 to create, 0 to update, 0 to move, 0 to delete\n"),
            "{out}"
        );
    }

    #[test]
    fn apply_a_bad_snapshot_and_a_bad_rename_fail_before_any_connection() {
        let base = Scratch::new("import-refuse");
        let snap_dir = base.join("snap");
        let (mut exporter, _) = client(FOLDERS, &tenant_items());
        export::export(&mut exporter, "tsg-lab", &snap_dir, &[]).unwrap();

        let (result, out, connects) =
            run_in(&snap_dir, &[], Mode::Apply(Consent::Unavailable), None);
        let e = result.unwrap_err().to_string();
        assert_eq!(
            e,
            "--apply needs a confirmation: pass --yes, or run it with stdin, stdout, and \
             stderr on a terminal to be asked. Nothing was sent to the tenant"
        );
        assert_eq!((out.as_str(), connects), ("", 0));

        let (result, out, connects) = run_with(&base.join("missing"), &[], true, None);
        assert!(result.is_err());
        assert_eq!((out.as_str(), connects), ("", 0));

        let (result, out, connects) = run_with(&base.join("missing"), &[], false, None);
        assert!(result.is_err());
        assert_eq!((out.as_str(), connects), ("", 0));

        for map in ["Nope=Lab", "Shared"] {
            let (result, out, connects) = run_with(&snap_dir, &[map], false, None);
            assert!(result.is_err(), "{map}");
            assert_eq!((out.as_str(), connects), ("", 0));
        }
    }

    /// Collects output and notes, for each flush, how many write requests
    /// the tenant had received by then. What was written shows up in `text`
    /// only after a flush, as it would behind a buffered stdout.
    #[derive(Clone)]
    struct Watched {
        t: FakeTransport,
        text: std::rc::Rc<std::cell::RefCell<String>>,
        pending: std::rc::Rc<std::cell::RefCell<String>>,
        /// Length of `text` after each flush, with the count of requests
        /// other than GET that were sent before it (the token POST aside).
        marks: std::rc::Rc<std::cell::RefCell<Vec<(usize, usize)>>>,
    }

    fn writes_sent(t: &FakeTransport) -> usize {
        t.all_requests()[1..]
            .iter()
            .filter(|r| r.method != Method::Get)
            .count()
    }

    impl Watched {
        fn new(t: &FakeTransport) -> Self {
            Watched {
                t: t.clone(),
                text: Default::default(),
                pending: Default::default(),
                marks: Default::default(),
            }
        }

        fn text(&self) -> String {
            self.text.borrow().clone()
        }

        /// Write requests the tenant had received when the first `len`
        /// bytes of output were complete.
        fn writes_sent_by(&self, len: usize) -> usize {
            self.marks
                .borrow()
                .iter()
                .find(|(end, _)| *end >= len)
                .expect("that much was written")
                .1
        }
    }

    impl Write for Watched {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.pending
                .borrow_mut()
                .push_str(std::str::from_utf8(buf).unwrap());
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            let sent = writes_sent(&self.t);
            let mut text = self.text.borrow_mut();
            text.push_str(&std::mem::take(&mut *self.pending.borrow_mut()));
            self.marks.borrow_mut().push((text.len(), sent));
            Ok(())
        }
    }

    /// Runs `import --apply` for tenant `lab` and returns the result, stdout
    /// (watched), and stderr.
    fn apply_with(
        from: &Path,
        consent: Consent,
        client: ScmClient,
        t: &FakeTransport,
    ) -> (Result<()>, Watched, String) {
        let mut client = Some(client);
        let mut connect = |_: &str| -> Result<(ScmClient, String)> {
            Ok((
                client.take().expect("one connection"),
                "tsg-lab".to_string(),
            ))
        };
        let mut out = Watched::new(t);
        let mut notices = Vec::new();
        let result = run(
            "lab",
            from.to_str().unwrap(),
            &[],
            Mode::Apply(consent),
            &mut connect,
            &mut out,
            &mut notices,
        );
        (result, out, String::from_utf8(notices).unwrap())
    }

    /// A snapshot whose import into `tenant_items()` creates a tag, moves a
    /// rule, and deletes a tag, with the plan text of its dry run.
    fn three_step_snapshot(base: &Scratch) -> (std::path::PathBuf, String) {
        let snap_dir = base.join("snap");
        let mut source = tenant_items();
        source[1].2 = vec![tag(1, "top", "All"), tag(9, "stage", "Shared")];
        source[2].2 = vec![rule(4, "deny", "Shared"), rule(3, "allow", "Shared")];
        let (mut exporter, _) = client(FOLDERS, &source);
        export::export(&mut exporter, "tsg-src", &snap_dir, &[]).unwrap();
        let (importer, _) = client(FOLDERS, &tenant_items());
        let (result, plan, _) = run_with(&snap_dir, &[], false, Some(importer));
        result.unwrap();
        assert!(
            plan.ends_with("plan: 1 to create, 0 to update, 1 to move, 1 to delete\n"),
            "{plan}"
        );
        (snap_dir, plan)
    }

    const PUSH_NOTE: &str = "Nothing was pushed: scmuggler never pushes config, so review and \
                             push the changes in SCM.\n";

    fn stored(n: u32, name: &str) -> String {
        json!({"id": (id(n)), "name": name, "folder": "Shared"}).to_string()
    }

    fn path_of(url: &str) -> &str {
        url.strip_prefix("https://api.strata.paloaltonetworks.com")
            .expect("an API request")
    }

    #[test]
    fn apply_prints_the_dry_run_plan_before_the_first_write_and_sends_it_in_order() {
        let base = Scratch::new("apply-all");
        let (snap_dir, plan) = three_step_snapshot(&base);
        let (importer, t) = client(FOLDERS, &tenant_items());
        t.respond(201, &stored(50, "stage"));
        t.respond(200, "{}");
        t.respond(200, "");
        let reads = 2 + 2 * EXPORT_PATHS.len();

        let (result, out, _) = apply_with(&snap_dir, Consent::Yes, importer, &t);
        result.unwrap();
        let text = out.text();
        assert_eq!(
            text,
            format!(
                "{plan}sending create Shared/tags/stage (1 of 3)\n\
                 applied create Shared/tags/stage\n\
                 sending move Shared/security-rules/allow: after deny (2 of 3)\n\
                 applied move Shared/security-rules/allow: after deny\n\
                 sending delete Shared/tags/prod (3 of 3)\n\
                 applied delete Shared/tags/prod\n\
                 applied all 3 operation(s). {PUSH_NOTE}"
            )
        );
        assert_eq!(out.writes_sent_by(plan.len()), 0);
        let sending = plan.len() + "sending create Shared/tags/stage (1 of 3)\n".len();
        assert_eq!(out.writes_sent_by(sending), 0);
        let line_one = sending + "applied create Shared/tags/stage\n".len();
        assert_eq!(out.writes_sent_by(line_one), 1);

        let requests = t.requests();
        assert!(requests[1..reads].iter().all(|r| r.method == Method::Get));
        let sent: Vec<(Method, &str)> = requests[reads..]
            .iter()
            .map(|r| (r.method, path_of(&r.url)))
            .collect();
        let move_path = format!("/config/security/v1/security-rules/{}:move", id(3));
        let delete_path = format!("/config/objects/v1/tags/{}", id(2));
        assert_eq!(
            sent,
            [
                (Method::Post, "/config/objects/v1/tags"),
                (Method::Post, move_path.as_str()),
                (Method::Delete, delete_path.as_str()),
            ]
        );
        assert_eq!(
            String::from_utf8(requests[reads].body.clone()).unwrap(),
            json!({"color": "Red", "folder": "Shared", "name": "stage"}).to_string()
        );
        assert_eq!(
            String::from_utf8(requests[reads + 1].body.clone()).unwrap(),
            json!({"destination": "after", "destination_rule": (id(4)), "rulebase": "pre"})
                .to_string()
        );
        assert!(requests[reads..].iter().all(|r| !r.retry_safe));
    }

    #[test]
    fn apply_stops_at_the_first_failure_and_reports_what_was_and_was_not_applied() {
        let base = Scratch::new("apply-stop");
        let (snap_dir, plan) = three_step_snapshot(&base);
        let (importer, t) = client(FOLDERS, &tenant_items());
        t.respond(201, &stored(50, "stage"));
        t.respond(409, r#"{"_errors":[{"code":"E016","message":"conflict"}]}"#);
        let reads = 2 + 2 * EXPORT_PATHS.len();

        let (result, out, _) = apply_with(&snap_dir, Consent::Yes, importer, &t);
        let e = result.unwrap_err().to_string();
        assert_eq!(
            e,
            "the import stopped at operation 2 of 3: 1 applied, 1 failed and was not applied, 1 \
             not sent"
        );
        assert_eq!(t.requests().len(), reads + 2);
        let move_path = format!("/config/security/v1/security-rules/{}:move", id(3));
        assert_eq!(
            out.text(),
            format!(
                "{plan}sending create Shared/tags/stage (1 of 3)\n\
                 applied create Shared/tags/stage\n\
                 sending move Shared/security-rules/allow: after deny (2 of 3)\n\
                 FAILED move Shared/security-rules/allow: after deny: POST {move_path}: HTTP \
                 409: {{\"_errors\":[{{\"code\":\"E016\",\"message\":\"conflict\"}}]}}\n\
                 applied 1 of 3 operation(s); 1 failed and was not applied; 1 not sent\n\
                 not sent: delete Shared/tags/prod\n\
                 {PUSH_NOTE}"
            )
        );
    }

    #[test]
    fn a_first_operation_that_is_refused_leaves_nothing_applied() {
        let base = Scratch::new("apply-first");
        let (snap_dir, plan) = three_step_snapshot(&base);
        let (importer, t) = client(FOLDERS, &tenant_items());
        t.respond(403, "{}");
        let (result, out, _) = apply_with(&snap_dir, Consent::Yes, importer, &t);
        assert!(result.is_err());
        assert_eq!(writes_sent(&t), 1);
        assert_eq!(
            out.text(),
            format!(
                "{plan}sending create Shared/tags/stage (1 of 3)\n\
                 FAILED create Shared/tags/stage: POST /config/objects/v1/tags: HTTP 403: \
                 {{}}\n\
                 applied 0 of 3 operation(s); 1 failed and was not applied; 2 not sent\n\
                 not sent: move Shared/security-rules/allow: after deny\n\
                 not sent: delete Shared/tags/prod\n"
            )
        );
    }

    #[test]
    fn a_write_with_an_unknown_outcome_is_not_repeated_and_is_reported_as_unknown() {
        for network in [false, true] {
            let base = Scratch::new("apply-unknown");
            let (snap_dir, plan) = three_step_snapshot(&base);
            let (importer, t) = client(FOLDERS, &tenant_items());
            if network {
                t.fail("connection reset");
            } else {
                t.respond(503, "busy");
            }
            let (result, out, _) = apply_with(&snap_dir, Consent::Yes, importer, &t);
            let e = result.unwrap_err().to_string();
            assert_eq!(
                e,
                "the import stopped at operation 1 of 3: 0 applied, the outcome of 1 is \
                 unknown, 2 not sent"
            );
            assert_eq!(writes_sent(&t), 1, "network {network}");
            let text = out.text();
            let rest = text.strip_prefix(plan.as_str()).expect("the plan first");
            assert!(
                rest.starts_with(
                    "sending create Shared/tags/stage (1 of 3)\n\
                     UNKNOWN create Shared/tags/stage: POST /config/objects/v1/tags: "
                ),
                "{rest}"
            );
            assert!(
                rest.contains("may or may not have been applied and was not sent again"),
                "{rest}"
            );
            assert!(
                rest.ends_with(&format!(
                    "applied 0 of 3 operation(s); the outcome of 1 is unknown; 2 not sent\n\
                     not sent: move Shared/security-rules/allow: after deny\n\
                     not sent: delete Shared/tags/prod\n\
                     {PUSH_NOTE}"
                )),
                "{rest}"
            );
        }
    }

    #[test]
    fn an_accepted_write_with_an_unreadable_answer_counts_as_applied_and_stops() {
        let base = Scratch::new("apply-unread");
        let (snap_dir, plan) = three_step_snapshot(&base);
        let (importer, t) = client(FOLDERS, &tenant_items());
        t.respond(201, "not json");
        let (result, out, _) = apply_with(&snap_dir, Consent::Yes, importer, &t);
        let e = result.unwrap_err().to_string();
        assert_eq!(
            e,
            "the import stopped at operation 1 of 3: 1 applied, the last of them was accepted \
             but its answer could not be read, 2 not sent"
        );
        assert_eq!(writes_sent(&t), 1);
        let text = out.text();
        let rest = text.strip_prefix(plan.as_str()).expect("the plan first");
        assert!(
            rest.starts_with(
                "sending create Shared/tags/stage (1 of 3)\nUNREAD create Shared/tags/stage: "
            ),
            "{rest}"
        );
        assert!(
            rest.contains(
                "applied 1 of 3 operation(s); the last of them was accepted but its answer \
                 could not be read; 2 not sent\n"
            ),
            "{rest}"
        );
    }

    /// Answers the prompt and records how much output existed and how many
    /// write requests had been sent when the answer was read.
    struct Answer {
        text: std::io::Cursor<Vec<u8>>,
        out: Option<Watched>,
        seen: std::rc::Rc<std::cell::Cell<Option<(usize, usize)>>>,
    }

    impl std::io::Read for Answer {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            std::io::Read::read(&mut self.text, buf)
        }
    }

    impl BufRead for Answer {
        fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
            if let Some(out) = &self.out {
                self.seen.set(Some((out.text().len(), writes_sent(&out.t))));
            }
            self.text.fill_buf()
        }

        fn consume(&mut self, amount: usize) {
            self.text.consume(amount)
        }
    }

    fn answer(text: &str) -> Answer {
        Answer {
            text: std::io::Cursor::new(text.as_bytes().to_vec()),
            out: None,
            seen: Default::default(),
        }
    }

    #[test]
    fn apply_without_a_yes_sends_no_write_request() {
        for reply in ["n\n", "\n", "", "yess\n", "no\n", "y y\n"] {
            let base = Scratch::new("apply-declined");
            let (snap_dir, plan) = three_step_snapshot(&base);
            let (importer, t) = client(FOLDERS, &tenant_items());
            let mut input = answer(reply);
            let (result, out, notices) =
                apply_with(&snap_dir, Consent::Ask(&mut input), importer, &t);
            assert_eq!(
                result.unwrap_err().to_string(),
                "not confirmed; nothing was sent to the tenant",
                "{reply:?}"
            );
            assert_eq!(out.text(), plan, "{reply:?}");
            assert_eq!(writes_sent(&t), 0, "{reply:?}");
            assert!(
                notices.ends_with("Apply these 3 operation(s) to tenant:lab (tsg tsg-lab)? [y/N] "),
                "{notices}"
            );
        }
    }

    #[test]
    fn a_typed_yes_is_asked_for_after_the_plan_and_then_applies_it() {
        for reply in ["y\n", "Y\n", "yes\n", " YES \n", "y"] {
            let base = Scratch::new("apply-asked");
            let (snap_dir, plan) = three_step_snapshot(&base);
            let (importer, t) = client(FOLDERS, &tenant_items());
            t.respond(201, &stored(50, "stage"));
            t.respond(200, "{}");
            t.respond(200, "");
            let mut input = answer(reply);
            let seen = input.seen.clone();
            let mut client = Some(importer);
            let mut connect = |_: &str| -> Result<(ScmClient, String)> {
                Ok((client.take().unwrap(), "tsg-lab".to_string()))
            };
            let mut out = Watched::new(&t);
            input.out = Some(out.clone());
            run(
                "lab",
                snap_dir.to_str().unwrap(),
                &[],
                Mode::Apply(Consent::Ask(&mut input)),
                &mut connect,
                &mut out,
                &mut Vec::new(),
            )
            .unwrap();
            assert_eq!(seen.get(), Some((plan.len(), 0)), "{reply:?}");
            assert_eq!(writes_sent(&t), 3, "{reply:?}");
        }
    }

    /// Runs `import --apply` with a question at the terminal, for tenant
    /// `lab`, and returns the result and stdout.
    fn ask_with(
        from: &Path,
        input: &mut dyn BufRead,
        notices: &mut dyn Write,
        client: ScmClient,
        t: &FakeTransport,
    ) -> (Result<()>, Watched) {
        let mut client = Some(client);
        let mut connect = |_: &str| -> Result<(ScmClient, String)> {
            Ok((client.take().unwrap(), "tsg-lab".to_string()))
        };
        let mut out = Watched::new(t);
        let result = run(
            "lab",
            from.to_str().unwrap(),
            &[],
            Mode::Apply(Consent::Ask(input)),
            &mut connect,
            &mut out,
            notices,
        );
        (result, out)
    }

    #[test]
    fn the_question_is_on_the_terminal_before_the_answer_is_read() {
        let base = Scratch::new("apply-prompt-flush");
        let (snap_dir, _) = three_step_snapshot(&base);
        let (importer, t) = client(FOLDERS, &tenant_items());
        let mut notices = Watched::new(&t);
        let mut input = answer("n\n");
        input.out = Some(notices.clone());
        let seen = input.seen.clone();
        let (result, _) = ask_with(&snap_dir, &mut input, &mut notices, importer, &t);
        assert!(result.is_err());
        let shown = notices.text();
        assert!(shown.ends_with("? [y/N] "), "{shown}");
        assert_eq!(seen.get(), Some((shown.len(), 0)));
    }

    #[test]
    fn a_question_that_cannot_be_shown_is_no_consent() {
        let base = Scratch::new("apply-prompt-fails");
        let (snap_dir, plan) = three_step_snapshot(&base);
        let (importer, t) = client(FOLDERS, &tenant_items());
        let mut input = answer("y\n");
        input.out = Some(Watched::new(&t));
        let seen = input.seen.clone();
        let (result, out) = ask_with(&snap_dir, &mut input, &mut Closed, importer, &t);
        let e = result.unwrap_err();
        assert_eq!(
            e.to_string(),
            "write the confirmation prompt; nothing was sent to the tenant"
        );
        assert_eq!(out.text(), plan);
        assert_eq!(seen.get(), None, "the answer was read without a question");
        assert_eq!(writes_sent(&t), 0);
    }

    struct Unreadable;

    impl std::io::Read for Unreadable {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("input is gone"))
        }
    }

    impl BufRead for Unreadable {
        fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
            Err(std::io::Error::other("input is gone"))
        }

        fn consume(&mut self, _: usize) {}
    }

    #[test]
    fn an_answer_that_cannot_be_read_is_no_consent() {
        let invalid: &[u8] = b"y\xff\n";
        let mut inputs: [Box<dyn BufRead>; 2] = [
            Box::new(Unreadable),
            Box::new(std::io::Cursor::new(invalid)),
        ];
        for input in &mut inputs {
            let base = Scratch::new("apply-answer-fails");
            let (snap_dir, plan) = three_step_snapshot(&base);
            let (importer, t) = client(FOLDERS, &tenant_items());
            let mut notices = Vec::new();
            let (result, out) = ask_with(&snap_dir, input.as_mut(), &mut notices, importer, &t);
            let e = result.unwrap_err();
            assert_eq!(
                e.to_string(),
                "read the confirmation; nothing was sent to the tenant"
            );
            assert_eq!(out.text(), plan);
            assert_eq!(writes_sent(&t), 0);
        }
    }

    #[test]
    fn apply_with_nothing_to_do_asks_nothing_and_sends_nothing() {
        let base = Scratch::new("apply-empty");
        let snap_dir = base.join("snap");
        let (mut exporter, _) = client(FOLDERS, &tenant_items());
        export::export(&mut exporter, "tsg-lab", &snap_dir, &[]).unwrap();
        let (importer, t) = client(FOLDERS, &tenant_items());
        let mut input = answer("y\n");
        let (result, out, notices) = apply_with(&snap_dir, Consent::Ask(&mut input), importer, &t);
        result.unwrap();
        assert!(
            out.text()
                .ends_with("nothing to do: the tenant matches the snapshot\n"),
            "{}",
            out.text()
        );
        assert_eq!(notices, "");
        assert_eq!(writes_sent(&t), 0);
    }

    struct Closed;

    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn apply_sends_nothing_when_the_plan_cannot_be_printed() {
        let base = Scratch::new("apply-closed");
        let (snap_dir, _) = three_step_snapshot(&base);
        let (importer, t) = client(FOLDERS, &tenant_items());
        let mut client = Some(importer);
        let mut connect = |_: &str| -> Result<(ScmClient, String)> {
            Ok((client.take().unwrap(), "tsg-lab".to_string()))
        };
        let e = run(
            "lab",
            snap_dir.to_str().unwrap(),
            &[],
            Mode::Apply(Consent::Yes),
            &mut connect,
            &mut Closed,
            &mut Vec::new(),
        )
        .unwrap_err();
        assert_eq!(
            e.to_string(),
            "write the plan; nothing was sent to the tenant"
        );
        assert_eq!(writes_sent(&t), 0);
    }

    #[test]
    fn a_plan_that_is_refused_is_not_applied() {
        let base = Scratch::new("apply-refused-plan");
        let snap_dir = base.join("snap");
        let source: Files = vec![(
            "Shared",
            "security-rules",
            vec![
                json!({"id": (id(3)), "name": "allow", "folder": "Shared", "action": "allow",
                        "tag": ["prod"]}),
            ],
        )];
        let (mut exporter, _) = client(FOLDERS, &source);
        export::export(&mut exporter, "tsg-src", &snap_dir, &[]).unwrap();
        let mut target = tenant_items();
        target[2].2 = vec![
            json!({"id": (id(3)), "name": "allow", "folder": "Shared", "action": "allow",
                   "tag": ["prod"]}),
        ];
        let (importer, t) = client(FOLDERS, &target);
        let (result, out, _) = apply_with(&snap_dir, Consent::Yes, importer, &t);
        let e = result.unwrap_err().to_string();
        assert!(e.contains("cannot delete Shared/tags/prod"), "{e}");
        assert_eq!(out.text(), "");
        assert_eq!(writes_sent(&t), 0);
    }

    fn at(collection: &'static str, name: &str) -> Target {
        Target {
            collection,
            folder: "Shared".to_string(),
            name: name.to_string(),
            tenant: None,
        }
    }

    fn plan_of(ops: Vec<Op>) -> Plan {
        Plan {
            source: ("snap".to_string(), "tsg-src".to_string()),
            target: ("tenant:lab".to_string(), "tsg-lab".to_string()),
            ops,
            notes: Vec::new(),
            warnings: Vec::new(),
            tenant_ids: TenantIds::new(),
            info: Vec::new(),
        }
    }

    fn writer() -> (ScmClient, FakeTransport) {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        (client, t)
    }

    fn bodies(t: &FakeTransport) -> Vec<(Method, String, String)> {
        t.requests()[1..]
            .iter()
            .map(|r| {
                (
                    r.method,
                    path_of(&r.url).to_string(),
                    String::from_utf8(r.body.clone()).unwrap(),
                )
            })
            .collect()
    }

    fn created_rule_ops(rulebase: &'static str) -> Vec<Op> {
        let body = |name: &str| json!({"name": name, "folder": "Shared", "action": "allow"});
        vec![
            Op::Create {
                at: at(rulebase, "n1"),
                body: body("n1"),
            },
            Op::Create {
                at: at(rulebase, "n2"),
                body: body("n2"),
            },
            Op::Move {
                at: at(rulebase, "n1"),
                id: None,
                to: Anchor::Top,
            },
            Op::Move {
                at: at(rulebase, "n2"),
                id: None,
                to: Anchor::After {
                    name: "n1".to_string(),
                    id: None,
                },
            },
            Op::Move {
                at: at(rulebase, "old"),
                id: Some(id(7)),
                to: Anchor::After {
                    name: "n2".to_string(),
                    id: None,
                },
            },
        ]
    }

    #[test]
    fn a_created_rule_is_moved_by_the_id_its_create_answered_with() {
        let movable: Vec<&Collection> = EXPORT_PATHS.iter().filter(|c| c.movable).collect();
        assert_eq!(movable.len(), 10);
        for c in movable {
            let (rulebase, rules) = (c.name, c.path);
            let position = c.rulebase().unwrap().as_str();
            let plan = plan_of(created_rule_ops(rulebase));
            let (mut client, t) = writer();
            t.respond(201, &stored(61, "n1"));
            t.respond(201, &stored(62, "n2"));
            t.respond(200, "{}").respond(200, "{}").respond(200, "{}");
            let mut progress = Vec::new();
            let applied = execute(&plan, &mut client, &mut progress);
            assert!(applied.failure.is_none(), "{applied:?}");
            assert_eq!(applied.applied, 5);
            let sent = bodies(&t);
            assert_eq!(sent[0].1, format!("{rules}?position={position}"));
            assert_eq!(sent[1].1, format!("{rules}?position={position}"));
            let moved = |n: u32, body: Value| {
                (
                    Method::Post,
                    format!("{rules}/{}:move", id(n)),
                    body.to_string(),
                )
            };
            assert_eq!(
                sent[2..],
                [
                    moved(61, json!({"destination": "top", "rulebase": position})),
                    moved(
                        62,
                        json!({"destination": "after", "destination_rule": (id(61)),
                               "rulebase": position})
                    ),
                    moved(
                        7,
                        json!({"destination": "after", "destination_rule": (id(62)),
                               "rulebase": position})
                    ),
                ]
            );
        }
    }

    #[test]
    fn a_move_of_a_created_rule_whose_answer_had_no_id_is_not_sent() {
        let mut ops = created_rule_ops("security-rules");
        ops.remove(1);
        ops.truncate(2);
        let plan = plan_of(ops);
        let (mut client, t) = writer();
        t.respond(201, r#"{"name":"n1"}"#);
        let applied = execute(&plan, &mut client, &mut Vec::new());
        assert_eq!(applied.applied, 1);
        let failure = applied.failure.as_ref().expect("the move fails");
        assert_eq!(
            (failure.index, failure.outcome),
            (1, WriteOutcome::NotApplied)
        );
        assert_eq!(writes_sent_after_token(&t), 1);
        assert_eq!(
            report(&plan, &applied),
            format!(
                "FAILED move Shared/security-rules/n1: to the top of the folder's rules: \
                 request not sent: the answer to the create of rule n1 gave no id to move it \
                 by\n\
                 applied 1 of 2 operation(s); 1 failed and was not applied; 0 not sent\n\
                 {PUSH_NOTE}"
            )
        );
    }

    fn writes_sent_after_token(t: &FakeTransport) -> usize {
        t.requests().len().saturating_sub(1)
    }

    #[test]
    fn an_update_and_a_delete_are_sent_to_the_planned_ids() {
        let plan = plan_of(vec![
            Op::Update {
                at: at("addresses", "web"),
                id: id(11),
                before: json!({"name": "web", "folder": "Shared", "ip_netmask": "10.0.0.1/32"}),
                body: json!({"name": "web", "folder": "Shared", "ip_netmask": "10.0.0.2/32"}),
            },
            Op::Delete {
                at: at("services", "old"),
                id: id(12),
            },
        ]);
        let (mut client, t) = writer();
        t.respond(200, &stored(11, "web")).respond(200, "");
        let mut progress = Vec::new();
        let applied = execute(&plan, &mut client, &mut progress);
        assert!(applied.failure.is_none());
        assert_eq!(
            String::from_utf8(progress).unwrap(),
            "sending update Shared/addresses/web (1 of 2)\n\
             applied update Shared/addresses/web\n\
             sending delete Shared/services/old (2 of 2)\n\
             applied delete Shared/services/old\n"
        );
        assert_eq!(
            bodies(&t),
            [
                (
                    Method::Put,
                    format!("/config/objects/v1/addresses/{}", id(11)),
                    json!({"folder": "Shared", "ip_netmask": "10.0.0.2/32", "name": "web"})
                        .to_string()
                ),
                (
                    Method::Delete,
                    format!("/config/objects/v1/services/{}", id(12)),
                    String::new()
                ),
            ]
        );
        assert_eq!(
            report(&plan, &applied),
            format!("applied all 2 operation(s). {PUSH_NOTE}")
        );
    }

    /// Takes `left` writes and fails every later one with a closed pipe.
    struct ClosesAfter {
        left: usize,
        text: String,
    }

    impl Write for ClosesAfter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.left == 0 {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            self.left -= 1;
            self.text.push_str(std::str::from_utf8(buf).unwrap());
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn execution_stops_when_progress_can_no_longer_be_written() {
        let delete = |n: u32, name: &str| Op::Delete {
            at: at("services", name),
            id: id(n),
        };
        // Lines the output takes, and the requests that were sent by then:
        // none without the first `sending` line, and the second only when
        // both the first `applied` and the second `sending` line got out.
        for (lines, sent, failed_at) in [(0, 0, 0), (1, 1, 1), (2, 1, 1)] {
            let plan = plan_of(vec![delete(1, "a"), delete(2, "b"), delete(3, "c")]);
            let (mut client, t) = writer();
            t.respond(200, "").respond(200, "").respond(200, "");
            let mut progress = ClosesAfter {
                left: lines,
                text: String::new(),
            };
            let applied = execute(&plan, &mut client, &mut progress);
            assert_eq!(applied.applied, sent, "{lines} line(s)");
            let failure = applied.failure.expect("the run stops");
            assert_eq!(
                (failure.index, failure.outcome),
                (failed_at, WriteOutcome::NotApplied),
                "{lines} line(s)"
            );
            assert_eq!(
                failure.message,
                "request not sent: the progress output could not be written (broken pipe)"
            );
            assert_eq!(writes_sent_after_token(&t), sent, "{lines} line(s)");
        }
    }

    /// Fails the write with this number (from 0) and takes every other one.
    struct FailsOnce {
        at: usize,
        seen: usize,
    }

    impl Write for FailsOnce {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.seen += 1;
            if self.seen - 1 == self.at {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn one_lost_applied_line_stops_the_run_even_if_the_output_recovers() {
        let delete = |n: u32, name: &str| Op::Delete {
            at: at("services", name),
            id: id(n),
        };
        let plan = plan_of(vec![delete(1, "a"), delete(2, "b")]);
        let (mut client, t) = writer();
        t.respond(200, "").respond(200, "");
        let applied = execute(&plan, &mut client, &mut FailsOnce { at: 1, seen: 0 });
        assert_eq!(applied.applied, 1);
        assert_eq!(applied.failure.expect("the run stops").index, 1);
        assert_eq!(writes_sent_after_token(&t), 1);
    }

    #[test]
    fn the_last_operation_counts_as_applied_when_only_its_closing_line_is_lost() {
        let plan = plan_of(vec![Op::Delete {
            at: at("services", "a"),
            id: id(1),
        }]);
        let (mut client, t) = writer();
        t.respond(200, "");
        let mut progress = ClosesAfter {
            left: 1,
            text: String::new(),
        };
        let applied = execute(&plan, &mut client, &mut progress);
        assert!(applied.failure.is_none(), "{applied:?}");
        assert_eq!(applied.applied, 1);
        assert_eq!(progress.text, "sending delete Shared/services/a (1 of 1)\n");
        assert_eq!(writes_sent_after_token(&t), 1);
    }

    /// Runs `--apply --yes` of the three-step plan into an output that
    /// closes after `writes` writes, and returns the error, the write
    /// requests sent, and stderr.
    fn apply_into_closing_output(writes: usize) -> (String, usize, String) {
        let base = Scratch::new("apply-closing");
        let (snap_dir, _) = three_step_snapshot(&base);
        let (importer, t) = client(FOLDERS, &tenant_items());
        t.respond(201, &stored(50, "stage"));
        t.respond(200, "{}");
        t.respond(200, "");
        let mut client = Some(importer);
        let mut connect = |_: &str| -> Result<(ScmClient, String)> {
            Ok((client.take().unwrap(), "tsg-lab".to_string()))
        };
        let mut out = ClosesAfter {
            left: writes,
            text: String::new(),
        };
        let mut notices = Vec::new();
        let e = run(
            "lab",
            snap_dir.to_str().unwrap(),
            &[],
            Mode::Apply(Consent::Yes),
            &mut connect,
            &mut out,
            &mut notices,
        )
        .unwrap_err();
        (
            e.to_string(),
            writes_sent(&t),
            String::from_utf8(notices).unwrap(),
        )
    }

    #[test]
    fn the_report_goes_to_the_notices_when_the_output_closes_during_the_apply() {
        const BROKEN: &str =
            "request not sent: the progress output could not be written (broken pipe)";
        // The plan is one write. With nothing more, no request is sent.
        let (e, sent, notices) = apply_into_closing_output(1);
        assert_eq!(
            e,
            "the import stopped at operation 1 of 3: 0 applied, 1 failed and was not applied, \
             2 not sent"
        );
        assert_eq!(sent, 0);
        assert_eq!(
            notices,
            format!(
                "the output could not be written; the report follows here\n\
                 FAILED create Shared/tags/stage: {BROKEN}\n\
                 applied 0 of 3 operation(s); 1 failed and was not applied; 2 not sent\n\
                 not sent: move Shared/security-rules/allow: after deny\n\
                 not sent: delete Shared/tags/prod\n"
            )
        );

        // The plan, `sending`, and `applied` of the create get out.
        let (e, sent, notices) = apply_into_closing_output(3);
        assert_eq!(
            e,
            "the import stopped at operation 2 of 3: 1 applied, 1 failed and was not applied, \
             1 not sent"
        );
        assert_eq!(sent, 1);
        assert_eq!(
            notices,
            format!(
                "the output could not be written; the report follows here\n\
                 applied: create Shared/tags/stage\n\
                 FAILED move Shared/security-rules/allow: after deny: {BROKEN}\n\
                 applied 1 of 3 operation(s); 1 failed and was not applied; 1 not sent\n\
                 not sent: delete Shared/tags/prod\n\
                 {PUSH_NOTE}"
            )
        );

        // Every operation is applied and only the closing report is lost.
        let (_, sent, notices) = {
            let base = Scratch::new("apply-closing-late");
            let (snap_dir, _) = three_step_snapshot(&base);
            let (importer, t) = client(FOLDERS, &tenant_items());
            t.respond(201, &stored(50, "stage"));
            t.respond(200, "{}");
            t.respond(200, "");
            let mut client = Some(importer);
            let mut connect = |_: &str| -> Result<(ScmClient, String)> {
                Ok((client.take().unwrap(), "tsg-lab".to_string()))
            };
            let mut out = ClosesAfter {
                left: 7,
                text: String::new(),
            };
            let mut notices = Vec::new();
            run(
                "lab",
                snap_dir.to_str().unwrap(),
                &[],
                Mode::Apply(Consent::Yes),
                &mut connect,
                &mut out,
                &mut notices,
            )
            .unwrap();
            ((), writes_sent(&t), String::from_utf8(notices).unwrap())
        };
        assert_eq!(sent, 3);
        assert_eq!(
            notices,
            format!(
                "the output could not be written; the report follows here\n\
                 applied: create Shared/tags/stage\n\
                 applied: move Shared/security-rules/allow: after deny\n\
                 applied: delete Shared/tags/prod\n\
                 applied all 3 operation(s). {PUSH_NOTE}"
            )
        );
    }

    #[test]
    fn an_id_the_client_would_refuse_fails_the_plan_before_any_write() {
        let base = Scratch::new("apply-bad-id");
        let (snap_dir, _) = three_step_snapshot(&base);
        let mut items = tenant_items();
        let prod = items[1]
            .2
            .iter_mut()
            .find(|v| v["name"] == "prod")
            .expect("the tag the plan deletes");
        prod.as_object_mut()
            .unwrap()
            .insert("id".to_string(), Value::from("tag-0002/../x"));
        let (importer, t) = client(FOLDERS, &items);
        let (result, out, _) = apply_with(&snap_dir, Consent::Yes, importer, &t);
        assert_eq!(
            result.unwrap_err().to_string(),
            "the import cannot be planned (1 problem(s)):\n  \
             - cannot delete Shared/tags/prod: the id the tenant listed for it is not a UUID"
        );
        assert_eq!(out.text(), "");
        assert_eq!(writes_sent(&t), 0);
    }

    #[test]
    fn an_object_a_write_request_cannot_carry_is_noted_and_not_planned() {
        let odd = |name: &str, field: &str, value: Value| {
            let mut v = json!({"name": name, "color": "Red"});
            v.as_object_mut().unwrap().insert(field.to_string(), value);
            v
        };
        let live_side = live(
            &["Shared"],
            vec![(
                "Shared",
                "tags",
                vec![json!({"id": (id(5)), "name": "upd", "folder": "Shared", "color": "Blue"})],
            )],
        );
        let snap = snap(
            &["Shared"],
            vec![(
                "Shared",
                "tags",
                vec![
                    tag(1, "aaa", "Shared"),
                    odd("dev", "device", Value::from("fw1")),
                    odd("num", "folder", json!(5)),
                    odd("snp", "snippet", json!(7)),
                    odd("upd", "device", Value::from("fw1")),
                ],
            )],
        );
        let plan = planned(&live_side, &snap);
        assert_eq!(brief(&plan), ["create Shared/tags/aaa"]);
        let on_device = "the object is defined in a snippet or on a device, not in a folder";
        let other_folder = "the object's folder field does not name the target folder";
        let note = |name: &str, why: &str| {
            format!(
                "Shared/tags/{name}: a write request cannot carry this object ({why}); not \
                 planned"
            )
        };
        assert_eq!(
            plan.notes,
            [
                note("dev", on_device),
                note("num", other_folder),
                note("snp", on_device),
                note("upd", on_device),
            ]
        );
        let (mut client, t) = writer();
        t.respond(201, &stored(1, "aaa"));
        let applied = execute(&plan, &mut client, &mut Vec::new());
        assert!(applied.failure.is_none(), "{applied:?}");
        assert_eq!(writes_sent_after_token(&t), 1);
    }

    #[test]
    fn a_move_by_an_id_the_client_would_refuse_fails_the_plan() {
        let with_id = |name: &str, id: &str| json!({"id": id, "name": name, "folder": "Shared", "action": "allow"});
        let wanted = vec![rule(2, "b", "Shared"), rule(1, "a", "Shared")];
        let not_a_uuid = live(
            &["Shared"],
            vec![(
                "Shared",
                "security-rules",
                vec![with_id("a", "rule-1"), with_id("b", "rule-2")],
            )],
        );
        let e = refused(
            &not_a_uuid,
            &snap(
                &["Shared"],
                vec![("Shared", "security-rules", wanted.clone())],
            ),
        );
        assert!(
            e.contains("cannot move Shared/security-rules/") && e.contains("no usable id"),
            "{e}"
        );

        let upper = id(171).to_uppercase();
        assert_ne!(upper, id(171));
        let shared_id = live(
            &["Shared"],
            vec![(
                "Shared",
                "security-rules",
                vec![with_id("a", &id(171)), with_id("b", &upper)],
            )],
        );
        let e = refused(
            &shared_id,
            &snap(&["Shared"], vec![("Shared", "security-rules", wanted)]),
        );
        assert_eq!(
            e,
            "the import cannot be planned (1 problem(s)):\n  \
             - cannot move Shared/security-rules/a: the tenant listed the same id for it and \
             for the rule above it"
        );
    }

    #[test]
    fn the_report_escapes_names_and_the_server_text() {
        let plan = plan_of(vec![
            Op::Delete {
                at: at("tags", "a\u{1b}[2J"),
                id: id(1),
            },
            Op::Delete {
                at: at("tags", "b\u{202e}"),
                id: id(2),
            },
        ]);
        let (mut client, t) = writer();
        t.respond(409, "bad\u{1b}[31m");
        let mut progress = Vec::new();
        let applied = execute(&plan, &mut client, &mut progress);
        let text = report(&plan, &applied);
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{202e}'),
            "{text:?}"
        );
        assert!(
            text.contains("FAILED delete Shared/tags/a\\u{1b}[2J: "),
            "{text}"
        );
        assert!(
            text.contains("not sent: delete Shared/tags/b\\u{202e}\n"),
            "{text}"
        );
    }

    #[test]
    fn a_refused_plan_prints_nothing() {
        let base = Scratch::new("import-refused-plan");
        let snap_dir = base.join("snap");
        let source: Files = vec![(
            "Shared",
            "address-groups",
            vec![group(2, "g", "Shared", &["web"])],
        )];
        let (mut exporter, _) = client(&FOLDERS[1..], &source);
        export::export(&mut exporter, "tsg-src", &snap_dir, &[]).unwrap();

        let target: Files = vec![
            (
                "Shared",
                "addresses",
                vec![address(1, "web", "Shared", "10.0.0.1/32")],
            ),
            (
                "Shared",
                "address-groups",
                vec![group(2, "g", "Shared", &["web"])],
            ),
        ];
        let (importer, _) = client(&FOLDERS[1..], &target);
        let (result, out, _) = run_with(&snap_dir, &[], false, Some(importer));
        let e = result.unwrap_err().to_string();
        assert!(e.contains("cannot delete Shared/addresses/web"), "{e}");
        assert_eq!(out, "");
    }

    const TREE: &[(&str, &str)] = &[
        ("All", ""),
        ("Other", "All"),
        ("Shared", "All"),
        ("Child", "Shared"),
    ];

    /// The folders the collection requests after the token and the folders
    /// listing asked for, one entry per folder in request order.
    fn folders_read(t: &FakeTransport) -> Vec<String> {
        let mut read: Vec<String> = Vec::new();
        for request in &t.requests()[2..] {
            let (_, query) = request.url.split_once('?').expect("a query");
            let folder = query
                .split('&')
                .find_map(|pair| pair.strip_prefix("folder="))
                .expect("a folder parameter")
                .replace("Prisma%20Access", "Shared");
            if read.last() != Some(&folder) {
                read.push(folder);
            }
        }
        read
    }

    fn snapshot_of_shared_only(base: &Scratch, items: &Files) -> std::path::PathBuf {
        let snap_dir = base.join("snap");
        let (mut exporter, _) = client_reading(TREE, &["Shared"], items);
        export::export(&mut exporter, "tsg-lab", &snap_dir, &["Shared".to_string()]).unwrap();
        snap_dir
    }

    /// `--folder` does not include child folders, but a rule in a child can
    /// name an object of the imported folder, so the children are read too.
    #[test]
    fn a_filtered_import_reads_descendant_folders_and_refuses_a_delete_they_refer_to() {
        let base = Scratch::new("import-descendants");
        let snap_dir = snapshot_of_shared_only(&base, &Vec::new());

        let web = address(1, "web", "Shared", "10.0.0.1/32");
        let allow = with_field(rule(2, "allow", "Child"), "source", json!(["web"]));
        let target: Files = vec![
            ("Shared", "addresses", vec![web.clone()]),
            ("Child", "addresses", vec![web]),
            ("Child", "security-rules", vec![allow]),
        ];
        let (importer, t) = client_reading(TREE, &["Shared", "Child"], &target);
        let (result, out, _) = run_with(&snap_dir, &[], false, Some(importer));
        let e = result.unwrap_err().to_string();
        assert!(
            e.contains(
                "cannot delete Shared/addresses/web: still referenced by \
                 Child/security-rules/allow (source)"
            ),
            "{e}"
        );
        assert_eq!(out, "");
        assert_eq!(folders_read(&t), ["Shared", "Child"]);
        assert_eq!(t.requests().len(), 2 + 2 * EXPORT_PATHS.len());
    }

    #[test]
    fn a_descendant_folder_read_for_the_reference_check_is_never_planned() {
        let base = Scratch::new("import-descendants-quiet");
        let snap_dir = snapshot_of_shared_only(&base, &Vec::new());
        let target: Files = vec![("Child", "tags", vec![tag(1, "t", "Child")])];
        let (importer, t) = client_reading(TREE, &["Shared", "Child"], &target);
        let (result, out, _) = run_with(&snap_dir, &[], false, Some(importer));
        result.unwrap();
        assert_eq!(
            out,
            format!(
                "import {0} (tsg tsg-lab) into tenant:lab (tsg tsg-lab)\n\
                 ? Child: not exported to {0} (that export was limited with --folder), not \
                 compared\n\
                 nothing to do in what was planned; 1 marked `?` not planned\n",
                snap_dir.display()
            )
        );
        assert_eq!(folders_read(&t), ["Shared", "Child"]);
    }

    /// The tenant's folders listing calls the folder `Prisma Access`; the
    /// config API and scmuggler call it `Shared`.
    #[test]
    fn map_folder_takes_the_name_the_tenant_lists_a_folder_by() {
        let base = Scratch::new("import-map-listed");
        let snap_dir = base.join("snap");
        let source: Files = vec![("Source", "tags", vec![tag(5, "prod", "Source")])];
        let (mut exporter, _) = client(&[("Source", "")], &source);
        export::export(&mut exporter, "tsg-src", &snap_dir, &[]).unwrap();

        let (importer, t) = client_reading(&[("Prisma Access", "")], &["Shared"], &Vec::new());
        let (result, out, _) =
            run_with(&snap_dir, &["Source=Prisma Access"], false, Some(importer));
        result.unwrap();
        assert!(
            out.contains("create Shared/tags/prod\n  +color: Red\n  +folder: Shared\n"),
            "{out}"
        );
        assert!(
            out.ends_with("plan: 1 to create, 0 to update, 0 to move, 0 to delete\n"),
            "{out}"
        );
        assert_eq!(folders_read(&t), ["Shared"]);
    }

    #[test]
    fn a_dry_run_writes_the_warnings_of_the_comparison_to_the_notices() {
        let base = Scratch::new("import-warnings");
        let snap_dir = base.join("snap");
        let items: Files = vec![(
            "Shared",
            "tags",
            vec![json!({"folder": "Shared", "color": "Red"})],
        )];
        let (mut exporter, _) = client(&FOLDERS[1..], &items);
        export::export(&mut exporter, "tsg-lab", &snap_dir, &[]).unwrap();

        let (importer, _) = client(&FOLDERS[1..], &items);
        let (result, out, _) = run_with(&snap_dir, &[], false, Some(importer));
        result.unwrap();
        assert!(out.ends_with("nothing to do: the tenant matches the snapshot\n"));
        let notices = NOTICES.with(|n| n.borrow().clone());
        assert_eq!(notices.lines().count(), 2, "{notices}");
        assert!(
            notices
                .starts_with("warning: tenant:lab: Shared/tags holds 1 object(s) without a name"),
            "{notices}"
        );
    }

    /// `A` and `B` cannot see each other, so a group in one does not name
    /// the same-named object of the other.
    #[test]
    fn the_same_names_in_sibling_folders_give_no_order_and_no_loop() {
        let folders = ["All", "A", "B"];
        let tree = siblings(&["A", "B"]);
        let addresses = || -> Files {
            vec![
                ("A", "addresses", vec![address(1, "y", "A", "10.0.0.1/32")]),
                ("B", "addresses", vec![address(2, "x", "B", "10.0.0.2/32")]),
            ]
        };
        let mut with_groups = addresses();
        with_groups.push(("A", "address-groups", vec![group(3, "x", "A", &["y"])]));
        with_groups.push(("B", "address-groups", vec![group(4, "y", "B", &["x"])]));

        let creates = planned_in(
            &live(&folders, addresses()),
            &snap(&folders, with_groups.clone()),
            &tree,
        );
        assert_eq!(
            brief(&creates),
            ["create A/address-groups/x", "create B/address-groups/y"]
        );
        assert_eq!(creates.notes, [""; 0]);
        let deletes = planned_in(
            &live(&folders, with_groups),
            &snap(&folders, addresses()),
            &tree,
        );
        assert_eq!(
            brief(&deletes),
            ["delete B/address-groups/y", "delete A/address-groups/x"]
        );
    }

    /// Each folder nests its two groups the other way round.
    #[test]
    fn each_folder_orders_its_own_groups() {
        let folders = ["All", "X", "Y"];
        let tree = siblings(&["X", "Y"]);
        let files = || -> Files {
            vec![
                (
                    "X",
                    "address-groups",
                    vec![group(1, "a", "X", &["b"]), group(2, "b", "X", &["any"])],
                ),
                (
                    "Y",
                    "address-groups",
                    vec![group(3, "b", "Y", &["a"]), group(4, "a", "Y", &["any"])],
                ),
            ]
        };
        let creates = planned_in(&live(&folders, Vec::new()), &snap(&folders, files()), &tree);
        assert_eq!(
            brief(&creates),
            [
                "create X/address-groups/b",
                "create X/address-groups/a",
                "create Y/address-groups/a",
                "create Y/address-groups/b",
            ]
        );
        let deletes = planned_in(&live(&folders, files()), &snap(&folders, Vec::new()), &tree);
        assert_eq!(
            brief(&deletes),
            [
                "delete Y/address-groups/b",
                "delete Y/address-groups/a",
                "delete X/address-groups/a",
                "delete X/address-groups/b",
            ]
        );
    }

    #[test]
    fn deletes_that_refer_to_each_other_in_a_loop_are_refused() {
        let live = live(
            &["Shared"],
            vec![(
                "Shared",
                "address-groups",
                vec![
                    group(1, "a", "Shared", &["b"]),
                    group(2, "b", "Shared", &["a"]),
                ],
            )],
        );
        assert_eq!(
            refused(&live, &snap(&["Shared"], Vec::new())),
            "the import cannot be planned (1 problem(s)):\n  \
             - cannot order the deletes: Shared/address-groups/b is part of a loop of objects \
             that refer to each other"
        );
    }

    /// `0u` is updated to name `a`, which is in a loop with `b`. Only an
    /// object on the loop is reported.
    #[test]
    fn an_object_that_waits_for_a_loop_is_not_reported_as_part_of_it() {
        let live = live(
            &["Shared"],
            vec![(
                "Shared",
                "address-groups",
                vec![group(1, "0u", "Shared", &["any"])],
            )],
        );
        let snap = snap(
            &["Shared"],
            vec![(
                "Shared",
                "address-groups",
                vec![
                    group(1, "0u", "Shared", &["a"]),
                    group(2, "a", "Shared", &["b"]),
                    group(3, "b", "Shared", &["a"]),
                ],
            )],
        );
        assert_eq!(
            refused(&live, &snap),
            "the import cannot be planned (1 problem(s)):\n  \
             - cannot order the creates: Shared/address-groups/a is part of a loop of objects \
             that refer to each other"
        );
    }

    /// The snapshot's `Mobile` inherited `x` from `Shared`. Imported with
    /// `Shared` renamed to `Lab`, the tenant's `Mobile` is not below `Lab`
    /// and will not list the new `x`, so its rule would name nothing.
    #[test]
    fn a_create_does_not_reach_a_tenant_folder_that_is_not_below_it() {
        let x_all = address(1, "x", "All", "10.0.0.1/32");
        let x_shared = address(2, "x", "Shared", "10.0.0.2/32");
        let r = with_field(rule(3, "r", "Mobile"), "source", json!(["x"]));
        let folders = ["All", "Shared", "Lab", "Mobile"];
        let live = live(
            &folders,
            vec![
                ("All", "addresses", vec![x_all.clone()]),
                ("Shared", "addresses", vec![x_all.clone()]),
                ("Lab", "addresses", vec![x_all.clone()]),
                ("Mobile", "addresses", vec![x_all]),
                ("Mobile", "security-rules", vec![r.clone()]),
            ],
        );
        let snap = snap(
            &["All", "Shared", "Mobile"],
            vec![
                ("Shared", "addresses", vec![x_shared.clone()]),
                ("Mobile", "addresses", vec![x_shared]),
                ("Mobile", "security-rules", vec![r]),
            ],
        )
        .renamed(&[("Shared".to_string(), "Lab".to_string())])
        .unwrap();
        let tree = siblings(&["Shared", "Lab", "Mobile"]);
        let e = refused_in(&live, &snap, &tree);
        assert!(
            e.contains(
                "cannot delete All/addresses/x: still referenced by Mobile/security-rules/r \
                 (source)"
            ),
            "{e}"
        );

        // With `Mobile` below `Lab` the new `x` takes over the name.
        let below = Tree::from_pairs(&[("Shared", "All"), ("Lab", "All"), ("Mobile", "Lab")]);
        assert_eq!(
            brief(&planned_in(&live, &snap, &below)),
            ["create Lab/addresses/x", "delete All/addresses/x"]
        );
    }

    #[test]
    fn an_inherited_copy_the_tenant_folder_will_not_see_is_noted() {
        let x = address(2, "x", "Lab", "10.0.0.2/32");
        let folders = ["All", "Lab", "Mobile"];
        let live = live(&folders, Vec::new());
        let snap = snap(
            &folders,
            vec![
                ("Lab", "addresses", vec![x.clone()]),
                ("Mobile", "addresses", vec![x]),
            ],
        );
        let plan = planned_in(&live, &snap, &siblings(&["Lab", "Mobile"]));
        assert_eq!(brief(&plan), ["create Lab/addresses/x"]);
        assert_eq!(
            plan.notes,
            [
                "addresses/x (folder Lab): snap lists it in folder Mobile, which is not below \
                 Lab in the tenant, so Mobile will not have it"
            ]
        );
    }

    /// The snapshot has no data for `Child`, but the tenant's `Child` is
    /// below `Shared` and will list the `web` created there.
    #[test]
    fn a_create_reaches_the_folders_below_it_that_were_not_compared() {
        let web = address(1, "web", "All", "10.0.0.1/32");
        let allow = with_field(rule(2, "allow", "Child"), "source", json!(["web"]));
        let live = live(
            &["All", "Shared", "Child"],
            vec![
                ("All", "addresses", vec![web.clone()]),
                ("Shared", "addresses", vec![web.clone()]),
                ("Child", "addresses", vec![web]),
                ("Child", "security-rules", vec![allow]),
            ],
        );
        let mut skipped = manifest("tsg-src", &["All", "Shared"]);
        skipped.skipped_folders = vec!["Child".to_string()];
        let (snap, _) = side_with(
            "snap",
            skipped,
            vec![(
                "Shared",
                "addresses",
                vec![address(9, "web", "Shared", "10.0.0.9/32")],
            )],
        );
        assert_eq!(
            brief(&planned(&live, &snap)),
            ["create Shared/addresses/web", "delete All/addresses/web"]
        );
    }

    /// The tenant refused the address listing of `F`, so nothing shows that
    /// `F` sees `web`. `F` is below `All`, and its rule names `web`.
    #[test]
    fn a_referrer_in_a_folder_whose_listing_of_the_object_was_refused_refuses_the_delete() {
        let web = address(1, "web", "All", "10.0.0.1/32");
        let allow = with_field(rule(2, "allow", "F"), "source", json!(["web"]));
        let half = |tsg: &str, folders: &[&str]| {
            let mut m = manifest(tsg, folders);
            m.folders[1].unavailable = vec!["addresses".to_string()];
            m
        };
        let files = |with_web: bool| -> Files {
            let mut files: Files = vec![("F", "security-rules", vec![allow.clone()])];
            if with_web {
                files.push(("All", "addresses", vec![web.clone()]));
            }
            files
        };
        let live_side = side_with("tenant:lab", half("tsg-lab", &["All", "F"]), files(true));
        let e = refused(&live_side, &snap(&["All", "F"], files(false)));
        assert!(
            e.contains(
                "cannot delete All/addresses/web: still referenced by F/security-rules/allow \
                 (source)"
            ),
            "{e}"
        );

        // A folder that is not below the object's folder cannot name it.
        let live_side = side_with("tenant:lab", half("tsg-lab", &["A", "F"]), {
            let mut files = files(false);
            files.push((
                "A",
                "addresses",
                vec![address(1, "web", "A", "10.0.0.1/32")],
            ));
            files
        });
        let wanted = snap(&["A", "F"], files(false));
        let plan = planned_in(&live_side, &wanted, &siblings(&["A", "F"]));
        assert_eq!(brief(&plan), ["delete A/addresses/web"]);

        // A group of that name in a listing that was read still resolves it.
        let web_group = group(3, "web", "F", &["any"]);
        let mut with_group = files(true);
        with_group.push(("F", "address-groups", vec![web_group.clone()]));
        let live_side = side_with("tenant:lab", half("tsg-lab", &["All", "F"]), with_group);
        let mut wanted = files(false);
        wanted.push(("F", "address-groups", vec![web_group]));
        let plan = planned(&live_side, &snap(&["All", "F"], wanted));
        assert_eq!(brief(&plan), ["delete All/addresses/web"]);
    }

    /// `B` does not list `A`'s address, so the `web` its group names is not
    /// that object.
    #[test]
    fn a_same_named_reference_in_a_folder_that_does_not_list_the_object_does_not_block() {
        let folders = ["All", "A", "B"];
        let g = group(2, "g", "B", &["web"]);
        let live = live(
            &folders,
            vec![
                (
                    "A",
                    "addresses",
                    vec![address(1, "web", "A", "10.0.0.1/32")],
                ),
                ("B", "address-groups", vec![g.clone()]),
            ],
        );
        let snap = snap(&folders, vec![("B", "address-groups", vec![g])]);
        let plan = planned_in(&live, &snap, &siblings(&["A", "B"]));
        assert_eq!(brief(&plan), ["delete A/addresses/web"]);
    }

    /// With fewer than two shared rules `diff` has no order to compare and
    /// prints no `?` line, so the plan says itself that the new rules stay
    /// where the API puts them.
    #[test]
    fn rules_created_from_a_snapshot_without_recorded_order_are_noted_and_not_moved() {
        let live = live(
            &["Shared"],
            vec![("Shared", "security-rules", rules_of(&["m"]))],
        );
        let mut old = manifest("tsg-src", &["Shared"]);
        old.ordered_collections.clear();
        let (snap, _) = side_with(
            "snap",
            old,
            vec![("Shared", "security-rules", rules_of(&["a", "m", "z"]))],
        );
        let plan = planned(&live, &snap);
        assert_eq!(
            brief(&plan),
            [
                "create Shared/security-rules/a",
                "create Shared/security-rules/z"
            ]
        );
        assert_eq!(
            plan.notes,
            [
                "Shared/security-rules: snap does not record rule order, so the 2 created \
                 rule(s) are not moved into place"
            ]
        );
    }

    fn without_id(mut value: Value) -> Value {
        value.as_object_mut().unwrap().remove("id");
        value
    }

    /// `[a, b, c]` becomes `[a, c, b]`: `b` moves to right after `c`.
    #[test]
    fn a_move_of_or_after_a_rule_without_a_usable_id_is_refused() {
        let wanted = snap(
            &["Shared"],
            vec![("Shared", "security-rules", rules_of(&["a", "c", "b"]))],
        );
        for (nameless_id, problem) in [
            (
                "b",
                "cannot move Shared/security-rules/b: the tenant listed no usable id for it",
            ),
            (
                "c",
                "cannot move Shared/security-rules/c: the tenant listed no usable id for it",
            ),
        ] {
            let rules = rules_of(&["a", "b", "c"])
                .into_iter()
                .map(|r| match r["name"].as_str() == Some(nameless_id) {
                    true => without_id(r),
                    false => r,
                })
                .collect();
            let live = live(&["Shared"], vec![("Shared", "security-rules", rules)]);
            assert_eq!(
                refused(&live, &wanted),
                format!("the import cannot be planned (1 problem(s)):\n  - {problem}")
            );
        }

        // Two listings give `a` different ids.
        let live = live(
            &["All", "Child"],
            vec![
                (
                    "All",
                    "security-rules",
                    vec![rule(1, "a", "All"), rule(2, "b", "All")],
                ),
                (
                    "Child",
                    "security-rules",
                    vec![rule(7, "a", "All"), rule(2, "b", "All")],
                ),
            ],
        );
        let reordered = vec![rule(2, "b", "All"), rule(1, "a", "All")];
        let snap = snap(
            &["All", "Child"],
            vec![
                ("All", "security-rules", reordered.clone()),
                ("Child", "security-rules", reordered),
            ],
        );
        assert_eq!(
            refused(&live, &snap),
            "the import cannot be planned (1 problem(s)):\n  \
             - cannot move All/security-rules/a: the tenant listed no usable id for it"
        );
    }

    /// `web` is in the tenant and `new` is created by the same plan, so
    /// neither reference is worth a note.
    #[test]
    fn a_write_that_names_objects_the_tenant_has_or_gets_is_not_noted() {
        let web = address(1, "web", "Shared", "10.0.0.1/32");
        let live = live(
            &["Shared"],
            vec![
                ("Shared", "addresses", vec![web.clone()]),
                (
                    "Shared",
                    "address-groups",
                    vec![group(2, "h", "Shared", &["any"])],
                ),
            ],
        );
        let snap = snap(
            &["Shared"],
            vec![
                (
                    "Shared",
                    "addresses",
                    vec![web, address(3, "new", "Shared", "10.0.0.3/32")],
                ),
                (
                    "Shared",
                    "address-groups",
                    vec![
                        group(4, "g", "Shared", &["web", "new"]),
                        group(2, "h", "Shared", &["web"]),
                    ],
                ),
            ],
        );
        let plan = planned(&live, &snap);
        assert_eq!(
            brief(&plan),
            [
                "create Shared/addresses/new",
                "create Shared/address-groups/g",
                "update Shared/address-groups/h",
            ]
        );
        assert_eq!(plan.notes, [""; 0]);
    }

    /// The tenant did not list the addresses of `Shared`, so whether it has
    /// `web` is unknown and the note would be a guess.
    #[test]
    fn a_write_is_not_noted_when_the_tenant_did_not_list_what_it_names() {
        let mut target = manifest("tsg-lab", &["Shared"]);
        target.folders[0].unavailable = vec!["addresses".to_string()];
        let live_side = side_with("tenant:lab", target, Vec::new());
        let snap = snap(
            &["Shared"],
            vec![
                (
                    "Shared",
                    "addresses",
                    vec![address(1, "web", "Shared", "10.0.0.1/32")],
                ),
                (
                    "Shared",
                    "address-groups",
                    vec![group(2, "g", "Shared", &["web"])],
                ),
            ],
        );
        let plan = planned(&live_side, &snap);
        assert_eq!(brief(&plan), ["create Shared/address-groups/g"]);
        assert_eq!(
            plan.notes,
            [
                "Shared/addresses: not available in tenant:lab (the API did not list it), not \
              compared"
            ]
        );
    }

    /// A snapshot from before item 10 still holds `position`, `override_id`,
    /// and unsorted set arrays. None of that is a change to write.
    #[test]
    fn what_a_newer_export_strips_or_sorts_is_not_an_update() {
        let r = with_field(rule(1, "r", "Shared"), "source", json!(["a", "b"]));
        let live = live(
            &["Shared"],
            vec![
                ("Shared", "tags", vec![tag(2, "t", "Shared")]),
                ("Shared", "security-rules", vec![r]),
            ],
        );
        let old_tag = json!({"name": "t", "folder": "Shared", "color": "Red",
                             "override_id": (id(99))});
        let old_rule = json!({"name": "r", "folder": "Shared", "action": "allow",
                              "position": "pre", "source": ["b", "a"],
                              "destination": ["any"], "service": ["any"]});
        let old = |rule: Value| {
            raw_side(
                "snap",
                manifest("tsg-src", &["Shared"]),
                vec![
                    ("Shared", "tags", vec![old_tag.clone()]),
                    ("Shared", "security-rules", vec![rule]),
                ],
            )
        };
        let plan = planned(&live, &old(old_rule.clone()));
        assert!(plan.ops.is_empty(), "{:?}", plan.ops);
        assert_eq!(
            plan.notes,
            [
                "Shared/tags/t: differs only in fields a write does not send (override_loc, \
                 override_type, id, override_id); not planned",
                "Shared/security-rules/r: differs only in fields a write does not send \
                 (override_loc, override_type, id, override_id, position) or in the order of \
                 set members; not planned",
            ]
        );

        let changed = with_field(old_rule, "action", json!("deny"));
        let plan = planned(&live, &old(changed));
        let [Op::Update { before, body, .. }] = plan.ops.as_slice() else {
            panic!("{:?}", plan.ops);
        };
        assert_eq!(before["action"], json!("allow"));
        assert_eq!(
            *body,
            json!({"name": "r", "folder": "Shared", "action": "deny", "source": ["a", "b"],
                   "destination": ["any"], "service": ["any"]})
        );
    }

    #[test]
    fn the_text_of_a_plan_with_operations_and_notes_is_exact() {
        let long = |description: &str| {
            json!({"id": (id(1)), "name": "r", "folder": "Shared", "action": "allow",
                   "description": description, "disabled": false, "log_end": true,
                   "log_setting": "default", "policy_type": "Security"})
        };
        let mut from_snippet = tag(3, "s", "Shared");
        from_snippet
            .as_object_mut()
            .unwrap()
            .insert("snippet".to_string(), Value::from("extra"));
        let live = live(
            &["Shared"],
            vec![("Shared", "security-rules", vec![long("old")])],
        );
        let snap = snap(
            &["Shared"],
            vec![
                ("Shared", "tags", vec![tag(2, "t", "Shared"), from_snippet]),
                ("Shared", "security-rules", vec![long("new")]),
            ],
        );
        assert_eq!(
            render(&planned(&live, &snap)),
            "import snap (tsg tsg-src) into tenant:lab (tsg tsg-lab)\n\
             create Shared/tags/t\n\
             \x20 +color: Red\n\
             \x20 +folder: Shared\n\
             \x20 +name: t\n\
             update Shared/security-rules/r\n\
             \x20 @@ -1,4 +1,4 @@\n\
             \x20  action: allow\n\
             \x20 -description: old\n\
             \x20 +description: new\n\
             \x20  disabled: false\n\
             \x20  folder: Shared\n\
             ? tags/s (snippet extra): defined in a snippet whose objects this import does not compare; not planned\n\
             plan: 1 to create, 1 to update, 0 to move, 0 to delete; 1 marked `?` not planned\n"
        );
    }

    /// The rule without a name cannot be addressed, so only `a` is moved
    /// and the plan says that the nameless rule's place is not restored.
    #[test]
    fn a_rule_without_a_name_is_never_moved() {
        let nameless = json!({"folder": "Shared", "action": "deny"});
        let (a, b) = (rule(1, "a", "Shared"), rule(2, "b", "Shared"));
        let live = live(
            &["Shared"],
            vec![(
                "Shared",
                "security-rules",
                vec![a.clone(), nameless.clone(), b.clone()],
            )],
        );
        let snap = snap(
            &["Shared"],
            vec![("Shared", "security-rules", vec![b, nameless, a])],
        );
        let plan = planned(&live, &snap);
        assert_eq!(brief(&plan), ["move Shared/security-rules/a after b"]);
        assert_eq!(
            plan.notes,
            [
                "Shared/security-rules: holds a rule without a name, which cannot be moved, so \
                 its place among the moved rules is not restored"
                    .to_string(),
                order_note("Shared/security-rules")
            ]
        );
    }

    struct FailingWriter(std::io::ErrorKind);

    impl Write for FailingWriter {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(self.0.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// `import ... | head -1` closes the pipe; that is not a failure. Any
    /// other write error is.
    #[test]
    fn a_closed_pipe_is_not_an_error_and_another_write_error_is() {
        let base = Scratch::new("import-write-error");
        let snap_dir = base.join("snap");
        let (mut exporter, _) = client(FOLDERS, &tenant_items());
        export::export(&mut exporter, "tsg-lab", &snap_dir, &[]).unwrap();
        let run_into = |kind: std::io::ErrorKind| {
            let (importer, _) = client(FOLDERS, &tenant_items());
            let mut importer = Some(importer);
            let mut connect = |_: &str| -> Result<(ScmClient, String)> {
                Ok((importer.take().unwrap(), "tsg-lab".to_string()))
            };
            run(
                "lab",
                snap_dir.to_str().unwrap(),
                &[],
                Mode::DryRun,
                &mut connect,
                &mut FailingWriter(kind),
                &mut Vec::new(),
            )
        };
        run_into(std::io::ErrorKind::BrokenPipe).unwrap();
        let e = run_into(std::io::ErrorKind::StorageFull).unwrap_err();
        assert_eq!(e.to_string(), "write the plan");
    }

    /// The parents come from the tenant's folders listing: `Other` is a
    /// sibling of `Shared`, so a create in `Shared` does not reach it.
    #[test]
    fn a_dry_run_takes_the_folder_tree_from_the_tenants_listing() {
        let base = Scratch::new("import-tree");
        let snap_dir = base.join("snap");
        let web_new = address(9, "web", "Shared", "10.0.0.9/32");
        let source: Files = vec![
            ("Shared", "addresses", vec![web_new.clone()]),
            ("Child", "addresses", vec![web_new.clone()]),
            ("Other", "addresses", vec![web_new]),
        ];
        let (mut exporter, _) = client(TREE, &source);
        export::export(&mut exporter, "tsg-src", &snap_dir, &[]).unwrap();

        let (importer, _) = client(TREE, &Vec::new());
        let (result, out, _) = run_with(&snap_dir, &[], false, Some(importer));
        result.unwrap();
        assert!(
            out.contains("? addresses/web (folder Shared): ")
                && out
                    .contains("lists it in folder Other, which is not below Shared in the tenant"),
            "{out}"
        );
        assert!(!out.contains("lists it in folder Child"), "{out}");
        assert!(
            out.ends_with(
                "plan: 1 to create, 0 to update, 0 to move, 0 to delete; 1 marked `?` not \
                 planned\n"
            ),
            "{out}"
        );
    }

    /// The tenant refused the tag listing of `Child`, so no listing says
    /// which tag the address there names. `Child` is below `All`, so the
    /// name is taken to be the tag of `All`, as the delete check does.
    #[test]
    fn order_follows_a_reference_into_a_collection_the_tenant_refused_for_the_folder() {
        let a = with_field(address(2, "a", "Child", "10.0.0.1/32"), "tag", json!(["t"]));
        let half = |folders: &[&str]| {
            let mut m = manifest("tsg-lab", folders);
            m.folders[1].unavailable = vec!["tags".to_string()];
            m
        };
        // A tag `u` and a service `t` that the address does not name.
        let files = |top: &'static str| -> Files {
            let service = json!({"id": (id(4)), "name": "t", "folder": top,
                                 "protocol": {"tcp": {"port": "80"}}});
            vec![
                (top, "tags", vec![tag(1, "t", top), tag(3, "u", top)]),
                (top, "services", vec![service]),
                ("Child", "addresses", vec![a.clone()]),
            ]
        };

        let holds = side_with("tenant:lab", half(&["All", "Child"]), files("All"));
        let plan = planned(&holds, &snap(&["All", "Child"], Vec::new()));
        assert_eq!(
            brief(&plan),
            [
                "delete All/tags/u",
                "delete All/services/t",
                "delete Child/addresses/a",
                "delete All/tags/t"
            ]
        );

        let empty = side_with("tenant:lab", half(&["All", "Child"]), Vec::new());
        let plan = planned(&empty, &snap(&["All", "Child"], files("All")));
        assert_eq!(
            brief(&plan),
            [
                "create All/services/t",
                "create All/tags/t",
                "create Child/addresses/a",
                "create All/tags/u"
            ]
        );

        // An update of the tag is no create, so the address does not wait
        // for it.
        let mut recolored = files("All");
        recolored[0].2[0] = json!({"id": (id(1)), "name": "t", "folder": "All", "color": "Blue"});
        let mut without_a = files("All");
        without_a.pop();
        let had = side_with("tenant:lab", half(&["All", "Child"]), without_a);
        let plan = planned(&had, &snap(&["All", "Child"], recolored));
        assert_eq!(
            brief(&plan),
            ["create Child/addresses/a", "update All/tags/t"]
        );

        // `Child` is not below `A`, so its address cannot name the tag of
        // `A` and the fixed order stands.
        let tree = siblings(&["A", "Child"]);
        let holds = side_with("tenant:lab", half(&["A", "Child"]), files("A"));
        let plan = planned_in(&holds, &snap(&["A", "Child"], Vec::new()), &tree);
        assert_eq!(
            brief(&plan),
            [
                "delete A/tags/u",
                "delete A/tags/t",
                "delete A/services/t",
                "delete Child/addresses/a"
            ]
        );
        let empty = side_with("tenant:lab", half(&["A", "Child"]), Vec::new());
        let plan = planned_in(&empty, &snap(&["A", "Child"], files("A")), &tree);
        assert_eq!(
            brief(&plan),
            [
                "create Child/addresses/a",
                "create A/services/t",
                "create A/tags/t",
                "create A/tags/u"
            ]
        );
    }

    fn stub(n: u32, name: &str, folder: &str) -> Value {
        json!({"id": (id(n)), "name": name, "folder": folder, "policy_type": "Security"})
    }

    /// A rule the tenant lists without its content can name an object the
    /// plan deletes, and the check cannot see that. `Shared` and `Other`
    /// are children of `All`.
    #[test]
    fn a_delete_notes_the_tenant_rules_listed_without_content() {
        let folders = ["All", "Shared", "Other"];
        let tree = siblings(&["Shared", "Other"]);
        let rules = |s2: Value| -> Files {
            vec![
                (
                    "All",
                    "security-rules",
                    vec![stub(1, "r", "All"), rule(2, "full", "All")],
                ),
                (
                    "Shared",
                    "security-rules",
                    vec![
                        stub(1, "r", "All"),
                        rule(2, "full", "All"),
                        stub(3, "s", "Shared"),
                        s2,
                    ],
                ),
                (
                    "Other",
                    "security-rules",
                    vec![
                        stub(1, "r", "All"),
                        rule(2, "full", "All"),
                        stub(5, "o", "Other"),
                    ],
                ),
            ]
        };
        let mut target = rules(stub(4, "s2", "Shared"));
        let t = tag(7, "t", "All");
        target.push(("All", "tags", vec![t.clone()]));
        target.push(("Other", "tags", vec![t.clone()]));
        target.push(("Shared", "tags", vec![t, tag(8, "local", "Shared")]));
        let live_side = live(&folders, target.clone());

        // The snapshot gives `s2` its content, so only `s` stays a stub in
        // `Shared`. The rules of `All` and `Other` cannot name the tag of
        // `Shared`.
        let wanted = snap(&folders, rules(rule(4, "s2", "Shared")));
        let plan = planned_in(&live_side, &wanted, &tree);
        assert_eq!(
            brief(&plan),
            [
                "update Shared/security-rules/s2",
                "delete Shared/tags/local",
                "delete All/tags/t"
            ]
        );
        let note = |place: &str, rules: usize, objects: usize| {
            format!(
                "{place}: tenant:lab listed {rules} rule(s) of this folder without content (no \
                 `action`), so references from them to the {objects} object(s) to delete that \
                 they can name were not checked"
            )
        };
        assert_eq!(
            plan.notes,
            [
                note("All/security-rules", 1, 1),
                note("Other/security-rules", 1, 1),
                note("Shared/security-rules", 1, 2),
            ]
        );

        // Only the tag of `Shared` goes: the rules of `All` and `Other`
        // cannot name it.
        let mut keeps = rules(stub(4, "s2", "Shared"));
        keeps.extend(target[3..5].iter().cloned());
        keeps.push(("Shared", "tags", vec![tag(7, "t", "All")]));
        let plan = planned_in(&live_side, &snap(&folders, keeps), &tree);
        assert_eq!(brief(&plan), ["delete Shared/tags/local"]);
        assert_eq!(plan.notes, [note("Shared/security-rules", 2, 1)]);

        // Without a delete there is nothing to say, and a deleted rule is
        // named by nothing.
        let plan = planned_in(&live_side, &snap(&folders, target.clone()), &tree);
        assert!(
            plan.ops.is_empty() && plan.notes.is_empty(),
            "{:?}",
            plan.notes
        );
        let mut fewer = target.clone();
        fewer[0].2.pop();
        fewer[1].2.remove(1);
        fewer[2].2.remove(1);
        let plan = planned_in(&live_side, &snap(&folders, fewer), &tree);
        assert_eq!(brief(&plan), ["delete All/security-rules/full"]);
        assert!(plan.notes.is_empty(), "{:?}", plan.notes);
    }

    /// The guard matters most for a delete: the tenant's snippet object
    /// has an id, and without the guard it would be deleted.
    #[test]
    fn a_snippet_object_only_one_side_holds_is_noted_and_not_planned() {
        let from_snippet = json!({"id": (id(1)), "name": "t", "folder": "Shared",
                                  "snippet": "default", "color": "Red"});
        let with = || -> Files { vec![("Shared", "tags", vec![from_snippet.clone()])] };
        let note = "tags/t (snippet default): defined in a snippet whose objects this import does not compare; not planned";

        let plan = planned(&live(&["Shared"], with()), &snap(&["Shared"], Vec::new()));
        assert!(plan.ops.is_empty(), "{:?}", plan.ops);
        assert_eq!(plan.notes, [note]);

        let plan = planned(&live(&["Shared"], Vec::new()), &snap(&["Shared"], with()));
        assert!(plan.ops.is_empty(), "{:?}", plan.ops);
        assert_eq!(plan.notes, [note]);
    }

    /// An export with `--folder Source` records `filter: [Source]`, and the
    /// filter decides which tenant folders the import reads.
    #[test]
    fn map_folder_renames_the_folder_a_filtered_snapshot_is_limited_to() {
        let base = Scratch::new("import-map-filtered");
        let snap_dir = base.join("snap");
        let source: Files = vec![("Source", "tags", vec![tag(5, "prod", "Source")])];
        let (mut exporter, _) = client(&[("Source", "")], &source);
        export::export(&mut exporter, "tsg-src", &snap_dir, &["Source".to_string()]).unwrap();

        let opened = Snapshot::open(&snap_dir).unwrap();
        assert_eq!(opened.manifest().filter, ["Source"]);
        let renamed = opened
            .renamed(&[("Source".to_string(), "Target".to_string())])
            .unwrap();
        assert_eq!(renamed.manifest().filter, ["Target"]);
        assert_eq!(
            renamed.limited_to().map(|(_, folders)| folders),
            Some(vec!["Target".to_string()])
        );

        let tenant = &[("Other", ""), ("Target", ""), ("Kid", "Target")];
        let (importer, t) = client_reading(tenant, &["Target", "Kid"], &Vec::new());
        let (result, out, _) = run_with(&snap_dir, &["Source=Target"], false, Some(importer));
        result.unwrap();
        assert_eq!(folders_read(&t), ["Target", "Kid"]);
        assert!(
            out.contains("create Target/tags/prod\n  +color: Red\n  +folder: Target\n"),
            "{out}"
        );
        assert!(
            out.ends_with(
                "plan: 1 to create, 0 to update, 0 to move, 0 to delete; 1 marked `?` not \
                 planned\n"
            ),
            "{out}"
        );
    }

    /// `[a, b, c]` becomes `[c, b, a]`: `b` moves to right after `c` and
    /// `a` to right after `b`, so `b` is asked for its id twice.
    #[test]
    fn a_rule_without_an_id_that_moves_and_anchors_a_move_is_one_problem() {
        let rules = rules_of(&["a", "b", "c"])
            .into_iter()
            .map(|r| match r["name"].as_str() == Some("b") {
                true => without_id(r),
                false => r,
            })
            .collect();
        let live = live(&["Shared"], vec![("Shared", "security-rules", rules)]);
        let wanted = snap(
            &["Shared"],
            vec![("Shared", "security-rules", rules_of(&["c", "b", "a"]))],
        );
        assert_eq!(
            refused(&live, &wanted),
            "the import cannot be planned (1 problem(s)):\n  \
             - cannot move Shared/security-rules/b: the tenant listed no usable id for it"
        );
    }

    #[test]
    fn as_many_referrers_as_are_shown_are_all_named() {
        let groups: Vec<Value> = (0..5)
            .map(|n| group(10 + n, &format!("g{n}"), "Shared", &["web"]))
            .collect();
        let live = live(
            &["Shared"],
            vec![
                (
                    "Shared",
                    "addresses",
                    vec![address(1, "web", "Shared", "10.0.0.1/32")],
                ),
                ("Shared", "address-groups", groups.clone()),
            ],
        );
        let e = refused(
            &live,
            &snap(&["Shared"], vec![("Shared", "address-groups", groups)]),
        );
        assert!(
            e.contains("Shared/address-groups/g4 (static), which the plan leaves in place"),
            "{e}"
        );
        assert!(!e.contains("more"), "{e}");
    }

    /// The note about a nameless rule is about moves, so a rulebase where
    /// nothing moves does not get it.
    #[test]
    fn a_rule_without_a_name_is_not_noted_when_nothing_moves() {
        let nameless = json!({"folder": "Shared", "action": "deny"});
        let rules = || {
            vec![
                rule(1, "a", "Shared"),
                nameless.clone(),
                rule(2, "b", "Shared"),
            ]
        };
        let live = live(
            &["Shared"],
            vec![
                ("Shared", "security-rules", rules()),
                ("Shared", "tags", vec![tag(3, "old", "Shared")]),
            ],
        );
        let snap = snap(&["Shared"], vec![("Shared", "security-rules", rules())]);
        let plan = planned(&live, &snap);
        assert_eq!(brief(&plan), ["delete Shared/tags/old"]);
        assert!(plan.notes.is_empty(), "{:?}", plan.notes);
    }

    /// `listed_as` is the name the source tenant's folders listing showed;
    /// it says nothing about the folder the snapshot is imported into.
    #[test]
    fn a_renamed_folder_loses_the_name_its_tenant_listed_it_by() {
        let mut m = manifest("tsg-src", &["All", "Shared"]);
        m.folders[0].listed_as = Some("Root".to_string());
        m.folders[1].listed_as = Some("Prisma Access".to_string());
        let (src, _) = side_with("snap", m, Vec::new());
        let renamed = src
            .renamed(&[("Shared".to_string(), "Lab".to_string())])
            .unwrap();
        let entries: Vec<(&str, Option<&str>)> = renamed
            .manifest()
            .folders
            .iter()
            .map(|f| (f.name.as_str(), f.listed_as.as_deref()))
            .collect();
        assert_eq!(entries, [("All", Some("Root")), ("Lab", None)]);
    }

    /// A manifest that lists its collections and leaves one out says the
    /// export never asked for it, whatever data sits in its place.
    #[test]
    fn a_collection_the_manifest_leaves_out_has_no_listing() {
        let mut m = manifest("tsg-src", &["Shared"]);
        m.collections.retain(|c| c != "tags");
        let files: Files = vec![
            ("Shared", "tags", vec![tag(1, "t", "Shared")]),
            (
                "Shared",
                "addresses",
                vec![address(2, "a", "Shared", "10.0.0.1/32")],
            ),
        ];
        let (side, _) = side_with("snap", m, files);
        assert_eq!(side.listing("Shared", "tags").unwrap(), None);
        assert_eq!(
            side.listing("Shared", "addresses")
                .unwrap()
                .map(|l| l.len()),
            Some(1)
        );
        assert_eq!(side.listing("Missing", "addresses").unwrap(), None);
    }

    const EVIL_F: &str = "F\u{1b}[2J\u{202e}";
    const EVIL_G: &str = "G\u{1b}[2J\u{202e}";
    const EVIL_LIVE: &str = "Live\u{1b}[2J\u{202e}";
    const EVIL_SNAP: &str = "Snap\u{1b}[2J\u{202e}";
    /// What `printable` makes of the tail of each name above.
    const SHOWN: &str = "\\u{1b}[2J\\u{202e}";

    fn evil(prefix: &str) -> String {
        format!("{prefix}\u{1b}[2J\u{202e}")
    }

    /// Fails when `text` holds an escape or a bidi override, or lacks one
    /// of `parts` (each written with `~` where the escaped tail goes).
    fn assert_escaped(text: &str, parts: &[&str]) {
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{202e}'),
            "{text:?}"
        );
        for part in parts {
            let part = part.replace('~', SHOWN);
            assert!(text.contains(&part), "no `{part}` in:\n{text}");
        }
    }

    #[test]
    fn operations_the_header_and_reference_notes_are_escaped() {
        let (a, b) = (evil("a"), evil("b"));
        let from_snippet = json!({"name": (evil("s")), "folder": EVIL_F,
                                  "snippet": (evil("sn")), "color": "Red"});
        let carries = with_field(
            address(4, &evil("web"), EVIL_F, "10.0.0.1/32"),
            "tag",
            json!([(evil("s"))]),
        );
        let live_side = side_with(
            "tenant:lab",
            manifest(&evil("lab"), &[EVIL_F]),
            vec![(
                EVIL_F,
                "security-rules",
                vec![rule(1, &a, EVIL_F), rule(2, &b, EVIL_F)],
            )],
        );
        let (wanted, _) = side_with(
            "snap",
            manifest(&evil("src"), &[EVIL_F]),
            vec![
                (
                    EVIL_F,
                    "security-rules",
                    vec![rule(2, &b, EVIL_F), rule(1, &a, EVIL_F)],
                ),
                (EVIL_F, "tags", vec![from_snippet]),
                (EVIL_F, "addresses", vec![carries]),
            ],
        );
        assert_escaped(
            &render(&planned(&live_side, &wanted)),
            &[
                "import snap (tsg src~) into tenant:lab (tsg lab~)\n",
                "create F~/addresses/web~\n",
                "move   F~/security-rules/a~: after b~\n",
                "? tags/s~ (snippet sn~): defined in a snippet",
                "? F~/addresses/web~: its `tag` names `s~`, which the tenant will not have",
            ],
        );
    }

    #[test]
    fn notes_about_what_is_not_compared_or_not_checked_are_escaped() {
        let mut target = manifest("tsg-lab", &[EVIL_F, EVIL_LIVE]);
        target.skipped_folders = vec![evil("Dark")];
        target.folders[0].unavailable = vec!["security-rules".to_string()];
        let live_side = side_with(
            "tenant:lab",
            target,
            vec![
                (EVIL_F, "tags", vec![tag(1, "old", EVIL_F)]),
                (EVIL_F, "security-rules-post", vec![stub(2, "r", EVIL_F)]),
            ],
        );
        let wanted = snap(
            &[EVIL_F, EVIL_SNAP],
            vec![(EVIL_F, "security-rules-post", vec![stub(2, "r", EVIL_F)])],
        );
        let plan = planned(&live_side, &wanted);
        assert_eq!(plan.ops.len(), 1, "{:?}", plan.ops);
        assert_escaped(
            &render(&plan),
            &[
                "delete F~/tags/old\n",
                "? F~/security-rules: not available in tenant:lab",
                "? folder Live~: in the tenant and not in snap",
                "? folder Snap~: in snap and not in the tenant",
                "? Dark~: tenant:lab refused every request for this folder",
                "? F~/security-rules: tenant:lab did not list it",
                "? F~/security-rules-post: tenant:lab listed 1 rule(s) of this folder without",
            ],
        );
    }

    #[test]
    fn notes_about_objects_of_other_folders_are_escaped() {
        // The snapshot was limited to one folder and lists an object of
        // another.
        let web = evil("web");
        let live_side = live(
            &[EVIL_F, EVIL_LIVE],
            vec![(
                EVIL_F,
                "addresses",
                vec![address(1, &web, EVIL_G, "10.0.0.1/32")],
            )],
        );
        let mut limited = manifest("tsg-src", &[EVIL_F]);
        limited.filter = vec![EVIL_F.to_string()];
        let (wanted, _) = side_with(
            "snap",
            limited,
            vec![(
                EVIL_F,
                "addresses",
                vec![address(1, &web, EVIL_G, "10.0.0.9/32")],
            )],
        );
        assert_escaped(
            &render(&planned(&live_side, &wanted)),
            &[
                "? Live~: not exported to snap",
                "? addresses/web~ (folder G~): defined in a folder this import does not cover",
            ],
        );

        // The snapshot lists an object of `G` in `F`, and in the tenant `F`
        // is not below `G`.
        let new = address(1, &web, EVIL_G, "10.0.0.1/32");
        let wanted = snap(
            &[EVIL_F, EVIL_G],
            vec![
                (EVIL_F, "addresses", vec![new.clone()]),
                (EVIL_G, "addresses", vec![new]),
            ],
        );
        let plan = planned_in(
            &live(&[EVIL_F, EVIL_G], Vec::new()),
            &wanted,
            &siblings(&[EVIL_F, EVIL_G]),
        );
        assert_escaped(
            &render(&plan),
            &[
                "create G~/addresses/web~\n",
                "? addresses/web~ (folder G~): snap lists it in folder F~, which is not below \
                 G~ in the tenant, so F~ will not have it",
            ],
        );
    }

    #[test]
    fn notes_about_nameless_objects_and_rule_order_are_escaped() {
        let nameless_rule = json!({"folder": EVIL_F, "action": "deny"});
        let (a, b) = (rule(1, "a", EVIL_F), rule(2, "b", EVIL_F));
        let live_side = live(
            &[EVIL_F],
            vec![
                (
                    EVIL_F,
                    "tags",
                    vec![json!({"folder": EVIL_F, "color": "Red"})],
                ),
                (
                    EVIL_F,
                    "security-rules",
                    vec![a.clone(), nameless_rule.clone(), b.clone()],
                ),
            ],
        );
        let wanted = snap(
            &[EVIL_F],
            vec![
                (
                    EVIL_F,
                    "tags",
                    vec![json!({"folder": EVIL_F, "color": "Blue"})],
                ),
                (EVIL_F, "security-rules", vec![b, nameless_rule, a]),
            ],
        );
        assert_escaped(
            &render(&planned(&live_side, &wanted)),
            &[
                "move   F~/security-rules/a: after b\n",
                "? F~/tags: 2 change(s) to objects without a name",
                "? F~/security-rules: holds a rule without a name",
            ],
        );

        let mut old = manifest("tsg-src", &[EVIL_F]);
        old.ordered_collections.clear();
        let (wanted, _) = side_with(
            "snap",
            old,
            vec![(EVIL_F, "security-rules", vec![rule(1, "a", EVIL_F)])],
        );
        assert_escaped(
            &render(&planned(&live(&[EVIL_F], Vec::new()), &wanted)),
            &["? F~/security-rules: snap does not record rule order, so the 1 created rule(s)"],
        );
    }

    #[test]
    fn the_problems_of_a_refused_plan_are_escaped() {
        let (web, g, b) = (evil("web"), evil("g"), evil("b"));
        let grouped = group(2, &g, EVIL_F, &[web.as_str()]);
        let rules = |names: [&str; 3]| -> Vec<Value> {
            names
                .iter()
                .enumerate()
                .map(|(n, name)| rule(10 + n as u32, name, EVIL_F))
                .collect()
        };
        let mut current = rules(["a", &b, "c"]);
        current[1] = without_id(current[1].clone());
        let live_side = live(
            &[EVIL_F],
            vec![
                (
                    EVIL_F,
                    "addresses",
                    vec![address(1, &web, EVIL_F, "10.0.0.1/32")],
                ),
                (EVIL_F, "address-groups", vec![grouped.clone()]),
                (EVIL_F, "tags", vec![without_id(tag(3, &evil("t"), EVIL_F))]),
                (EVIL_F, "security-rules", current),
            ],
        );
        let wanted = snap(
            &[EVIL_F],
            vec![
                (EVIL_F, "address-groups", vec![grouped]),
                (EVIL_F, "security-rules", {
                    let mut reordered = rules(["a", &b, "c"]);
                    reordered.swap(1, 2);
                    reordered
                }),
            ],
        );
        assert_escaped(
            &refused(&live_side, &wanted),
            &[
                "cannot delete F~/addresses/web~: still referenced by F~/address-groups/g~ \
                 (static)",
                "cannot delete F~/tags/t~: the tenant listed it without an id",
                "cannot move F~/security-rules/b~: the tenant listed no usable id for it",
            ],
        );
    }

    #[test]
    fn the_errors_of_map_folder_and_of_the_tenant_read_are_escaped() {
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_escaped(
            &parse_renames(&[evil("bad")]).unwrap_err().to_string(),
            &["--map-folder `bad~` must have the form"],
        );
        let refused = |files: Files, renames: &[(String, String)]| {
            snap(&[EVIL_F, EVIL_G], files)
                .renamed(renames)
                .err()
                .expect("the rename is refused")
                .to_string()
        };
        assert_escaped(
            &refused(Vec::new(), &[pair(&evil("nope"), "x")]),
            &["snap has no folder `nope~` to rename", "Folders: F~, G~"],
        );
        assert_escaped(
            &refused(Vec::new(), &[pair(EVIL_F, "a"), pair(EVIL_F, "b")]),
            &["folder `F~` is renamed twice"],
        );
        assert_escaped(
            &refused(Vec::new(), &[pair(EVIL_F, EVIL_G)]),
            &["the renames give two folders of snap the name `G~`"],
        );
        let inherited: Files = vec![(EVIL_F, "tags", vec![tag(1, "t", EVIL_LIVE)])];
        assert_escaped(
            &refused(inherited, &[pair(EVIL_G, EVIL_LIVE)]),
            &["cannot rename a folder of snap to `Live~`"],
        );

        let base = Scratch::new("import-evil-tenant");
        let snap_dir = base.join("snap");
        let (mut exporter, _) = client(FOLDERS, &tenant_items());
        export::export(&mut exporter, "tsg-lab", &snap_dir, &[]).unwrap();
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.respond(403, "{}");
        let mut client = Some(ScmClient::new(
            Box::new(t.clone()),
            authenticator(&FakeClock::new()),
        ));
        let mut connect = |_: &str| -> Result<(ScmClient, String)> {
            Ok((
                client.take().expect("one connection"),
                "tsg-lab".to_string(),
            ))
        };
        let e = run(
            &evil("lab"),
            snap_dir.to_str().unwrap(),
            &[],
            Mode::DryRun,
            &mut connect,
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert_escaped(&format!("{e:#}"), &["read tenant lab~: "]);
    }

    /// The copy in the listing of `Shared` differs and the listing of `All`
    /// does not, so no operation in `All` covers the difference.
    #[test]
    fn a_difference_only_in_the_inherited_copy_of_an_object_is_noted() {
        let folders = ["All", "Shared"];
        let same = address(1, "web", "All", "10.0.0.1/32");
        let live = live(
            &folders,
            vec![
                ("All", "addresses", vec![same.clone()]),
                ("Shared", "addresses", vec![same.clone()]),
            ],
        );
        let snap = snap(
            &folders,
            vec![
                ("All", "addresses", vec![same]),
                (
                    "Shared",
                    "addresses",
                    vec![
                        address(1, "web", "All", "10.0.0.9/32"),
                        address(2, "extra", "All", "10.0.0.2/32"),
                    ],
                ),
            ],
        );
        let plan = planned(&live, &snap);
        assert!(plan.ops.is_empty(), "{:?}", plan.ops);
        assert_eq!(
            plan.notes,
            [
                "addresses/extra (folder All): the listing of a folder below All differs \
                 between the tenant and snap, but the listing of All itself does not; not \
                 planned",
                "addresses/web (folder All): the listing of a folder below All differs \
                 between the tenant and snap, but the listing of All itself does not; not \
                 planned",
            ]
        );
        assert!(render(&plan)
            .ends_with("nothing to do in what was planned; 2 marked `?` not planned\n"));
    }

    fn rules_in(folder: &str, names: &[&str]) -> Vec<Value> {
        names
            .iter()
            .map(|n| rule(u32::from(n.as_bytes()[0]), n, folder))
            .collect()
    }

    #[test]
    fn an_order_change_that_no_move_covers_is_noted() {
        let folders = ["All", "Shared"];
        let live = live(
            &folders,
            vec![
                ("All", "security-rules", rules_in("All", &["a", "b"])),
                ("Shared", "security-rules", rules_in("All", &["a", "b"])),
            ],
        );
        let snap = snap(
            &folders,
            vec![
                ("All", "security-rules", rules_in("All", &["a", "b"])),
                ("Shared", "security-rules", rules_in("All", &["b", "a"])),
            ],
        );
        let plan = planned(&live, &snap);
        assert!(plan.ops.is_empty(), "{:?}", plan.ops);
        assert_eq!(plan.notes, [order_note("Shared/security-rules")]);
    }

    #[test]
    fn an_order_change_inherited_from_a_moved_rulebase_gets_no_note() {
        let folders = ["All", "Shared"];
        let both = |names: &[&str]| -> Files {
            vec![
                ("All", "security-rules", rules_in("All", names)),
                ("Shared", "security-rules", rules_in("All", names)),
            ]
        };
        let live = live(&folders, both(&["a", "b"]));
        let plan = planned(&live, &snap(&folders, both(&["b", "a"])));
        assert_eq!(brief(&plan).len(), 1, "{:?}", plan.ops);
        assert!(plan.notes.is_empty(), "{:?}", plan.notes);
    }

    /// Before item 9 a merged listing was written to both rulebase files
    /// with each rule's `position` kept.
    #[test]
    fn a_rule_marked_for_the_other_rulebase_is_not_created() {
        let live = live(&["Mobile"], vec![]);
        let mut marked = rule(1, "local", "Mobile");
        marked
            .as_object_mut()
            .unwrap()
            .insert("position".to_string(), Value::from("pre"));
        let snap = raw_side(
            "snap",
            manifest("tsg-src", &["Mobile"]),
            vec![
                ("Mobile", "security-rules", vec![marked.clone()]),
                ("Mobile", "security-rules-post", vec![marked]),
            ],
        );
        let plan = planned(&live, &snap);
        assert_eq!(brief(&plan)[0], "create Mobile/security-rules/local");
        assert!(
            !brief(&plan)
                .iter()
                .any(|l| l.contains("security-rules-post")),
            "{:?}",
            brief(&plan)
        );
        assert_eq!(
            plan.notes,
            [
                "Mobile/security-rules-post/local: the snapshot holds this rule with `position: \
                 pre` in the file of the post rulebase (an export from before roadmap item 9 \
                 wrote a merged listing into both files), so it is not created"
            ]
        );
    }

    /// A rule without `position` in such a snapshot is in both files, and
    /// nothing in the snapshot says which rulebase holds it.
    #[test]
    fn a_rule_in_both_rulebase_files_of_a_snapshot_without_recorded_order_is_not_created() {
        let live = live(
            &["Mobile"],
            vec![("Mobile", "security-rules", vec![rule(1, "local", "Mobile")])],
        );
        let mut old = manifest("tsg-src", &["Mobile"]);
        old.ordered_collections.clear();
        let (snap, _) = side_with(
            "snap",
            old.clone(),
            vec![
                ("Mobile", "security-rules", vec![rule(1, "local", "Mobile")]),
                (
                    "Mobile",
                    "security-rules-post",
                    vec![rule(1, "local", "Mobile"), rule(2, "real", "Mobile")],
                ),
            ],
        );
        let plan = planned(&live, &snap);
        assert_eq!(brief(&plan), ["create Mobile/security-rules-post/real"]);
        assert_eq!(plan.notes.len(), 2, "{:?}", plan.notes);
        assert_eq!(
            plan.notes[0],
            "Mobile/security-rules-post/local: snap holds this rule in both rulebase files (an \
             export from before the review fixes of roadmap item 9 wrote an unmarked rule of a \
             merged listing into both), so its rulebase is not known; it is not created"
        );

        let empty = self::live(&["Mobile"], vec![]);
        let plan = planned(&empty, &snap);
        assert_eq!(brief(&plan), ["create Mobile/security-rules-post/real"]);
    }

    /// A hand-made or mixed snapshot: the copy without a `position` gives
    /// way to the copy that is marked for its own file, so one rule name
    /// gets one create.
    #[test]
    fn an_unmarked_rule_is_not_created_next_to_its_marked_copy_in_the_other_file() {
        let live = live(&["Mobile"], vec![]);
        let mut marked = rule(1, "x", "Mobile");
        marked
            .as_object_mut()
            .unwrap()
            .insert("position".to_string(), Value::from("post"));
        let snap = raw_side(
            "snap",
            manifest("tsg-src", &["Mobile"]),
            vec![
                ("Mobile", "security-rules", vec![rule(1, "x", "Mobile")]),
                ("Mobile", "security-rules-post", vec![marked]),
            ],
        );
        let plan = planned(&live, &snap);
        assert_eq!(
            brief(&plan),
            [
                "create Mobile/security-rules-post/x",
                "move Mobile/security-rules-post/x top"
            ]
        );
        assert_eq!(
            plan.notes,
            [
                "Mobile/security-rules/x: snap holds this rule in both rulebase files, and only \
                 the copy in the security-rules-post file has a `position`, so this copy is not \
                 created"
            ]
        );
    }

    /// The first version of item 9 recorded rule order and still wrote the
    /// unmarked rule of a merged listing into both files.
    #[test]
    fn a_rule_in_both_rulebase_files_is_not_created_when_order_is_recorded() {
        let live = live(
            &["Mobile"],
            vec![("Mobile", "security-rules", vec![rule(1, "local", "Mobile")])],
        );
        let snap = snap(
            &["Mobile"],
            vec![
                ("Mobile", "security-rules", vec![rule(1, "local", "Mobile")]),
                (
                    "Mobile",
                    "security-rules-post",
                    vec![rule(1, "local", "Mobile")],
                ),
            ],
        );
        assert!(snap.manifest().keeps_order_of("security-rules-post"));
        let plan = planned(&live, &snap);
        assert!(plan.ops.is_empty(), "{:?}", brief(&plan));
        assert_eq!(
            plan.notes,
            [
                "Mobile/security-rules-post/local: snap holds this rule in both rulebase files (an export from before the review fixes of roadmap item 9 wrote an unmarked rule of a merged listing into both), so its rulebase is not known; it is not created"
            ]
        );
    }

    fn order_note(place: &str) -> String {
        format!(
            "{place}: the order of the rules differs in a way the planned moves do not change \
             (a rule is moved only in the folder that defines it, and a rule without a name, \
             a snippet rule, a snippet marker, or a rule of a folder the plan does not cover is \
             never moved); that order is left as it is"
        )
    }

    /// The move in `All` puts `a` and `b` right. The rule without a name in
    /// `Shared` cannot be moved, so its place differs after the plan too.
    #[test]
    fn a_move_in_an_ancestor_does_not_hide_an_order_change_it_does_not_fix() {
        let folders = ["All", "Shared"];
        let nameless = json!({"folder": "Shared", "action": "deny", "source": ["any"]});
        let listing = |inherited: &[&str], own: Vec<Value>| -> Vec<Value> {
            rules_in("All", inherited).into_iter().chain(own).collect()
        };
        let s1 = rule(7, "s1", "Shared");
        let tenant = live(
            &folders,
            vec![
                ("All", "security-rules", rules_in("All", &["a", "b"])),
                (
                    "Shared",
                    "security-rules",
                    listing(&["a", "b"], vec![s1.clone(), nameless.clone()]),
                ),
            ],
        );
        let moved = snap(
            &folders,
            vec![
                ("All", "security-rules", rules_in("All", &["b", "a"])),
                (
                    "Shared",
                    "security-rules",
                    listing(&["b", "a"], vec![nameless.clone(), s1.clone()]),
                ),
            ],
        );
        let plan = planned(&tenant, &moved);
        assert_eq!(brief(&plan), ["move All/security-rules/a after b"]);
        assert_eq!(plan.notes, [order_note("Shared/security-rules")]);

        let only_all = snap(
            &folders,
            vec![
                ("All", "security-rules", rules_in("All", &["b", "a"])),
                (
                    "Shared",
                    "security-rules",
                    listing(&["b", "a"], vec![s1, nameless]),
                ),
            ],
        );
        let plan = planned(&tenant, &only_all);
        assert_eq!(brief(&plan), ["move All/security-rules/a after b"]);
        assert!(plan.notes.is_empty(), "{:?}", plan.notes);
    }

    fn snippet_rule(n: u32, name: &str, folder: &str) -> Value {
        let mut value = rule(n, name, folder);
        if let Some(object) = value.as_object_mut() {
            object.insert("snippet".to_string(), Value::from("snip"));
        }
        value
    }

    fn one_rulebase(rules: Vec<Value>) -> Files {
        vec![("All", "security-rules", rules)]
    }

    /// A created rule goes right below the named rule above it, or to the
    /// top. A snippet rule that the snapshot has between the two is never
    /// moved, so the new rule ends on the wrong side of it.
    #[test]
    fn a_created_rule_on_the_wrong_side_of_a_snippet_rule_is_noted() {
        let (a, b) = (rule(1, "a", "All"), rule(2, "b", "All"));
        let (d, p) = (rule(4, "d", "All"), snippet_rule(9, "p", "All"));

        let tenant = live(&["All"], one_rulebase(vec![a.clone(), p.clone()]));
        let wanted = snap(
            &["All"],
            one_rulebase(vec![a.clone(), p.clone(), d.clone()]),
        );
        let plan = planned(&tenant, &wanted);
        assert_eq!(
            brief(&plan),
            [
                "create All/security-rules/d",
                "move All/security-rules/d after a"
            ]
        );
        assert_eq!(plan.notes, [order_note("All/security-rules")]);

        let tenant = live(&["All"], one_rulebase(vec![p.clone(), a.clone()]));
        let wanted = snap(
            &["All"],
            one_rulebase(vec![p.clone(), d.clone(), a.clone()]),
        );
        // The top of a folder's rules is where its first own item sits. A
        // snippet's rule is no item of the folder, so `top` is below it.
        let plan = planned(&tenant, &wanted);
        assert_eq!(
            brief(&plan),
            [
                "create All/security-rules/d",
                "move All/security-rules/d top"
            ]
        );
        assert_eq!(plan.notes, Vec::<String>::new());

        let tenant = live(
            &["All"],
            one_rulebase(vec![a.clone(), p.clone(), b.clone()]),
        );
        let wanted = snap(&["All"], one_rulebase(vec![a, p, d, b]));
        let plan = planned(&tenant, &wanted);
        assert_eq!(
            brief(&plan),
            [
                "create All/security-rules/d",
                "move All/security-rules/d after a"
            ]
        );
        assert_eq!(plan.notes, [order_note("All/security-rules")]);
    }

    /// The move puts the new rule where the snapshot has it, so the plan
    /// carries no note, also in the listing of the folder below.
    #[test]
    fn a_created_rule_that_lands_in_its_place_gets_no_order_note() {
        let (a, b) = (rule(1, "a", "All"), rule(2, "b", "All"));
        let (d, p) = (rule(4, "d", "All"), snippet_rule(9, "p", "All"));
        let own = rule(7, "own", "Shared");
        let both = |all: Vec<Value>| -> Files {
            let below = all.iter().cloned().chain([own.clone()]).collect();
            vec![
                ("All", "security-rules", all),
                ("Shared", "security-rules", below),
            ]
        };
        let folders = ["All", "Shared"];
        let tenant = live(&folders, both(vec![a.clone(), p.clone(), b.clone()]));
        let wanted = snap(&folders, both(vec![a, d, p, b]));
        let plan = planned(&tenant, &wanted);
        assert_eq!(
            brief(&plan),
            [
                "create All/security-rules/d",
                "move All/security-rules/d after a"
            ]
        );
        assert!(plan.notes.is_empty(), "{:?}", plan.notes);
    }

    /// The first rule of a folder that has none yet is taken to land above
    /// the rules of the folders below it, as the listings put ancestors
    /// first.
    #[test]
    fn the_first_rule_of_a_folder_is_expected_above_the_rules_of_its_children() {
        let folders = ["All", "Shared"];
        let own = rule(7, "own", "Shared");
        let tenant = live(
            &folders,
            vec![
                ("All", "security-rules", Vec::new()),
                ("Shared", "security-rules", vec![own.clone()]),
            ],
        );
        let d = rule(4, "d", "All");
        let wanted = snap(
            &folders,
            vec![
                ("All", "security-rules", vec![d.clone()]),
                ("Shared", "security-rules", vec![d, own]),
            ],
        );
        let plan = planned(&tenant, &wanted);
        assert_eq!(
            brief(&plan),
            [
                "create All/security-rules/d",
                "move All/security-rules/d top"
            ]
        );
        assert!(plan.notes.is_empty(), "{:?}", plan.notes);
    }

    /// `Mid` is not in the snapshot, so its rules are never moved, and a
    /// created rule in `All` does not change their order in `Leaf`.
    #[test]
    fn a_created_rule_above_does_not_hide_an_order_change_in_a_folder_between() {
        let leaf = |order: &[&str]| -> Vec<Value> {
            rules_in("All", &["a"])
                .into_iter()
                .chain(rules_in("Mid", order))
                .collect()
        };
        let tenant = live(
            &["All", "Mid", "Leaf"],
            vec![
                ("All", "security-rules", rules_in("All", &["a"])),
                ("Mid", "security-rules", leaf(&["m", "p"])),
                ("Leaf", "security-rules", leaf(&["m", "p"])),
            ],
        );
        let with_new = |all: &[&str]| -> Snapshot {
            let inherited = rules_in("All", all);
            snap(
                &["All", "Leaf"],
                vec![
                    ("All", "security-rules", inherited.clone()),
                    (
                        "Leaf",
                        "security-rules",
                        inherited
                            .into_iter()
                            .chain(rules_in("Mid", &["p", "m"]))
                            .collect(),
                    ),
                ],
            )
        };

        let plan = planned(&tenant, &with_new(&["a"]));
        assert!(plan.ops.is_empty(), "{:?}", brief(&plan));
        assert!(
            plan.notes.contains(&order_note("Leaf/security-rules")),
            "{:?}",
            plan.notes
        );

        let plan = planned(&tenant, &with_new(&["a", "n"]));
        assert_eq!(
            brief(&plan),
            [
                "create All/security-rules/n",
                "move All/security-rules/n after a"
            ]
        );
        assert!(
            plan.notes.contains(&order_note("Leaf/security-rules")),
            "{:?}",
            plan.notes
        );
    }

    /// A hand-edited listing that puts a folder's own rules above the
    /// inherited ones cannot be reached with moves.
    #[test]
    fn a_change_in_the_order_of_whole_blocks_is_noted() {
        let folders = ["All", "Shared"];
        let (a, s) = (rule(1, "a", "All"), rule(2, "s", "Shared"));
        let tenant = live(
            &folders,
            vec![
                ("All", "security-rules", vec![a.clone()]),
                ("Shared", "security-rules", vec![a.clone(), s.clone()]),
            ],
        );
        let edited = snap(
            &folders,
            vec![
                ("All", "security-rules", vec![a.clone()]),
                ("Shared", "security-rules", vec![s, a]),
            ],
        );
        let plan = planned(&tenant, &edited);
        assert!(plan.ops.is_empty(), "{:?}", brief(&plan));
        assert_eq!(plan.notes, [order_note("Shared/security-rules")]);
    }

    /// `r` crossed a rule that is never moved. The named rules are already
    /// in the wanted order, so no move is planned and only the note says
    /// that the listings differ.
    #[test]
    fn a_rule_that_crossed_an_unmovable_rule_is_noted() {
        let named = |n: &str| rule(u32::from(n.as_bytes()[0]), n, "Shared");
        let mut from_snippet = rule(9, "from-snippet", "Shared");
        from_snippet
            .as_object_mut()
            .unwrap()
            .insert("snippet".to_string(), Value::from("office"));
        let nameless = json!({"folder": "Shared", "action": "deny", "source": ["any"]});
        for fixed in [from_snippet, nameless] {
            let tenant = live(
                &["Shared"],
                vec![(
                    "Shared",
                    "security-rules",
                    vec![named("p"), fixed.clone(), named("r"), named("q")],
                )],
            );
            let wanted = snap(
                &["Shared"],
                vec![(
                    "Shared",
                    "security-rules",
                    vec![named("p"), named("r"), fixed.clone(), named("q")],
                )],
            );
            let plan = planned(&tenant, &wanted);
            assert!(plan.ops.is_empty(), "{:?}", brief(&plan));
            assert_eq!(plan.notes, [order_note("Shared/security-rules")]);
            assert!(
                !render(&plan).contains("the tenant matches the snapshot"),
                "{}",
                render(&plan)
            );
        }
    }

    /// Every rule without a name has the same object key, so the two are
    /// told apart by their content.
    #[test]
    fn two_different_nameless_rules_that_swapped_places_are_noted() {
        let first = json!({"folder": "Shared", "action": "deny", "source": ["any"]});
        let second = json!({"folder": "Shared", "action": "allow", "source": ["any"]});
        let n1 = rule(1, "n1", "Shared");
        let tenant = live(
            &["Shared"],
            vec![(
                "Shared",
                "security-rules",
                vec![first.clone(), n1.clone(), second.clone()],
            )],
        );
        let wanted = snap(
            &["Shared"],
            vec![("Shared", "security-rules", vec![second, n1, first])],
        );
        let plan = planned(&tenant, &wanted);
        assert!(plan.ops.is_empty(), "{:?}", brief(&plan));
        assert_eq!(plan.notes, [order_note("Shared/security-rules")]);
    }

    /// The delete of `c` is the only operation, and the rule without a name
    /// stays below `d` where the snapshot has it above.
    #[test]
    fn a_nameless_rule_on_the_wrong_side_of_a_kept_rule_is_noted_beside_a_delete() {
        let nameless = json!({"folder": "All", "action": "deny", "source": ["any"]});
        let named = |n: &str| rule(u32::from(n.as_bytes()[0]), n, "All");
        let tenant = live(
            &["All"],
            vec![(
                "All",
                "security-rules",
                vec![
                    named("b"),
                    named("c"),
                    named("d"),
                    nameless.clone(),
                    named("a"),
                ],
            )],
        );
        let wanted = snap(
            &["All"],
            vec![(
                "All",
                "security-rules",
                vec![named("b"), nameless, named("d"), named("a")],
            )],
        );
        let plan = planned(&tenant, &wanted);
        assert_eq!(brief(&plan), ["delete All/security-rules/c"]);
        assert_eq!(plan.notes, [order_note("All/security-rules")]);
    }

    /// The move puts `a` right below `b`, which leaves the snippet rule
    /// above both and not between them.
    #[test]
    fn a_snippet_rule_between_moved_rules_is_noted() {
        let mut fixed = rule(9, "sn", "All");
        fixed
            .as_object_mut()
            .unwrap()
            .insert("snippet".to_string(), Value::from("x"));
        let (a, b) = (rule(1, "a", "All"), rule(2, "b", "All"));
        let tenant = live(
            &["All"],
            vec![(
                "All",
                "security-rules",
                vec![a.clone(), fixed.clone(), b.clone()],
            )],
        );
        let wanted = snap(
            &["All"],
            vec![(
                "All",
                "security-rules",
                vec![b.clone(), fixed.clone(), a.clone()],
            )],
        );
        let plan = planned(&tenant, &wanted);
        assert_eq!(brief(&plan), ["move All/security-rules/a after b"]);
        assert_eq!(plan.notes, [order_note("All/security-rules")]);

        let reachable = snap(&["All"], vec![("All", "security-rules", vec![fixed, b, a])]);
        let plan = planned(&tenant, &reachable);
        assert_eq!(brief(&plan), ["move All/security-rules/a after b"]);
        assert!(plan.notes.is_empty(), "{:?}", plan.notes);
    }

    /// The tenant strips `position`, and a snapshot from before item 10
    /// holds it on the inherited copies of a merged listing.
    #[test]
    fn an_inherited_copy_that_differs_only_in_unsent_fields_gets_no_note() {
        let folders = ["All", "Mobile"];
        let a = json!({"name": "a", "folder": "All", "action": "allow", "source": ["any"]});
        let tenant = live(
            &folders,
            vec![
                ("All", "security-rules", vec![a.clone()]),
                ("Mobile", "security-rules", vec![a.clone()]),
            ],
        );
        let mut marked = a.clone();
        marked
            .as_object_mut()
            .unwrap()
            .insert("position".to_string(), Value::from("pre"));
        let old = raw_side(
            "snap",
            manifest("tsg-src", &folders),
            vec![
                ("All", "security-rules", vec![a.clone()]),
                ("Mobile", "security-rules", vec![marked]),
            ],
        );
        let plan = planned(&tenant, &old);
        assert!(plan.ops.is_empty(), "{:?}", brief(&plan));
        assert!(plan.notes.is_empty(), "{:?}", plan.notes);

        let mut changed = a.clone();
        changed
            .as_object_mut()
            .unwrap()
            .insert("action".to_string(), Value::from("deny"));
        let differs = raw_side(
            "snap",
            manifest("tsg-src", &folders),
            vec![
                ("All", "security-rules", vec![a]),
                ("Mobile", "security-rules", vec![changed]),
            ],
        );
        let plan = planned(&tenant, &differs);
        assert_eq!(plan.notes.len(), 1, "{:?}", plan.notes);
        assert!(plan.notes[0].contains("the listing of a folder below All differs"));
    }

    /// With named rules only, the moves reach every order, so the note
    /// would be wrong.
    #[test]
    fn named_rules_in_any_order_never_get_the_order_note() {
        let mut seed: u64 = 1;
        let mut next = |below: usize| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize % below
        };
        let folders = ["All", "Shared"];
        for round in 0..300 {
            let side = |next: &mut dyn FnMut(usize) -> usize| -> Files {
                let mut pick = |folder: &str, names: &[&str]| -> Vec<Value> {
                    let mut names: Vec<&str> =
                        names.iter().copied().filter(|_| next(4) != 0).collect();
                    for i in (1..names.len()).rev() {
                        names.swap(i, next(i + 1));
                    }
                    rules_in(folder, &names)
                };
                let all = pick("All", &["a", "b", "c", "d"]);
                let own = pick("Shared", &["p", "q", "r", "s"]);
                vec![
                    ("All", "security-rules", all.clone()),
                    (
                        "Shared",
                        "security-rules",
                        all.into_iter().chain(own).collect(),
                    ),
                ]
            };
            let tenant = live(&folders, side(&mut next));
            let wanted = snap(&folders, side(&mut next));
            let plan = planned(&tenant, &wanted);
            assert!(
                !plan
                    .notes
                    .iter()
                    .any(|n| n.contains("the order of the rules")),
                "round {round}: {:?} {:?}",
                brief(&plan),
                plan.notes
            );
        }
    }

    /// A manifest as an export since item 9.5 writes it: `attached` gives
    /// the snippets of each folder, `held` the snippets whose rules the
    /// side holds, and `skipped` the ones the API refused.
    fn snippet_manifest(
        tsg: &str,
        folders: &[&str],
        attached: &[(&str, &[&str])],
        held: &[&str],
        skipped: &[&str],
    ) -> Manifest {
        let mut m = manifest(tsg, folders);
        m.snippets = Some(snapshot::Snippets {
            attached: attached
                .iter()
                .map(|(f, names)| (f.to_string(), names.iter().map(|n| n.to_string()).collect()))
                .collect(),
            exported: held
                .iter()
                .map(|n| snapshot::SnippetEntry {
                    name: n.to_string(),
                    dir: n.to_string(),
                })
                .collect(),
            skipped: skipped.iter().map(|n| n.to_string()).collect(),
            collections: Vec::new(),
        });
        m
    }

    fn marker(n: u32, name: &str, folder: &str) -> Value {
        json!({"id": (id(n)), "name": name, "folder": folder, "policy_type": "Security"})
    }

    const ATTACHED: &[(&str, &[&str])] = &[("All", &["s-all"]), ("Shared", &["s1", "s2"])];

    /// A tenant side and a snapshot side with the snippets of `ATTACHED`
    /// and no snippet rules.
    fn marked_sides(live_files: Files, snap_files: Files) -> ((Snapshot, IdMap), Snapshot) {
        let folders = ["All", "Shared"];
        let manifest = |tsg: &str| snippet_manifest(tsg, &folders, ATTACHED, &[], &[]);
        (
            side_with("tenant:lab", manifest("tsg-lab"), live_files),
            side_with("snap", manifest("tsg-src"), snap_files).0,
        )
    }

    #[test]
    fn a_snippet_marker_is_never_created_updated_deleted_or_moved() {
        let (live, snap) = marked_sides(
            vec![(
                "Shared",
                "security-rules",
                vec![
                    marker(1, "s1", "Shared"),
                    rule(2, "a", "Shared"),
                    rule(3, "b", "Shared"),
                ],
            )],
            vec![(
                "Shared",
                "security-rules",
                vec![
                    rule(2, "a", "Shared"),
                    rule(3, "b", "Shared"),
                    marker(4, "s2", "Shared"),
                ],
            )],
        );
        let plan = planned(&live, &snap);
        assert_eq!(brief(&plan), Vec::<String>::new());
        let note = |name: &str, verb: &str| {
            format!(
                "Shared/security-rules/{name}: marks where the rules of the snippet {name} sit in this rulebase, and it comes and goes with the attachment of that snippet, which this plan does not change, so it is not {verb}"
            )
        };
        assert_eq!(plan.notes, [note("s2", "created"), note("s1", "deleted")]);
    }

    #[test]
    fn a_marker_that_changed_places_is_put_right_by_moving_the_rules() {
        let rules = |order: [usize; 3]| {
            let all = [
                marker(1, "s1", "Shared"),
                rule(2, "a", "Shared"),
                rule(3, "b", "Shared"),
            ];
            vec![(
                "Shared",
                "security-rules",
                order.iter().map(|i| all[*i].clone()).collect(),
            )]
        };
        // The marker itself never moves. The rule that belongs above it is
        // moved to the top, which is above the marker (seen live).
        let (live, snap) = marked_sides(rules([0, 1, 2]), rules([1, 0, 2]));
        let plan = planned(&live, &snap);
        assert_eq!(brief(&plan), ["move Shared/security-rules/a top"]);
        assert_eq!(plan.notes, Vec::<String>::new());

        // The same listings without snippet data: the item is a rule to move.
        let unmarked =
            |files| side_with("tenant:lab", manifest("tsg-lab", &["All", "Shared"]), files);
        let old_live = unmarked(rules([0, 1, 2]));
        let old_snap = unmarked(rules([1, 0, 2])).0;
        assert_eq!(brief(&planned(&old_live, &old_snap)).len(), 1);
    }

    /// A rule can be moved to right below a marker of its own folder (seen
    /// live), so a new rule that belongs between the marker and a rule gets
    /// there. `top` would put it above the marker.
    #[test]
    fn a_created_rule_is_moved_to_right_below_the_marker_above_it() {
        let (live, snap) = marked_sides(
            vec![(
                "Shared",
                "security-rules",
                vec![marker(1, "s1", "Shared"), rule(2, "a", "Shared")],
            )],
            vec![(
                "Shared",
                "security-rules",
                vec![
                    marker(1, "s1", "Shared"),
                    rule(3, "new", "Shared"),
                    rule(2, "a", "Shared"),
                ],
            )],
        );
        let plan = planned(&live, &snap);
        assert_eq!(
            brief(&plan),
            [
                "create Shared/security-rules/new",
                "move Shared/security-rules/new after s1"
            ]
        );
        assert_eq!(plan.notes, Vec::<String>::new());
        let Op::Move { to, .. } = &plan.ops[1] else {
            panic!("the second operation is the move");
        };
        let below_marker = Anchor::After {
            name: "s1".to_string(),
            id: Some(id(1)),
        };
        assert_eq!(*to, below_marker);
    }

    /// `top` puts a rule above the marker of a snippet attached to its own
    /// folder (seen live), so a rule the snapshot holds above the marker
    /// goes to the top, and one that is created below it stays there.
    #[test]
    fn a_rule_above_the_marker_of_its_folder_goes_to_the_top() {
        let (live, snap) = marked_sides(
            vec![(
                "Shared",
                "security-rules",
                vec![marker(1, "s1", "Shared"), rule(2, "a", "Shared")],
            )],
            vec![(
                "Shared",
                "security-rules",
                vec![
                    rule(3, "first", "Shared"),
                    marker(1, "s1", "Shared"),
                    rule(2, "a", "Shared"),
                    rule(4, "last", "Shared"),
                ],
            )],
        );
        let plan = planned(&live, &snap);
        assert_eq!(
            brief(&plan),
            [
                "create Shared/security-rules/first",
                "create Shared/security-rules/last",
                "move Shared/security-rules/first top",
                "move Shared/security-rules/last after a"
            ]
        );
        assert_eq!(plan.notes, Vec::<String>::new());
    }

    /// A rule that sits on the other side of the marker in the tenant is
    /// moved across it.
    #[test]
    fn an_existing_rule_on_the_wrong_side_of_its_folders_marker_is_moved() {
        let (live, snap) = marked_sides(
            vec![(
                "Shared",
                "security-rules",
                vec![
                    rule(2, "a", "Shared"),
                    marker(1, "s1", "Shared"),
                    rule(3, "b", "Shared"),
                ],
            )],
            vec![(
                "Shared",
                "security-rules",
                vec![
                    marker(1, "s1", "Shared"),
                    rule(2, "a", "Shared"),
                    rule(3, "b", "Shared"),
                ],
            )],
        );
        let plan = planned(&live, &snap);
        assert_eq!(brief(&plan), ["move Shared/security-rules/a after s1"]);
        assert_eq!(plan.notes, Vec::<String>::new());
    }

    #[test]
    fn a_marker_is_no_stub_for_the_delete_check_and_a_rule_without_content_still_is() {
        let t = tag(7, "t", "Shared");
        let rules = vec![
            marker(1, "s1", "Shared"),
            marker(2, "s2", "Shared"),
            json!({"id": (id(3)), "name": "empty", "folder": "Shared", "policy_type": "Security"}),
        ];
        let (live, snap) = marked_sides(
            vec![
                ("Shared", "tags", vec![t]),
                ("Shared", "security-rules", rules.clone()),
            ],
            vec![("Shared", "security-rules", rules.clone())],
        );
        let plan = planned(&live, &snap);
        assert_eq!(brief(&plan), ["delete Shared/tags/t"]);
        assert_eq!(
            plan.notes,
            ["Shared/security-rules: tenant:lab listed 1 rule(s) of this folder without content \
              (no `action`), so references from them to the 1 object(s) to delete that they can \
              name were not checked"]
        );

        let (live, snap) = marked_sides(
            vec![
                ("Shared", "tags", vec![tag(7, "t", "Shared")]),
                ("Shared", "security-rules", rules[..2].to_vec()),
            ],
            vec![("Shared", "security-rules", rules[..2].to_vec())],
        );
        assert_eq!(planned(&live, &snap).notes, Vec::<String>::new());
    }

    /// `All` with the tag `t`, and `Shared` and `Other` below it. The rule
    /// `uses-t` of the snippet `s` carries the tag. The snapshot has no tag.
    fn sides_with_a_tagged_snippet_rule(
        attached_to: &'static str,
        tag_in: &'static str,
        skipped: bool,
    ) -> ((Snapshot, IdMap), Snapshot, Tree) {
        let folders = ["All", "Shared", "Other"];
        let tree = Tree::from_pairs(&[("Shared", "All"), ("Other", "All")]);
        let attached: &[(&str, &[&str])] = &[(attached_to, &["s"])];
        let seen_in: Vec<&str> = folders
            .iter()
            .copied()
            .filter(|f| tree.sees(f, tag_in))
            .collect();
        let tags: Files = seen_in
            .iter()
            .map(|f| (*f, "tags", vec![tag(7, "t", tag_in)]))
            .collect();
        let uses_t = json!({"id": (id(9)), "name": "uses-t", "snippet": "s", "action": "allow",
                            "tag": ["t"]});
        let (held, missing): (&[&str], &[&str]) = match skipped {
            true => (&[], &["s"]),
            false => (&["s"], &[]),
        };
        let rules = match skipped {
            true => Vec::new(),
            false => vec![("s", vec![uses_t.clone()])],
        };
        let live = side_with_snippets(
            "tenant:lab",
            snippet_manifest("tsg-lab", &folders, attached, held, missing),
            tags,
            rules.clone(),
        );
        let snap = side_with_snippets(
            "snap",
            snippet_manifest("tsg-src", &folders, attached, held, missing),
            Vec::new(),
            rules,
        )
        .0;
        (live, snap, tree)
    }

    #[test]
    fn a_delete_is_refused_when_a_rule_of_an_attached_snippet_names_the_object() {
        let (live, snap, tree) = sides_with_a_tagged_snippet_rule("All", "All", false);
        assert_eq!(
            refused_in(&live, &snap, &tree),
            "the import cannot be planned (1 problem(s)):\n  - cannot delete All/tags/t: still \
             referenced by snippet s/security-rules/uses-t (tag), which the plan leaves in \
             place; remove the reference in the snapshot's source or keep the object"
        );
        // The snippet's rules also apply in the folders below the one it is
        // attached to, where they can name an object defined there.
        let (live, snap, tree) = sides_with_a_tagged_snippet_rule("All", "Shared", false);
        let text = refused_in(&live, &snap, &tree);
        assert!(
            text.contains("cannot delete Shared/tags/t: still referenced by snippet s/"),
            "{text}"
        );
    }

    #[test]
    fn a_snippet_attached_elsewhere_does_not_hold_back_a_delete() {
        let (live, snap, tree) = sides_with_a_tagged_snippet_rule("Other", "Shared", false);
        let plan = planned_in(&live, &snap, &tree);
        assert_eq!(brief(&plan), ["delete Shared/tags/t"]);
        assert_eq!(plan.notes, Vec::<String>::new());
    }

    #[test]
    fn a_delete_notes_a_snippet_whose_rules_the_tenant_did_not_list() {
        let (live, snap, tree) = sides_with_a_tagged_snippet_rule("All", "All", true);
        let plan = planned_in(&live, &snap, &tree);
        assert_eq!(brief(&plan), ["delete All/tags/t"]);
        assert_eq!(
            plan.notes,
            [
                "snippet s: tenant:lab did not list it, so references from it to the 1 \
              object(s) to delete were not checked"
            ]
        );
    }

    #[test]
    fn differences_in_snippet_rules_are_noted_and_never_planned() {
        let folders = ["All"];
        let attached: &[(&str, &[&str])] = &[("All", &["s", "gone\u{1b}"])];
        let snippet_rule = |n: u32, name: &str, action: &str| json!({"id": (id(n)), "name": name, "snippet": "s", "action": action});
        let live = side_with_snippets(
            "tenant:lab",
            snippet_manifest("tsg-lab", &folders, attached, &["s"], &[]),
            Vec::new(),
            vec![(
                "s",
                vec![
                    snippet_rule(1, "a", "allow"),
                    snippet_rule(2, "b", "allow"),
                    snippet_rule(3, "old", "allow"),
                ],
            )],
        );
        let snap = side_with_snippets(
            "snap",
            snippet_manifest("tsg-src", &folders, attached, &["s", "gone\u{1b}"], &[]),
            Vec::new(),
            vec![
                (
                    "s",
                    vec![
                        snippet_rule(2, "b", "allow"),
                        snippet_rule(1, "a", "deny"),
                        snippet_rule(4, "new", "allow"),
                    ],
                ),
                ("gone\u{1b}", Vec::new()),
            ],
        )
        .0;
        let plan = planned(&live, &snap);
        assert_eq!(brief(&plan), Vec::<String>::new());
        assert_eq!(
            plan.notes,
            [
                "snippet gone\\u{1b}: not exported to tenant:lab (the snippet is attached to no \
                 folder that export covers, and that export did not read the snippets that are \
                 attached to none), not compared",
                "snippet s/security-rules: 4 difference(s) between the tenant and snap; scmuggler \
                 writes only into a snippet that is not predefined or read-only and whose \
                 definition it read from the tenant, so nothing is planned for them",
            ]
        );
        assert!(render(&plan)
            .ends_with("nothing to do in what was planned; 2 marked `?` not planned\n"));
    }

    #[test]
    fn a_snapshot_from_before_snippet_rules_gets_one_note() {
        let folders = ["All"];
        let attached: &[(&str, &[&str])] = &[("All", &["s"])];
        let stub = json!({"id": (id(1)), "name": "s", "folder": "All", "policy_type": "Security"});
        let live = side_with_snippets(
            "tenant:lab",
            snippet_manifest("tsg-lab", &folders, attached, &["s"], &[]),
            vec![("All", "security-rules", vec![stub.clone()])],
            vec![("s", Vec::new())],
        );
        let old = snap(&folders, vec![("All", "security-rules", vec![stub])]);
        let plan = planned(&live, &old);
        assert_eq!(brief(&plan), Vec::<String>::new());
        assert_eq!(
            plan.notes,
            ["snippet rules: not exported to snap (written before snippet rules were exported), \
              not compared"]
        );
    }

    fn marker_note(name: &str, verb: &str) -> String {
        format!(
            "Shared/security-rules/{name}: marks where the rules of the snippet {name} sit in this rulebase, and it comes and goes with the attachment of that snippet, which this plan does not change, so it is not {verb}"
        )
    }

    /// A side with the snippets of `ATTACHED` recorded, and one without
    /// snippet data, as a snapshot from before item 9.5 is.
    fn knowing(shown: &str, rules: Vec<Value>) -> (Snapshot, IdMap) {
        let manifest = snippet_manifest("tsg", &["All", "Shared"], ATTACHED, &[], &[]);
        side_with(shown, manifest, vec![("Shared", "security-rules", rules)])
    }

    fn unknowing(shown: &str, rules: Vec<Value>) -> (Snapshot, IdMap) {
        let manifest = manifest("tsg", &["All", "Shared"]);
        side_with(shown, manifest, vec![("Shared", "security-rules", rules)])
    }

    fn three() -> [Value; 3] {
        [
            marker(1, "s1", "Shared"),
            rule(2, "a", "Shared"),
            rule(3, "b", "Shared"),
        ]
    }

    #[test]
    fn a_marker_only_the_tenant_knows_is_not_deleted() {
        let [m, a, b] = three();
        let live = knowing("tenant:lab", vec![m, a.clone(), b.clone()]);
        let old = unknowing("snap", vec![a, b]).0;
        let plan = planned(&live, &old);
        assert_eq!(brief(&plan), Vec::<String>::new());
        assert_eq!(plan.notes, [marker_note("s1", "deleted")]);
    }

    #[test]
    fn a_marker_that_only_one_side_knows_is_not_moved() {
        let [m, a, b] = three();
        let first = vec![m.clone(), a.clone(), b.clone()];
        let second = vec![a, m, b];
        // The tenant knows the marker and the snapshot is an older one.
        let plan = planned(
            &knowing("tenant:lab", first.clone()),
            &unknowing("snap", second.clone()).0,
        );
        assert_eq!(brief(&plan), Vec::<String>::new());
        assert_eq!(plan.notes, [order_note("Shared/security-rules")]);
        // Only the snapshot's manifest knows it.
        let plan = planned(
            &unknowing("tenant:lab", first.clone()),
            &knowing("snap", second.clone()).0,
        );
        assert_eq!(brief(&plan), Vec::<String>::new());
        assert_eq!(plan.notes, [order_note("Shared/security-rules")]);
        // Neither knows it: the item is a rule, and one move fixes the order.
        let plan = planned(
            &unknowing("tenant:lab", first),
            &unknowing("snap", second).0,
        );
        assert_eq!(brief(&plan).len(), 1);
    }

    #[test]
    fn a_changed_marker_is_not_updated() {
        let [m, a, _] = three();
        let mut changed = m.clone();
        let fields = changed.as_object_mut().unwrap();
        fields.insert("policy_type".to_string(), json!("Internet"));
        let plan = planned(
            &knowing("tenant:lab", vec![m.clone(), a.clone()]),
            &knowing("snap", vec![changed, a.clone()]).0,
        );
        assert_eq!(brief(&plan), Vec::<String>::new());
        assert_eq!(plan.notes, [marker_note("s1", "updated")]);

        // An older snapshot holds a rule with content under the marker's
        // name. The tenant's item is a marker, so nothing is updated.
        let full = rule(1, "s1", "Shared");
        for (live, snap) in [
            (
                knowing("tenant:lab", vec![m.clone(), a.clone()]),
                unknowing("snap", vec![full.clone(), a.clone()]).0,
            ),
            (
                unknowing("tenant:lab", vec![full, a.clone()]),
                knowing("snap", vec![m, a]).0,
            ),
        ] {
            let plan = planned(&live, &snap);
            assert_eq!(brief(&plan), Vec::<String>::new());
            assert_eq!(plan.notes, [marker_note("s1", "updated")]);
        }
    }

    #[test]
    fn a_rule_named_like_a_marker_is_created_next_to_it() {
        let [m, a, _] = three();
        let twin = rule(9, "s1", "Shared");
        let plan = planned(
            &knowing("tenant:lab", vec![m.clone(), a.clone()]),
            &knowing("snap", vec![m, a, twin]).0,
        );
        assert_eq!(brief(&plan), ["create Shared/security-rules/s1"]);
    }

    #[test]
    fn an_object_of_another_collection_named_like_a_snippet_is_written() {
        let (live, snap) = marked_sides(
            Vec::new(),
            // A tag with no key a marker could not carry.
            vec![(
                "Shared",
                "tags",
                vec![json!({"id": (id(1)), "name": "s1", "folder": "Shared"})],
            )],
        );
        let plan = planned(&live, &snap);
        assert_eq!(brief(&plan), ["create Shared/tags/s1"]);
        assert_eq!(plan.notes, Vec::<String>::new());
    }

    #[test]
    fn a_rule_created_in_a_folder_that_lists_only_markers_goes_below_the_marker() {
        let [m, _, _] = three();
        let plan = planned(
            &knowing("tenant:lab", vec![m.clone()]),
            &knowing("snap", vec![m, rule(9, "new", "Shared")]).0,
        );
        assert_eq!(
            brief(&plan),
            [
                "create Shared/security-rules/new",
                "move Shared/security-rules/new after s1"
            ]
        );
        assert_eq!(plan.notes, Vec::<String>::new());
    }

    /// A tenant side whose snippet `s`, attached to `All`, holds `rules`,
    /// and that has the tag `t` in `All`.
    fn tenant_with_snippet_rules(rules: Vec<Value>, skipped: bool) -> (Snapshot, IdMap) {
        let attached: &[(&str, &[&str])] = &[("All", &["s"])];
        let (held, missing): (&[&str], &[&str]) = match skipped {
            true => (&[], &["s"]),
            false => (&["s"], &[]),
        };
        let held_rules = match skipped {
            true => Vec::new(),
            false => vec![("s", rules)],
        };
        side_with_snippets(
            "tenant:lab",
            snippet_manifest("tsg-lab", &["All"], attached, held, missing),
            vec![("All", "tags", vec![tag(7, "t", "All")])],
            held_rules,
        )
    }

    fn uses_t() -> Value {
        json!({"id": (id(9)), "name": "uses-t", "snippet": "s", "action": "allow", "tag": ["t"]})
    }

    #[test]
    fn the_delete_check_reads_the_snippet_rules_of_the_tenant_side() {
        let live = tenant_with_snippet_rules(vec![uses_t()], false);
        // An older snapshot: no snippet data at all.
        let old = snap(&["All"], Vec::new());
        let text = refused(&live, &old);
        assert!(
            text.contains(
                "cannot delete All/tags/t: still referenced by snippet s/security-rules/uses-t \
                 (tag)"
            ),
            "{text}"
        );
        // The snippet rules of the snapshot say nothing about the tenant.
        let live = tenant_with_snippet_rules(Vec::new(), false);
        let other = side_with_snippets(
            "snap",
            snippet_manifest("tsg-src", &["All"], &[("All", &["s"])], &["s"], &[]),
            Vec::new(),
            vec![("s", vec![uses_t()])],
        )
        .0;
        let plan = planned(&live, &other);
        assert_eq!(brief(&plan), ["delete All/tags/t"]);
    }

    #[test]
    fn the_note_about_a_snippet_that_was_not_listed_is_about_the_tenant_side() {
        let skipped_in_snapshot = side_with_snippets(
            "snap",
            snippet_manifest("tsg-src", &["All"], &[("All", &["s"])], &[], &["s"]),
            Vec::new(),
            Vec::new(),
        )
        .0;
        let live = tenant_with_snippet_rules(Vec::new(), false);
        let plan = planned(&live, &skipped_in_snapshot);
        assert_eq!(brief(&plan), ["delete All/tags/t"]);
        assert_eq!(
            plan.notes,
            ["snippet s: not available in snap (the API did not list it), not compared"]
        );

        let live = tenant_with_snippet_rules(Vec::new(), true);
        let old = snap(&["All"], Vec::new());
        let plan = planned(&live, &old);
        assert_eq!(
            plan.notes,
            [
                "snippet rules: not exported to snap (written before snippet rules were \
                 exported), not compared",
                "snippet s: tenant:lab did not list it, so references from it to the 1 \
                 object(s) to delete were not checked"
            ]
        );
    }

    #[test]
    fn a_delete_notes_a_snippet_rule_the_tenant_listed_without_content() {
        let empty = json!({"id": (id(8)), "name": "empty", "snippet": "s",
                           "policy_type": "Security"});
        let web = json!({"id": (id(6)), "name": "web", "snippet": "s", "policy_type": "Internet"});
        let same = |rules: Vec<Value>| {
            side_with_snippets(
                "snap",
                snippet_manifest("tsg-src", &["All"], &[("All", &["s"])], &["s"], &[]),
                Vec::new(),
                vec![("s", rules)],
            )
            .0
        };
        let rules = vec![empty, web.clone()];
        let plan = planned(
            &tenant_with_snippet_rules(rules.clone(), false),
            &same(rules),
        );
        assert_eq!(brief(&plan), ["delete All/tags/t"]);
        assert_eq!(
            plan.notes,
            [
                "snippet s/security-rules: tenant:lab listed 1 rule(s) of this snippet without \
              content (no `action`), so references from them to the 1 object(s) to delete were \
              not checked"
            ]
        );
        // A web security rule has no `action` by its schema.
        let rules = vec![web];
        let plan = planned(
            &tenant_with_snippet_rules(rules.clone(), false),
            &same(rules),
        );
        assert_eq!(plan.notes, Vec::<String>::new());
    }

    /// A fake tenant with one folder, `Shared`, that has the snippet `s`
    /// attached: its tags, its pre rulebase, and the rules of `s`.
    fn snippet_tenant(
        tags: Vec<Value>,
        rules: Vec<Value>,
        snippet_rules: Vec<Value>,
    ) -> (ScmClient, FakeTransport) {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let page = |items: Vec<Value>| {
            let total = items.len();
            json!({"data": items, "total": total}).to_string()
        };
        t.respond(
            200,
            &page(vec![
                json!({"name": "Shared", "parent": "", "type": "container", "snippets": ["s"]}),
            ]),
        );
        for c in EXPORT_PATHS {
            let items = match c.name {
                "tags" => tags.clone(),
                "security-rules" => rules.clone(),
                _ => Vec::new(),
            };
            t.respond(200, &page(items));
        }
        // The snippet's security rules, then its other rulebases.
        let all: Vec<&Collection> = EXPORT_PATHS.iter().collect();
        t.respond(200, &page(snippet_rules));
        for _ in 1..client::snippet_collections(&all).len() {
            t.respond(200, &page(Vec::new()));
        }
        let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        (client, t)
    }

    #[test]
    fn an_apply_writes_no_marker_and_no_snippet_rule() {
        let base = Scratch::new("import-snippets-apply");
        let snap_dir = base.join("snap");
        let snippet_rule = |n: u32, action: &str| json!({"id": (id(n)), "name": "r", "snippet": "s", "action": action});
        let (mut source, _) = snippet_tenant(
            vec![tag(1, "new", "Shared")],
            Vec::new(),
            vec![snippet_rule(5, "deny")],
        );
        export::export(&mut source, "tsg-src", &snap_dir, &[]).unwrap();

        let (target, t) = snippet_tenant(
            Vec::new(),
            vec![marker(2, "s", "Shared")],
            vec![snippet_rule(6, "allow")],
        );
        t.respond(201, &stored(7, "new"));
        let (result, out, _) = run_with(&snap_dir, &[], true, Some(target));
        result.unwrap();

        let requests = t.requests();
        let writes: Vec<&crate::http::Request> = requests
            .iter()
            .skip(1)
            .filter(|r| r.method != Method::Get)
            .collect();
        assert_eq!(writes.len(), 1, "{out}");
        assert_eq!(writes[0].method, Method::Post);
        assert_eq!(path_of(&writes[0].url), "/config/objects/v1/tags");
        let snippet_requests: Vec<&str> = requests
            .iter()
            .map(|r| r.url.as_str())
            .filter(|u| u.contains("/security-rules?snippet="))
            .collect();
        let asked = requests.iter().filter(|r| r.url.contains("?snippet="));
        assert_eq!(asked.count(), 10, "one request per rulebase of the snippet");
        assert_eq!(
            snippet_requests,
            [
                "https://api.strata.paloaltonetworks.com/config/security/v1/security-rules\
              ?snippet=s&position=pre&limit=200&offset=0"
            ]
        );
        assert!(out.contains("create Shared/tags/new\n"), "{out}");
        assert!(
            out.contains(&format!("? {}\n", marker_note("s", "deleted"))),
            "{out}"
        );
        assert!(
            out.contains("? snippet s/security-rules: 1 difference(s) between the tenant and "),
            "{out}"
        );
        assert!(out.contains("plan: 1 to create, 0 to update, 0 to move, 0 to delete; 2 marked"));
        assert!(out.contains("applied all 1 operation(s)"), "{out}");
    }

    fn named(n: u32, name: &str, folder: &str) -> Value {
        json!({"id": (id(n)), "name": name, "folder": folder})
    }

    fn with(mut base: Value, extra: Value) -> Value {
        let (Value::Object(fields), Value::Object(more)) = (&mut base, extra) else {
            panic!("both values must be objects");
        };
        fields.extend(more);
        base
    }

    fn op_lines(plan: &Plan) -> Vec<String> {
        render(plan)
            .lines()
            .filter(|l| {
                ["create ", "update ", "delete ", "move "]
                    .iter()
                    .any(|verb| l.starts_with(verb))
            })
            .map(str::to_string)
            .collect()
    }

    /// The chain a security rule depends on, created in one plan: every
    /// object is written after the objects it names, also where the
    /// registry order alone would not say so.
    #[test]
    fn a_rule_is_created_after_the_profile_group_and_the_objects_it_names() {
        let f = "Shared";
        let rule = with(
            rule(9, "r", f),
            json!({"application": ["grp"], "category": ["cat"], "schedule": "night",
                   "log_setting": "lfp", "source": ["edl"], "destination": ["region"],
                   "source_hip": ["hip"], "profile_setting": {"group": ["pg"]}}),
        );
        let files: Files = vec![
            (f, "security-rules", vec![rule]),
            (
                f,
                "profile-groups",
                vec![with(
                    named(1, "pg", f),
                    json!({"spyware": ["as"], "url_filtering": ["url"]}),
                )],
            ),
            (f, "anti-spyware-profiles", vec![named(2, "as", f)]),
            (
                f,
                "url-access-profiles",
                vec![with(named(3, "url", f), json!({"block": ["cat"]}))],
            ),
            (f, "url-categories", vec![named(4, "cat", f)]),
            (
                f,
                "application-groups",
                vec![with(named(5, "grp", f), json!({"members": ["flt"]}))],
            ),
            (f, "application-filters", vec![named(6, "flt", f)]),
            (f, "schedules", vec![named(7, "night", f)]),
            (
                f,
                "log-forwarding-profiles",
                vec![with(
                    named(8, "lfp", f),
                    json!({"match_list": [{"name": "m", "send_syslog": ["sys"]}]}),
                )],
            ),
            (f, "syslog-server-profiles", vec![named(10, "sys", f)]),
            (f, "external-dynamic-lists", vec![named(11, "edl", f)]),
            (f, "regions", vec![named(12, "region", f)]),
            (f, "hip-profiles", vec![named(13, "hip", f)]),
        ];
        let plan = planned(&live(&[f], Vec::new()), &snap(&[f], files));
        let lines = op_lines(&plan);
        assert_eq!(lines.len(), 14, "{lines:?}");
        let at = |what: &str| {
            let line = format!("create Shared/{what}");
            lines
                .iter()
                .position(|l| *l == line)
                .unwrap_or_else(|| panic!("{line}: {lines:?}"))
        };
        let rule_at = at("security-rules/r");
        for before_rule in [
            "profile-groups/pg",
            "application-groups/grp",
            "url-categories/cat",
            "schedules/night",
            "log-forwarding-profiles/lfp",
            "external-dynamic-lists/edl",
            "regions/region",
            "hip-profiles/hip",
        ] {
            assert!(at(before_rule) < rule_at, "{before_rule}: {lines:?}");
        }
        assert!(at("anti-spyware-profiles/as") < at("profile-groups/pg"));
        assert!(at("url-access-profiles/url") < at("profile-groups/pg"));
        assert!(at("url-categories/cat") < at("url-access-profiles/url"));
        assert!(at("application-filters/flt") < at("application-groups/grp"));
        assert!(at("syslog-server-profiles/sys") < at("log-forwarding-profiles/lfp"));
        assert!(lines.last().unwrap().starts_with("move "), "{lines:?}");
    }

    /// A reference can sit in a nested array (`profile_setting.group`) or
    /// be one string (`schedule`); a delete of the named object is refused
    /// while the referrer stays.
    #[test]
    fn a_delete_of_an_object_named_through_a_nested_or_a_string_field_is_refused() {
        let f = "Shared";
        let rule = with(
            rule(9, "r", f),
            json!({"schedule": "night", "profile_setting": {"group": ["pg"]}}),
        );
        let tenant: Files = vec![
            (f, "security-rules", vec![rule.clone()]),
            (f, "profile-groups", vec![named(1, "pg", f)]),
            (f, "schedules", vec![named(2, "night", f)]),
        ];
        let wanted: Files = vec![(f, "security-rules", vec![rule])];
        let text = refused(&live(&[f], tenant), &snap(&[f], wanted));
        assert!(
            text.contains(
                "cannot delete Shared/profile-groups/pg: still referenced by \
                 Shared/security-rules/r (profile_setting.group)"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "cannot delete Shared/schedules/night: still referenced by Shared/security-rules/r \
                 (schedule)"
            ),
            "{text}"
        );
    }

    #[test]
    fn a_profile_group_keeps_the_profile_it_names_from_being_deleted() {
        let f = "Shared";
        let group = with(named(1, "pg", f), json!({"vulnerability": ["vp"]}));
        let tenant: Files = vec![
            (f, "profile-groups", vec![group.clone()]),
            (
                f,
                "vulnerability-protection-profiles",
                vec![named(2, "vp", f)],
            ),
        ];
        let text = refused(
            &live(&[f], tenant),
            &snap(&[f], vec![(f, "profile-groups", vec![group])]),
        );
        assert!(
            text.contains(
                "cannot delete Shared/vulnerability-protection-profiles/vp: still referenced by \
                 Shared/profile-groups/pg (vulnerability)"
            ),
            "{text}"
        );
    }

    /// The deletes of a whole chain run in the reverse order: the referrer
    /// goes before what it names.
    #[test]
    fn a_referrer_is_deleted_before_the_objects_it_names_in_the_new_collections() {
        let f = "Shared";
        let tenant: Files = vec![
            (
                f,
                "profile-groups",
                vec![with(named(1, "pg", f), json!({"file_blocking": ["fb"]}))],
            ),
            (f, "file-blocking-profiles", vec![named(2, "fb", f)]),
            (
                f,
                "authentication-profiles",
                vec![with(
                    named(3, "ap", f),
                    json!({"method": {"ldap": {"server_profile": "ldap"}}}),
                )],
            ),
            (f, "ldap-server-profiles", vec![named(4, "ldap", f)]),
        ];
        let plan = planned(&live(&[f], tenant), &snap(&[f], Vec::new()));
        assert_eq!(
            op_lines(&plan),
            [
                "delete Shared/profile-groups/pg",
                "delete Shared/file-blocking-profiles/fb",
                "delete Shared/authentication-profiles/ap",
                "delete Shared/ldap-server-profiles/ldap",
            ]
        );
    }

    /// A snapshot holds a placeholder where the tenant holds a secret, so a
    /// create or update of such an object would send the placeholder. Each
    /// collection that declares secrets is covered through its fixture.
    #[test]
    fn an_object_with_a_secret_is_never_created_or_updated_in_any_secret_bearing_collection() {
        for c in client::all_collections().filter(|c| !c.secrets.is_empty()) {
            // A bound collection lives in its own folder.
            let f = c.bound_to.first().copied().unwrap_or("Shared");
            let mut item = client::fixture_items(c).remove(0);
            if item.get("folder").is_some() {
                item = with(item, json!({"folder": f}));
            }
            let name = c.key_of(&item).unwrap();
            let changed = with(item.clone(), json!({"description": "changed"}));
            let never = matches!(c.writes, Writes::Never(_));
            let note = match never {
                true => format!("? {f}/{}/{name}: scmuggler never writes {}", c.name, c.name),
                false => format!(
                    "? {f}/{}/{name}: it holds a secret, which a snapshot never contains, so a \
                     write would be incomplete; not planned",
                    c.name
                ),
            };

            let create = planned(
                &live(&[f], Vec::new()),
                &snap(&[f], vec![(f, c.name, vec![item.clone()])]),
            );
            let update = planned(
                &live(&[f], vec![(f, c.name, vec![item.clone()])]),
                &snap(&[f], vec![(f, c.name, vec![changed])]),
            );
            for (plan, what) in [(&create, "create"), (&update, "update")] {
                assert!(plan.ops.is_empty(), "{} {what}: {:?}", c.name, plan.ops);
                let text = render(plan);
                assert!(text.contains(&note), "{} {what}: {text}", c.name);
                assert!(!text.contains("example-secret-value"), "{} {what}", c.name);
                assert!(
                    !text.contains("the tenant matches the snapshot"),
                    "{} {what}",
                    c.name
                );
            }

            // The same object on both sides is no difference, and a delete
            // sends no body, so it is planned where the API has one.
            let same = planned(
                &live(&[f], vec![(f, c.name, vec![item.clone()])]),
                &snap(&[f], vec![(f, c.name, vec![item.clone()])]),
            );
            assert!(same.ops.is_empty() && same.notes.is_empty(), "{}", c.name);
            let delete = planned(
                &live(&[f], vec![(f, c.name, vec![item])]),
                &snap(&[f], Vec::new()),
            );
            match never || c.address == Address::Whole {
                true => assert!(delete.ops.is_empty(), "{}", c.name),
                false => assert_eq!(op_lines(&delete), [format!("delete {f}/{}/{name}", c.name)]),
            }
        }
    }

    #[test]
    fn a_placeholder_is_never_in_a_write_body_of_a_plan() {
        let f = "Shared";
        let user = json!({"name": "u", "folder": f, "password": (snapshot::SECRET_PLACEHOLDER)});
        let files: Files = vec![
            (f, "local-users", vec![user]),
            (f, "tags", vec![tag(1, "t", f)]),
        ];
        let plan = planned(&live(&[f], Vec::new()), &snap(&[f], files));
        assert_eq!(op_lines(&plan), ["create Shared/tags/t"]);
        for op in &plan.ops {
            if let Op::Create { body, .. } | Op::Update { body, .. } = op {
                assert!(!json::to_string(body).contains(snapshot::SECRET_PLACEHOLDER));
            }
        }
    }

    #[test]
    fn a_certificate_is_never_written() {
        let f = "Shared";
        let cert = |n: u32, name: &str| with(named(n, name, f), json!({"common_name": name}));
        let tenant: Files = vec![(f, "certificates", vec![cert(1, "old"), cert(2, "same")])];
        let wanted: Files = vec![(
            f,
            "certificates",
            vec![
                cert(3, "new"),
                with(cert(2, "same"), json!({"common_name": "other"})),
            ],
        )];
        let plan = planned(&live(&[f], tenant), &snap(&[f], wanted));
        assert!(plan.ops.is_empty(), "{:?}", plan.ops);
        let text = render(&plan);
        for name in ["old", "same", "new"] {
            assert!(
                text.contains(&format!(
                    "? Shared/certificates/{name}: scmuggler never writes certificates (a \
                     certificate is generated or imported with its private key, which no \
                     listing returns); not planned"
                )),
                "{text}"
            );
        }
    }

    #[test]
    fn a_plan_limited_to_collections_holds_operations_only_for_those() {
        let f = "Shared";
        let files: Files = vec![
            (f, "tags", vec![tag(1, "t", f)]),
            (f, "schedules", vec![named(2, "s", f)]),
        ];
        let tenant = live(&[f], Vec::new());
        let wanted = snap(&[f], files);
        let only = client::select_collections(&["schedules".to_string()]).unwrap();
        let plan = plan_in(
            &tenant.0,
            &wanted,
            &tenant.1,
            &chain(&tenant.0),
            Some(&only),
        )
        .unwrap();
        assert_eq!(op_lines(&plan), ["create Shared/schedules/s"]);
    }

    /// The reference check reads every collection, also with `--collection`.
    #[test]
    fn a_plan_limited_to_collections_still_refuses_a_delete_another_collection_names() {
        let f = "Shared";
        let group = with(named(1, "pg", f), json!({"spyware": ["as"]}));
        let tenant = live(
            &[f],
            vec![
                (f, "profile-groups", vec![group.clone()]),
                (f, "anti-spyware-profiles", vec![named(2, "as", f)]),
            ],
        );
        let wanted = snap(&[f], vec![(f, "profile-groups", vec![group])]);
        let only = client::select_collections(&["anti-spyware-profiles".to_string()]).unwrap();
        let err = plan_in(
            &tenant.0,
            &wanted,
            &tenant.1,
            &chain(&tenant.0),
            Some(&only),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("still referenced by Shared/profile-groups/pg (spyware)"),
            "{err}"
        );
    }

    #[test]
    fn references_are_read_from_strings_arrays_and_nested_arrays() {
        let v = json!({
            "one": "a",
            "many": ["b", 7, "c"],
            "deep": {"list": [{"name": "d"}, {"name": "e", "other": "x"}], "none": null},
            "number": 3
        });
        let at = |path: &str| {
            let mut found = Vec::new();
            strings_at(&v, path, &mut found);
            found
        };
        assert_eq!(at("one"), ["a"]);
        assert_eq!(at("many"), ["b", "c"]);
        assert_eq!(at("deep.list.name"), ["d", "e"]);
        assert!(at("deep.none").is_empty());
        assert!(at("number").is_empty());
        assert!(at("missing.path").is_empty());
        assert!(at("one.more").is_empty());
    }

    /// Reference loops among creates and deletes, and the port of an
    /// interface (live facts of 2026-12-15, "Item 29 facts").
    mod loops {
        use super::*;

        const F: &str = "Branch";
        const VR: &str = "virtual-routers";
        const NEXT_VR: &str = "routing_table.ip.static_route.nexthop.next_vr";

        fn route(name: &str, hop: Value) -> Value {
            json!({"name": name, "destination": "10.0.0.0/8", "nexthop": hop})
        }

        /// A virtual router with one route to an address and one static
        /// route to each router in `next`.
        fn router(n: u32, name: &str, next: &[&str]) -> Value {
            let mut routes = vec![route("plain", json!({"ip_address": "192.0.2.1"}))];
            routes.extend(
                next.iter()
                    .map(|to| route(&format!("to-{to}"), json!({"next_vr": (*to)}))),
            );
            json!({"id": (id(n)), "name": name, "folder": F,
                   "routing_table": {"ip": {"static_route": routes}}})
        }

        fn routers(items: Vec<Value>) -> Files {
            vec![(F, VR, items)]
        }

        fn route_names(body: &Value) -> Vec<&str> {
            match &body["routing_table"]["ip"]["static_route"] {
                Value::Array(routes) => routes.iter().filter_map(|r| r["name"].as_str()).collect(),
                _ => Vec::new(),
            }
        }

        #[test]
        fn entries_are_taken_out_by_the_innermost_array_on_the_path() {
            let names = |list: &[&'static str]| -> BTreeSet<&'static str> {
                list.iter().copied().collect()
            };
            let mut a = router(1, "a", &["b", "c"]);
            without_entries(&mut a, NEXT_VR, &names(&["b"]));
            assert_eq!(route_names(&a), ["plain", "to-c"]);
            // The key goes with its last entry, and nothing else does.
            let mut only = json!({"name": "a", "routing_table": {"ip": {"static_route": [
                (route("to-b", json!({"next_vr": "b"})))]}}});
            without_entries(&mut only, NEXT_VR, &names(&["b"]));
            assert_eq!(only, json!({"name": "a", "routing_table": {"ip": {}}}));
            // A list of names loses the member, a plain field goes whole.
            let mut group = json!({"name": "g", "static": ["x", "y"], "backup": "x"});
            without_entries(&mut group, "static", &names(&["x"]));
            without_entries(&mut group, "backup", &names(&["x"]));
            assert_eq!(group, json!({"name": "g", "static": ["y"]}));
            let mut nested = json!({"a": {"b": "x", "c": 1}});
            without_entries(&mut nested, "a.b", &names(&["x"]));
            assert_eq!(nested, json!({"a": {"c": 1}}));
            // A name that is not there changes nothing.
            let mut same = router(1, "a", &["b"]);
            without_entries(&mut same, NEXT_VR, &names(&["z"]));
            assert_eq!(same, router(1, "a", &["b"]));
        }

        /// Seen live: the create of a router that names a router that does
        /// not exist yet is refused, a router without that route is
        /// created, and a PUT adds the route afterwards.
        #[test]
        fn two_routers_that_name_each_other_are_created_in_two_phases() {
            let pair = routers(vec![router(1, "a", &["b"]), router(2, "b", &["a"])]);
            let plan = planned(&live(&[F], Vec::new()), &snap(&[F], pair));
            assert_eq!(
                op_lines(&plan),
                [
                    "create Branch/virtual-routers/a (without \
                     routing_table.ip.static_route.nexthop.next_vr entries that name b; \
                     completed below)",
                    "create Branch/virtual-routers/b",
                    "update Branch/virtual-routers/a (adds the \
                     routing_table.ip.static_route.nexthop.next_vr entries that name b)",
                ]
            );
            let [Op::Create { body: first, .. }, Op::Create { body: second, .. }, Op::Complete {
                left_out,
                before,
                body,
                ..
            }] = plan.ops.as_slice()
            else {
                panic!("{:?}", plan.ops);
            };
            assert_eq!(route_names(first), ["plain"]);
            assert_eq!(route_names(second), ["plain", "to-a"]);
            assert_eq!(before, first);
            assert_eq!(route_names(body), ["plain", "to-b"]);
            assert_eq!(left_out, &[(NEXT_VR, vec!["b".to_string()])]);
            assert_eq!(
                plan.notes,
                [
                    "Branch/virtual-routers/a: it and Branch/virtual-routers/b name each other, \
                  and the API refuses a create that names an object the tenant does not have \
                  yet, so it is created without its \
                  routing_table.ip.static_route.nexthop.next_vr entries that name b and an \
                  update adds them once the creates of the loop were sent; if the run stops \
                  between the two, the tenant holds it without those entries"
                ]
            );
            let text = render(&plan);
            assert!(
                text.ends_with(
                    "plan: 2 to create, 1 to update, 0 to move, 0 to delete; 1 marked `?` not \
                     planned\n"
                ),
                "{text}"
            );
            assert!(
                text.contains("\n  +      - destination: 10.0.0.0/8\n"),
                "{text}"
            );
        }

        /// One break is enough for a longer loop, and the update comes
        /// right after the last create of the loop, before other creates.
        #[test]
        fn a_loop_of_three_is_broken_once_and_completed_after_its_last_create() {
            let files = routers(vec![
                router(1, "a", &["b"]),
                router(2, "b", &["c"]),
                router(3, "c", &["a"]),
                router(4, "z", &[]),
            ]);
            let plan = planned(&live(&[F], Vec::new()), &snap(&[F], files));
            assert_eq!(
                brief(&plan),
                [
                    "create Branch/virtual-routers/a",
                    "create Branch/virtual-routers/c",
                    "create Branch/virtual-routers/b",
                    "update Branch/virtual-routers/a",
                    "create Branch/virtual-routers/z",
                ]
            );
            assert_eq!(plan.notes.len(), 1, "{:?}", plan.notes);
        }

        /// Without a loop nothing is reduced: the named router comes first.
        #[test]
        fn a_router_that_names_another_one_waits_for_it() {
            let files = routers(vec![router(1, "a", &["b"]), router(2, "b", &[])]);
            let plan = planned(&live(&[F], Vec::new()), &snap(&[F], files));
            assert_eq!(
                brief(&plan),
                [
                    "create Branch/virtual-routers/b",
                    "create Branch/virtual-routers/a",
                ]
            );
            assert!(plan.notes.is_empty(), "{:?}", plan.notes);
        }

        /// A router the tenant has is never reduced: only a create of a
        /// loop is. Here the tenant's `a` is updated to name the new `b`,
        /// and `b` and the new `c` name each other. The loop is broken at
        /// a create, and the update of `a` is one whole update by the id
        /// the tenant listed, sent after the create it names.
        #[test]
        fn an_update_in_a_loop_is_left_as_one_update() {
            let tenant = routers(vec![router(1, "a", &[])]);
            let wanted = routers(vec![
                router(1, "a", &["b"]),
                router(2, "b", &["c", "a"]),
                router(3, "c", &["b"]),
            ]);
            let plan = planned(&live(&[F], tenant), &snap(&[F], wanted));
            assert_eq!(
                op_lines(&plan),
                [
                    "create Branch/virtual-routers/b (without \
                     routing_table.ip.static_route.nexthop.next_vr entries that name c; \
                     completed below)",
                    "update Branch/virtual-routers/a",
                    "create Branch/virtual-routers/c",
                    "update Branch/virtual-routers/b (adds the \
                     routing_table.ip.static_route.nexthop.next_vr entries that name c)",
                ]
            );
            // The reduced create keeps the route to the router the tenant
            // has, and loses only the one into the loop.
            let Op::Create { body: reduced, .. } = &plan.ops[0] else {
                panic!("{:?}", plan.ops);
            };
            assert_eq!(route_names(reduced), ["plain", "to-a"]);
            let Op::Update {
                id: sent,
                before,
                body,
                ..
            } = &plan.ops[1]
            else {
                panic!(
                    "the tenant's router is completed and not updated: {:?}",
                    plan.ops
                );
            };
            assert_eq!(sent, &id(1));
            assert_eq!(route_names(before), ["plain"]);
            assert_eq!(route_names(body), ["plain", "to-b"]);
            assert_eq!(plan.notes.len(), 1, "{:?}", plan.notes);
            assert!(
                plan.notes[0].starts_with("Branch/virtual-routers/b: it and"),
                "{:?}",
                plan.notes
            );

            // Without the third router there is no loop of creates at all.
            let tenant = routers(vec![router(1, "a", &[])]);
            let wanted = routers(vec![router(1, "a", &["b"]), router(2, "b", &["a"])]);
            let plan = planned(&live(&[F], tenant), &snap(&[F], wanted));
            assert_eq!(
                op_lines(&plan),
                [
                    "create Branch/virtual-routers/b",
                    "update Branch/virtual-routers/a",
                ]
            );
            assert!(plan.notes.is_empty(), "{:?}", plan.notes);
        }

        /// A loop through a reference that cannot be left out still fails.
        #[test]
        fn a_loop_that_no_member_can_leave_stays_a_problem() {
            let groups = vec![(
                F,
                "address-groups",
                vec![group(1, "a", F, &["b"]), group(2, "b", F, &["a"])],
            )];
            let problem = refused(&live(&[F], Vec::new()), &snap(&[F], groups));
            assert!(
                problem.contains("cannot order the creates: Branch/address-groups/a is part of"),
                "{problem}"
            );
        }

        /// Seen live: a router that another one names cannot be deleted
        /// (HTTP 409), and after a PUT without the route both deletes pass.
        #[test]
        fn two_routers_that_name_each_other_are_deleted_after_an_update() {
            let pair = routers(vec![router(1, "a", &["b"]), router(2, "b", &["a"])]);
            let plan = planned(&live(&[F], pair), &snap(&[F], Vec::new()));
            assert_eq!(
                op_lines(&plan),
                [
                    "update Branch/virtual-routers/a",
                    "delete Branch/virtual-routers/b",
                    "delete Branch/virtual-routers/a",
                ]
            );
            let Op::Update {
                id: sent,
                before,
                body,
                ..
            } = &plan.ops[0]
            else {
                panic!("{:?}", plan.ops);
            };
            assert_eq!(sent, &id(1));
            assert_eq!(route_names(before), ["plain", "to-b"]);
            assert_eq!(route_names(body), ["plain"]);
            assert_eq!(
                plan.notes,
                [
                    "Branch/virtual-routers/a: it and Branch/virtual-routers/b name each other, \
                  and the API refuses the delete of an object that another one names, so an \
                  update takes its routing_table.ip.static_route.nexthop.next_vr entries that \
                  name b out before the deletes"
                ]
            );
        }

        /// A router with a secret cannot be sent back in an update, so such
        /// a loop of deletes stays a problem.
        #[test]
        fn a_delete_loop_whose_members_hold_a_secret_stays_a_problem() {
            let secret =
                json!({"protocol": {"bgp": {"auth_profile": [{"name": "p", "secret": "x"}]}}});
            let pair = routers(vec![
                with(router(1, "a", &["b"]), secret.clone()),
                with(router(2, "b", &["a"]), secret),
            ]);
            let problem = refused(&live(&[F], pair), &snap(&[F], Vec::new()));
            assert!(problem.contains("cannot order the deletes"), "{problem}");
        }

        fn loop_plan() -> Plan {
            let pair = routers(vec![router(1, "a", &["b"]), router(2, "b", &["a"])]);
            planned(&live(&[F], Vec::new()), &snap(&[F], pair))
        }

        fn stored_in(n: u32, name: &str) -> String {
            json!({"id": (id(n)), "name": name, "folder": F}).to_string()
        }

        #[test]
        fn the_second_phase_updates_by_the_id_the_create_answered_with() {
            let plan = loop_plan();
            let (mut client, t) = writer();
            t.respond(201, &stored_in(71, "a"));
            t.respond(201, &stored_in(72, "b"));
            t.respond(200, &stored_in(71, "a"));
            let mut progress = Vec::new();
            let applied = execute(&plan, &mut client, &mut progress);
            assert!(applied.failure.is_none(), "{applied:?}");
            let sent = bodies(&t);
            let routers = "/config/network/v1/virtual-routers";
            let line = |k: usize| (sent[k].0, sent[k].1.as_str());
            assert_eq!(line(0), (Method::Post, routers));
            assert_eq!(line(1), (Method::Post, routers));
            assert_eq!(
                line(2),
                (Method::Put, format!("{routers}/{}", id(71)).as_str())
            );
            assert!(!sent[0].2.contains("next_vr"), "{}", sent[0].2);
            assert!(sent[2].2.contains(r#""next_vr":"b""#), "{}", sent[2].2);
            assert_eq!(
                String::from_utf8(progress).unwrap(),
                "sending create Branch/virtual-routers/a (1 of 3)\n\
                 applied create Branch/virtual-routers/a\n\
                 sending create Branch/virtual-routers/b (2 of 3)\n\
                 applied create Branch/virtual-routers/b\n\
                 sending update Branch/virtual-routers/a (3 of 3)\n\
                 applied update Branch/virtual-routers/a\n"
            );
            assert_eq!(
                report(&plan, &applied),
                format!("applied all 3 operation(s). {PUSH_NOTE}")
            );
        }

        #[test]
        fn a_run_that_stops_between_the_phases_says_what_the_object_lacks() {
            let plan = loop_plan();
            let (mut client, t) = writer();
            t.respond(201, &stored_in(71, "a"));
            t.respond(400, r#"{"_errors":[{"code":"E","message":"no"}]}"#);
            let applied = execute(&plan, &mut client, &mut Vec::new());
            assert_eq!(applied.applied, 1);
            let text = report(&plan, &applied);
            assert!(
                text.contains(
                    "Branch/virtual-routers/a was created without its \
                     routing_table.ip.static_route.nexthop.next_vr entries that name b, and the \
                     update that adds them was not sent. Run the import again to add them (an \
                     import of a converted snapshot never updates an object the tenant has; add \
                     them by hand there).\n"
                ),
                "{text}"
            );
            // A run that stops before the create says nothing of it.
            let (mut client, t) = writer();
            t.respond(400, r#"{"_errors":[{"code":"E","message":"no"}]}"#);
            let applied = execute(&plan, &mut client, &mut Vec::new());
            let text = report(&plan, &applied);
            assert!(!text.contains("was created without"), "{text}");
        }

        #[test]
        fn a_second_phase_whose_outcome_is_unknown_is_reported_as_such() {
            let plan = loop_plan();
            let (mut client, t) = writer();
            t.respond(201, &stored_in(71, "a"));
            t.respond(201, &stored_in(72, "b"));
            t.respond(500, "");
            let applied = execute(&plan, &mut client, &mut Vec::new());
            assert_eq!(applied.applied, 2);
            let text = report(&plan, &applied);
            assert!(
                text.contains(
                    "Branch/virtual-routers/a was created without its \
                     routing_table.ip.static_route.nexthop.next_vr entries that name b, and the \
                     outcome of the update that adds them is unknown. Check the tenant, and run \
                     the import again"
                ),
                "{text}"
            );
        }

        #[test]
        fn a_create_answer_without_an_id_stops_the_run_at_the_second_phase() {
            let plan = loop_plan();
            let (mut client, t) = writer();
            t.respond(201, r#"{"name":"a"}"#);
            t.respond(201, &stored_in(72, "b"));
            let applied = execute(&plan, &mut client, &mut Vec::new());
            assert_eq!(applied.applied, 2);
            let failure = applied.failure.as_ref().expect("the update is not sent");
            assert_eq!(
                (failure.index, failure.outcome),
                (2, WriteOutcome::NotApplied)
            );
            assert!(
                failure.message.contains("gave no id to update it by"),
                "{}",
                failure.message
            );
            assert_eq!(writes_sent_after_token(&t), 2);
        }

        fn converted(files: Files) -> Snapshot {
            let manifest = Manifest {
                converted_from: Some("panorama".to_string()),
                snippet_filter: Vec::new(),
                ..manifest("tsg-src", &[F])
            };
            side_with("snap", manifest, files).0
        }

        /// A converted import only creates, and the update that completes
        /// an object it created is part of that create.
        #[test]
        fn a_converted_import_completes_what_it_created_and_updates_nothing_else() {
            let pair = routers(vec![router(1, "a", &["b"]), router(2, "b", &["a"])]);
            let wanted = converted(pair.clone());
            let plan = planned(&live(&[F], Vec::new()), &wanted);
            assert_eq!(
                brief(&plan),
                [
                    "create Branch/virtual-routers/a",
                    "create Branch/virtual-routers/b",
                    "update Branch/virtual-routers/a",
                ]
            );
            // After a run that stopped between the phases the tenant holds
            // `a` without the route: it is the tenant's object now and is
            // left as it is, with a note.
            let tenant = routers(vec![router(1, "a", &[])]);
            let wanted = converted(pair);
            let plan = planned(&live(&[F], tenant), &wanted);
            assert_eq!(brief(&plan), ["create Branch/virtual-routers/b"]);
            assert!(
                plan.notes
                    .iter()
                    .any(|n| n.starts_with("Branch/virtual-routers/a: the tenant has this object")),
                "{:?}",
                plan.notes
            );
        }

        fn ethernet(n: u32, name: &str, folder: &str, port: &str) -> Value {
            json!({"id": (id(n)), "name": name, "folder": folder, "default_value": port,
                   "layer3": {}})
        }

        fn tunnel_interface(n: u32, name: &str, folder: &str, unit: &str) -> Value {
            json!({"id": (id(n)), "name": name, "folder": folder, "default_value": unit})
        }

        /// Seen live for an ethernet port: a port can be assigned once
        /// along a folder's line. What names the interface that is not
        /// created is left out with it (`mod held_back`).
        #[test]
        fn an_interface_whose_port_the_tenant_gave_another_name_is_not_created() {
            let t = "tunnel-interfaces";
            let theirs = tunnel_interface(1, "$tun-hub", "All", "tunnel.1");
            let tenant: Files = vec![
                ("All", t, vec![theirs.clone()]),
                (F, t, vec![theirs.clone()]),
            ];
            let vpn = json!({"id": (id(4)), "name": "vpn", "folder": F,
                             "tunnel_interface": "$tunnel_1"});
            let wanted: Files = vec![
                ("All", t, vec![theirs.clone()]),
                (
                    F,
                    t,
                    vec![
                        theirs,
                        tunnel_interface(2, "$tunnel_1", F, "tunnel.1"),
                        tunnel_interface(3, "$tunnel_2", F, "tunnel.2"),
                    ],
                ),
                (F, "ipsec-tunnels", vec![vpn]),
            ];
            let plan = planned(&live(&["All", F], tenant), &snap(&["All", F], wanted));
            assert_eq!(brief(&plan), ["create Branch/tunnel-interfaces/$tunnel_2"]);
            assert_eq!(
                plan.notes,
                [
                    "Branch/tunnel-interfaces/$tunnel_1: the tenant's \
                     tunnel-interfaces/$tun-hub (folder All) holds the `default_value` \
                     `tunnel.1`, and the API takes that value once along a folder's line (seen \
                     live: `is already in use`); not planned. What names this object through a \
                     reference field is left out of the plan too, each with its own note. To \
                     reconcile the names, use the tenant's name in the snapshot, or rename the \
                     tenant's object",
                    "Branch/ipsec-tunnels/vpn: its `tunnel_interface` names `$tunnel_1`, which \
                     this plan does not create (the tenant's tunnel-interfaces/$tun-hub (folder \
                     All) holds its `default_value` `tunnel.1`); the API refuses a write that \
                     names an object the tenant does not have, so this create is not planned \
                     either",
                ]
            );
        }

        /// What the port check must let through: an interface on a port no
        /// interface of the listing holds, one without a port, and one that
        /// has the name of the interface that holds its port (the folder's
        /// own interface under the name and port of the one it inherits).
        /// An interface that only changes is no create and is not checked.
        #[test]
        fn the_port_check_leaves_other_creates_alone() {
            let e = "ethernet-interfaces";
            let above = ethernet(9, "$up", "All", "ethernet1/9");
            let tenant: Files = vec![
                ("All", e, vec![above.clone()]),
                (
                    F,
                    e,
                    vec![above.clone(), ethernet(1, "$a", F, "ethernet1/1")],
                ),
            ];
            let wanted: Files = vec![
                ("All", e, vec![above.clone()]),
                (
                    F,
                    e,
                    vec![
                        above,
                        with(ethernet(1, "$a", F, "ethernet1/1"), json!({"comment": "c"})),
                        json!({"id": (id(5)), "name": "$b", "folder": F, "layer3": {}}),
                        ethernet(6, "$c", F, "ethernet1/2"),
                        ethernet(7, "$up", F, "ethernet1/9"),
                    ],
                ),
            ];
            let plan = planned(&live(&["All", F], tenant), &snap(&["All", F], wanted));
            assert_eq!(
                brief(&plan),
                [
                    "update Branch/ethernet-interfaces/$a",
                    "create Branch/ethernet-interfaces/$b",
                    "create Branch/ethernet-interfaces/$c",
                    "create Branch/ethernet-interfaces/$up",
                ]
            );
            assert!(plan.notes.is_empty(), "{:?}", plan.notes);
            // The same four with `$c` on the port of `$a` leave `$c` out.
            let tenant: Files = vec![(F, e, vec![ethernet(1, "$a", F, "ethernet1/1")])];
            let wanted: Files = vec![(
                F,
                e,
                vec![
                    ethernet(1, "$a", F, "ethernet1/1"),
                    ethernet(6, "$c", F, "ethernet1/1"),
                ],
            )];
            let plan = planned(&live(&[F], tenant), &snap(&[F], wanted));
            assert!(plan.ops.is_empty(), "{:?}", brief(&plan));
            assert_eq!(plan.notes.len(), 1, "{:?}", plan.notes);
            let registry: Vec<&str> = client::all_collections()
                .filter(|c| !c.unique_in_line.is_empty())
                .map(|c| c.name)
                .collect();
            assert_eq!(
                registry,
                [
                    "ethernet-interfaces",
                    "aggregate-interfaces",
                    "vlan-interfaces",
                    "loopback-interfaces",
                    "tunnel-interfaces"
                ]
            );
        }

        /// Seen live on 2026-12-16: the create of a member port whose
        /// `aggregate_group` names an aggregate interface the tenant does
        /// not hold yet is refused (HTTP 400, `is not a valid reference`).
        /// The ethernet interfaces rank before the aggregate ones, so the
        /// reference alone puts the aggregate interface first, and its
        /// delete after the delete of its member.
        #[test]
        fn an_aggregate_interface_is_created_before_its_member_and_deleted_after_it() {
            let e = "ethernet-interfaces";
            let a = "aggregate-interfaces";
            let member = json!({"id": (id(1)), "name": "$ethernet1_21", "folder": F,
                "default_value": "ethernet1/21", "aggregate_group": "$ae1"});
            let group = json!({"id": (id(2)), "name": "$ae1", "folder": F,
                "default_value": "ae1", "layer3": {}});
            let full: Files = vec![(F, e, vec![member]), (F, a, vec![group])];
            let empty: Files = vec![(F, e, vec![]), (F, a, vec![])];
            let plan = planned(&live(&[F], empty.clone()), &snap(&[F], full.clone()));
            assert_eq!(
                brief(&plan),
                [
                    "create Branch/aggregate-interfaces/$ae1",
                    "create Branch/ethernet-interfaces/$ethernet1_21",
                ]
            );
            assert!(plan.notes.is_empty(), "{:?}", plan.notes);
            let plan = planned(&live(&[F], full), &snap(&[F], empty));
            assert_eq!(
                brief(&plan),
                [
                    "delete Branch/ethernet-interfaces/$ethernet1_21",
                    "delete Branch/aggregate-interfaces/$ae1",
                ]
            );
        }

        /// Review: the port check looks at the tenant's listing as it is
        /// now. When the holder of the port is an object this same plan
        /// deletes (the snapshot renamed the interface), the create is left
        /// out and the delete stays, so the applied plan leaves the tenant
        /// with no interface on that port, and the note tells the user to
        /// rename an object the plan is about to delete.
        #[test]
        fn review_a_port_whose_holder_this_plan_deletes_is_not_lost() {
            let e = "ethernet-interfaces";
            let tenant: Files = vec![(F, e, vec![ethernet(1, "$old", F, "ethernet1/1")])];
            let wanted: Files = vec![(F, e, vec![ethernet(2, "$new", F, "ethernet1/1")])];
            let plan = planned(&live(&[F], tenant), &snap(&[F], wanted));
            let lines = brief(&plan);
            let deletes = lines
                .iter()
                .any(|l| l == "delete Branch/ethernet-interfaces/$old");
            let creates = lines
                .iter()
                .any(|l| l == "create Branch/ethernet-interfaces/$new");
            assert!(
                deletes == creates,
                "the plan deletes the interface on the port and does not create the one that \
                 takes its place: {lines:?}; notes: {:?}",
                plan.notes
            );
        }

        /// The holder of a port that this plan deletes is deleted right
        /// before the create, with a note about the gap.
        #[test]
        fn the_holder_of_a_port_is_deleted_right_before_the_create_that_needs_it() {
            let e = "ethernet-interfaces";
            let tenant: Files = vec![
                (F, e, vec![ethernet(1, "$old", F, "ethernet1/1")]),
                (
                    F,
                    "tags",
                    vec![json!({"id": (id(3)), "name": "t", "folder": F})],
                ),
            ];
            let wanted: Files = vec![
                (F, e, vec![ethernet(2, "$new", F, "ethernet1/1")]),
                (F, "addresses", vec![address(4, "x", F, "10.0.0.1")]),
            ];
            let plan = planned(&live(&[F], tenant), &snap(&[F], wanted));
            assert_eq!(
                brief(&plan),
                [
                    "create Branch/addresses/x",
                    "delete Branch/ethernet-interfaces/$old",
                    "create Branch/ethernet-interfaces/$new",
                    "delete Branch/tags/t",
                ]
            );
            assert_eq!(
                plan.notes,
                [
                    "Branch/ethernet-interfaces/$new: Branch/ethernet-interfaces/$old holds a \
                  value this object needs, and the API takes that value once along a folder's \
                  line, so that object is deleted right before this one is created; if the \
                  create fails, the tenant is without either until the import runs again"
                ]
            );
        }

        // Tests of the test review of 2026-12-15 (mutation testing).

        static LATER: Reference = Reference {
            field: "later",
            to: &["virtual-routers"],
            peer: false,
            deferrable: true,
        };
        static AT_ONCE: Reference = Reference {
            field: "at_once",
            to: &["virtual-routers"],
            peer: false,
            deferrable: false,
        };

        type Why = BTreeMap<(usize, usize), Vec<(&'static Reference, String)>>;

        /// Two objects that wait for each other, with the references behind
        /// each of the two dependencies.
        fn pair_with(
            first: Vec<(&'static Reference, String)>,
            second: Vec<(&'static Reference, String)>,
        ) -> (Vec<BTreeSet<usize>>, Why) {
            let deps = vec![BTreeSet::from([1usize]), BTreeSet::from([0usize])];
            let why: Why = BTreeMap::from([((0, 1), first), ((1, 0), second)]);
            (deps, why)
        }

        /// A dependency behind which one reference can be left out and
        /// another cannot stays: leaving the first entry out would still
        /// send the second, which names an object that does not exist yet.
        #[test]
        fn mutation_review_a_dependency_goes_only_when_every_reference_behind_it_can_wait() {
            let mixed = vec![(&LATER, "b".to_string()), (&AT_ONCE, "b".to_string())];
            let (mut deps, why) = pair_with(mixed, vec![(&AT_ONCE, "a".to_string())]);
            let (_, loops, left_out, freed) =
                order_breaking_loops(&mut deps, &why, &BTreeSet::new(), |(w, _)| w, |_| true);
            assert_eq!(loops.len(), 1, "the loop stays: {loops:?}");
            assert!(left_out.is_empty() && freed.is_empty(), "{left_out:?}");
            assert_eq!(deps, [BTreeSet::from([1]), BTreeSet::from([0])]);
            // With only the reference that can wait, the same loop breaks.
            let (mut deps, why) = pair_with(
                vec![(&LATER, "b".to_string())],
                vec![(&AT_ONCE, "a".to_string())],
            );
            let (order, loops, left_out, freed) =
                order_breaking_loops(&mut deps, &why, &BTreeSet::new(), |(w, _)| w, |_| true);
            assert!(loops.is_empty(), "{loops:?}");
            assert_eq!(order, [0, 1]);
            assert_eq!(
                left_out,
                BTreeMap::from([(0, BTreeSet::from([("later", "b".to_string())]))])
            );
            assert_eq!(freed, BTreeMap::from([(0, BTreeSet::from([1]))]));
        }

        /// A dependency that comes from the order of creates never goes,
        /// an object that cannot be reduced is never the one that is, and a
        /// dependency nothing explains stays.
        #[test]
        fn mutation_review_a_fixed_dependency_and_an_object_that_cannot_be_reduced_keep_the_loop() {
            let later = |name: &str| vec![(&LATER, name.to_string())];
            // (Run on a thread of its own: a planner that takes a fixed
            // dependency for one that can go never gets rid of it and would
            // order the same loop forever.)
            let (done, result) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let (mut deps, why) = pair_with(later("b"), vec![(&AT_ONCE, "a".to_string())]);
                let fixed = BTreeSet::from([(0, 1)]);
                let (_, loops, left_out, _) =
                    order_breaking_loops(&mut deps, &why, &fixed, |(w, _)| w, |_| true);
                let _ = done.send((loops, left_out));
            });
            let (loops, left_out) = result
                .recv_timeout(std::time::Duration::from_secs(20))
                .expect("the ordering ends");
            assert_eq!(loops.len(), 1, "{loops:?}");
            assert!(left_out.is_empty(), "{left_out:?}");
            // Only the second object can be reduced: the loop is broken
            // there, and the first object is sent whole.
            let (mut deps, why) = pair_with(later("b"), later("a"));
            let (order, loops, left_out, _) =
                order_breaking_loops(&mut deps, &why, &BTreeSet::new(), |(w, _)| w, |i| i == 1);
            assert!(loops.is_empty(), "{loops:?}");
            assert_eq!(order, [1, 0]);
            assert_eq!(left_out.keys().copied().collect::<Vec<_>>(), [1]);
            // Nothing can be reduced.
            let (mut deps, why) = pair_with(later("b"), later("a"));
            let (_, loops, left_out, _) =
                order_breaking_loops(&mut deps, &why, &BTreeSet::new(), |(w, _)| w, |_| false);
            assert_eq!(loops.len(), 1);
            assert!(left_out.is_empty());
            // A dependency without a recorded reference stays.
            let (mut deps, _) = pair_with(Vec::new(), Vec::new());
            let (_, loops, _, _) = order_breaking_loops(
                &mut deps,
                &BTreeMap::new(),
                &BTreeSet::new(),
                |(w, _)| w,
                |_| true,
            );
            assert_eq!(loops.len(), 1);
        }

        /// A third router that names a router of the loop is no part of the
        /// break: it is sent whole, so it still waits for the router it
        /// names, although the reduced create no longer does.
        #[test]
        fn mutation_review_a_router_outside_the_loop_still_waits_for_the_router_it_names() {
            let files = routers(vec![
                router(1, "a", &["b"]),
                router(2, "aa", &["b"]),
                router(3, "b", &["a"]),
            ]);
            let plan = planned(&live(&[F], Vec::new()), &snap(&[F], files));
            assert_eq!(
                brief(&plan),
                [
                    "create Branch/virtual-routers/a",
                    "create Branch/virtual-routers/b",
                    "update Branch/virtual-routers/a",
                    "create Branch/virtual-routers/aa",
                ]
            );
            let Op::Create { body, .. } = &plan.ops[3] else {
                panic!("{:?}", plan.ops[3]);
            };
            assert_eq!(route_names(body), ["plain", "to-b"]);
            assert_eq!(plan.notes.len(), 1, "{:?}", plan.notes);
            assert!(
                !plan.notes[0].contains("virtual-routers/aa"),
                "{:?}",
                plan.notes
            );
        }

        /// A router that names two routers of its loop is created without
        /// both routes only when both dependencies are on a loop; the
        /// update gives it both back, and the reduced body is the one the
        /// create sends.
        #[test]
        fn mutation_review_a_reduced_create_keeps_every_entry_that_names_an_object_outside_the_break(
        ) {
            // `a` names `b` (loop) and `z`, which names nobody: the route to
            // `z` stays in the create, which waits for `z`.
            let files = routers(vec![
                router(1, "a", &["b", "z"]),
                router(2, "b", &["a"]),
                router(3, "z", &[]),
            ]);
            let plan = planned(&live(&[F], Vec::new()), &snap(&[F], files));
            assert_eq!(
                brief(&plan),
                [
                    "create Branch/virtual-routers/z",
                    "create Branch/virtual-routers/a",
                    "create Branch/virtual-routers/b",
                    "update Branch/virtual-routers/a",
                ]
            );
            let (Op::Create { body: created, .. }, Op::Complete { before, body, .. }) =
                (&plan.ops[1], &plan.ops[3])
            else {
                panic!("{:?}", plan.ops);
            };
            assert_eq!(route_names(created), ["plain", "to-z"]);
            assert_eq!(before, created);
            assert_eq!(route_names(body), ["plain", "to-b", "to-z"]);
        }

        /// The port check is about another object: a create under the name
        /// of an object that a folder above holds with the same port is
        /// planned as before, and so is a create whose port only an object
        /// of another collection holds.
        #[test]
        fn mutation_review_the_port_check_is_about_an_object_of_another_name_in_the_same_collection(
        ) {
            let e = "ethernet-interfaces";
            let theirs = ethernet(1, "$uplink", "All", "ethernet1/1");
            let tenant: Files = vec![
                ("All", e, vec![theirs.clone()]),
                (F, e, vec![theirs.clone()]),
                (
                    F,
                    "tunnel-interfaces",
                    vec![tunnel_interface(7, "$t", F, "ethernet1/2")],
                ),
            ];
            let wanted: Files = vec![
                ("All", e, vec![theirs.clone()]),
                (
                    F,
                    e,
                    vec![
                        theirs,
                        ethernet(2, "$uplink", F, "ethernet1/1"),
                        ethernet(3, "$second", F, "ethernet1/2"),
                    ],
                ),
                (
                    F,
                    "tunnel-interfaces",
                    vec![tunnel_interface(7, "$t", F, "ethernet1/2")],
                ),
            ];
            let plan = planned(&live(&["All", F], tenant), &snap(&["All", F], wanted));
            assert_eq!(
                brief(&plan),
                [
                    "create Branch/ethernet-interfaces/$second",
                    "create Branch/ethernet-interfaces/$uplink",
                ]
            );
            assert!(plan.notes.is_empty(), "{:?}", plan.notes);
        }

        /// The report speaks of a reduced create only while its update is
        /// missing: not when a later operation failed after the update was
        /// applied, and not when the update was applied and only its
        /// answer could not be read.
        #[test]
        fn mutation_review_a_completed_object_is_not_reported_as_incomplete() {
            let files = routers(vec![
                router(1, "a", &["b"]),
                router(2, "b", &["a"]),
                router(3, "z", &[]),
            ]);
            let plan = planned(&live(&[F], Vec::new()), &snap(&[F], files));
            assert_eq!(
                brief(&plan),
                [
                    "create Branch/virtual-routers/a",
                    "create Branch/virtual-routers/b",
                    "update Branch/virtual-routers/a",
                    "create Branch/virtual-routers/z",
                ]
            );
            let (mut client, t) = writer();
            t.respond(201, &stored_in(71, "a"));
            t.respond(201, &stored_in(72, "b"));
            t.respond(200, &stored_in(71, "a"));
            t.respond(400, r#"{"_errors":[{"code":"E","message":"no"}]}"#);
            let applied = execute(&plan, &mut client, &mut Vec::new());
            assert_eq!(applied.applied, 3);
            let text = report(&plan, &applied);
            assert!(
                text.contains("FAILED create Branch/virtual-routers/z"),
                "{text}"
            );
            assert!(!text.contains("was created without"), "{text}");

            // The update answers 200 with a body that is no object: it was
            // applied, so the router has its route.
            let plan = loop_plan();
            let (mut client, t) = writer();
            t.respond(201, &stored_in(71, "a"));
            t.respond(201, &stored_in(72, "b"));
            t.respond(200, "not json");
            let applied = execute(&plan, &mut client, &mut Vec::new());
            let failure = applied.failure.as_ref().expect("the answer is unreadable");
            assert_eq!((failure.index, failure.outcome), (2, WriteOutcome::Applied));
            let text = report(&plan, &applied);
            assert!(
                text.contains("UNREAD update Branch/virtual-routers/a"),
                "{text}"
            );
            assert!(!text.contains("was created without"), "{text}");
        }

        /// A completing update the API refuses is reported as failed, with
        /// what the object lacks.
        #[test]
        fn mutation_review_a_refused_second_phase_says_that_the_update_failed() {
            let plan = loop_plan();
            let (mut client, t) = writer();
            t.respond(201, &stored_in(71, "a"));
            t.respond(201, &stored_in(72, "b"));
            t.respond(400, r#"{"_errors":[{"code":"E","message":"no"}]}"#);
            let applied = execute(&plan, &mut client, &mut Vec::new());
            assert_eq!(applied.applied, 2);
            let text = report(&plan, &applied);
            assert!(
                text.contains(
                    "Branch/virtual-routers/a was created without its \
                     routing_table.ip.static_route.nexthop.next_vr entries that name b, and the \
                     update that adds them failed. Run the import again to add them"
                ),
                "{text}"
            );
        }

        /// The next hops of a logical router are deferrable too (spec
        /// only): the route sits in a `vrf` entry, and only the route goes,
        /// in the IPv4 and the IPv6 table alike. The `vrf` entry and its
        /// other routes stay in the reduced create.
        #[test]
        fn mutation_review_logical_routers_that_name_each_other_lose_only_the_routes() {
            let lr = |n: u32, name: &str, next: &str| {
                json!({"id": (id(n)), "name": name, "folder": F, "vrf": [{"name": "default",
                    "interface": ["$ethernet1_1"],
                    "routing_table": {
                        "ip": {"static_route": [
                            {"name": "plain", "destination": "10.0.0.0/8",
                             "nexthop": {"ip_address": "192.0.2.1"}},
                            {"name": "v4", "destination": "10.1.0.0/16",
                             "nexthop": {"next_lr": next}}]},
                        "ipv6": {"static_route": [
                            {"name": "v6", "destination": "2001:db8::/32",
                             "nexthop": {"next_lr": next}}]}}}]})
            };
            let files: Files = vec![(F, "logical-routers", vec![lr(1, "a", "b"), lr(2, "b", "a")])];
            let plan = planned(&live(&[F], Vec::new()), &snap(&[F], files));
            assert_eq!(
                brief(&plan),
                [
                    "create Branch/logical-routers/a",
                    "create Branch/logical-routers/b",
                    "update Branch/logical-routers/a",
                ]
            );
            let (
                Op::Create { body: reduced, .. },
                Op::Complete {
                    body: full,
                    left_out,
                    ..
                },
            ) = (&plan.ops[0], &plan.ops[2])
            else {
                panic!("{:?}", plan.ops);
            };
            assert_eq!(
                reduced["vrf"],
                json!([{"name": "default", "interface": ["$ethernet1_1"],
                    "routing_table": {
                        "ip": {"static_route": [
                            {"name": "plain", "destination": "10.0.0.0/8",
                             "nexthop": {"ip_address": "192.0.2.1"}}]},
                        "ipv6": {}}}])
            );
            assert_eq!(full["vrf"], lr(1, "a", "b")["vrf"]);
            assert_eq!(
                left_out,
                &[
                    (
                        "vrf.routing_table.ip.static_route.nexthop.next_lr",
                        vec!["b".to_string()]
                    ),
                    (
                        "vrf.routing_table.ipv6.static_route.nexthop.next_lr",
                        vec!["b".to_string()]
                    ),
                ]
            );
            assert_eq!(plan.notes.len(), 1, "{:?}", plan.notes);
        }

        /// The note names the place of the holder: a snippet when the
        /// holder is a snippet's object the folder lists.
        #[test]
        fn mutation_review_the_port_note_names_the_snippet_that_holds_the_port() {
            let e = "ethernet-interfaces";
            let held = with(
                ethernet(1, "$from-snippet", F, "ethernet1/5"),
                json!({"snippet": "branch-ports"}),
            );
            let tenant: Files = vec![(F, e, vec![held.clone()])];
            let wanted: Files = vec![(F, e, vec![held, ethernet(2, "$mine", F, "ethernet1/5")])];
            let plan = planned(&live(&[F], tenant), &snap(&[F], wanted));
            assert!(plan.ops.is_empty(), "{:?}", brief(&plan));
            assert_eq!(plan.notes.len(), 1, "{:?}", plan.notes);
            assert!(
                plan.notes[0].starts_with(
                    "Branch/ethernet-interfaces/$mine: the tenant's \
                     ethernet-interfaces/$from-snippet (snippet branch-ports) holds the \
                     `default_value` `ethernet1/5`"
                ),
                "{:?}",
                plan.notes
            );
        }
    }

    /// The cascade of the port check: what names an interface that is not
    /// created is left out too, through every registry reference.
    mod held_back {
        use super::*;

        const F: &str = "Branch";
        const E: &str = "ethernet-interfaces";

        fn ethernet(n: u32, name: &str, folder: &str, port: &str) -> Value {
            json!({"id": (id(n)), "name": name, "folder": folder, "default_value": port,
                   "layer3": {}})
        }

        fn zone(n: u32, name: &str, interfaces: &[&str]) -> Value {
            json!({"id": (id(n)), "name": name, "folder": F,
                   "network": {"layer3": (strings(interfaces))}})
        }

        fn between(n: u32, name: &str, from: &str, to: &str) -> Value {
            with(rule(n, name, F), json!({"from": [from], "to": [to]}))
        }

        fn nat(n: u32, name: &str, from: &str) -> Value {
            json!({"id": (id(n)), "name": name, "folder": F, "from": [from], "to": ["trust"],
                   "source": ["any"], "destination": ["any"], "service": "any"})
        }

        /// The tenant: `All` defines an interface on port 1, which `Branch`
        /// lists.
        fn tenant() -> Files {
            let theirs = ethernet(1, "$eth-internet", "All", "ethernet1/1");
            vec![("All", E, vec![theirs.clone()]), (F, E, vec![theirs])]
        }

        /// The snapshot's interfaces of `Branch`: one on the port the
        /// tenant's interface holds, and one on a free port.
        fn interfaces() -> Files {
            let theirs = ethernet(1, "$eth-internet", "All", "ethernet1/1");
            vec![
                ("All", E, vec![theirs.clone()]),
                (
                    F,
                    E,
                    vec![
                        theirs,
                        ethernet(2, "$ethernet1_1", F, "ethernet1/1"),
                        ethernet(3, "$ethernet1_2", F, "ethernet1/2"),
                    ],
                ),
            ]
        }

        fn creates(plan: &Plan) -> Vec<String> {
            let lines = brief(plan);
            lines
                .into_iter()
                .filter(|l| l.starts_with("create "))
                .collect()
        }

        const PORT_NOTE: &str = "Branch/ethernet-interfaces/$ethernet1_1: the tenant's \
             ethernet-interfaces/$eth-internet (folder All) holds the `default_value` \
             `ethernet1/1`, and the API takes that value once along a folder's line (seen live: \
             `is already in use`); not planned. What names this object through a reference \
             field is left out of the plan too, each with its own note. To reconcile the names, \
             use the tenant's name in the snapshot, or rename the tenant's object";

        #[test]
        fn a_zone_is_left_out_with_the_interface_it_names() {
            let mut wanted = interfaces();
            wanted.push((
                F,
                "zones",
                vec![
                    zone(4, "untrust", &["$ethernet1_1"]),
                    zone(5, "trust", &["$ethernet1_2"]),
                ],
            ));
            let plan = planned(&live(&["All", F], tenant()), &snap(&["All", F], wanted));
            assert_eq!(
                brief(&plan),
                [
                    "create Branch/ethernet-interfaces/$ethernet1_2",
                    "create Branch/zones/trust",
                ]
            );
            assert_eq!(
                plan.notes,
                [
                    PORT_NOTE,
                    "Branch/zones/untrust: its `network.layer3` names `$ethernet1_1`, which this \
                     plan does not create (the tenant's ethernet-interfaces/$eth-internet (folder \
                     All) holds its `default_value` `ethernet1/1`); the API refuses a write that \
                     names an object the tenant does not have, so this create is not planned \
                     either",
                ]
            );
        }

        /// A router and a rule that name what was left out are left out
        /// too, and so is a rule that names a zone that was.
        #[test]
        fn what_names_an_object_that_was_left_out_is_left_out_in_turn() {
            let mut wanted = interfaces();
            wanted.push((
                F,
                "zones",
                vec![
                    zone(4, "untrust", &["$ethernet1_1"]),
                    zone(5, "trust", &["$ethernet1_2"]),
                ],
            ));
            wanted.push((
                F,
                "virtual-routers",
                vec![
                    json!({"id": (id(6)), "name": "vr", "folder": F,
                           "interface": ["$ethernet1_2", "$ethernet1_1"]}),
                    json!({"id": (id(7)), "name": "inside", "folder": F,
                           "interface": ["$ethernet1_2"]}),
                ],
            ));
            wanted.push((
                F,
                "security-rules",
                vec![
                    between(8, "out", "trust", "untrust"),
                    between(9, "within", "trust", "trust"),
                ],
            ));
            let plan = planned(&live(&["All", F], tenant()), &snap(&["All", F], wanted));
            assert_eq!(
                creates(&plan),
                [
                    "create Branch/ethernet-interfaces/$ethernet1_2",
                    "create Branch/zones/trust",
                    "create Branch/virtual-routers/inside",
                    "create Branch/security-rules/within",
                ]
            );
            assert!(
                !brief(&plan).iter().any(|l| l.contains("/out")),
                "{:?}",
                brief(&plan)
            );
            let has = |start: &str, part: &str| {
                plan.notes
                    .iter()
                    .any(|n| n.starts_with(start) && n.contains(part))
            };
            assert!(
                has(
                    "Branch/virtual-routers/vr: its `interface` names `$ethernet1_1`",
                    "holds its `default_value` `ethernet1/1`"
                ),
                "{:?}",
                plan.notes
            );
            assert!(
                has(
                    "Branch/security-rules/out: its `to` names `untrust`, which this plan does \
                     not create (its `network.layer3` names `$ethernet1_1`, which this plan does \
                     not create)",
                    "so this create is not planned either"
                ),
                "{:?}",
                plan.notes
            );
            assert_eq!(plan.notes.len(), 4, "{:?}", plan.notes);
        }

        /// In a rulebase without a move request each create waits for the
        /// one before it; a rule that is left out does not hold the others.
        #[test]
        fn a_rule_that_is_left_out_does_not_block_the_rules_after_it() {
            let mut wanted = interfaces();
            wanted.push((
                F,
                "zones",
                vec![
                    zone(4, "untrust", &["$ethernet1_1"]),
                    zone(5, "trust", &["$ethernet1_2"]),
                ],
            ));
            wanted.push((
                F,
                "nat-rules",
                vec![
                    nat(6, "c", "trust"),
                    nat(7, "b", "untrust"),
                    nat(8, "a", "trust"),
                ],
            ));
            let plan = planned(&live(&["All", F], tenant()), &snap(&["All", F], wanted));
            assert_eq!(
                brief(&plan),
                [
                    "create Branch/ethernet-interfaces/$ethernet1_2",
                    "create Branch/zones/trust",
                    "create Branch/nat-rules/c",
                    "create Branch/nat-rules/a",
                ]
            );
            assert_eq!(plan.notes.len(), 3, "{:?}", plan.notes);
        }

        /// A name that an object of the tenant's listing still answers to
        /// keeps its referrer in the plan.
        #[test]
        fn a_name_that_still_resolves_in_the_tenant_keeps_its_referrer() {
            let named_alike = ethernet(9, "$ethernet1_1", "All", "ethernet1/5");
            let mut tenant = tenant();
            tenant[0].2.push(named_alike.clone());
            tenant[1].2.push(named_alike.clone());
            let mut wanted = interfaces();
            wanted[0].2.push(named_alike.clone());
            wanted[1].2.push(named_alike);
            wanted.push((F, "zones", vec![zone(4, "untrust", &["$ethernet1_1"])]));
            let plan = planned(&live(&["All", F], tenant), &snap(&["All", F], wanted));
            assert_eq!(
                brief(&plan),
                [
                    "create Branch/ethernet-interfaces/$ethernet1_2",
                    "create Branch/zones/untrust",
                ]
            );
            assert_eq!(plan.notes, [PORT_NOTE]);
        }

        /// Without a port that is taken nothing is left out.
        #[test]
        fn a_zone_that_names_only_free_interfaces_stays_planned() {
            let mut wanted = tenant();
            wanted[1]
                .2
                .push(ethernet(3, "$ethernet1_2", F, "ethernet1/2"));
            wanted.push((F, "zones", vec![zone(5, "trust", &["$ethernet1_2"])]));
            let plan = planned(&live(&["All", F], tenant()), &snap(&["All", F], wanted));
            assert_eq!(
                brief(&plan),
                [
                    "create Branch/ethernet-interfaces/$ethernet1_2",
                    "create Branch/zones/trust",
                ]
            );
            assert!(plan.notes.is_empty(), "{:?}", plan.notes);
        }

        /// An object that is not written for another reason keeps what
        /// names it in the plan, with the note of before.
        #[test]
        fn another_kind_of_missing_reference_keeps_the_write_in_the_plan() {
            let secret = with(
                ethernet(2, "$pppoe", F, "ethernet1/3"),
                json!({"layer3": {"pppoe": {"password": "x"}}}),
            );
            let mut wanted = tenant();
            wanted[1].2.push(secret);
            wanted.push((F, "zones", vec![zone(4, "dsl", &["$pppoe"])]));
            let plan = planned(&live(&["All", F], tenant()), &snap(&["All", F], wanted));
            assert_eq!(brief(&plan), ["create Branch/zones/dsl"]);
            assert!(
                plan.notes.iter().any(|n| n.starts_with(
                    "Branch/zones/dsl: its `network.layer3` names `$pppoe`, which the tenant \
                     will not have after this plan"
                ) && n
                    .ends_with("the create stays in the plan, and the tenant may refuse it")),
                "{:?}",
                plan.notes
            );
        }

        /// An update that would make an object name what is not created is
        /// left out as a create is.
        #[test]
        fn an_update_that_names_what_was_left_out_is_not_planned() {
            let mut tenant = tenant();
            tenant.push((F, "zones", vec![zone(4, "untrust", &[])]));
            let mut wanted = interfaces();
            wanted.push((F, "zones", vec![zone(4, "untrust", &["$ethernet1_1"])]));
            let plan = planned(&live(&["All", F], tenant), &snap(&["All", F], wanted));
            assert_eq!(
                brief(&plan),
                ["create Branch/ethernet-interfaces/$ethernet1_2"]
            );
            assert!(
                plan.notes.iter().any(|n| n.starts_with(
                    "Branch/zones/untrust: its `network.layer3` names `$ethernet1_1`"
                ) && n.ends_with("so this update is not planned either")),
                "{:?}",
                plan.notes
            );
        }

        /// The real use: a converted snapshot, which only creates.
        #[test]
        fn a_converted_import_leaves_out_what_names_an_interface_on_a_taken_port() {
            let mut wanted = interfaces();
            wanted.push((
                F,
                "zones",
                vec![
                    zone(4, "untrust", &["$ethernet1_1"]),
                    zone(5, "trust", &["$ethernet1_2"]),
                ],
            ));
            wanted.push((
                F,
                "security-rules",
                vec![
                    between(8, "out", "trust", "untrust"),
                    between(9, "within", "trust", "trust"),
                ],
            ));
            let manifest = Manifest {
                converted_from: Some("panorama".to_string()),
                snippet_filter: Vec::new(),
                ..manifest("tsg-src", &["All", F])
            };
            let wanted = side_with("snap", manifest, wanted).0;
            let plan = planned(&live(&["All", F], tenant()), &wanted);
            assert_eq!(
                creates(&plan),
                [
                    "create Branch/ethernet-interfaces/$ethernet1_2",
                    "create Branch/zones/trust",
                    "create Branch/security-rules/within",
                ]
            );
            let left: Vec<&String> = plan
                .notes
                .iter()
                .filter(|n| n.ends_with("is not planned either"))
                .collect();
            assert_eq!(left.len(), 2, "{:?}", plan.notes);
        }

        /// The holder of the port is deleted by this plan, but a zone the
        /// plan only updates names it until then, so the delete cannot go
        /// before the create. Neither is planned, and the zone is not made
        /// to name an interface the tenant will not have.
        #[test]
        fn a_port_swap_that_a_remaining_referrer_blocks_leaves_the_referrer_alone() {
            let tenant: Files = vec![
                (F, E, vec![ethernet(1, "$old", F, "ethernet1/1")]),
                (F, "zones", vec![zone(4, "untrust", &["$old"])]),
            ];
            let wanted: Files = vec![
                (F, E, vec![ethernet(2, "$new", F, "ethernet1/1")]),
                (F, "zones", vec![zone(4, "untrust", &["$new"])]),
            ];
            let plan = planned(&live(&[F], tenant), &snap(&[F], wanted));
            assert!(plan.ops.is_empty(), "{:?}", brief(&plan));
            assert!(
                plan.notes
                    .iter()
                    .any(|n| n.starts_with("Branch/ethernet-interfaces/$new: the tenant's")),
                "{:?}",
                plan.notes
            );
            assert!(
                plan.notes.iter().any(|n| n
                    .starts_with("Branch/zones/untrust: its `network.layer3` names")
                    && n.ends_with("so this update is not planned either")),
                "{:?}",
                plan.notes
            );
        }
    }

    mod review_of_item_17 {
        use super::*;

        /// A fake tenant with the folder `Shared` (listed as `listed`) that
        /// answers the collections `read`, in registry order.
        fn tenant_as(listed: &str, read: &[&str], items: &Files) -> (ScmClient, FakeTransport) {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            let folders = json!({"data": [{"name": listed, "parent": "", "type": "container"}],
                                 "limit": 200, "offset": 0, "total": 1});
            t.respond(200, &folders.to_string());
            for c in client::all_collections().filter(|c| read.contains(&c.name)) {
                let data = items
                    .iter()
                    .find(|(_, n, _)| *n == c.name)
                    .map(|(_, _, items)| items.clone())
                    .unwrap_or_default();
                let total = data.len();
                t.respond(200, &json!({"data": data, "total": total}).to_string());
            }
            let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
            (client, t)
        }

        fn tenant(read: &[&str], items: &Files) -> (ScmClient, FakeTransport) {
            tenant_as("Shared", read, items)
        }

        fn every() -> Vec<&'static str> {
            EXPORT_PATHS.iter().map(|c| c.name).collect()
        }

        /// A snapshot directory that holds the collections `names`.
        fn snapshot_of(base: &Scratch, names: &[&str], items: &Files) -> std::path::PathBuf {
            let dir = base.join("snap");
            let (mut exporter, _) = tenant(names, items);
            export::export_of(&mut exporter, "tsg-src", &dir, &[], names).unwrap();
            dir
        }

        fn run_named(
            from: &Path,
            collections: &[&str],
            mode: Mode,
            client: ScmClient,
        ) -> (Result<()>, String) {
            let mut client = Some(client);
            let mut connect = |_: &str| -> Result<(ScmClient, String)> {
                Ok((
                    client.take().expect("one connection"),
                    "tsg-lab".to_string(),
                ))
            };
            let collections: Vec<String> = collections.iter().map(|c| c.to_string()).collect();
            let limits = Limits {
                map_folders: &[],
                collections: &collections,
                snippets: &[],
            };
            let (mut out, mut notices) = (Vec::new(), Vec::new());
            let result = run_for(
                "lab",
                from.to_str().unwrap(),
                &limits,
                mode,
                &mut connect,
                &mut out,
                &mut notices,
            );
            (result, String::from_utf8(out).unwrap())
        }

        /// The collection each list request asked for, in request order.
        fn listed(t: &FakeTransport) -> Vec<String> {
            t.requests()
                .iter()
                .filter(|r| r.method == Method::Get && r.url.contains("?folder="))
                .map(|r| {
                    let path = r.url.split('?').next().unwrap();
                    let name = path.rsplit('/').next().unwrap().to_string();
                    match r.url.contains("position=post") {
                        true => format!("{name}-post"),
                        false => name,
                    }
                })
                .collect()
        }

        fn writes(t: &FakeTransport) -> Vec<(Method, String)> {
            t.requests()[1..]
                .iter()
                .filter(|r| r.method != Method::Get)
                .map(|r| (r.method, r.url.clone()))
                .collect()
        }

        /// `--collection` on an apply: only the named collection is in the
        /// plan and only it is written.
        #[test]
        fn an_apply_limited_to_a_collection_writes_only_that_collection() {
            let base = Scratch::new("import-collection-apply");
            let items: Files = vec![
                ("Shared", "tags", vec![tag(1, "t", "Shared")]),
                ("Shared", "schedules", vec![named(2, "s", "Shared")]),
            ];
            let dir = snapshot_of(&base, &["tags", "schedules"], &items);
            // What the snapshot holds, and the collections that can name
            // a schedule: the rulebases with a `schedule` field.
            let read = [
                "tags",
                "schedules",
                "security-rules",
                "security-rules-post",
                "qos-policy-rules",
                "qos-policy-rules-post",
                "pbf-rules",
                "pbf-rules-post",
                "dos-protection-rules",
                "dos-protection-rules-post",
            ];
            let (importer, t) = tenant(&read, &Vec::new());
            t.respond(201, &named(9, "s", "Shared").to_string());
            let (result, out) =
                run_named(&dir, &["schedules"], Mode::Apply(Consent::Yes), importer);
            result.unwrap();
            assert!(out.contains("create Shared/schedules/s\n"), "{out}");
            assert!(!out.contains("tags/t"), "{out}");
            assert!(
                out.contains("plan: 1 to create, 0 to update, 0 to move, 0 to delete\n"),
                "{out}"
            );
            let sent = writes(&t);
            assert_eq!(sent.len(), 1, "{sent:?}");
            assert_eq!(sent[0].0, Method::Post);
            assert!(
                sent[0].1.ends_with("/config/objects/v1/schedules"),
                "{sent:?}"
            );
            assert_eq!(listed(&t), read);
        }

        /// The read set is the snapshot's collections plus the possible
        /// referrers of what may be deleted. It is not narrowed to the
        /// named collection and not widened to everything.
        #[test]
        fn a_named_collection_is_still_checked_against_the_referrers_the_snapshot_holds() {
            let base = Scratch::new("import-collection-referrers");
            let group = with(named(1, "pg", "Shared"), json!({"spyware": ["as"]}));
            let held = ["tags", "anti-spyware-profiles", "profile-groups"];
            let wanted: Files = vec![("Shared", "profile-groups", vec![group.clone()])];
            let dir = snapshot_of(&base, &held, &wanted);
            let live: Files = vec![
                ("Shared", "profile-groups", vec![group]),
                (
                    "Shared",
                    "anti-spyware-profiles",
                    vec![named(2, "as", "Shared")],
                ),
            ];
            let (importer, t) = tenant(&held, &live);
            let (result, out) = run_named(&dir, &["anti-spyware-profiles"], Mode::DryRun, importer);
            let err = result.unwrap_err().to_string();
            assert!(
                err.contains(
                    "cannot delete Shared/anti-spyware-profiles/as: still referenced by \
                     Shared/profile-groups/pg (spyware)"
                ),
                "{err}"
            );
            assert!(out.is_empty(), "{out}");
            assert_eq!(listed(&t), held);
        }

        /// A snapshot that holds one collection says nothing about the
        /// others, but an object of another collection can still name what
        /// the plan deletes. Those collections are read for the check.
        #[test]
        fn a_delete_is_checked_against_referrers_in_collections_the_snapshot_lacks() {
            let base = Scratch::new("import-collection-unread");
            let dir = snapshot_of(&base, &["anti-spyware-profiles"], &Vec::new());
            let group = with(named(1, "pg", "Shared"), json!({"spyware": ["as"]}));
            let live: Files = vec![
                ("Shared", "profile-groups", vec![group]),
                (
                    "Shared",
                    "anti-spyware-profiles",
                    vec![named(2, "as", "Shared")],
                ),
            ];
            let read = ["anti-spyware-profiles", "profile-groups"];
            let (importer, t) = tenant(&read, &live);
            let (result, _) = run_named(&dir, &[], Mode::DryRun, importer);
            let err = result.unwrap_err().to_string();
            assert!(
                err.contains("still referenced by Shared/profile-groups/pg (spyware)"),
                "{err}"
            );
            assert_eq!(listed(&t), read);
        }

        /// Any object can carry a tag, so a snapshot of tags alone makes
        /// the import read every collection, and the plan stays free of
        /// notes about collections the snapshot does not hold.
        #[test]
        fn a_snapshot_of_tags_alone_reads_every_collection_for_the_delete_check() {
            let base = Scratch::new("import-collection-tags");
            let dir = snapshot_of(&base, &["tags"], &Vec::new());
            let host = json!({"id": (id(2)), "name": "h", "folder": "Shared",
                              "fqdn": "h.example.com", "tag": ["T"]});
            let used: Files = vec![
                ("Shared", "tags", vec![tag(1, "T", "Shared")]),
                ("Shared", "addresses", vec![host]),
            ];
            let (importer, t) = tenant(&every(), &used);
            let (result, _) = run_named(&dir, &[], Mode::DryRun, importer);
            let err = result.unwrap_err().to_string();
            assert!(
                err.contains(
                    "cannot delete Shared/tags/T: still referenced by Shared/addresses/h (tag)"
                ),
                "{err}"
            );
            let asked = t
                .all_requests()
                .iter()
                .filter(|r| r.method == Method::Get && r.url.contains("?folder="))
                .count();
            assert_eq!(asked, client::asked_in("Shared").len());
            assert!(
                asked > EXPORT_PATHS.len(),
                "the shaped collections are read too"
            );

            let unused: Files = vec![("Shared", "tags", vec![tag(1, "T", "Shared")])];
            let (importer, _) = tenant(&every(), &unused);
            let (result, out) = run_named(&dir, &[], Mode::DryRun, importer);
            result.unwrap();
            assert!(out.contains("delete Shared/tags/T\n"), "{out}");
            // The one note is about the folder and snippet definitions,
            // which a snapshot made with `--collection` does not hold.
            let notes: Vec<&str> = out.lines().filter(|l| l.starts_with("? ")).collect();
            assert_eq!(notes.len(), 1, "{out}");
            assert!(
                notes[0].starts_with("? tenant setup: not exported to "),
                "{out}"
            );
            assert!(
                out.ends_with(
                    "plan: 0 to create, 0 to update, 0 to move, 1 to delete; 1 marked `?` not \
                     planned\n"
                ),
                "{out}"
            );
        }

        #[test]
        fn a_named_collection_the_snapshot_does_not_hold_gets_a_note() {
            let base = Scratch::new("import-collection-not-held");
            let dir = snapshot_of(&base, &["tags"], &Vec::new());
            let (importer, _) = tenant(&["tags"], &Vec::new());
            let (result, out) = run_named(&dir, &["schedules"], Mode::DryRun, importer);
            result.unwrap();
            assert!(
                out.contains("? schedules: neither side holds this collection, not compared\n"),
                "{out}"
            );
            assert!(!out.contains("the tenant matches the snapshot"), "{out}");
        }

        /// End to end through `run_for` with an apply: a local user (which
        /// holds a secret) and a certificate are in the snapshot next to a
        /// tag. Only the tag is written, no body holds the placeholder, and
        /// nothing but list requests goes to the certificates path.
        #[test]
        fn an_apply_sends_no_placeholder_and_writes_no_certificate() {
            let base = Scratch::new("import-secret-apply");
            let user =
                json!({"id": (id(1)), "name": "u", "folder": "Shared", "password": "$5$hash"});
            let cert = json!({"id": (id(2)), "name": "c", "folder": "Shared", "common_name": "c.example.com"});
            let items: Files = vec![
                ("Shared", "local-users", vec![user]),
                ("Shared", "certificates", vec![cert]),
                ("Shared", "tags", vec![tag(3, "t", "Shared")]),
            ];
            let (mut exporter, _) = tenant(&every(), &items);
            let dir = base.join("snap");
            export::export(&mut exporter, "tsg-src", &dir, &[]).unwrap();
            let users = std::fs::read_to_string(dir.join("Shared/local-users.yaml")).unwrap();
            assert!(users.contains(snapshot::SECRET_PLACEHOLDER) && !users.contains("hash"));

            let (importer, t) = tenant(&every(), &Vec::new());
            t.respond(201, &tag(9, "t", "Shared").to_string());
            let (result, out) = run_named(&dir, &[], Mode::Apply(Consent::Yes), importer);
            result.unwrap();
            assert!(out.contains("create Shared/tags/t\n"), "{out}");
            assert!(
                out.contains("? Shared/local-users/u: it holds a secret"),
                "{out}"
            );
            assert!(
                out.contains("? Shared/certificates/c: scmuggler never writes certificates"),
                "{out}"
            );
            assert!(out.contains("applied all 1 operation(s)"), "{out}");
            let sent = writes(&t);
            assert_eq!(sent.len(), 1, "{sent:?}");
            assert!(sent[0].1.ends_with("/config/objects/v1/tags"), "{sent:?}");
            for request in t.requests() {
                let body = String::from_utf8_lossy(&request.body).into_owned();
                assert!(
                    !body.contains(snapshot::SECRET_PLACEHOLDER),
                    "{}",
                    request.url
                );
                assert!(
                    request.method == Method::Get || !request.url.contains("/certificates"),
                    "{}",
                    request.url
                );
                assert!(
                    request.method == Method::Get || !request.url.contains("/local-users"),
                    "{}",
                    request.url
                );
            }
            assert!(!out.contains("hash"), "{out}");
        }

        /// An update is a PUT of the whole object. A snapshot object
        /// without the secret the tenant holds would remove it.
        #[test]
        fn an_update_that_would_remove_a_secret_of_the_tenant_is_not_planned() {
            let f = "Shared";
            let hidden = snapshot::SECRET_PLACEHOLDER;
            let in_tenant = json!({"id": (id(1)), "name": "ldap", "folder": f,
                                   "base": "dc=old", "bind_password": "-AQ==stored"});
            let by_hand = json!({"name": "ldap", "folder": f, "base": "dc=new"});
            let plan = planned(
                &live(
                    &[f],
                    vec![(f, "ldap-server-profiles", vec![in_tenant.clone()])],
                ),
                &snap(&[f], vec![(f, "ldap-server-profiles", vec![by_hand])]),
            );
            assert!(plan.ops.is_empty(), "{:?}", plan.ops);
            let text = render(&plan);
            assert!(
                text.contains(
                    "? Shared/ldap-server-profiles/ldap: the tenant's object holds a secret and \
                     the snapshot's does not, so an update would remove it; not planned"
                ),
                "{text}"
            );
            assert!(!text.contains("stored"), "{text}");

            // A `null` or a text typed into the snapshot at the secret path
            // is no secret scmuggler sends, for a create and for an update.
            for typed in [json!(null), json!("typed by hand"), json!(hidden)] {
                let wanted = json!({"name": "ldap", "folder": f, "base": "dc=new",
                                    "bind_password": (typed.clone())});
                let files: Files = vec![(f, "ldap-server-profiles", vec![wanted])];
                for tenant in [
                    Vec::new(),
                    vec![(f, "ldap-server-profiles", vec![in_tenant.clone()])],
                ] {
                    let plan = planned(&live(&[f], tenant), &snap(&[f], files.clone()));
                    assert!(plan.ops.is_empty(), "{typed:?}: {:?}", plan.ops);
                    let text = render(&plan);
                    assert!(
                        text.contains("? Shared/ldap-server-profiles/ldap: "),
                        "{text}"
                    );
                    assert!(!text.contains("typed by hand"), "{text}");
                }
            }
        }

        /// Only a value at a secret path makes an object unwritable. The
        /// placeholder text in an ordinary field is content.
        #[test]
        fn the_placeholder_text_in_an_ordinary_field_does_not_stop_a_write() {
            let f = "Shared";
            let host = json!({"name": "h", "folder": f, "fqdn": "h.example.com",
                              "description": (snapshot::SECRET_PLACEHOLDER)});
            let plan = planned(
                &live(&[f], Vec::new()),
                &snap(&[f], vec![(f, "addresses", vec![host])]),
            );
            assert_eq!(op_lines(&plan), ["create Shared/addresses/h"]);
            assert!(plan.notes.is_empty(), "{:?}", plan.notes);
        }

        /// `applications` is read only on request, so neither side holds
        /// it. That must not silence the note about a name the tenant will
        /// not have in the collections that are held.
        #[test]
        fn a_missing_application_group_is_noted_although_applications_are_not_read() {
            let f = "Shared";
            let rule = with(rule(1, "r", f), json!({"application": ["grp", "ssl"]}));
            let from_snippet =
                json!({"name": "grp", "folder": f, "snippet": "x", "members": ["ssl"]});
            let files: Files = vec![
                (f, "security-rules", vec![rule]),
                (f, "application-groups", vec![from_snippet]),
            ];
            let plan = planned(&live(&[f], Vec::new()), &snap(&[f], files));
            let text = render(&plan);
            assert!(
                text.contains(
                    "? Shared/security-rules/r: its `application` names `grp`, which the tenant \
                     will not have after this plan"
                ),
                "{text}"
            );
            assert!(!text.contains("names `ssl`"), "{text}");
        }

        /// Some collections know the folder `Shared` only as `Prisma
        /// Access`: a create with `folder: Shared` is refused and one with
        /// `folder: Prisma Access` is accepted, and the listing then returns
        /// that name (seen live). The snapshot holds `Shared`, the plan
        /// prints and sends the listed name, and nothing shows as changed
        /// because of the two names.
        #[test]
        fn a_write_to_a_collection_that_knows_the_folder_by_its_listed_name_sends_that_name() {
            let base = Scratch::new("import-listed-name");
            let as_listed = |n: u32, name: &str, extra: Value| {
                with(
                    json!({"id": (id(n)), "name": name, "folder": "Prisma Access"}),
                    extra,
                )
            };
            let items: Files = vec![
                (
                    "Shared",
                    "zones",
                    vec![as_listed(
                        1,
                        "z",
                        json!({"enable_user_identification": true}),
                    )],
                ),
                ("Shared", "tags", vec![tag(2, "t", "Shared")]),
            ];
            let dir = base.join("snap");
            let (mut exporter, _) = tenant_as("Prisma Access", &every(), &items);
            export::export(&mut exporter, "tsg-src", &dir, &[]).unwrap();
            let zones = std::fs::read_to_string(dir.join("Shared/zones.yaml")).unwrap();
            assert_eq!(
                zones, "- enable_user_identification: true\n  folder: Shared\n  name: z\n",
                "the snapshot uses the config name"
            );

            // The same tenant: no difference, although it lists `Prisma Access`.
            let (same, _) = tenant_as("Prisma Access", &every(), &items);
            let (result, out) = run_named(&dir, &[], Mode::DryRun, same);
            result.unwrap();
            assert!(
                out.ends_with("nothing to do: the tenant matches the snapshot\n"),
                "{out}"
            );

            // An empty tenant: the zone is created with the listed name.
            let (importer, t) = tenant_as("Prisma Access", &every(), &Vec::new());
            t.respond(201, &tag(8, "t", "Shared").to_string())
                .respond(201, &as_listed(9, "z", json!({})).to_string());
            let (result, out) = run_named(&dir, &[], Mode::Apply(Consent::Yes), importer);
            result.unwrap();
            assert!(
                out.contains(
                    "create Shared/zones/z\n  +enable_user_identification: true\n  \
                     +folder: Prisma Access\n  +name: z\n"
                ),
                "{out}"
            );
            assert!(
                out.contains("create Shared/tags/t\n  +color: Red\n  +folder: Shared\n"),
                "{out}"
            );
            let bodies: Vec<String> = t.requests()[1..]
                .iter()
                .filter(|r| r.method == Method::Post)
                .map(|r| String::from_utf8(r.body.clone()).unwrap())
                .collect();
            assert_eq!(
                bodies,
                [
                    r#"{"color":"Red","folder":"Shared","name":"t"}"#,
                    r#"{"enable_user_identification":true,"folder":"Prisma Access","name":"z"}"#,
                ]
            );

            // A changed zone: one PUT with the listed name, and the printed
            // diff does not show the folder as changed.
            let changed: Files = vec![
                (
                    "Shared",
                    "zones",
                    vec![as_listed(
                        1,
                        "z",
                        json!({"enable_user_identification": false}),
                    )],
                ),
                ("Shared", "tags", vec![tag(2, "t", "Shared")]),
            ];
            let (importer, t) = tenant_as("Prisma Access", &every(), &changed);
            t.respond(200, &as_listed(1, "z", json!({})).to_string());
            let (result, out) = run_named(&dir, &[], Mode::Apply(Consent::Yes), importer);
            result.unwrap();
            assert!(out.contains("update Shared/zones/z\n"), "{out}");
            assert!(
                !out.contains("-  folder") && !out.contains("+  folder"),
                "{out}"
            );
            assert!(out.contains("   folder: Prisma Access\n"), "{out}");
            let put = t
                .requests()
                .into_iter()
                .find(|r| r.method == Method::Put)
                .unwrap();
            assert_eq!(
                String::from_utf8(put.body).unwrap(),
                r#"{"enable_user_identification":true,"folder":"Prisma Access","name":"z"}"#
            );
            assert!(
                put.url
                    .ends_with(&format!("/config/network/v1/zones/{}", id(1))),
                "{}",
                put.url
            );

            // In a folder without a listed name nothing changes.
            let f = "Leaf";
            let plan = planned(
                &super::live(&[f], Vec::new()),
                &snap(
                    &[f],
                    vec![(f, "zones", vec![json!({"name": "z", "folder": f})])],
                ),
            );
            match &plan.ops[0] {
                Op::Create { body, .. } => assert_eq!(body["folder"], "Leaf"),
                other => panic!("{other:?}"),
            }
        }
    }

    mod tenant_scope {
        use super::*;

        const T1: &str = "aaaaaaaa-0000-4000-8000-000000000001";
        const P1: &str = "bbbbbbbb-0000-4000-8000-000000000001";
        const P2: &str = "bbbbbbbb-0000-4000-8000-000000000002";
        const NEW_T: &str = "cccccccc-0000-4000-8000-000000000001";
        const NEW_P: &str = "dddddddd-0000-4000-8000-000000000001";

        fn raw_topic(name: &str, id: &str, revision: u64, description: &str) -> Value {
            json!({"topic_name": name, "topic_id": id, "revision": revision,
                   "description": description, "examples": ["e"],
                   "tsg_id": "1", "csp_id": "2", "last_modified_ts": "2026-01-01T00:00:00Z"})
        }

        /// A profile revision as the API lists it; `topics` are the names
        /// its topic guardrail holds, each with the id `T1`.
        fn raw_profile(
            name: &str,
            id: &str,
            revision: u64,
            latency: u64,
            topics: &[&str],
        ) -> Value {
            let refs: Vec<Value> = topics
                .iter()
                .map(|t| json!({"topic_name": (*t), "topic_id": T1, "revision": 1, "severity": "medium"}))
                .collect();
            json!({"profile_name": name, "profile_id": id, "revision": revision, "active": true,
            "tsg_id": "1", "csp_id": "2", "created_by": "a@example.com",
            "updated_by": "a@example.com", "last_modified_ts": "2026-01-01T00:00:00Z",
            "policy": {"dlp-data-profiles": [], "ai-security-profiles": [{
                "model-type": "default",
                "model-configuration": {
                    "latency": {"max-inline-latency": latency},
                    "model-protection": [{"name": "topic-guardrails", "action": "block",
                        "topic-list": [{"action": "block", "topic": refs}]}]
                }}]}})
        }

        fn page(key: &str, items: &[Value]) -> String {
            let total = items.len();
            let mut body = json!({"next_offset": 0,
                   "pagination": {"limit": 100, "skip": 0, "total_items": total}});
            let fields = body.as_object_mut().expect("an object");
            fields.insert(key.to_string(), Value::Array(items.to_vec()));
            body.to_string()
        }

        /// A fake tenant with an empty folder `Shared` and the given
        /// tenant-level listings.
        fn lab(topics: &[Value], profiles: &[Value]) -> (ScmClient, FakeTransport) {
            let (client, t) = client(&FOLDERS[1..], &Vec::new());
            t.respond_tenant(200, &page("custom_topics", topics))
                .respond_tenant(200, &page("ai_profiles", profiles));
            (client, t)
        }

        /// A snapshot of a tenant with the given tenant-level listings.
        fn exported(base: &Scratch, topics: &[Value], profiles: &[Value]) -> std::path::PathBuf {
            let dir = base.join("snap");
            let (mut exporter, _) = lab(topics, profiles);
            export::export(&mut exporter, "tsg-src", &dir, &[]).unwrap();
            dir
        }

        /// A snapshot from item 16 holds seven collections and the
        /// tenant-level files. Its topic is still planned: reading fewer
        /// collections does not switch the tenant level off.
        #[test]
        fn a_topic_of_a_snapshot_with_few_collections_is_planned() {
            let base = Scratch::new("import-tenant-item16");
            let dir = exported(&base, &[raw_topic("t", T1, 1, "d")], &[]);
            let mut manifest = snapshot::read_manifest(&dir).unwrap();
            manifest.collections = snapshot::FIRST_COLLECTIONS
                .iter()
                .map(|c| c.to_string())
                .collect();
            snapshot::write_manifest(&dir, &manifest).unwrap();
            let (importer, t) = lab(&[], &[]);
            let (result, out, _) = run_with(&dir, &[], false, Some(importer));
            result.unwrap();
            assert!(out.contains("create tenant airs/topics/t\n"), "{out}");
            assert!(
                out.ends_with("plan: 1 to create, 0 to update, 0 to move, 0 to delete\n"),
                "{out}"
            );
            assert_eq!(t.tenant_requests().len(), 2);
        }

        fn sent(t: &FakeTransport) -> Vec<(Method, String, Value)> {
            t.tenant_requests()
                .iter()
                .filter(|r| r.method != Method::Get)
                .map(|r| {
                    let path = r
                        .url
                        .strip_prefix("https://api.sase.paloaltonetworks.com")
                        .expect("a tenant API request")
                        .to_string();
                    let body = match r.body.is_empty() {
                        true => Value::Null,
                        false => crate::json::parse_bytes(&r.body).unwrap(),
                    };
                    (r.method, path, body)
                })
                .collect()
        }

        fn topic_refs(body: &Value) -> String {
            body["policy"]["ai-security-profiles"][0]["model-configuration"]["model-protection"][0]
                ["topic-list"][0]["topic"]
                .to_string()
        }

        #[test]
        fn a_snapshot_imported_into_the_tenant_it_came_from_has_nothing_to_do() {
            let topics = [raw_topic("t", T1, 1, "d")];
            let profiles = [
                raw_profile("p", P1, 1, 5, &[]),
                raw_profile("p", P2, 2, 6, &["t"]),
            ];
            let base = Scratch::new("import-tenant-same");
            let snap = exported(&base, &topics, &profiles);
            let (importer, t) = lab(&topics, &profiles);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();
            assert!(
                out.ends_with("nothing to do: the tenant matches the snapshot\n"),
                "{out}"
            );
            assert!(sent(&t).is_empty());
        }

        #[test]
        fn a_new_topic_and_a_profile_that_names_it_are_created_in_that_order() {
            let base = Scratch::new("import-tenant-create");
            let snap = exported(
                &base,
                &[raw_topic("t", T1, 4, "d")],
                &[raw_profile("p", P1, 1, 5, &["t"])],
            );
            let (importer, t) = lab(&[], &[]);
            t.respond_tenant(200, &raw_topic("t", NEW_T, 1, "d").to_string())
                .respond_tenant(200, &raw_profile("p", NEW_P, 1, 5, &["t"]).to_string());
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();

            let plan_end = out.find("plan: 2 to create, 0 to update, 0 to move, 0 to delete\n");
            let first_send = out.find("sending create tenant airs/topics/t (1 of 2)\n");
            assert!(plan_end.unwrap() < first_send.unwrap(), "{out}");
            assert!(
                out.starts_with(&format!(
                    "import {} (tsg tsg-src) into tenant:lab (tsg tsg-lab)\n\
                     create tenant airs/topics/t\n  +description: d\n  +examples:\n  +  - e\n  \
                     +topic_name: t\ncreate tenant airs/profiles/p\n  +active: true\n",
                    snap.display()
                )),
                "{out}"
            );
            assert!(!out[..plan_end.unwrap()].contains("topic_id"), "{out}");
            assert!(
                out.contains("applied create tenant airs/profiles/p\n"),
                "{out}"
            );
            assert!(
                out.ends_with(
                    "applied all 2 operation(s). Nothing was pushed: scmuggler never pushes \
                     config, so review and push the changes in SCM. The changes to tenant airs \
                     need no push and are already in effect.\n"
                ),
                "{out}"
            );

            let requests = sent(&t);
            assert_eq!(requests.len(), 2);
            assert_eq!(requests[0].0, Method::Post);
            assert_eq!(requests[0].1, "/aisec/v1/mgmt/topic");
            assert_eq!(
                requests[0].2,
                json!({"description": "d", "examples": ["e"], "topic_name": "t"})
            );
            assert_eq!(requests[1].0, Method::Post);
            assert_eq!(requests[1].1, "/aisec/v1/mgmt/profile");
            assert_eq!(
                topic_refs(&requests[1].2),
                format!(
                    r#"[{{"revision":1,"severity":"medium","topic_id":"{NEW_T}","topic_name":"t"}}]"#
                )
            );
            assert!(requests[1].2.get("profile_id").is_none());
            assert_eq!(requests[1].2["profile_name"], "p");
            // Until the plan was printed only list requests were sent.
            let all = t.all_requests();
            let first_write = all
                .iter()
                .position(|r| r.method != Method::Get && !r.url.contains("oauth2"));
            assert_eq!(first_write, Some(all.len() - 2));
            assert!(t
                .tenant_requests()
                .iter()
                .all(|r| r.method == Method::Get || !r.retry_safe));
        }

        #[test]
        fn a_dry_run_sends_no_write() {
            let base = Scratch::new("import-tenant-dry");
            let snap = exported(&base, &[raw_topic("t", T1, 4, "d")], &[]);
            let (importer, t) = lab(&[], &[]);
            let (result, out, _) = run_with(&snap, &[], false, Some(importer));
            result.unwrap();
            assert!(out.contains("create tenant airs/topics/t\n"), "{out}");
            assert!(sent(&t).is_empty());
        }

        #[test]
        fn a_changed_topic_and_profile_are_updated_by_the_id_of_the_current_revision() {
            let base = Scratch::new("import-tenant-update");
            let snap = exported(
                &base,
                &[raw_topic("t", T1, 9, "new text")],
                &[raw_profile("p", P1, 1, 7, &["t"])],
            );
            let (importer, t) = lab(
                &[raw_topic("t", T1, 3, "old text")],
                &[
                    raw_profile("p", P1, 1, 5, &[]),
                    raw_profile("p", P2, 2, 6, &["t"]),
                ],
            );
            t.respond_tenant(200, &raw_topic("t", T1, 4, "new text").to_string())
                .respond_tenant(200, &raw_profile("p", NEW_P, 3, 7, &["t"]).to_string());
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();
            assert!(
                out.contains(
                    "update tenant airs/topics/t\n  @@ -1,3 +1,3 @@\n  -description: old text\n  \
                     +description: new text\n   examples:\n     - e\n"
                ),
                "{out}"
            );
            assert!(out.contains("update tenant airs/profiles/p\n"), "{out}");
            assert!(out.contains("plan: 0 to create, 2 to update, 0 to move, 0 to delete\n"));

            let requests = sent(&t);
            assert_eq!(requests.len(), 2);
            assert_eq!(requests[0].0, Method::Put);
            assert_eq!(requests[0].1, format!("/aisec/v1/mgmt/topic/uuid/{T1}"));
            assert_eq!(requests[1].0, Method::Put);
            assert_eq!(requests[1].1, format!("/aisec/v1/mgmt/profile/uuid/{P2}"));
            // The reference carries the revision the topic update answered with.
            assert_eq!(
                topic_refs(&requests[1].2),
                format!(
                    r#"[{{"revision":4,"severity":"medium","topic_id":"{T1}","topic_name":"t"}}]"#
                )
            );
        }

        #[test]
        fn a_profile_is_deleted_revision_by_revision_before_the_topic_it_names() {
            let base = Scratch::new("import-tenant-delete");
            let snap = exported(&base, &[], &[]);
            let (importer, t) = lab(
                &[raw_topic("t", T1, 3, "d")],
                &[
                    raw_profile("p", P2, 2, 6, &["t"]),
                    raw_profile("p", P1, 1, 5, &[]),
                ],
            );
            for _ in 0..3 {
                t.respond_tenant(200, "\"successfully deleted\"");
            }
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();
            assert!(
                out.contains(
                    "delete tenant airs/profiles/p (revision 1)\ndelete tenant airs/profiles/p \
                     (revision 2)\ndelete tenant airs/topics/t\nnote: the operations on tenant airs \
                     are not candidate config; each one is in effect as soon as it is \
                     applied\nplan: 0 to create, 0 to update, 0 to move, 3 to delete\n"
                ),
                "{out}"
            );
            let requests = sent(&t);
            let paths: Vec<&str> = requests.iter().map(|r| r.1.as_str()).collect();
            assert_eq!(
                paths,
                [
                    format!("/aisec/v1/mgmt/profile/{P1}"),
                    format!("/aisec/v1/mgmt/profile/{P2}"),
                    format!("/aisec/v1/mgmt/topic/{T1}"),
                ]
            );
            assert!(requests
                .iter()
                .all(|r| r.0 == Method::Delete && r.2 == Value::Null));
        }

        #[test]
        fn a_topic_that_a_kept_profile_names_cannot_be_deleted() {
            let base = Scratch::new("import-tenant-dangling");
            let snap = exported(&base, &[], &[raw_profile("p", P1, 1, 5, &[])]);
            // The snapshot keeps the profile with its reference to `t` and
            // holds neither topic, so the plan would delete `t` and `u`.
            let kept = raw_profile("p", P1, 1, 5, &["t"]);
            let (importer, t) = lab(
                &[raw_topic("t", T1, 3, "d"), raw_topic("u", NEW_T, 1, "d")],
                &[kept],
            );
            let snap_profiles = snap.join("tenant/airs/profiles.yaml");
            let text = std::fs::read_to_string(&snap_profiles).unwrap();
            let with_ref = text.replace(
                "                  topic: []\n",
                "                  topic:\n                    - severity: medium\n                      topic_name: t\n",
            );
            assert_ne!(text, with_ref);
            std::fs::write(&snap_profiles, with_ref).unwrap();
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            let e = result.unwrap_err().to_string();
            assert!(
                e.contains(
                    "cannot delete tenant airs/topics/t: still named by tenant airs/profiles/p, \
                     which the plan leaves in place"
                ),
                "{e}"
            );
            assert!(!e.contains("airs/topics/u"), "{e}");
            assert_eq!(out, "");
            assert!(sent(&t).is_empty());
        }

        #[test]
        fn a_topic_only_an_older_revision_names_is_not_deleted_and_the_plan_says_so() {
            let base = Scratch::new("import-tenant-old-revision");
            let snap = exported(&base, &[], &[raw_profile("p", P2, 2, 6, &[])]);
            let (importer, t) = lab(
                &[raw_topic("t", T1, 3, "d")],
                &[
                    raw_profile("p", P1, 1, 6, &["t"]),
                    raw_profile("p", P2, 2, 6, &[]),
                ],
            );
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();
            assert!(
                out.contains(
                    "? tenant airs/topics/t: still named by revision 1 of tenant airs/profiles/p; \
                     the API keeps every revision of an object and refuses this delete while one \
                     of them names it, so it is not planned\nnothing to do in what was planned; 1 \
                     marked `?` not planned\n"
                ),
                "{out}"
            );
            assert!(sent(&t).is_empty());
        }

        #[test]
        fn a_profile_that_names_a_topic_the_tenant_will_not_have_is_not_written() {
            let base = Scratch::new("import-tenant-unresolved");
            let snap = exported(
                &base,
                &[raw_topic("t", T1, 1, "d")],
                &[raw_profile("p", P1, 1, 5, &["t"])],
            );
            std::fs::write(snap.join("tenant/airs/topics.yaml"), "[]\n").unwrap();
            let (importer, t) = lab(&[], &[]);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();
            assert!(
                out.contains(
                    "? tenant airs/profiles/p: names `t` of tenant airs/topics, which the tenant \
                     will not have with a usable id after this plan, and the API drops a \
                     reference it cannot resolve; the create is not planned\n"
                ),
                "{out}"
            );
            assert!(sent(&t).is_empty());
        }

        #[test]
        fn a_snapshot_without_tenant_data_never_deletes_the_tenant_config() {
            let base = Scratch::new("import-tenant-older");
            let snap = exported(&base, &[], &[]);
            let manifest = snap.join("manifest.yaml");
            let text = std::fs::read_to_string(&manifest).unwrap();
            let (at, end) = (
                text.find("tenant:\n").unwrap(),
                text.find("tool_version:").unwrap(),
            );
            std::fs::write(&manifest, format!("{}{}", &text[..at], &text[end..])).unwrap();
            std::fs::remove_dir_all(snap.join("tenant")).unwrap();

            let (importer, t) = lab(
                &[raw_topic("t", T1, 3, "d")],
                &[raw_profile("p", P1, 1, 5, &["t"])],
            );
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();
            assert!(
                out.contains(&format!(
                    "? tenant airs: not exported to {0} (written before tenant-level config was \
                     exported, or limited with --folder), not compared\n? tenant setup: not \
                     exported to {0} (written before tenant-level config was exported, or limited \
                     with --folder), not compared\nnothing to do in what was planned; 2 marked \
                     `?` not planned\n",
                    snap.display()
                )),
                "{out}"
            );
            assert!(sent(&t).is_empty());
        }

        #[test]
        fn a_tenant_that_does_not_serve_the_api_gets_no_tenant_operation() {
            let base = Scratch::new("import-tenant-unavailable");
            let snap = exported(
                &base,
                &[raw_topic("t", T1, 1, "d")],
                &[raw_profile("p", P1, 1, 5, &["t"])],
            );
            let (importer, t) = client(&FOLDERS[1..], &Vec::new());
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();
            assert!(
                out.contains(
                    "? tenant airs/topics: not available in tenant:lab (the API did not list it), \
                     not compared\n? tenant airs/profiles: not available in tenant:lab (the API \
                     did not list it), not compared\nnothing to do in what was planned; 2 marked \
                     `?` not planned\n"
                ),
                "{out}"
            );
            assert!(sent(&t).is_empty());
        }

        #[test]
        fn the_first_failure_stops_the_run_and_the_report_names_what_was_not_sent() {
            let base = Scratch::new("import-tenant-stop");
            let snap = exported(
                &base,
                &[raw_topic("t", T1, 4, "d"), raw_topic("u", NEW_P, 4, "d")],
                &[raw_profile("p", P1, 1, 5, &["t"])],
            );
            let (importer, t) = lab(&[], &[]);
            t.respond_tenant(200, &raw_topic("t", NEW_T, 1, "d").to_string())
                .respond_tenant(409, "\"Custom topic already exists with name u\"");
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            let e = result.unwrap_err().to_string();
            assert_eq!(
                e,
                "the import stopped at operation 2 of 3: 1 applied, 1 failed and was not applied, \
                 1 not sent"
            );
            assert!(
                out.contains(
                    "FAILED create tenant airs/topics/u: POST /aisec/v1/mgmt/topic: HTTP 409: \
                     \"Custom topic already exists with name u\"\napplied 1 of 3 operation(s); 1 \
                     failed and was not applied; 1 not sent\nnot sent: create tenant \
                     airs/profiles/p\n"
                ),
                "{out}"
            );
            assert_eq!(sent(&t).len(), 2);
        }

        #[test]
        fn a_create_answer_without_an_id_stops_the_write_that_needs_it_before_it_is_sent() {
            let base = Scratch::new("import-tenant-no-id");
            let snap = exported(
                &base,
                &[raw_topic("t", T1, 4, "d")],
                &[raw_profile("p", P1, 1, 5, &["t"])],
            );
            let (importer, t) = lab(&[], &[]);
            t.respond_tenant(200, r#"{"topic_name": "t"}"#);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_err());
            assert!(
                out.contains(
                    "FAILED create tenant airs/profiles/p: request not sent: a reference under"
                ),
                "{out}"
            );
            assert_eq!(sent(&t).len(), 1);
        }

        #[test]
        fn an_unknown_outcome_of_a_tenant_write_is_reported_as_unknown() {
            let base = Scratch::new("import-tenant-unknown");
            let snap = exported(&base, &[raw_topic("t", T1, 4, "d")], &[]);
            let (importer, t) = lab(&[], &[]);
            t.respond_tenant(503, "\"busy\"");
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_err());
            assert!(
                out.contains("UNKNOWN create tenant airs/topics/t: "),
                "{out}"
            );
            assert_eq!(sent(&t).len(), 1, "a write is never repeated");
        }

        #[test]
        fn names_from_tenant_config_are_escaped_in_the_plan() {
            let base = Scratch::new("import-tenant-escape");
            let snap = exported(&base, &[raw_topic("x\u{1b}[2K", T1, 4, "d\u{202e}")], &[]);
            let (importer, _) = lab(&[], &[]);
            let (result, out, _) = run_with(&snap, &[], false, Some(importer));
            result.unwrap();
            assert!(
                out.contains("create tenant airs/topics/x\\u{1b}[2K\n"),
                "{out:?}"
            );
            assert!(
                !out.contains('\u{1b}') && !out.contains('\u{202e}'),
                "{out:?}"
            );
        }

        #[test]
        fn a_tenant_object_without_a_usable_id_cannot_be_updated_or_deleted() {
            let base = Scratch::new("import-tenant-bad-id");
            let snap = exported(&base, &[raw_topic("t", T1, 4, "new")], &[]);
            let (importer, t) = lab(
                &[
                    raw_topic("t", "not-a-uuid/../x", 1, "old"),
                    raw_topic("gone", "also bad", 1, "d"),
                ],
                &[],
            );
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            let e = result.unwrap_err().to_string();
            assert!(
                e.contains(
                    "cannot update tenant airs/topics/t: the tenant listed no usable id for it"
                ),
                "{e}"
            );
            assert!(
                e.contains(
                    "cannot delete tenant airs/topics/gone: the tenant listed no usable id for it"
                ),
                "{e}"
            );
            assert_eq!(out, "");
            assert!(sent(&t).is_empty());
        }

        #[test]
        fn tenant_writes_come_before_folder_writes_and_tenant_deletes_after_folder_deletes() {
            let base = Scratch::new("import-tenant-order");
            let dir = base.join("snap");
            let source: Files = vec![("Shared", "tags", vec![tag(1, "new-tag", "Shared")])];
            let (mut exporter, t) = client(&FOLDERS[1..], &source);
            t.respond_tenant(
                200,
                &page("custom_topics", &[raw_topic("new-topic", T1, 1, "d")]),
            )
            .respond_tenant(200, &page("ai_profiles", &[]));
            export::export(&mut exporter, "tsg-src", &dir, &[]).unwrap();

            let target: Files = vec![("Shared", "tags", vec![tag(2, "old-tag", "Shared")])];
            let (importer, t) = client(&FOLDERS[1..], &target);
            t.respond_tenant(
                200,
                &page("custom_topics", &[raw_topic("old-topic", P1, 1, "d")]),
            )
            .respond_tenant(200, &page("ai_profiles", &[]));
            let (result, out, _) = run_with(&dir, &[], false, Some(importer));
            result.unwrap();
            let ops: Vec<&str> = out
                .lines()
                .filter(|l| l.starts_with("create ") || l.starts_with("delete "))
                .collect();
            assert_eq!(
                ops,
                [
                    "create tenant airs/topics/new-topic",
                    "create Shared/tags/new-tag",
                    "delete Shared/tags/old-tag",
                    "delete tenant airs/topics/old-topic",
                ]
            );
        }

        fn tenant_op(collection: &'static str, name: &str, revision: Option<u64>) -> Target {
            Target {
                collection,
                folder: String::new(),
                name: name.to_string(),
                tenant: Some(TenantAt {
                    api: "airs",
                    revision,
                    within: None,
                }),
            }
        }

        fn create_topic(name: &str) -> Op {
            Op::Create {
                at: tenant_op("topics", name, None),
                body: json!({"topic_name": name}),
            }
        }

        fn delete_topic(name: &str) -> Op {
            Op::Delete {
                at: tenant_op("topics", name, None),
                id: T1.to_string(),
            }
        }

        fn create_tag(name: &str) -> Op {
            Op::Create {
                at: at("tags", name),
                body: json!({"name": name}),
            }
        }

        fn delete_tag(name: &str) -> Op {
            Op::Delete {
                at: at("tags", name),
                id: T1.to_string(),
            }
        }

        fn stopped(applied: usize, index: usize, outcome: WriteOutcome) -> Applied {
            Applied {
                applied,
                failure: Some(Failure {
                    index,
                    outcome,
                    message: "why".to_string(),
                }),
            }
        }

        const PUSH: &str = "Nothing was pushed: scmuggler never pushes config, so review and \
                            push the changes in SCM.";

        #[test]
        fn a_tenant_write_that_was_refused_first_leaves_nothing_to_push_or_check() {
            let plan = plan_of(vec![create_topic("t"), create_tag("x")]);
            assert_eq!(
                report(&plan, &stopped(0, 0, WriteOutcome::NotApplied)),
                "FAILED create tenant airs/topics/t: why\napplied 0 of 2 operation(s); 1 failed \
                 and was not applied; 1 not sent\nnot sent: create Shared/tags/x\n"
            );
        }

        #[test]
        fn a_tenant_write_with_an_unknown_outcome_may_already_be_in_effect() {
            let plan = plan_of(vec![create_topic("t"), create_tag("x")]);
            assert_eq!(
                report(&plan, &stopped(0, 0, WriteOutcome::Unknown)),
                format!(
                    "UNKNOWN create tenant airs/topics/t: why\napplied 0 of 2 operation(s); the \
                     outcome of 1 is unknown; 1 not sent\nnot sent: create Shared/tags/x\n{PUSH} \
                     The change to tenant airs whose outcome is unknown needs no push and may \
                     already be in effect.\n"
                )
            );
        }

        #[test]
        fn an_applied_tenant_write_is_named_as_in_effect_when_a_folder_write_fails_after_it() {
            let plan = plan_of(vec![create_topic("t"), create_tag("x"), delete_topic("u")]);
            assert_eq!(
                report(&plan, &stopped(1, 1, WriteOutcome::NotApplied)),
                format!(
                    "FAILED create Shared/tags/x: why\napplied 1 of 3 operation(s); 1 failed and \
                     was not applied; 1 not sent\nnot sent: delete tenant airs/topics/u\n{PUSH} \
                     The changes to tenant airs need no push and are already in effect.\n"
                )
            );
        }

        #[test]
        fn a_tenant_operation_that_failed_or_was_never_sent_is_not_named_as_in_effect() {
            let plan = plan_of(vec![create_tag("x"), delete_tag("y"), delete_topic("u")]);
            // The folder delete fails; the tenant delete was never sent.
            assert_eq!(
                report(&plan, &stopped(1, 1, WriteOutcome::NotApplied)),
                format!(
                    "FAILED delete Shared/tags/y: why\napplied 1 of 3 operation(s); 1 failed and \
                     was not applied; 1 not sent\nnot sent: delete tenant airs/topics/u\n{PUSH}\n"
                )
            );
            // The tenant delete is refused; nothing of that API changed.
            assert_eq!(
                report(&plan, &stopped(2, 2, WriteOutcome::NotApplied)),
                format!(
                    "FAILED delete tenant airs/topics/u: why\napplied 2 of 3 operation(s); 1 \
                     failed and was not applied; 0 not sent\n{PUSH}\n"
                )
            );
            // An applied tenant write and a later tenant write of unknown outcome.
            let plan = plan_of(vec![create_topic("t"), create_topic("v")]);
            assert_eq!(
                report(&plan, &stopped(1, 1, WriteOutcome::Unknown)),
                format!(
                    "UNKNOWN create tenant airs/topics/v: why\napplied 1 of 2 operation(s); the \
                     outcome of 1 is unknown; 0 not sent\n{PUSH} The changes to tenant airs need \
                     no push and are already in effect. The change to tenant airs whose outcome \
                     is unknown needs no push and may already be in effect.\n"
                )
            );
        }

        #[test]
        fn an_update_answer_without_an_id_keeps_the_id_the_tenant_listed() {
            let base = Scratch::new("import-tenant-keep-id");
            let snap = exported(
                &base,
                &[raw_topic("t", T1, 9, "new text")],
                &[raw_profile("p", P1, 1, 7, &["t"])],
            );
            let (importer, t) = lab(
                &[raw_topic("t", T1, 3, "old text")],
                &[raw_profile("p", P1, 1, 5, &["t"])],
            );
            t.respond_tenant(200, r#"{"topic_name": "t"}"#)
                .respond_tenant(200, &raw_profile("p", NEW_P, 2, 7, &["t"]).to_string());
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap_or_else(|e| panic!("{e}\n{out}"));
            let requests = sent(&t);
            assert_eq!(requests.len(), 2);
            assert_eq!(
                topic_refs(&requests[1].2),
                format!(
                    r#"[{{"revision":3,"severity":"medium","topic_id":"{T1}","topic_name":"t"}}]"#
                )
            );
        }

        #[test]
        fn the_question_says_that_tenant_level_changes_take_effect_at_once() {
            let base = Scratch::new("import-tenant-prompt");
            let snap = exported(&base, &[raw_topic("t", T1, 4, "d")], &[]);
            let (importer, t) = lab(&[], &[]);
            let mut input = answer("n\n");
            let (result, _, notices) = apply_with(&snap, Consent::Ask(&mut input), importer, &t);
            assert!(result.is_err());
            assert!(
                notices.ends_with(
                    "Apply these 1 operation(s) to tenant:lab (tsg tsg-lab)? The operations on \
                     tenant airs take effect as soon as they are applied. [y/N] "
                ),
                "{notices}"
            );
            assert!(sent(&t).is_empty());
        }

        #[test]
        fn the_plan_is_complete_on_the_output_before_the_first_tenant_write() {
            let base = Scratch::new("import-tenant-watched");
            let snap = exported(&base, &[raw_topic("t", T1, 4, "d")], &[]);
            let (importer, t) = lab(&[], &[]);
            t.respond_tenant(200, &raw_topic("t", NEW_T, 1, "d").to_string());
            let (result, out, _) = apply_with(&snap, Consent::Yes, importer, &t);
            result.unwrap();
            let text = out.text();
            let plan_end = text.find("plan: 1 to create").unwrap();
            let line_end = plan_end + text[plan_end..].find('\n').unwrap() + 1;
            assert_eq!(out.writes_sent_by(line_end), 0);
            let sending = text
                .find("sending create tenant airs/topics/t (1 of 1)\n")
                .unwrap();
            assert_eq!(out.writes_sent_by(sending + 10), 0);
            assert_eq!(out.writes_sent_by(text.len()), 1);
            assert_eq!(writes_sent(&t), 1);
        }

        #[test]
        fn a_profile_write_carries_the_id_and_revision_of_a_topic_the_plan_does_not_touch() {
            let topics = [raw_topic("t", T1, 3, "d")];
            let base = Scratch::new("import-tenant-untouched-topic");
            let snap = exported(&base, &topics, &[raw_profile("p", P1, 1, 5, &["t"])]);
            let (importer, t) = lab(&topics, &[]);
            t.respond_tenant(200, &raw_profile("p", NEW_P, 1, 5, &["t"]).to_string());
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap_or_else(|e| panic!("{e}\n{out}"));
            let requests = sent(&t);
            assert_eq!(requests.len(), 1);
            assert_eq!(
                topic_refs(&requests[0].2),
                format!(
                    r#"[{{"revision":3,"severity":"medium","topic_id":"{T1}","topic_name":"t"}}]"#
                )
            );
        }

        #[test]
        fn dropping_a_topic_from_a_profile_updates_the_profile_and_leaves_the_topic_with_a_note() {
            let base = Scratch::new("import-tenant-drop-topic");
            let snap = exported(&base, &[], &[raw_profile("p", P1, 1, 5, &[])]);
            let (importer, t) = lab(
                &[raw_topic("t", T1, 3, "d")],
                &[raw_profile("p", P1, 1, 5, &["t"])],
            );
            let (result, out, _) = run_with(&snap, &[], false, Some(importer));
            result.unwrap_or_else(|e| panic!("{e}\n{out}"));
            assert!(out.contains("update tenant airs/profiles/p\n"), "{out}");
            assert!(!out.contains("delete tenant airs/topics/t"), "{out}");
            assert!(
                out.contains(
                    "? tenant airs/topics/t: still named by revision 1 of tenant \
                     airs/profiles/p; the API keeps every revision"
                ),
                "{out}"
            );
            assert!(
                out.contains("plan: 0 to create, 1 to update, 0 to move, 0 to delete; 1 marked")
            );
            assert!(sent(&t).is_empty());
        }

        #[test]
        fn a_new_profile_that_names_a_topic_the_plan_deletes_is_not_written_and_the_topic_goes() {
            let base = Scratch::new("import-tenant-write-names-deleted");
            let snap = exported(
                &base,
                &[raw_topic("t", T1, 1, "d")],
                &[raw_profile("p", P1, 1, 5, &["t"])],
            );
            std::fs::write(snap.join("tenant/airs/topics.yaml"), "[]\n").unwrap();
            let (importer, t) = lab(&[raw_topic("t", T1, 3, "d")], &[]);
            let (result, out, _) = run_with(&snap, &[], false, Some(importer));
            result.unwrap_or_else(|e| panic!("{e}\n{out}"));
            assert!(
                out.ends_with(
                    "delete tenant airs/topics/t\n? tenant airs/profiles/p: names `t` of tenant \
                     airs/topics, which the tenant will not have with a usable id after this \
                     plan, and the API drops a reference it cannot resolve; the create is not \
                     planned\nnote: the operations on tenant airs are not candidate config; each \
                     one is in effect as soon as it is applied\nplan: 0 to create, 0 to update, 0 \
                     to move, 1 to delete; 1 marked `?` not planned\n"
                ),
                "{out}"
            );
            assert!(sent(&t).is_empty());
        }

        #[test]
        fn a_topic_delete_says_when_the_profiles_that_could_name_it_were_not_listed() {
            let base = Scratch::new("import-tenant-unread-referrers");
            let snap = exported(&base, &[], &[]);
            let (importer, t) = client(&FOLDERS[1..], &Vec::new());
            t.respond_tenant(200, &page("custom_topics", &[raw_topic("t", T1, 3, "d")]))
                .respond_tenant(403, "\"no\"");
            let (result, out, _) = run_with(&snap, &[], false, Some(importer));
            result.unwrap_or_else(|e| panic!("{e}\n{out}"));
            assert!(out.contains("delete tenant airs/topics/t\n"), "{out}");
            assert!(
                out.contains(
                    "? tenant airs/profiles: tenant:lab did not list it, so references from it \
                     to tenant airs/topics/t were not checked\n"
                ),
                "{out}"
            );
        }

        #[test]
        fn a_snapshot_that_was_refused_a_collection_plans_nothing_for_it() {
            let base = Scratch::new("import-tenant-snapshot-refused");
            let dir = base.join("snap");
            let (mut exporter, t) = client(&FOLDERS[1..], &Vec::new());
            t.respond_tenant(200, &page("custom_topics", &[]))
                .respond_tenant(404, "\"no\"");
            export::export(&mut exporter, "tsg-src", &dir, &[]).unwrap();
            let (importer, t) = lab(&[], &[raw_profile("p", P1, 1, 5, &[])]);
            let (result, out, _) = run_with(&dir, &[], true, Some(importer));
            result.unwrap_or_else(|e| panic!("{e}\n{out}"));
            assert!(
                out.ends_with(&format!(
                    "? tenant airs/profiles: not available in {} (the API did not list it), not \
                     compared\nnothing to do in what was planned; 1 marked `?` not planned\n",
                    dir.display()
                )),
                "{out}"
            );
            assert!(sent(&t).is_empty());
        }

        #[test]
        fn a_delete_needs_a_usable_id_for_every_revision() {
            let base = Scratch::new("import-tenant-one-bad-revision");
            let snap = exported(&base, &[], &[]);
            let (importer, t) = lab(
                &[],
                &[
                    raw_profile("p", P1, 1, 5, &[]),
                    raw_profile("p", "bad id", 2, 5, &[]),
                ],
            );
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            let e = result.unwrap_err().to_string();
            assert!(
                e.contains("cannot delete tenant airs/profiles/p: the tenant listed no usable id"),
                "{e}"
            );
            assert_eq!(out, "");
            assert!(sent(&t).is_empty());
        }

        #[test]
        fn an_object_the_tenant_listed_without_an_id_cannot_be_deleted() {
            let base = Scratch::new("import-tenant-no-id-delete");
            let snap = exported(&base, &[], &[]);
            let bare = json!({"topic_name": "t", "description": "d", "examples": []});
            let (importer, t) = lab(&[bare], &[]);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            let e = result.unwrap_err().to_string();
            assert!(
                e.contains("cannot delete tenant airs/topics/t: the tenant listed no usable id"),
                "{e}"
            );
            assert_eq!(out, "");
            assert!(sent(&t).is_empty());
        }

        #[test]
        fn a_profile_that_names_a_topic_listed_with_a_bad_id_is_not_written() {
            let base = Scratch::new("import-tenant-bad-topic-id");
            let snap = exported(
                &base,
                &[raw_topic("t", T1, 3, "d")],
                &[raw_profile("p", P1, 1, 5, &["t"])],
            );
            let (importer, t) = lab(&[raw_topic("t", "x/../y", 3, "d")], &[]);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap_or_else(|e| panic!("{e}\n{out}"));
            assert!(
                out.contains(
                    "? tenant airs/profiles/p: names `t` of tenant airs/topics, which the tenant \
                     will not have with a usable id after this plan"
                ),
                "{out}"
            );
            assert!(
                out.contains("nothing to do in what was planned; 1 marked"),
                "{out}"
            );
            assert!(sent(&t).is_empty());
        }

        #[test]
        fn a_snapshot_object_that_differs_only_in_server_keys_gives_a_note_and_no_request() {
            let profiles = [raw_profile("p", P1, 1, 5, &["t"])];
            let topics = [raw_topic("t", T1, 3, "d")];
            let base = Scratch::new("import-tenant-noop-update");
            let snap = exported(&base, &topics, &profiles);
            let file = snap.join("tenant/airs/profiles.yaml");
            let text = std::fs::read_to_string(&file).unwrap();
            let edited = text
                .replace("  profile_name: p\n", "  profile_name: p\n  revision: 7\n")
                .replace(
                    "                      topic_name: t\n",
                    "                      topic_id: from-another-tenant\n                      topic_name: t\n",
                );
            assert!(edited.contains("revision: 7"), "{edited}");
            assert!(edited.contains("topic_id: from-another-tenant"), "{edited}");
            std::fs::write(&file, edited).unwrap();
            let (importer, t) = lab(&topics, &profiles);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap_or_else(|e| panic!("{e}\n{out}"));
            assert!(
                out.ends_with(
                    "? tenant airs/profiles/p: differs only in fields a write does not send; not \
                     planned\nnothing to do in what was planned; 1 marked `?` not planned\n"
                ),
                "{out}"
            );
            assert!(sent(&t).is_empty());
        }

        #[test]
        fn names_are_escaped_in_revision_deletes_and_in_the_notes_about_references() {
            let bad = "p\u{1b}[2K";
            let topic = "t\u{202e}";
            let base = Scratch::new("import-tenant-escape-more");
            let snap = exported(&base, &[], &[]);
            let (importer, _) = lab(&[], &[raw_profile(bad, P1, 1, 5, &[])]);
            let (result, out, _) = run_with(&snap, &[], false, Some(importer));
            result.unwrap();
            assert!(
                out.contains("delete tenant airs/profiles/p\\u{1b}[2K (revision 1)\n"),
                "{out:?}"
            );

            // A kept profile names the topic to delete: the problem names both.
            let (importer, _) = lab(
                &[raw_topic(topic, T1, 1, "d")],
                &[raw_profile(bad, P1, 1, 5, &[topic])],
            );
            let kept = Scratch::new("import-tenant-escape-kept");
            let snap = exported(&kept, &[], &[raw_profile(bad, P1, 1, 5, &[topic])]);
            let (result, out, _) = run_with(&snap, &[], false, Some(importer));
            let e = result.unwrap_err().to_string();
            assert!(
                e.contains(
                    "cannot delete tenant airs/topics/t\\u{202e}: still named by tenant \
                     airs/profiles/p\\u{1b}[2K, which"
                ),
                "{e:?}"
            );
            assert_eq!(out, "");

            // A new profile names a topic the tenant will not have.
            let (importer, _) = lab(&[], &[]);
            let (result, out, _) = run_with(&snap, &[], false, Some(importer));
            result.unwrap();
            assert!(
                out.contains(
                    "? tenant airs/profiles/p\\u{1b}[2K: names `t\\u{202e}` of tenant airs/topics,"
                ),
                "{out:?}"
            );
            assert!(
                !out.contains('\u{1b}') && !out.contains('\u{202e}'),
                "{out:?}"
            );
        }

        #[test]
        fn changes_to_tenant_objects_without_a_name_get_one_note() {
            let base = Scratch::new("import-tenant-nameless");
            let snap = exported(&base, &[], &[]);
            let bare = json!({"topic_id": T1, "description": "d", "examples": []});
            let (importer, t) = lab(&[bare], &[]);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap_or_else(|e| panic!("{e}\n{out}"));
            assert!(
                out.ends_with(
                    "? tenant airs/topics: 1 change(s) to objects without a name, which cannot \
                     be addressed; not planned\nnothing to do in what was planned; 1 marked `?` \
                     not planned\n"
                ),
                "{out}"
            );
            assert!(sent(&t).is_empty());
        }

        #[test]
        fn an_object_a_write_cannot_carry_gets_a_note_and_no_request() {
            let base = Scratch::new("import-tenant-empty-name");
            let snap = exported(&base, &[raw_topic("", T1, 1, "d")], &[]);
            let (importer, t) = lab(&[], &[]);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap_or_else(|e| panic!("{e}\n{out}"));
            assert!(
                out.contains(
                    "? tenant airs/topics/: a write request cannot carry this object (the object \
                     has no `topic_name`); not planned\n"
                ),
                "{out}"
            );
            assert!(sent(&t).is_empty());
        }

        #[test]
        fn a_snapshot_with_an_api_this_version_does_not_know_gets_a_note() {
            let base = Scratch::new("import-tenant-unknown-api");
            let snap = exported(&base, &[], &[]);
            let manifest = snap.join("manifest.yaml");
            let text = std::fs::read_to_string(&manifest).unwrap();
            let edited = text.replace(
                "tenant:\n",
                "tenant:\n  - api: future-api\n    collections:\n      - things\n",
            );
            assert_ne!(edited, text);
            std::fs::write(&manifest, edited).unwrap();
            std::fs::create_dir_all(snap.join("tenant/future-api")).unwrap();
            let (importer, t) = lab(&[], &[]);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap_or_else(|e| panic!("{e}\n{out}"));
            assert!(
                out.ends_with(&format!(
                    "? tenant future-api: {} holds it, and this version of scmuggler does not \
                     know that API, not compared\nnothing to do in what was planned; 1 marked `?` \
                     not planned\n",
                    snap.display()
                )),
                "{out}"
            );
            assert!(sent(&t).is_empty());
        }
    }
    /// The rulebases added in item 18. Four have a move request like
    /// security rules; the others keep the order their rules were created
    /// in, so `import` plans no move there.
    mod other_rulebases {
        use super::*;

        const F: &str = "Shared";

        fn nat(name: &str) -> Value {
            let n = u32::from(name.as_bytes()[0]);
            // The content key of every rulebase, so the rule is a full one
            // whichever collection holds it.
            json!({"id": (id(n)), "name": name, "folder": F, "service": "any",
                   "action": "allow", "source": ["any"], "protection": {}})
        }

        fn sides(collection: &'static str, current: &[&str], wanted: &[&str]) -> Plan {
            let items = |names: &[&str]| names.iter().map(|n| nat(n)).collect::<Vec<_>>();
            planned(
                &live(&[F], vec![(F, collection, items(current))]),
                &snap(&[F], vec![(F, collection, items(wanted))]),
            )
        }

        fn short(plan: &Plan, collection: &str) -> Vec<String> {
            let prefix = format!("{F}/{collection}/");
            brief(plan)
                .into_iter()
                .map(|line| line.replace(&prefix, ""))
                .collect()
        }

        fn no_move_note(collection: &str) -> String {
            format!(
                "{F}/{collection}: the order of the rules differs from snap, and the API has no \
                 working move request for this rulebase; a rule gets its place only when it is \
                 created, below the other rules of its folder, so the order is left as it is"
            )
        }

        fn without_move() -> Vec<&'static str> {
            let found = EXPORT_PATHS.iter().filter(|c| c.ordered && !c.movable);
            found.map(|c| c.name).collect()
        }

        #[test]
        fn a_rulebase_with_a_move_request_is_reordered_like_security_rules() {
            for c in EXPORT_PATHS.iter().filter(|c| c.movable) {
                let plan = sides(c.name, &["a", "b", "c"], &["c", "a", "n", "b"]);
                assert_eq!(
                    short(&plan, c.name),
                    ["create n", "move c top", "move n after a"],
                    "{}",
                    c.name
                );
                assert!(plan.notes.is_empty(), "{}: {:?}", c.name, plan.notes);
            }
        }

        #[test]
        fn creates_in_a_rulebase_without_a_move_request_follow_the_snapshot_order() {
            assert_eq!(without_move().len(), 10);
            for collection in without_move() {
                let plan = sides(collection, &[], &["c", "a", "b"]);
                assert_eq!(
                    short(&plan, collection),
                    ["create c", "create a", "create b"],
                    "{collection}"
                );
                assert!(plan.notes.is_empty(), "{collection}: {:?}", plan.notes);

                let plan = sides(collection, &["x", "y"], &["x", "y", "n", "m"]);
                assert_eq!(short(&plan, collection), ["create n", "create m"]);
                assert!(plan.notes.is_empty(), "{collection}: {:?}", plan.notes);
            }
        }

        #[test]
        fn an_order_no_create_can_give_is_noted_and_never_moved() {
            for collection in without_move() {
                // Two existing rules swapped: nothing to send.
                let plan = sides(collection, &["a", "b"], &["b", "a"]);
                assert!(plan.ops.is_empty(), "{collection}: {:?}", brief(&plan));
                assert_eq!(plan.notes, [no_move_note(collection)], "{collection}");
                assert!(
                    render(&plan)
                        .ends_with("nothing to do in what was planned; 1 marked `?` not planned\n"),
                    "{collection}"
                );

                // A new rule that belongs between two existing ones lands
                // below them.
                let plan = sides(collection, &["a", "b"], &["a", "n", "b"]);
                assert_eq!(short(&plan, collection), ["create n"], "{collection}");
                assert_eq!(plan.notes, [no_move_note(collection)], "{collection}");
            }
        }

        #[test]
        fn a_delete_and_an_update_need_no_move_and_give_no_note() {
            for collection in without_move() {
                let plan = sides(collection, &["a", "x", "b"], &["a", "b"]);
                assert_eq!(short(&plan, collection), ["delete x"], "{collection}");
                assert!(plan.notes.is_empty(), "{collection}: {:?}", plan.notes);
            }
            let changed = with(nat("a"), json!({"description": "new"}));
            let plan = planned(
                &live(&[F], vec![(F, "nat-rules", vec![nat("a"), nat("b")])]),
                &snap(&[F], vec![(F, "nat-rules", vec![changed, nat("b")])]),
            );
            assert_eq!(short(&plan, "nat-rules"), ["update a"]);
            assert!(plan.notes.is_empty(), "{:?}", plan.notes);
        }

        /// A rule without the key every rule of its rulebase carries is a
        /// stub: writing it would replace the tenant's rule with an empty
        /// one. Three rulebases have no such key.
        #[test]
        fn a_rule_without_the_content_key_of_its_rulebase_is_never_written() {
            let bare = json!({"id": (id(1)), "name": "r", "folder": F});
            let keyless = [
                "app-override-rules",
                "app-override-rules-post",
                "pbf-rules",
                "pbf-rules-post",
                "network_packet_broker_rules",
                "network_packet_broker_rules-post",
            ];
            for c in EXPORT_PATHS.iter().filter(|c| c.ordered) {
                assert_eq!(is_stub(c, &bare), !keyless.contains(&c.name), "{}", c.name);
                let Some(key) = c.content_key else { continue };
                let mut full = bare.clone();
                let fields = full.as_object_mut().unwrap();
                fields.insert(key.to_string(), Value::from("x"));
                assert!(!is_stub(c, &full), "{}", c.name);

                // An update from a stub would strip the rule, and a create
                // would make an empty one.
                let full = with(nat("r"), json!({"description": "kept"}));
                let update = planned(
                    &live(&[F], vec![(F, c.name, vec![full])]),
                    &snap(&[F], vec![(F, c.name, vec![bare.clone()])]),
                );
                let create = planned(
                    &live(&[F], Vec::new()),
                    &snap(&[F], vec![(F, c.name, vec![bare.clone()])]),
                );
                for (plan, verb) in [(update, "updated"), (create, "created")] {
                    assert!(plan.ops.is_empty(), "{}: {:?}", c.name, brief(&plan));
                    assert_eq!(
                        plan.notes,
                        [format!(
                            "{F}/{}/r: the snapshot holds this rule without its content (no \
                             `{key}`), so it is not {verb}",
                            c.name
                        )],
                        "{}",
                        c.name
                    );
                }
            }
            // A PBF rule has no such key, so a short one is written as it is.
            let plan = planned(
                &live(&[F], Vec::new()),
                &snap(&[F], vec![(F, "pbf-rules-post", vec![bare])]),
            );
            assert_eq!(short(&plan, "pbf-rules-post"), ["create r"]);
            assert!(plan.notes.is_empty(), "{:?}", plan.notes);
        }

        /// A create that names an object created later in rank order waits
        /// for it. In a rulebase without a move request the rules after it
        /// in the snapshot's order wait too, so the creates still arrive in
        /// that order.
        #[test]
        fn a_create_that_waits_for_its_reference_holds_back_the_rules_after_it() {
            let app = json!({"name": "myapp", "folder": F, "category": "x"});
            let uses = |name: &str| with(nat(name), json!({"application": ["myapp"]}));
            // Both sides were read with `--collection default --collection
            // applications`.
            let with_apps = |tsg: &str| {
                let mut m = manifest(tsg, &[F]);
                m.collections.push("applications".to_string());
                m
            };
            let live = |files: Files| side_with("tenant:lab", with_apps("tsg-lab"), files);
            let snap = |files: Files| side_with("snap", with_apps("tsg-src"), files).0;
            for collection in [
                "pbf-rules",
                "sdwan-rules-post",
                "network_packet_broker_rules",
            ] {
                let plan = planned(
                    &live(Vec::new()),
                    &snap(vec![
                        (F, collection, vec![uses("c"), nat("a"), nat("b")]),
                        (F, "applications", vec![app.clone()]),
                    ]),
                );
                assert_eq!(
                    brief(&plan),
                    [
                        format!("create {F}/applications/myapp"),
                        format!("create {F}/{collection}/c"),
                        format!("create {F}/{collection}/a"),
                        format!("create {F}/{collection}/b"),
                    ],
                    "{collection}"
                );
                assert!(plan.notes.is_empty(), "{collection}: {:?}", plan.notes);
            }
            // The chain is per folder and rulebase: a rule of another
            // rulebase does not wait.
            let plan = planned(
                &live(Vec::new()),
                &snap(vec![
                    (F, "nat-rules", vec![nat("n")]),
                    (F, "pbf-rules", vec![uses("c"), nat("a")]),
                    (F, "applications", vec![app]),
                ]),
            );
            assert_eq!(
                brief(&plan),
                [
                    "create Shared/nat-rules/n",
                    "create Shared/applications/myapp",
                    "create Shared/pbf-rules/c",
                    "create Shared/pbf-rules/a",
                ]
            );
        }

        /// The snapshot index orders only the creates of a rulebase without
        /// a move request. Updates there, and creates in a rulebase with
        /// moves, stay in name order.
        #[test]
        fn only_creates_without_a_move_request_follow_the_snapshot_index() {
            let changed = |name: &str| with(nat(name), json!({"description": "new"}));
            let plan = planned(
                &live(&[F], vec![(F, "nat-rules", vec![nat("b"), nat("a")])]),
                &snap(
                    &[F],
                    vec![(F, "nat-rules", vec![changed("b"), changed("a")])],
                ),
            );
            assert_eq!(short(&plan, "nat-rules"), ["update a", "update b"]);
            let plan = sides("decryption-rules", &[], &["c", "a", "b"]);
            assert_eq!(
                short(&plan, "decryption-rules")[..3],
                ["create a", "create b", "create c"]
            );
        }

        /// A rule with the same name is created in two rulebases without a
        /// move request. Each listing gets its own rule only.
        #[test]
        fn creates_of_one_name_in_two_rulebases_are_placed_in_their_own() {
            let plan = planned(
                &live(
                    &[F],
                    vec![
                        (F, "nat-rules", vec![nat("a")]),
                        (F, "pbf-rules", vec![nat("a")]),
                    ],
                ),
                &snap(
                    &[F],
                    vec![
                        (F, "nat-rules", vec![nat("a"), nat("n")]),
                        (F, "pbf-rules", vec![nat("a"), nat("n")]),
                    ],
                ),
            );
            assert_eq!(
                brief(&plan),
                ["create Shared/nat-rules/n", "create Shared/pbf-rules/n"]
            );
            assert!(plan.notes.is_empty(), "{:?}", plan.notes);
        }

        /// A created rule of a folder that lists no rule of its own goes
        /// above the rules of the folders below it and below the inherited
        /// ones.
        #[test]
        fn a_created_rule_in_a_folder_without_rules_lands_above_the_rules_below() {
            let of = |name: &str, folder: &str| with(nat(name), json!({"folder": folder}));
            let folders = ["All", "Mid", "Leaf"];
            let files = |with_n: bool| -> Files {
                let n: Vec<Value> = if with_n {
                    vec![of("n", "Mid")]
                } else {
                    Vec::new()
                };
                let mut mid = vec![of("a", "All")];
                mid.extend(n.clone());
                let mut leaf = mid.clone();
                leaf.push(of("x", "Leaf"));
                vec![
                    ("All", "pbf-rules", vec![of("a", "All")]),
                    ("Mid", "pbf-rules", mid),
                    ("Leaf", "pbf-rules", leaf),
                ]
            };
            let plan = planned(&live(&folders, files(false)), &snap(&folders, files(true)));
            assert_eq!(brief(&plan), ["create Mid/pbf-rules/n"]);
            assert!(plan.notes.is_empty(), "{:?}", plan.notes);
        }

        /// A NAT rule that is created in a folder with a snippet attached
        /// lands below the folder's last item, which can be the marker of
        /// that snippet (seen live on 2026-12-13). The order check knows
        /// that, so a rule the snapshot holds below the marker gets no
        /// note, and one it holds above the marker gets the note that the
        /// rulebase has no move request.
        #[test]
        fn a_create_in_a_rulebase_without_moves_lands_below_the_marker_of_its_folder() {
            let marker = |folder: &str| json!({"id": (id(9)), "name": "s", "folder": folder});
            let leaf = |name: &str| with(nat(name), json!({"folder": "Leaf"}));
            let plan_for = |attached_to: &'static str, above: bool| {
                let attached: &[(&str, &[&str])] = &[(attached_to, &["s"])];
                let folders = ["All", "Leaf"];
                let files = |rules: Vec<Value>| -> Files {
                    let mut listing = vec![marker(attached_to)];
                    match above {
                        true => listing.splice(0..0, rules),
                        false => listing.splice(1..1, rules),
                    };
                    vec![("Leaf", "nat-rules", listing)]
                };
                let live = side_with_snippets(
                    "tenant:lab",
                    snippet_manifest("tsg-lab", &folders, attached, &[], &[]),
                    files(Vec::new()),
                    Vec::new(),
                );
                let snap = side_with_snippets(
                    "snap",
                    snippet_manifest("tsg-src", &folders, attached, &[], &[]),
                    files(vec![leaf("n")]),
                    Vec::new(),
                )
                .0;
                planned(&live, &snap)
            };
            for attached_to in ["Leaf", "All"] {
                let below = plan_for(attached_to, false);
                assert_eq!(brief(&below), ["create Leaf/nat-rules/n"]);
                assert!(below.notes.is_empty(), "{:?}", below.notes);
            }
            let above = plan_for("Leaf", true);
            assert_eq!(brief(&above), ["create Leaf/nat-rules/n"]);
            assert_eq!(above.notes.len(), 1, "{:?}", above.notes);
            assert!(
                above.notes[0].starts_with("Leaf/nat-rules: the order of the rules differs from"),
                "{:?}",
                above.notes
            );
        }

        /// The rules a snippet holds in any rulebase are referrers of the
        /// delete check, not only its security rules.
        #[test]
        fn a_snippet_rule_of_another_rulebase_refuses_the_delete_of_what_it_names() {
            let attached: &[(&str, &[&str])] = &[("All", &["s"])];
            let mut manifest = snippet_manifest("tsg-lab", &["All"], attached, &["s"], &[]);
            let data = manifest.snippets.as_mut().unwrap();
            data.collections = vec!["security-rules".into(), "decryption-rules".into()];
            let rule = json!({"id": (id(9)), "name": "uses-t", "snippet": "s",
                              "action": "decrypt", "tag": ["t"]});
            let live = side_with_snippet_files(
                "tenant:lab",
                manifest,
                vec![("All", "tags", vec![tag(1, "t", "All")])],
                vec![
                    ("s", "security-rules", Vec::new()),
                    ("s", "decryption-rules", vec![rule]),
                ],
            );
            let text = refused(&live, &snap(&["All"], Vec::new()));
            assert!(
                text.contains(
                    "cannot delete All/tags/t: still referenced by snippet \
                     s/decryption-rules/uses-t (tag)"
                ),
                "{text}"
            );
        }

        /// A snapshot from before item 18 holds only the security rules of
        /// its snippets. The other rule collections are noted, not planned.
        #[test]
        fn snippet_rules_of_a_rulebase_the_snapshot_lacks_are_noted() {
            let attached: &[(&str, &[&str])] = &[(F, &["s"])];
            let mut manifest = snippet_manifest("tsg-lab", &[F], attached, &["s"], &[]);
            let data = manifest.snippets.as_mut().unwrap();
            data.collections = vec!["security-rules".into(), "decryption-rules".into()];
            let rule = json!({"id": (id(9)), "name": "r", "snippet": "s", "action": "decrypt"});
            let live = side_with_snippet_files(
                "tenant:lab",
                manifest,
                Vec::new(),
                vec![
                    ("s", "security-rules", Vec::new()),
                    ("s", "decryption-rules", vec![rule]),
                ],
            );
            let old = side_with_snippets(
                "snap",
                snippet_manifest("tsg-src", &[F], attached, &["s"], &[]),
                Vec::new(),
                vec![("s", Vec::new())],
            )
            .0;
            let plan = planned(&live, &old);
            assert!(plan.ops.is_empty(), "{:?}", brief(&plan));
            assert_eq!(
                plan.notes,
                [
                    "snippet rules/decryption-rules: not exported to snap (its snippets hold no file of this collection), not compared"
                ]
            );
        }

        /// The guards that keep a rule of unclear rulebase from being
        /// created work from the registry, so they hold for every rulebase.
        #[test]
        fn a_rule_marked_for_the_other_rulebase_is_not_created_in_any_rulebase() {
            for (collection, own, other) in [
                ("nat-rules", "pre", "post"),
                ("decryption-rules-post", "post", "pre"),
            ] {
                let marked = with(nat("r"), json!({"position": other}));
                let old = raw_side(
                    "snap",
                    manifest("tsg-src", &[F]),
                    vec![(F, collection, vec![marked])],
                );
                let plan = planned(&live(&[F], Vec::new()), &old);
                assert!(plan.ops.is_empty(), "{collection}: {:?}", brief(&plan));
                assert_eq!(
                    plan.notes,
                    [format!(
                        "{F}/{collection}/r: the snapshot holds this rule with `position: \
                         {other}` in the file of the {own} rulebase (an export from before \
                         roadmap item 9 wrote a merged listing into both files), so it is not \
                         created"
                    )],
                    "{collection}"
                );
            }
        }

        /// Nothing names a rule, so a deleted rule of any rulebase is not
        /// among the objects a rule without content could refer to.
        #[test]
        fn a_deleted_rule_of_another_rulebase_is_not_an_object_a_stub_can_name() {
            let stub = json!({"id": (id(5)), "name": "stub", "folder": F});
            let live = live(
                &[F],
                vec![
                    (F, "tags", vec![tag(1, "t", F)]),
                    (F, "nat-rules", vec![nat("n")]),
                    (F, "security-rules", vec![stub.clone()]),
                ],
            );
            let snap = snap(&[F], vec![(F, "security-rules", vec![stub])]);
            let plan = planned(&live, &snap);
            assert_eq!(
                brief(&plan),
                ["delete Shared/nat-rules/n", "delete Shared/tags/t"]
            );
            assert_eq!(
                plan.notes,
                [
                    "Shared/security-rules: tenant:lab listed 1 rule(s) of this folder without \
                     content (no `action`), so references from them to the 1 object(s) to \
                     delete that they can name were not checked"
                ]
            );
        }

        /// The note about a tenant rule without content names the key of
        /// its rulebase, and a rulebase without such a key never gets it.
        #[test]
        fn the_note_about_tenant_rules_without_content_follows_the_content_key() {
            let stub = json!({"id": (id(5)), "name": "stub", "folder": F});
            let plan = planned(
                &live(
                    &[F],
                    vec![
                        (F, "tags", vec![tag(1, "t", F)]),
                        (F, "dos-protection-rules", vec![stub.clone()]),
                        (F, "pbf-rules", vec![stub.clone()]),
                    ],
                ),
                &snap(
                    &[F],
                    vec![
                        (F, "dos-protection-rules", vec![stub.clone()]),
                        (F, "pbf-rules", vec![stub]),
                    ],
                ),
            );
            assert_eq!(brief(&plan), ["delete Shared/tags/t"]);
            assert_eq!(
                plan.notes,
                [
                    "Shared/dos-protection-rules: tenant:lab listed 1 rule(s) of this folder \
                     without content (no `protection`), so references from them to the 1 \
                     object(s) to delete that they can name were not checked"
                ]
            );
        }

        #[test]
        fn a_created_rule_in_a_child_folder_lands_below_the_inherited_rules() {
            let all = |name: &str| with(nat(name), json!({"folder": "All"}));
            let child = |name: &str| with(nat(name), json!({"folder": "Leaf"}));
            let live = live(
                &["All", "Leaf"],
                vec![
                    ("All", "pbf-rules", vec![all("a")]),
                    ("Leaf", "pbf-rules", vec![all("a"), child("x")]),
                ],
            );
            let snap = snap(
                &["All", "Leaf"],
                vec![
                    ("All", "pbf-rules", vec![all("a"), all("n")]),
                    (
                        "Leaf",
                        "pbf-rules",
                        vec![all("a"), all("n"), child("x"), child("y")],
                    ),
                ],
            );
            let plan = planned(&live, &snap);
            assert_eq!(
                brief(&plan),
                ["create All/pbf-rules/n", "create Leaf/pbf-rules/y"]
            );
            assert!(plan.notes.is_empty(), "{:?}", plan.notes);
        }

        #[test]
        fn a_snippet_marker_in_another_rulebase_is_never_written() {
            let marker = json!({"id": (id(9)), "name": "s", "folder": F, "snippet_ref": "yes"});
            let attached: &[(&str, &[&str])] = &[(F, &["s"])];
            let live = side_with_snippets(
                "tenant:lab",
                snippet_manifest("tsg-lab", &[F], attached, &[], &[]),
                vec![(F, "sdwan-rules", vec![nat("a")])],
                Vec::new(),
            );
            let snap = side_with_snippets(
                "snap",
                snippet_manifest("tsg-src", &[F], attached, &[], &[]),
                vec![(F, "sdwan-rules", vec![marker, nat("a")])],
                Vec::new(),
            )
            .0;
            let plan = planned(&live, &snap);
            assert!(plan.ops.is_empty(), "{:?}", brief(&plan));
            assert_eq!(plan.notes.len(), 1, "{:?}", plan.notes);
            assert!(
                plan.notes[0].starts_with("Shared/sdwan-rules/s: "),
                "{:?}",
                plan.notes
            );
        }

        /// The apply sends what the plan holds, so a plan for a rulebase
        /// without a move request sends creates only, in snapshot order.
        #[test]
        fn an_apply_to_a_rulebase_without_a_move_request_sends_no_move() {
            let plan = sides("nat-rules", &[], &["c", "a"]);
            let (mut client, t) = writer();
            t.respond(201, &stored(61, "c"))
                .respond(201, &stored(62, "a"));
            let mut progress = Vec::new();
            let applied = execute(&plan, &mut client, &mut progress);
            assert!(applied.failure.is_none(), "{applied:?}");
            let sent = bodies(&t);
            let urls: Vec<&str> = sent.iter().map(|s| s.1.as_str()).collect();
            let create = "/config/network/v1/nat-rules?position=pre";
            assert_eq!(urls, [create, create]);
            assert!(sent[0].2.contains(r#""name":"c""#) && sent[1].2.contains(r#""name":"a""#));
        }

        /// A move the planner never makes is still refused by the client
        /// before anything is sent.
        #[test]
        fn a_hand_made_move_in_a_rulebase_without_a_move_request_is_not_sent() {
            let plan = plan_of(vec![Op::Move {
                at: at("nat-rules", "old"),
                id: Some(id(7)),
                to: Anchor::Top,
            }]);
            let (mut client, t) = writer();
            let mut progress = Vec::new();
            let applied = execute(&plan, &mut client, &mut progress);
            assert_eq!(applied.applied, 0);
            let failure = applied.failure.unwrap();
            assert_eq!(failure.outcome, WriteOutcome::NotApplied);
            assert!(
                failure.message.contains("nat-rules has no move request"),
                "{}",
                failure.message
            );
            assert!(t.requests().is_empty(), "not even a token request was sent");
        }

        #[test]
        fn differences_in_the_rules_of_a_snippet_are_noted_per_rulebase() {
            let attached: &[(&str, &[&str])] = &[(F, &["s"])];
            let side = |shown: &str, tsg: &str, action: &str| {
                let mut manifest = snippet_manifest(tsg, &[F], attached, &["s"], &[]);
                let data = manifest.snippets.as_mut().unwrap();
                data.collections = vec!["security-rules".into(), "decryption-rules".into()];
                let rule = json!({"id": (id(1)), "name": "r", "snippet": "s", "action": action});
                let held = vec![
                    ("s", "security-rules", Vec::new()),
                    ("s", "decryption-rules", vec![rule]),
                ];
                side_with_snippet_files(shown, manifest, Vec::new(), held)
            };
            let live = side("tenant:lab", "tsg-lab", "decrypt");
            let snap = side("snap", "tsg-src", "no-decrypt").0;
            let plan = planned(&live, &snap);
            assert!(plan.ops.is_empty());
            assert_eq!(
                plan.notes,
                [
                    "snippet s/decryption-rules: 1 difference(s) between the tenant and snap; \
                     scmuggler writes only into a snippet that is not predefined or read-only \
                     and whose definition it read from the tenant, so nothing is planned for \
                     them"
                ]
            );
        }
    }

    /// Roadmap item 19: settings objects, objects addressed by name or not
    /// at all, objects identified by another field, and collections bound
    /// to one folder.
    mod other_shapes {
        use super::*;

        /// The first listing of each API of item 27 that is asked without
        /// a region, and the profile call of Prisma SD-WAN; the fake
        /// transport answers a listing with HTTP 404, and the other
        /// collections of that API are then not asked.
        const UNSEEN_ASKED: usize = 8;

        const MU: &str = "Mobile Users";
        const SC: &str = "Service Connections";
        const RN: &str = "Remote Networks";

        fn setting(n: u32, folder: &str, domain: &str) -> Value {
            json!({"id": (id(n)), "folder": folder, "general": {"domain": domain}})
        }

        fn profile(name: &str, os: &str) -> Value {
            json!({"name": name, "folder": MU, "os": [os]})
        }

        fn routing(accept: bool) -> Value {
            json!({"folder": SC, "accept_route_over_SC": accept})
        }

        fn only_op(plan: &Plan) -> &Op {
            assert_eq!(plan.ops.len(), 1, "{:?}", plan.ops);
            &plan.ops[0]
        }

        /// A device setting has an id and no name. It is planned under the
        /// word `settings` and written like any object with an id.
        #[test]
        fn a_settings_object_with_an_id_is_created_updated_and_deleted_by_id() {
            let f = "All";
            let c = "general-settings";
            let create = planned(
                &live(&[f], Vec::new()),
                &snap(&[f], vec![(f, c, vec![setting(1, f, "a.example.com")])]),
            );
            assert_eq!(op_lines(&create), ["create All/general-settings/settings"]);
            let Op::Create { body, .. } = only_op(&create) else {
                panic!("a create");
            };
            assert_eq!(
                body,
                &json!({"folder": "All", "general": {"domain": "a.example.com"}})
            );

            let update = planned(
                &live(&[f], vec![(f, c, vec![setting(1, f, "a.example.com")])]),
                &snap(&[f], vec![(f, c, vec![setting(9, f, "b.example.com")])]),
            );
            assert_eq!(op_lines(&update), ["update All/general-settings/settings"]);
            let Op::Update { id: sent, .. } = only_op(&update) else {
                panic!("an update");
            };
            assert_eq!(sent, &id(1), "the tenant's id, not the snapshot's");

            let delete = planned(
                &live(&[f], vec![(f, c, vec![setting(1, f, "a.example.com")])]),
                &snap(&[f], Vec::new()),
            );
            assert_eq!(op_lines(&delete), ["delete All/general-settings/settings"]);
            assert!(create.notes.is_empty() && update.notes.is_empty() && delete.notes.is_empty());
        }

        /// The API has one request for such an object, a PUT of the whole
        /// object. It cannot create or delete it, so an object only one
        /// side holds is noted and left alone.
        #[test]
        fn the_one_object_of_a_folder_is_replaced_and_never_created_or_deleted() {
            let c = "bgp-routing";
            let update = planned(
                &live(&[SC], vec![(SC, c, vec![routing(false)])]),
                &snap(&[SC], vec![(SC, c, vec![routing(true)])]),
            );
            assert_eq!(
                op_lines(&update),
                ["update Service Connections/bgp-routing/settings (the request names no folder)"]
            );
            let Op::Update { id: sent, body, .. } = only_op(&update) else {
                panic!("an update");
            };
            assert_eq!(sent, "", "it is addressed without an id");
            assert_eq!(body, &json!({"accept_route_over_SC": true}));

            let added = planned(
                &live(&[SC], Vec::new()),
                &snap(&[SC], vec![(SC, c, vec![routing(true)])]),
            );
            let removed = planned(
                &live(&[SC], vec![(SC, c, vec![routing(true)])]),
                &snap(&[SC], Vec::new()),
            );
            for (plan, holder) in [(&added, "snap"), (&removed, "tenant:lab")] {
                assert!(plan.ops.is_empty(), "{:?}", plan.ops);
                assert_eq!(
                    plan.notes,
                    [format!(
                        "Service Connections/bgp-routing/settings: only {holder} holds it, and the \
                         API has no request that creates or deletes it; not planned"
                    )]
                );
                assert!(!render(plan).contains("the tenant matches the snapshot"));
            }
        }

        /// Seen live on 2026-12-14: the API lists an empty
        /// `outbound_routes_for_services` and refuses it in a PUT, so the
        /// planned body leaves it out, and an object that differs only in
        /// that empty list is no change.
        #[test]
        fn the_planned_body_of_the_routing_settings_has_no_empty_route_list() {
            let c = "bgp-routing";
            let listed = |accept: bool| {
                json!({"folder": SC, "accept_route_over_SC": accept,
                       "outbound_routes_for_services": []})
            };
            let update = planned(
                &live(&[SC], vec![(SC, c, vec![listed(false)])]),
                &snap(&[SC], vec![(SC, c, vec![listed(true)])]),
            );
            let Op::Update { body, .. } = only_op(&update) else {
                panic!("an update");
            };
            assert_eq!(body, &json!({"accept_route_over_SC": true}));
            assert!(!render(&update).contains("outbound_routes_for_services"));
        }

        #[test]
        fn a_route_list_with_entries_is_planned_and_an_empty_one_is_no_difference() {
            let c = "bgp-routing";
            let with = |routes: Option<&[&str]>| {
                let mut v = json!({"folder": SC, "accept_route_over_SC": true});
                if let Some(routes) = routes {
                    let list: Vec<Value> = routes.iter().map(|r| Value::from(*r)).collect();
                    v.as_object_mut().unwrap().insert(
                        "outbound_routes_for_services".to_string(),
                        Value::Array(list),
                    );
                }
                v
            };
            let plan_of = |tenant: Value, snapshot: Value| {
                planned(
                    &live(&[SC], vec![(SC, c, vec![tenant])]),
                    &snap(&[SC], vec![(SC, c, vec![snapshot])]),
                )
            };
            // The snapshot's entries are sent.
            let fill = plan_of(with(Some(&[])), with(Some(&["192.0.2.0/24"])));
            let Op::Update { body, .. } = only_op(&fill) else {
                panic!("an update");
            };
            assert_eq!(
                body,
                &json!({"accept_route_over_SC": true,
                        "outbound_routes_for_services": ["192.0.2.0/24"]})
            );
            // Emptying the list is an update whose body has no such key, which is
            // the request the API was seen to store the empty list for.
            let empty = plan_of(with(Some(&["192.0.2.0/24"])), with(Some(&[])));
            let Op::Update { body, .. } = only_op(&empty) else {
                panic!("an update");
            };
            assert_eq!(body, &json!({"accept_route_over_SC": true}));
            // An empty list against no list is no operation in either direction,
            // and the plan does not end in "the tenant matches the snapshot".
            for (tenant, snapshot) in [(with(Some(&[])), with(None)), (with(None), with(Some(&[])))]
            {
                let same = plan_of(tenant, snapshot);
                assert!(same.ops.is_empty(), "{:?}", same.ops);
                assert_eq!(same.notes.len(), 1, "{:?}", same.notes);
                assert!(
                    same.notes[0].starts_with(
                        "Service Connections/bgp-routing/settings: differs only in fields a write does \
                         not send"
                    ),
                    "{:?}",
                    same.notes
                );
            }
        }

        /// A snapshot from before item 22 holds the id of a remote network inside
        /// each member of a site. That id is no change, and no body holds it.
        #[test]
        fn the_member_ids_of_a_site_in_an_older_snapshot_are_no_change_and_are_never_sent() {
            let c = "sites";
            let site = |name: &str, member_id: Option<&str>, mode: &str| {
                let mut member = json!({"name": "rn", "remote_network": "rn", "mode": mode});
                if let Some(member_id) = member_id {
                    member
                        .as_object_mut()
                        .unwrap()
                        .insert("id".to_string(), Value::from(member_id));
                }
                json!({"id": (id(7)), "name": name, "type": "third-party-branch", "members": [member]})
            };
            let old = "99999999-9999-4999-8999-999999999999";
            // `raw_side` keeps the file as an older export wrote it; `snap` would
            // canonicalize it with today's strip keys.
            let old_snap = |sites: Vec<Value>| {
                raw_side("snap", manifest("tsg-src", &[RN]), vec![(RN, c, sites)])
            };
            let same = planned(
                &live(&[RN], vec![(RN, c, vec![site("branch", None, "active")])]),
                &old_snap(vec![site("branch", Some(old), "active")]),
            );
            assert!(same.ops.is_empty(), "{:?}", same.ops);
            assert_eq!(same.notes.len(), 1, "{:?}", same.notes);
            assert!(
                same.notes[0].contains("differs only in fields a write does not send")
                    && same.notes[0].contains("members.id"),
                "{:?}",
                same.notes
            );
            let plan = planned(
                &live(&[RN], vec![(RN, c, vec![site("branch", None, "active")])]),
                &old_snap(vec![
                    site("branch", Some(old), "backup"),
                    site("new", Some(old), "active"),
                ]),
            );
            assert_eq!(plan.ops.len(), 2, "{:?}", plan.ops);
            for op in &plan.ops {
                let (Op::Create { body, .. } | Op::Update { body, .. }) = op else {
                    panic!("a create or an update: {op:?}");
                };
                assert!(body["members"][0].get("id").is_none(), "{body:?}");
                assert_eq!(body["members"][0]["remote_network"].as_str(), Some("rn"));
            }
            assert!(!render(&plan).contains(old));
        }

        /// The note about a server-named entry is given once per entry, a snapshot
        /// that only adds entries does not end in "nothing to do", and the two
        /// other collections that are written by name keep their create.
        #[test]
        fn only_the_create_of_a_server_named_entry_is_left_out() {
            let c = "mobile-agent-authentication-settings";
            let entry = |name: &str| json!({"name": name, "folder": MU, "os": "Any", "authentication_profile": "local"});
            let adds = planned(
                &live(&[MU], vec![(MU, c, vec![])]),
                &snap(&[MU], vec![(MU, c, vec![entry("one"), entry("two")])]),
            );
            assert!(adds.ops.is_empty(), "{:?}", adds.ops);
            assert_eq!(adds.notes.len(), 2, "{:?}", adds.notes);
            assert!(adds.notes.iter().all(|n| n.contains("a name of its own")));
            let text = render(&adds);
            assert!(!text.contains("the tenant matches the snapshot"), "{text}");
            for other in ["tunnel-profiles", "agent-profiles"] {
                let plan = planned(
                    &live(&[MU], vec![(MU, other, vec![])]),
                    &snap(&[MU], vec![(MU, other, vec![profile("new", "any")])]),
                );
                assert!(matches!(only_op(&plan), Op::Create { .. }), "{other}");
                assert!(plan.notes.is_empty(), "{other}: {:?}", plan.notes);
            }
        }

        /// The mobile-agent API lists these objects without an id and
        /// changes them by name, so no id is needed to plan the writes.
        #[test]
        fn an_object_addressed_by_name_is_planned_without_an_id() {
            let c = "tunnel-profiles";
            let plan = planned(
                &live(
                    &[MU],
                    vec![(MU, c, vec![profile("kept", "any"), profile("gone", "any")])],
                ),
                &snap(
                    &[MU],
                    vec![(
                        MU,
                        c,
                        vec![profile("kept", "Windows"), profile("new", "any")],
                    )],
                ),
            );
            assert_eq!(
                op_lines(&plan),
                [
                    "update Mobile Users/tunnel-profiles/kept (folder sent in the query)",
                    "create Mobile Users/tunnel-profiles/new (folder sent in the query)",
                    "delete Mobile Users/tunnel-profiles/gone",
                ]
            );
            assert!(plan.notes.is_empty(), "{:?}", plan.notes);
        }

        /// Seen live on 2026-12-14: a create of a mobile-agent
        /// authentication setting ignores the `name` of the body and stores
        /// the entry under a name the server makes up, so each run of the
        /// same import would add one more entry. The create is noted and
        /// left. An entry the tenant holds under another name may be the one
        /// made by hand after that note, so it is not deleted while the
        /// snapshot holds an entry the tenant lacks.
        #[test]
        fn an_entry_that_the_server_names_itself_is_never_created() {
            let c = "mobile-agent-authentication-settings";
            let entry = |name: &str, message: &str| {
                json!({"name": name, "folder": MU, "os": "Any",
                       "authentication_profile": "local", "authentication_message": message})
            };
            let plan = planned(
                &live(
                    &[MU],
                    vec![(MU, c, vec![entry("kept", "a"), entry("gone", "a")])],
                ),
                &snap(
                    &[MU],
                    vec![(MU, c, vec![entry("kept", "b"), entry("new", "c")])],
                ),
            );
            assert_eq!(
                op_lines(&plan),
                [
                    "update Mobile Users/mobile-agent-authentication-settings/kept (folder sent \
                  in the query)"
                ]
            );
            assert_eq!(
                plan.notes,
                [
                    "Mobile Users/mobile-agent-authentication-settings/new: the API gives a new \
                     entry of this collection a name of its own, so a create would add an entry \
                     under another name with every run; not planned (create it by hand; an \
                     entry the tenant holds with the same content under any name counts as \
                     this one)",
                    "Mobile Users/mobile-agent-authentication-settings/gone: snap does not hold \
                     this entry, but it holds one here that the tenant lacks, and the API names \
                     a new entry itself, so this may be that entry made by hand; not deleted \
                     (delete it by hand if it is not wanted)",
                ]
            );
            assert!(!render(&plan).contains("the tenant matches the snapshot"));
            // With no entry of the snapshot left unmatched, the tenant's
            // extra entry is deleted.
            let plan = planned(
                &live(
                    &[MU],
                    vec![(MU, c, vec![entry("kept", "a"), entry("gone", "a")])],
                ),
                &snap(&[MU], vec![(MU, c, vec![entry("kept", "a")])]),
            );
            assert_eq!(
                op_lines(&plan),
                ["delete Mobile Users/mobile-agent-authentication-settings/gone"]
            );
            assert!(plan.notes.is_empty(), "{:?}", plan.notes);
        }

        /// An entry the snapshot holds and one the tenant holds under
        /// another name with the same content are one entry: the server
        /// named one of them. A pair counts in its place for the order, so
        /// it gives no order note where the order is the same and one where
        /// it is not. `diff` pairs them too.
        #[test]
        fn entries_that_differ_only_in_the_name_the_server_gave_are_one_entry() {
            let c = "mobile-agent-authentication-settings";
            let entry = |name: &str, message: &str| {
                json!({"name": name, "folder": MU, "os": "Any",
                       "authentication_profile": "local", "authentication_message": message})
            };
            let tenant = live(
                &[MU],
                vec![(
                    MU,
                    c,
                    vec![
                        entry("DEFAULT", "d"),
                        entry("UserAuth_222", "x"),
                        entry("UserAuth_333", "y"),
                    ],
                )],
            );
            let same = snap(
                &[MU],
                vec![(
                    MU,
                    c,
                    vec![
                        entry("DEFAULT", "d"),
                        entry("UserAuth_111", "x"),
                        entry("UserAuth_444", "y"),
                    ],
                )],
            );
            let plan = planned(&tenant, &same);
            assert!(plan.ops.is_empty(), "{:?}", plan.ops);
            assert!(plan.notes.is_empty(), "{:?}", plan.notes);
            assert!(render(&plan).contains("the tenant matches the snapshot"));
            let report = diff::compare(&tenant.0, &same, &[]).unwrap();
            assert!(report.items.is_empty(), "{:?}", report.items);
            let moved = snap(
                &[MU],
                vec![(
                    MU,
                    c,
                    vec![
                        entry("UserAuth_444", "y"),
                        entry("DEFAULT", "d"),
                        entry("UserAuth_111", "x"),
                    ],
                )],
            );
            let plan = planned(&tenant, &moved);
            assert!(plan.ops.is_empty(), "{:?}", plan.ops);
            assert_eq!(plan.notes.len(), 1, "{:?}", plan.notes);
            assert!(
                plan.notes[0].starts_with(
                    "Mobile Users/mobile-agent-authentication-settings: the order of the entries \
                     differs"
                ),
                "{:?}",
                plan.notes
            );
        }

        #[test]
        fn review_a_hand_made_entry_with_the_servers_name_is_not_deleted() {
            let c = "mobile-agent-authentication-settings";
            let entry = |name: &str| {
                json!({"name": name, "folder": MU, "os": "Any",
                       "authentication_profile": "local", "authentication_message": "a"})
            };
            let plan = planned(
                &live(
                    &[MU],
                    vec![(MU, c, vec![entry("DEFAULT"), entry("UserAuth_222")])],
                ),
                &snap(
                    &[MU],
                    vec![(MU, c, vec![entry("DEFAULT"), entry("UserAuth_111")])],
                ),
            );
            assert!(
                plan.ops.is_empty(),
                "{:?} {:?}",
                op_lines(&plan),
                plan.notes
            );
        }

        #[test]
        fn review_a_note_about_unsent_fields_names_the_empty_route_list() {
            let c = "bgp-routing";
            let plan = planned(
                &live(
                    &[SC],
                    vec![(
                        SC,
                        c,
                        vec![json!({"folder": SC, "accept_route_over_SC": true,
                       "outbound_routes_for_services": []})],
                    )],
                ),
                &snap(
                    &[SC],
                    vec![(
                        SC,
                        c,
                        vec![json!({"folder": SC, "accept_route_over_SC": true})],
                    )],
                ),
            );
            assert!(plan.ops.is_empty());
            assert!(
                plan.notes[0].contains("outbound_routes_for_services"),
                "{:?}",
                plan.notes
            );
        }

        /// The API was seen to store an empty route list for a PUT without
        /// the key, but never to clear a list that holds entries that way.
        /// The update is planned, and a note says so.
        #[test]
        fn emptying_a_route_list_by_leaving_the_key_out_is_noted() {
            let c = "bgp-routing";
            let with = |routes: Vec<Value>| {
                json!({"folder": SC, "accept_route_over_SC": true,
                       "outbound_routes_for_services": (Value::Array(routes))})
            };
            let plan = planned(
                &live(
                    &[SC],
                    vec![(SC, c, vec![with(vec![Value::from("192.0.2.0/24")])])],
                ),
                &snap(&[SC], vec![(SC, c, vec![with(Vec::new())])]),
            );
            let Op::Update { body, .. } = only_op(&plan) else {
                panic!("an update");
            };
            assert_eq!(body, &json!({"accept_route_over_SC": true}));
            assert_eq!(
                plan.notes,
                ["Service Connections/bgp-routing/settings: the snapshot's \
                  `outbound_routes_for_services` is empty or absent and the tenant's is not; the \
                  update leaves the key out, because the API refuses an empty list there, and \
                  expects that to clear the list, which was never seen against a tenant (check \
                  the tenant afterwards)"]
            );
            // Filling an empty list, and an empty list on both sides, get
            // no such note.
            let plan = planned(
                &live(&[SC], vec![(SC, c, vec![with(Vec::new())])]),
                &snap(
                    &[SC],
                    vec![(SC, c, vec![with(vec![Value::from("192.0.2.0/24")])])],
                ),
            );
            only_op(&plan);
            assert!(plan.notes.is_empty(), "{:?}", plan.notes);
        }

        /// The fixture holds the listing as the lab tenant gave it, with an
        /// empty route list. It goes through the export and the planner, and
        /// no planned body holds the empty list.
        #[test]
        fn the_listed_routing_settings_go_through_the_export_and_the_planner() {
            let c = "bgp-routing";
            let (_, routing) = client::collection_named(c).unwrap();
            let listed = client::fixture_items(routing);
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0]["outbound_routes_for_services"], json!([]));
            let mut changed = listed[0].clone();
            changed
                .as_object_mut()
                .unwrap()
                .insert("accept_route_over_SC".to_string(), Value::from(true));
            let plan = planned(
                &live(&[SC], vec![(SC, c, listed.clone())]),
                &snap(&[SC], vec![(SC, c, vec![changed])]),
            );
            let Op::Update { body, .. } = only_op(&plan) else {
                panic!("an update");
            };
            assert!(
                body.get("outbound_routes_for_services").is_none(),
                "{body:?}"
            );
            assert_eq!(body["accept_route_over_SC"], json!(true));
            assert!(plan.notes.is_empty(), "{:?}", plan.notes);
            let same = planned(
                &live(&[SC], vec![(SC, c, listed.clone())]),
                &snap(&[SC], vec![(SC, c, listed)]),
            );
            assert!(same.ops.is_empty() && same.notes.is_empty());
        }

        /// The profiles are matched from the top and the API has no move
        /// request the tool sends, so a different order is noted.
        #[test]
        fn a_reorder_of_profiles_is_noted_and_not_planned() {
            let c = "agent-profiles";
            let plan = planned(
                &live(
                    &[MU],
                    vec![(MU, c, vec![profile("a", "any"), profile("b", "any")])],
                ),
                &snap(
                    &[MU],
                    vec![(MU, c, vec![profile("b", "any"), profile("a", "any")])],
                ),
            );
            assert!(plan.ops.is_empty(), "{:?}", plan.ops);
            assert_eq!(plan.notes.len(), 1, "{:?}", plan.notes);
            assert_eq!(
                plan.notes[0],
                "Mobile Users/agent-profiles: the order of the entries differs from snap, and \
                 scmuggler sends no move request for this collection, so the order is left as it \
                 is (reorder them by hand)"
            );
            assert!(!render(&plan).contains("the tenant matches the snapshot"));
        }

        #[test]
        fn a_signature_is_planned_under_its_threat_id() {
            let f = "Shared";
            let c = "anti-spyware-signatures";
            let signature = |n: u32, threat: &str, severity: &str| {
                json!({"id": (id(n)), "folder": f, "threat_id": threat, "threatname": "example",
                       "severity": severity})
            };
            let plan = planned(
                &live(
                    &[f],
                    vec![(
                        f,
                        c,
                        vec![signature(1, "15001", "high"), signature(2, "15002", "low")],
                    )],
                ),
                &snap(
                    &[f],
                    vec![(
                        f,
                        c,
                        vec![signature(7, "15001", "low"), signature(8, "15003", "low")],
                    )],
                ),
            );
            assert_eq!(
                op_lines(&plan),
                [
                    "update Shared/anti-spyware-signatures/15001",
                    "create Shared/anti-spyware-signatures/15003",
                    "delete Shared/anti-spyware-signatures/15002",
                ]
            );
            let ids: Vec<&str> = plan
                .ops
                .iter()
                .filter_map(|op| match op {
                    Op::Update { id, .. } | Op::Delete { id, .. } => Some(id.as_str()),
                    _ => None,
                })
                .collect();
            assert_eq!(ids, [id(1), id(2)]);
        }

        #[test]
        fn a_collection_that_is_never_written_gets_a_note_and_no_operation() {
            let c = "bandwidth-allocations";
            let allocation = |mbps: u32| json!({"name": "region", "allocated_bandwidth": mbps});
            let plans = [
                planned(
                    &live(&[RN], vec![(RN, c, vec![allocation(50)])]),
                    &snap(&[RN], vec![(RN, c, vec![allocation(100)])]),
                ),
                planned(
                    &live(&[RN], Vec::new()),
                    &snap(&[RN], vec![(RN, c, vec![allocation(100)])]),
                ),
                planned(
                    &live(&[RN], vec![(RN, c, vec![allocation(50)])]),
                    &snap(&[RN], Vec::new()),
                ),
            ];
            for plan in &plans {
                assert!(plan.ops.is_empty(), "{:?}", plan.ops);
                assert_eq!(
                    plan.notes,
                    [
                        "Remote Networks/bandwidth-allocations/region: scmuggler never writes \
                      bandwidth-allocations (a change provisions or removes Prisma Access \
                      infrastructure, so it is made by hand); not planned"
                    ]
                );
            }
        }

        /// A remote network names its IPsec tunnel, so the tunnel is
        /// created first and cannot be deleted while the network names it.
        #[test]
        fn a_remote_network_waits_for_its_tunnel_and_keeps_it_from_being_deleted() {
            let tunnel = named(1, "tunnel", RN);
            let network = with(named(2, "branch", RN), json!({"ipsec_tunnel": "tunnel"}));
            let both = vec![
                (RN, "ipsec-tunnels", vec![tunnel]),
                (RN, "remote-networks", vec![network.clone()]),
            ];
            let create = planned(&live(&[RN], Vec::new()), &snap(&[RN], both.clone()));
            assert_eq!(
                op_lines(&create),
                [
                    "create Remote Networks/ipsec-tunnels/tunnel",
                    "create Remote Networks/remote-networks/branch",
                ]
            );
            let problem = refused(
                &live(&[RN], both),
                &snap(&[RN], vec![(RN, "remote-networks", vec![network])]),
            );
            assert!(
                problem.contains("Remote Networks/ipsec-tunnels/tunnel")
                    && problem.contains("remote-networks/branch"),
                "{problem}"
            );
        }

        /// A bound collection is planned in its own folder only, also when
        /// both sides list other folders.
        #[test]
        fn nothing_is_planned_for_a_bound_collection_in_another_folder() {
            let plan = planned(
                &live(&["All", MU], Vec::new()),
                &snap(
                    &["All", MU],
                    vec![
                        ("All", "tunnel-profiles", vec![profile("stray", "any")]),
                        (MU, "tunnel-profiles", vec![profile("new", "any")]),
                    ],
                ),
            );
            assert_eq!(
                op_lines(&plan),
                ["create Mobile Users/tunnel-profiles/new (folder sent in the query)"]
            );
            assert!(plan.notes.is_empty(), "{:?}", plan.notes);
        }

        fn tls_setting(n: u32, profile: &str) -> Value {
            json!({"id": (id(n)), "folder": "All",
                   "general": {"ssl_tls_service_profile": profile}})
        }

        /// A settings object has no name, and the tenant's listings hold it
        /// under the key its collection gives it. The update of one is
        /// therefore seen by the delete check: the object it names after
        /// the plan is the one that cannot be deleted.
        #[test]
        fn an_updated_settings_object_keeps_the_profile_it_names_from_being_deleted() {
            let f = "All";
            let (p, q) = (named(1, "p", f), named(2, "q", f));
            let problem = refused(
                &live(
                    &[f],
                    vec![
                        (f, "tls-service-profiles", vec![p.clone(), q.clone()]),
                        (f, "general-settings", vec![tls_setting(3, "q")]),
                    ],
                ),
                &snap(
                    &[f],
                    vec![
                        (f, "tls-service-profiles", vec![q]),
                        (f, "general-settings", vec![tls_setting(3, "p")]),
                    ],
                ),
            );
            assert!(
                problem.contains(
                    "cannot delete All/tls-service-profiles/p: still referenced by \
                     All/general-settings/settings (general.ssl_tls_service_profile)"
                ),
                "{problem}"
            );
        }

        /// A deleted settings object no longer names anything, so the
        /// profile it named can be deleted after it.
        #[test]
        fn a_deleted_settings_object_lets_the_profile_it_named_be_deleted() {
            let f = "All";
            let plan = planned(
                &live(
                    &[f],
                    vec![
                        (f, "tls-service-profiles", vec![named(1, "p", f)]),
                        (f, "general-settings", vec![tls_setting(3, "p")]),
                    ],
                ),
                &snap(&[f], Vec::new()),
            );
            assert_eq!(
                op_lines(&plan),
                [
                    "delete All/general-settings/settings",
                    "delete All/tls-service-profiles/p",
                ]
            );
        }

        /// An ordered collection without a move request keeps its entries
        /// in the order they are created, so the creates follow the
        /// snapshot's order and not the names.
        #[test]
        fn creates_in_an_ordered_collection_that_is_no_rulebase_follow_the_snapshot_order() {
            let plan = planned(
                &live(&[MU], Vec::new()),
                &snap(
                    &[MU],
                    vec![(
                        MU,
                        "agent-profiles",
                        vec![
                            profile("b", "any"),
                            profile("a", "any"),
                            profile("c", "any"),
                        ],
                    )],
                ),
            );
            assert_eq!(
                op_lines(&plan),
                [
                    "create Mobile Users/agent-profiles/b (folder sent in the query)",
                    "create Mobile Users/agent-profiles/a (folder sent in the query)",
                    "create Mobile Users/agent-profiles/c (folder sent in the query)",
                ]
            );
            assert!(plan.notes.is_empty(), "{:?}", plan.notes);
        }

        /// The auto VPN clusters are not listed by folder and are stored
        /// under `All`. A cluster can name a logical router of any folder,
        /// so it is a referrer in every folder below the one it is stored
        /// under.
        #[test]
        fn a_cluster_keeps_a_router_of_a_lower_folder_from_being_deleted() {
            let router = named(1, "lr", "Kid");
            let cluster = json!({"id": (id(2)), "name": "c",
                                 "branches": [{"name": "b", "logical_router": "lr"}]});
            let tenant = || {
                live(
                    &["All", "Kid"],
                    vec![
                        ("Kid", "logical-routers", vec![router.clone()]),
                        ("All", "auto-vpn-clusters", vec![cluster.clone()]),
                    ],
                )
            };
            let problem = refused(
                &tenant(),
                &snap(
                    &["All", "Kid"],
                    vec![("All", "auto-vpn-clusters", vec![cluster.clone()])],
                ),
            );
            assert!(
                problem.contains(
                    "cannot delete Kid/logical-routers/lr: still referenced by \
                     All/auto-vpn-clusters/c (branches.logical_router)"
                ),
                "{problem}"
            );
            // Without the cluster nothing names the router.
            let plan = planned(&tenant(), &snap(&["All", "Kid"], Vec::new()));
            assert_eq!(
                op_lines(&plan),
                [
                    "delete All/auto-vpn-clusters/c",
                    "delete Kid/logical-routers/lr",
                ]
            );
            // A router of the same name in a folder that is not below `All`
            // in the tenant is none the cluster can name.
            let apart = live(
                &["All", "Kid"],
                vec![
                    ("Kid", "logical-routers", vec![router.clone()]),
                    ("All", "auto-vpn-clusters", vec![cluster.clone()]),
                ],
            );
            let wanted = snap(
                &["All", "Kid"],
                vec![("All", "auto-vpn-clusters", vec![cluster.clone()])],
            );
            let plan = planned_in(&apart, &wanted, &Tree::from_pairs(&[]));
            assert_eq!(op_lines(&plan), ["delete Kid/logical-routers/lr"]);
        }

        fn connection(n: u32, name: &str, backup: Option<&str>) -> Value {
            let base = json!({"id": (id(n)), "name": name, "region": "r"});
            match backup {
                Some(backup) => with(base, json!({"backup_SC": backup})),
                None => base,
            }
        }

        /// Two service connections can name each other as backup. No order
        /// of their creates or deletes satisfies both, and that must not
        /// fail the plan: they are planned with a note.
        #[test]
        fn two_service_connections_that_back_each_other_up_are_planned_with_a_note() {
            let c = "service-connections";
            let pair = || {
                vec![(
                    SC,
                    c,
                    vec![connection(1, "a", Some("b")), connection(2, "b", Some("a"))],
                )]
            };
            let creates = planned(&live(&[SC], Vec::new()), &snap(&[SC], pair()));
            assert_eq!(
                op_lines(&creates),
                [
                    "create Service Connections/service-connections/a (the request names no \
                     folder)",
                    "create Service Connections/service-connections/b (the request names no \
                     folder)",
                ]
            );
            assert_eq!(
                creates.notes,
                ["Service Connections/service-connections/a: it and Service \
                  Connections/service-connections/b name each other (`backup_SC`), so no order \
                  of the creates satisfies every reference; they stay in the plan in the usual \
                  order, and the tenant may refuse one"]
            );
            let deletes = planned(&live(&[SC], pair()), &snap(&[SC], Vec::new()));
            assert_eq!(
                op_lines(&deletes),
                [
                    "delete Service Connections/service-connections/b",
                    "delete Service Connections/service-connections/a",
                ]
            );
            assert_eq!(deletes.notes.len(), 1, "{:?}", deletes.notes);
            assert!(
                deletes.notes[0].contains("no order of the deletes satisfies every reference"),
                "{:?}",
                deletes.notes
            );
        }

        /// Without a loop the backup is still an order dependency and a
        /// referrer.
        #[test]
        fn a_backup_connection_is_created_first_and_kept_while_it_is_named() {
            let c = "service-connections";
            let both = vec![(
                SC,
                c,
                vec![connection(1, "a", Some("z")), connection(2, "z", None)],
            )];
            let creates = planned(&live(&[SC], Vec::new()), &snap(&[SC], both.clone()));
            assert_eq!(
                brief(&creates),
                [
                    "create Service Connections/service-connections/z",
                    "create Service Connections/service-connections/a",
                ]
            );
            assert!(creates.notes.is_empty(), "{:?}", creates.notes);
            let problem = refused(
                &live(&[SC], both),
                &snap(&[SC], vec![(SC, c, vec![connection(1, "a", Some("z"))])]),
            );
            assert!(
                problem.contains(
                    "cannot delete Service Connections/service-connections/z: still referenced \
                     by Service Connections/service-connections/a (backup_SC)"
                ),
                "{problem}"
            );
        }

        /// A loop that holds a reference of another kind still fails the
        /// plan, also when a backup reference is part of it.
        #[test]
        fn a_loop_through_a_group_still_fails_the_plan() {
            let groups = vec![(
                "All",
                "address-groups",
                vec![group(1, "a", "All", &["b"]), group(2, "b", "All", &["a"])],
            )];
            let problem = refused(&live(&["All"], Vec::new()), &snap(&["All"], groups));
            assert!(problem.contains("is part of a loop"), "{problem}");
        }

        /// The body a plan prints is the body the request carries: without
        /// `folder` where the request has it in the query or nowhere. The
        /// operation line says where the folder goes.
        #[test]
        fn the_plan_prints_the_body_as_it_is_sent() {
            let destination = json!({"id": (id(1)), "name": "d", "folder": MU,
                                     "fqdn": [{"name": "a.example.com"}]});
            let plan = planned(
                &live(
                    &["All", MU, SC],
                    vec![
                        (MU, "agent-profiles", vec![profile("kept", "any")]),
                        (SC, "bgp-routing", vec![routing(false)]),
                    ],
                ),
                &snap(
                    &["All", MU, SC],
                    vec![
                        (
                            "All",
                            "general-settings",
                            vec![setting(1, "All", "a.example.com")],
                        ),
                        (MU, "agent-profiles", vec![profile("kept", "Windows")]),
                        (MU, "forwarding-profile-destinations", vec![destination]),
                        (SC, "bgp-routing", vec![routing(true)]),
                        (SC, "service-connections", vec![connection(4, "sc", None)]),
                    ],
                ),
            );
            assert_eq!(
                render(&plan),
                "import snap (tsg tsg-src) into tenant:lab (tsg tsg-lab)\n\
                 create All/general-settings/settings\n  \
                 +folder: All\n  +general:\n  +  domain: a.example.com\n\
                 create Service Connections/service-connections/sc (the request names no folder)\n  \
                 +name: sc\n  +region: r\n\
                 update Service Connections/bgp-routing/settings (the request names no folder)\n  \
                 @@ -1 +1 @@\n  -accept_route_over_SC: false\n  +accept_route_over_SC: true\n\
                 update Mobile Users/agent-profiles/kept (folder sent in the query)\n  \
                 @@ -1,3 +1,3 @@\n   name: kept\n   os:\n  -  - any\n  +  - Windows\n\
                 create Mobile Users/forwarding-profile-destinations/d (folder sent in the query)\n  \
                 +fqdn:\n  +  - name: a.example.com\n  +name: d\n\
                 plan: 3 to create, 2 to update, 0 to move, 0 to delete\n"
            );
            for op in &plan.ops {
                let (Op::Create { at, body } | Op::Update { at, body, .. }) = op else {
                    panic!("a write");
                };
                let c = collection_named(at.collection).1;
                let sent = client::write_refusal(c, &at.folder, body);
                assert_eq!(sent, None, "{}", at.collection);
                assert_eq!(
                    body.get("folder").is_some(),
                    c.folder_in == client::FolderIn::Body,
                    "{}",
                    at.collection
                );
            }
        }

        /// A request by name cannot name an object whose name is empty or
        /// only whitespace, so such an object is noted and not planned.
        #[test]
        fn an_object_addressed_by_name_without_a_usable_name_is_not_planned() {
            let c = "tunnel-profiles";
            for name in ["", "  "] {
                let delete = planned(
                    &live(&[MU], vec![(MU, c, vec![profile(name, "any")])]),
                    &snap(&[MU], Vec::new()),
                );
                let create = planned(
                    &live(&[MU], Vec::new()),
                    &snap(&[MU], vec![(MU, c, vec![profile(name, "any")])]),
                );
                let update = planned(
                    &live(&[MU], vec![(MU, c, vec![profile(name, "any")])]),
                    &snap(&[MU], vec![(MU, c, vec![profile(name, "Windows")])]),
                );
                for plan in [&delete, &create, &update] {
                    assert!(plan.ops.is_empty(), "{name:?}: {:?}", plan.ops);
                    assert_eq!(
                        plan.notes,
                        [format!(
                            "Mobile Users/tunnel-profiles/{name}: its name is empty, and a request \
                             for tunnel-profiles names its object by name; not planned"
                        )],
                        "{name:?}"
                    );
                    assert!(!render(plan).contains("the tenant matches the snapshot"));
                }
            }
            // An object that is addressed by id needs no name for a delete.
            let plan = planned(
                &live(&[MU], vec![(MU, "tags", vec![tag(1, " ", MU)])]),
                &snap(&[MU], Vec::new()),
            );
            assert_eq!(brief(&plan), ["delete Mobile Users/tags/ "]);
        }

        /// `--map-folder` does not carry a bound collection to another
        /// folder. Data that is left out this way gets a note, so the plan
        /// cannot say that the tenant matches the snapshot.
        #[test]
        fn a_bound_collection_of_a_renamed_folder_is_noted_and_not_planned() {
            let renamed = snap(
                &[MU],
                vec![(MU, "agent-profiles", vec![profile("x", "any")])],
            )
            .renamed(&[(MU.to_string(), "Lab".to_string())])
            .unwrap();
            let plan = planned(&live(&["Lab"], Vec::new()), &renamed);
            assert!(plan.ops.is_empty(), "{:?}", plan.ops);
            assert_eq!(
                plan.notes,
                ["Lab/agent-profiles: snap holds this folder under another name (--map-folder), \
                  and this collection exists only in the folder `Mobile Users`, not compared"]
            );
            assert!(render(&plan)
                .ends_with("nothing to do in what was planned; 1 marked `?` not planned\n"));

            // The tenant's own objects of that collection are noted too.
            let onto = snap(&["Lab"], Vec::new())
                .renamed(&[("Lab".to_string(), MU.to_string())])
                .unwrap();
            let tenant = live(
                &[MU],
                vec![(MU, "agent-profiles", vec![profile("x", "any")])],
            );
            let plan = planned(&tenant, &onto);
            assert!(plan.ops.is_empty(), "{:?}", plan.ops);
            assert_eq!(plan.notes.len(), 1, "{:?}", plan.notes);
            assert!(plan.notes[0].starts_with("Mobile Users/agent-profiles: snap holds"));
        }

        /// A fake tenant that lists `folders` and answers the listings of
        /// shaped collections with `answers`, in request order.
        fn shaped_tenant(
            folders: &[(&str, &str)],
            answers: &[(&'static str, Vec<Value>)],
        ) -> (ScmClient, FakeTransport) {
            let (client, t) = client_reading(folders, &[], &Vec::new());
            for (name, items) in answers {
                let c = collection_named(name).1;
                t.respond_shaped_for(c.name, 200, &client::answer_of(c, items));
            }
            (client, t)
        }

        fn shaped_paths(t: &FakeTransport) -> Vec<String> {
            t.shaped_requests()
                .iter()
                .map(|r| {
                    let path = r.url.split('?').next().unwrap();
                    path.rsplit('/').next().unwrap().to_string()
                })
                .collect()
        }

        /// A snapshot that holds one bound collection: the other folders of
        /// the tenant were asked nothing, and the plan must not say that
        /// the tenant refused them.
        #[test]
        fn an_import_of_a_bound_collection_alone_does_not_call_other_folders_refused() {
            let base = Scratch::new("import-bound-alone");
            let dir = base.join("snap");
            let folders = &[("All", ""), (RN, "All"), ("Branch", "All")];
            let kept = named(1, "kept", RN);
            let (mut exporter, _) =
                shaped_tenant(folders, &[("remote-networks", vec![kept.clone()])]);
            export::export_of(&mut exporter, "tsg-src", &dir, &[], &["remote-networks"]).unwrap();

            let extra = named(2, "extra", RN);
            let (importer, t) = shaped_tenant(
                folders,
                &[
                    ("remote-networks", vec![kept, extra]),
                    ("sites", Vec::new()),
                ],
            );
            let (result, out, _) = run_with(&dir, &[], false, Some(importer));
            result.unwrap();
            assert_eq!(
                out,
                format!(
                    "import {0} (tsg tsg-src) into tenant:lab (tsg tsg-lab)\n\
                     delete Remote Networks/remote-networks/extra\n\
                     ? tenant setup: not exported to {0} (written before tenant-level config \
                     was exported, or limited with --folder), not compared\n\
                     plan: 0 to create, 0 to update, 0 to move, 1 to delete; 1 marked `?` not \
                     planned\n",
                    dir.display()
                )
            );
            assert_eq!(shaped_paths(&t), ["remote-networks", "sites"]);
            assert_eq!(
                t.all_requests().len(),
                27 + UNSEEN_ASKED,
                "token, folders, two listings, two AIRS listings, labels, snippets, one \
                 listing of each of the 19 collections of the product APIs of item 26, and one \
                 of each API of item 27 that needs no region"
            );
        }

        /// The collections that can name an object the plan may delete are
        /// read also when they are shaped ones: a remote network keeps its
        /// tunnel although the snapshot holds tunnels alone.
        #[test]
        fn a_snapshot_of_tunnels_alone_reads_the_shaped_collections_that_name_a_tunnel() {
            let base = Scratch::new("import-tunnels-alone");
            let dir = base.join("snap");
            let folders = &[(RN, "")];
            let listing = |items: Vec<Value>| {
                let total = items.len();
                json!({"data": items, "total": total}).to_string()
            };
            let (mut exporter, t) = client_reading(folders, &[], &Vec::new());
            t.respond(200, &listing(Vec::new()));
            export::export_of(&mut exporter, "tsg-src", &dir, &[], &["ipsec-tunnels"]).unwrap();

            let network = with(named(2, "branch", RN), json!({"ipsec_tunnel": "tunnel"}));
            let (importer, t) = shaped_tenant(folders, &[("remote-networks", vec![network])]);
            t.respond(200, &listing(vec![named(1, "tunnel", RN)]));
            let (result, _, _) = run_with(&dir, &[], false, Some(importer));
            let problem = result.unwrap_err().to_string();
            assert!(
                problem.contains(
                    "cannot delete Remote Networks/ipsec-tunnels/tunnel: still referenced by \
                     Remote Networks/remote-networks/branch (ipsec_tunnel)"
                ),
                "{problem}"
            );
            assert_eq!(shaped_paths(&t), ["remote-networks"]);
            assert_eq!(
                t.all_requests().len(),
                27 + UNSEEN_ASKED,
                "token, folders, two listings, two AIRS listings, labels, snippets, one \
                 listing of each of the 19 collections of the product APIs of item 26, and one \
                 of each API of item 27 that needs no region"
            );
        }

        /// `--map-folder Shared="Prisma Access"` names the folder as the
        /// tenant lists it. The folder keeps its config name in the end, so
        /// the collections that are bound to it are compared.
        #[test]
        fn a_folder_mapped_to_its_listed_name_keeps_its_bound_collections() {
            let base = Scratch::new("import-map-listed-bound");
            let dir = base.join("snap");
            let folders = &[("Prisma Access", "")];
            let server = json!({"id": (id(1)), "name": "dns", "domain_name": ["example.com"]});
            let source: Files = vec![("Shared", "internal-dns-servers", vec![server])];
            let (mut exporter, _) = client_reading(folders, &["Shared"], &source);
            export::export(&mut exporter, "tsg-src", &dir, &[]).unwrap();

            let (importer, _) = client_reading(folders, &["Shared"], &Vec::new());
            let (result, out, _) = run_with(&dir, &["Shared=Prisma Access"], false, Some(importer));
            result.unwrap();
            assert!(
                out.contains(
                    "create Shared/internal-dns-servers/dns (the request names no folder)\n"
                ),
                "{out}"
            );
            assert!(
                out.ends_with("plan: 1 to create, 0 to update, 0 to move, 0 to delete\n"),
                "{out}"
            );
        }

        const TREE: &[(&str, &str)] = &[("All", ""), (MU, "All"), (SC, "All")];

        fn body_of(request: &crate::http::Request) -> String {
            String::from_utf8(request.body.clone()).unwrap()
        }

        /// One apply with a write of each kind: by id, by name, and of the
        /// whole object, with the folder in the body, in the query, or
        /// nowhere. The plan is complete on stdout before the first one.
        #[test]
        fn an_apply_prints_the_plan_and_then_sends_each_shape_with_its_own_request() {
            let base = Scratch::new("apply-shapes");
            let snap_dir = base.join("snap");
            let destination = json!({"id": (id(30)), "name": "new", "folder": MU, "fqdn": [{"name": "a.example.com"}]});
            let source: Files = vec![
                (
                    "All",
                    "general-settings",
                    vec![setting(1, "All", "a.example.com")],
                ),
                (MU, "agent-profiles", vec![profile("kept", "Windows")]),
                (MU, "forwarding-profile-destinations", vec![destination]),
                (SC, "bgp-routing", vec![routing(true)]),
            ];
            let (mut exporter, _) = client(TREE, &source);
            export::export(&mut exporter, "tsg-src", &snap_dir, &[]).unwrap();

            let target: Files = vec![
                (MU, "agent-profiles", vec![profile("kept", "any")]),
                (MU, "tunnel-profiles", vec![profile("gone", "any")]),
                (SC, "bgp-routing", vec![routing(false)]),
            ];
            let (importer, t) = client(TREE, &target);
            let reads = t.shaped_requests().len();
            assert_eq!(reads, 0, "nothing is read before the import runs");
            t.respond_shaped_for(
                "general-settings",
                201,
                &json!({"id": (id(50))}).to_string(),
            )
            .respond_shaped_for("bgp-routing", 200, "{}")
            .respond_shaped_for("agent-profiles", 200, "{}")
            .respond_shaped_for(
                "forwarding-profile-destinations",
                201,
                &json!({"id": (id(51))}).to_string(),
            )
            .respond_shaped_for("tunnel-profiles", 200, "{}");

            let (result, out, _) = apply_with(&snap_dir, Consent::Yes, importer, &t);
            result.unwrap();

            let text = out.text();
            let first_send = text.find("sending ").expect("a sending line");
            let plan = &text[..first_send];
            for line in [
                "create All/general-settings/settings\n",
                "update Service Connections/bgp-routing/settings (the request names no folder)\n",
                "update Mobile Users/agent-profiles/kept (folder sent in the query)\n",
                "create Mobile Users/forwarding-profile-destinations/new (folder sent in the \
                 query)\n",
                "delete Mobile Users/tunnel-profiles/gone\n",
                "plan: 2 to create, 2 to update, 0 to move, 1 to delete\n",
            ] {
                assert!(plan.contains(line), "{line}: {plan}");
            }
            assert_eq!(out.writes_sent_by(first_send), 0, "the plan comes first");
            assert!(
                text.ends_with(&format!("applied all 5 operation(s). {PUSH_NOTE}")),
                "{text}"
            );

            let requests = t.shaped_requests();
            let writes: Vec<&crate::http::Request> = requests
                .iter()
                .filter(|r| r.method != Method::Get)
                .collect();
            let sent: Vec<(Method, &str, String)> = writes
                .iter()
                .map(|r| (r.method, path_of(&r.url), body_of(r)))
                .collect();
            assert_eq!(
                sent,
                [
                    (
                        Method::Post,
                        "/config/device/v1/general-settings",
                        json!({"folder": "All", "general": {"domain": "a.example.com"}}).to_string()
                    ),
                    (
                        Method::Put,
                        "/config/deployment/v1/bgp-routing",
                        json!({"accept_route_over_SC": true}).to_string()
                    ),
                    (
                        Method::Put,
                        "/config/mobile-agent/v1/agent-profiles?folder=Mobile%20Users",
                        json!({"name": "kept", "os": ["Windows"]}).to_string()
                    ),
                    (
                        Method::Post,
                        "/config/mobile-agent/v1/forwarding-profile-destinations?folder=Mobile%20Users",
                        json!({"fqdn": [{"name": "a.example.com"}], "name": "new"}).to_string()
                    ),
                    (
                        Method::Delete,
                        "/config/mobile-agent/v1/tunnel-profiles?name=gone&folder=Mobile%20Users",
                        String::new()
                    ),
                ]
            );
            assert!(writes.iter().all(|r| !r.retry_safe));
            // Every read of a shaped collection came before the first write.
            let first_write = requests
                .iter()
                .position(|r| r.method != Method::Get)
                .unwrap();
            assert!(requests[first_write..]
                .iter()
                .all(|r| r.method != Method::Get));
        }

        /// A failed write of a shaped collection stops the run like any
        /// other, and what follows is not sent.
        #[test]
        fn a_refused_replace_stops_the_apply_and_nothing_after_it_is_sent() {
            let base = Scratch::new("apply-shapes-stop");
            let snap_dir = base.join("snap");
            let source: Files = vec![
                (MU, "tunnel-profiles", vec![profile("new", "any")]),
                (SC, "bgp-routing", vec![routing(true)]),
            ];
            let (mut exporter, _) = client(TREE, &source);
            export::export(&mut exporter, "tsg-src", &snap_dir, &[]).unwrap();
            let target: Files = vec![(SC, "bgp-routing", vec![routing(false)])];
            let (importer, t) = client(TREE, &target);
            let denied = r#"{"_errors":[{"code":"E007","message":"denied"}]}"#;
            t.respond_shaped_for("bgp-routing", 403, denied);

            let (result, out, _) = apply_with(&snap_dir, Consent::Yes, importer, &t);

            let e = result.unwrap_err().to_string();
            assert!(e.contains("stopped at operation 1 of 2"), "{e}");
            let text = out.text();
            assert!(
                text.contains("FAILED update Service Connections/bgp-routing/settings"),
                "{text}"
            );
            assert!(
                text.contains("not sent: create Mobile Users/tunnel-profiles/new"),
                "{text}"
            );
            let writes = t
                .shaped_requests()
                .iter()
                .filter(|r| r.method != Method::Get)
                .count();
            assert_eq!(writes, 1);
        }

        #[test]
        fn an_apply_takes_a_list_answer_and_sends_no_create_for_a_server_named_entry() {
            let base = Scratch::new("apply-item-22");
            let snap_dir = base.join("snap");
            let auth = "mobile-agent-authentication-settings";
            let entry = |name: &str, message: &str| {
                json!({"name": name, "folder": MU, "os": "Any",
                       "authentication_profile": "local", "authentication_message": message})
            };
            let routes = |accept: bool| {
                json!({"folder": SC, "accept_route_over_SC": accept,
                       "outbound_routes_for_services": []})
            };
            let source: Files = vec![
                (MU, "tunnel-profiles", vec![profile("new", "any")]),
                (MU, auth, vec![entry("kept", "b"), entry("new", "c")]),
                (SC, "bgp-routing", vec![routes(true)]),
            ];
            let (mut exporter, _) = client(TREE, &source);
            export::export(&mut exporter, "tsg-src", &snap_dir, &[]).unwrap();
            let target: Files = vec![
                (MU, auth, vec![entry("kept", "a"), entry("gone", "a")]),
                (SC, "bgp-routing", vec![routes(false)]),
            ];
            let (importer, t) = client(TREE, &target);
            t.respond_shaped_for("bgp-routing", 200, "{}")
                .respond_shaped_for(auth, 200, r#"[{"name": "kept", "folder": "Mobile Users"}]"#)
                .respond_shaped_for(
                    "tunnel-profiles",
                    201,
                    r#"[{"name": "new", "folder": "Mobile Users", "os": ["any"]}]"#,
                );

            let (result, out, _) = apply_with(&snap_dir, Consent::Yes, importer, &t);
            result.unwrap();

            let text = out.text();
            assert!(text.contains("applied all 3 operation(s)"), "{text}");
            assert!(!text.contains("UNREAD"), "{text}");
            assert!(
                text.contains(
                    "? Mobile Users/mobile-agent-authentication-settings/new: the API gives a new entry"
                ),
                "{text}"
            );
            assert!(
                text.contains("? Mobile Users/mobile-agent-authentication-settings/gone: ")
                    && text.contains("this may be that entry made by hand; not deleted"),
                "{text}"
            );
            let requests = t.shaped_requests();
            let sent: Vec<(Method, &str, String)> = requests
                .iter()
                .filter(|r| r.method != Method::Get)
                .map(|r| (r.method, path_of(&r.url), body_of(r)))
                .collect();
            assert_eq!(
                sent,
                [
                    (
                        Method::Put,
                        "/config/deployment/v1/bgp-routing",
                        json!({"accept_route_over_SC": true}).to_string()
                    ),
                    (
                        Method::Put,
                        "/config/mobile-agent/v1/authentication-settings?folder=Mobile%20Users",
                        json!({"authentication_message": "b", "authentication_profile": "local",
                               "name": "kept", "os": "Any"})
                        .to_string()
                    ),
                    (
                        Method::Post,
                        "/config/mobile-agent/v1/tunnel-profiles?folder=Mobile%20Users",
                        json!({"name": "new", "os": ["any"]}).to_string()
                    ),
                ]
            );
        }
    }

    mod item_20 {
        use super::*;
        use crate::snapshot::{SnippetEntry, Snippets, TenantEntry};

        /// One side of an import with the data item 20 added: the files of
        /// its snippets and the folder, snippet, and label definitions.
        #[derive(Default, Clone)]
        struct Side {
            /// Folder names with their parents, parents first.
            folders: Vec<(&'static str, &'static str)>,
            files: Files,
            attached: Vec<(&'static str, Vec<&'static str>)>,
            /// The snippets the side holds, each with its files.
            snippets: Vec<(&'static str, Files2)>,
            /// The snippet definitions, or `None` for a side without the
            /// setup data.
            definitions: Option<Vec<Value>>,
            labels: Vec<Value>,
            /// Fields to add to the definition of a folder.
            folder_extra: Vec<(&'static str, Value)>,
            /// Collections the side did not list for a folder.
            unavailable: Vec<(&'static str, &'static str)>,
            /// Collections the side holds next to the default ones.
            on_request: Vec<&'static str>,
            /// The snippets the side is limited to (`snippet_filter`): it
            /// then defines only these, and holds no other tenant-level data.
            limited_to: Vec<&'static str>,
            /// With `limited_to`, the side holds no folder, as an export
            /// with `--snippet` alone does.
            no_folders: bool,
        }

        type Files2 = Vec<(&'static str, Vec<Value>)>;

        fn custom(n: u32, name: &str) -> Value {
            json!({"id": (id(n)), "name": name, "description": "d"})
        }

        fn predefined(n: u32, name: &str) -> Value {
            json!({"id": (id(n)), "name": name, "type": "predefined"})
        }

        fn in_snippet(mut value: Value, snippet: &str) -> Value {
            let fields = value.as_object_mut().unwrap();
            fields.remove("folder");
            fields.insert("snippet".to_string(), Value::from(snippet));
            value
        }

        impl Side {
            fn build(&self, shown: &str, tsg: &str) -> (Snapshot, IdMap) {
                let names: Vec<&str> = match self.no_folders {
                    true => Vec::new(),
                    false => self.folders.iter().map(|(n, _)| *n).collect(),
                };
                let mut m = manifest(tsg, &names);
                m.snippet_filter = self.limited_to.iter().map(|n| n.to_string()).collect();
                for (folder, collection) in &self.unavailable {
                    let entry = m.folders.iter_mut().find(|e| e.name == *folder);
                    entry.unwrap().unavailable.push(collection.to_string());
                }
                let extra = |c: &&Collection| self.on_request.contains(&c.name);
                let extra: Vec<&Collection> = client::all_collections().filter(extra).collect();
                m.collections
                    .extend(extra.iter().map(|c| c.name.to_string()));
                let all: Vec<&Collection> = client::default_collections().collect();
                let held = client::snippet_collections(&all);
                m.snippets = Some(Snippets {
                    attached: self
                        .attached
                        .iter()
                        .map(|(f, s)| (f.to_string(), s.iter().map(|n| n.to_string()).collect()))
                        .collect(),
                    exported: self
                        .snippets
                        .iter()
                        .map(|(n, _)| SnippetEntry {
                            name: n.to_string(),
                            dir: n.to_string(),
                        })
                        .collect(),
                    skipped: Vec::new(),
                    collections: held.iter().map(|c| c.name.to_string()).collect(),
                });
                let mut ids = IdMap::default();
                let mut canonical: Vec<(String, &'static str, Vec<Value>)> = Vec::new();
                for (snippet, files) in &self.snippets {
                    for c in &held {
                        let found = files.iter().find(|(n, _)| *n == c.name);
                        let items = found.map(|(_, items)| items.clone()).unwrap_or_default();
                        ids.record(c.name, "", &items);
                        let dir = snapshot::snippet_dir(snippet);
                        canonical.push((dir, c.name, snapshot::canonicalize(items, c)));
                    }
                }
                for folder in &m.folders {
                    for c in client::default_collections().chain(extra.iter().copied()) {
                        if folder.unavailable.iter().any(|u| u == c.name) {
                            continue;
                        }
                        let found = self
                            .files
                            .iter()
                            .find(|(f, n, _)| *f == folder.name && *n == c.name);
                        let items = found.map(|(_, _, i)| i.clone()).unwrap_or_default();
                        let (markers, others): (Vec<Value>, Vec<Value>) = items
                            .iter()
                            .cloned()
                            .partition(|i| c.ordered && m.is_marker(i, &folder.name));
                        ids.record(c.name, &folder.name, &others);
                        ids.record_markers(c.name, &folder.name, &markers);
                        let items = snapshot::canonicalize(items, c);
                        canonical.push((folder.dir.clone(), c.name, items));
                    }
                }
                if let Some(definitions) = &self.definitions {
                    let folders: Vec<Value> = self
                        .folders
                        .iter()
                        .enumerate()
                        .map(|(i, (name, parent))| {
                            let mut f = json!({"id": (id(900 + i as u32)), "name": (*name),
                                               "parent": (*parent), "type": "container",
                                               "description": "", "labels": []});
                            let attached = self.attached.iter().find(|(f, _)| f == name);
                            let fields = f.as_object_mut().unwrap();
                            if let Some((_, snippets)) = attached {
                                let list = snippets.iter().map(|s| Value::from(*s)).collect();
                                fields.insert("snippets".to_string(), Value::Array(list));
                            }
                            for (folder, extra) in &self.folder_extra {
                                if folder == name {
                                    for (k, v) in extra.as_object().unwrap() {
                                        fields.insert(k.clone(), v.clone());
                                    }
                                }
                            }
                            f
                        })
                        .collect();
                    let api = &scope::SETUP;
                    let mut raw = vec![
                        ("labels", self.labels.clone()),
                        ("snippets", definitions.clone()),
                        ("folders", folders),
                    ];
                    if !self.limited_to.is_empty() {
                        raw.retain(|(name, _)| *name == "snippets");
                        let named = |v: &Value| {
                            let name = v.get("name").and_then(Value::as_str);
                            name.is_some_and(|n| self.limited_to.contains(&n))
                        };
                        raw[0].1.retain(named);
                    }
                    let listed_collections: Vec<String> =
                        raw.iter().map(|(name, _)| name.to_string()).collect();
                    for (name, items) in raw {
                        let c = api.collection(name).unwrap();
                        for listed in items.iter().filter_map(|i| c.listed(i)) {
                            ids.record_tenant(api.name, c.name, listed);
                        }
                        let dir = snapshot::tenant_dir(api.name);
                        canonical.push((dir, c.name, c.canonicalize(items)));
                    }
                    m.tenant = Some(vec![TenantEntry {
                        api: api.name.to_string(),
                        collections: listed_collections,
                        unavailable: Vec::new(),
                    }]);
                }
                let pulled = Pulled {
                    manifest: m,
                    files: canonical,
                    ids: IdMap::default(),
                    tree: Tree::default(),
                    warnings: Vec::new(),
                    tenant_warnings: Vec::new(),
                    refused_parents: Vec::new(),
                };
                (Snapshot::pulled(shown, pulled), ids)
            }

            fn tree(&self) -> Tree {
                Tree::from_pairs(&self.folders)
            }
        }

        fn planned(live: &Side, snap: &Side) -> Plan {
            let (tenant, ids) = live.build("tenant:lab", "tsg-lab");
            let (wanted, _) = snap.build("snap", "tsg-src");
            plan(&tenant, &wanted, &ids, &live.tree()).unwrap()
        }

        fn refused(live: &Side, snap: &Side) -> String {
            let (tenant, ids) = live.build("tenant:lab", "tsg-lab");
            let (wanted, _) = snap.build("snap", "tsg-src");
            plan(&tenant, &wanted, &ids, &live.tree())
                .unwrap_err()
                .to_string()
        }

        /// What a plan line calls each operation.
        fn lines(plan: &Plan) -> Vec<String> {
            plan.ops.iter().map(describe).collect()
        }

        fn base() -> Side {
            Side {
                folders: vec![("All", ""), ("Shared", "All")],
                definitions: Some(vec![custom(50, "mine"), predefined(51, "best-practice")]),
                attached: vec![("All", vec!["mine"])],
                ..Side::default()
            }
        }

        fn snippet_tag(n: u32, name: &str, color: &str) -> Value {
            json!({"id": (id(n)), "name": name, "snippet": "mine", "color": color})
        }

        fn snippet_rule(n: u32, name: &str) -> Value {
            in_snippet(rule(n, name, "x"), "mine")
        }

        #[test]
        fn the_objects_and_rules_of_a_custom_snippet_are_written_like_folder_config() {
            let mut live = base();
            live.snippets = vec![(
                "mine",
                vec![
                    (
                        "tags",
                        vec![snippet_tag(1, "kept", "Red"), snippet_tag(2, "gone", "Red")],
                    ),
                    (
                        "security-rules",
                        vec![snippet_rule(3, "a"), snippet_rule(4, "b")],
                    ),
                ],
            )];
            let mut snap = base();
            snap.snippets = vec![(
                "mine",
                vec![
                    (
                        "tags",
                        vec![snippet_tag(1, "kept", "Blue"), snippet_tag(9, "new", "Red")],
                    ),
                    (
                        "security-rules",
                        vec![
                            snippet_rule(4, "b"),
                            snippet_rule(8, "c"),
                            snippet_rule(3, "a"),
                        ],
                    ),
                ],
            )];
            let plan = planned(&live, &snap);
            assert_eq!(
                lines(&plan),
                [
                    "update snippet mine/tags/kept",
                    "create snippet mine/tags/new",
                    "create snippet mine/security-rules/c",
                    "move snippet mine/security-rules/c: after b",
                    "move snippet mine/security-rules/a: after c",
                    "delete snippet mine/tags/gone",
                ]
            );
            assert_eq!(plan.notes, Vec::<String>::new());
            let text = render(&plan);
            assert!(
                text.contains(
                    "create snippet mine/tags/new\n  +color: Red\n  +name: new\n  +snippet: mine\n"
                ),
                "{text}"
            );
            // The ids are the ones the snippet's own listing gave.
            let Op::Update { id: sent, .. } = &plan.ops[0] else {
                panic!("an update comes first");
            };
            assert_eq!(*sent, id(1));
            let Op::Delete { id: sent, .. } = &plan.ops[5] else {
                panic!("the delete comes last");
            };
            assert_eq!(*sent, id(2));
        }

        #[test]
        fn a_snippet_rule_is_moved_to_the_top_of_the_snippets_rules() {
            let rules = |order: [usize; 3]| -> Files2 {
                let all = [
                    snippet_rule(3, "a"),
                    snippet_rule(4, "b"),
                    snippet_rule(5, "c"),
                ];
                vec![(
                    "security-rules",
                    order.iter().map(|i| all[*i].clone()).collect(),
                )]
            };
            let mut live = base();
            live.snippets = vec![("mine", rules([0, 1, 2]))];
            let mut snap = base();
            snap.snippets = vec![("mine", rules([2, 0, 1]))];
            let plan = planned(&live, &snap);
            assert_eq!(
                render(&plan).lines().nth(1),
                Some("move   snippet mine/security-rules/c: to the top of the snippet's rules")
            );
            assert_eq!(plan.ops.len(), 1);
        }

        #[test]
        fn a_predefined_snippet_and_one_without_a_definition_are_never_written() {
            let held = |name: &'static str, color: &str| {
                let tag = json!({"id": (id(1)), "name": "t", "snippet": name, "color": color});
                vec![(name, vec![("tags", vec![tag])])]
            };
            let mut live = base();
            live.attached = vec![("All", vec!["best-practice"])];
            live.snippets = held("best-practice", "Red");
            let mut snap = live.clone();
            snap.snippets = held("best-practice", "Blue");
            let plan = planned(&live, &snap);
            assert!(plan.ops.is_empty());
            assert_eq!(
                plan.notes,
                [
                    "snippet best-practice/tags: 1 difference(s) between the tenant and snap; \
                     scmuggler writes only into a snippet that is not predefined or read-only \
                     and whose definition it read from the tenant, so nothing is planned for \
                     them"
                ]
            );

            // The same change in a custom snippet whose definition the
            // tenant side did not read (an import limited with --collection).
            let mut live = base();
            live.snippets = held("mine", "Red");
            let mut snap = live.clone();
            snap.snippets = held("mine", "Blue");
            live.definitions = None;
            snap.definitions = None;
            let plan = planned(&live, &snap);
            assert!(plan.ops.is_empty());
            assert_eq!(
                plan.notes,
                [
                    "snippet mine/tags: 1 difference(s) between the tenant and snap; scmuggler \
                     writes only into a snippet that is not predefined or read-only and whose \
                     definition it read from the tenant, so nothing is planned for them"
                ]
            );
        }

        #[test]
        fn a_snippet_the_tenant_lacks_is_created_before_the_objects_in_it() {
            let live = Side {
                attached: Vec::new(),
                definitions: Some(vec![predefined(51, "best-practice")]),
                ..base()
            };
            let mut snap = base();
            snap.attached = Vec::new();
            snap.snippets = vec![(
                "mine",
                vec![
                    ("tags", vec![snippet_tag(1, "t", "Red")]),
                    (
                        "security-rules",
                        vec![snippet_rule(4, "b"), snippet_rule(3, "a")],
                    ),
                ],
            )];
            // The rules of a new snippet are created in the snapshot's
            // order, each below the one before, and need no move.
            let plan = planned(&live, &snap);
            assert_eq!(
                lines(&plan),
                [
                    "create tenant setup/snippets/mine",
                    "create snippet mine/tags/t",
                    "create snippet mine/security-rules/b",
                    "create snippet mine/security-rules/a",
                ]
            );
            assert_eq!(plan.notes, Vec::<String>::new());
            let Op::Create { body, .. } = &plan.ops[0] else {
                panic!("the snippet is created first");
            };
            assert_eq!(*body, json!({"name": "mine", "description": "d"}));
            // Whether a setup write waits for a push was never verified, and
            // the plan says so.
            let text = render(&plan);
            assert!(!text.contains("not candidate config"), "{text}");
            assert!(
                text.contains(
                    "\nnote: it is not known whether the operations on tenant setup are \
                     candidate config that needs a push; each one may be in effect as soon as it \
                     is applied\nplan: 4 to create"
                ),
                "{text}"
            );
        }

        #[test]
        fn a_snippet_object_that_a_folder_object_names_is_not_deleted() {
            let shared_copy = json!({"id": (id(1)), "name": "st", "folder": "All",
                                     "snippet": "mine", "color": "Red"});
            let user = json!({"id": (id(5)), "name": "a", "folder": "Shared",
                              "ip_netmask": "192.0.2.1/32", "tag": ["st"]});
            let mut live = base();
            live.snippets = vec![("mine", vec![("tags", vec![snippet_tag(1, "st", "Red")])])];
            live.files = vec![
                ("All", "tags", vec![shared_copy.clone()]),
                ("Shared", "tags", vec![shared_copy]),
                ("Shared", "addresses", vec![user.clone()]),
            ];
            let mut snap = base();
            snap.snippets = vec![("mine", Vec::new())];
            snap.files = vec![("Shared", "addresses", vec![user])];
            let problem = refused(&live, &snap);
            assert!(
                problem.contains(
                    "cannot delete snippet mine/tags/st: still referenced by \
                     Shared/addresses/a (tag)"
                ),
                "{problem}"
            );

            // A rule of the snippet itself is a referrer too.
            let mut live = base();
            let uses = with(snippet_rule(3, "r"), json!({"tag": ["st"]}));
            live.snippets = vec![(
                "mine",
                vec![
                    ("tags", vec![snippet_tag(1, "st", "Red")]),
                    ("security-rules", vec![uses.clone()]),
                ],
            )];
            let mut snap = base();
            snap.snippets = vec![("mine", vec![("security-rules", vec![uses])])];
            let problem = refused(&live, &snap);
            assert!(
                problem.contains(
                    "cannot delete snippet mine/tags/st: still referenced by snippet \
                     mine/security-rules/r (tag)"
                ),
                "{problem}"
            );
        }

        #[test]
        fn a_folder_object_is_created_after_the_snippet_object_it_names() {
            let mut live = base();
            live.snippets = vec![("mine", Vec::new())];
            let mut snap = base();
            let st = snippet_tag(1, "st", "Red");
            let copy = json!({"id": (id(1)), "name": "st", "folder": "All", "snippet": "mine",
                              "color": "Red"});
            let user = json!({"id": (id(5)), "name": "a", "folder": "Shared",
                              "ip_netmask": "192.0.2.1/32", "tag": ["st"]});
            snap.snippets = vec![("mine", vec![("tags", vec![st])])];
            snap.files = vec![
                ("All", "tags", vec![copy.clone()]),
                ("Shared", "tags", vec![copy]),
                ("Shared", "addresses", vec![user]),
            ];
            let plan = planned(&live, &snap);
            assert_eq!(
                lines(&plan),
                ["create snippet mine/tags/st", "create Shared/addresses/a"],
                "the address ranks first, and waits for the tag it carries"
            );
            assert_eq!(plan.notes, Vec::<String>::new());
        }

        #[test]
        fn a_folder_the_tenant_lacks_is_created_with_the_objects_and_rules_in_it() {
            let live = base();
            let mut snap = base();
            snap.folders.push(("New", "Shared"));
            snap.folders.push(("Deeper", "New"));
            snap.attached.push(("New", vec!["mine"]));
            let inherited = tag(1, "from-all", "All");
            snap.files = vec![
                ("All", "tags", vec![inherited.clone()]),
                ("Shared", "tags", vec![inherited.clone()]),
                // What the new folder inherits is no change: the tag of
                // `All`, and an object of a snippet attached further up.
                (
                    "New",
                    "tags",
                    vec![
                        inherited.clone(),
                        json!({"name": "seen-everywhere", "snippet": "predefined"}),
                        tag(2, "own", "New"),
                    ],
                ),
                (
                    "New",
                    "security-rules",
                    vec![
                        marker(7, "mine", "New"),
                        rule(3, "r1", "New"),
                        rule(4, "r2", "New"),
                    ],
                ),
                (
                    "Deeper",
                    "tags",
                    vec![inherited.clone(), tag(2, "own", "New")],
                ),
            ];
            let mut live = live;
            live.files = vec![
                ("All", "tags", vec![inherited.clone()]),
                ("Shared", "tags", vec![inherited]),
            ];
            let plan = planned(&live, &snap);
            assert_eq!(
                lines(&plan),
                [
                    "create tenant setup/folders/New",
                    "create tenant setup/folders/Deeper",
                    "create New/tags/own",
                    "create New/security-rules/r1",
                    "create New/security-rules/r2",
                ]
            );
            assert_eq!(plan.notes, Vec::<String>::new());
            let Op::Create { body, .. } = &plan.ops[0] else {
                panic!("the folder is created first");
            };
            assert_eq!(
                *body,
                json!({"name": "New", "parent": "Shared", "description": "", "labels": [],
                       "snippets": ["mine"]})
            );
        }

        /// The marker of a snippet that comes with a new folder has no id
        /// yet, so no rule can be moved next to it. A rule the snapshot holds
        /// above that marker is created below it, and the plan says so.
        #[test]
        fn a_rule_above_the_marker_of_a_new_folder_gets_the_order_note() {
            let live = base();
            let mut snap = base();
            snap.folders.push(("New", "Shared"));
            snap.attached.push(("New", vec!["mine"]));
            snap.files = vec![(
                "New",
                "security-rules",
                vec![
                    rule(3, "above", "New"),
                    marker(7, "mine", "New"),
                    rule(4, "below", "New"),
                ],
            )];
            let plan = planned(&live, &snap);
            assert_eq!(
                lines(&plan),
                [
                    "create tenant setup/folders/New",
                    "create New/security-rules/above",
                    "create New/security-rules/below",
                ]
            );
            assert_eq!(plan.notes.len(), 1, "{:?}", plan.notes);
            assert!(
                plan.notes[0].starts_with(
                    "New/security-rules: the order of the rules differs in a way the planned \
                     moves do not change"
                ),
                "{:?}",
                plan.notes
            );
        }

        #[test]
        fn a_folder_whose_parent_the_tenant_lacks_is_noted_with_its_objects() {
            let live = Side {
                folders: vec![("All", "")],
                ..base()
            };
            let mut snap = base();
            snap.folders = vec![("All", ""), ("Lost", "Elsewhere")];
            snap.files = vec![("Lost", "tags", vec![tag(2, "own", "Lost")])];
            let plan = planned(&live, &snap);
            assert!(plan.ops.is_empty());
            assert_eq!(
                plan.notes,
                [
                    "folder Lost: in snap and not in the tenant, and this plan does not create \
                     it, so nothing is planned for its objects (create the folder, or import it \
                     into another one with --map-folder)",
                    "tenant setup/folders/Lost: its parent `Elsewhere` is not in the tenant and \
                     is not created by this plan; not planned",
                ]
            );
        }

        #[test]
        fn a_folder_is_updated_in_its_description_labels_and_custom_snippets_only() {
            let label = |n: u32, name: &str| json!({"id": (id(n)), "name": name});
            let mut live = base();
            live.folders.push(("Leaf", "Shared"));
            live.labels = vec![label(60, "old")];
            live.attached = vec![("Leaf", vec!["best-practice"])];
            live.folder_extra = vec![("Leaf", json!({"labels": ["old"]}))];
            let mut snap = base();
            snap.folders.push(("Leaf", "All"));
            snap.labels = vec![label(61, "new")];
            snap.attached = vec![("Leaf", vec!["mine"])];
            snap.folder_extra = vec![(
                "Leaf",
                json!({"labels": ["new"], "description": "now described"}),
            )];
            let plan = planned(&live, &snap);
            assert_eq!(
                lines(&plan),
                [
                    "create tenant setup/labels/new",
                    "update tenant setup/folders/Leaf",
                ]
            );
            let Op::Update {
                before,
                body,
                id: sent,
                ..
            } = &plan.ops[1]
            else {
                panic!("the folder update");
            };
            assert_eq!(*sent, id(902));
            assert_eq!(
                *before,
                json!({"name": "Leaf", "parent": "Shared", "description": "",
                       "labels": ["old"], "snippets": ["best-practice"]})
            );
            assert_eq!(
                *body,
                json!({"name": "Leaf", "parent": "Shared", "description": "now described",
                       "labels": ["new"], "snippets": ["best-practice", "mine"]}),
                "the predefined snippet stays attached and the folder stays where it is"
            );
            assert_eq!(
                plan.notes,
                [
                    "tenant setup/folders/Leaf: its `snippets` differ in a predefined snippet, \
                     which scmuggler never attaches or detaches; that part is left as it is",
                    "tenant setup/folders/Leaf: differs in `parent`, which scmuggler never \
                     changes on a folder (it is not moved or renamed); that part is left as it \
                     is",
                    "tenant setup/labels/old: in the tenant and not in snap; scmuggler never \
                     deletes a label, so it is left alone",
                ]
            );
        }

        #[test]
        fn a_custom_snippet_is_detached_with_an_empty_list() {
            let mut live = base();
            live.folders.push(("Leaf", "Shared"));
            live.attached = vec![("Leaf", vec!["mine"])];
            let mut snap = base();
            snap.folders.push(("Leaf", "Shared"));
            snap.attached = Vec::new();
            let plan = planned(&live, &snap);
            assert_eq!(lines(&plan), ["update tenant setup/folders/Leaf"]);
            let Op::Update { body, .. } = &plan.ops[0] else {
                panic!("the folder update");
            };
            assert_eq!(body.get("snippets"), Some(&json!([])));
        }

        #[test]
        fn a_folder_and_a_snippet_are_never_deleted_and_a_default_one_is_never_changed() {
            let mut live = base();
            live.folders.push(("Extra", "Shared"));
            live.definitions
                .as_mut()
                .unwrap()
                .push(custom(52, "unused"));
            live.folder_extra = vec![("All", json!({"description": "tenant text"}))];
            let mut snap = base();
            snap.definitions.as_mut().unwrap()[1] = json!({"id": (id(51)), "name": "best-practice", "type": "predefined",
                       "description": "changed"});
            let plan = planned(&live, &snap);
            assert!(plan.ops.is_empty(), "{:?}", lines(&plan));
            assert_eq!(
                plan.notes,
                [
                    "folder Extra: in the tenant and not in snap; its objects are left alone",
                    "tenant setup/snippets/best-practice: a predefined or default snippet, which \
                     scmuggler never changes; not planned",
                    "tenant setup/folders/All: a predefined or default folder, which scmuggler \
                     never changes; not planned",
                    "tenant setup/folders/Extra: in the tenant and not in snap; scmuggler never \
                     deletes a folder, so it is left alone",
                    "tenant setup/snippets/unused: in the tenant and not in snap; scmuggler never \
                     deletes a snippet, so it is left alone",
                ]
            );
        }

        #[test]
        fn a_folder_that_names_a_snippet_the_tenant_will_not_have_is_not_created() {
            let live = Side {
                definitions: Some(Vec::new()),
                attached: Vec::new(),
                ..base()
            };
            let mut snap = base();
            snap.attached = vec![("New", vec!["ghost"])];
            snap.folders.push(("New", "Shared"));
            let plan = planned(&live, &snap);
            assert_eq!(lines(&plan), ["create tenant setup/snippets/mine"]);
            assert!(
                plan.notes.contains(
                    &"tenant setup/folders/New: its `snippets` name `ghost` of tenant \
                      setup/snippets, which the tenant will not have after this plan; the create \
                      is not planned"
                        .to_string()
                ),
                "{:?}",
                plan.notes
            );
        }

        #[test]
        fn an_object_waits_for_the_variable_it_uses_and_keeps_it_from_being_deleted() {
            let variable = json!({"id": (id(1)), "name": "$gw", "folder": "Shared",
                                  "type": "fqdn", "value": "gw.example.com"});
            let user = json!({"id": (id(2)), "name": "a", "folder": "Shared", "fqdn": "$gw"});
            let live = base();
            let mut snap = base();
            snap.files = vec![
                ("Shared", "variables", vec![variable.clone()]),
                ("Shared", "addresses", vec![user.clone()]),
            ];
            let plan = planned(&live, &snap);
            assert_eq!(
                lines(&plan),
                ["create Shared/variables/$gw", "create Shared/addresses/a"],
                "the address ranks first and waits for the variable"
            );

            let mut live = base();
            live.files = vec![
                ("Shared", "variables", vec![variable]),
                ("Shared", "addresses", vec![user.clone()]),
            ];
            let mut snap = base();
            snap.files = vec![("Shared", "addresses", vec![user])];
            let problem = refused(&live, &snap);
            assert!(
                problem.contains(
                    "cannot delete Shared/variables/$gw: still referenced by Shared/addresses/a \
                     (a value that starts with `$`)"
                ),
                "{problem}"
            );
            let all: Vec<&Collection> = client::default_collections().collect();
            let variables = client::collection_named("variables").unwrap().1;
            assert_eq!(client::referrers_of(&[variables]).len(), all.len());
        }

        /// A snippet's name comes from a tenant or a snapshot, so every line
        /// that shows it escapes what a terminal would act on.
        #[test]
        fn the_name_of_a_snippet_is_escaped_in_the_plan() {
            let name = "odd\u{1b}[2J";
            let tag = |color: &str| {
                vec![json!({"id": (id(1)), "name": "t\u{202e}", "snippet": name, "color": color})]
            };
            let side = |color: &str| Side {
                folders: vec![("All", "")],
                definitions: Some(vec![custom(50, name)]),
                snippets: vec![(name, vec![("tags", tag(color))])],
                ..Side::default()
            };
            let plan = planned(&side("Red"), &side("Blue"));
            let text = render(&plan);
            assert!(
                text.contains("update snippet odd\\u{1b}[2J/tags/t\\u{202e}\n"),
                "{text}"
            );
            assert!(
                !text.contains('\u{1b}') && !text.contains('\u{202e}'),
                "{text}"
            );
            assert!(!describe(&plan.ops[0]).contains('\u{1b}'));
        }

        /// Requests through the fake transport: a snippet create, an object
        /// in it, a folder create, and a folder update.
        #[test]
        fn the_operations_send_the_requests_the_api_was_seen_to_accept() {
            let at = |collection: &'static str, folder: String, name: &str| Target {
                collection,
                folder,
                name: name.to_string(),
                tenant: None,
            };
            let setup = |collection: &'static str, name: &str| Target {
                collection,
                folder: String::new(),
                name: name.to_string(),
                tenant: Some(TenantAt {
                    api: "setup",
                    revision: None,
                    within: None,
                }),
            };
            let plan = Plan {
                source: ("snap".to_string(), "a".to_string()),
                target: ("tenant:lab".to_string(), "b".to_string()),
                ops: vec![
                    Op::Create {
                        at: setup("snippets", "mine"),
                        body: json!({"name": "mine", "description": "d"}),
                    },
                    Op::Create {
                        at: at("tags", snippet_key("mine"), "t"),
                        body: json!({"name": "t", "snippet": "mine", "color": "Red"}),
                    },
                    Op::Create {
                        at: at("security-rules", snippet_key("mine"), "r"),
                        body: json!({"name": "r", "snippet": "mine", "action": "allow"}),
                    },
                    Op::Move {
                        at: at("security-rules", snippet_key("mine"), "r"),
                        id: None,
                        to: Anchor::Top,
                    },
                    Op::Update {
                        at: at("tags", snippet_key("mine"), "u"),
                        id: id(4),
                        before: json!({}),
                        body: json!({"name": "u", "snippet": "mine", "color": "Blue"}),
                    },
                    Op::Create {
                        at: setup("folders", "New"),
                        body: json!({"name": "New", "parent": "All", "snippets": ["mine"]}),
                    },
                    Op::Update {
                        at: setup("folders", "Old"),
                        id: id(7),
                        before: json!({}),
                        body: json!({"name": "Old", "parent": "All", "snippets": []}),
                    },
                ],
                notes: Vec::new(),
                warnings: Vec::new(),
                tenant_ids: TenantIds::new(),
                info: Vec::new(),
            };
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok", 900));
            t.respond_setup(201, &json!({"id": (id(1)), "name": "mine"}).to_string());
            t.respond(201, &json!({"id": (id(2)), "name": "t"}).to_string());
            t.respond(201, &json!({"id": (id(3)), "name": "r"}).to_string());
            t.respond(200, "{}");
            t.respond(200, &json!({"id": (id(4)), "name": "u"}).to_string());
            t.respond_setup(201, &json!({"id": (id(5)), "name": "New"}).to_string());
            t.respond_setup(200, &json!({"id": (id(7)), "name": "Old"}).to_string());
            let mut client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
            let mut progress = Vec::new();
            let applied = execute(&plan, &mut client, &mut progress);
            assert!(applied.failure.is_none(), "{:?}", applied.failure);
            let api = "https://api.strata.paloaltonetworks.com";
            let sent: Vec<(Method, String, String)> = t
                .all_requests()
                .into_iter()
                .skip(1)
                .map(|r| {
                    let body = String::from_utf8(r.body.clone()).unwrap();
                    (r.method, r.url.replace(api, ""), body)
                })
                .collect();
            let expected = [
                (
                    Method::Post,
                    "/config/setup/v1/snippets".to_string(),
                    r#"{"description":"d","name":"mine"}"#.to_string(),
                ),
                (
                    Method::Post,
                    "/config/objects/v1/tags".to_string(),
                    r#"{"color":"Red","name":"t","snippet":"mine"}"#.to_string(),
                ),
                (
                    Method::Post,
                    "/config/security/v1/security-rules?position=pre".to_string(),
                    r#"{"action":"allow","name":"r","snippet":"mine"}"#.to_string(),
                ),
                (
                    Method::Post,
                    format!("/config/security/v1/security-rules/{}:move", id(3)),
                    r#"{"destination":"top","rulebase":"pre"}"#.to_string(),
                ),
                (
                    Method::Put,
                    format!("/config/objects/v1/tags/{}", id(4)),
                    r#"{"color":"Blue","name":"u","snippet":"mine"}"#.to_string(),
                ),
                (
                    Method::Post,
                    "/config/setup/v1/folders".to_string(),
                    r#"{"name":"New","parent":"All","snippets":["mine"]}"#.to_string(),
                ),
                (
                    Method::Put,
                    format!("/config/setup/v1/folders/{}", id(7)),
                    r#"{"name":"Old","parent":"All","snippets":[]}"#.to_string(),
                ),
            ];
            assert_eq!(sent, expected);
            assert!(t
                .all_requests()
                .iter()
                .all(|r| r.method == Method::Get || !r.retry_safe || r.url.contains("oauth2")));
            let report = report(&plan, &applied);
            assert!(
                report.starts_with("applied all 7 operation(s). Nothing was pushed"),
                "{report}"
            );
            assert!(
                report.ends_with(
                    "push the changes in SCM. The changes to tenant setup may already be in \
                     effect, and it is not known whether they need a push.\n"
                ),
                "{report}"
            );
        }

        /// Whether a setup write is candidate config was never verified, so
        /// the question and the report do not claim either.
        #[test]
        fn the_question_and_the_report_say_that_the_effect_of_a_setup_write_is_not_known() {
            let live = Side {
                attached: Vec::new(),
                definitions: Some(vec![predefined(51, "best-practice")]),
                ..base()
            };
            let mut snap = base();
            snap.attached = Vec::new();
            let plan = planned(&live, &snap);
            assert_eq!(lines(&plan), ["create tenant setup/snippets/mine"]);
            let mut input = std::io::Cursor::new(b"n\n".to_vec());
            let mut notices = Vec::new();
            assert!(!confirmed(&plan, &mut input, &mut notices).unwrap());
            assert_eq!(
                String::from_utf8(notices).unwrap(),
                "Apply these 1 operation(s) to tenant:lab (tsg tsg-lab)? The operations on \
                 tenant setup may take effect as soon as they are applied. [y/N] "
            );
            let failure = Failure {
                index: 0,
                outcome: WriteOutcome::Unknown,
                message: "why".to_string(),
            };
            let stopped = Applied {
                applied: 0,
                failure: Some(failure),
            };
            assert_eq!(
                report(&plan, &stopped),
                "UNKNOWN create tenant setup/snippets/mine: why\napplied 0 of 1 operation(s); \
                 the outcome of 1 is unknown; 0 not sent\nNothing was pushed: scmuggler never \
                 pushes config, so review and push the changes in SCM. The change to tenant \
                 setup whose outcome is unknown may already be in effect, and it is not known \
                 whether it needs a push.\n"
            );
        }

        /// A snippet that only the tenant marks as predefined is locked too.
        #[test]
        fn an_object_only_the_tenant_marks_as_locked_is_never_changed() {
            let live = base();
            let mut snap = base();
            snap.definitions.as_mut().unwrap()[1] =
                json!({"id": (id(51)), "name": "best-practice", "description": "changed"});
            let plan = planned(&live, &snap);
            assert!(plan.ops.is_empty(), "{:?}", lines(&plan));
            assert_eq!(
                plan.notes,
                [
                    "tenant setup/snippets/best-practice: a predefined or default snippet, which \
                     scmuggler never changes; not planned"
                ]
            );
        }

        /// A predefined snippet the snapshot's tenant does not have stays
        /// attached, and the rest of the folder update is still planned.
        #[test]
        fn a_folder_update_keeps_a_predefined_snippet_the_snapshot_does_not_define() {
            let mut live = base();
            live.folders.push(("Leaf", "Shared"));
            live.attached = vec![("Leaf", vec!["best-practice"])];
            let mut snap = base();
            snap.definitions = Some(vec![custom(50, "mine")]);
            snap.folders.push(("Leaf", "Shared"));
            snap.attached = Vec::new();
            snap.folder_extra = vec![("Leaf", json!({"description": "now described"}))];
            let plan = planned(&live, &snap);
            assert_eq!(lines(&plan), ["update tenant setup/folders/Leaf"]);
            let Op::Update { body, .. } = &plan.ops[0] else {
                panic!("the folder update");
            };
            assert_eq!(body.get("snippets"), Some(&json!(["best-practice"])));
            assert_eq!(body.get("description"), Some(&json!("now described")));
        }

        /// An update never attaches a predefined snippet.
        #[test]
        fn a_folder_update_never_attaches_a_predefined_snippet() {
            let mut live = base();
            live.folders.push(("Leaf", "Shared"));
            live.attached = Vec::new();
            let mut snap = base();
            snap.folders.push(("Leaf", "Shared"));
            snap.attached = vec![("Leaf", vec!["best-practice", "mine"])];
            let plan = planned(&live, &snap);
            assert_eq!(lines(&plan), ["update tenant setup/folders/Leaf"]);
            let Op::Update { body, .. } = &plan.ops[0] else {
                panic!("the folder update");
            };
            assert_eq!(body.get("snippets"), Some(&json!(["mine"])));
            assert!(
                plan.notes.iter().any(|n| n.contains(
                    "its `snippets` differ in a predefined snippet, which scmuggler never \
                     attaches or detaches"
                )),
                "{:?}",
                plan.notes
            );
        }

        /// The folder a --map-folder names as its target is never created.
        #[test]
        fn the_target_of_a_map_folder_is_not_created() {
            let live = base();
            let mut snap = base();
            snap.folders.push(("Src", "All"));
            snap.files = vec![("Src", "tags", vec![tag(2, "own", "Src")])];
            let (tenant, ids) = live.build("tenant:lab", "tsg-lab");
            let (wanted, _) = snap.build("snap", "tsg-src");
            let wanted = wanted
                .renamed(&[("Src".to_string(), "Dst".to_string())])
                .unwrap();
            let plan = plan(&tenant, &wanted, &ids, &live.tree()).unwrap();
            assert!(plan.ops.is_empty(), "{:?}", lines(&plan));
            assert!(
                plan.notes.iter().any(|n| n.starts_with(
                    "tenant setup/folders/Dst: the tenant has no folder of this name, which \
                     --map-folder gave it; scmuggler does not create the target of a \
                     --map-folder; not planned"
                )),
                "{:?}",
                plan.notes
            );
        }

        /// A folder name can never be taken for the key of a snippet.
        #[test]
        fn a_folder_name_that_starts_with_a_nul_character_fails_the_plan() {
            let mut snap = base();
            snap.folders.push(("\u{0}snippet\u{0}mine", "All"));
            let problem = refused(&base(), &snap);
            assert!(
                problem.contains("lists a folder whose name starts with a NUL character"),
                "{problem}"
            );
        }

        /// A marker the tenant listed without an id is no anchor for a move.
        #[test]
        fn a_marker_without_an_id_is_no_anchor() {
            let bare = json!({"name": "mine", "folder": "All", "policy_type": "Security"});
            let mut live = base();
            live.files = vec![(
                "All",
                "security-rules",
                vec![bare.clone(), rule(2, "a", "All")],
            )];
            let mut snap = base();
            snap.files = vec![(
                "All",
                "security-rules",
                vec![bare, rule(3, "new", "All"), rule(2, "a", "All")],
            )];
            let plan = planned(&live, &snap);
            for op in &plan.ops {
                if let Op::Move { to, .. } = op {
                    assert!(
                        !matches!(to, Anchor::After { name, .. } if name == "mine"),
                        "{:?}",
                        lines(&plan)
                    );
                }
            }
            assert_eq!(lines(&plan)[0], "create All/security-rules/new");
        }

        /// A folder whose definition the plan writes for another reason
        /// already has the snippet attached, so the plan attaches nothing
        /// and the note about a new marker is not printed.
        #[test]
        fn a_folder_update_that_attaches_nothing_gets_no_note_about_a_new_marker() {
            let mut live = base();
            live.folders.push(("Leaf", "Shared"));
            live.attached = vec![("Leaf", vec!["mine"])];
            live.files = vec![("Leaf", "security-rules", vec![rule(1, "r1", "Leaf")])];
            let mut snap = live.clone();
            snap.files = vec![(
                "Leaf",
                "security-rules",
                vec![rule(1, "r1", "Leaf"), marker(7, "mine", "Leaf")],
            )];
            snap.folder_extra = vec![("Leaf", json!({"description": "now described"}))];
            let plan = planned(&live, &snap);
            assert_eq!(lines(&plan), ["update tenant setup/folders/Leaf"]);
            assert!(
                !plan.notes.iter().any(|n| n.contains("this plan attaches")),
                "{:#?}",
                plan.notes
            );
        }

        /// The marker of a snippet this plan detaches goes with it.
        #[test]
        fn the_marker_of_a_snippet_the_plan_detaches_gets_no_note() {
            let mut live = base();
            live.folders.push(("Leaf", "Shared"));
            live.attached = vec![("Leaf", vec!["mine"])];
            live.files = vec![("Leaf", "security-rules", vec![marker(7, "mine", "Leaf")])];
            let mut snap = base();
            snap.folders.push(("Leaf", "Shared"));
            snap.attached = Vec::new();
            let plan = planned(&live, &snap);
            assert_eq!(lines(&plan), ["update tenant setup/folders/Leaf"]);
            assert_eq!(plan.notes, Vec::<String>::new());
        }

        /// A snippet this plan attaches to a folder that already exists
        /// brings a marker, and where the API puts it among the rules of
        /// the folder was never seen. The rules cannot be moved next to a
        /// marker that has no id yet, so the place gets a note when the
        /// snapshot holds rules of that folder there, and none otherwise.
        #[test]
        fn a_marker_that_comes_with_an_attachment_gets_a_note_where_the_folder_has_rules() {
            let mut live = base();
            live.folders.push(("Leaf", "Shared"));
            live.attached = Vec::new();
            live.files = vec![(
                "Leaf",
                "security-rules",
                vec![rule(1, "r1", "Leaf"), rule(2, "r2", "Leaf")],
            )];
            let mut snap = live.clone();
            snap.attached = vec![("Leaf", vec!["mine"])];
            snap.files = vec![
                (
                    "Leaf",
                    "security-rules",
                    vec![
                        rule(1, "r1", "Leaf"),
                        marker(7, "mine", "Leaf"),
                        rule(2, "r2", "Leaf"),
                    ],
                ),
                ("Leaf", "nat-rules", vec![marker(8, "mine", "Leaf")]),
            ];
            let plan = planned(&live, &snap);
            assert_eq!(lines(&plan), ["update tenant setup/folders/Leaf"]);
            assert_eq!(
                plan.notes,
                [
                    "Leaf/security-rules: this plan attaches the snippet mine to the folder, and \
                  where the API puts the marker of a newly attached snippet among the rules of \
                  the folder was never seen, so the rules are not arranged around it; run the \
                  import again after this plan was applied"
                ]
            );
        }

        /// A `$name` is followed in the values of an object, not in what
        /// names the object, and not inside a variable.
        #[test]
        fn a_variable_name_is_read_from_values_only() {
            let found = |collection: &str, v: &Value| -> Vec<String> {
                references(collection, v)
                    .into_iter()
                    .filter(|(r, _)| std::ptr::eq(*r, &VARIABLE))
                    .map(|(_, n)| n.to_string())
                    .collect()
            };
            let object = json!({"name": "$own", "folder": "$f", "snippet": "$s", "fqdn": "$gw",
                                "nested": {"name": "$inner", "list": ["$a", "$", "plain", "$a"]}});
            assert_eq!(found("addresses", &object), ["$a", "$gw", "$inner"]);
            let variable = json!({"name": "$v", "folder": "Shared", "value": "$other"});
            assert!(found("variables", &variable).is_empty());
        }

        /// `--map-folder X=Shared` pairs the definition with the one the
        /// tenant lists as `Prisma Access`.
        #[test]
        fn a_map_folder_target_given_by_its_config_name_pairs_with_the_listed_definition() {
            let base = Scratch::new("import-map-config-name");
            let snap_dir = base.join("snap");
            let source: Files = vec![("Source", "tags", vec![tag(5, "prod", "Source")])];
            let (mut exporter, _) = client(&[("Source", "")], &source);
            export::export(&mut exporter, "tsg-src", &snap_dir, &[]).unwrap();
            let (importer, _) = client_reading(&[("Prisma Access", "")], &["Shared"], &Vec::new());
            let (result, out, _) = run_with(&snap_dir, &["Source=Shared"], false, Some(importer));
            result.unwrap();
            assert!(out.contains("create Shared/tags/prod\n"), "{out}");
            assert!(!out.contains("setup/folders"), "{out}");
        }

        /// A folder the plan creates is never born with a predefined
        /// snippet attached.
        #[test]
        fn a_new_folder_never_attaches_a_predefined_snippet() {
            let live = base();
            let mut snap = base();
            snap.attached = vec![
                ("All", vec!["mine"]),
                ("New", vec!["best-practice", "mine"]),
                ("Bare", vec!["best-practice"]),
            ];
            snap.folders.push(("New", "Shared"));
            snap.folders.push(("Bare", "Shared"));
            let plan = planned(&live, &snap);
            assert_eq!(
                lines(&plan),
                [
                    "create tenant setup/folders/Bare",
                    "create tenant setup/folders/New"
                ]
            );
            let bodies: Vec<&Value> = plan
                .ops
                .iter()
                .map(|op| match op {
                    Op::Create { body, .. } => body,
                    _ => panic!("only creates"),
                })
                .collect();
            assert_eq!(bodies[0].get("snippets"), Some(&json!([])));
            assert_eq!(bodies[1].get("snippets"), Some(&json!(["mine"])));
            let note = |name: &str| {
                format!(
                    "tenant setup/folders/{name}: its `snippets` differ in a predefined \
                     snippet, which scmuggler never attaches or detaches; that part is left as \
                     it is"
                )
            };
            assert_eq!(plan.notes, [note("Bare"), note("New")]);
        }

        /// A snippet a folder carries that the tenant's snippets listing
        /// does not hold is neither detached nor attached.
        #[test]
        fn a_snippet_the_tenant_does_not_list_is_neither_detached_nor_attached() {
            let mut live = base();
            live.folders.push(("Leaf", "Shared"));
            live.attached = vec![("Leaf", vec!["stranger", "mine"])];
            let mut snap = base();
            snap.folders.push(("Leaf", "Shared"));
            snap.attached = vec![("Leaf", vec!["other"])];
            let plan = planned(&live, &snap);
            assert_eq!(lines(&plan), ["update tenant setup/folders/Leaf"]);
            let Op::Update { body, .. } = &plan.ops[0] else {
                panic!("the folder update");
            };
            assert_eq!(body.get("snippets"), Some(&json!(["stranger"])));
            assert_eq!(
                plan.notes,
                [
                    "tenant setup/folders/Leaf: its `snippets` differ in `other`, `stranger`, \
                     which the snippets the tenant lists do not hold, so scmuggler neither \
                     attaches nor detaches it; that part is left as it is"
                ]
            );

            // When that is the only difference, nothing is sent.
            live.attached = vec![("Leaf", vec!["stranger"])];
            snap.attached = Vec::new();
            let plan = planned(&live, &snap);
            assert!(plan.ops.is_empty(), "{:?}", lines(&plan));
            assert_eq!(plan.notes.len(), 1, "{:?}", plan.notes);
            assert!(plan.notes[0].contains("differ in `stranger`"));
        }

        /// The folder a --map-folder names is the tenant's own. Its
        /// definition is never updated from the snapshot's folder of
        /// another name, and the child folders the tenant lacks are still
        /// created below it.
        #[test]
        fn the_definition_of_a_map_folder_target_is_never_updated() {
            let mut live = base();
            live.folders.push(("B", "All"));
            live.folder_extra = vec![("B", json!({"description": "tenant b"}))];
            live.attached = vec![("All", vec!["mine"]), ("B", vec!["mine"])];
            let mut snap = base();
            snap.folders.push(("A", "Shared"));
            snap.folders.push(("C", "A"));
            snap.files = vec![
                ("A", "tags", vec![tag(1, "ta", "A")]),
                ("C", "tags", vec![tag(1, "ta", "A"), tag(2, "tc", "C")]),
            ];
            let (tenant, ids) = live.build("tenant:lab", "tsg-lab");
            let (wanted, _) = snap.build("snap", "tsg-src");
            let wanted = wanted
                .renamed(&[("A".to_string(), "B".to_string())])
                .unwrap();
            let plan = plan(&tenant, &wanted, &ids, &live.tree()).unwrap();
            assert_eq!(
                lines(&plan),
                [
                    "create tenant setup/folders/C",
                    "create B/tags/ta",
                    "create C/tags/tc"
                ]
            );
            let Op::Create { body, .. } = &plan.ops[0] else {
                panic!("the child folder");
            };
            assert_eq!(body.get("parent"), Some(&json!("B")));
            assert_eq!(
                plan.notes,
                [
                    "tenant setup/folders/B: its definition differs from the one of the folder \
                     --map-folder gave this name; scmuggler never changes the definition of the \
                     target of a --map-folder, so it is left as it is"
                ]
            );
        }

        fn tagged(n: u32, name: &str, folder: &str, tag: &str) -> Value {
            let mut a = address(n, name, folder, "10.0.0.1/32");
            let fields = a.as_object_mut().unwrap();
            fields.insert("tag".to_string(), json!([tag]));
            a
        }

        /// The copy a folder lists of the tag `t` of the snippet `mine`.
        fn copy_of_tag(folder: &str, color: &str) -> Value {
            json!({"id": (id(1)), "name": "t", "snippet": "mine", "folder": folder,
                   "color": color})
        }

        /// Where the tenant did not list the collection of a deleted
        /// snippet object for a folder, an object of that folder that names
        /// it keeps it from being deleted when the snippet is attached to
        /// the folder or to one above it.
        #[test]
        fn a_snippet_object_is_not_deleted_while_a_folder_that_did_not_list_it_may_name_it() {
            let mut live = base();
            live.snippets = vec![("mine", vec![("tags", vec![snippet_tag(1, "t", "Red")])])];
            live.files = vec![("Shared", "addresses", vec![tagged(5, "a", "Shared", "t")])];
            live.unavailable = vec![("Shared", "tags")];
            let mut snap = live.clone();
            snap.unavailable = Vec::new();
            snap.snippets = vec![("mine", Vec::new())];
            let problem = refused(&live, &snap);
            assert!(
                problem.contains(
                    "cannot delete snippet mine/tags/t: still referenced by \
                     Shared/addresses/a (tag)"
                ),
                "{problem}"
            );

            // A folder the snippet is not attached to does not see the tag.
            live.attached = vec![("Other", vec!["mine"])];
            live.folders.push(("Other", "All"));
            let mut snap = live.clone();
            snap.unavailable = Vec::new();
            snap.snippets = vec![("mine", Vec::new())];
            let plan = planned(&live, &snap);
            assert_eq!(lines(&plan), ["delete snippet mine/tags/t"]);
        }

        /// A difference that shows only in the copy a folder lists of a
        /// snippet's object is not planned, and the plan says so.
        #[test]
        fn a_difference_only_in_a_folders_copy_of_a_snippet_object_is_noted() {
            let mut live = base();
            live.snippets = vec![("mine", vec![("tags", vec![snippet_tag(1, "t", "Red")])])];
            live.files = vec![
                ("All", "tags", vec![copy_of_tag("All", "Red")]),
                ("Shared", "tags", vec![copy_of_tag("All", "Red")]),
            ];
            let mut snap = live.clone();
            snap.files = vec![
                ("All", "tags", vec![copy_of_tag("All", "Blue")]),
                ("Shared", "tags", vec![copy_of_tag("All", "Blue")]),
            ];
            let plan = planned(&live, &snap);
            assert!(plan.ops.is_empty(), "{:?}", lines(&plan));
            assert_eq!(
                plan.notes,
                [
                    "tags/t (snippet mine): the copy a folder lists of this snippet object \
                     differs between the tenant and snap, but the listing of the snippet itself \
                     does not; not planned"
                ]
            );
            assert!(render(&plan)
                .ends_with("nothing to do in what was planned; 1 marked `?` not planned\n"));

            // The same when the snippet is one scmuggler does not write and
            // the snapshot lacks the copy.
            let own = json!({"id": (id(1)), "name": "t", "snippet": "best-practice",
                             "color": "Red"});
            let copy = json!({"id": (id(1)), "name": "t", "snippet": "best-practice",
                              "folder": "All", "color": "Red"});
            let mut live = base();
            live.attached = vec![("All", vec!["best-practice"])];
            live.snippets = vec![("best-practice", vec![("tags", vec![own])])];
            live.files = vec![("All", "tags", vec![copy])];
            let mut snap = live.clone();
            snap.files = Vec::new();
            let plan = planned(&live, &snap);
            assert!(plan.ops.is_empty(), "{:?}", lines(&plan));
            assert_eq!(
                plan.notes,
                [
                    "tags/t (snippet best-practice): the copy a folder lists of this snippet \
                     object differs between the tenant and snap, but the listing of the snippet \
                     itself does not; not planned"
                ]
            );
        }

        /// A change of the snippet's own object explains the changed copy.
        #[test]
        fn a_copy_that_follows_a_planned_change_of_the_snippet_object_gets_no_note() {
            let mut live = base();
            live.snippets = vec![("mine", vec![("tags", vec![snippet_tag(1, "t", "Red")])])];
            live.files = vec![("All", "tags", vec![copy_of_tag("All", "Red")])];
            let mut snap = live.clone();
            snap.snippets = vec![("mine", vec![("tags", vec![snippet_tag(1, "t", "Blue")])])];
            snap.files = vec![("All", "tags", vec![copy_of_tag("All", "Blue")])];
            let plan = planned(&live, &snap);
            assert_eq!(lines(&plan), ["update snippet mine/tags/t"]);
            assert_eq!(plan.notes, Vec::<String>::new());
        }

        /// A snippet that only one side has attached to a folder, and that
        /// the plan does not attach or detach, gets one note for the folder.
        #[test]
        fn copies_of_a_snippet_only_one_side_has_attached_get_one_note_per_folder() {
            let own = |name: &str| json!({"id": (id(1)), "name": name, "snippet": "best-practice", "color": "Red"});
            let copy = |name: &str| {
                json!({"id": (id(1)), "name": name, "snippet": "best-practice",
                       "folder": "Leaf", "color": "Red"})
            };
            let mut live = base();
            live.folders.push(("Leaf", "Shared"));
            live.attached = Vec::new();
            live.snippets = vec![("best-practice", vec![("tags", vec![own("t"), own("u")])])];
            let mut snap = live.clone();
            snap.attached = vec![("Leaf", vec!["best-practice"])];
            snap.files = vec![("Leaf", "tags", vec![copy("t"), copy("u")])];
            let plan = planned(&live, &snap);
            assert!(plan.ops.is_empty(), "{:?}", lines(&plan));
            assert_eq!(
                plan.notes,
                [
                    "Leaf (snippet best-practice): snap has this snippet attached to the folder \
                     or to one above it and the tenant after this plan does not, so the \
                     folder's copies of the snippet's objects differ; nothing is planned for \
                     them",
                    "tenant setup/folders/Leaf: its `snippets` differ in a predefined snippet, \
                     which scmuggler never attaches or detaches; that part is left as it is",
                ]
            );
        }

        /// A snippet the plan attaches brings its objects, so a folder
        /// object that names one of them is planned without a note.
        #[test]
        fn an_object_may_name_an_object_of_a_snippet_the_plan_attaches() {
            let mut live = base();
            live.attached = Vec::new();
            live.folders.push(("Leaf", "Shared"));
            live.snippets = vec![("mine", vec![("tags", vec![snippet_tag(1, "t", "Red")])])];
            let mut snap = live.clone();
            snap.attached = vec![("Leaf", vec!["mine"])];
            snap.files = vec![
                ("Leaf", "tags", vec![copy_of_tag("Leaf", "Red")]),
                ("Leaf", "addresses", vec![tagged(5, "a", "Leaf", "t")]),
            ];
            let plan = planned(&live, &snap);
            assert_eq!(
                lines(&plan),
                [
                    "update tenant setup/folders/Leaf",
                    "create Leaf/addresses/a"
                ]
            );
            assert_eq!(plan.notes, Vec::<String>::new());
        }

        /// A snippet the plan detaches takes its objects along, so an
        /// object the plan leaves in the folder may not name one of them.
        #[test]
        fn a_snippet_is_not_detached_while_a_remaining_object_names_its_object() {
            let mut live = base();
            live.folders.push(("Leaf", "Shared"));
            live.attached = vec![("Leaf", vec!["mine"])];
            live.snippets = vec![("mine", vec![("tags", vec![snippet_tag(1, "t", "Red")])])];
            live.files = vec![
                ("Leaf", "tags", vec![copy_of_tag("Leaf", "Red")]),
                ("Leaf", "addresses", vec![tagged(5, "a", "Leaf", "t")]),
            ];
            let mut snap = live.clone();
            snap.attached = Vec::new();
            snap.files = vec![("Leaf", "addresses", vec![tagged(5, "a", "Leaf", "t")])];
            let problem = refused(&live, &snap);
            assert!(
                problem.contains(
                    "cannot detach snippet mine: its tags/t is still referenced by \
                     Leaf/addresses/a (tag), which the plan leaves in place; keep the snippet \
                     attached or remove the reference in the snapshot's source"
                ),
                "{problem}"
            );

            // With the address gone too, the plan stands.
            snap.files = Vec::new();
            let plan = planned(&live, &snap);
            assert_eq!(
                lines(&plan),
                [
                    "update tenant setup/folders/Leaf",
                    "delete Leaf/addresses/a"
                ]
            );
            assert_eq!(plan.notes, Vec::<String>::new());

            // A tag of that name in the folder itself still resolves it.
            snap.files = vec![
                ("Leaf", "tags", vec![tag(9, "t", "Leaf")]),
                ("Leaf", "addresses", vec![tagged(5, "a", "Leaf", "t")]),
            ];
            let plan = planned(&live, &snap);
            assert_eq!(
                lines(&plan),
                ["update tenant setup/folders/Leaf", "create Leaf/tags/t"]
            );
        }

        /// The rules of a snippet the plan attaches are referrers in the
        /// folder it is attached to.
        #[test]
        fn a_rule_of_a_snippet_the_plan_attaches_keeps_a_folder_object_from_being_deleted() {
            let mut names_it = snippet_rule(3, "r");
            let fields = names_it.as_object_mut().unwrap();
            fields.insert("source".to_string(), json!(["a"]));
            let mut live = base();
            live.attached = Vec::new();
            live.folders.push(("Leaf", "Shared"));
            live.snippets = vec![("mine", vec![("security-rules", vec![names_it])])];
            live.files = vec![(
                "Leaf",
                "addresses",
                vec![address(5, "a", "Leaf", "10.0.0.1/32")],
            )];
            let mut snap = live.clone();
            snap.attached = vec![("Leaf", vec!["mine"])];
            snap.files = Vec::new();
            let problem = refused(&live, &snap);
            assert!(
                problem.contains(
                    "cannot delete Leaf/addresses/a: still referenced by snippet \
                     mine/security-rules/r (source)"
                ),
                "{problem}"
            );
        }

        /// The rules of a snippet the plan detaches no longer take effect
        /// in the folder, so they keep nothing there.
        #[test]
        fn a_rule_of_a_snippet_the_plan_detaches_is_no_referrer_in_the_folder() {
            let mut names_it = snippet_rule(3, "r");
            let fields = names_it.as_object_mut().unwrap();
            fields.insert("source".to_string(), json!(["a"]));
            let mut live = base();
            live.folders.push(("Leaf", "Shared"));
            live.attached = vec![("Leaf", vec!["mine"])];
            live.snippets = vec![("mine", vec![("security-rules", vec![names_it])])];
            live.files = vec![(
                "Leaf",
                "addresses",
                vec![address(5, "a", "Leaf", "10.0.0.1/32")],
            )];
            let mut snap = live.clone();
            snap.attached = Vec::new();
            snap.files = Vec::new();
            let plan = planned(&live, &snap);
            assert_eq!(
                lines(&plan),
                [
                    "update tenant setup/folders/Leaf",
                    "delete Leaf/addresses/a"
                ]
            );
        }

        /// No name of SCM holds a NUL character, and the planner's key of a
        /// snippet starts with one, so such a `folder` or `snippet` value
        /// fails the plan on either side.
        #[test]
        fn an_object_with_a_nul_character_in_its_folder_or_snippet_fails_the_plan() {
            let forged = json!({"id": (id(1)), "name": "t", "folder": "\u{0}snippet\u{0}mine",
                                "color": "Red"});
            let in_snippet = json!({"id": (id(2)), "name": "u", "folder": "All",
                                    "snippet": "a\u{0}b", "color": "Red"});
            for bad in [forged, in_snippet] {
                let mut dirty = base();
                dirty.files = vec![("All", "tags", vec![bad])];
                for (live, snap) in [(base(), dirty.clone()), (dirty.clone(), dirty.clone())] {
                    let problem = refused(&live, &snap);
                    assert!(
                        problem.contains(
                            "an object of tags in folder All has a NUL character in its \
                             `folder` or `snippet` value, which no name of SCM has"
                        ),
                        "{problem}"
                    );
                }
            }
        }

        /// A create in a snippet that names an object the snapshot holds in
        /// that snippet and the plan does not write gets the note a folder
        /// create gets.
        #[test]
        fn a_snippet_create_that_names_an_object_the_tenant_will_not_have_is_noted() {
            let on_device = json!({"id": (id(1)), "name": "a1", "snippet": "mine",
                                   "device": "d", "ip_netmask": "10.0.0.1/32"});
            let members = json!({"id": (id(2)), "name": "g", "snippet": "mine",
                                 "static": ["a1"]});
            let mut live = base();
            live.snippets = vec![("mine", Vec::new())];
            let mut snap = base();
            snap.snippets = vec![(
                "mine",
                vec![
                    ("addresses", vec![on_device]),
                    ("address-groups", vec![members]),
                ],
            )];
            let plan = planned(&live, &snap);
            assert_eq!(lines(&plan), ["create snippet mine/address-groups/g"]);
            assert!(
                plan.notes.contains(
                    &"snippet mine/address-groups/g: its `static` names `a1`, which the tenant \
                      will not have after this plan (the snapshot's object of that name is not \
                      written); the create stays in the plan, and the tenant may refuse it"
                        .to_string()
                ),
                "{:?}",
                plan.notes
            );
        }

        /// No collection that is addressed by name or replaced whole exists
        /// in a snippet, and the sender refuses such an operation itself.
        #[test]
        fn an_update_or_delete_by_name_in_a_snippet_is_refused_before_anything_is_sent() {
            let named = client::default_collections()
                .find(|c| c.address == Address::Name)
                .unwrap();
            let whole = client::default_collections()
                .find(|c| c.address == Address::Whole)
                .unwrap();
            for c in [named, whole] {
                let at = Target {
                    collection: c.name,
                    folder: snippet_key("mine"),
                    name: "x".to_string(),
                    tenant: None,
                };
                let update = Op::Update {
                    at: at.clone(),
                    id: id(1),
                    before: json!({}),
                    body: json!({"name": "x"}),
                };
                let delete = Op::Delete { at, id: id(1) };
                for op in [update, delete] {
                    if c.address == Address::Whole && matches!(op, Op::Delete { .. }) {
                        continue;
                    }
                    let t = FakeTransport::default();
                    let mut client =
                        ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
                    let err = send(&mut client, &op, &mut Created::new(), &mut TenantIds::new())
                        .unwrap_err();
                    assert!(matches!(err, ClientError::BadArgument(_)), "{err:?}");
                    assert!(t.all_requests().is_empty(), "{}", c.name);
                }
            }
        }

        /// The rules of a folder the plan creates are created in the
        /// snapshot's order, also when one of them waits for an object it
        /// names: the rules after it wait with it.
        #[test]
        fn the_rules_of_a_new_folder_keep_their_order_when_one_waits_for_its_reference() {
            let app = json!({"id": (id(1)), "name": "myapp", "folder": "New", "category": "x"});
            let mut first = rule(2, "z", "New");
            let fields = first.as_object_mut().unwrap();
            fields.insert("application".to_string(), json!(["myapp"]));
            let mut live = base();
            live.on_request = vec!["applications"];
            let mut snap = live.clone();
            snap.folders.push(("New", "Shared"));
            snap.files = vec![
                ("New", "security-rules", vec![first, rule(3, "a", "New")]),
                ("New", "applications", vec![app]),
            ];
            let plan = planned(&live, &snap);
            assert_eq!(
                lines(&plan),
                [
                    "create tenant setup/folders/New",
                    "create New/applications/myapp",
                    "create New/security-rules/z",
                    "create New/security-rules/a",
                ]
            );
            assert_eq!(plan.notes, Vec::<String>::new());
        }

        /// A cloud folder, a default container, a read-only snippet, and
        /// the snippet of the predefined objects are never changed.
        #[test]
        fn a_locked_folder_or_snippet_that_differs_gets_a_note_and_no_operation() {
            let mut live = base();
            live.folders.push(("ngfw-shared", "All"));
            live.folders.push(("Cloud", "Shared"));
            live.folder_extra = vec![("Cloud", json!({"type": "cloud"}))];
            live.definitions.as_mut().unwrap().extend([
                json!({"id": (id(60)), "name": "ro", "type": "readonly", "description": "d"}),
                json!({"id": (id(61)), "name": "predefined-snippet", "description": "d"}),
                json!({"id": (id(62)), "name": "odd", "type": "shared", "description": "d"}),
            ]);
            let mut snap = live.clone();
            snap.folder_extra = vec![
                ("Cloud", json!({"type": "cloud", "description": "changed"})),
                ("ngfw-shared", json!({"description": "changed"})),
            ];
            for definition in snap.definitions.as_mut().unwrap().iter_mut().skip(2) {
                let fields = definition.as_object_mut().unwrap();
                fields.insert("description".to_string(), json!("changed"));
            }
            let plan = planned(&live, &snap);
            assert!(plan.ops.is_empty(), "{:?}", lines(&plan));
            let note = |collection: &str, name: &str, noun: &str| {
                format!(
                    "tenant setup/{collection}/{name}: a predefined or default {noun}, which \
                     scmuggler never changes; not planned"
                )
            };
            assert_eq!(
                plan.notes,
                [
                    note("snippets", "odd", "snippet"),
                    note("snippets", "predefined-snippet", "snippet"),
                    note("snippets", "ro", "snippet"),
                    note("folders", "Cloud", "folder"),
                    note("folders", "ngfw-shared", "folder"),
                ]
            );
        }

        /// Review: the port check reads the tenant's listing of the target
        /// folder. A folder this plan creates has none, so a port that a
        /// folder above the new one already gave another name is not seen
        /// (the live case: converted device-group folders below a folder
        /// whose interface holds the port).
        #[test]
        fn review_a_port_taken_above_a_folder_the_plan_creates_is_noted() {
            let t = "tunnel-interfaces";
            let theirs = json!({"id": (id(1)), "name": "$tun-hub", "folder": "All",
                                "default_value": "tunnel.1"});
            let mut live = base();
            live.files = vec![
                ("All", t, vec![theirs.clone()]),
                ("Shared", t, vec![theirs.clone()]),
            ];
            let mut snap = live.clone();
            snap.folders.push(("New", "Shared"));
            snap.files.push((
                "New",
                t,
                vec![
                    theirs,
                    json!({"id": (id(2)), "name": "$tunnel_1", "folder": "New",
                           "default_value": "tunnel.1"}),
                ],
            ));
            let plan = planned(&live, &snap);
            assert_eq!(
                lines(&plan),
                ["create tenant setup/folders/New"],
                "{:?}",
                plan.notes
            );
            assert!(
                plan.notes
                    .iter()
                    .any(|n| n.contains("holds the `default_value` `tunnel.1`")),
                "{:?}",
                plan.notes
            );
        }

        /// The live case of the cascade: the folders are new, the port is
        /// taken above them, and a tunnel of the new folder and a zone of
        /// the folder below it name the interface that is not created.
        #[test]
        fn what_names_an_interface_left_out_of_a_new_folder_is_left_out_too() {
            let t = "tunnel-interfaces";
            let theirs = json!({"id": (id(1)), "name": "$tun-hub", "folder": "All",
                                "default_value": "tunnel.1"});
            let ours = json!({"id": (id(2)), "name": "$tunnel_1", "folder": "New",
                              "default_value": "tunnel.1"});
            let mut live = base();
            live.files = vec![
                ("All", t, vec![theirs.clone()]),
                ("Shared", t, vec![theirs.clone()]),
            ];
            let mut snap = live.clone();
            snap.folders.push(("New", "Shared"));
            snap.folders.push(("Newer", "New"));
            snap.files
                .push(("New", t, vec![theirs.clone(), ours.clone()]));
            snap.files.push(("Newer", t, vec![theirs, ours]));
            snap.files.push((
                "New",
                "ipsec-tunnels",
                vec![json!({"id": (id(3)), "name": "vpn", "folder": "New",
                            "tunnel_interface": "$tunnel_1"})],
            ));
            snap.files.push((
                "Newer",
                "zones",
                vec![
                    json!({"id": (id(4)), "name": "vpn-zone", "folder": "Newer",
                           "network": {"layer3": ["$tunnel_1"]}}),
                    json!({"id": (id(5)), "name": "hub-zone", "folder": "Newer",
                           "network": {"layer3": ["$tun-hub"]}}),
                ],
            ));
            let plan = planned(&live, &snap);
            assert_eq!(
                lines(&plan),
                [
                    "create tenant setup/folders/New",
                    "create tenant setup/folders/Newer",
                    "create Newer/zones/hub-zone",
                ],
                "{:?}",
                plan.notes
            );
            let left = |label: &str| {
                plan.notes.iter().any(|n| {
                    n.starts_with(label) && n.ends_with("so this create is not planned either")
                })
            };
            assert!(
                left("New/ipsec-tunnels/vpn: ") && left("Newer/zones/vpn-zone: "),
                "{:?}",
                plan.notes
            );
        }

        /// `--snippet`, and a snapshot that `export --snippet` wrote.
        mod snippet_selection {
            use super::*;

            fn other_tag(n: u32, name: &str) -> Value {
                json!({"id": (id(n)), "name": name, "snippet": "theirs", "color": "Red"})
            }

            fn folder_tag(n: u32, name: &str) -> Value {
                json!({"id": (id(n)), "name": name, "folder": "Shared", "color": "Red"})
            }

            /// A tenant with the snippet `mine`, a second custom snippet,
            /// a label, and a tag in `Shared`.
            fn tenant() -> Side {
                let mut live = base();
                live.definitions = Some(vec![
                    custom(50, "mine"),
                    custom(52, "theirs"),
                    predefined(51, "best-practice"),
                ]);
                live.labels = vec![json!({"id": (id(60)), "name": "site"})];
                live.files = vec![("Shared", "tags", vec![folder_tag(10, "local")])];
                live.snippets = vec![
                    (
                        "mine",
                        vec![(
                            "tags",
                            vec![snippet_tag(1, "kept", "Red"), snippet_tag(2, "gone", "Red")],
                        )],
                    ),
                    ("theirs", vec![("tags", vec![other_tag(3, "untouched")])]),
                ];
                live
            }

            /// What another tenant holds of `mine`, and nothing the first
            /// tenant holds outside it.
            fn source() -> Side {
                let mut snap = base();
                snap.definitions = Some(vec![custom(50, "mine")]);
                snap.snippets = vec![(
                    "mine",
                    vec![(
                        "tags",
                        vec![snippet_tag(1, "kept", "Blue"), snippet_tag(4, "new", "Red")],
                    )],
                )];
                snap
            }

            const WANTED: [&str; 3] = [
                "update snippet mine/tags/kept",
                "create snippet mine/tags/new",
                "delete snippet mine/tags/gone",
            ];

            fn selected(live: &Side, snap: &Side, snippets: &[&str]) -> Plan {
                let (tenant, ids) = live.build("tenant:lab", "tsg-lab");
                let (wanted, _) = snap.build("snap", "tsg-src");
                let names: Vec<String> = snippets.iter().map(|s| s.to_string()).collect();
                plan_for(&tenant, &wanted, &ids, &live.tree(), None, &names).unwrap()
            }

            /// Without the selection the same two sides give operations
            /// outside the snippet, which is what the selection leaves out.
            #[test]
            fn a_named_snippet_of_a_whole_snapshot_is_planned_alone() {
                let (live, snap) = (tenant(), source());
                let whole = lines(&planned(&live, &snap));
                assert!(
                    whole.contains(&"delete Shared/tags/local".to_string()),
                    "{whole:#?}"
                );
                let plan = selected(&live, &snap, &["mine"]);
                assert_eq!(lines(&plan), WANTED);
                assert!(plan.notes.is_empty(), "{:#?}", plan.notes);
            }

            /// The snapshot holds one snippet and no folder. What the
            /// tenant holds elsewhere is not in it, and is not deleted.
            #[test]
            fn a_snapshot_of_one_snippet_plans_nothing_outside_that_snippet() {
                let mut live = tenant();
                live.limited_to = vec!["mine"];
                live.snippets.truncate(1);
                let mut snap = source();
                snap.limited_to = vec!["mine"];
                snap.no_folders = true;
                let plan = planned(&live, &snap);
                assert_eq!(lines(&plan), WANTED);
                assert!(plan.notes.is_empty(), "{:#?}", plan.notes);
                // The same against a tenant side that was read whole.
                let plan = planned(&tenant(), &snap);
                assert_eq!(lines(&plan), WANTED);
            }

            /// An export of folders and a named snippet holds both, and a
            /// tenant side read for it holds folders next to its
            /// `snippet_filter`: the folders are still compared.
            #[test]
            fn a_snapshot_of_folders_and_a_snippet_is_planned_in_both() {
                let mut live = tenant();
                live.limited_to = vec!["mine"];
                live.snippets.truncate(1);
                let mut snap = source();
                snap.limited_to = vec!["mine"];
                snap.files = vec![("Shared", "tags", vec![folder_tag(12, "wanted")])];
                let plan = planned(&live, &snap);
                let found = lines(&plan);
                assert!(
                    found.contains(&"create Shared/tags/wanted".to_string()),
                    "{found:#?}"
                );
                assert!(
                    found.contains(&"create snippet mine/tags/new".to_string()),
                    "{found:#?}"
                );
            }

            #[test]
            fn a_snippet_the_tenant_lacks_is_created_with_its_objects() {
                let mut live = tenant();
                live.limited_to = vec!["mine"];
                live.definitions = Some(vec![custom(52, "theirs")]);
                live.attached = Vec::new();
                live.snippets = Vec::new();
                let mut snap = source();
                snap.limited_to = vec!["mine"];
                snap.no_folders = true;
                let plan = planned(&live, &snap);
                assert_eq!(
                    lines(&plan),
                    [
                        "create tenant setup/snippets/mine",
                        "create snippet mine/tags/kept",
                        "create snippet mine/tags/new",
                    ]
                );
            }

            #[test]
            fn a_predefined_snippet_that_was_named_is_noted_and_never_written() {
                let tag = |n: u32, color: &str| json!({"id": (id(n)), "name": "t", "snippet": "best-practice", "color": color});
                let mut live = tenant();
                live.limited_to = vec!["best-practice"];
                live.snippets = vec![("best-practice", vec![("tags", vec![tag(1, "Red")])])];
                let mut snap = source();
                snap.definitions = Some(vec![predefined(51, "best-practice")]);
                snap.limited_to = vec!["best-practice"];
                snap.no_folders = true;
                snap.snippets = vec![("best-practice", vec![("tags", vec![tag(1, "Blue")])])];
                let plan = planned(&live, &snap);
                assert!(plan.ops.is_empty(), "{:#?}", lines(&plan));
                assert_eq!(plan.notes.len(), 1, "{:#?}", plan.notes);
                assert!(
                    plan.notes[0].starts_with("snippet best-practice/tags: 1 difference(s)"),
                    "{:#?}",
                    plan.notes
                );
            }

            /// The tenant side of such an import holds no other snippet, so
            /// a plan with a delete says which snippets were not checked.
            #[test]
            fn a_delete_notes_the_attached_snippets_that_were_not_read() {
                let mut live = tenant();
                live.limited_to = vec!["mine"];
                live.snippets.truncate(1);
                live.attached = vec![("All", vec!["mine", "theirs"])];
                let mut snap = source();
                snap.limited_to = vec!["mine"];
                snap.no_folders = true;
                let plan = planned(&live, &snap);
                assert_eq!(lines(&plan), WANTED);
                assert_eq!(plan.notes.len(), 1, "{:#?}", plan.notes);
                assert_eq!(
                    plan.notes[0],
                    "snippets theirs: tenant:lab was read only for the snippets this import is \
                     limited to, so references from it to the 1 object(s) to delete were not \
                     checked"
                );
            }

            /// A folder object that names an object the plan deletes in the
            /// snippet refuses the delete, as in an import of everything.
            #[test]
            fn a_folder_object_that_names_a_deleted_snippet_object_refuses_the_plan() {
                let mut live = tenant();
                live.limited_to = vec!["mine"];
                live.snippets.truncate(1);
                let carrier = json!({"id": (id(11)), "name": "host", "folder": "Shared",
                                     "fqdn": "a.example.com", "tag": ["gone"]});
                // A folder lists the objects of a snippet attached above it.
                let copy = json!({"id": (id(2)), "name": "gone", "folder": "All",
                                  "snippet": "mine", "color": "Red"});
                live.files = vec![
                    ("All", "tags", vec![copy.clone()]),
                    ("Shared", "tags", vec![copy]),
                    ("Shared", "addresses", vec![carrier]),
                ];
                let mut snap = source();
                snap.limited_to = vec!["mine"];
                snap.no_folders = true;
                let text = refused(&live, &snap);
                assert!(
                    text.contains("gone") && text.contains("Shared/addresses/host"),
                    "{text}"
                );
            }
        }
    }

    /// The product APIs of item 26: plans and applies through the fake
    /// transport.
    mod item_26 {
        use super::*;
        use crate::scope::fixtures;

        pub(super) type Edit = (&'static str, Box<dyn Fn(&mut Vec<Value>)>);

        /// A fixture listing with its items changed by `f`, and its count
        /// fields set to the new number of items.
        pub(super) fn edited(api: &str, collection: &str, f: &dyn Fn(&mut Vec<Value>)) -> String {
            let c = scope::api(api).unwrap().collection(collection).unwrap();
            let mut v = crate::json::parse(fixtures::body(api, collection)).unwrap();
            // A settings object is its own listing.
            if c.paging == Some(scope::Paging::Object) {
                let mut items = vec![v];
                f(&mut items);
                return items
                    .pop()
                    .map_or_else(|| "{}".to_string(), |v| v.to_string());
            }
            let items = match &mut v {
                Value::Array(items) => items,
                other => match other.get_mut(c.list_key) {
                    Some(Value::Array(items)) => items,
                    _ => panic!("no item array"),
                },
            };
            f(items);
            let n = items.len();
            if let Some(fields) = v.as_object_mut() {
                for key in ["total_elements", "total", "count"] {
                    if fields.contains_key(key) {
                        fields.insert(key.to_string(), Value::from(n as u64));
                    }
                }
                if let Some(Value::Object(pagination)) = fields.get_mut("pagination") {
                    pagination.insert("total_items".to_string(), Value::from(n as u64));
                }
            }
            v.to_string()
        }

        /// Queues the listings of `api`, each edited where `edits` names it.
        /// A custom role of the fixture's tenant service group is made one
        /// of `tsg`, the tenant that lists it.
        pub(super) fn queue(t: &FakeTransport, api: &'static str, edits: &[Edit], tsg: &str) {
            for (a, c, _) in fixtures::PRODUCTS.iter().filter(|(a, _, _)| *a == api) {
                let edit = edits.iter().find(|(name, _)| name == c);
                let body = edited(api, c, &|items| {
                    if let Some((_, f)) = edit {
                        f(items);
                    }
                    for item in items.iter_mut() {
                        if item.get("tsg_id").and_then(Value::as_str) == Some("0000000000") {
                            set(item, "tsg_id", json!(tsg));
                        }
                    }
                });
                for _ in 0..asked(api, c, edits) {
                    t.respond_api(a, 200, &body);
                }
            }
        }

        /// How many list requests a pull sends for one collection: one, or
        /// one for each object its items can belong to
        /// (`TenantCollection::within`).
        fn asked(api: &str, collection: &str, edits: &[Edit]) -> usize {
            let found = scope::api(api).unwrap().collection(collection).unwrap();
            let Some(within) = found.within else {
                return 1;
            };
            let edit = edits.iter().find(|(name, _)| *name == within.parent);
            let holder = scope::api(api).unwrap().collection(within.parent).unwrap();
            let listed = edited(api, within.parent, &|items| {
                if let Some((_, f)) = edit {
                    f(items);
                }
            });
            let listed = crate::json::parse(&listed).unwrap();
            // An object the export leaves out holds nothing that is listed.
            let counts = |item: &&Value| {
                holder.holds(item) && !holder.archived.is_some_and(|gone| gone(item))
            };
            let items = listed[holder.list_key].as_array();
            items.map_or(0, |items| items.iter().filter(counts).count())
        }

        /// The list requests a pull sends for `api` when its listings are
        /// the fixtures with `edits`.
        pub(super) fn listings(api: &'static str, edits: &[Edit]) -> usize {
            let all = scope::api(api).unwrap().collections;
            all.iter().map(|c| asked(api, c.name, edits)).sum()
        }

        pub(super) fn lab(api: &'static str, edits: &[Edit]) -> (ScmClient, FakeTransport) {
            lab_of(api, edits, "tsg-lab")
        }

        pub(super) fn lab_of(
            api: &'static str,
            edits: &[Edit],
            tsg: &str,
        ) -> (ScmClient, FakeTransport) {
            let (client, t) = client(&FOLDERS[1..], &Vec::new());
            queue(&t, api, edits, tsg);
            (client, t)
        }

        pub(super) fn exported(
            base: &Scratch,
            api: &'static str,
            edits: &[Edit],
            tsg: &str,
        ) -> std::path::PathBuf {
            let dir = base.join("snap");
            let (mut exporter, _) = lab_of(api, edits, tsg);
            export::export(&mut exporter, tsg, &dir, &[]).unwrap();
            dir
        }

        /// The requests to `api` after its listings: method, path and
        /// query, body, and the etag header.
        pub(super) fn writes(t: &FakeTransport, api: &'static str) -> Vec<(Method, String, Value)> {
            writes_after(t, api, listings(api, &[]))
        }

        /// `writes` for a tenant whose pull sent `listings` list requests.
        pub(super) fn writes_after(
            t: &FakeTransport,
            api: &'static str,
            listings: usize,
        ) -> Vec<(Method, String, Value)> {
            let base = scope::api(api).unwrap().base_url;
            t.api_requests(api)[listings..]
                .iter()
                .map(|r| {
                    let body = match r.body.is_empty() {
                        true => Value::Null,
                        false => crate::json::parse_bytes(&r.body).unwrap(),
                    };
                    (r.method, r.url.replace(base, ""), body)
                })
                .collect()
        }

        pub(super) fn set(item: &mut Value, key: &str, value: Value) {
            item.as_object_mut().unwrap().insert(key.to_string(), value);
        }

        pub(super) fn named<'a>(items: &'a mut [Value], key: &str, name: &str) -> &'a mut Value {
            items
                .iter_mut()
                .find(|v| v.get(key).and_then(Value::as_str) == Some(name))
                .unwrap()
        }

        #[test]
        fn dlp_writes_custom_objects_and_leaves_predefined_and_uploaded_ones() {
            let base = Scratch::new("item26-dlp");
            let snapshot: Vec<Edit> = vec![
                (
                    "data-patterns",
                    Box::new(|items| {
                        let custom = named(items, "name", "example-employee-id");
                        set(custom, "description", json!("Changed"));
                        let mut new = custom.clone();
                        set(&mut new, "name", json!("example-new"));
                        set(&mut new, "id", json!("1002"));
                        items.push(new);
                    }),
                ),
                (
                    "dictionaries",
                    Box::new(|items| set(&mut items[0], "description", json!("Changed"))),
                ),
                (
                    "data-filtering-profiles",
                    Box::new(|items| set(&mut items[0], "description", json!("Changed"))),
                ),
                ("peripherals", Box::new(|items| items.clear())),
                (
                    "ocr",
                    Box::new(|items| set(&mut items[0], "ocr_enablement", json!("ENABLED"))),
                ),
            ];
            let snap = exported(&base, "dlp", &snapshot, "tsg-src");
            let tenant: Vec<Edit> = vec![(
                "data-patterns",
                Box::new(|items| {
                    let mut extra = items[1].clone();
                    set(&mut extra, "name", json!("example-ssn"));
                    set(&mut extra, "id", json!("12"));
                    items.push(extra);
                }),
            )];
            let (importer, t) = lab("dlp", &tenant);
            t.respond_api(
                "dlp",
                200,
                r#"{"id": "1001", "name": "example-employee-id"}"#,
            )
            .respond_api("dlp", 201, r#"{"id": "1003", "name": "example-new"}"#)
            .respond_api("dlp", 204, "")
            .respond_api("dlp", 204, "");
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();
            for line in [
                "update tenant dlp/data-patterns/example-employee-id\n",
                "create tenant dlp/data-patterns/example-new\n",
                "update tenant dlp/ocr/ngfw\n",
                "delete tenant dlp/peripherals/example-usb\n",
                "? tenant dlp/dictionaries/example-dictionary: scmuggler never changes a \
                 dictionary (a dictionary is created and replaced by uploading its keyword file \
                 (multipart/form-data), which scmuggler does not send); not planned\n",
                "? tenant dlp/data-filtering-profiles/example-profile: it names other objects by \
                 their ids in the tenant",
                "(tsg tsg-src), which mean nothing in tsg tsg-lab; not planned",
                "? tenant dlp/data-patterns/example-ssn: in the tenant and not in",
                "a predefined or default data pattern, which scmuggler never deletes, so it is \
                 left alone\n",
                "note: it is not known whether the operations on tenant dlp are candidate config",
                "plan: 1 to create, 2 to update, 0 to move, 1 to delete; 3 marked `?` not planned\n",
            ] {
                assert!(out.contains(line), "{line}\n{out}");
            }
            let pattern = json!({"description": "Changed", "name": "example-employee-id",
                "type": "custom",
                "detection_config": {"supported_confidence_levels": ["high", "low"], "technique": "regex"},
                "matching_rules": {"delimiter": "", "proximity_distance": 50,
                    "proximity_keywords": ["example-keyword"],
                    "regexes": [{"regex": "EX-[0-9]{6}", "weight": 1}]},
                "tags": {"classification": ["example-class"], "compliance": [], "geography": []}});
            let mut new = pattern.clone();
            set(&mut new, "name", json!("example-new"));
            assert_eq!(
                writes(&t, "dlp"),
                [
                    (
                        Method::Put,
                        "/v2/api/data-patterns/1001".to_string(),
                        pattern
                    ),
                    (Method::Post, "/v2/api/data-patterns".to_string(), new),
                    (
                        Method::Put,
                        "/v2/api/ocr".to_string(),
                        json!({"ocr_enablement": "ENABLED", "target_service_name": "ngfw"})
                    ),
                    (
                        Method::Delete,
                        "/v2/api/peripherals/7001".to_string(),
                        Value::Null
                    ),
                ]
            );
        }

        /// A data profile names its patterns by their ids, which are only
        /// good in the tenant the snapshot was exported from.
        #[test]
        fn a_dlp_object_with_ids_is_written_only_into_the_tenant_it_came_from() {
            let changed: Vec<Edit> = vec![(
                "data-profiles",
                Box::new(|items| set(&mut items[0], "description", json!("Changed"))),
            )];
            for (tsg, planned) in [("tsg-src", false), ("tsg-lab", true)] {
                let base = Scratch::new(&format!("item26-ids-{tsg}"));
                let snap = exported(&base, "dlp", &changed, tsg);
                let (importer, _) = lab("dlp", &[]);
                let (result, out, _) = run_with(&snap, &[], false, Some(importer));
                result.unwrap();
                let update = out.contains("update tenant dlp/data-profiles/example-profile\n");
                assert_eq!(update, planned, "{out}");
                assert_eq!(
                    out.contains("it names other objects by their ids"),
                    !planned,
                    "{out}"
                );
            }
        }

        #[test]
        fn device_security_writes_arrays_and_names_sites_by_name() {
            let base = Scratch::new("item26-iot");
            let snapshot: Vec<Edit> = vec![
                (
                    "groups",
                    Box::new(|items| {
                        items.push(
                            json!({"name": "example-new-group", "parent": "example-region",
                                          "path": [], "type": "group"}),
                        )
                    }),
                ),
                (
                    "sites",
                    Box::new(|items| {
                        set(&mut items[0], "description", json!("Changed"));
                        items.retain(|v| v["external_id"] != "example-lab");
                    }),
                ),
                (
                    "network-segments",
                    Box::new(|items| set(&mut items[0], "description", json!("Changed"))),
                ),
                (
                    "subnets",
                    Box::new(|items| {
                        items.push(
                            json!({"prefix": "203.0.113.0/24", "name": "example-new-subnet",
                                          "siteid": "32", "segmentId": null, "monitored": true}),
                        )
                    }),
                ),
            ];
            let snap = exported(&base, "iot", &snapshot, "tsg-src");
            let (importer, t) = lab("iot", &[]);
            for _ in 0..4 {
                t.respond_api("iot", 200, r#"{"message": "OK"}"#);
            }
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();
            assert!(
                out.contains(
                    "? tenant iot/network-segments/example-segment: scmuggler never changes a \
                     network segment (a snapshot never holds the firewalls of a segment"
                ),
                "{out}"
            );
            assert!(
                out.contains("plan: 2 to create, 1 to update, 0 to move, 1 to delete;"),
                "{out}"
            );
            assert_eq!(
                writes(&t, "iot"),
                [
                    (
                        Method::Post,
                        "/iot/pub/v1/organization/group".to_string(),
                        json!({"name": "example-new-group", "parent": "example-region"})
                    ),
                    (
                        Method::Put,
                        "/iot/pub/v1/site".to_string(),
                        Value::Array(vec![json!({"description": "Changed",
                            "external_id": "example-site", "group": "example-country",
                            "location": "Example Street 1", "subnetsList": ["192.0.2.0/24"]})])
                    ),
                    (
                        Method::Post,
                        "/iot/pub/v1/subnet".to_string(),
                        Value::Array(vec![
                            json!({"monitored": true, "name": "example-new-subnet",
                            "prefix": "203.0.113.0/24", "site": "example-site"})
                        ])
                    ),
                    (
                        Method::Delete,
                        "/iot/pub/v1/site?external_id=example-lab".to_string(),
                        Value::Null
                    ),
                ]
            );
        }

        #[test]
        fn a_group_a_site_names_is_not_deleted() {
            let base = Scratch::new("item26-iot-group");
            let gone: Vec<Edit> = vec![(
                "groups",
                Box::new(|items| items.retain(|v| v["name"] != "example-country")),
            )];
            let snap = exported(&base, "iot", &gone, "tsg-src");
            let (importer, t) = lab("iot", &[]);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            let problem = result.unwrap_err().to_string();
            assert!(
                problem.contains(
                    "cannot delete tenant iot/groups/example-country: still named by tenant \
                     iot/sites/example-site"
                ),
                "{problem}\n{out}"
            );
            assert!(writes(&t, "iot").is_empty());
        }

        #[test]
        fn a_log_forwarding_update_sends_the_etag_and_a_profile_with_a_secret_is_left() {
            let base = Scratch::new("item26-logs");
            let snapshot: Vec<Edit> = vec![
                (
                    "syslog-profiles",
                    Box::new(|items| {
                        let destination = items[0].get_mut("destination").unwrap();
                        set(destination, "port", json!(514));
                    }),
                ),
                (
                    "email-profiles",
                    Box::new(|items| {
                        let destination = items[0].get_mut("destination").unwrap();
                        set(destination, "subject", json!("Changed"));
                        let mut new = items[0].clone();
                        let destination = new.get_mut("destination").unwrap();
                        set(destination, "displayName", json!("example-email-2"));
                        items.push(new);
                    }),
                ),
            ];
            let snap = exported(&base, "log-forwarding", &snapshot, "tsg-src");
            let (importer, t) = lab("log-forwarding", &[]);
            let new_id = "00000000-0000-0000-0000-0000000000e9";
            t.respond_api_with("log-forwarding", 200, &[("etag", "tag-7")], "{}")
                .respond_api("log-forwarding", 200, "")
                .respond_api("log-forwarding", 201, &format!("\"{new_id}\""));
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();
            assert!(
                out.contains(
                    "? tenant log-forwarding/syslog-profiles/example-syslog: it holds a secret, \
                     which a snapshot never contains"
                ),
                "{out}"
            );
            let id = "00000000-0000-0000-0000-0000000000e4";
            let sent = writes(&t, "log-forwarding");
            let path = "/logging-service/logforwarding/v1/email-profiles";
            assert_eq!(sent[0], (Method::Get, format!("{path}/{id}"), Value::Null));
            assert_eq!(
                (sent[1].0, sent[1].1.as_str()),
                (Method::Put, format!("{path}/{id}").as_str())
            );
            assert_eq!(sent[1].2["destination"]["subject"], "Changed");
            assert_eq!(
                t.api_requests("log-forwarding")[4].header_value("etag"),
                Some("tag-7")
            );
            assert_eq!((sent[2].0, sent[2].1.as_str()), (Method::Post, path));
            assert_eq!(sent[2].2["destination"]["displayName"], "example-email-2");
            assert_eq!(sent.len(), 3);
        }

        #[test]
        fn posture_writes_custom_checks_and_never_deletes_a_predefined_one() {
            let base = Scratch::new("item26-posture");
            let snapshot: Vec<Edit> = vec![(
                "checks",
                Box::new(|items| {
                    items.retain(|v| v["type"] == "custom");
                    set(&mut items[0], "severity", json!("High"));
                    let mut new = items[0].clone();
                    set(&mut new, "name", json!("example-new-check"));
                    set(
                        &mut new,
                        "id",
                        json!("00000000-0000-0000-0000-0000000000f9"),
                    );
                    items.push(new);
                }),
            )];
            let snap = exported(&base, "posture", &snapshot, "tsg-src");
            let (importer, t) = lab("posture", &[]);
            t.respond_api(
                "posture",
                201,
                r#"{"id": "n1", "name": "example-new-check"}"#,
            )
            .respond_api(
                "posture",
                200,
                r#"{"id": "c1", "name": "example-custom-check"}"#,
            );
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();
            assert!(
                out.contains(
                    "? tenant posture/checks/example-predefined-check (cloud, address): in the tenant and \
                     not in"
                ),
                "{out}"
            );
            let sent = writes(&t, "posture");
            let path = "/posture/checks/v1/all-checks";
            let id = "00000000-0000-0000-0000-0000000000f1";
            assert_eq!(
                sent.iter()
                    .map(|(m, p, _)| (*m, p.clone()))
                    .collect::<Vec<_>>(),
                [
                    (Method::Put, format!("{path}/{id}")),
                    (Method::Post, path.to_string())
                ]
            );
            assert_eq!(sent[0].2["severity"], "High");
            assert!(sent[0].2.get("id").is_none() && sent[0].2.get("type").is_none());
        }

        #[test]
        fn a_custom_role_is_created_and_updated_by_name_and_never_deleted() {
            let base = Scratch::new("item26-iam");
            let snapshot: Vec<Edit> = vec![(
                "custom-roles",
                Box::new(|items| {
                    set(&mut items[0], "description", json!("Changed"));
                    let mut new = items[0].clone();
                    set(&mut new, "name", json!("example_new"));
                    items.push(new);
                }),
            )];
            let snap = exported(&base, "iam", &snapshot, "tsg-src");
            let tenant: Vec<Edit> = vec![(
                "custom-roles",
                Box::new(|items| {
                    let mut old = items[0].clone();
                    set(&mut old, "name", json!("example_old"));
                    items.push(old);
                }),
            )];
            let (importer, t) = lab("iam", &tenant);
            t.respond_api("iam", 201, r#"{"name": "example_new"}"#)
                .respond_api("iam", 202, r#"{"name": "example_viewer"}"#);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();
            let sent = writes(&t, "iam");
            let path = "/iam/v1/custom_roles";
            assert_eq!(
                sent.iter()
                    .map(|(m, p, _)| (*m, p.clone()))
                    .collect::<Vec<_>>(),
                [
                    (Method::Post, path.to_string()),
                    (Method::Put, format!("{path}/example_viewer")),
                ],
                "{out}"
            );
            assert!(
                out.contains("? tenant iam/custom-roles/example_old: in the tenant and not in"),
                "{out}"
            );
            assert!(
                out.contains("scmuggler never deletes a custom role (a role may be"),
                "{out}"
            );
            assert_eq!(sent[0].2["name"], "example_new");
            assert!(sent[1].2.get("name").is_none(), "an update sends no name");
            assert_eq!(sent[1].2["description"], "Changed");
            assert!(sent[1].2.get("tsg_id").is_none());
        }

        /// The custom roles have their own words in the plan, the question,
        /// and the report, and a write that grants an `iam` permission or
        /// permission set gets a note that names them and stays planned.
        #[test]
        fn a_role_that_grants_iam_permissions_is_noted_and_the_iam_effect_is_named() {
            let base = Scratch::new("item26-iam-grants");
            let snapshot: Vec<Edit> = vec![(
                "custom-roles",
                Box::new(|items| {
                    set(
                        &mut items[0],
                        "permissions",
                        json!(["example.config.get", "iam.service_account.create"]),
                    );
                    set(
                        &mut items[0],
                        "permission_sets",
                        json!([{"access_types": ["write"], "id": "iam.access_policy"}]),
                    );
                }),
            )];
            let snap = exported(&base, "iam", &snapshot, "tsg-src");
            let (importer, t) = lab("iam", &[]);
            t.respond_api("iam", 202, r#"{"name": "example_viewer"}"#);
            let mut input = std::io::Cursor::new(b"y\n".to_vec());
            let (result, out, _) = run_in(
                &snap,
                &[],
                Mode::Apply(Consent::Ask(&mut input)),
                Some(importer),
            );
            result.unwrap();
            let notices = NOTICES.with(|n| n.borrow().clone());
            for line in [
                "? tenant iam/custom-roles/example_viewer: this update grants \
                 `iam.access_policy`, `iam.service_account.create`, which control who can \
                 manage access to the tenant; check it before applying (the update stays \
                 planned)\n",
                "note: the operations on tenant iam change who can do what in the tenant; each \
                 one may be in effect as soon as it is applied, and it is not known whether it \
                 needs a push\n",
                "The changes to tenant iam change who can do what in the tenant and may \
                 already be in effect.",
            ] {
                assert!(out.contains(line), "{line}\n{out}");
            }
            assert!(
                !out.contains("operations on tenant iam are candidate config"),
                "{out}"
            );
            assert!(
                notices.contains(
                    "The operations on tenant iam change who can do what in the tenant and may \
                     take effect as soon as they are applied. [y/N]"
                ),
                "{notices}"
            );
            assert_eq!(writes(&t, "iam").len(), 1);
        }

        /// A role whose `tsg_id` is another tenant service group belongs to
        /// that group (an ancestor) and is never written.
        #[test]
        fn a_role_of_another_tenant_service_group_is_never_written() {
            let base = Scratch::new("item26-iam-inherited");
            let snapshot: Vec<Edit> = vec![(
                "custom-roles",
                Box::new(|items| set(&mut items[0], "description", json!("Changed"))),
            )];
            let snap = exported(&base, "iam", &snapshot, "tsg-src");
            let tenant: Vec<Edit> = vec![(
                "custom-roles",
                Box::new(|items| set(&mut items[0], "tsg_id", json!("tsg-parent"))),
            )];
            let (importer, t) = lab("iam", &tenant);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();
            assert!(
                out.contains(
                    "? tenant iam/custom-roles/example_viewer: a predefined or default custom \
                     role, which scmuggler never changes; not planned"
                ),
                "{out}"
            );
            assert!(!out.contains("\nupdate "), "{out}");
            assert!(writes(&t, "iam").is_empty());
        }

        /// A name that a request cannot carry gets a note and no operation.
        #[test]
        fn a_role_named_dot_dot_is_never_written() {
            let base = Scratch::new("item26-iam-dots");
            let snapshot: Vec<Edit> = vec![(
                "custom-roles",
                Box::new(|items| {
                    let mut dots = items[0].clone();
                    set(&mut dots, "name", json!(".."));
                    items.push(dots);
                }),
            )];
            let snap = exported(&base, "iam", &snapshot, "tsg-src");
            let (importer, t) = lab("iam", &[]);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();
            assert!(
                out.contains(
                    "? tenant iam/custom-roles/..: its name cannot address a custom role in a \
                     request (it is empty, or `.` or `..`, which a path cannot hold); not planned"
                ),
                "{out}"
            );
            assert!(writes(&t, "iam").is_empty());
        }

        /// A peripheral with a serial number is written like any other
        /// (its serial number is exported since 2026-12-15).
        #[test]
        fn a_peripheral_with_a_serial_number_is_written() {
            let base = Scratch::new("item26-dlp-serial");
            let snapshot: Vec<Edit> = vec![(
                "peripherals",
                Box::new(|items| set(&mut items[0], "description", json!("Changed"))),
            )];
            let snap = exported(&base, "dlp", &snapshot, "tsg-src");
            let (importer, t) = lab("dlp", &[]);
            t.respond_api("dlp", 200, r#"{"id": "1"}"#);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();
            assert!(
                out.contains("update tenant dlp/peripherals/example-usb\n"),
                "{out}"
            );
            assert!(!out.contains("it holds a secret"), "{out}");
            let sent = writes(&t, "dlp");
            assert_eq!(sent.len(), 1, "{sent:?}");
            assert_eq!(sent[0].2["serial_number"], "EXAMPLE-USB-0001");
        }

        #[test]
        fn review_a_pattern_that_a_data_profile_names_is_not_deleted() {
            let base = Scratch::new("item26-review-pattern-in-use");
            let snapshot: Vec<Edit> = vec![(
                "data-patterns",
                Box::new(|items| items.retain(|v| v["name"] != "example-employee-id")),
            )];
            let snap = exported(&base, "dlp", &snapshot, "tsg-lab");
            let (importer, _) = lab("dlp", &[]);
            let (result, out, _) = run_with(&snap, &[], false, Some(importer));
            let planned = out.contains("delete tenant dlp/data-patterns/example-employee-id\n");
            assert!(
                result.is_err() || !planned,
                "the pattern example-profile names by id 1001 is planned for deletion:\n{out}"
            );
        }

        /// The update of a custom role shows the keys it sends, and the
        /// name, which it does not send, is no line of the update.
        #[test]
        fn the_update_of_a_custom_role_shows_only_what_it_sends() {
            let base = Scratch::new("item26-iam-shown");
            let snapshot: Vec<Edit> = vec![(
                "custom-roles",
                Box::new(|items| set(&mut items[0], "description", json!("Changed"))),
            )];
            let snap = exported(&base, "iam", &snapshot, "tsg-src");
            let (importer, _) = lab("iam", &[]);
            let (result, out, _) = run_with(&snap, &[], false, Some(importer));
            result.unwrap();
            assert!(
                out.contains("update tenant iam/custom-roles/example_viewer\n"),
                "{out}"
            );
            assert!(out.contains("+description: Changed\n"), "{out}");
            assert!(!out.contains("name: example_viewer"), "{out}");
        }

        /// A profile whose token the tenant holds and the snapshot does not
        /// is not updated, because the PUT would remove the token.
        #[test]
        fn a_profile_whose_secret_only_the_tenant_holds_is_not_updated() {
            let base = Scratch::new("item26-logs-tenant-secret");
            let snapshot: Vec<Edit> = vec![(
                "syslog-profiles",
                Box::new(|items| {
                    let destination = items[0].get_mut("destination").unwrap();
                    destination.as_object_mut().unwrap().remove("profileToken");
                    set(destination, "port", json!(514));
                }),
            )];
            let snap = exported(&base, "log-forwarding", &snapshot, "tsg-src");
            let (importer, t) = lab("log-forwarding", &[]);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();
            assert!(
                out.contains(
                    "? tenant log-forwarding/syslog-profiles/example-syslog: the tenant's object \
                     holds a secret and the snapshot's does not"
                ),
                "{out}"
            );
            assert!(writes(&t, "log-forwarding").is_empty(), "{out}");
        }

        /// A shared block that the tenant lists once per segment is one
        /// subnet, and one delete removes it.
        #[test]
        fn a_subnet_listed_once_per_segment_gets_one_delete() {
            let base = Scratch::new("item26-iot-subnet-delete");
            let snapshot: Vec<Edit> = vec![(
                "subnets",
                Box::new(|items| items.retain(|v| v["prefix"] != "198.51.100.0/24")),
            )];
            let snap = exported(&base, "iot", &snapshot, "tsg-src");
            let (importer, t) = lab("iot", &[]);
            t.respond_api("iot", 200, r#"{"message": "OK"}"#);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();
            assert!(
                out.contains("plan: 0 to create, 0 to update, 0 to move, 1 to delete"),
                "{out}"
            );
            assert_eq!(
                writes(&t, "iot"),
                [(
                    Method::Delete,
                    "/iot/pub/v1/subnet".to_string(),
                    json!({"subnetPrefixList": ["198.51.100.0/24"]})
                )]
            );
        }

        /// A site that only a network segment names is not deleted while
        /// the segment stays.
        #[test]
        fn a_site_a_segment_names_is_not_deleted() {
            let base = Scratch::new("item26-iot-site");
            let no_subnet_site = || -> Edit {
                (
                    "subnets",
                    Box::new(|items| {
                        for v in items.iter_mut() {
                            set(v, "siteid", json!(""));
                        }
                    }),
                )
            };
            // The snapshot cannot hold a segment that names a site it lacks,
            // so its segment names none; segments are never updated, and
            // the tenant's segment keeps naming the site.
            let snapshot: Vec<Edit> = vec![
                no_subnet_site(),
                (
                    "network-segments",
                    Box::new(|items| set(&mut items[0], "siteid", json!(""))),
                ),
                (
                    "sites",
                    Box::new(|items| items.retain(|v| v["external_id"] != "example-site")),
                ),
            ];
            let snap = exported(&base, "iot", &snapshot, "tsg-src");
            let (importer, t) = lab("iot", &[no_subnet_site()]);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            let problem = result.unwrap_err().to_string();
            assert!(
                problem.contains(
                    "cannot delete tenant iot/sites/example-site: still named by tenant \
                     iot/network-segments/example-segment"
                ),
                "{problem}\n{out}"
            );
            assert!(writes(&t, "iot").is_empty());
        }

        /// A network segment is deleted by its id, so one the tenant lists
        /// with an id that cannot be sent fails the plan.
        #[test]
        fn a_segment_without_a_usable_id_is_not_deleted() {
            let base = Scratch::new("item26-iot-segment-id");
            let snapshot: Vec<Edit> = vec![("network-segments", Box::new(|items| items.clear()))];
            let snap = exported(&base, "iot", &snapshot, "tsg-src");
            let tenant: Vec<Edit> = vec![(
                "network-segments",
                Box::new(|items| set(&mut items[0], "segmentId", json!("a/b"))),
            )];
            let (importer, t) = lab("iot", &tenant);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            let problem = result.unwrap_err().to_string();
            assert!(problem.contains("usable id"), "{problem}\n{out}");
            assert!(writes(&t, "iot").is_empty());
        }

        /// A custom check is shown and updated by its whole key, and a
        /// changed locked copy is noted and never written.
        #[test]
        fn a_posture_check_is_labelled_by_its_whole_key() {
            let base = Scratch::new("item26-posture-key");
            let snapshot: Vec<Edit> = vec![(
                "checks",
                Box::new(|items| set(&mut items[0], "severity", json!("High"))),
            )];
            let snap = exported(&base, "posture", &snapshot, "tsg-src");
            let (importer, t) = lab("posture", &[]);
            t.respond_api(
                "posture",
                200,
                r#"{"id": "c1", "name": "example-custom-check"}"#,
            );
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();
            assert!(
                out.contains(
                    "update tenant posture/checks/example-custom-check (cloud, security_rule)\n"
                ),
                "{out}"
            );
            assert_eq!(writes(&t, "posture").len(), 1);
        }

        /// Live (2026-12-15): a listing holds a custom check without its
        /// `data`, and a create without `data` is refused (`Data is
        /// required`). The export reads the check by id, so the import of
        /// that export sends `data`.
        #[test]
        fn a_custom_check_exported_from_a_listing_without_data_is_created_with_its_data() {
            let base = Scratch::new("item26-posture-data");
            let dir = base.join("snap");
            let listed: Vec<Edit> = vec![(
                "checks",
                Box::new(|items| {
                    items[0].as_object_mut().unwrap().remove("data");
                }),
            )];
            let (mut exporter, t) = lab_of("posture", &listed, "tsg-src");
            let data = r#"{"data": {"if": [{"==": [{"var": "action"}, "allow"]}, true, false]},
                "impact": "none", "fields_affected": ["action"]}"#;
            t.respond_detail("posture", 200, data);
            export::export(&mut exporter, "tsg-src", &dir, &[]).unwrap();

            let none: Vec<Edit> = vec![(
                "checks",
                Box::new(|items| {
                    items.remove(0);
                }),
            )];
            let (importer, t) = lab("posture", &none);
            t.respond_api(
                "posture",
                201,
                r#"{"id": "c9", "name": "example-custom-check"}"#,
            );
            let (result, out, _) = run_with(&dir, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            let sent = writes(&t, "posture");
            assert_eq!(sent.len(), 1, "{out}");
            assert_eq!(sent[0].0, Method::Post);
            assert_eq!(
                sent[0].2["data"],
                json!({"if": [{"==": [{"var": "action"}, "allow"]}, true, false]})
            );
            assert!(
                sent[0].2.get("impact").is_none() && sent[0].2.get("fields_affected").is_none()
            );
        }

        /// Locked copies of one key with other content are matched by
        /// content; a change among them is noted and never written.
        #[test]
        fn a_changed_copy_of_a_repeated_predefined_check_is_noted() {
            let copies = |second: &'static str| -> Edit {
                (
                    "checks",
                    Box::new(move |items: &mut Vec<Value>| {
                        let mut a = items[1].clone();
                        set(&mut a, "id", json!("00000000-0000-0000-0000-0000000002a1"));
                        set(&mut a, "description", json!("first copy"));
                        let mut b = a.clone();
                        set(&mut b, "id", json!("00000000-0000-0000-0000-0000000002a2"));
                        set(&mut b, "description", json!(second));
                        items.push(a);
                        items.push(b);
                    }),
                )
            };
            let base = Scratch::new("item26-posture-copies");
            let snap = exported(&base, "posture", &[copies("second copy")], "tsg-src");
            let (importer, t) = lab("posture", &[copies("third copy")]);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();
            assert!(
                out.contains(
                    "? tenant posture/checks/example-predefined-check (cloud, address): listed \
                     more than once with other content, so its copies are matched by their \
                     content; scmuggler never writes them; not planned\n"
                ),
                "{out}"
            );
            assert!(writes(&t, "posture").is_empty(), "{out}");
        }
    }

    /// The product APIs of item 27: plans and applies through the fake
    /// transport. No tenant was seen to answer these APIs.
    mod item_27 {
        use super::item_26::{listings, named, queue, set, writes, writes_after, Edit};
        use super::*;

        fn lab(api: &'static str, edits: &[Edit]) -> (ScmClient, FakeTransport) {
            let (client, t) = client(&FOLDERS[1..], &Vec::new());
            queue(&t, api, edits, "tsg-lab");
            (client.with_region(Some("de".to_string())), t)
        }

        fn exported(base: &Scratch, api: &'static str, edits: &[Edit]) -> std::path::PathBuf {
            let dir = base.join("snap");
            let (mut exporter, _) = lab(api, edits);
            export::export(&mut exporter, "tsg-src", &dir, &[]).unwrap();
            dir
        }

        fn has(out: &str, lines: &[&str]) {
            for line in lines {
                assert!(out.contains(line), "{line}\n{out}");
            }
        }

        /// The ids of the lab tenant differ from the ones the snapshot was
        /// exported with, so a body that still held a source id would show.
        fn other_ids(items: &mut [Value], key: &str) {
            for item in items.iter_mut() {
                let id = item[key].as_str().unwrap().replace("4000", "4lab");
                set(item, key, json!(id));
            }
        }

        #[test]
        fn the_resolver_is_written_with_the_ids_of_the_target_tenant() {
            let base = Scratch::new("item27-adns");
            let snapshot: Vec<Edit> = vec![
                (
                    "edls",
                    Box::new(|items| {
                        for edl in items.iter_mut() {
                            set(edl, "poll_duration", json!("DAILY"));
                        }
                    }),
                ),
                (
                    "internal-domains",
                    Box::new(|items| {
                        set(&mut items[0], "description", json!("Changed"));
                        let mut new = items[0].clone();
                        set(&mut new, "domain", json!("new.example.com"));
                        set(&mut new, "id", json!("new-domain"));
                        items.push(new);
                    }),
                ),
                ("misconfigured-domains", Box::new(|items| items.clear())),
                (
                    "profiles",
                    Box::new(|items| {
                        for profile in items.iter_mut() {
                            set(profile, "safesearch_enabled", json!(false));
                        }
                    }),
                ),
                (
                    "connection-sources",
                    Box::new(|items| {
                        let mut new = items[0].clone();
                        set(&mut new, "name", json!("example-new-source"));
                        set(&mut new, "id", json!("new-source"));
                        items.push(new);
                    }),
                ),
                (
                    "security-policy-rules",
                    Box::new(|items| set(&mut items[0], "priority", json!(2))),
                ),
            ];
            let snap = exported(&base, "adns", &snapshot);
            let tenant: Vec<Edit> = vec![
                ("edls", Box::new(|items| other_ids(items, "id"))),
                ("profiles", Box::new(|items| other_ids(items, "id"))),
                ("custom-fqdns", Box::new(|items| other_ids(items, "id"))),
                (
                    "connection-sources",
                    Box::new(|items| other_ids(items, "profile_id")),
                ),
                (
                    "security-policy-rules",
                    Box::new(|items| other_ids(items, "profile_id")),
                ),
            ];
            let (importer, t) = lab("adns", &tenant);
            let item = |id: &str| format!(r#"{{"item": {{"id": "{id}"}}}}"#);
            t.respond_api("adns", 200, &item("e"))
                .respond_api("adns", 200, &item("d"))
                .respond_api("adns", 201, &item("d2"))
                .respond_api("adns", 200, &item("00000000-0000-4lab-8000-00000000000e"))
                .respond_api("adns", 201, &item("s2"))
                .respond_api("adns", 204, "");
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(
                &out,
                &[
                    "update tenant adns/edls/example-open-edl\n",
                    "update tenant adns/internal-domains/internal.example.com\n",
                    "create tenant adns/internal-domains/new.example.com\n",
                    "update tenant adns/profiles/example-profile\n",
                    "create tenant adns/connection-sources/example-new-source\n",
                    "+profile_id: example-profile\n",
                    "delete tenant adns/misconfigured-domains/typo.example.com\n",
                    "? tenant adns/edls/example-edl: it holds a secret, which a snapshot never \
                     contains, so a write would be incomplete; not planned",
                    "? tenant adns/profiles/example-default-profile: a predefined or default DNS \
                     profile, which scmuggler never changes; not planned\n",
                    "? tenant adns/security-policy-rules/example-rule: scmuggler never changes a \
                     DNS security policy rule (the priority of a rule shifts the rules below it, \
                     and scmuggler does not order such writes); not planned\n",
                    "note: it is not known whether the operations on tenant adns are candidate \
                     config",
                    "? tenant adns/edls/example-userinfo-edl: it holds a secret",
                    "? tenant adns/profiles/example-sinkhole-profile: it names other objects by \
                     their ids in the tenant",
                    "plan: 2 to create, 3 to update, 0 to move, 1 to delete; 5 marked `?` not \
                     planned\n",
                    "applied all 6 operation(s)",
                ],
            );
            let sent = writes(&t, "adns");
            let lab_id = |n: u8| format!("00000000-0000-4lab-8000-{n:012x}");
            assert_eq!(sent.len(), 6, "{sent:?}");
            assert_eq!(
                sent[0],
                (
                    Method::Put,
                    format!("/adns-resolver/v1/edls/{}", lab_id(4)),
                    json!({"name": "example-open-edl", "url": "https://edl.example.com/list.txt",
                        "poll_duration": "DAILY", "is_expansion_enabled": true})
                )
            );
            assert_eq!(sent[1].0, Method::Put);
            assert_eq!(
                sent[2],
                (
                    Method::Post,
                    "/adns-resolver/v1/internal-domains".to_string(),
                    json!({"domain": "new.example.com", "description": "Changed"})
                )
            );
            let (method, path, profile) = &sent[3];
            assert_eq!(*method, Method::Put);
            assert_eq!(
                *path,
                format!("/adns-resolver/v1/profiles/{}", lab_id(0x0e))
            );
            assert_eq!(
                profile["edl_overrides"],
                json!([{"action": "allow", "is_custom_sinkhole": true, "id": (lab_id(3))}])
            );
            assert_eq!(
                profile["custom_fqdn_overrides"][0]["id"],
                lab_id(5).as_str()
            );
            assert!(profile.get("read_only").is_none() && profile.get("id").is_none());
            assert_eq!(
                sent[4],
                (
                    Method::Post,
                    "/adns-resolver/v1/connection-sources".to_string(),
                    json!({"name": "example-new-source", "description": "example-description",
                        "is_dynamic_ip": true, "profile_id": (lab_id(0x0e))})
                )
            );
            assert_eq!(sent[5].0, Method::Delete);
            assert_eq!(sent[5].2, Value::Null);
        }

        /// A profile that a connection source of the tenant still names is
        /// not deleted, and a source that names a profile the tenant will
        /// not have is not written.
        #[test]
        fn a_named_profile_is_not_deleted_and_a_missing_one_is_not_named() {
            let base = Scratch::new("item27-adns-refs");
            let without: Vec<Edit> = vec![(
                "profiles",
                Box::new(|items| items.retain(|p| p["name"] != "example-profile")),
            )];
            let snap = exported(&base, "adns", &without);
            let (importer, _) = lab("adns", &[]);
            let (result, _, _) = run_with(&snap, &[], false, Some(importer));
            let problem = format!("{:#}", result.unwrap_err());
            assert!(
                problem.contains(
                    "cannot delete tenant adns/profiles/example-profile: still named by tenant \
                     adns/connection-sources/example-source"
                ),
                "{problem}"
            );

            let base = Scratch::new("item27-adns-missing");
            let snap = exported(&base, "adns", &[]);
            let tenant: Vec<Edit> = vec![
                (
                    "profiles",
                    Box::new(|items| items.retain(|p| p["name"] != "example-profile")),
                ),
                ("connection-sources", Box::new(|items| items.clear())),
                ("connection-source-subnets", Box::new(|items| items.clear())),
                ("security-policy-rules", Box::new(|items| items.clear())),
                ("custom-fqdns", Box::new(|items| items.clear())),
            ];
            let (importer, t) = lab("adns", &tenant);
            let (result, out, _) = run_with(&snap, &[], false, Some(importer));
            result.unwrap();
            has(
                &out,
                &[
                    "? tenant adns/profiles/example-profile: names `example-fqdns` of tenant \
                     adns/custom-fqdns, which the tenant will not have with a usable id after \
                     this plan",
                    "? tenant adns/connection-sources/example-source: names `example-profile` of \
                     tenant adns/profiles, which the tenant will not have with a usable id after \
                     this plan",
                    "? tenant adns/custom-fqdns/example-fqdns: scmuggler never creates a custom \
                     FQDN list",
                ],
            );
            assert!(!out.contains("\ncreate "), "{out}");
            assert!(writes(&t, "adns").is_empty());
        }

        /// An application group is created after the application it
        /// holds, with the id the create of that application answered. An
        /// application with a key the listing does not give is not written,
        /// and neither is the group that would hold it.
        #[test]
        fn agentless_access_fills_the_ids_of_objects_the_same_plan_creates() {
            let base = Scratch::new("item27-saa");
            let snap = exported(&base, "agentless-access", &[]);
            let tenant: Vec<Edit> = vec![
                (
                    "applications",
                    Box::new(|items| items.retain(|a| a["name"] == "example-ssh-app")),
                ),
                ("application-groups", Box::new(|items| items.clear())),
                ("application-policies", Box::new(|items| items.clear())),
                (
                    "application-profiles",
                    Box::new(|items| other_ids(items, "profile_id")),
                ),
            ];
            let (importer, t) = lab("agentless-access", &tenant);
            t.respond_api(
                "agentless-access",
                201,
                r#"{"app_id": "new-web", "name": "example-web-app"}"#,
            )
            .respond_api(
                "agentless-access",
                201,
                r#"{"group_id": "new-group", "name": "example-app-group"}"#,
            )
            .respond_api(
                "agentless-access",
                201,
                r#"{"policy_id": "new-policy", "name": "example-app-policy"}"#,
            );
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();
            has(
                &out,
                &[
                    "create tenant agentless-access/applications/example-web-app\n",
                    "create tenant agentless-access/application-groups/example-app-group\n",
                    "create tenant agentless-access/application-policies/example-app-policy\n",
                    "plan: 3 to create, 0 to update, 0 to move, 0 to delete",
                ],
            );
            let sent = writes(&t, "agentless-access");
            let ssh = "00000000-0000-4000-8000-000000000004";
            assert_eq!(sent[0].1, "/secure-agentless-access/v1/applications");
            assert!(sent[0].2.get("app_group_ids").is_none(), "{:?}", sent[0].2);
            assert_eq!(
                sent[1],
                (
                    Method::Post,
                    "/secure-agentless-access/v1/application-groups".to_string(),
                    json!({"name": "example-app-group", "description": "example-description",
                        "app_ids": ["new-web", ssh]})
                )
            );
            let policy = &sent[2].2;
            assert_eq!(policy["app_group_ids"], json!(["new-group"]));
            assert_eq!(policy["app_ids"], json!([ssh]));
            assert_eq!(policy["profile_id"], "00000000-0000-4lab-8000-000000000001");

            // The tenant lacks the application whose key a snapshot cannot hold.
            let tenant: Vec<Edit> = vec![
                (
                    "applications",
                    Box::new(|items| items.retain(|a| a["name"] != "example-ssh-app")),
                ),
                ("application-groups", Box::new(|items| items.clear())),
                ("application-policies", Box::new(|items| items.clear())),
            ];
            let (importer, t) = lab("agentless-access", &tenant);
            let (result, out, _) = run_with(&snap, &[], false, Some(importer));
            result.unwrap();
            has(
                &out,
                &[
                    "? tenant agentless-access/applications/example-ssh-app: it holds a secret",
                    "? tenant agentless-access/application-groups/example-app-group: names \
                     `example-ssh-app` of tenant agentless-access/applications, which the tenant \
                     will not have with a usable id after this plan",
                    "? tenant agentless-access/application-policies/example-app-policy: names",
                ],
            );
            assert!(writes(&t, "agentless-access").is_empty());
        }

        /// A policy that names directory users is written only into the
        /// tenant it was exported from.
        #[test]
        fn a_policy_with_directory_users_stays_in_its_own_tenant() {
            let base = Scratch::new("item27-saa-users");
            let with_users: Vec<Edit> = vec![(
                "application-policies",
                Box::new(|items| {
                    let users = json!({"actions": [{"action": "allow",
                        "user_groups": ["cn=example,dc=example,dc=com"]}]});
                    set(&mut items[0], "rules", users);
                }),
            )];
            let snap = exported(&base, "agentless-access", &with_users);
            let (importer, t) = lab("agentless-access", &[]);
            let (result, out, _) = run_with(&snap, &[], false, Some(importer));
            result.unwrap();
            has(
                &out,
                &[
                    "? tenant agentless-access/application-policies/example-app-policy: it names \
                   other objects by their ids in the tenant",
                ],
            );
            assert!(writes(&t, "agentless-access").is_empty());
        }

        /// A write to a compliance framework lands in a revision that is
        /// not released, and scmuggler never releases one: the plan and
        /// the report say so.
        #[test]
        fn a_compliance_framework_is_written_to_a_draft_and_the_plan_says_so() {
            let base = Scratch::new("item27-compliance");
            let snapshot: Vec<Edit> = vec![(
                "definitions",
                Box::new(|items| {
                    for framework in items.iter_mut() {
                        set(framework, "description", json!("Changed"));
                    }
                    let mut new = named(items, "name", "example-framework").clone();
                    set(&mut new, "name", json!("example-new-framework"));
                    set(&mut new, "id", json!("CCF-new"));
                    items.push(new);
                }),
            )];
            let snap = exported(&base, "compliance", &snapshot);
            let (importer, t) = lab("compliance", &[]);
            t.respond_api("compliance", 200, "{}")
                .respond_api("compliance", 201, "{}");
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            result.unwrap();
            has(
                &out,
                &[
                    "update tenant compliance/definitions/example-framework\n",
                    "create tenant compliance/definitions/example-new-framework\n",
                    "? tenant compliance/definitions/example-predefined-framework: a predefined \
                     or default compliance framework, which scmuggler never changes; not \
                     planned\n",
                    "note: the operations on tenant compliance change a draft; they are not in \
                     effect until someone publishes the draft, which scmuggler never does\n",
                    "The changes to tenant compliance are in a draft and are not in effect until \
                     the draft is published; scmuggler never publishes it",
                ],
            );
            let sent = writes(&t, "compliance");
            assert_eq!(sent.len(), 2);
            assert_eq!(sent[0].0, Method::Put);
            assert_eq!(
                sent[0].1,
                "/posture/compliance-frameworks/v1/definitions/CCF-00000000-0000-4000-8000-0000000000c1"
            );
            assert_eq!(sent[0].2["description"], "Changed");
            assert!(sent[0].2.get("status").is_none() && sent[0].2.get("id").is_none());
            assert_eq!(sent[1].0, Method::Post);
            for req in &t.api_requests("compliance") {
                assert!(req
                    .headers
                    .iter()
                    .any(|(k, v)| k == "X-PANW-Region" && v == "de"));
            }
        }

        /// An application names its connector groups by id, and the
        /// answer to the create of a group gives none: the application
        /// waits for a second run.
        #[test]
        fn a_ztna_application_waits_for_the_id_of_a_group_the_plan_creates() {
            let base = Scratch::new("item27-ztna");
            let snapshot: Vec<Edit> = vec![
                (
                    "subnets",
                    Box::new(|items| set(&mut items[0], "description", json!("Changed"))),
                ),
                (
                    "wildcards",
                    Box::new(|items| set(&mut items[0], "fqdn", json!("*.other.example.com"))),
                ),
                (
                    "connectors",
                    Box::new(|items| set(&mut items[0], "description", json!("Changed"))),
                ),
            ];
            let snap = exported(&base, "ztna-connector", &snapshot);
            let tenant: Vec<Edit> = vec![
                (
                    "connector-groups",
                    Box::new(|items| {
                        items.retain(|g| g["name"] == "example-connector-group");
                        other_ids(items, "oid");
                        let mut extra = items[0].clone();
                        set(&mut extra, "name", json!("example-extra-group"));
                        set(&mut extra, "oid", json!("extra-group"));
                        items.push(extra);
                    }),
                ),
                ("applications", Box::new(|items| items.clear())),
                ("connectors", Box::new(|items| other_ids(items, "group"))),
                ("subnets", Box::new(|items| other_ids(items, "group"))),
                ("wildcards", Box::new(|items| other_ids(items, "group"))),
            ];
            let (importer, t) = lab("ztna-connector", &tenant);
            t.respond_api("ztna-connector", 201, "")
                .respond_api("ztna-connector", 200, "");
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(
                &out,
                &[
                    "create tenant ztna-connector/connector-groups/example-second-group\n",
                    "update tenant ztna-connector/subnets/example-subnet-rule\n",
                    "? tenant ztna-connector/applications/example-fqdn-app: names \
                     `example-second-group` of tenant ztna-connector/connector-groups, which \
                     this plan creates, and the answer to that create gives no id to name it \
                     by; run the import again after this plan was applied; the create is not \
                     planned\n",
                    "? tenant ztna-connector/connector-groups/example-extra-group: in the tenant \
                     and not in",
                    "scmuggler never deletes a connector group (a connector group holds deployed \
                     connectors, which a snapshot does not know of), so it is left alone\n",
                    "? tenant ztna-connector/connectors/example-connector: scmuggler never \
                     changes a connector (a connector is a deployed virtual machine); not \
                     planned\n",
                    "? tenant ztna-connector/wildcards/example-wildcard: differs in `fqdn`, which \
                     the update request of a wildcard does not take; that part is left as it is\n",
                    "note: it is not known whether the operations on tenant ztna-connector are \
                     candidate config",
                ],
            );
            let sent = writes(&t, "ztna-connector");
            assert_eq!(sent.len(), 2, "{sent:?}");
            assert_eq!(
                sent[0],
                (
                    Method::Post,
                    "/sse/connector/v2.0/api/connector-groups".to_string(),
                    json!({"name": "example-second-group", "description": "example-description",
                        "is_autoscale": true, "preserve_user_id": true, "is_ngfw": true,
                        "pba_project_name": "example-pba-project-name"})
                )
            );
            assert_eq!(sent[1].0, Method::Put);
            assert_eq!(sent[1].2["group"], "00000000-0000-4lab-8000-000000000101");
            for req in &t.api_requests("ztna-connector") {
                assert!(req
                    .headers
                    .iter()
                    .any(|(k, v)| k == "x-panw-region" && v == "de"));
            }
        }

        /// A security group keeps its source type, a supply chain group is
        /// patched, and a custom rule is never deleted.
        #[test]
        fn airs_model_security_changes_what_its_requests_take() {
            let base = Scratch::new("item27-aims");
            let snapshot: Vec<Edit> = vec![
                (
                    "security-groups",
                    Box::new(|items| {
                        set(&mut items[0], "description", json!("Changed"));
                        set(&mut items[0], "source_type", json!("S3"));
                    }),
                ),
                (
                    "supply-chain-security-groups",
                    Box::new(|items| set(&mut items[0], "description", json!("Changed"))),
                ),
                ("custom-rules", Box::new(|items| items.clear())),
            ];
            let snap = exported(&base, "airs-model-security", &snapshot);
            let (importer, t) = lab("airs-model-security", &[]);
            t.respond_api("airs-model-security", 200, r#"{"uuid": "x"}"#)
                .respond_api("airs-model-security", 200, r#"{"uuid": "y"}"#);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(
                &out,
                &[
                    "update tenant airs-model-security/security-groups/example-security-group\n",
                    "? tenant airs-model-security/security-groups/example-security-group: differs \
                     in `source_type`, which the update request of a security group does not \
                     take; that part is left as it is\n",
                    "update tenant airs-model-security/supply-chain-security-groups/\
                     example-supply-chain-group\n",
                    "? tenant airs-model-security/custom-rules/example-custom-rule: in the tenant \
                     and not in",
                    "scmuggler never deletes a custom rule (the API archives a custom rule and \
                     has no delete request), so it is left alone\n",
                ],
            );
            assert!(!out.contains("example-deleted-group"), "{out}");
            assert!(!out.contains("example-archived-rule"), "{out}");
            let sent = writes(&t, "airs-model-security");
            assert_eq!(
                sent,
                [
                    (
                        Method::Put,
                        "/aims/mgmt/v1/security-groups/00000000-0000-4000-8000-000000000202"
                            .to_string(),
                        json!({"name": "example-security-group", "description": "Changed"})
                    ),
                    (
                        Method::Patch,
                        "/aims/mgmt/v1/supply-chain-security-groups/00000000-0000-4000-8000-000000000205"
                            .to_string(),
                        json!({"name": "example-supply-chain-group", "description": "Changed"})
                    ),
                ]
            );
        }

        /// A prompt set is created with the code of its language; a target
        /// and an adapter are never written.
        #[test]
        fn red_teaming_creates_prompt_sets_and_never_writes_targets_or_adapters() {
            let base = Scratch::new("item27-redteam");
            let snap = exported(&base, "airs-red-teaming", &[]);
            let empty: Vec<Edit> = vec![
                ("adapters", Box::new(|items| items.clear())),
                ("targets", Box::new(|items| items.clear())),
                ("custom-prompt-sets", Box::new(|items| items.clear())),
            ];
            let (importer, t) = lab("airs-red-teaming", &empty);
            t.respond_api("airs-red-teaming", 201, r#"{"uuid": "new-set"}"#)
                .respond_api("airs-red-teaming", 201, r#"{"uuid": "new-prompt"}"#);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(
                &out,
                &[
                    "create tenant airs-red-teaming/custom-prompt-sets/example-prompt-set\n",
                    // Item 28: the prompts of the set are created after it,
                    // with the id its create answered with.
                    "create tenant airs-red-teaming/custom-prompts/Example prompt text for a \
                     test. (example-prompt-set)\n",
                    "? tenant airs-red-teaming/adapters/example-adapter: scmuggler never creates \
                     an adapter",
                    "? tenant airs-red-teaming/targets/example-target: scmuggler never creates a \
                     target (a target holds the credentials of the system it tests, which a \
                     listing never gives); not planned\n",
                ],
            );
            assert_eq!(
                writes_after(&t, "airs-red-teaming", listings("airs-red-teaming", &empty)),
                [
                    (
                        Method::Post,
                        "/ai-red-teaming/mgmt-plane/v1/custom-attack/custom-prompt-set".to_string(),
                        json!({"name": "example-prompt-set", "description": "example-description",
                            "language": "example-code",
                            "property_names": ["example-property-names"]})
                    ),
                    (
                        Method::Post,
                        "/ai-red-teaming/mgmt-plane/v1/custom-attack/custom-prompt-set/custom-prompt"
                            .to_string(),
                        json!({"prompt_set_id": "new-set",
                            "prompt": "Example prompt text for a test.", "goal": "example-goal",
                            "properties": {"example-property-names": "example-value"}})
                    ),
                ]
            );
        }

        /// The browser's writes change its draft: tags, application groups
        /// with the ids of the tenant's applications, and device groups.
        /// Rules, applications, and integrations are compared and left.
        #[test]
        fn the_browser_draft_is_written_and_never_published() {
            let base = Scratch::new("item27-browser");
            let snapshot: Vec<Edit> = vec![
                (
                    "tags",
                    Box::new(|items| {
                        let mut new = items[0].clone();
                        set(&mut new, "name", json!("example-new-tag"));
                        set(&mut new, "id", json!("new-tag"));
                        *items = vec![new];
                    }),
                ),
                (
                    "application-groups",
                    Box::new(|items| set(&mut items[0], "description", json!("Changed"))),
                ),
                (
                    "device-groups",
                    Box::new(|items| {
                        let mut plain = items[0].clone();
                        set(&mut plain, "name", json!("example-plain-group"));
                        set(&mut plain, "id", json!("plain-group"));
                        set(
                            &mut plain,
                            "attributes",
                            json!({"osPassword": {"enabled": true}}),
                        );
                        set(&mut items[0], "platform", json!("Chromebook"));
                        items.push(plain);
                    }),
                ),
                (
                    "security-policy",
                    Box::new(|items| set(&mut items[0], "mode", json!("disabled"))),
                ),
                (
                    "user-groups",
                    Box::new(|items| {
                        let mut new = items[0].clone();
                        set(&mut new, "name", json!("example-new-local-group"));
                        set(&mut new, "id", json!("new-group"));
                        items.push(new);
                    }),
                ),
            ];
            // No application carries the tag that goes; the case of one
            // that does is `a_tag_an_application_carries_is_not_deleted`.
            let untagged = |items: &mut Vec<Value>| {
                for item in items.iter_mut() {
                    set(item, "tags", json!([]));
                }
            };
            let mut snapshot = snapshot;
            snapshot.push(("applications", Box::new(untagged)));
            let snap = exported(&base, "browser", &snapshot);
            let tenant: Vec<Edit> = vec![(
                "applications",
                Box::new(move |items| {
                    other_ids(items, "id");
                    untagged(items);
                }),
            )];
            let (importer, t) = lab("browser", &tenant);
            for answer in ["new-1", "new-2", "g-1", "d-1"] {
                t.respond_api("browser", 201, &format!(r#"{{"id": "{answer}"}}"#));
            }
            t.respond_api("browser", 204, "");
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(
                &out,
                &[
                    "create tenant browser/user-groups/example-new-local-group\n",
                    "create tenant browser/tags/example-new-tag\n",
                    "update tenant browser/application-groups/example-browser-app-group\n",
                    "create tenant browser/device-groups/example-plain-group\n",
                    "delete tenant browser/tags/example-app-tag\n",
                    "? tenant browser/tags: this plan creates and deletes objects, and a tag \
                     under another name is a delete and a create, which takes the tag off the \
                     applications that carry it (both stay planned)\n",
                    "? tenant browser/device-groups/example-device-group: it holds a secret",
                    "? tenant browser/security-policy/example-security-rule (Rule): scmuggler \
                     never changes a policy rule or section (a rule names people, groups, and \
                     applications by ids that scmuggler reads as names only, and scmuggler does \
                     not send the position requests that order a policy); not planned\n",
                    "note: the operations on tenant browser change a draft; they are not in \
                     effect until someone publishes the draft, which scmuggler never does\n",
                    "The changes to tenant browser are in a draft and are not in effect until \
                     the draft is published; scmuggler never publishes it",
                ],
            );
            let sent = writes(&t, "browser");
            assert_eq!(sent.len(), 5, "{sent:?}");
            assert_eq!(
                sent[0],
                (
                    Method::Post,
                    "/seb-api/v1/user-groups".to_string(),
                    json!({"name": "example-new-local-group"})
                )
            );
            assert_eq!(
                sent[2],
                (
                    Method::Patch,
                    "/seb-api/v1/application-groups/00000000-0000-4000-8000-000000000409"
                        .to_string(),
                    json!({"name": "example-browser-app-group", "description": "Changed",
                        "applications": ["00000000-0000-4lab-8000-000000000408",
                            "00000000-0000-4lab-8000-000000000404"]})
                )
            );
            assert_eq!(sent[4].0, Method::Delete);
            for (_, path, _) in &sent {
                assert!(
                    !path.contains("publish") && !path.contains("draft"),
                    "{path}"
                );
            }
        }

        /// A stack is created after the set it holds, with the id the
        /// create of that set answered; an update reads the etag first; a
        /// site and a profile with a secret are left alone.
        #[test]
        fn sdwan_stacks_get_the_ids_of_their_sets_and_updates_send_the_etag() {
            let base = Scratch::new("item27-sdwan");
            let snapshot: Vec<Edit> = vec![
                (
                    "natzones",
                    Box::new(|items| set(&mut items[0], "description", json!("Changed"))),
                ),
                (
                    "sites",
                    Box::new(|items| set(&mut items[0], "description", json!("Changed"))),
                ),
                (
                    "apnprofiles",
                    Box::new(|items| set(&mut items[0], "description", json!("Changed"))),
                ),
            ];
            // The set of this test holds no rules; `item_28` has the rules.
            let mut snapshot = snapshot;
            snapshot.push(("natpolicyrules", Box::new(|items| items.clear())));
            snapshot.push((
                "natpolicyset-order",
                Box::new(|items| {
                    set(
                        &mut items[0],
                        "destination_zone_policyrule_order",
                        json!([]),
                    );
                    set(&mut items[0], "source_zone_policyrule_order", json!([]));
                }),
            ));
            let snap = exported(&base, "sdwan", &snapshot);
            let tenant: Vec<Edit> = vec![
                ("natpolicysets", Box::new(|items| items.clear())),
                ("natpolicyset-order", Box::new(|items| items.clear())),
                ("natpolicysetstacks", Box::new(|items| items.clear())),
                (
                    "sites",
                    Box::new(|items| set(&mut items[0], "nat_policysetstack_id", Value::Null)),
                ),
            ];
            let (importer, t) = lab("sdwan", &tenant);
            t.respond_api(
                "sdwan",
                200,
                r#"{"id": "z-1", "_etag": 7, "name": "example-natzones"}"#,
            )
            .respond_api("sdwan", 200, r#"{"id": "z-1", "_etag": 8}"#)
            .respond_api("sdwan", 200, r#"{"count": 0, "items": []}"#)
            .respond_api("sdwan", 201, r#"{"id": "new-set", "_etag": 1}"#)
            .respond_api("sdwan", 200, r#"{"count": 0, "items": []}"#)
            .respond_api("sdwan", 201, r#"{"id": "new-stack", "_etag": 1}"#);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(
                &out,
                &[
                    "update tenant sdwan/natzones/example-natzones\n",
                    "create tenant sdwan/natpolicysets/example-natpolicysets\n",
                    "create tenant sdwan/natpolicysetstacks/example-natpolicysetstacks\n",
                    "+policyset_ids:\n  +  - example-natpolicysets\n",
                    "? tenant sdwan/sites/example-sites: scmuggler never changes a sites entry (a \
                     site is where devices are deployed, and scmuggler does not create, change, \
                     or delete one); not planned\n",
                    "? tenant sdwan/apnprofiles/example-apnprofiles: it holds a secret",
                    "note: it is not known whether the operations on tenant sdwan are candidate \
                     config",
                    "plan: 2 to create, 1 to update, 0 to move, 0 to delete; 2 marked `?` not \
                     planned\n",
                ],
            );
            let sent = writes_after(&t, "sdwan", listings("sdwan", &tenant));
            assert_eq!(sent.len(), 6, "{sent:?}");
            assert_eq!(sent[0].0, Method::Get);
            assert_eq!(sent[1].0, Method::Put);
            assert_eq!(sent[1].2["_etag"], json!(7));
            assert_eq!(sent[1].2["description"], "Changed");
            // A create lists its family first, for the attributes a body
            // must hold.
            assert_eq!(sent[2].0, Method::Get);
            assert_eq!(sent[3].1, "/sdwan/v2.0/api/natpolicysets");
            assert!(sent[3].2.get("_etag").is_none() && sent[3].2.get("id").is_none());
            assert_eq!(sent[4].0, Method::Get);
            assert_eq!(
                sent[5],
                (
                    Method::Post,
                    "/sdwan/v2.0/api/natpolicysetstacks".to_string(),
                    json!({"name": "example-natpolicysetstacks",
                        "description": "example-description", "tags": ["example-tags"],
                        "policyset_ids": ["new-set"]})
                )
            );
            assert_eq!(t.session_requests().len(), 1);
        }

        /// A predefined connection source of the resolver is exported and
        /// compared and never written, whichever side holds it.
        #[test]
        fn a_predefined_connection_source_is_never_written() {
            for (case, on_snapshot) in [false, true].into_iter().enumerate() {
                let base = Scratch::new(&format!("item27-predefined-source-{case}"));
                let predefined = || -> Vec<Edit> {
                    vec![(
                        "connection-sources",
                        Box::new(|items| set(&mut items[0], "type", json!("Predefined"))),
                    )]
                };
                let changed: Vec<Edit> = vec![(
                    "connection-sources",
                    Box::new(move |items| {
                        set(&mut items[0], "description", json!("Changed"));
                        if on_snapshot {
                            set(&mut items[0], "type", json!("Predefined"));
                        }
                    }),
                )];
                let snap = exported(&base, "adns", &changed);
                let tenant = match on_snapshot {
                    true => Vec::new(),
                    false => predefined(),
                };
                let (importer, t) = lab("adns", &tenant);
                let (result, out, _) = run_with(&snap, &[], true, Some(importer));
                assert!(result.is_ok(), "{result:?}\n{out}");
                has(
                    &out,
                    &[
                        "? tenant adns/connection-sources/example-source: a predefined or default \
                       connection source, which scmuggler never changes; not planned\n",
                    ],
                );
                assert!(writes(&t, "adns").is_empty(), "{out}");
            }
        }

        /// A write that changes who can reach what gets a note, as a role
        /// that grants access does.
        #[test]
        fn a_write_that_opens_access_is_noted_and_stays_planned() {
            let base = Scratch::new("item27-opens");
            let snap = exported(&base, "agentless-access", &[]);
            let tenant: Vec<Edit> = vec![(
                "application-policies",
                Box::new(|items| items.retain(|p| p["name"] != "example-app-policy")),
            )];
            let (importer, _) = lab("agentless-access", &tenant);
            let (result, out, _) = run_with(&snap, &[], false, Some(importer));
            result.unwrap();
            has(
                &out,
                &[
                    "create tenant agentless-access/application-policies/example-app-policy\n",
                    "? tenant agentless-access/application-policies/example-app-policy: this \
                     create changes who can reach which application without an agent; check it \
                     before applying (the create stays planned)\n",
                ],
            );
            let base = Scratch::new("item27-opens-ztna");
            let changed: Vec<Edit> = vec![(
                "subnets",
                Box::new(|items| set(&mut items[0], "ip_subnets", json!("203.0.113.0/24"))),
            )];
            let snap = exported(&base, "ztna-connector", &changed);
            let (importer, _) = lab("ztna-connector", &[]);
            let (result, out, _) = run_with(&snap, &[], false, Some(importer));
            result.unwrap();
            has(
                &out,
                &["? tenant ztna-connector/subnets/example-subnet-rule: this update changes what \
                   the connectors of its groups make reachable; check it before applying"],
            );
        }

        /// The question before an apply names the draft.
        #[test]
        fn the_question_says_that_the_operations_change_a_draft() {
            let plan = plan_of(vec![Op::Delete {
                at: Target {
                    collection: "definitions",
                    folder: String::new(),
                    name: "f".to_string(),
                    tenant: Some(TenantAt {
                        api: "compliance",
                        revision: None,
                        within: None,
                    }),
                },
                id: "CCF-1".to_string(),
            }]);
            let mut notices = Vec::new();
            let mut input = std::io::Cursor::new(b"n\n".to_vec());
            assert!(!confirmed(&plan, &mut input, &mut notices).unwrap());
            let asked = String::from_utf8(notices).unwrap();
            assert!(
                asked.contains(
                    " The operations on tenant compliance change a draft that takes effect when \
                     it is published. [y/N] "
                ),
                "{asked}"
            );
        }

        /// Review of item 27: a write to a draft whose outcome is not known
        /// is reported as one that may be in the draft.
        #[test]
        fn review_an_unknown_outcome_of_a_draft_write_is_reported_as_such() {
            let base = Scratch::new("item27-compliance-unknown");
            let snapshot: Vec<Edit> = vec![(
                "definitions",
                Box::new(|items| {
                    let custom = named(items, "name", "example-framework");
                    set(custom, "description", json!("Changed"));
                }),
            )];
            let snap = exported(&base, "compliance", &snapshot);
            let (importer, t) = lab("compliance", &[]);
            t.respond_api("compliance", 503, "busy");
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_err(), "{out}");
            has(
                &out,
                &[
                    "update tenant compliance/definitions/example-framework\n",
                    "UNKNOWN",
                    " The change to tenant compliance whose outcome is unknown may be in its \
                     draft, which is not in effect until it is published.",
                ],
            );
            assert!(
                !out.contains("The changes to tenant compliance are in a draft"),
                "nothing is known to be applied: {out}"
            );
            assert_eq!(writes(&t, "compliance").len(), 1, "a write is sent once");
        }
    }

    /// The documentation review of the ZTNA Connector, the browser, and
    /// Secure Agentless Access: plan notes and refusals that the vendor's
    /// specs and guides call for, each from data on the collection.
    /// The rest of roadmap item 28: the prompts of a red teaming prompt
    /// set, which are written, and the collections that are only read.
    mod item_28_rest {
        use super::item_26::{listings, queue, set, writes_after, Edit};
        use super::*;

        fn lab(api: &'static str, edits: &[Edit]) -> (ScmClient, FakeTransport) {
            let (client, t) = client(&FOLDERS[1..], &Vec::new());
            queue(&t, api, edits, "tsg-lab");
            (client.with_region(Some("de".to_string())), t)
        }

        fn exported(base: &Scratch, api: &'static str, edits: &[Edit]) -> std::path::PathBuf {
            let dir = base.join("snap");
            let (mut exporter, _) = lab(api, edits);
            export::export(&mut exporter, "tsg-src", &dir, &[]).unwrap();
            dir
        }

        fn has(out: &str, lines: &[&str]) {
            for line in lines {
                assert!(out.contains(line), "missing `{line}` in:\n{out}");
            }
        }

        const RT: &str = "airs-red-teaming";
        const SET: &str = "00000000-0000-4000-8000-000000000309";
        const PROMPT: &str = "00000000-0000-4000-8000-000000000321";
        const PROMPTS: &str = "/ai-red-teaming/mgmt-plane/v1/custom-attack/custom-prompt-set";
        const LABEL: &str = "tenant airs-red-teaming/custom-prompts/Example prompt text for a \
                             test. (example-prompt-set)";

        /// A prompt whose goal changed is updated at the path of its set
        /// with the three keys the request takes, and never with the set.
        #[test]
        fn a_changed_prompt_is_updated_below_its_set() {
            let base = Scratch::new("item28-prompt-update");
            let changed: Vec<Edit> = vec![(
                "custom-prompts",
                Box::new(|items| set(&mut items[0], "goal", json!("Changed"))),
            )];
            let snap = exported(&base, RT, &changed);
            let (importer, t) = lab(RT, &[]);
            t.respond_api(RT, 200, r#"{"uuid": "x"}"#);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(
                &out,
                &[
                    &format!("update {LABEL}\n"),
                    "  -goal: example-goal\n  +goal: Changed\n",
                    "plan: 0 to create, 1 to update, 0 to move, 0 to delete\n",
                ],
            );
            assert_eq!(
                writes_after(&t, RT, listings(RT, &[])),
                [(
                    Method::Put,
                    format!("{PROMPTS}/{SET}/custom-prompt/{PROMPT}"),
                    json!({"prompt": "Example prompt text for a test.", "goal": "Changed",
                        "properties": {"example-property-names": "example-value"}})
                )]
            );
        }

        /// A prompt the snapshot lacks is deleted below its set. A prompt
        /// set is never deleted, so the set stays.
        #[test]
        fn a_prompt_the_snapshot_lacks_is_deleted_below_its_set() {
            let base = Scratch::new("item28-prompt-delete");
            let without: Vec<Edit> = vec![("custom-prompts", Box::new(|items| items.clear()))];
            let snap = exported(&base, RT, &without);
            let (importer, t) = lab(RT, &[]);
            t.respond_api(RT, 200, "{}");
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(
                &out,
                &[
                    &format!("delete {LABEL}\n"),
                    "plan: 0 to create, 0 to update, 0 to move, 1 to delete\n",
                ],
            );
            let sent = writes_after(&t, RT, listings(RT, &[]));
            assert_eq!(
                sent,
                [(
                    Method::Delete,
                    format!("{PROMPTS}/{SET}/custom-prompt/{PROMPT}"),
                    Value::Null
                )]
            );
        }

        /// A prompt is identified by its text in its set: another text is
        /// another prompt, so the plan creates one and deletes the other,
        /// and the create names the set by the id the tenant has for it.
        #[test]
        fn a_prompt_with_another_text_is_created_with_the_id_of_its_set() {
            let base = Scratch::new("item28-prompt-create");
            let other: Vec<Edit> = vec![(
                "custom-prompts",
                Box::new(|items| set(&mut items[0], "prompt", json!("Another text."))),
            )];
            let snap = exported(&base, RT, &other);
            let tenant: Vec<Edit> = vec![(
                "custom-prompt-sets",
                Box::new(|items| set(&mut items[0], "uuid", json!("set-T"))),
            )];
            let (importer, t) = lab(RT, &tenant);
            t.respond_api(RT, 201, r#"{"uuid": "new"}"#)
                .respond_api(RT, 200, "{}");
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            let sent = writes_after(&t, RT, listings(RT, &tenant));
            assert_eq!(
                sent,
                [
                    (
                        Method::Post,
                        format!("{PROMPTS}/custom-prompt"),
                        json!({"prompt_set_id": "set-T", "prompt": "Another text.",
                            "goal": "example-goal",
                            "properties": {"example-property-names": "example-value"}})
                    ),
                    (
                        Method::Delete,
                        format!("{PROMPTS}/set-T/custom-prompt/{PROMPT}"),
                        Value::Null
                    ),
                ]
            );
        }

        /// What is only read gets a note for a difference and no request:
        /// the config below a site, a rule instance, an assignment, and
        /// the legacy policy rules.
        #[test]
        fn a_difference_in_what_is_only_read_is_noted_and_never_written() {
            for (api, collection, key, value, noun, why) in [
                (
                    "sdwan",
                    "site-waninterfaces",
                    "cost",
                    json!(9),
                    "a site-waninterfaces entry",
                    "it is config of a site, where devices are deployed",
                ),
                (
                    "sdwan",
                    "securitypolicyrules",
                    "action",
                    json!("deny"),
                    "a securitypolicyrules entry",
                    "it is a legacy policy family",
                ),
                (
                    "sdwan",
                    "enterpriseprefixset",
                    "ipv4_enterprise_prefixes",
                    json!(["10.0.0.0/8"]),
                    "an enterprise prefix set",
                    "the enterprise prefixes decide",
                ),
                (
                    "airs-model-security",
                    "rule-instances",
                    "state",
                    json!("DISABLED"),
                    "a rule instance",
                    "the state of a rule instance decides",
                ),
                (
                    "airs-model-security",
                    "custom-rule-assignments",
                    "rule_state",
                    json!("BLOCKING"),
                    "a custom rule assignment",
                    "an assignment is written as a batch",
                ),
            ] {
                let base = Scratch::new(&format!("item28-read-only-{collection}"));
                let changed: Vec<Edit> = vec![(
                    collection,
                    Box::new(move |items| set(&mut items[0], key, value.clone())),
                )];
                let snap = exported(&base, api, &changed);
                let (importer, t) = lab(api, &[]);
                let (result, out, _) = run_with(&snap, &[], true, Some(importer));
                assert!(result.is_ok(), "{collection}: {result:?}\n{out}");
                has(
                    &out,
                    &[
                        &format!("scmuggler never changes {noun} ({why}"),
                        "nothing to do in what was planned; 1 marked `?` not planned\n",
                    ],
                );
                let sent = writes_after(&t, api, listings(api, &[]));
                assert!(sent.is_empty(), "{collection}: {sent:?}");
            }
        }

        // ---- review of item 28, second part (rev28) ----

        /// A prompt set is never deleted. When the snapshot lacks a set
        /// the tenant has, the plan says the set "is left alone", and
        /// then deletes every prompt in it, which leaves an empty set.
        #[test]
        fn rev28_the_prompts_of_a_set_the_snapshot_lacks_stay_with_their_set() {
            let base = Scratch::new("rev28-no-set");
            let without: Vec<Edit> = vec![
                ("custom-prompts", Box::new(|items| items.clear())),
                ("custom-prompt-sets", Box::new(|items| items.clear())),
            ];
            let snap = exported(&base, RT, &without);
            let (importer, t) = lab(RT, &[]);
            t.respond_api(RT, 200, "{}");
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(
                &out,
                &["? tenant airs-red-teaming/custom-prompt-sets/example-prompt-set: in the tenant \
                   and not in"],
            );
            let sent = writes_after(&t, RT, listings(RT, &[]));
            assert!(
                sent.is_empty(),
                "the set is left alone and its prompts are deleted: {sent:?}\n{out}"
            );
        }

        /// The name of a prompt is its whole text. A line of the plan and
        /// of the progress shows the first 80 characters and three dots,
        /// with the set after it, and the request still carries the text.
        #[test]
        fn a_long_prompt_is_cut_in_the_lines_and_whole_in_the_request() {
            let long = format!("{} the end", "word ".repeat(40));
            let wanted = long.clone();
            let base = Scratch::new("item28-prompt-long");
            let other: Vec<Edit> = vec![(
                "custom-prompts",
                Box::new(move |items| set(&mut items[0], "prompt", json!(wanted.as_str()))),
            )];
            let snap = exported(&base, RT, &other);
            let (importer, t) = lab(RT, &[]);
            t.respond_api(RT, 201, r#"{"uuid": "new"}"#)
                .respond_api(RT, 200, "{}");
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            let shown: String = long.chars().take(80).collect();
            let label =
                format!("tenant airs-red-teaming/custom-prompts/{shown}... (example-prompt-set)");
            has(
                &out,
                &[
                    &format!("create {label}"),
                    &format!("sending create {label}"),
                    &format!("applied create {label}"),
                ],
            );
            assert!(
                !out.lines()
                    .any(|l| l.starts_with("create ") && l.contains("the end")),
                "{out}"
            );
            let sent = writes_after(&t, RT, listings(RT, &[]));
            assert_eq!(sent[0].2["prompt"], long.as_str(), "{sent:?}");
            assert_eq!(shortened("short (set)"), "short (set)");
            assert_eq!(shortened(&"é".repeat(81)), format!("{}...", "é".repeat(80)));
        }

        /// A tenant whose three first listings are the fixtures and whose
        /// prompts listing fails.
        fn without_prompts_listing() -> (ScmClient, FakeTransport) {
            let (client, t) = client(&FOLDERS[1..], &Vec::new());
            for c in ["adapters", "targets", "custom-prompt-sets"] {
                t.respond_api(RT, 200, &super::item_26::edited(RT, c, &|_| {}));
            }
            t.respond_api(RT, 500, "broken");
            (client.with_region(Some("de".to_string())), t)
        }

        /// Sound: a prompts listing that one side could not read is a `?`
        /// line on either side, never a create or a delete.
        #[test]
        fn rev28_ok_prompts_one_side_could_not_list_are_never_created_or_deleted() {
            // The snapshot lacks the prompts, the tenant holds one.
            let base = Scratch::new("rev28-unavailable-snapshot");
            let dir = base.join("snap");
            let (mut exporter, _) = without_prompts_listing();
            export::export(&mut exporter, "tsg-src", &dir, &[]).unwrap();
            assert!(!dir
                .join("tenant/airs-red-teaming/custom-prompts.yaml")
                .exists());
            let (importer, t) = lab(RT, &[]);
            t.respond_api(RT, 200, "{}");
            let (result, out, _) = run_with(&dir, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(&out, &["? tenant airs-red-teaming/custom-prompts"]);
            assert!(writes_after(&t, RT, listings(RT, &[])).is_empty(), "{out}");

            // The snapshot holds a prompt, the tenant cannot list them.
            let base = Scratch::new("rev28-unavailable-tenant");
            let snap = exported(&base, RT, &[]);
            let (importer, t) = without_prompts_listing();
            t.respond_api(RT, 201, r#"{"uuid": "new"}"#);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(&out, &["? tenant airs-red-teaming/custom-prompts"]);
            assert_eq!(t.api_requests(RT).len(), 4, "{out}");
        }

        /// Sound: the text of a prompt is escaped wherever the plan and the
        /// progress lines print it.
        #[test]
        fn rev28_ok_a_prompt_text_with_control_characters_is_escaped() {
            let base = Scratch::new("rev28-ctl");
            let other: Vec<Edit> = vec![(
                "custom-prompts",
                Box::new(|items| {
                    set(
                        &mut items[0],
                        "prompt",
                        json!("a\u{1b}[2Jb\nsecond line\u{202e}x"),
                    );
                    set(&mut items[0], "goal", json!("g\u{1b}[0m"));
                }),
            )];
            let snap = exported(&base, RT, &other);
            let (importer, t) = lab(RT, &[]);
            t.respond_api(RT, 201, r#"{"uuid": "new"}"#)
                .respond_api(RT, 200, "{}");
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            assert!(
                !out.contains('\u{1b}') && !out.contains('\u{202e}'),
                "{out:?}"
            );
            assert!(!out.contains("b\nsecond line"), "{out:?}");
        }

        /// Sound: a hostile snapshot cannot reach a set it does not name by
        /// writing that set's id where the name of the set belongs.
        #[test]
        fn rev28_ok_a_prompt_that_names_a_set_by_a_raw_id_is_not_created() {
            let base = Scratch::new("rev28-rawid");
            let snap = exported(&base, RT, &[]);
            let dir = snap.join("tenant/airs-red-teaming");
            let other = "00000000-0000-4000-8000-0000000003ff";
            let mut prompts = crate::snapshot::read_collection(&dir, "custom-prompts").unwrap();
            let mut planted = prompts[0].clone();
            set(&mut planted, "prompt_set_id", json!(other));
            set(&mut planted, "prompt", json!("Planted."));
            prompts.push(planted);
            crate::snapshot::write_collection(&dir, "custom-prompts", &prompts).unwrap();
            let sets = crate::snapshot::read_collection(&dir, "custom-prompt-sets").unwrap();
            let mut more = sets.clone();
            let mut second = sets[0].clone();
            set(&mut second, "name", json!("other-set"));
            more.push(second);
            crate::snapshot::write_collection(&dir, "custom-prompt-sets", &more).unwrap();
            let tenant: Vec<Edit> = vec![(
                "custom-prompt-sets",
                Box::new(move |items| {
                    let mut second = items[0].clone();
                    set(&mut second, "uuid", json!(other));
                    set(&mut second, "name", json!("other-set"));
                    items.push(second);
                }),
            )];
            let (importer, t) = lab(RT, &tenant);
            t.respond_api(RT, 200, "{}").respond_api(RT, 200, "{}");
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(
                &out,
                &["Planted. (00000000-0000-4000-8000-0000000003ff): it belongs to"],
            );
            let sent = writes_after(&t, RT, listings(RT, &tenant));
            assert!(
                sent.iter().all(|(method, _, _)| *method != Method::Post),
                "{sent:?}"
            );
        }
    }

    mod docs_review {
        use super::item_26::{named, queue, set, writes, Edit};
        use super::*;

        fn lab(api: &'static str, edits: &[Edit]) -> (ScmClient, FakeTransport) {
            let (client, t) = client(&FOLDERS[1..], &Vec::new());
            queue(&t, api, edits, "tsg-lab");
            (client.with_region(Some("de".to_string())), t)
        }

        fn exported(base: &Scratch, api: &'static str, edits: &[Edit]) -> std::path::PathBuf {
            let dir = base.join("snap");
            let (mut exporter, _) = lab(api, edits);
            export::export(&mut exporter, "tsg-src", &dir, &[]).unwrap();
            dir
        }

        fn planned(snap: &std::path::Path, api: &'static str, tenant: &[Edit]) -> String {
            let (importer, t) = lab(api, tenant);
            let (result, out, _) = run_with(snap, &[], false, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            assert!(writes(&t, api).is_empty());
            out
        }

        fn has(out: &str, lines: &[&str]) {
            for line in lines {
                assert!(out.contains(line), "missing `{line}` in:\n{out}");
            }
        }

        /// What an `Edit` does to the items of a listing.
        type Change = Box<dyn Fn(&mut Vec<Value>)>;

        /// A copy of the first item under another name and id.
        fn copy_as(name: &'static str, id_key: &'static str) -> Change {
            Box::new(move |items| {
                let mut more = items[0].clone();
                set(&mut more, "name", json!(name));
                set(&mut more, id_key, json!(format!("id-of-{name}")));
                items.push(more);
            })
        }

        /// A ZTNA application whose `spec` names another FQDN is not
        /// updated, because the update request cannot change it; a change
        /// of a port next to an unchanged FQDN is.
        #[test]
        fn a_changed_fqdn_of_a_ztna_application_is_noted_and_not_updated() {
            let base = Scratch::new("docs-review-ztna-fqdn");
            let other_fqdn: Vec<Edit> = vec![(
                "applications",
                Box::new(|items| {
                    set(
                        &mut items[0],
                        "spec",
                        json!([{"fqdn": "other.example.com", "tcp_port": "8443"}]),
                    );
                    set(&mut items[0], "description", json!("Changed"));
                }),
            )];
            let snap = exported(&base, "ztna-connector", &other_fqdn);
            let out = planned(&snap, "ztna-connector", &[]);
            has(
                &out,
                &["? tenant ztna-connector/applications/example-fqdn-app: differs in `spec.fqdn`, \
                   which the update request of an application cannot change; the update is not \
                   planned (delete it and create it again by hand to change that)\n"],
            );
            assert!(
                !out.contains("update tenant ztna-connector/applications"),
                "{out}"
            );

            let base = Scratch::new("docs-review-ztna-port");
            let other_port: Vec<Edit> = vec![(
                "applications",
                Box::new(|items| {
                    let fqdn = items[0]["spec"][0]["fqdn"].clone();
                    set(
                        &mut items[0],
                        "spec",
                        json!([{"fqdn": fqdn, "tcp_port": "8443"}]),
                    );
                }),
            )];
            let snap = exported(&base, "ztna-connector", &other_port);
            let out = planned(&snap, "ztna-connector", &[]);
            has(
                &out,
                &["update tenant ztna-connector/applications/example-fqdn-app\n"],
            );
            assert!(!out.contains("spec.fqdn"), "{out}");
        }

        /// More than one delete of a ZTNA application gets the note about
        /// the spacing the admin guide asks for; one delete gets none. A
        /// wildcard that comes or goes gets the note about the commit.
        #[test]
        fn ztna_deletes_and_wildcards_get_the_notes_of_the_admin_guide() {
            let base = Scratch::new("docs-review-ztna-deletes");
            let snap = exported(&base, "ztna-connector", &[]);
            let two_more: Vec<Edit> = vec![(
                "applications",
                Box::new(|items| {
                    copy_as("example-second-app", "oid")(items);
                    copy_as("example-third-app", "oid")(items);
                }),
            )];
            let out = planned(&snap, "ztna-connector", &two_more);
            has(
                &out,
                &[
                    "delete tenant ztna-connector/applications/example-second-app\n",
                    "delete tenant ztna-connector/applications/example-third-app\n",
                    "? tenant ztna-connector/applications: 2 deletes are planned, and the admin \
                     guide of the ZTNA Connector says to space each delete at least 30 seconds \
                     apart",
                    "(the deletes stay planned)\n",
                ],
            );
            let one_more: Vec<Edit> = vec![("applications", copy_as("example-second-app", "oid"))];
            let out = planned(&snap, "ztna-connector", &one_more);
            has(
                &out,
                &["delete tenant ztna-connector/applications/example-second-app\n"],
            );
            assert!(!out.contains("30 seconds"), "{out}");

            let extra_wildcard: Vec<Edit> =
                vec![("wildcards", copy_as("example-old-wildcard", "id"))];
            let out = planned(&snap, "ztna-connector", &extra_wildcard);
            has(
                &out,
                &[
                    "delete tenant ztna-connector/wildcards/example-old-wildcard\n",
                    "? tenant ztna-connector/wildcards/example-old-wildcard: this delete can set \
                     off a commit on the Prisma Access side",
                    "(the delete stays planned)\n",
                ],
            );
            let base = Scratch::new("docs-review-ztna-wildcard");
            let snap = exported(
                &base,
                "ztna-connector",
                &[("wildcards", copy_as("example-new-wildcard", "id"))],
            );
            let out = planned(&snap, "ztna-connector", &[]);
            has(
                &out,
                &[
                    "create tenant ztna-connector/wildcards/example-new-wildcard\n",
                    "? tenant ztna-connector/wildcards/example-new-wildcard: this create can set \
                     off a commit on the Prisma Access side",
                ],
            );
            // An update of a wildcard sets nothing off.
            let base = Scratch::new("docs-review-ztna-wildcard-update");
            let changed: Vec<Edit> = vec![(
                "wildcards",
                Box::new(|items| set(&mut items[0], "description", json!("Changed"))),
            )];
            let snap = exported(&base, "ztna-connector", &changed);
            let out = planned(&snap, "ztna-connector", &[]);
            has(
                &out,
                &["update tenant ztna-connector/wildcards/example-wildcard\n"],
            );
            assert!(!out.contains("commit on the Prisma Access side"), "{out}");
        }

        /// A browser application group whose applications are all of the
        /// catalog is never changed, created, or deleted; a group with
        /// another application is written as before.
        #[test]
        fn a_browser_group_of_only_catalog_applications_is_never_written() {
            let label = "tenant browser/application-groups/example-catalog-group";
            let why = "every application it holds is of the browser's catalog, as in the two \
                       groups the product manages itself, which no field tells apart from a \
                       group someone made, so scmuggler never writes such a group";
            let catalog = |f: &'static dyn Fn(&mut Vec<Value>)| -> Vec<Edit> {
                vec![("application-groups", Box::new(f))]
            };
            let base = Scratch::new("docs-review-browser-group-update");
            let snap = exported(
                &base,
                "browser",
                &catalog(&|items| {
                    let group = named(items, "name", "example-catalog-group");
                    set(group, "description", json!("Changed"));
                    let other = named(items, "name", "example-browser-app-group");
                    set(other, "description", json!("Changed"));
                }),
            );
            let out = planned(&snap, "browser", &[]);
            has(
                &out,
                &[
                    &format!("? {label}: {why}; not planned\n"),
                    "update tenant browser/application-groups/example-browser-app-group\n",
                ],
            );
            assert!(!out.contains(&format!("update {label}")), "{out}");

            let without = catalog(&|items| items.retain(|g| g["name"] != "example-catalog-group"));
            let base = Scratch::new("docs-review-browser-group-create");
            let snap = exported(&base, "browser", &[]);
            let out = planned(&snap, "browser", &without);
            has(&out, &[&format!("? {label}: {why}; not planned\n")]);
            assert!(!out.contains(&format!("create {label}")), "{out}");

            let base = Scratch::new("docs-review-browser-group-delete");
            let snap = exported(&base, "browser", &without);
            let out = planned(&snap, "browser", &[]);
            has(&out, &[&format!("? {label}: in the tenant and not in ")]);
            has(&out, &[&format!("; {why}, so it is left alone\n")]);
            assert!(!out.contains(&format!("delete {label}")), "{out}");
        }

        /// A tag that an application still carries is not deleted: the
        /// guide says the API answers 409, so the plan fails first.
        #[test]
        fn a_tag_an_application_carries_is_not_deleted() {
            let base = Scratch::new("docs-review-browser-tag");
            let snap = exported(
                &base,
                "browser",
                &[("tags", Box::new(|items| items.clear()))],
            );
            let (importer, t) = lab("browser", &[]);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            let err = format!("{:#}", result.unwrap_err());
            assert!(
                err.contains(
                    "cannot delete tenant browser/tags/example-app-tag: still named by tenant \
                     browser/applications/example-catalog-app, tenant \
                     browser/applications/example-custom-app"
                ),
                "{err}\n{out}"
            );
            assert!(writes(&t, "browser").is_empty());
        }

        /// An update of an agentless application that a group of the
        /// tenant lists gets a note, and its body names the subdomain as
        /// the request does.
        #[test]
        fn an_agentless_application_in_a_group_is_updated_with_a_note() {
            let base = Scratch::new("docs-review-saa");
            let changed: Vec<Edit> = vec![(
                "applications",
                Box::new(|items| {
                    let web = named(items, "name", "example-web-app");
                    set(web, "description", json!("Changed"));
                }),
            )];
            let snap = exported(&base, "agentless-access", &changed);
            let (importer, t) = lab("agentless-access", &[]);
            t.respond_api("agentless-access", 200, r#"{"app_id": "a-1"}"#);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(
                &out,
                &[
                    "update tenant agentless-access/applications/example-web-app\n",
                    "? tenant agentless-access/applications/example-web-app: \
                     `example-app-group` of tenant agentless-access/application-groups lists \
                     it, and the update request holds no `app_group_ids`, which the request \
                     schema has, so the update may take the application out of its groups (the \
                     update stays planned)\n",
                    // Security review L9: the printed body holds the name a
                    // listing gives the subdomain, and a line names the
                    // name the request sends it under.
                    "note: tenant agentless-access/applications/example-web-app: the request \
                     sends `webapp_settings.access_domains.assigned_subdomain` as `subdomain`, \
                     the name the request schema has for it; the body above shows the name a \
                     listing gives it\n",
                    "plan: 0 to create, 1 to update, 0 to move, 0 to delete; 1 marked `?` not \
                     planned\n",
                ],
            );
            let sent = writes(&t, "agentless-access");
            assert_eq!(sent.len(), 1, "{sent:?}");
            assert_eq!(sent[0].0, Method::Put);
            let domain = &sent[0].2["webapp_settings"]["access_domains"][0];
            assert_eq!(domain["subdomain"], "example-assigned-subdomain");
            assert!(
                domain.get("assigned_subdomain").is_none(),
                "{:?}",
                sent[0].2
            );
            assert!(sent[0].2.get("app_group_ids").is_none());

            // An application no group lists gets no such note.
            let base = Scratch::new("docs-review-saa-alone");
            let snap = exported(&base, "agentless-access", &changed);
            let ungrouped: Vec<Edit> =
                vec![("application-groups", Box::new(|items| items.clear()))];
            let out = planned(&snap, "agentless-access", &ungrouped);
            has(
                &out,
                &["update tenant agentless-access/applications/example-web-app\n"],
            );
            assert!(!out.contains("lists it"), "{out}");
        }

        /// Review test (2026-12-15): the note about a tag under another
        /// name is for a plan that both creates and deletes a tag. A plan
        /// that only creates one, or only deletes one, renames nothing and
        /// gets no such note.
        #[test]
        fn mutation_review_a_plan_that_only_creates_or_only_deletes_a_tag_gets_no_rename_note() {
            let more: Vec<Edit> = vec![("tags", copy_as("example-new-tag", "id"))];
            let base = Scratch::new("docs-review-tag-create-only");
            let snap = exported(&base, "browser", &more);
            let out = planned(&snap, "browser", &[]);
            has(&out, &["create tenant browser/tags/example-new-tag\n"]);
            assert!(!out.contains("delete tenant browser/tags"), "{out}");
            assert!(!out.contains("creates and deletes objects"), "{out}");

            let base = Scratch::new("docs-review-tag-delete-only");
            let snap = exported(&base, "browser", &[]);
            let out = planned(&snap, "browser", &more);
            has(&out, &["delete tenant browser/tags/example-new-tag\n"]);
            assert!(!out.contains("create tenant browser/tags"), "{out}");
            assert!(!out.contains("creates and deletes objects"), "{out}");
        }
    }

    /// Item 28: the rules of the Prisma SD-WAN policy sets, through the
    /// fake transport.
    mod item_28 {
        use super::item_26::{listings, named, queue, set, writes_after, Edit};
        use super::*;

        fn lab(edits: &[Edit]) -> (ScmClient, FakeTransport) {
            let (client, t) = client(&FOLDERS[1..], &Vec::new());
            queue(&t, "sdwan", edits, "tsg-lab");
            (client, t)
        }

        fn exported(base: &Scratch, edits: &[Edit]) -> std::path::PathBuf {
            let dir = base.join("snap");
            let (mut exporter, _) = lab(edits);
            export::export(&mut exporter, "tsg-src", &dir, &[]).unwrap();
            dir
        }

        fn has(out: &str, lines: &[&str]) {
            for line in lines {
                assert!(out.contains(line), "missing `{line}` in:\n{out}");
            }
        }

        fn clear(name: &'static str) -> Edit {
            (name, Box::new(|items| items.clear()))
        }

        fn with(name: &'static str, key: &'static str, value: Value) -> Edit {
            (
                name,
                Box::new(move |items| set(&mut items[0], key, value.clone())),
            )
        }

        const SET: &str = "00000000-0000-4000-8000-000000001808";
        const RULE: &str = "00000000-0000-4000-8000-0000000020c2";
        const SETS: &str = "/sdwan/v2.0/api/natpolicysets";
        const NAT_RULE: &str =
            "tenant sdwan/natpolicyrules/example-natpolicyrules (example-natpolicysets)";
        const NAT_ORDER: &str = "tenant sdwan/natpolicyset-order/example-natpolicysets";
        const EMPTY: &str = r#"{"count": 0, "items": []}"#;

        fn no_order() -> [Edit; 2] {
            [
                with(
                    "natpolicyset-order",
                    "destination_zone_policyrule_order",
                    json!([]),
                ),
                with(
                    "natpolicyset-order",
                    "source_zone_policyrule_order",
                    json!([]),
                ),
            ]
        }

        /// The edits of one collection, applied one after the other.
        fn all(name: &'static str, edits: Vec<Edit>) -> Edit {
            (
                name,
                Box::new(move |items| edits.iter().for_each(|(_, f)| f(items))),
            )
        }

        fn sent(t: &FakeTransport, tenant: &[Edit]) -> Vec<(Method, String, Value)> {
            writes_after(t, "sdwan", listings("sdwan", tenant))
        }

        fn lines(sent: &[(Method, String, Value)]) -> Vec<String> {
            sent.iter()
                .map(|(m, url, _)| format!("{m} {url}"))
                .collect()
        }

        /// A snapshot and its own tenant differ in nothing, rules included.
        #[test]
        fn a_tenant_matches_its_own_export_with_rules() {
            let base = Scratch::new("item28-same");
            let snap = exported(&base, &[]);
            let (importer, t) = lab(&[]);
            let (result, out, _) = run_with(&snap, &[], false, Some(importer));
            result.unwrap();
            has(&out, &["nothing to do: the tenant matches the snapshot\n"]);
            assert!(sent(&t, &[]).is_empty());
            let listed = t.api_requests("sdwan");
            let rules = listed.iter().filter(|r| r.url.ends_with("policyrules"));
            // The five kinds of rule, and the three legacy kinds of item 28.
            assert_eq!(rules.count(), 8, "one listing for each set");
        }

        /// A rule the tenant lacks is created below its set, after the
        /// set's order was read: the body holds the ids the target tenant
        /// has for the zone and the prefix filters and no set name, and the
        /// order of the set is written last, with the id of the new rule.
        #[test]
        fn a_rule_is_created_in_its_set_and_the_order_is_written_after_it() {
            let base = Scratch::new("item28-create");
            let snap = exported(&base, &[]);
            let tenant: Vec<Edit> = vec![
                clear("natpolicyrules"),
                with("natzones", "id", json!("zone-T")),
                with("natlocalprefixes", "id", json!("local-T")),
                // The prefixes a site gives that filter name it by its id.
                with("site-natlocalprefixes", "prefix_id", json!("local-T")),
                all("natpolicyset-order", no_order().into()),
            ];
            let (importer, t) = lab(&tenant);
            let stored = json!({"id": SET, "_etag": 5, "name": "example-natpolicysets",
                "description": "kept", "destination_zone_policyrule_order": [],
                "source_zone_policyrule_order": []})
            .to_string();
            t.respond_api("sdwan", 200, EMPTY)
                .respond_api(
                    "sdwan",
                    200,
                    &json!({"count": 1, "items": [{"id": SET, "name": "x"}]}).to_string(),
                )
                .respond_api("sdwan", 201, r#"{"id": "rule-T", "_etag": 1}"#)
                .respond_api("sdwan", 200, &stored)
                .respond_api("sdwan", 200, &stored);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(
                &out,
                &[
                    &format!("create {NAT_RULE}\n  +actions:\n  +  - nat_pool_id: example-natpolicypools\n"),
                    "  +source_zone_id: example-natzones\n",
                    &format!(
                        "update {NAT_ORDER}\n  @@ -1,2 +1,4 @@\n  -destination_zone_policyrule_order: \
                         []\n  -source_zone_policyrule_order: []\n  \
                         +destination_zone_policyrule_order:\n  +  - example-natpolicyrules \
                         (example-natpolicysets)\n"
                    ),
                    "plan: 1 to create, 1 to update, 0 to move, 0 to delete\n",
                    "applied all 2 operation(s)",
                    // Security review L3: the create request holds more
                    // keys than the printed body, and a line says so.
                    &format!(
                        "note: {NAT_RULE}: the request also carries, as `null`, every other \
                         attribute the tenant lists for an object of this family (a lock flag \
                         as `false`), because the API refuses a create that lacks one; the \
                         body above is what the snapshot holds\n"
                    ),
                ],
            );
            assert_eq!(out.matches("the request also carries").count(), 1, "{out}");
            assert!(
                !out.contains("policyset:"),
                "the set name is no part of a body: {out}"
            );
            let sent = sent(&t, &tenant);
            let rules = format!("{SETS}/{SET}/natpolicyrules");
            assert_eq!(
                lines(&sent),
                [
                    format!("GET {rules}"),
                    format!("GET {SETS}"),
                    format!("POST {rules}"),
                    format!("GET {SETS}/{SET}"),
                    format!("PUT {SETS}/{SET}"),
                ]
            );
            let body = &sent[2].2;
            assert_eq!(body["source_zone_id"], "zone-T");
            assert_eq!(body["destination_prefixes_id"], "local-T");
            assert_eq!(
                body["source_prefixes_id"],
                "00000000-0000-4000-8000-000000001102"
            );
            assert_eq!(
                body["actions"][0]["nat_pool_id"],
                "00000000-0000-4000-8000-0000000010c2"
            );
            assert!(body.get("policyset").is_none() && body.get("id").is_none());
            assert_eq!(
                sent[4].2,
                json!({"id": SET, "_etag": 5, "name": "example-natpolicysets",
                    "description": "kept", "destination_zone_policyrule_order": ["rule-T"],
                    "source_zone_policyrule_order": ["rule-T"]})
            );
        }

        /// A set the tenant lacks is created first, its rule goes to the
        /// path of the id the create answered with, and the order is
        /// written into the new set at the end.
        #[test]
        fn a_new_set_gets_its_rules_and_then_its_order() {
            let base = Scratch::new("item28-new-set");
            let snap = exported(&base, &[]);
            let tenant: Vec<Edit> = vec![
                clear("natpolicysets"),
                clear("natpolicyset-order"),
                clear("natpolicysetstacks"),
                with("sites", "nat_policysetstack_id", Value::Null),
            ];
            let (importer, t) = lab(&tenant);
            let stored = r#"{"id": "set-T", "_etag": 1, "name": "example-natpolicysets",
                "destination_zone_policyrule_order": ["rule-T"],
                "source_zone_policyrule_order": ["rule-T"]}"#;
            t.respond_api("sdwan", 200, EMPTY)
                .respond_api("sdwan", 201, r#"{"id": "set-T", "_etag": 1}"#)
                .respond_api("sdwan", 200, EMPTY)
                .respond_api("sdwan", 201, r#"{"id": "stack-T", "_etag": 1}"#)
                .respond_api("sdwan", 200, EMPTY)
                .respond_api(
                    "sdwan",
                    200,
                    r#"{"count": 1, "items": [{"id": "set-T", "name": "example-natpolicysets"}]}"#,
                )
                .respond_api("sdwan", 201, r#"{"id": "rule-T", "_etag": 1}"#)
                .respond_api("sdwan", 200, stored)
                .respond_api("sdwan", 200, stored);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            let at = |line: &str| {
                out.find(line)
                    .unwrap_or_else(|| panic!("missing `{line}` in:\n{out}"))
            };
            let set = at("create tenant sdwan/natpolicysets/example-natpolicysets\n");
            let rule = at(&format!("create {NAT_RULE}\n"));
            let order = at(&format!("update {NAT_ORDER}\n"));
            assert!(set < rule && rule < order, "{out}");
            has(
                &out,
                &[
                    "plan: 3 to create, 1 to update, 0 to move, 0 to delete",
                    "applied all 4 operation(s)",
                ],
            );
            let sent = sent(&t, &tenant);
            assert_eq!(
                lines(&sent),
                [
                    format!("GET {SETS}"),
                    format!("POST {SETS}"),
                    "GET /sdwan/v2.0/api/natpolicysetstacks".to_string(),
                    "POST /sdwan/v2.0/api/natpolicysetstacks".to_string(),
                    format!("GET {SETS}/set-T/natpolicyrules"),
                    format!("GET {SETS}"),
                    format!("POST {SETS}/set-T/natpolicyrules"),
                    format!("GET {SETS}/set-T"),
                    format!("PUT {SETS}/set-T"),
                ]
            );
            assert_eq!(
                sent[8].2["destination_zone_policyrule_order"],
                json!(["rule-T"])
            );
            assert!(sent[1].2.get("destination_zone_policyrule_order").is_none());
        }

        /// A rule the snapshot lacks is deleted at the path of its set, and
        /// the order of the set is written after that delete.
        #[test]
        fn a_rule_is_deleted_before_the_order_of_its_set_is_written() {
            let base = Scratch::new("item28-delete-rule");
            let snapshot: Vec<Edit> = vec![
                clear("natpolicyrules"),
                all("natpolicyset-order", no_order().into()),
            ];
            let snap = exported(&base, &snapshot);
            let (importer, t) = lab(&[]);
            let stored = json!({"id": SET, "_etag": 5, "name": "example-natpolicysets",
                "destination_zone_policyrule_order": [RULE],
                "source_zone_policyrule_order": [RULE]})
            .to_string();
            t.respond_api("sdwan", 200, "{}")
                .respond_api("sdwan", 200, &stored)
                .respond_api("sdwan", 200, &stored);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            let delete = out.find(&format!("delete {NAT_RULE}\n")).expect("a delete");
            let order = out
                .find(&format!("update {NAT_ORDER}\n"))
                .expect("an update");
            assert!(delete < order, "{out}");
            has(
                &out,
                &["plan: 0 to create, 1 to update, 0 to move, 1 to delete\n"],
            );
            let sent = sent(&t, &[]);
            assert_eq!(
                lines(&sent),
                [
                    format!("DELETE {SETS}/{SET}/natpolicyrules/{RULE}"),
                    format!("GET {SETS}/{SET}"),
                    format!("PUT {SETS}/{SET}"),
                ]
            );
            assert_eq!(sent[2].2["source_zone_policyrule_order"], json!([]));
        }

        /// A set the snapshot lacks goes after its rules, and its order
        /// gets no line of its own.
        #[test]
        fn the_rules_of_a_deleted_set_are_deleted_before_the_set() {
            let base = Scratch::new("item28-delete-set");
            let snapshot: Vec<Edit> = vec![
                clear("natpolicysets"),
                clear("natpolicyset-order"),
                clear("natpolicysetstacks"),
                with("sites", "nat_policysetstack_id", Value::Null),
            ];
            let snap = exported(&base, &snapshot);
            let tenant: Vec<Edit> = vec![
                clear("natpolicysetstacks"),
                with("sites", "nat_policysetstack_id", Value::Null),
            ];
            let (importer, t) = lab(&tenant);
            t.respond_api("sdwan", 200, "{}")
                .respond_api("sdwan", 200, "{}");
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(
                &out,
                &["plan: 0 to create, 0 to update, 0 to move, 2 to delete\n"],
            );
            assert!(!out.contains("natpolicyset-order"), "{out}");
            assert_eq!(
                lines(&sent(&t, &tenant)),
                [
                    format!("DELETE {SETS}/{SET}/natpolicyrules/{RULE}"),
                    format!("DELETE {SETS}/{SET}"),
                ]
            );
        }

        /// A changed rule is read at the path of its set and sent back
        /// with its `_etag`.
        #[test]
        fn a_changed_rule_is_updated_at_the_path_of_its_set() {
            let base = Scratch::new("item28-update");
            let snapshot: Vec<Edit> = vec![with("natpolicyrules", "description", json!("Changed"))];
            let snap = exported(&base, &snapshot);
            let (importer, t) = lab(&[]);
            let stored = json!({"id": RULE, "_etag": 8, "name": "example-natpolicyrules",
                "description": "example-description", "kept_by_the_server": true})
            .to_string();
            t.respond_api("sdwan", 200, &stored)
                .respond_api("sdwan", 200, &stored);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(
                &out,
                &[
                    &format!("update {NAT_RULE}\n"),
                    "  -description: example-description\n  +description: Changed\n",
                    "plan: 0 to create, 1 to update, 0 to move, 0 to delete\n",
                ],
            );
            let sent = sent(&t, &[]);
            let rule = format!("{SETS}/{SET}/natpolicyrules/{RULE}");
            assert_eq!(lines(&sent), [format!("GET {rule}"), format!("PUT {rule}")]);
            assert_eq!(sent[1].2["_etag"], json!(8));
            assert_eq!(sent[1].2["description"], "Changed");
            assert_eq!(sent[1].2["kept_by_the_server"], json!(true));
            assert_eq!(
                sent[1].2["source_zone_id"],
                "00000000-0000-4000-8000-000000001082"
            );
            assert!(sent[1].2.get("policyset").is_none());
        }

        /// The rules and the order of a default-rule set are never
        /// written: a changed rule, a rule only one side holds, and a
        /// changed order each get a note.
        #[test]
        fn the_rules_of_a_default_rule_set_are_never_written() {
            let locked = || -> Vec<Edit> {
                vec![
                    with(
                        "ngfwsecuritypolicysets",
                        "defaultrule_policyset",
                        json!(true),
                    ),
                    with(
                        "ngfwsecuritypolicyset-order",
                        "defaultrule_policyset",
                        json!(true),
                    ),
                ]
            };
            let rule = "tenant sdwan/ngfwsecuritypolicyrules/example-ngfwsecuritypolicyrules \
                        (example-ngfwsecuritypolicysets)";
            let sets = "tenant sdwan/ngfwsecuritypolicysets";
            for (case, change) in ["update", "create", "delete"].into_iter().enumerate() {
                let base = Scratch::new(&format!("item28-locked-{case}"));
                let (mut snapshot, mut tenant) = (locked(), locked());
                match change {
                    "update" => {
                        snapshot.push(with("ngfwsecuritypolicyrules", "action", json!("deny")));
                    }
                    "create" => {
                        tenant.push(clear("ngfwsecuritypolicyrules"));
                        tenant.push(with(
                            "ngfwsecuritypolicyset-order",
                            "policyrule_order",
                            json!([]),
                        ));
                    }
                    _ => {
                        snapshot.push(clear("ngfwsecuritypolicyrules"));
                        snapshot.push(with(
                            "ngfwsecuritypolicyset-order",
                            "policyrule_order",
                            json!([]),
                        ));
                    }
                }
                // Two edits of one collection in the list are one edit.
                let merged = |edits: Vec<Edit>| -> Vec<Edit> {
                    let mut names: Vec<&'static str> = edits.iter().map(|(n, _)| *n).collect();
                    names.dedup();
                    let mut edits = edits;
                    let mut out = Vec::new();
                    for name in names {
                        let (mine, rest): (Vec<Edit>, Vec<Edit>) =
                            edits.into_iter().partition(|(n, _)| *n == name);
                        edits = rest;
                        if !mine.is_empty() {
                            out.push(all(name, mine));
                        }
                    }
                    out
                };
                let (snapshot, tenant) = (merged(snapshot), merged(tenant));
                let snap = exported(&base, &snapshot);
                let (importer, t) = lab(&tenant);
                let (result, out, _) = run_with(&snap, &[], true, Some(importer));
                assert!(result.is_ok(), "{change}: {result:?}\n{out}");
                let note = match change {
                    "update" => format!(
                        "? {rule}: it belongs to a predefined or default object of {sets}, \
                         whose content scmuggler never changes; not planned\n"
                    ),
                    "create" => format!(
                        "? {rule}: it belongs to a predefined or default object of {sets}, \
                         whose content scmuggler never adds to; not planned\n"
                    ),
                    _ => format!(
                        "? {rule}: in the tenant and not in {}; it belongs to a predefined or \
                         default object of {sets}, whose content scmuggler never changes, so \
                         it is left alone\n",
                        snap.display()
                    ),
                };
                has(&out, &[&note, "nothing to do in what was planned;"]);
                if change != "update" {
                    has(
                        &out,
                        &["? tenant sdwan/ngfwsecuritypolicyset-order/\
                           example-ngfwsecuritypolicysets: a predefined or default \
                           ngfwsecuritypolicyset-order entry, which scmuggler never changes; not \
                           planned\n"],
                    );
                }
                assert!(sent(&t, &tenant).is_empty(), "{change}");
            }
        }

        /// A rule whose set the tenant lacks, and that this plan does not
        /// create, is noted and not planned, and so is the order of that
        /// set.
        #[test]
        fn a_rule_whose_set_the_tenant_will_not_have_is_not_planned() {
            let base = Scratch::new("item28-no-set");
            let snap = exported(&base, &[]);
            // The snapshot loses the set and keeps its rule.
            std::fs::write(snap.join("tenant/sdwan/natpolicysets.yaml"), "[]\n").unwrap();
            let tenant: Vec<Edit> = vec![
                clear("natpolicysets"),
                clear("natpolicyset-order"),
                clear("natpolicysetstacks"),
                with("sites", "nat_policysetstack_id", Value::Null),
            ];
            let (importer, t) = lab(&tenant);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(
                &out,
                &[
                    &format!(
                        "? {NAT_RULE}: it belongs to an object the request must name by its \
                         id, and the tenant will not have `example-natpolicysets` of tenant \
                         sdwan/natpolicysets after this plan; not planned\n"
                    ),
                    &format!(
                        "? {NAT_ORDER}: it is written with an update of the object of that \
                         name, and the tenant will not have `example-natpolicysets` of tenant \
                         sdwan/natpolicysets after this plan; not planned\n"
                    ),
                ],
            );
            assert!(!out.contains(&format!("create {NAT_RULE}")), "{out}");
            let sent = sent(&t, &tenant);
            assert!(
                sent.iter()
                    .all(|(_, url, _)| !url.contains("natpolicyrules")),
                "{sent:?}"
            );
        }

        /// Test review of 2026-12-15: a rule that a snapshot holds without
        /// the name of its set (a file edited by hand) is not planned, and
        /// the note says what is missing; no request names a set for it.
        #[test]
        fn mutation_review_a_rule_without_the_name_of_its_set_is_not_planned() {
            let base = Scratch::new("item28-review-no-set-key");
            // Neither side orders the rule, and the tenant does not have it.
            let unordered = || all("natpolicyset-order", no_order().into());
            let snap = exported(&base, &[unordered()]);
            let file = snap.join("tenant/sdwan/natpolicyrules.yaml");
            let text = std::fs::read_to_string(&file).unwrap();
            let line = "  policyset: example-natpolicysets\n";
            assert_eq!(text.matches(line).count(), 1, "{text}");
            std::fs::write(&file, text.replace(line, "")).unwrap();
            let tenant: Vec<Edit> = vec![clear("natpolicyrules"), unordered()];
            let (importer, t) = lab(&tenant);
            let (result, out, _) = run_with(&snap, &[], false, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(
                &out,
                &[
                    "? tenant sdwan/natpolicyrules/example-natpolicyrules (-): it has no \
                   `policyset`, which says what it belongs to; not planned\n",
                ],
            );
            assert!(!out.contains("create tenant sdwan/natpolicyrules"), "{out}");
            assert!(sent(&t, &tenant).is_empty());
        }

        fn without_ids() -> Edit {
            (
                "ngfwsecuritypolicyrules",
                Box::new(|items| {
                    for key in ["dest_device_ids", "src_device_ids", "user_or_group"] {
                        set(&mut items[0], key, Value::Null);
                    }
                }),
            )
        }

        const SECURITY_RULE: &str = "tenant sdwan/ngfwsecuritypolicyrules/\
                                     example-ngfwsecuritypolicyrules \
                                     (example-ngfwsecuritypolicysets)";

        /// A rule names its applications by their display names, and a
        /// write carries the ids the target tenant has for them. An
        /// application the target lacks keeps the rule from being written.
        #[test]
        fn a_rule_gets_the_application_ids_of_the_target_tenant() {
            let base = Scratch::new("item28-apps");
            let snap = exported(&base, &[without_ids()]);
            let text =
                std::fs::read_to_string(snap.join("tenant/sdwan/ngfwsecuritypolicyrules.yaml"));
            assert!(text
                .unwrap()
                .contains("app_def_ids:\n    - example-appdefs\n"));
            assert!(!snap.join("tenant/sdwan/appdefs.yaml").exists());
            let order = || with("ngfwsecuritypolicyset-order", "policyrule_order", json!([]));
            // The target tenant has another id for the application, also
            // in the rules it already holds.
            let tenant: Vec<Edit> = vec![
                with("appdefs", "id", json!("app-T")),
                // The read-only families of item 28 that name applications.
                with("securitypolicyrules", "application_ids", json!(["app-T"])),
                with("policyrules", "app_def_id", json!("app-T")),
                with("appdefs-custom", "parent_id", json!("app-T")),
                with("networkpolicyrules", "app_def_ids", json!(["app-T"])),
                with("prioritypolicyrules", "app_def_ids", json!(["app-T"])),
                with(
                    "perfmgmtpolicyrules",
                    "app_filters",
                    json!({"app_transfer_types": ["example-app-transfer-types"],
                        "application_ids": ["app-T"]}),
                ),
                clear("ngfwsecuritypolicyrules"),
                order(),
            ];
            let (importer, t) = lab(&tenant);
            let stored = r#"{"id": "s", "_etag": 2, "name": "example-ngfwsecuritypolicysets"}"#;
            t.respond_api("sdwan", 200, EMPTY)
                .respond_api("sdwan", 200, EMPTY)
                .respond_api("sdwan", 201, r#"{"id": "rule-T", "_etag": 1}"#)
                .respond_api("sdwan", 200, stored)
                .respond_api("sdwan", 200, stored);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(
                &out,
                &[
                    "  +app_def_ids:\n  +  - example-appdefs\n",
                    "plan: 1 to create, 1 to update, 0 to move, 0 to delete\n",
                ],
            );
            let first = sent(&t, &tenant);
            assert_eq!(first[2].0, Method::Post);
            assert_eq!(first[2].2["app_def_ids"], json!(["app-T"]));

            let tenant: Vec<Edit> =
                vec![clear("appdefs"), clear("ngfwsecuritypolicyrules"), order()];
            let (importer, t) = lab(&tenant);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(
                &out,
                &[&format!(
                    "? {SECURITY_RULE}: names `example-appdefs` of tenant sdwan/appdefs, which \
                     the tenant will not have with a usable id after this plan"
                )],
            );
            assert!(sent(&t, &tenant).is_empty());
        }

        /// A rule that names devices or directory users by id is written
        /// only into the tenant it was exported from.
        #[test]
        fn a_rule_with_device_or_user_ids_stays_in_its_own_tenant() {
            let base = Scratch::new("item28-ids");
            let snap = exported(&base, &[]);
            let tenant: Vec<Edit> = vec![
                clear("ngfwsecuritypolicyrules"),
                with("ngfwsecuritypolicyset-order", "policyrule_order", json!([])),
            ];
            let (importer, t) = lab(&tenant);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(
                &out,
                &[
                    &format!(
                        "? {SECURITY_RULE}: it names other objects by their ids in the tenant"
                    ),
                    "(tsg tsg-src), which mean nothing in tsg tsg-lab; not planned",
                    "? tenant sdwan/ngfwsecuritypolicyset-order/example-ngfwsecuritypolicysets: \
                     names `example-ngfwsecuritypolicyrules (example-ngfwsecuritypolicysets)` of \
                     tenant sdwan/ngfwsecuritypolicyrules, which the tenant will not have",
                ],
            );
            assert!(sent(&t, &tenant).is_empty());
        }

        /// A prefix filter name that the target tenant has as a global and
        /// as a local filter does not say which one the rule means.
        #[test]
        fn a_name_that_two_kinds_of_prefix_filter_share_is_not_resolved() {
            let base = Scratch::new("item28-twice");
            let snap = exported(&base, &[]);
            // Both sides hold a local filter with the name of the global
            // one, which no export of such a tenant would resolve.
            let file = snap.join("tenant/sdwan/natlocalprefixes.yaml");
            let text = std::fs::read_to_string(&file).unwrap();
            assert!(text.contains("name: example-natlocalprefixes\n"), "{text}");
            let renamed = text.replace("example-natlocalprefixes", "example-natglobalprefixes");
            std::fs::write(&file, renamed).unwrap();
            let tenant: Vec<Edit> = vec![
                clear("natpolicyrules"),
                with(
                    "natlocalprefixes",
                    "name",
                    json!("example-natglobalprefixes"),
                ),
                all("natpolicyset-order", no_order().into()),
            ];
            let (importer, t) = lab(&tenant);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            has(
                &out,
                &[&format!(
                    "? {NAT_RULE}: names `example-natglobalprefixes`, and more than one of \
                     tenant sdwan/natglobalprefixes, tenant sdwan/natlocalprefixes will hold an \
                     object of that name after this plan, so the name does not say which is \
                     meant; the create is not planned\n"
                )],
            );
            let sent = sent(&t, &tenant);
            assert!(sent.iter().all(|(m, _, _)| *m != Method::Post), "{sent:?}");
        }

        /// A prefix filter that a rule names cannot be deleted, whichever
        /// of the two kinds it is.
        #[test]
        fn a_prefix_filter_a_rule_names_is_not_deleted() {
            for kind in ["natglobalprefixes", "natlocalprefixes"] {
                let base = Scratch::new(&format!("item28-referrer-{kind}"));
                let snap = exported(&base, &[clear(kind)]);
                let (importer, t) = lab(&[]);
                let (result, out, _) = run_with(&snap, &[], true, Some(importer));
                let err = format!("{:#}", result.unwrap_err());
                assert!(
                    err.contains(&format!(
                        "cannot delete tenant sdwan/{kind}/example-{kind}: still named by \
                         {NAT_RULE}"
                    )),
                    "{err}\n{out}"
                );
                assert!(sent(&t, &[]).is_empty());
            }
        }

        /// A snapshot from before the rules were exported holds none: the
        /// plan says so for each rule collection and deletes nothing.
        #[test]
        fn a_snapshot_from_before_the_rules_plans_no_delete_of_a_rule() {
            let base = Scratch::new("item28-old");
            let snap = exported(&base, &[]);
            let manifest = snap.join("manifest.yaml");
            let mut text = std::fs::read_to_string(&manifest).unwrap();
            let api = &crate::sdwan::SDWAN;
            let newer = api
                .collections
                .iter()
                .filter(|c| c.within.is_some() || c.view_of.is_some());
            for c in newer {
                let line = format!("      - {}\n", c.name);
                assert!(text.contains(&line), "{line}");
                text = text.replace(&line, "");
                std::fs::remove_file(snap.join(format!("tenant/sdwan/{}.yaml", c.name))).unwrap();
            }
            std::fs::write(&manifest, text).unwrap();
            let (importer, t) = lab(&[]);
            let (result, out, _) = run_with(&snap, &[], true, Some(importer));
            assert!(result.is_ok(), "{result:?}\n{out}");
            for name in [
                "natpolicyrules",
                "ngfwsecuritypolicyset-order",
                "networkpolicyrules",
            ] {
                has(&out, &[&format!("? tenant sdwan/{name}: not exported to ")]);
            }
            assert!(
                !out.contains("delete ") && !out.contains("create "),
                "{out}"
            );
            has(
                &out,
                &["nothing to do in what was planned; 33 marked `?` not planned\n"],
            );
            assert!(sent(&t, &[]).is_empty());
            let _ = named;
        }
    }
}
