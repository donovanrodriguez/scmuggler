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

/// A folder with more unavailable collections than this gets one note for
/// all of them when the plan deletes something.
const MANY_UNAVAILABLE: usize = 3;

/// The start of the label of a referrer scoped to a device.
const DEVICE_REFERRER: &str = "an object scoped to a device";

/// The remedy of a refused detach that keeps the attachment.
const DETACH_KEEP: &str = "keep the snippet attached";

/// Referrers named in one refusal before the rest are counted.
const REFERRERS_SHOWN: usize = 5;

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

mod apply;
mod keys;
mod keys_files;
mod plan;
mod refs;
mod render;
mod report;
mod secrets;
mod tenant_text;

pub use apply::*;
pub use keys::*;
use keys_files::*;
pub use plan::*;
pub(crate) use refs::*;
pub use render::*;
pub use report::*;
#[cfg(test)]
pub(crate) use secrets::passwords_into;
use secrets::*;
use tenant_text::*;

#[cfg(test)]
mod tests;
