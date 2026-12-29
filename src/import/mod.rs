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
    WriteOutcome,
};
use crate::diff::{self, SharedItems, Snapshot};
use crate::error::{bail, Context, Result};
use crate::export::{self, Purpose};
use crate::json::Value;
use crate::linediff;
use crate::scope::{self, Effect, TenantApi, TenantCollection};
use crate::snapshot::{self, Manifest, ObjectKey};
use crate::text::printable;
use crate::yaml;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};
use std::path::Path;

// What only the tests name through this module.
#[cfg(test)]
use crate::client::Writes;
#[cfg(test)]
use crate::diff::{Item, Which};
#[cfg(test)]
use crate::folders::Tree;
#[cfg(test)]
use crate::json;
#[cfg(test)]
use crate::snapshot::IdMap;

/// Unchanged lines printed around each change of an update.
const CONTEXT_LINES: usize = 2;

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

impl Op {
    /// The body the request of a write carries; `None` for a move and a
    /// delete, which have none.
    fn body(&self) -> Option<&Value> {
        match self {
            Op::Create { body, .. } | Op::Update { body, .. } | Op::Complete { body, .. } => {
                Some(body)
            }
            Op::Move { .. } | Op::Delete { .. } => None,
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

/// What kind of note a note of a plan is, where it is not one to look at
/// (`Plan::quiet`): one that needs no action, or work to do by hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Quiet {
    /// Data the snapshot does not hold, which the comparison left out.
    NotCompared,
    /// Objects the tenant already has with the same content.
    AlreadyThere,
    /// Work the API has no request for, which is done in the product by
    /// hand. Such a note is shown under its own heading and again in the
    /// closing report.
    ByHand,
}

/// Id and revision of tenant-level objects by API, collection, and name.
pub type TenantIds = BTreeMap<(&'static str, &'static str, String), scope::Known>;

fn collection_named(name: &str) -> (usize, &'static Collection) {
    client::collection_named(name).expect("a diff names only collections of the registry")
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

/// What a side holds of one collection of a container (a folder name or a
/// snippet key), or `None` when it holds no data for it.
fn listing_of(side: &Snapshot, container: &str, collection: &str) -> Result<Option<SharedItems>> {
    match snippet_of(container) {
        Some(snippet) => side.shared_snippet_listing(snippet, collection),
        None => side.shared_listing(container, collection),
    }
}

/// What the line of a create or update adds about the folder, for a
/// collection whose request does not carry it in the body. The printed body
/// is the one that is sent, so it holds no `folder` there.
fn folder_place(at: &Target) -> &'static str {
    if at.tenant.is_some() {
        return "";
    }
    match client::collection_named(at.collection).map(|(_, c)| c.write.folder_in) {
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
mod tenant;
mod tenant_text;

pub use apply::*;
pub use keys::*;
use keys_files::*;
use plan::Kind;
#[cfg(test)]
use plan::{
    body, in_dependency_order, is_stub, longest_increasing, order_breaking_loops, provided_notes,
    snapshot_lacks,
};
#[cfg(test)]
pub use plan::{plan, plan_for, plan_in};
pub use plan::{plan_with, Inherited};
pub(crate) use refs::*;
pub use render::*;
pub use report::*;
#[cfg(test)]
pub(crate) use secrets::passwords_into;
use secrets::*;
use tenant::*;
use tenant_text::*;

#[cfg(test)]
mod tests;
