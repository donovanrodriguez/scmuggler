//! The pull: what an export, a tenant side of `diff`, and an import read
//! from a tenant, in the phases `pull` names.

use super::keys::{read_secrets_by_id, KeysRead, SecretsById};
use super::rulebases::{
    content_warning, inferred_rules, list_rulebases, position_warning, rulebase, split_position,
    Listed,
};
use super::tenant::{follow_listings_ahead, named_definitions, pull_tenant};
use super::time::{rfc3339_utc, unix_now};
use super::{
    bound_note, collections_left_out, device_warning, drop_device_items, ensure_predefined_kept,
    folders_left_out, narrowing_advice, owned_tenant_dirs, quoted, short_list, use_config_names,
    warn, DeviceScoped, Listings, Pulled, Purpose, RefusedParents, Unread, Wanted,
};
use crate::client::{self, ClientError, Collection, Container, ScmClient};
use crate::error::{bail, Context, Result};
use crate::folders;
use crate::json::Value;
use crate::scope;
use crate::snapshot::{self, FolderEntry, IdMap, Manifest, SnippetEntry, Snippets};
use crate::text;
use std::collections::{BTreeMap, BTreeSet};

/// What a pull is for, as `Purpose` says it, without the manifest an
/// export carries.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Export,
    Diff,
    Import,
}

/// The read-only inputs of one pull: what was asked for, what it is for,
/// and the settings of the client that shape it.
pub(super) struct PullCx<'a> {
    /// The tenant service group the pull reads.
    pub(super) tsg_id: &'a str,
    /// The folders `--folder` names; empty for every folder.
    pub(super) only: &'a [String],
    pub(super) wanted: &'a Wanted,
    kind: Kind,
    /// The manifest of the snapshot an export replaces.
    pub(super) previous: Option<&'a Manifest>,
    /// The collections to read for each snippet.
    pub(super) snippet_collections: Vec<&'static Collection>,
    /// Whether the client keeps the secrets the API lists.
    pub(super) keep_secrets: bool,
    /// The APIs `--tenant-api` names.
    pub(super) named_apis: Vec<String>,
    /// The APIs the snapshot of the other side holds, when the client was
    /// limited to them.
    pub(super) compared_apis: Option<Vec<String>>,
}

impl<'a> PullCx<'a> {
    /// Takes what was asked for, the purpose, and the settings of the
    /// client. It sends nothing.
    pub(super) fn new(
        client: &ScmClient,
        tsg_id: &'a str,
        only: &'a [String],
        wanted: &'a Wanted,
        purpose: &Purpose<'a>,
    ) -> Self {
        // A snippet is read for the selected collections that exist in one.
        let snippet_collections = match &wanted.snippets {
            Some(named) => named.clone(),
            None => client::snippet_collections(&wanted.collections),
        };
        let (kind, previous) = match purpose {
            Purpose::Export { previous } => (Kind::Export, *previous),
            Purpose::Diff => (Kind::Diff, None),
            Purpose::Import => (Kind::Import, None),
        };
        PullCx {
            tsg_id,
            only,
            wanted,
            kind,
            previous,
            snippet_collections,
            keep_secrets: client.stored_secrets(),
            named_apis: client.tenant_apis().to_vec(),
            compared_apis: client.compared_apis().map(<[String]>::to_vec),
        }
    }

    /// The collections to read for each folder.
    pub(super) fn collections(&self) -> &'a [&'static Collection] {
        &self.wanted.collections
    }

    /// Whether the selection covers the tenant level (`Wanted::tenant_level`).
    fn whole(&self) -> bool {
        self.wanted.tenant_level
    }

    /// Whether any collection of the selection exists in a snippet.
    fn with_snippets(&self) -> bool {
        !self.snippet_collections.is_empty()
    }

    /// True for an export.
    fn exporting(&self) -> bool {
        self.kind == Kind::Export
    }

    /// True for a diff or an import, which leave out a name the tenant lacks.
    fn lenient(&self) -> bool {
        !self.exporting()
    }

    /// True for an import, which also reads the folders below the named ones.
    fn descend(&self) -> bool {
        self.kind == Kind::Import
    }

    /// The word of a progress line: `exporting` or `reading`.
    pub(super) fn verb(&self) -> &'static str {
        match self.kind {
            Kind::Export => "exporting",
            Kind::Diff | Kind::Import => "reading",
        }
    }

    /// What a warning calls the result: a snapshot or a tenant side.
    fn purpose_noun(&self) -> &'static str {
        match self.kind {
            Kind::Export => "this snapshot",
            Kind::Diff | Kind::Import => "this tenant side",
        }
    }

    /// Whether what SCM ships with is left out.
    fn leave_out(&self) -> bool {
        !self.wanted.predefined
    }

    /// Whether the folders below a named one come along.
    fn children(&self) -> bool {
        !self.wanted.exact_folders
    }

    /// Whether `--snippet` names a snippet.
    fn by_snippet(&self) -> bool {
        !self.wanted.only_snippets.is_empty()
    }

    /// Whether snippets are named and no folder is. No folder is read then.
    /// An import still reads the folders that list the objects of the named
    /// snippets, because an object there can refer to one of them.
    fn snippets_alone(&self) -> bool {
        self.by_snippet() && self.only.is_empty()
    }

    /// Whether this pull reads the tenant-level APIs. Tenant-level config
    /// belongs to no folder, so a pull that is limited to some folders
    /// leaves it out.
    pub(super) fn reads_tenant_level(&self) -> bool {
        self.whole()
            && !self.by_snippet()
            && (self.only.is_empty() || self.wanted.tenant_with_folders)
    }

    /// Whether this is an export that leaves what SCM ships with out of
    /// its files, which records the keys of the tenant-level objects it
    /// leaves out.
    pub(super) fn records_left_out(&self) -> bool {
        self.leave_out() && self.exporting()
    }

    /// The previous manifest when it was limited with `--snippet` and this
    /// export is not, which is when a snippet it named may go unread.
    fn named_before(&self) -> Option<&'a Manifest> {
        self.previous
            .filter(|p| !self.lenient() && !self.by_snippet() && !p.snippet_filter.is_empty())
    }
}

/// What a pull builds up for its result: the files, the ids, the manifest
/// parts, and the warnings.
#[derive(Default)]
pub(super) struct PullOut {
    /// The manifest entries of the folders that were read.
    pub(super) entries: Vec<FolderEntry>,
    /// One entry per collection file (`Pulled::files`).
    pub(super) files: Vec<(String, &'static str, Vec<Value>)>,
    /// The folders the API refused every collection for.
    pub(super) skipped_folders: Vec<String>,
    pub(super) ids: IdMap,
    /// The warnings about folder and snippet config, as printed.
    pub(super) warnings: Vec<String>,
    /// The items scoped to a device, for an import pull.
    pub(super) device_scoped: Vec<DeviceScoped>,
    /// The snippet data of the manifest.
    pub(super) snippets: Snippets,
    /// The warnings about tenant-level config, as printed.
    pub(super) tenant_warnings: Vec<String>,
    pub(super) refused_parents: Vec<RefusedParents>,
    pub(super) unread: Unread,
    /// True when no collection is left that a snippet directory could
    /// hold (`forget_unserved`).
    no_snippet_data: bool,
    /// The keys of the tenant-level objects an export left out.
    pub(super) left_out: BTreeMap<String, snapshot::LeftOutKeys>,
}

impl PullOut {
    /// Builds the manifest and the `Pulled` from what was read. `unserved`
    /// holds the collections the tenant does not serve, `filter` the folders
    /// an export was limited to, and `locked_snippets` the snippets that
    /// were left out as predefined content.
    fn into_pulled(
        self,
        cx: &PullCx,
        unserved: BTreeSet<&'static str>,
        filter: Vec<String>,
        tenant: Option<Vec<snapshot::TenantEntry>>,
        tree: folders::Tree,
        locked_snippets: Option<Vec<String>>,
    ) -> Pulled {
        let names = |ordered_only: bool| -> Vec<String> {
            cx.collections()
                .iter()
                .filter(|c| c.is_ordered() || !ordered_only)
                .map(|c| c.name.to_string())
                .collect()
        };
        Pulled {
            manifest: Manifest {
                tsg_id: cx.tsg_id.to_string(),
                exported_at: rfc3339_utc(unix_now()),
                tool_version: env!("CARGO_PKG_VERSION").to_string(),
                folders: self.entries,
                skipped_folders: self.skipped_folders,
                filter,
                ordered_collections: names(true),
                collections: names(false),
                before_discovery: false,
                snippets: (cx.with_snippets() && !self.no_snippet_data).then_some(self.snippets),
                tenant,
                converted_from: None,
                snippet_filter: cx.wanted.only_snippets.clone(),
                without_predefined: locked_snippets,
                secrets_kept: cx.keep_secrets,
                tenant_secrets: cx.keep_secrets,
                files: None,
            },
            files: self.files,
            ids: self.ids,
            tree,
            warnings: self.warnings,
            tenant_warnings: self.tenant_warnings,
            refused_parents: self.refused_parents,
            unread: self.unread,
            unserved,
            left_out: self.left_out,
            device_scoped: self.device_scoped,
        }
    }
}

/// What the phases of a pull keep for each other while it runs. None of it
/// is part of the result.
pub(super) struct Working {
    /// The snippets with a marker in a rule listing that was kept.
    marked: BTreeSet<String>,
    /// Folders that were asked for at least one collection.
    asked: usize,
    /// How many of the asked folders answered for a collection.
    answered: usize,
    /// The collections whose warning that the tenant does not serve them
    /// was printed, so that each is said once.
    said_unserved: BTreeSet<&'static str>,
    /// The setup listings that were read before the tenant level is.
    pub(super) listed_ahead: Listings,
    /// The secrets that were read by id, by collection and id.
    secrets_read: SecretsById,
    /// The private keys that were read, when this pull reads them.
    keys_read: Option<KeysRead>,
}

impl Working {
    /// Empty working state. It fails when the passphrase for the private
    /// keys cannot be made.
    fn new(cx: &PullCx) -> Result<Self> {
        // Private keys are read for an export only: a comparison leaves them
        // out, and each read is a request per object.
        // An import reads them too, to see which of the tenant's objects lack
        // a key the snapshot holds.
        let keys_read = match (cx.kind, cx.keep_secrets) {
            (Kind::Export, true) => Some(KeysRead::new(false)?),
            (Kind::Import, true) => Some(KeysRead::new(true)?),
            _ => None,
        };
        Ok(Working {
            marked: BTreeSet::new(),
            asked: 0,
            answered: 0,
            said_unserved: BTreeSet::new(),
            listed_ahead: BTreeMap::new(),
            secrets_read: SecretsById::new(),
            keys_read,
        })
    }
}

/// The folders a pull reads, and the ones among them that were named.
struct Selection {
    selected: Vec<folders::Folder>,
    /// The folders that were named, which may not be refused as a whole.
    /// The folders below them come along unless only the named ones are
    /// wanted, and those are handled as in a pull of every folder.
    named: BTreeSet<String>,
}

/// Picks the folders to read from the discovered ones: the named folders,
/// the folders below them where the purpose wants those, and the first
/// tenant folder above a named folder the tenant lacks. It fails when
/// nothing is left to read and the purpose does not allow that.
fn select_folders(cx: &PullCx, found: &folders::Discovery) -> Result<Selection> {
    let selected = named_folders(cx, found)?;
    let named: BTreeSet<String> = match cx.only {
        [] => BTreeSet::new(),
        _ => selected.iter().map(|f| f.name.clone()).collect(),
    };
    let selected = with_folders_below(cx, found, selected);
    let selected = with_folders_above(cx, found, selected);
    // An empty listing says nothing about the folders a diff asks for, so
    // it is refused whatever the purpose.
    if found.folders.is_empty() || (selected.is_empty() && !cx.lenient() && !cx.snippets_alone()) {
        bail!("the tenant's folder listing has no container or cloud folder to export");
    }
    Ok(Selection { selected, named })
}

/// The folders `--folder` names, or every folder. A diff or an import
/// leaves out a name the tenant does not list.
fn named_folders(cx: &PullCx, found: &folders::Discovery) -> Result<Vec<folders::Folder>> {
    let only = cx.only;
    if cx.lenient() && !only.is_empty() {
        let listed: Vec<String> = only
            .iter()
            .filter(|o| {
                found
                    .folders
                    .iter()
                    .any(|f| f.name == **o || f.listed_as.as_deref() == Some(o.as_str()))
            })
            .cloned()
            .collect();
        match listed.is_empty() {
            true => Ok(Vec::new()),
            false => folders::select(&found.folders, &listed),
        }
    } else {
        folders::select(&found.folders, only)
    }
}

/// Widens or empties the selection by what the pull is for: no folder for
/// snippets alone, the folders the named snippets are attached to for an
/// import, and the folders below the named ones unless only those are wanted.
fn with_folders_below(
    cx: &PullCx,
    found: &folders::Discovery,
    selected: Vec<folders::Folder>,
) -> Vec<folders::Folder> {
    let wanted = cx.wanted;
    match (cx.snippets_alone(), cx.descend()) {
        (true, false) => Vec::new(),
        (true, true) => {
            let attached_to: Vec<folders::Folder> = found
                .folders
                .iter()
                .filter(|f| f.snippets.iter().any(|s| wanted.only_snippets.contains(s)))
                .cloned()
                .collect();
            folders::with_descendants(&found.folders, &attached_to)
        }
        // Named folders next to named snippets: the plan writes into the
        // snippets too, so the folders that list their objects are read as
        // for an import of the snippets alone.
        (false, true) if cx.by_snippet() => {
            let wanted: Vec<folders::Folder> = found
                .folders
                .iter()
                .filter(|f| {
                    selected.iter().any(|s| s.name == f.name)
                        || f.snippets.iter().any(|s| wanted.only_snippets.contains(s))
                })
                .cloned()
                .collect();
            folders::with_descendants(&found.folders, &wanted)
        }
        // An import that only creates in its folders reads those alone.
        (false, true) if wanted.exact_folders => selected,
        (false, true) => folders::with_descendants(&found.folders, &selected),
        (false, false) if cx.children() && !cx.only.is_empty() => {
            folders::with_descendants(&found.folders, &selected)
        }
        (false, false) => selected,
    }
}

/// Adds, for a named folder the tenant lacks, the first folder above it
/// that the tenant has, by the parents the snapshot gives.
fn with_folders_above(
    cx: &PullCx,
    found: &folders::Discovery,
    selected: Vec<folders::Folder>,
) -> Vec<folders::Folder> {
    let wanted = cx.wanted;
    let mut above: BTreeSet<&str> = BTreeSet::new();
    let known = |name: &str| {
        found
            .folders
            .iter()
            .find(|f| f.name == name || f.listed_as.as_deref() == Some(name))
    };
    for name in cx
        .only
        .iter()
        .filter(|_| cx.descend() || !wanted.parents.is_empty())
    {
        let mut at = name.as_str();
        let mut steps = 0;
        while known(at).is_none() && steps <= wanted.parents.len() {
            let Some(parent) = wanted.parents.get(at) else {
                break;
            };
            (at, steps) = (parent.as_str(), steps + 1);
        }
        if let (Some(folder), true) = (known(at), steps > 0) {
            above.insert(folder.name.as_str());
        }
    }
    match above.is_empty() {
        true => selected,
        false => found
            .folders
            .iter()
            .filter(|f| {
                above.contains(f.name.as_str()) || selected.iter().any(|s| s.name == f.name)
            })
            .cloned()
            .collect(),
    }
}

/// What `--snippet` names, checked against the tenant.
struct NamedSnippets {
    /// The raw listing of the tenant's snippet definitions, when `--snippet`
    /// names a snippet.
    definitions: Option<Vec<Value>>,
    /// The named snippets the tenant has.
    names: Vec<String>,
}

/// Lists the tenant's snippet definitions when `--snippet` names a snippet
/// and gives them with the named snippets the tenant has. An export fails
/// on a name that is no snippet, and every pull that leaves out predefined
/// content fails on a name SCM ships with.
fn list_named_snippets(client: &mut ScmClient, cx: &PullCx) -> Result<NamedSnippets> {
    let wanted = cx.wanted;
    // The snippets the tenant has, for the names `--snippet` gave. An
    // export fails on a name that is no snippet; a diff or an import leaves
    // it out, and its side then says that the tenant has no such snippet.
    let mut definitions: Option<Vec<Value>> = None;
    let mut names: Vec<String> = Vec::new();
    if let (true, Some(c)) = (
        cx.by_snippet(),
        scope::SETUP.collection(scope::SETUP_SNIPPETS),
    ) {
        let mut raw = client
            .list_tenant(&scope::SETUP, c)
            .with_context(|| format!("list the tenant's {}", c.name))?;
        raw.retain(|item| c.holds(item));
        let known: BTreeSet<&str> = raw.iter().filter_map(|item| c.name_of(item)).collect();
        for name in &wanted.only_snippets {
            match known.contains(name.as_str()) {
                true => names.push(name.clone()),
                false if cx.lenient() => {}
                false => {
                    let all: Vec<String> = known.iter().map(|n| text::printable(n)).collect();
                    bail!(
                        "--snippet `{}` is not a snippet of this tenant; names are \
                         case-sensitive. Snippets: {}",
                        text::printable(name),
                        all.join(", ")
                    );
                }
            }
        }
        // Naming a snippet SCM ships with asks for predefined content.
        let shipped = snapshot::Shipped::with(snapshot::Shipped::locked_snippets(&raw));
        if let (true, Some(name)) = (
            cx.leave_out(),
            wanted.only_snippets.iter().find(|n| shipped.snippet(n)),
        ) {
            bail!(
                "--snippet `{}` names a predefined or read-only snippet, and predefined content \
                 is left out; add --with-predefined to read it",
                text::printable(name)
            );
        }
        definitions = Some(raw);
    }
    Ok(NamedSnippets { definitions, names })
}

/// The `filter` of the manifest: the folders an export was limited to.
fn filter_of(cx: &PullCx, selected: &[folders::Folder]) -> Vec<String> {
    match cx.only {
        [] => Vec::new(),
        _ if cx.lenient() => Vec::new(),
        _ => selected.iter().map(|f| f.name.clone()).collect(),
    }
}

/// Fails when this export would remove something the snapshot it replaces
/// holds: a collection, a folder, or tenant-level config.
fn ensure_not_narrowed(cx: &PullCx, found: &folders::Discovery, filter: &[String]) -> Result<()> {
    let Some(previous) = cx.previous else {
        return Ok(());
    };
    ensure_collections_kept(cx, previous)?;
    ensure_folders_kept(cx, previous, found, filter)?;
    ensure_tenant_level_kept(cx, previous, filter)
}

/// Fails when the previous snapshot holds a collection this export does
/// not read.
fn ensure_collections_kept(cx: &PullCx, previous: &Manifest) -> Result<()> {
    let narrowed = collections_left_out(previous, cx.collections());
    if !narrowed.is_empty() {
        bail!(
            "the snapshot in --out also holds the collection(s) {}, which this export \
             does not read and would remove; export to another directory, or name them \
             with --collection too (`{}` stands for the usual set)",
            narrowed.join(", "),
            client::DEFAULT_SET
        );
    }
    Ok(())
}

/// Fails when the previous snapshot holds a folder that an export limited
/// with `--folder` or `--snippet` would remove.
fn ensure_folders_kept(
    cx: &PullCx,
    previous: &Manifest,
    found: &folders::Discovery,
    filter: &[String],
) -> Result<()> {
    let mut dropped = folders_left_out(previous, filter);
    // A selection with the folders below follows the tenant's tree as
    // an export of every folder does: a folder the tenant no longer
    // lists cannot be named any more, so it goes with the warning
    // `write_snapshot` prints. One that is still listed stops the
    // export below.
    if cx.children() && !filter.is_empty() {
        dropped.retain(|d| found.folders.iter().any(|f| f.name == *d));
    }
    if cx.by_snippet() && !dropped.is_empty() {
        bail!(
            "the snapshot in --out also holds {}, and an export limited with --snippet \
             would remove {}; export to another directory{}",
            quoted(&dropped),
            if dropped.len() == 1 { "it" } else { "them" },
            match filter.is_empty() {
                true => ", or name the folders to keep with --folder",
                false => ", or name every folder to keep with --folder",
            }
        );
    }
    if !filter.is_empty() && !dropped.is_empty() {
        let known: Vec<String> = found.folders.iter().map(|f| f.name.clone()).collect();
        bail!(
            "the snapshot in --out also holds {}, and an export limited with --folder \
             would remove {}; {}",
            quoted(&dropped),
            if dropped.len() == 1 { "it" } else { "them" },
            narrowing_advice(&dropped, &known)
        );
    }
    Ok(())
}

/// Fails when the previous snapshot holds tenant-level config, or the
/// definition of a snippet it was limited to, that this export would remove.
fn ensure_tenant_level_kept(cx: &PullCx, previous: &Manifest, filter: &[String]) -> Result<()> {
    let (by_snippet, wanted) = (cx.by_snippet(), cx.wanted);
    let held: Vec<&str> = owned_tenant_dirs(previous).collect();
    if by_snippet && previous.snippet_filter.is_empty() && !held.is_empty() {
        bail!(
            "the snapshot in --out also holds tenant-level config ({}), which an export \
             limited with --snippet does not read and would remove; export to another \
             directory, or export without --snippet",
            held.join(", ")
        );
    }
    // The previous snapshot holds the definition of each snippet it
    // was limited to, and this one writes the definitions it names.
    if by_snippet {
        let unnamed: Vec<String> = previous
            .snippet_filter
            .iter()
            .filter(|n| !wanted.only_snippets.contains(n))
            .cloned()
            .collect();
        if !unnamed.is_empty() {
            bail!(
                "the snapshot in --out was limited with --snippet to {}, which this export \
                 does not name, so {} would be removed; export to another directory, or \
                 name every snippet to keep with --snippet",
                quoted(&unnamed),
                if unnamed.len() == 1 {
                    "its definition"
                } else {
                    "their definitions"
                }
            );
        }
    }
    if !by_snippet && !cx.whole() && !held.is_empty() {
        bail!(
            "the snapshot in --out also holds tenant-level config ({}), which an export \
             limited with --collection does not read and would remove; export to another \
             directory, or add `--collection {}`",
            held.join(", "),
            client::DEFAULT_SET
        );
    }
    if !by_snippet && !filter.is_empty() && !held.is_empty() {
        bail!(
            "the snapshot in --out also holds tenant-level config ({}), which an export \
             limited with --folder does not read and would remove; export to another \
             directory, or export without --folder",
            held.join(", ")
        );
    }
    Ok(())
}

/// Reads the setup listings a pull of the tenant level needs ahead, into
/// `work.listed_ahead`. The setup API says which snippets the tenant has;
/// its listings are written with the other tenant-level config later.
fn list_setup_ahead(
    client: &mut ScmClient,
    cx: &PullCx,
    work: &mut Working,
    listing: &[Value],
) -> Result<()> {
    for c in scope::SETUP
        .collections
        .iter()
        .filter(|_| cx.reads_tenant_level())
    {
        let raw = match c.list_path == client::FOLDERS_PATH {
            true => listing.to_vec(),
            false => client
                .list_tenant(&scope::SETUP, c)
                .with_context(|| format!("list the tenant's {}", c.name))?,
        };
        work.listed_ahead.insert((scope::SETUP.name, c.name), raw);
    }
    Ok(())
}

/// What a pull knows of the tenant before it reads a folder: which folders
/// were named, which snippets SCM ships with, and the names and attachments
/// the folders listing gives.
struct Prepared<'a> {
    /// The folders that were named (`Selection::named`).
    named: BTreeSet<String>,
    /// The locked snippets of the tenant, when predefined content is left out.
    locked_snippets: Option<Vec<String>>,
    /// What SCM ships with, when this pull leaves it out.
    shipped: Option<snapshot::Shipped>,
    /// Config name of each folder by the name the folders listing gives it.
    config_names: BTreeMap<&'a str, &'a str>,
    /// The snippets attached to each folder that has one.
    attached: BTreeMap<String, Vec<String>>,
}

impl<'a> Prepared<'a> {
    /// Takes the folder names and attachments from the discovered folders.
    /// It sends nothing.
    fn of(
        found: &'a folders::Discovery,
        named: BTreeSet<String>,
        locked_snippets: Option<Vec<String>>,
    ) -> Self {
        let shipped = locked_snippets
            .as_ref()
            .map(|names| snapshot::Shipped::with(names.iter().cloned()));
        let config_names: BTreeMap<&str, &str> = found
            .folders
            .iter()
            .filter_map(|f| Some((f.listed_as.as_deref()?, f.name.as_str())))
            .collect();
        let attached: BTreeMap<String, Vec<String>> = found
            .folders
            .iter()
            .filter(|f| !f.snippets.is_empty())
            .map(|f| {
                // Only membership is used, so the listed order is not kept.
                let names: BTreeSet<&String> = f.snippets.iter().collect();
                (f.name.clone(), names.into_iter().cloned().collect())
            })
            .collect();
        Prepared {
            named,
            locked_snippets,
            shipped,
            config_names,
            attached,
        }
    }

    /// What an export leaves out of its files. A pull for a diff or an
    /// import keeps it in memory, where the reference checks read it.
    fn unwritten(&self, cx: &PullCx) -> Option<&snapshot::Shipped> {
        self.shipped.as_ref().filter(|_| cx.records_left_out())
    }

    /// True for the marker of a snippet attached to `folder` in one of its
    /// rule listings.
    fn is_marker(&self, item: &Value, folder: &str) -> bool {
        snapshot::is_marker(&self.attached, item, folder)
    }
}

/// The names of the snippets the tenant locks, when this pull leaves out
/// what SCM ships with. The snippet definitions say which snippets are
/// locked, and a pull that reads them for no other reason lists them here.
fn locked_snippets(
    client: &mut ScmClient,
    cx: &PullCx,
    work: &Working,
    definitions: Option<&[Value]>,
) -> Result<Option<Vec<String>>> {
    Ok(match (cx.leave_out(), definitions) {
        (false, _) => None,
        (true, Some(raw)) => Some(snapshot::Shipped::locked_snippets(raw)),
        (true, None) => match scope::SETUP.collection(scope::SETUP_SNIPPETS) {
            None => Some(Vec::new()),
            Some(c) => {
                let ahead = work.listed_ahead.get(&(scope::SETUP.name, c.name));
                Some(match ahead {
                    Some(raw) => snapshot::Shipped::locked_snippets(raw),
                    None => {
                        let raw = client
                            .list_tenant(&scope::SETUP, c)
                            .with_context(|| format!("list the tenant's {}", c.name))?;
                        snapshot::Shipped::locked_snippets(&raw)
                    }
                })
            }
        },
    })
}

/// One folder while its collections are read: where its files go, and
/// what the API refused for it so far.
struct FolderRead<'a> {
    folder: &'a folders::Folder,
    /// What the pull prepared for every folder.
    prep: &'a Prepared<'a>,
    /// The folder's name as a message shows it.
    shown: String,
    /// The folder's directory in the snapshot.
    dir: String,
    /// The collections the API refused for this folder.
    unavailable: Vec<String>,
    /// The refusals that get a warning for this folder: one for a
    /// collection the tenant does not serve at all is said once.
    loud: Vec<String>,
    /// The split listings of each rulebase path that were not taken yet.
    rule_listings: BTreeMap<&'static str, Vec<(&'static str, Listed)>>,
}

/// True when the snapshot an export replaces holds the collection for the
/// folder `name`.
fn was_held(previous: Option<&Manifest>, name: &str, c: &Collection) -> bool {
    previous.is_some_and(|p| {
        // An older export read such a collection for the root folder alone.
        let unasked = c
            .everywhere_since
            .is_some_and(|since| name != "All" && !snapshot::written_since(&p.tool_version, since));
        !unasked
            && p.may_hold(c.name)
            && p.folder(name)
                .is_some_and(|f| !f.unavailable.iter().any(|u| u == c.name))
    })
}

impl FolderRead<'_> {
    /// The manifest entry of the folder.
    fn into_entry(self) -> FolderEntry {
        FolderEntry {
            name: self.folder.name.clone(),
            dir: self.dir,
            listed_as: self.folder.listed_as.clone(),
            unavailable: self.unavailable,
        }
    }
}

/// Reads every selected collection one folder is served for, and records
/// the folder's manifest entry, or the folder as skipped when the API
/// refused all of them.
fn read_folder(
    client: &mut ScmClient,
    cx: &PullCx,
    prep: &Prepared,
    out: &mut PullOut,
    work: &mut Working,
    (folder, dir): (&folders::Folder, String),
) -> Result<()> {
    let name = &folder.name;
    let mut at = FolderRead {
        folder,
        prep,
        shown: text::printable(name),
        dir,
        unavailable: Vec::new(),
        loud: Vec::new(),
        rule_listings: BTreeMap::new(),
    };
    // A collection that is bound to other folders is not asked here.
    let served: Vec<&'static Collection> = cx
        .collections()
        .iter()
        .copied()
        .filter(|c| c.serves(name))
        .collect();
    // A folder none of the selected collections is served for was not
    // asked anything. It is no skipped folder: the manifest lists it,
    // and it has no file and so no directory.
    if served.is_empty() {
        out.entries.push(at.into_entry());
        return Ok(());
    }
    work.asked += 1;
    let ahead: Vec<(&Collection, &str)> = served
        .iter()
        .map(|c| (*c, c.folder_query(name, folder.listed_as.as_deref())))
        .collect();
    client
        .prefetch(&ahead)
        .with_context(|| format!("export folder `{}`", at.shown))?;
    for &c in &served {
        read_folder_collection(client, cx, out, work, &mut at, c)?;
    }
    close_folder(cx, out, work, at, served.len())
}

/// Records a folder whose collections were read: as skipped when the API
/// refused all `asked` of them, which is an error for a named folder of an
/// export, and with its manifest entry otherwise.
fn close_folder(
    cx: &PullCx,
    out: &mut PullOut,
    work: &mut Working,
    at: FolderRead,
    asked: usize,
) -> Result<()> {
    let prep = at.prep;
    let (name, shown) = (&at.folder.name, &at.shown);
    // A folder that was refused everything is skipped. A collection
    // the tenant does not serve at all is no refusal of the folder.
    if !at.loud.is_empty() && at.unavailable.len() == asked {
        if prep.named.contains(name) && !cx.lenient() {
            bail!(
                "folder `{shown}` was named with --folder, but the API lists no \
                 collection for it"
            );
        }
        eprintln!("warning: folder `{shown}` is skipped: the API lists no collection for it");
        out.skipped_folders.push(name.clone());
        return Ok(());
    }
    if !at.loud.is_empty() {
        eprintln!(
            "warning: folder `{shown}` has no {}: the API does not list them for this \
             folder",
            short_list(&at.loud)
        );
    }
    work.answered += 1;
    out.entries.push(at.into_entry());
    Ok(())
}

/// Lists one collection for a folder. The rulebases of one path are listed
/// together the first time one of them is asked for, and split.
fn list_for_folder(
    client: &mut ScmClient,
    rule_listings: &mut BTreeMap<&'static str, Vec<(&'static str, Listed)>>,
    folder: &folders::Folder,
    c: &'static Collection,
) -> Listed {
    let asked = c.folder_query(&folder.name, folder.listed_as.as_deref());
    if rulebase(c).is_some() {
        let listings = rule_listings
            .entry(c.path)
            .or_insert_with(|| list_rulebases(client, c.path, asked));
        match listings.iter().position(|(n, _)| *n == c.name) {
            Some(at) => listings.swap_remove(at).1,
            None => client
                .list_collection(c, asked)
                .map(|items| split_position(c, items)),
        }
    } else {
        client.list_collection(c, asked).map(|items| Ok((items, 0)))
    }
}

/// Reads one collection of one folder: lists it, shapes the items into
/// their file, prints the progress line and the warnings, and records a
/// refusal of the API in `at`.
fn read_folder_collection(
    client: &mut ScmClient,
    cx: &PullCx,
    out: &mut PullOut,
    work: &mut Working,
    at: &mut FolderRead,
    c: &'static Collection,
) -> Result<()> {
    let prep = at.prep;
    let folder = at.folder;
    let name = &folder.name;
    eprint!("{} {}/{} ... ", cx.verb(), at.shown, c.name);
    let listed = list_for_folder(client, &mut at.rule_listings, folder, c);
    if client.took_unset_answer() {
        // The directory the previous snapshot keeps the folder in.
        let held = cx.previous.and_then(|p| p.folder(name));
        if let Some(entry) = held.filter(|_| was_held(cx.previous, name, c)) {
            out.unread
                .unset
                .push((entry.dir.clone(), c.name, at.shown.clone()));
        }
    }
    let (mut items, inferred) = match listed {
        Ok(Ok(split)) => split,
        Ok(Err(e)) => {
            eprintln!("failed");
            return Err(e).with_context(|| format!("export folder `{}`", at.shown));
        }
        Err(e @ ClientError::FolderUnavailable { .. }) => {
            return folder_refusal(cx, work, at, c, e);
        }
        Err(e) => {
            eprintln!("failed");
            return Err(e).with_context(|| format!("export folder `{}`", at.shown));
        }
    };
    let counts = record_folder_items(cx, out, at, c, &mut items, inferred);
    let items = keep_folder_items(client, cx, work, at, c, items)?;
    eprintln!("{}", items.len());
    if let Some(w) = device_warning(&at.shown, c.name, counts.devices) {
        warn(&mut out.warnings, w);
    }
    if let Some(note) = position_warning(c.name, &at.shown, counts.inferred) {
        warn(&mut out.warnings, note);
    }
    let is_marker = |item: &Value| prep.is_marker(item, name);
    if c.warns_without_content() {
        if let Some(w) = content_warning(c, "", &items, cx.purpose_noun(), &is_marker) {
            warn(&mut out.warnings, w);
        }
    }
    if c.is_ordered() {
        let names = items.iter().filter(|i| is_marker(i));
        work.marked
            .extend(names.filter_map(|i| Some(i.get("name")?.as_str()?.to_string())));
    }
    out.files.push((at.dir.clone(), c.name, items));
    Ok(())
}

/// What the listing of one collection of a folder held that is in no file.
struct ListedCounts {
    /// The items scoped to a device, which were taken out.
    devices: usize,
    /// The rules whose rulebase was inferred from their place in the listing.
    inferred: usize,
}

/// Takes the items of a device out of the listed items of one collection of
/// a folder, writes the folder's config name into their `folder` field, records the ids, and makes
/// the settings a folder holds its own. It sends nothing.
fn record_folder_items(
    cx: &PullCx,
    out: &mut PullOut,
    at: &FolderRead,
    c: &'static Collection,
    items: &mut Vec<Value>,
    inferred: usize,
) -> ListedCounts {
    let prep = at.prep;
    let name = &at.folder.name;
    let is_marker = |item: &Value| prep.is_marker(item, name);
    let dropped = drop_device_items(items);
    let devices = dropped.len();
    if cx.descend() && !dropped.is_empty() {
        out.device_scoped.push((name.to_string(), c.name, dropped));
    }
    if c.list.listed_folder_name {
        use_config_names(items, &prep.config_names);
    }
    // A marker has an id of its own, and nothing addresses it.
    match c.is_ordered() {
        true => {
            let (markers, rules): (Vec<Value>, Vec<Value>) =
                items.iter().cloned().partition(|i| is_marker(i));
            out.ids.record(c.name, name, &rules);
            out.ids.record_markers(c.name, name, &markers);
        }
        false => out.ids.record(c.name, name, items),
    }
    let inferred = inferred_rules(items, inferred, &is_marker);
    // The settings a folder holds as its own are listed
    // with the snippet their inherited form comes from
    // (seen live): without that key they are the folder's
    // own object and no copy of the snippet's.
    if c.write.address == client::Address::Folder {
        let attached = &prep.attached;
        let here = attached.get(name).map(Vec::as_slice).unwrap_or_default();
        items
            .iter_mut()
            .for_each(|item| snapshot::own_settings(item, name, here));
    }
    ListedCounts { devices, inferred }
}

/// Turns the recorded items of one collection of a folder into the items of
/// its file: with the secrets and keys read where the pull keeps them,
/// canonical, and without what SCM ships with for an export that leaves it
/// out.
fn keep_folder_items(
    client: &mut ScmClient,
    cx: &PullCx,
    work: &mut Working,
    at: &FolderRead,
    c: &'static Collection,
    mut items: Vec<Value>,
) -> Result<Vec<Value>> {
    let prep = at.prep;
    let shown = &at.shown;
    let (keep_secrets, descend) = (cx.keep_secrets, cx.descend());
    let unwritten = prep.unwritten(cx);
    // An import hands a hash out as the placeholder, which
    // is what the listing's mask becomes too, so it does
    // not ask for one.
    if keep_secrets && !descend {
        read_secrets_by_id(client, c, &mut items, &mut work.secrets_read)
            .with_context(|| format!("export folder `{shown}`"))?;
    }
    if keep_secrets {
        for item in &mut items {
            snapshot::encode_listed_secrets(item, c.secret.paths);
        }
    }
    if let Some(keys) = work.keys_read.as_mut() {
        // What the export leaves out anyway is not asked.
        let shipped = |item: &Value| unwritten.is_some_and(|s| s.folder_item(item));
        keys.read(client, c, &mut items, &shipped)
            .with_context(|| format!("export folder `{shown}`"))?;
    }
    let mut items = snapshot::canonicalize_keeping(items, c, keep_secrets);
    if let Some(shipped) = unwritten {
        items.retain(|item| !shipped.folder_item(item));
    }
    Ok(items)
}

/// Handles the API's refusal of one collection for a folder. It ends the
/// export when the previous snapshot holds the collection there, and
/// records the collection as unavailable for the folder otherwise.
fn folder_refusal(
    cx: &PullCx,
    work: &mut Working,
    at: &mut FolderRead,
    c: &'static Collection,
    e: ClientError,
) -> Result<()> {
    eprintln!("not available");
    if was_held(cx.previous, &at.folder.name, c) {
        return Err(e).with_context(|| {
            format!(
                "the snapshot in --out holds {}/{}, and the API does not list \
                 it for this folder now; the export stops and the previous \
                 snapshot is unchanged (export to another directory if the \
                 tenant no longer serves it)",
                at.shown, c.name
            )
        });
    }
    let nowhere =
        c.list.unserved && matches!(e, ClientError::FolderUnavailable { status: 404, .. });
    if nowhere {
        if work.said_unserved.insert(c.name) {
            eprintln!(
                "warning: the tenant does not serve {} (HTTP 404 for its \
                 path), so no folder has it",
                c.name
            );
        }
    } else {
        if at.loud.is_empty() {
            eprintln!("warning: {e}");
        }
        at.loud.push(c.name.to_string());
    }
    at.unavailable.push(c.name.to_string());
    Ok(())
}

/// Fails when no folder was asked anything, or when the API refused every
/// folder that was asked, unless the purpose allows an empty read.
fn ensure_answered(cx: &PullCx, work: &Working) -> Result<()> {
    if work.asked == 0 && !cx.lenient() && !cx.snippets_alone() {
        let bound: Vec<String> = cx.collections().iter().map(|c| bound_note(c)).collect();
        bail!(
            "none of the folders of this export has any of the selected collections, so \
             nothing was asked for: {}",
            bound.join(", ")
        );
    }
    if work.asked > 0
        && work.answered == 0
        && (!cx.lenient() || cx.only.is_empty())
        && !cx.by_snippet()
    {
        bail!("the API lists no collection for any of the tenant's folders");
    }
    Ok(())
}

/// Starts the snippet data of the manifest: which folder has which
/// snippet attached, and the collections a snippet directory holds.
fn start_snippets(cx: &PullCx, out: &mut PullOut, attached: BTreeMap<String, Vec<String>>) {
    // An export of snippets alone holds no folder, so it does not record
    // which folder has which snippet attached either.
    let recorded = match cx.snippets_alone() && !cx.lenient() {
        true => BTreeMap::new(),
        false => attached,
    };
    out.snippets = Snippets {
        attached: recorded,
        collections: match cx.snippet_collections.as_slice() {
            [only] if only.name == client::SNIPPET_SECURITY_RULES => Vec::new(),
            held => held.iter().map(|c| c.name.to_string()).collect(),
        },
        ..Snippets::default()
    };
}

/// The snippets this pull reads: the marked ones, the ones attached to a
/// read folder or to a folder above it, the named ones, and for a pull of
/// the whole tenant every snippet that is not locked. A snippet SCM ships
/// with is taken out when predefined content is left out.
fn snippets_to_read(
    cx: &PullCx,
    out: &PullOut,
    work: &mut Working,
    tree: &folders::Tree,
    named_snippets: &[String],
    shipped: Option<&snapshot::Shipped>,
) -> BTreeSet<String> {
    let with_snippets = cx.with_snippets();
    // Every snippet attached to an exported folder or to a folder above it
    // is read, also one without a marker, and so is any other marked one.
    // A pull of the whole tenant also reads every snippet that is not
    // predefined or read-only, attached or not.
    let mut wanted = match cx.snippets_alone() {
        true => BTreeSet::new(),
        false => std::mem::take(&mut work.marked),
    };
    for entry in out
        .entries
        .iter()
        .filter(|_| with_snippets && !cx.snippets_alone())
    {
        for folder in tree.lineage(&entry.name) {
            wanted.extend(
                out.snippets
                    .attached
                    .get(folder)
                    .into_iter()
                    .flatten()
                    .cloned(),
            );
        }
    }
    if with_snippets {
        wanted.extend(named_snippets.iter().cloned());
    }
    // Only a pull of every folder reads the snippets attached to none: one
    // limited to some folders (the tenant side of a converted snapshot reads
    // the tenant level too) reads the snippets of those folders alone.
    if with_snippets && cx.only.is_empty() && !cx.by_snippet() {
        if let Some(c) = scope::SETUP.collection(scope::SETUP_SNIPPETS) {
            let listed = work.listed_ahead.get(&(scope::SETUP.name, c.name));
            let custom = listed
                .into_iter()
                .flatten()
                .filter(|item| c.holds(item) && !c.is_locked(item));
            wanted.extend(custom.filter_map(|item| c.name_of(item).map(str::to_string)));
        }
    }
    wanted.remove("");
    // A snippet SCM ships with is not read at all.
    if let Some(shipped) = shipped {
        wanted.retain(|name| !shipped.snippet(name));
    }
    wanted
}

/// Fails when the snapshot an export replaces holds a snippet that this
/// export does not read while the tenant still has it, and warns about one
/// the tenant no longer has. `wanted` holds the snippets this pull reads.
fn ensure_no_snippet_dropped(
    cx: &PullCx,
    out: &mut PullOut,
    work: &Working,
    shipped: Option<&snapshot::Shipped>,
    wanted: &BTreeSet<String>,
) -> Result<()> {
    ensure_no_snippet_turned_locked(cx, shipped)?;
    ensure_named_snippets_read(cx, out, work, wanted)?;
    ensure_other_snippets_read(cx, out, work, wanted)
}

/// Fails when the snapshot in --out holds a snippet as a custom one that
/// the tenant now locks (its type changed, or it is shared from another
/// tenant): it would lose its directory, and an export never drops exported
/// config without a word.
fn ensure_no_snippet_turned_locked(cx: &PullCx, shipped: Option<&snapshot::Shipped>) -> Result<()> {
    let held_before = cx
        .previous
        .filter(|_| cx.records_left_out())
        .and_then(|p| p.snippets.as_ref());
    if let (Some(held), Some(shipped)) = (held_before, shipped) {
        let turned: Vec<String> = held
            .exported
            .iter()
            .filter(|e| shipped.snippet(&e.name))
            .map(|e| text::printable(&e.name))
            .collect();
        if !turned.is_empty() {
            bail!(
                "the snapshot in --out holds snippet(s) `{}`, which the tenant now lists as \
                 predefined or read-only, so this export would leave them out and their files \
                 would go; the previous snapshot is unchanged. Pass --with-predefined to keep \
                 them, or export to another directory",
                turned.join("`, `")
            );
        }
    }
    Ok(())
}

/// Fails when a snippet that an earlier export read because `--snippet`
/// named it (a predefined or read-only one that is attached to no folder is
/// read for no other reason) is not read by this export and is still in the
/// tenant's listing, and warns when the listing no longer holds it. Such a
/// snippet would lose its directory, and an export never drops exported
/// config without a word.
fn ensure_named_snippets_read(
    cx: &PullCx,
    out: &mut PullOut,
    work: &Working,
    wanted: &BTreeSet<String>,
) -> Result<()> {
    let named_before = cx.named_before();
    if let Some(p) = named_before {
        let held = |n: &&String| p.snippets.as_ref().is_some_and(|s| s.entry(n).is_some());
        let dropped: Vec<&String> = p
            .snippet_filter
            .iter()
            .filter(held)
            .filter(|n| !wanted.contains(*n))
            .collect();
        let listed = scope::SETUP
            .collection(scope::SETUP_SNIPPETS)
            .and_then(|c| Some((c, work.listed_ahead.get(&(scope::SETUP.name, c.name))?)));
        let gone = |name: &str| {
            listed.is_some_and(|(c, items)| !items.iter().any(|i| c.name_of(i) == Some(name)))
        };
        let (gone, still): (Vec<&String>, Vec<&String>) =
            dropped.into_iter().partition(|n| gone(n));
        if !still.is_empty() {
            let names: Vec<String> = still.iter().map(|n| text::printable(n)).collect();
            bail!(
                "the snapshot in --out holds snippet(s) `{}`, which an earlier export read \
                 because --snippet named them, and this export would not read them (they are \
                 attached to none of its folders and are predefined or read-only), so their \
                 files would go; the previous snapshot is unchanged. Name them with --snippet, \
                 or export to another directory",
                names.join("`, `")
            );
        }
        for name in gone {
            warn(
                &mut out.warnings,
                format!(
                    "snippet `{}` of the snapshot in --out is no longer in the tenant's \
                     snippets, so its files are dropped",
                    text::printable(name)
                ),
            );
        }
    }
    Ok(())
}

/// Fails when any other snippet of the previous snapshot is not read by
/// this export while the tenant still has it or its snippets were not
/// listed, and warns when the tenant's listing no longer holds it.
fn ensure_other_snippets_read(
    cx: &PullCx,
    out: &mut PullOut,
    work: &Working,
    wanted: &BTreeSet<String>,
) -> Result<()> {
    let named_before = cx.named_before();
    // Any other snippet the snapshot in --out holds and this export does
    // not read: one the tenant's listing no longer has is dropped with a
    // warning, as a folder is, and one the tenant still has (or that this
    // pull did not list) stops the export, because a snippet that was only
    // detached from the exported folders is still config of the tenant.
    let previous_snippets = cx
        .previous
        .filter(|_| !cx.lenient() && !cx.by_snippet())
        .and_then(|p| Some((p, p.snippets.as_ref()?)));
    if let Some((p, held)) = previous_snippets {
        let covered = |n: &str| named_before.is_some() && p.snippet_filter.iter().any(|f| f == n);
        let dropped = held
            .exported
            .iter()
            .map(|e| &e.name)
            .filter(|n| !wanted.contains(*n) && !covered(n));
        let listing = scope::SETUP
            .collection(scope::SETUP_SNIPPETS)
            .and_then(|c| Some((c, work.listed_ahead.get(&(scope::SETUP.name, c.name))?)));
        let gone = |name: &str| {
            listing.is_some_and(|(c, items)| !items.iter().any(|i| c.name_of(i) == Some(name)))
        };
        let (gone, still): (Vec<&String>, Vec<&String>) = dropped.partition(|n| gone(n));
        if !still.is_empty() {
            let names: Vec<String> = still.iter().map(|n| text::printable(n)).collect();
            bail!(
                "the snapshot in --out holds snippet(s) `{}`, which this export would not read \
                 (they are attached to none of the folders it reads, and the tenant still has \
                 them or this export did not list the tenant's snippets), so their files would \
                 go; the previous snapshot is unchanged. Export without --folder, add them with \
                 --snippet, or export to another directory",
                names.join("`, `")
            );
        }
        for name in gone {
            warn(
                &mut out.warnings,
                format!(
                    "warning: snippet `{}` of the snapshot in --out is no longer in the tenant, \
                     so its directory is dropped",
                    text::printable(name)
                ),
            );
        }
    }
    Ok(())
}

/// The snapshot directories of the snippets read so far.
#[derive(Default)]
struct SnippetDirs<'n> {
    /// The snippet that took each directory name, by the name in lower case.
    taken: BTreeMap<String, &'n str>,
    /// How many snippets asked for a directory.
    asked: usize,
}

impl<'n> SnippetDirs<'n> {
    /// The directory of the snippet `name`, shown as `shown`. An export
    /// fails on a name that gives no directory name, and on one whose
    /// directory another snippet took.
    fn take(&mut self, cx: &PullCx, name: &'n str, shown: &str) -> Result<String> {
        let lenient = cx.lenient();
        let index = self.asked;
        self.asked += 1;
        // Only an export writes directories. For a diff or an import the
        // name is a key in memory, where `#` keeps it apart from the rest.
        let dir = match lenient {
            true => folders::dir_name(name).unwrap_or_else(|_| format!("#{index}")),
            false => folders::dir_name(name)
                .with_context(|| format!("directory name of snippet `{shown}`"))?,
        };
        let twin = self.taken.insert(dir.to_ascii_lowercase(), name);
        if let (Some(other), false) = (twin, lenient) {
            bail!(
                "snippets `{}` and `{shown}` would share one snapshot directory on a file \
                 system that ignores letter case, so they cannot be in one export; export \
                 folders that do not have both attached with --folder",
                text::printable(other)
            );
        }
        Ok(dir)
    }
}

/// One snippet while its collections are read.
struct SnippetRead<'a> {
    name: &'a str,
    /// The snippet's name as a message shows it.
    shown: String,
}

/// Reads every snippet collection of one snippet and records the snippet
/// as exported, or as skipped when the API refuses one of its collections.
fn read_snippet<'n>(
    client: &mut ScmClient,
    cx: &PullCx,
    out: &mut PullOut,
    work: &mut Working,
    dirs: &mut SnippetDirs<'n>,
    name: &'n str,
) -> Result<()> {
    let at = SnippetRead {
        name,
        shown: text::printable(name),
    };
    let dir = dirs.take(cx, name, &at.shown)?;
    let ahead: Vec<(&Collection, Container)> = cx
        .snippet_collections
        .iter()
        .map(|c| (*c, Container::Snippet(name)))
        .collect();
    client
        .prefetch_in(&ahead)
        .with_context(|| format!("export snippet `{}`", at.shown))?;
    let mut read: Vec<(&'static str, Vec<Value>)> = Vec::new();
    let mut refused = false;
    for c in &cx.snippet_collections {
        match read_snippet_collection(client, cx, out, work, &at, c)? {
            Some(items) => read.push((c.name, items)),
            None => {
                refused = true;
                break;
            }
        }
    }
    // A snippet the API refuses for one collection is not held at all,
    // so a snippet directory always has every file the manifest names.
    if refused {
        out.snippets.skipped.push(name.to_string());
        return Ok(());
    }
    for (collection, items) in read {
        out.files
            .push((snapshot::snippet_dir(&dir), collection, items));
    }
    out.snippets.exported.push(SnippetEntry {
        name: name.to_string(),
        dir,
    });
    Ok(())
}

/// Reads one collection of one snippet and gives the items of its file,
/// or `None` when the API refuses the snippet for it. A refusal ends the
/// export when the previous snapshot holds the snippet.
fn read_snippet_collection(
    client: &mut ScmClient,
    cx: &PullCx,
    out: &mut PullOut,
    work: &mut Working,
    at: &SnippetRead,
    c: &'static Collection,
) -> Result<Option<Vec<Value>>> {
    let shown = &at.shown;
    eprint!("{} snippet {shown}/{} ... ", cx.verb(), c.name);
    match client.list_in(c, Container::Snippet(at.name)) {
        Ok(items) => keep_snippet_items(client, cx, out, work, at, c, items).map(Some),
        Err(e @ ClientError::SnippetUnavailable { .. }) => snippet_refusal(cx, at, c, e),
        Err(e) => {
            eprintln!("failed");
            Err(e).with_context(|| format!("export snippet `{shown}`"))
        }
    }
}

/// Turns the listed items of one collection of a snippet into the items of
/// its file, with ids recorded and the secrets and keys read where the pull
/// keeps them, and prints the count and the warnings.
fn keep_snippet_items(
    client: &mut ScmClient,
    cx: &PullCx,
    out: &mut PullOut,
    work: &mut Working,
    at: &SnippetRead,
    c: &'static Collection,
    mut items: Vec<Value>,
) -> Result<Vec<Value>> {
    let (name, shown) = (at.name, &at.shown);
    let (keep_secrets, descend) = (cx.keep_secrets, cx.descend());
    // The listing also holds the predefined objects every
    // snippet sees; the file holds what the snippet defines.
    items.retain(|i| i.get("snippet").and_then(Value::as_str) == Some(name));
    let devices = drop_device_items(&mut items).len();
    out.ids.record(c.name, "", &items);
    // An import hands a hash out as the placeholder, which
    // is what the listing's mask becomes too, so it does
    // not ask for one.
    if keep_secrets && !descend {
        read_secrets_by_id(client, c, &mut items, &mut work.secrets_read)
            .with_context(|| format!("export snippet `{shown}`"))?;
    }
    if keep_secrets {
        for item in &mut items {
            snapshot::encode_listed_secrets(item, c.secret.paths);
        }
    }
    if let Some(keys) = work.keys_read.as_mut() {
        keys.read(client, c, &mut items, &|_| false)
            .with_context(|| format!("export snippet `{shown}`"))?;
    }
    let items = snapshot::canonicalize_keeping(items, c, keep_secrets);
    eprintln!("{}", items.len());
    let place = format!("snippet {shown}");
    if let Some(w) = device_warning(&place, c.name, devices) {
        warn(&mut out.warnings, w);
    }
    if c.warns_without_content() {
        let of_snippet = format!(" of snippet `{shown}`");
        let other_schema = |i: &Value| i.get("policy_type") == Some(&"Internet".into());
        let warning = content_warning(c, &of_snippet, &items, cx.purpose_noun(), &other_schema);
        if let Some(w) = warning {
            warn(&mut out.warnings, w);
        }
    }
    Ok(items)
}

/// Handles the API's refusal of one collection for a snippet: `None`, with
/// a warning, or the end of the export when the previous snapshot holds
/// the snippet.
fn snippet_refusal(
    cx: &PullCx,
    at: &SnippetRead,
    c: &'static Collection,
    e: ClientError,
) -> Result<Option<Vec<Value>>> {
    eprintln!("not available");
    // A refused snippet is skipped as a whole, so every
    // file the previous snapshot holds of it would go,
    // whichever collection the API refuses.
    let was_held = cx
        .previous
        .and_then(|p| p.snippets.as_ref())
        .is_some_and(|s| s.entry(at.name).is_some());
    if was_held {
        return Err(e).with_context(|| {
            format!(
                "the snapshot in --out holds snippet `{}`, and the API \
                 does not list its {} now; the export stops and the previous \
                 snapshot is unchanged (export to another directory if the \
                 tenant no longer serves them)",
                at.shown, c.name
            )
        });
    }
    eprintln!("warning: {e}");
    Ok(None)
}

/// What a pull reads of the tenant level.
enum TenantScope {
    /// Every tenant-level API.
    Apis,
    /// The definitions of the named snippets, from their raw listing, and
    /// nothing else of the tenant level.
    NamedSnippets(Vec<Value>),
    Nothing,
}

impl TenantScope {
    /// `definitions` is the listing of the tenant's snippet definitions,
    /// when `--snippet` names a snippet.
    fn of(cx: &PullCx, definitions: Option<Vec<Value>>) -> Self {
        match (cx.reads_tenant_level(), definitions) {
            (true, _) => TenantScope::Apis,
            (false, Some(raw)) => TenantScope::NamedSnippets(raw),
            (false, None) => TenantScope::Nothing,
        }
    }
}

/// Which products the tenant has, from its subscription, for a pull that
/// reads every tenant-level API: the ones it lacks are left out. A failure
/// says nothing about any product, so every API is asked then. Named APIs
/// are read whatever the subscription says, so it is read only when no
/// API is named.
fn licensed_products(client: &mut ScmClient, cx: &PullCx) -> Option<BTreeSet<String>> {
    if !cx.reads_tenant_level() || !cx.named_apis.is_empty() {
        return None;
    }
    match client.licensed_apps() {
        Ok(apps) => Some(apps),
        Err(e) => {
            eprintln!(
                "note: the subscription's list of products could not be read ({e}); every \
                 tenant-level API is asked"
            );
            None
        }
    }
}

/// Reads the tenant level as far as `scope` says, without the products
/// that `licensed` says the tenant does not have.
fn read_tenant_level(
    client: &mut ScmClient,
    cx: &PullCx,
    out: &mut PullOut,
    work: &mut Working,
    scope: TenantScope,
    licensed: Option<&BTreeSet<String>>,
) -> Result<Option<Vec<snapshot::TenantEntry>>> {
    let read_tenant = matches!(scope, TenantScope::Apis);
    if !read_tenant && !cx.named_apis.is_empty() {
        eprintln!(
            "note: --tenant-api has no effect here: this pull reads no tenant-level config (it is \
             limited with --folder, --snippet, or --collection)"
        );
    }
    Ok(match scope {
        TenantScope::Apis => Some(pull_tenant(client, cx, out, work, licensed)?),
        TenantScope::NamedSnippets(raw) => Some(vec![named_definitions(
            raw,
            &cx.wanted.only_snippets,
            cx.tsg_id,
            &mut out.files,
            &mut out.ids,
        )?]),
        TenantScope::Nothing => None,
    })
}

/// Gives every tenant-level collection that was read an entry in the
/// left-out keys, for an export without predefined content.
fn record_read_collections(out: &mut PullOut, tenant: Option<&[snapshot::TenantEntry]>) {
    // Every collection an export without predefined content read gets an
    // entry, also an empty one: a snapshot that records nothing for a
    // collection is read as one that does not say what it left out.
    for entry in tenant.iter().copied().flatten().filter(|t| t.has_dir()) {
        let keys = out.left_out.entry(entry.api.clone()).or_default();
        for c in entry.collections.iter().filter(|c| entry.holds(c)) {
            keys.entry(c.clone()).or_default();
        }
    }
}

/// Takes the collections the tenant does not serve out of what a snippet
/// directory holds. A snapshot says of a snippet what it says of a folder:
/// that the collection was not available, and never that there is none.
///
/// When that leaves no collection, the snapshot gets no snippet data at
/// all, as an export of collections no snippet has: an empty list of
/// collections is how a manifest says that its snippets hold
/// `security-rules` alone, which this export never read.
fn forget_unserved(out: &mut PullOut, unserved: &BTreeSet<&'static str>) {
    let held = &mut out.snippets.collections;
    let before = held.len();
    held.retain(|held| !unserved.contains(held.as_str()));
    if held.is_empty() && before > 0 {
        out.no_snippet_data = true;
    }
}

/// Fails when the previous snapshot holds a snippet file of a collection
/// the tenant does not serve. A snippet reads as holding none of such a
/// collection, so what the snapshot in `--out` holds of it there would go
/// without a word.
fn ensure_unserved_not_held(cx: &PullCx, unserved: &BTreeSet<&'static str>) -> Result<()> {
    for name in unserved {
        let file = format!("/{name}.yaml");
        let held = cx
            .previous
            .and_then(|p| p.files.as_ref())
            .into_iter()
            .flatten()
            .find(|f| f.starts_with("snippets/") && f.ends_with(&file));
        if let Some(held) = held {
            bail!(
                "the snapshot in --out holds {}, and the tenant does not serve {name} now \
                 (its path answers HTTP 404); the export stops and the previous snapshot is \
                 unchanged (export to another directory if the tenant no longer serves it)",
                text::printable(held)
            );
        }
    }
    Ok(())
}

/// Lists the tenant's folders and every wanted collection for each selected
/// one, canonicalized, then the same collections for every snippet the pull
/// covers, as far as a snippet has them (`client::snippet_collections`):
/// the snippets attached to a read folder or to a folder above it, the ones
/// with a marker in a rule listing, and, when `only` is empty and the
/// tenant level is read, every snippet that is not predefined or read-only.
/// A snippet's file holds the objects the snippet defines. With `only`
/// empty it also reads the tenant-level collections of `scope::TENANT_APIS`.
/// Writes nothing to disk; progress and warnings go to stderr.
pub fn pull(
    client: &mut ScmClient,
    tsg_id: &str,
    only: &[String],
    wanted: &Wanted,
    purpose: Purpose,
) -> Result<Pulled> {
    let pulled = pull_all(client, tsg_id, only, wanted, purpose);
    // The worker that read listings ahead ends with the pull, however the
    // pull ended, and nothing it kept stays.
    client.stop_following();
    pulled
}

/// The phases of `pull`.
fn pull_all(
    client: &mut ScmClient,
    tsg_id: &str,
    only: &[String],
    wanted: &Wanted,
    purpose: Purpose,
) -> Result<Pulled> {
    let cx = PullCx::new(client, tsg_id, only, wanted, &purpose);
    let mut out = PullOut::default();
    let mut work = Working::new(&cx)?;
    ensure_predefined_kept(cx.previous, wanted)?;
    let listing = client.list_folders().context("list the tenant's folders")?;
    let found = folders::discover(&listing)?;
    for kind in &found.unknown_types {
        eprintln!(
            "note: folder entries of type `{}` are not exported",
            text::printable(kind)
        );
    }
    let Selection { selected, named } = select_folders(&cx, &found)?;
    let NamedSnippets {
        definitions,
        names: named_snippets,
    } = list_named_snippets(client, &cx)?;
    let filter = filter_of(&cx, &selected);
    ensure_not_narrowed(&cx, &found, &filter)?;
    let dirs = folders::dir_names(selected.iter().map(|f| f.name.as_str()))?;
    list_setup_ahead(client, &cx, &mut work, &listing)?;
    let locked = locked_snippets(client, &cx, &work, definitions.as_deref())?;
    let prep = Prepared::of(&found, named, locked);
    // The subscription is read before the folders, so that the long
    // listings of the tenant level can be read ahead while the folders
    // and snippets are read.
    let licensed = licensed_products(client, &cx);
    follow_listings_ahead(client, &cx, &work, licensed.as_ref())?;
    for (folder, dir) in selected.iter().zip(dirs) {
        read_folder(client, &cx, &prep, &mut out, &mut work, (folder, dir))?;
    }
    ensure_answered(&cx, &work)?;
    let Prepared {
        locked_snippets,
        shipped,
        attached,
        ..
    } = prep;
    start_snippets(&cx, &mut out, attached);
    let tree = folders::Tree::of(&found.folders);
    let shipped = shipped.as_ref();
    let to_read = snippets_to_read(&cx, &out, &mut work, &tree, &named_snippets, shipped);
    ensure_no_snippet_dropped(&cx, &mut out, &work, shipped, &to_read)?;
    let mut snippet_dirs = SnippetDirs::default();
    for name in &to_read {
        read_snippet(client, &cx, &mut out, &mut work, &mut snippet_dirs, name)?;
    }
    let scope = TenantScope::of(&cx, definitions);
    let tenant = read_tenant_level(client, &cx, &mut out, &mut work, scope, licensed.as_ref())?;
    if cx.records_left_out() {
        record_read_collections(&mut out, tenant.as_deref());
    }
    if let Some(keys) = &work.keys_read {
        for w in keys.warnings() {
            warn(&mut out.warnings, w);
        }
        out.unread.keys = keys.refused_objects();
    }
    let unserved = client.unserved();
    if cx.exporting() {
        ensure_unserved_not_held(&cx, &unserved)?;
        forget_unserved(&mut out, &unserved);
    }
    Ok(out.into_pulled(&cx, unserved, filter, tenant, tree, locked_snippets))
}
