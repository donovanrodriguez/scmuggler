//! The folders and snippets a pass plans in: the ones the tenant has, the
//! ones the tenant-level plan creates, and which snippet is attached where
//! before and after the plan.

use super::pass::PassInput;
use crate::client;
use crate::diff::{SharedItems, Snapshot};
use crate::error::Result;
use crate::folders::Tree;
use crate::import::{ContainerKey, ContainerRef, Op, Target, TenantPlan};
use crate::json::Value;
use crate::scope;
use std::collections::{BTreeMap, BTreeSet};

/// True when the side holds the objects of the snippet `name`.
pub(super) fn holds_snippet(side: &Snapshot, name: &str) -> bool {
    let data = side.manifest().snippets.as_ref();
    data.is_some_and(|s| s.entry(name).is_some())
}

/// The containers of a pass, computed once after the tenant-level plan and
/// only read afterwards.
pub(super) struct Containers<'a> {
    live: &'a Snapshot,
    snap: &'a Snapshot,
    /// The snippets the tenant-level plan creates.
    pub(super) new_snippets: BTreeSet<String>,
    /// The folders the plan creates that the snapshot holds config of,
    /// parents first, each with its parent's config name.
    pub(super) new_folders: Vec<(String, String)>,
    /// The snippets each folder has attached once the plan ran, for the
    /// folders whose definition this plan writes.
    pub(super) attached_after: BTreeMap<String, BTreeSet<String>>,
    /// The tenant's folder tree with the folders this plan creates.
    pub(super) tree: Tree,
    /// The snippets each folder has attached itself, in the tenant now or
    /// once the plan ran.
    attached_ever: BTreeMap<String, BTreeSet<String>>,
    /// The folders of the tenant and of this plan that list the objects of
    /// each snippet, now or once the plan ran.
    listed_by: BTreeMap<String, Vec<String>>,
    /// The snippet definitions the tenant listed, when it was read for them.
    live_definitions: Option<Vec<Value>>,
    /// The snippets whose objects this plan may write: the snapshot holds
    /// them, and the tenant holds them or gets them from this plan.
    pub(super) snippet_names: Vec<String>,
    /// The folders of the tenant once the plan ran, and after them the
    /// snippets this plan may write.
    pub(super) containers: Vec<ContainerKey>,
}

impl<'a> Containers<'a> {
    /// Reads the folders and snippets the tenant-level plan creates and the
    /// attachments it writes, and extends the tenant's tree with the new
    /// folders.
    pub(super) fn build(
        inp: &PassInput<'a>,
        converted: bool,
        tenant: &TenantPlan,
    ) -> Result<Containers<'a>> {
        let (live, snap) = (inp.live, inp.snap);
        let new_snippets: BTreeSet<String> = created_in(tenant, scope::SETUP_SNIPPETS)
            .iter()
            .map(|at| at.name.clone())
            .collect();
        let new_folders = new_folders(live, snap, converted, tenant)?;
        let attached_after = attached_after(live, tenant);
        let tree = new_folders
            .iter()
            .fold(inp.tree.clone(), |tree, (name, parent)| {
                tree.with(name, parent)
            });
        let live_definitions = live.snippet_definitions()?;
        let mut cx = Containers {
            live,
            snap,
            new_snippets,
            new_folders,
            attached_after,
            tree,
            attached_ever: BTreeMap::new(),
            listed_by: BTreeMap::new(),
            live_definitions,
            snippet_names: Vec::new(),
            containers: Vec::new(),
        };
        cx.index_attachments();
        // The snippets whose objects this plan may write: the snapshot holds
        // them, and the tenant holds them or gets them from this plan.
        cx.snippet_names = snap
            .manifest()
            .snippets
            .iter()
            .flat_map(|s| &s.exported)
            .map(|e| e.name.clone())
            .filter(|n| {
                cx.writable_snippet(n)
                    && (holds_snippet(live, n) || cx.new_snippets.contains(n.as_str()))
            })
            .collect();
        // The folders of the tenant once the plan ran, and after them the
        // snippets this plan may write.
        let mut containers: Vec<ContainerKey> = live
            .manifest()
            .folders
            .iter()
            .map(|f| ContainerKey::folder(f.name.as_str()))
            .collect();
        let new = cx.new_folders.iter();
        containers.extend(new.map(|(name, _)| ContainerKey::folder(name.as_str())));
        containers.extend(cx.snippet_names.iter().map(|n| ContainerKey::snippet(n)));
        cx.containers = containers;
        Ok(cx)
    }

    /// True when this plan creates the folder.
    pub(super) fn is_new_folder(&self, name: &str) -> bool {
        self.new_folders.iter().any(|(n, _)| n == name)
    }

    /// A snippet is written when the tenant has it and it is not predefined
    /// or read-only, or when this plan creates it.
    fn writable_snippet(&self, name: &str) -> bool {
        let snippets_of = scope::SETUP.collection(scope::SETUP_SNIPPETS);
        let (Some(defined), Some(c)) = (&self.live_definitions, snippets_of) else {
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
            None => self.new_snippets.contains(name),
        }
    }

    /// True when this plan may write the objects of the snippet.
    pub(super) fn written_snippet(&self, name: &str) -> bool {
        self.snippet_names.iter().any(|n| n == name)
    }

    /// Indexes the attachments: what each folder has attached before or
    /// after the plan, and the folders that list each snippet. The tree and
    /// the attachments do not change after this.
    fn index_attachments(&mut self) {
        let data = self.live.manifest().snippets.as_ref();
        let mut ever: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (folder, names) in data.into_iter().flat_map(|s| &s.attached) {
            let of_folder = ever.entry(folder.clone()).or_default();
            of_folder.extend(names.iter().cloned());
        }
        for (folder, names) in &self.attached_after {
            let of_folder = ever.entry(folder.clone()).or_default();
            of_folder.extend(names.iter().cloned());
        }
        let live_folders = self.live.manifest().folders.iter();
        let tenant_folders = live_folders
            .map(|f| f.name.as_str())
            .chain(self.new_folders.iter().map(|(name, _)| name.as_str()));
        let mut listed_by: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for folder in tenant_folders {
            for above in self.tree.up(folder) {
                for snippet in ever.get(above).into_iter().flatten() {
                    let folders = listed_by.entry(snippet.clone()).or_default();
                    if folders.last().map(String::as_str) != Some(folder) {
                        folders.push(folder.to_string());
                    }
                }
            }
        }
        self.attached_ever = ever;
        self.listed_by = listed_by;
    }

    /// The snippets attached to the folder in the tenant now.
    pub(super) fn attached_before(&self, folder: &str) -> BTreeSet<&'a str> {
        #[cfg(test)]
        SETS_BUILT.with(|n| n.set(n.get() + 1));
        let data = self.live.manifest().snippets.as_ref();
        let names = data.and_then(|s| s.attached.get(folder));
        names.into_iter().flatten().map(String::as_str).collect()
    }

    /// The snippets attached to the folder once the plan ran: a folder
    /// whose definition the plan writes has the list of that write, and
    /// every other folder keeps what it has.
    pub(super) fn attached_final(&self, folder: &str) -> BTreeSet<&str> {
        match self.attached_after.get(folder) {
            Some(names) => {
                #[cfg(test)]
                SETS_BUILT.with(|n| n.set(n.get() + 1));
                names.iter().map(String::as_str).collect()
            }
            None => self.attached_before(folder),
        }
    }

    /// True when the snippet is attached to the folder itself in the
    /// tenant now (`attached_before` asked for one name).
    pub(super) fn has_attached_before(&self, folder: &str, snippet: &str) -> bool {
        let data = self.live.manifest().snippets.as_ref();
        let names = data.and_then(|s| s.attached.get(folder));
        names.is_some_and(|names| names.iter().any(|n| n == snippet))
    }

    /// True when the snippet is attached to the folder itself once the
    /// plan ran (`attached_final` asked for one name).
    pub(super) fn has_attached_final(&self, folder: &str, snippet: &str) -> bool {
        match self.attached_after.get(folder) {
            Some(names) => names.contains(snippet),
            None => self.has_attached_before(folder, snippet),
        }
    }

    /// Whether a folder lists the objects of a snippet now: the snippet is
    /// attached to it or to a folder above it.
    pub(super) fn was_attached(&self, folder: &str, snippet: &str) -> bool {
        let mut line = self.tree.up(folder);
        let was = line.any(|f| self.has_attached_before(f, snippet));
        #[cfg(test)]
        assert_eq!(was, self.attached_by_sets(folder, snippet, false));
        was
    }

    /// `was_attached` (or `will_be_attached` with `after`) as it was: a
    /// set of the attached snippets for every folder of the line.
    #[cfg(test)]
    fn attached_by_sets(&self, folder: &str, snippet: &str, after: bool) -> bool {
        let data = self.live.manifest().snippets.as_ref();
        let attached = |f: &str| -> BTreeSet<&str> {
            let before = data.and_then(|s| s.attached.get(f));
            match self.attached_after.get(f).filter(|_| after) {
                Some(names) => names.iter().map(String::as_str).collect(),
                None => before.into_iter().flatten().map(String::as_str).collect(),
            }
        };
        let line = self.tree.lineage(folder);
        line.iter().any(|f| attached(f).contains(snippet))
    }

    /// Whether a folder lists the objects of a snippet once the plan ran.
    pub(super) fn will_be_attached(&self, folder: &str, snippet: &str) -> bool {
        let mut line = self.tree.up(folder);
        let will = line.any(|f| self.has_attached_final(f, snippet));
        #[cfg(test)]
        assert_eq!(will, self.attached_by_sets(folder, snippet, true));
        will
    }

    /// Whether the snapshot has the snippet attached to the folder or to a
    /// folder above it.
    pub(super) fn attached_in_snapshot(&self, folder: &str, snippet: &str) -> bool {
        let data = self.snap.manifest().snippets.as_ref();
        self.tree.lineage(folder).iter().any(|f| {
            let names = data.and_then(|s| s.attached.get(*f));
            names.is_some_and(|names| names.iter().any(|n| n == snippet))
        })
    }

    /// True when `folder` lists the objects of `container`, a folder name or
    /// a snippet key, now or once the plan ran.
    pub(super) fn lists(&self, folder: &str, container: ContainerRef) -> bool {
        let lists = self.lists_indexed(folder, container);
        // Every test that plans checks the index against the walk it
        // replaced.
        #[cfg(test)]
        assert_eq!(lists, self.lists_by_walk(folder, container));
        lists
    }

    fn lists_indexed(&self, folder: &str, container: ContainerRef) -> bool {
        match container.snippet() {
            Some(snippet) => {
                let attached = |f: &str| {
                    let names = self.attached_ever.get(f);
                    names.is_some_and(|names| names.contains(snippet))
                };
                self.tree.up(folder).any(attached)
            }
            None => self.tree.sees(folder, container.as_str()),
        }
    }

    /// True when an object of the container `from` can name an object of
    /// the container `to`. A snippet's object takes effect in every folder
    /// that lists it, so it can name what such a folder lists, and what a
    /// folder below one defines.
    pub(super) fn can_name(&self, from: ContainerRef, to: ContainerRef) -> bool {
        let can = self.can_name_indexed(from, to);
        #[cfg(test)]
        assert_eq!(can, self.can_name_by_walk(from, to));
        can
    }

    /// `lists` as it was before the attachments were indexed: the sets of
    /// every folder of the line, before and after the plan.
    #[cfg(test)]
    fn lists_by_walk(&self, folder: &str, container: ContainerRef) -> bool {
        let data = self.live.manifest().snippets.as_ref();
        let before = |f: &str| -> BTreeSet<&str> {
            let names = data.and_then(|s| s.attached.get(f));
            names.into_iter().flatten().map(String::as_str).collect()
        };
        let after = |f: &str| -> BTreeSet<&str> {
            match self.attached_after.get(f) {
                Some(names) => names.iter().map(String::as_str).collect(),
                None => before(f),
            }
        };
        match container.snippet() {
            Some(snippet) => {
                let line = self.tree.lineage(folder);
                line.iter().any(|f| before(f).contains(snippet))
                    || line.iter().any(|f| after(f).contains(snippet))
            }
            None => self.tree.sees(folder, container.as_str()),
        }
    }

    /// `can_name` as it was: a walk over every folder of the tenant and of
    /// this plan.
    #[cfg(test)]
    fn can_name_by_walk(&self, from: ContainerRef, to: ContainerRef) -> bool {
        let live_folders = self.live.manifest().folders.iter();
        let mut tenant_folders = live_folders
            .map(|f| f.name.as_str())
            .chain(self.new_folders.iter().map(|(name, _)| name.as_str()));
        match from.snippet() {
            None => self.lists_by_walk(from.as_str(), to),
            Some(_) if from == to => true,
            Some(_) => tenant_folders.any(|f| {
                self.lists_by_walk(f, from)
                    && (self.lists_by_walk(f, to)
                        || (!to.is_snippet() && self.tree.sees(to.as_str(), f)))
            }),
        }
    }

    fn can_name_indexed(&self, from: ContainerRef, to: ContainerRef) -> bool {
        match from.snippet() {
            None => self.lists(from.as_str(), to),
            Some(_) if from == to => true,
            // The folders of the tenant and of this plan that list the
            // snippet.
            Some(snippet) => {
                let mut folders = self.listed_by.get(snippet).into_iter().flatten();
                folders.any(|f| {
                    self.lists(f, to) || (!to.is_snippet() && self.tree.sees(to.as_str(), f))
                })
            }
        }
    }

    /// The folders of the tenant and of this plan that list the snippet,
    /// before or after the plan.
    pub(super) fn listed_by(&self, snippet: &str) -> impl Iterator<Item = &str> + '_ {
        let folders = self.listed_by.get(snippet).into_iter().flatten();
        folders.map(String::as_str)
    }

    /// A folder or snippet this plan creates holds no rule yet. A created
    /// rule lands below the last item of its container (seen live), so the
    /// rules of such a container are created in the snapshot's order and
    /// need no move. A marker of a new folder has no id a move could name.
    pub(super) fn is_fresh(&self, container: ContainerRef) -> bool {
        match container.snippet() {
            Some(snippet) => self.new_snippets.contains(snippet),
            None => self.is_new_folder(container.as_str()),
        }
    }

    /// The place of a container in the order of a plan: the written
    /// snippets, then the tenant's folders, then the folders the plan
    /// creates.
    pub(super) fn folder_index(&self, container: ContainerRef) -> usize {
        if let Some(snippet) = container.snippet() {
            let at = self.snippet_names.iter().position(|n| n == snippet);
            return at.unwrap_or(usize::MAX);
        }
        let name = container.as_str();
        let folders = &self.live.manifest().folders;
        let live_folders = folders.len();
        let known = folders.iter().position(|f| f.name == name);
        let new = self.new_folders.iter().position(|(n, _)| n == name);
        let at = known.or(new.map(|at| live_folders + at));
        at.map_or(usize::MAX, |at| self.snippet_names.len() + at)
    }

    /// True when the plan covers the container: a snippet it may write, or
    /// a folder that the snapshot holds and the tenant has or gets.
    pub(super) fn compared(&self, container: ContainerRef) -> bool {
        match container.snippet() {
            Some(snippet) => self.written_snippet(snippet),
            None => {
                let folder = container.as_str();
                (self.live.manifest().folder(folder).is_some() || self.is_new_folder(folder))
                    && self.snap.manifest().folder(folder).is_some()
            }
        }
    }
}

#[cfg(test)]
thread_local! {
    static SETS_BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many sets of attached snippets the passes on this thread built
/// since the last call.
#[cfg(test)]
pub(in crate::import) fn attachment_sets_built() -> usize {
    SETS_BUILT.with(std::cell::Cell::take)
}

/// The targets of the setup creates of the tenant-level plan in one
/// collection.
fn created_in<'t>(tenant: &'t TenantPlan, collection: &str) -> Vec<&'t Target> {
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
}

/// The config name of the folder the tenant lists as `listed`.
fn config_name(live: &Snapshot, listed: &str) -> String {
    let entries = live.manifest().folders.iter();
    let found = entries
        .into_iter()
        .find(|f| f.listed_as.as_deref() == Some(listed));
    found.map_or(listed, |f| f.name.as_str()).to_string()
}

/// The folders the plan creates that the snapshot holds config of,
/// parents first, each with its parent's config name.
fn new_folders(
    live: &Snapshot,
    snap: &Snapshot,
    converted: bool,
    tenant: &TenantPlan,
) -> Result<Vec<(String, String)>> {
    let folder_definitions = match scope::SETUP.collection(scope::SETUP_FOLDERS) {
        Some(c) => snap
            .shared_tenant_listing(&scope::SETUP, c)?
            .unwrap_or_default(),
        None => SharedItems::default(),
    };
    let mut definitions: BTreeMap<&str, &Value> = BTreeMap::new();
    for v in folder_definitions.iter() {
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
    for at in created_in(tenant, scope::SETUP_FOLDERS) {
        let parent = definition(&at.name)
            .and_then(|v| v.get("parent"))
            .and_then(Value::as_str);
        let held = converted || snap.manifest().folder(&at.name).is_some();
        // A definition that is its own parent, or that names a folder the
        // tenant has, is a plan problem of the tenant-level plan; it must not
        // replace the tenant's place of that folder in the tree.
        if let (Some(parent), true) = (parent, held) {
            let parent = config_name(live, parent);
            if parent != at.name && !tenant_folder(&at.name) {
                new_folders.push((at.name.clone(), parent));
            }
        }
    }
    Ok(new_folders)
}

/// The snippets each folder has attached once the plan ran, for the
/// folders whose definition this plan writes.
fn attached_after(live: &Snapshot, tenant: &TenantPlan) -> BTreeMap<String, BTreeSet<String>> {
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
            attached_after.insert(
                config_name(live, &at.name),
                names.map(str::to_string).collect(),
            );
        }
    }
    attached_after
}
