//! `convert`: turns a Panorama running or candidate config (XML) into an
//! ordinary snapshot directory that `diff` and `import` read like an export.
//! It never talks to a tenant.
//!
//! `shared` becomes one folder (`--shared-folder`), and each device group a
//! folder of its own name (or the name `--map-device-group` gives it) under
//! the folder of its parent device group, or under the shared folder when it
//! has none. The objects, profiles, and rules of each container are
//! translated by `MAPPINGS`: one entry per Panorama element, naming the
//! registry collection it becomes and the shape of its items (see `Field`).
//! A device group's folder also gets the config of the template stacks (and
//! templates) its `reference-templates` names, merged as Panorama merges a
//! stack (`template_root`) and read with the same table: interfaces, zones,
//! routers, VPN, server profiles, and the device settings, which become one
//! settings object per collection (`Kind::Single`). Template and
//! template-stack variables become `variables`. An element without an
//! entry, a field the shape does not name, and an attribute are left out
//! and counted in the `Report`, never dropped without a line; `--verbose`
//! prints those lines.
//!
//! The manifest records `converted_from: panorama`. `diff` and `import`
//! then do not compare what only the tenant holds (`diff::compare_scoped`),
//! and `import` plans no update of a tenant-level object, so an import
//! creates the converted objects and never deletes anything.

use crate::client::{self, Collection};
use crate::error::{bail, Context, Result};
use crate::folders;
use crate::json::{self, Value};
use crate::scope;
use crate::snapshot::{self, FolderEntry, Manifest, TenantEntry};
use crate::text::printable;
use crate::xml::{self, Element};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

mod folder_tree;
mod interfaces;
mod mappings;
mod needed;
mod placement;
mod profiles;
mod report;
mod rules;
mod shape;
mod templates;

pub use folder_tree::*;
use interfaces::*;
use mappings::*;
use needed::*;
use placement::*;
use profiles::*;
pub use report::*;
use rules::*;
use shape::*;
use templates::*;

/// What `converted_from` says in a converted snapshot's manifest.
pub const SOURCE: &str = "panorama";

/// The `tsg_id` of a converted snapshot. An export refuses to replace a
/// snapshot of another `tsg_id`, so a converted snapshot and an export never
/// overwrite each other.
pub const TSG_ID: &str = "panorama";

/// The folder `shared` goes to unless `--shared-folder` names another: the
/// root of every tenant's folder tree, which the SCM UI calls Global.
/// Panorama's shared objects are seen by every device group, and the root is
/// the one folder every firewall folder sees.
pub const DEFAULT_SHARED_FOLDER: &str = ROOT_FOLDER;

/// The root folder of a tenant. It has no parent, and `convert` never
/// defines it.
pub const ROOT_FOLDER: &str = "All";

/// The folder the top device groups go below when `shared` goes to the
/// root: the container the SCM UI calls All Firewalls, where firewall
/// folders belong. Every tenant has it, and `convert` never defines it.
pub const DEFAULT_DEVICE_GROUP_PARENT: &str = "ngfw-shared";

/// The deepest folder level below All Firewalls that an import can count
/// on. The lab tenant refused the create of a folder at the fifth level
/// on 2026-12-15 (HTTP 500 `DC_0001`, "No more containers can be added as
/// children"); seen on that one tenant only.
const MAX_FOLDER_LEVELS: usize = 4;

/// The longest container name the SCM specs allow (`folder`, `maxLength`).
const MAX_FOLDER_NAME: usize = 64;

/// Panorama allows four levels of device groups below Shared (Panorama
/// admin guide, "Device Group Hierarchy"); a deeper tree is refused.
const MAX_DEVICE_GROUP_LEVELS: usize = 4;

/// The largest config file `convert` reads, in bytes (128 MiB). The parser
/// holds four bytes per character.
pub const MAX_FILE_BYTES: u64 = 128 * 1024 * 1024;

/// How `convert` names the folders.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// The folder `shared` goes to.
    pub shared_folder: String,
    /// When set, the snapshot also defines the shared folder below this
    /// one, so an import creates it when the tenant lacks it.
    pub shared_parent: Option<String>,
    /// Device group name to folder name.
    pub device_groups: Vec<(String, String)>,
    /// Put in front of the folder name of every device group that
    /// `device_groups` does not name.
    pub prefix: String,
    /// The tenant folder the top device groups are defined below. `None`
    /// means `DEFAULT_DEVICE_GROUP_PARENT` when `shared` goes to the root,
    /// and the shared folder otherwise.
    pub device_group_parent: Option<String>,
    /// `--device-group`: the Panorama names of the device groups to
    /// convert. Empty means every device group. A named group brings the
    /// groups below it, and `shared` and the groups above it come along,
    /// because the selected ones inherit from them.
    pub only_groups: Vec<String>,
    /// `--device-group-only`: `shared` and the groups above the selected
    /// ones keep their folders and lose their content.
    pub selected_only: bool,
    /// `--shared-needed`: `shared` and the groups above the selected ones
    /// keep their rules and, of the objects they define themselves, only
    /// the ones something kept names.
    pub shared_needed: bool,
    /// `--create-parents`: define every element of a `device_groups` folder
    /// path but the first one when that one is the root, the shared folder,
    /// or the device-group parent.
    pub create_parents: bool,
    /// Objects to leave out of the conversion (`--exclude`):
    /// `<collection>/<name>` for every folder, or
    /// `<folder>/<collection>/<name>` for one converted folder.
    pub exclude: Vec<String>,
}

impl Options {
    /// The folder the top device groups are defined below.
    pub fn group_parent(&self) -> &str {
        match &self.device_group_parent {
            Some(parent) => parent,
            None if self.shared_folder == ROOT_FOLDER => DEFAULT_DEVICE_GROUP_PARENT,
            None => &self.shared_folder,
        }
    }
}

/// A converted config: the snapshot as `export` would hold it in memory,
/// and the report.
pub struct Converted {
    pub manifest: Manifest,
    pub files: Vec<(String, &'static str, Vec<Value>)>,
    pub report: Report,
}

/// What `Report::roles` says of a folder a `--device-group` names or that
/// is below a named one.
pub const ROLE_SELECTED: &str = "selected";
/// Of a folder that is converted in full because a selected one is below
/// it.
pub const ROLE_ABOVE: &str = "above a selected device group";
/// Of a folder that `--device-group-only` keeps without its content.
pub const ROLE_FOLDER_ONLY: &str = "above a selected device group, folder only";
/// Of a folder that `--shared-needed` keeps with its rules and the objects
/// something kept names.
pub const ROLE_NEEDED: &str = "above a selected device group, needed objects only";

/// One container of the config and the folder it becomes.
struct Container<'a> {
    element: Option<&'a Element>,
    /// `shared` or `device group <name>`.
    from: String,
    folder: String,
    /// The converted folder above this one, whose objects it sees. For a
    /// top device group that is the shared folder, also when the tenant
    /// has a folder between the two that the conversion does not hold.
    parent: Option<String>,
    /// The tenant folder this one is defined below, when the snapshot
    /// defines it at all.
    below: Option<String>,
    description: Option<String>,
}

/// The collections a converted snapshot holds, in rank order: every target
/// of `MAPPINGS` and `variables`.
fn held_collections() -> Vec<&'static Collection> {
    let mut names: BTreeSet<&str> = MAPPINGS.iter().map(|m| m.collection).collect();
    names.insert("variables");
    client::all_collections()
        .filter(|c| names.contains(c.name))
        .collect()
}

/// True when `name` is usable as an SCM container name: the pattern
/// `^[a-zA-Z\d\-_\. ]+$` and at most 64 characters (the objects spec).
pub fn is_folder_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= MAX_FOLDER_NAME
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '))
}

/// Converts the parsed config.
pub fn convert(root: &Element, opts: &Options) -> Result<Converted> {
    if root.name != "config" {
        bail!("the root element is not `config`, so this is no PAN-OS config");
    }
    if root.at(&["devices", "entry", "device-group"]).is_none() && root.child("shared").is_none() {
        bail!("the config has neither `shared` nor device groups, so this is no Panorama config");
    }
    let mut report = Report::default();
    let (mut containers, omitted, parents_defined) = containers(root, opts, &mut report)?;
    let held = held_collections();
    let mut files: Vec<(String, &'static str, Vec<Value>)> = Vec::new();
    let variables = variables(root, &containers, &mut report);
    let TemplateItems {
        items: templates,
        folders: added,
    } = template_items(root, &containers, variables, &mut report);
    // A folder for the own firewalls of a device group goes right after the
    // group, so parents still come first.
    for (group, name) in added.into_iter().rev() {
        let parent = containers[group].folder.clone();
        let from = format!(
            "the template config Panorama pushed to the firewalls assigned directly to {}",
            containers[group].from
        );
        let folder = Container {
            element: None,
            description: Some(format!(
                "scmuggler convert: {from}, which the folders below cannot see"
            )),
            from,
            folder: name,
            below: Some(parent.clone()),
            parent: Some(parent),
        };
        if let Some(role) = report.roles.get(&containers[group].folder).copied() {
            report.roles.insert(folder.folder.clone(), role);
        }
        containers.insert(group + 1, folder);
    }
    if let Some(parent) = &opts.shared_parent {
        if containers.iter().any(|c| c.folder == *parent) {
            bail!(
                "--shared-parent `{}` is a folder this conversion defines below the shared \
                 folder, so the folders would form a loop",
                printable(parent)
            );
        }
    }
    // The folders for a group's own firewalls are known only now.
    if let Some(parent) = &opts.device_group_parent {
        let defined = containers
            .iter()
            .skip(1)
            .any(|c| c.folder.eq_ignore_ascii_case(parent));
        if defined {
            bail!(
                "--device-group-parent `{}` is a folder this conversion defines below a device \
                 group, so the folders would form a loop",
                printable(parent)
            );
        }
    }
    refuse_converted_in_paths(&containers, opts)?;
    let dirs = folders::dir_names(containers.iter().map(|c| c.folder.as_str()))?;
    // Each folder's own items, by collection.
    let mut own: Vec<BTreeMap<&'static str, Vec<Value>>> = Vec::new();
    // How many items of each collection a container's own Panorama element
    // gave, which come before the template items in `own`.
    let mut walked: Vec<BTreeMap<&'static str, usize>> = Vec::new();
    for container in &containers {
        let mut walker = Walker::new(&container.folder, &container.from);
        if let Some(element) = container.element {
            walker.walk(element, &[], None, false, &mut report);
        }
        let mut items = walker.finish();
        walked.push(items.iter().map(|(c, list)| (*c, list.len())).collect());
        for (collection, list) in templates.get(&container.folder).into_iter().flatten() {
            let mine = items.entry(collection).or_default();
            let taken: HashSet<String> = mine.iter().map(item_key).collect();
            for item in list {
                if taken.contains(&item_key(item)) {
                    report.not_converted.push(format!(
                        "{collection} `{}` of folder `{}`: the device group and its template both \
                         define it; the device group's is kept",
                        printable(shown_key(&item_key(item))),
                        printable(&container.folder)
                    ));
                    continue;
                }
                mine.push(item.clone());
            }
        }
        own.push(items);
    }
    let still_named = exclude_objects(
        &containers,
        &mut own,
        &mut walked,
        &opts.exclude,
        &mut report,
    )?;
    keep_needed(&containers, &mut own, &walked, &mut report);
    note_unused(&containers, &own, &mut report);
    place_dependents(&containers, &mut own, &mut report);
    warn_still_named(&containers, &own, still_named, &mut report);
    rename_interfaces(&containers, &mut own, &mut report);
    link_profiles(&containers, &mut own, &mut report);
    substitute_predefined_profiles(&containers, &mut own, &mut report);
    drop_default_actions(&mut own);
    carry_keys(&mut own, &mut report);
    normalize_sinkholes(&mut own, &mut report);
    let lines: Vec<Vec<usize>> = lineages(&containers);
    let mut lowers: Vec<Vec<usize>> = vec![Vec::new(); containers.len()];
    for (d, line) in lines.iter().enumerate() {
        for &a in line.iter().filter(|&&a| a != d) {
            lowers[a].push(d);
        }
    }
    for (at, container) in containers.iter().enumerate() {
        let defined = names_in(&own, &lines[at]);
        let below = names_in(&own, &lowers[at]);
        for c in &held {
            let found = own[at].get(c.name).map(Vec::as_slice).unwrap_or_default();
            report
                .counts
                .insert((container.folder.clone(), c.name), found.len());
            let below = (container.folder.as_str(), &below);
            note_template_names(c.name, found, &defined, below, &mut report);
        }
    }
    note_left_out_names(&containers, &own, &omitted, &lines, &mut report);
    // As in a tenant's listing, a folder's file also holds the copies of
    // what the folders above it define, the folder nearest the root first
    // and before the folder's own rules. A post rulebase gets no copies,
    // because the order of a post listing with inherited rules was never
    // seen.
    for (at, dir) in dirs.iter().enumerate() {
        let line = &lines[at];
        for c in &held {
            let inherits = c.rulebase() != Some(client::Rulebase::Post);
            let mut raw: Vec<Value> = Vec::new();
            for &i in line.iter().filter(|&&i| inherits || i == at) {
                raw.extend(own[i].get(c.name).into_iter().flatten().cloned());
            }
            // What `convert` read stays at the secret paths; a `-AQ==` text
            // of the Panorama config never does.
            let mut items = snapshot::canonicalize_keeping(raw, c, true);
            for item in &mut items {
                snapshot::converted_only(item, c.secret.paths);
            }
            files.push((dir.clone(), c.name, items));
        }
    }
    // A collection that an export reads only on request (the application
    // and threat catalogs, pages of predefined entries per folder) is held
    // only when the conversion has an object of it: an import reads every
    // collection the manifest lists for every folder, which took over an
    // hour for a snapshot that named `applications` and held none (seen
    // live on 2026-12-15).
    let held: Vec<&'static Collection> = held
        .into_iter()
        .filter(|c| {
            !client::ON_REQUEST_PATHS.iter().any(|o| o.name == c.name)
                || files
                    .iter()
                    .any(|(_, name, items)| *name == c.name && !items.is_empty())
        })
        .collect();
    files.retain(|(_, name, _)| held.iter().any(|c| c.name == *name));
    note_placement(&containers, &own, opts, &mut report);
    let definitions = folder_definitions(&containers, &parents_defined);
    let setup = scope::SETUP
        .collection(scope::SETUP_FOLDERS)
        .expect("the setup API has folders");
    files.push((
        snapshot::tenant_dir(scope::SETUP.name),
        setup.name,
        setup.canonicalize(definitions),
    ));
    report.folders = containers
        .iter()
        .map(|c| (c.folder.clone(), c.from.clone()))
        .collect();
    let names = |ordered: bool| -> Vec<String> {
        let held = held.iter().filter(|c| c.is_ordered() || !ordered);
        held.map(|c| c.name.to_string()).collect()
    };
    let manifest = Manifest {
        tsg_id: TSG_ID.to_string(),
        exported_at: crate::export::now_rfc3339(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        folders: containers
            .iter()
            .zip(&dirs)
            .map(|(c, dir)| FolderEntry {
                name: c.folder.clone(),
                dir: dir.clone(),
                listed_as: None,
                unavailable: Vec::new(),
            })
            .collect(),
        skipped_folders: Vec::new(),
        filter: containers.iter().map(|c| c.folder.clone()).collect(),
        ordered_collections: names(true),
        collections: names(false),
        before_discovery: false,
        snippets: None,
        tenant: Some(vec![TenantEntry {
            api: scope::SETUP.name.to_string(),
            collections: vec![setup.name.to_string()],
            unavailable: Vec::new(),
        }]),
        converted_from: Some(SOURCE.to_string()),
        snippet_filter: Vec::new(),
        without_predefined: None,
        secrets_kept: false,
        tenant_secrets: false,
        files: None,
    };
    not_converted_outside(root, &mut report);
    Ok(Converted {
        manifest,
        files,
        report,
    })
}

/// The key items of one collection merge by: the name, or the threat id,
/// or "" for a settings object.
fn item_key(v: &Value) -> String {
    ["name", "threat_id"]
        .iter()
        .find_map(|k| v[*k].as_str())
        .unwrap_or_default()
        .to_string()
}

/// How report lines name an item: its key, or `settings` for a settings
/// object.
fn shown_key(key: &str) -> &str {
    match key {
        "" => client::SINGLE_NAME,
        k => k,
    }
}

/// An item without its `folder`, for comparing the copies two folders hold.
fn without_folder(v: &Value) -> Value {
    let mut v = v.clone();
    if let Value::Object(m) = &mut v {
        m.remove("folder");
    }
    v
}

/// The content of an item without its `folder`, as text that compares and
/// hashes cheaply.
fn content_of(v: &Value) -> String {
    json::to_string(&without_folder(v))
}

/// The variables of each folder: those of the template stacks (and
/// templates) its device group references, the stack's own first, then
/// those of its templates in stack order, the first definition of a name
/// winning as in Panorama. A name that two references of one device group
/// define differently is reported and left out, and so is every variable
/// of a stack or template no converted device group references, or of a
/// type SCM does not have.
fn variables(
    root: &Element,
    containers: &[Container],
    report: &mut Report,
) -> BTreeMap<String, Vec<Value>> {
    let stacks = root.entries(&["devices", "entry", "template-stack"]);
    let templates = root.entries(&["devices", "entry", "template"]);
    let named = |list: &[&'_ Element], name: &str| -> Option<usize> {
        list.iter().position(|e| e.attr("name") == Some(name))
    };
    // Each variable is (name, type, value, description).
    let vars_of = |e: &Element| -> Vec<(String, String, String, Option<String>)> {
        e.entries(&["variable"])
            .into_iter()
            .filter_map(|v| {
                let ty = v.child("type")?.children.first()?;
                let description = v.child("description").map(|d| d.text.clone());
                Some((
                    v.attr("name")?.to_string(),
                    ty.name.clone(),
                    ty.text.clone(),
                    description,
                ))
            })
            .collect()
    };
    let mut used_stacks: BTreeSet<usize> = BTreeSet::new();
    let mut used_templates: BTreeSet<usize> = BTreeSet::new();
    let mut out: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for c in containers {
        let Some(element) = c.element.filter(|_| c.parent.is_some()) else {
            continue;
        };
        let refs = element.child("reference-templates").map(Element::members);
        let mut found: BTreeMap<String, (String, String, Option<String>)> = BTreeMap::new();
        let mut conflicts: BTreeSet<String> = BTreeSet::new();
        for reference in refs.unwrap_or_default() {
            let mut chain: Vec<(String, String, String, Option<String>)> = Vec::new();
            let mut defined: BTreeSet<String> = BTreeSet::new();
            let mut add = |vars: Vec<(String, String, String, Option<String>)>| {
                for v in vars {
                    if defined.insert(v.0.clone()) {
                        chain.push(v);
                    }
                }
            };
            if let Some(i) = named(&stacks, reference) {
                used_stacks.insert(i);
                add(vars_of(stacks[i]));
                for t in stacks[i]
                    .child("templates")
                    .map(Element::members)
                    .unwrap_or_default()
                {
                    if let Some(j) = named(&templates, t) {
                        used_templates.insert(j);
                        add(vars_of(templates[j]));
                    }
                }
            } else if let Some(j) = named(&templates, reference) {
                used_templates.insert(j);
                add(vars_of(templates[j]));
            }
            for (name, ty, value, description) in chain {
                match found.get(&name) {
                    Some(prev) if (prev.0 != ty || prev.1 != value) => {
                        conflicts.insert(name);
                    }
                    Some(_) => {}
                    None => {
                        found.insert(name, (ty, value, description));
                    }
                }
            }
        }
        // A folder holds one value per variable. The first stack's value
        // stays (the first reference wins every object), because leaving
        // the variable out makes every object that names it a write the
        // API refuses (seen live on 2026-12-15 for a logical router whose
        // next hop named such a variable).
        for name in &conflicts {
            report.not_converted.push(format!(
                "variable `{}` of folder `{}`: the template stacks of {} give it different \
                 values; the folder gets the value of the first stack, and the firewalls of \
                 the other stacks need their own value for it in SCM",
                printable(name),
                printable(&c.folder),
                printable(&c.from)
            ));
        }
        if !conflicts.is_empty() {
            report.warnings.push(format!(
                "{} variable(s) of folder `{}` have different values in the template stacks \
                 of {}; the folder holds the value of the first stack, so set the value per \
                 firewall in SCM for the others (--verbose lists them)",
                conflicts.len(),
                printable(&c.folder),
                printable(&c.from)
            ));
        }
        let mut items = Vec::new();
        for (name, (ty, value, description)) in found {
            if !VARIABLE_TYPES.contains(&ty.as_str()) {
                report.not_converted.push(format!(
                    "variable `{}` of folder `{}`: its type `{}` is no SCM variable type",
                    printable(&name),
                    printable(&c.folder),
                    printable(&ty)
                ));
                continue;
            }
            let mut m = json::Map::new();
            m.insert("name".into(), name.as_str().into());
            m.insert("type".into(), ty.as_str().into());
            m.insert("value".into(), value.as_str().into());
            if let Some(d) = description {
                m.insert("description".into(), d.as_str().into());
            }
            m.insert("folder".into(), c.folder.as_str().into());
            items.push(Value::Object(m));
        }
        if !items.is_empty() {
            out.insert(c.folder.clone(), items);
        }
    }
    for (i, s) in stacks.iter().enumerate() {
        let n = vars_of(s).len();
        let left = |e: &Element| {
            report
                .left_templates
                .contains(e.attr("name").unwrap_or_default())
        };
        if n > 0 && !used_stacks.contains(&i) && !left(s) {
            report.not_converted.push(format!(
                "template stack `{}`: {n} variable(s), because no device group references it",
                printable(s.attr("name").unwrap_or_default())
            ));
        }
        // A firewall's own values: the line counts them and names the
        // variables, never the firewalls, whose names are serial numbers.
        let own: Vec<&str> = s
            .entries(&["devices"])
            .into_iter()
            .flat_map(|d| d.entries(&["variable"]))
            .filter_map(|v| v.attr("name"))
            .collect();
        if !own.is_empty() && !left(s) {
            let names: BTreeSet<&str> = own.iter().copied().collect();
            let shown: Vec<String> = names
                .iter()
                .take(5)
                .map(|n| format!("`{}`", printable(n)))
                .collect();
            let more = match names.len() > 5 {
                true => format!(" and {} more", names.len() - 5),
                false => String::new(),
            };
            report.not_converted.push(format!(
                "template stack `{}`: {} per-firewall variable value(s) of {}{more}, because \
                 SCM has no folder for one firewall; each folder holds the stack's value, so set \
                 the firewall's own value in SCM",
                printable(s.attr("name").unwrap_or_default()),
                own.len(),
                shown.join(", ")
            ));
        }
    }
    for (j, t) in templates.iter().enumerate() {
        let n = vars_of(t).len();
        let left = report
            .left_templates
            .contains(t.attr("name").unwrap_or_default());
        if n > 0 && !used_templates.contains(&j) && !left {
            report.not_converted.push(format!(
                "template `{}`: {n} variable(s), because no device group references a stack \
                 that holds it",
                printable(t.attr("name").unwrap_or_default())
            ));
        }
    }
    out
}

/// The number of `entry` elements below `e`.
fn entries_below(e: &Element) -> usize {
    fn count(e: &Element) -> usize {
        usize::from(e.name == "entry") + e.children.iter().map(count).sum::<usize>()
    }
    e.children.iter().map(count).sum()
}

/// What an element holds, for a report line.
fn held(e: &Element) -> String {
    match entries_below(e) {
        0 => "settings".to_string(),
        n => format!("{n} entries"),
    }
}

/// The children of a Panorama's `devices/entry` that are read or reported
/// elsewhere, and the ones that are known and not converted.
const DEVICE_PARTS: &[(&str, Option<&str>)] = &[
    ("device-group", None),
    ("template", None),
    ("template-stack", None),
    ("deviceconfig", Some("Panorama's device settings")),
    ("log-collector", Some("log collectors")),
    ("log-collector-group", Some("log collector groups")),
    ("plugins", Some("Panorama plugins")),
];

/// The children of `config` that are read or reported elsewhere, and the
/// ones that are known and not converted.
const ROOT_PARTS: &[(&str, Option<&str>)] = &[
    ("shared", None),
    ("devices", None),
    ("readonly", None),
    (
        "mgt-config",
        Some("Panorama administrators and their password hashes"),
    ),
    ("panorama", Some("Panorama's own settings")),
];

/// One line for each part of the config outside `shared`, the device
/// groups, and the templates that holds something: every other child of
/// `devices/entry` and of the root. Names go through `printable`.
fn not_converted_outside(root: &Element, report: &mut Report) {
    let device = root.at(&["devices", "entry"]);
    let parts = [
        (device, "devices/entry/", DEVICE_PARTS),
        (Some(root), "", ROOT_PARTS),
    ];
    for (element, prefix, known) in parts {
        let Some(element) = element else { continue };
        for child in &element.children {
            if child.children.is_empty() && child.text.trim().is_empty() {
                continue;
            }
            let path = format!("{prefix}{}", printable(&child.name));
            match known.iter().find(|(n, _)| *n == child.name) {
                Some((_, None)) => {}
                Some((_, Some(what))) => report.not_converted.push(format!("{path} ({what})")),
                None => report.not_converted.push(format!(
                    "{path} ({}); scmuggler has no conversion for it",
                    held(child)
                )),
            }
        }
    }
}

/// The `convert` command.
pub fn run(from: &str, out: &str, opts: &Options, verbose: bool) -> Result<()> {
    let bytes = read_capped(Path::new(from), MAX_FILE_BYTES)?;
    let root = xml::parse_bytes(&bytes).with_context(|| format!("parse {}", printable(from)))?;
    let converted = convert(&root, opts)?;
    crate::export::write_built(Path::new(out), &converted.manifest, &converted.files)?;
    let version = root.attr("detail-version").or(root.attr("version"));
    eprintln!(
        "converted {} (PAN-OS {}) into {}",
        printable(from),
        printable(version.unwrap_or("unknown")),
        printable(out)
    );
    eprint!("{}", converted.report.render(verbose));
    Ok(())
}

/// Reads a file of at most `cap` bytes; a larger one is refused without
/// being read to the end.
fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let shown = || printable(&path.to_string_lossy());
    let file = std::fs::File::open(path).with_context(|| format!("read {}", shown()))?;
    let mut bytes = Vec::new();
    file.take(cap + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {}", shown()))?;
    if bytes.len() as u64 > cap {
        bail!(
            "{} is larger than {cap} bytes, which convert does not read",
            shown()
        );
    }
    Ok(bytes)
}

/// Parses `FROM=TO` values of `--map-device-group`.
pub fn parse_maps(values: &[String]) -> Result<Vec<(String, String)>> {
    let mut out: Vec<(String, String)> = Vec::new();
    for v in values {
        let Some((from, to)) = v
            .split_once('=')
            .filter(|(f, t)| !f.is_empty() && !t.is_empty())
        else {
            bail!(
                "--map-device-group takes FROM=TO with two names, not `{}`",
                printable(v)
            );
        };
        if out.iter().any(|(f, _)| f == from) {
            bail!("--map-device-group names `{}` twice", printable(from));
        }
        out.push((from.to_string(), to.to_string()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod review25;

#[cfg(test)]
/// Objects that cannot exist without another object of the conversion are
/// placed with it ("Live apply of the AWS lab config" under "Item 29
/// facts").
mod dependents29;

/// `--device-group` and `--device-group-only` (roadmap item 29).
#[cfg(test)]
mod selection29;

#[cfg(test)]
mod scale25;

/// Tests of the security review of 2026-12-15 (area 4, the converter).
/// Each fails as long as the finding it names stands.
#[cfg(test)]
mod sec_review_1215;

#[cfg(test)]
/// Tests of the test review of 2026-12-15 (mutation testing of the
/// interface names, the placement of dependents, the sinkholes, and the
/// predefined profiles). The steps are called with hand-made folders where
/// a Panorama config cannot give the case.
mod mutation_review29;

/// Item 33: a converted object that the tenant already lists in its folder,
/// defined in a folder above (or a snippet), is not created again.
#[cfg(test)]
mod inherited33;

/// Item 33: `--shared-needed` keeps of `shared` and the device groups above
/// a selected one only the objects that something kept names.
#[cfg(test)]
mod needed33;

/// Item 33: a folder path in `--map-device-group`, and `--create-parents`.
#[cfg(test)]
mod paths33;

/// sec33: security review of the folder paths of item 33.
#[cfg(test)]
mod sec33_paths;

/// Review of item 33 (bugs): `--shared-needed` closure and folder paths.
#[cfg(test)]
mod rev33_bugs;

/// Review of item 33 (bugs): objects a folder above provides.
#[cfg(test)]
mod rev33_provided;

/// Bug review of the older parts of the conversion (2026-12-17). Each test
/// fails on the code it was written against.
#[cfg(test)]
mod audit_bugs;
/// Security audit of the Panorama conversion (2026-12-17). Each test fails
/// as long as the finding it names stands. Invented XML only.
#[cfg(test)]
mod audit_panorama_sec;

/// The fixes of the audit of 2026-12-17 where the review tests do not
/// reach: what a rule may hold and still be converted, the query of a list
/// URL, and the other router choices.
#[cfg(test)]
mod audit_fixes;

/// Review of the audit fix pass (2026-12-17). Each test fails while the
/// regression it names is in the code.
#[cfg(test)]
mod fix34_panorama;
/// Security review of the fix pass of 2026-12-17 (fix34-sec). Each test
/// fails as long as the finding it names stands.
#[cfg(test)]
mod fix34sec;

#[cfg(test)]
mod fix34_rules;

/// Tests of the third fix pass of item 34 beyond the review tests.
#[cfg(test)]
mod fix34c_rules;

/// Bug review of the second fix pass of item 34 (fix34b-bug). Each test
/// fails as long as the finding it names stands.
#[cfg(test)]
mod fix34b;

/// Security review of the second fix pass of item 34 (fix34b-sec). Each
/// test fails as long as the finding it names stands.
#[cfg(test)]
mod fix34bsec;

#[cfg(test)]
mod fix34c_bug;

/// Security review of the third fix pass of item 34 (fix34c-sec). Each
/// test fails as long as the finding it names stands.
#[cfg(test)]
mod fix34csec;

/// Bug review of the fourth fix pass of item 34 (fix34d-bug).
#[cfg(test)]
mod fix34d_bug;

/// Security review of the fourth fix pass of item 34 (fix34d-sec).
#[cfg(test)]
mod fix34dsec;

#[cfg(test)]
mod rev36_bugs;

#[cfg(test)]
mod rev36_sec;

#[cfg(test)]
mod rev36_mut;

/// Item 58: secrets and private keys that a Panorama config holds under
/// the default master key are read and carried into the snapshot.
#[cfg(test)]
mod secrets58;

/// Bug review of item 58.
#[cfg(test)]
mod rev58_bugs;

/// Mutation review of item 58: what counts as read and as unread, a key
/// that is written out, an empty secret, the passphrase of a carried key,
/// and a cipher text in a field that is no secret.
#[cfg(test)]
mod rev58_mut;

/// End-of-round bug review, part B (items 52 to 61).
#[cfg(test)]
mod final_bugs;
