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
mod dependents29 {
    use super::*;
    use crate::json::json;

    fn opts() -> Options {
        Options {
            shared_folder: "ngfw-shared".to_string(),
            ..Options::default()
        }
    }

    fn tmpl(name: &str, devices: &str) -> String {
        format!(
            "<entry name='{name}'><config><devices><entry name='localhost.localdomain'>\
             {devices}</entry></devices></config></entry>"
        )
    }

    fn config(groups: &str, templates: &str, parents: &str) -> Element {
        xml::parse(&format!(
            "<config><shared/><devices><entry name='localhost.localdomain'>\
             <device-group>{groups}</device-group><template>{templates}</template>\
             </entry></devices><readonly><devices>\
             <entry name='localhost.localdomain'><device-group>{parents}</device-group>\
             </entry></devices></readonly></config>"
        ))
        .unwrap()
    }

    fn group(name: &str, template: &str) -> String {
        format!(
            "<entry name='{name}'><reference-templates><member>{template}</member>\
             </reference-templates></entry>"
        )
    }

    fn items<'c>(c: &'c Converted, dir: &str, collection: &str) -> &'c [Value] {
        &c.files
            .iter()
            .find(|(d, n, _)| d == dir && *n == collection)
            .unwrap_or_else(|| panic!("no file {dir}/{collection}"))
            .2
    }

    /// The names of the items of `collection` that `dir` itself defines.
    fn own(c: &Converted, dir: &str, collection: &str) -> Vec<String> {
        items(c, dir, collection)
            .iter()
            .filter(|v| v["folder"] == json!(dir))
            .map(|v| v["name"].as_str().unwrap_or_default().to_string())
            .collect()
    }

    /// A template whose ethernet interface has `comment`, with a layer 3
    /// subinterface, a zone that lists it, a router that holds it, and
    /// whatever `more` adds to the network.
    fn network(kind: &str, port: &str, comment: &str, more: &str) -> String {
        let unit = format!("{port}.102");
        format!(
            "<network><interface><{kind}><entry name='{port}'><comment>{comment}</comment>\
             <layer3><units><entry name='{unit}'><tag>102</tag></entry></units></layer3>\
             </entry></{kind}></interface><virtual-router><entry name='vr'><interface>\
             <member>{unit}</member></interface></entry>{more}</virtual-router></network>\
             <vsys><entry name='vsys1'><zone><entry name='inside'><network><layer3>\
             <member>{unit}</member></layer3></network></entry></zone></entry></vsys>"
        )
    }

    /// The shape of the AWS lab config: a parent group and two child
    /// groups, each with its own template. The ethernet interface differs
    /// between the templates, and the subinterface, the zone, and the
    /// router do not.
    fn aws_shaped(kind: &str, port: &str, more: &str) -> Converted {
        let templates: String = [("T-P", "parent"), ("T-A", "a"), ("T-B", "b")]
            .iter()
            .map(|(t, comment)| tmpl(t, &network(kind, port, comment, more)))
            .collect();
        let root = config(
            &format!(
                "{}{}{}",
                group("DG-P", "T-P"),
                group("DG-A", "T-A"),
                group("DG-B", "T-B")
            ),
            &templates,
            "<entry name='DG-P'/><entry name='DG-A'><parent-dg>DG-P</parent-dg></entry>\
             <entry name='DG-B'><parent-dg>DG-P</parent-dg></entry>",
        );
        convert(&root, &opts()).unwrap()
    }

    const BELOW: [&str; 3] = ["DG-P-firewalls", "DG-A", "DG-B"];

    /// Seen live: a layer 3 subinterface is refused in a folder that does
    /// not list its parent interface, and its name and `parent_interface`
    /// must use the parent's variable name.
    #[test]
    fn a_subinterface_goes_to_the_folders_that_define_its_parent() {
        let c = aws_shaped("ethernet", "ethernet1/1", "");
        assert!(own(&c, "DG-P", "layer3-subinterfaces").is_empty());
        assert!(own(&c, "DG-P", "ethernet-interfaces").is_empty());
        for dir in BELOW {
            assert_eq!(
                own(&c, dir, "ethernet-interfaces"),
                ["$ethernet1_1"],
                "{dir}"
            );
            assert_eq!(
                own(&c, dir, "layer3-subinterfaces"),
                ["$ethernet1_1.102"],
                "{dir}"
            );
            let sub = &items(&c, dir, "layer3-subinterfaces")[0];
            assert_eq!(sub["parent_interface"], json!("$ethernet1_1"), "{dir}");
            assert_eq!(sub["tag"], json!(102), "{dir}");
            assert!(sub.get("default_value").is_none(), "{dir}: {sub:?}");
        }
    }

    /// What names the moved subinterface moves with it, under the name the
    /// subinterface has in the new folder.
    #[test]
    fn a_zone_and_a_router_follow_the_interface_they_name() {
        let c = aws_shaped("ethernet", "ethernet1/1", "");
        assert!(own(&c, "DG-P", "zones").is_empty());
        assert!(own(&c, "DG-P", "virtual-routers").is_empty());
        for dir in BELOW {
            assert_eq!(own(&c, dir, "zones"), ["inside"], "{dir}");
            assert_eq!(own(&c, dir, "virtual-routers"), ["vr"], "{dir}");
            let zone = &items(&c, dir, "zones")[0];
            assert_eq!(zone["network"]["layer3"], json!(["$ethernet1_1.102"]));
            let router = &items(&c, dir, "virtual-routers")[0];
            assert_eq!(router["interface"], json!(["$ethernet1_1.102"]));
        }
        // Every folder's counts are the items it holds, and a line says
        // where the objects went.
        for ((folder, collection), count) in &c.report.counts {
            let dir = folder.as_str();
            let held = c.files.iter().find(|(d, n, _)| d == dir && n == collection);
            let mine = held.map_or(0, |(_, _, list)| {
                list.iter().filter(|v| v["folder"] == json!(dir)).count()
            });
            assert_eq!(*count, mine, "{folder}/{collection}");
        }
        let lines: Vec<&String> = c
            .report
            .placed
            .iter()
            .filter(|l| l.contains("only folders below it define"))
            .collect();
        assert_eq!(
            lines,
            [
                "3 object(s) of folder `DG-P` name an interface or another object that only \
              folders below it define (layer3-subinterfaces `ethernet1/1.102`, virtual-routers \
              `vr`, zones `inside`); each goes to the folders below that define what it names \
              (`DG-P-firewalls`, `DG-A`, `DG-B`)"
            ]
        );
    }

    /// A router that names a moved router through a next hop moves too.
    #[test]
    fn a_router_follows_the_router_its_static_route_names() {
        let hub = "<entry name='hub'><routing-table><ip><static-route><entry name='r'>\
                   <destination>10.0.0.0/8</destination><nexthop><next-vr>vr</next-vr>\
                   </nexthop></entry></static-route></ip></routing-table></entry>";
        let c = aws_shaped("ethernet", "ethernet1/1", hub);
        assert!(own(&c, "DG-P", "virtual-routers").is_empty());
        for dir in BELOW {
            assert_eq!(own(&c, dir, "virtual-routers"), ["hub", "vr"], "{dir}");
        }
    }

    /// The same holds below an aggregate interface (spec only).
    #[test]
    fn a_subinterface_of_an_aggregate_interface_follows_it() {
        let c = aws_shaped("aggregate-ethernet", "ae1", "");
        assert!(own(&c, "DG-P", "layer3-subinterfaces").is_empty());
        for dir in BELOW {
            assert_eq!(own(&c, dir, "aggregate-interfaces"), ["$ae1"], "{dir}");
            let sub = &items(&c, dir, "layer3-subinterfaces")[0];
            assert_eq!(sub["name"], json!("$ae1.102"), "{dir}");
            assert_eq!(sub["parent_interface"], json!("$ae1"), "{dir}");
        }
    }

    /// A layer 2 subinterface is named and placed the same way (spec
    /// only; its tag is `vlan_tag`).
    #[test]
    fn a_layer_2_subinterface_follows_its_parent() {
        let net = |comment: &str| {
            format!(
                "<network><interface><ethernet><entry name='ethernet1/3'>\
                 <comment>{comment}</comment><layer2><units><entry name='ethernet1/3.7'>\
                 <tag>7</tag></entry></units></layer2></entry></ethernet></interface></network>"
            )
        };
        let root = config(
            &format!("{}{}", group("DG-P", "T-P"), group("DG-A", "T-A")),
            &format!("{}{}", tmpl("T-P", &net("p")), tmpl("T-A", &net("a"))),
            "<entry name='DG-P'/><entry name='DG-A'><parent-dg>DG-P</parent-dg></entry>",
        );
        let c = convert(&root, &opts()).unwrap();
        assert!(own(&c, "DG-P", "layer2-subinterfaces").is_empty());
        for dir in ["DG-P-firewalls", "DG-A"] {
            let sub = &items(&c, dir, "layer2-subinterfaces")[0];
            assert_eq!(sub["name"], json!("$ethernet1_3.7"), "{dir}");
            assert_eq!(sub["parent_interface"], json!("$ethernet1_3"), "{dir}");
            assert_eq!(sub["vlan_tag"], json!("7"), "{dir}");
        }
    }

    /// PAN-OS lets the number behind the dot of a subinterface differ from
    /// its tag. The lab tenant took a layer 3 subinterface only under the
    /// name `<variable name of the parent>.<tag>`, so the name is built
    /// from the tag; this case itself was sent to no tenant.
    #[test]
    fn a_subinterface_is_named_by_its_tag_and_not_by_its_panos_suffix() {
        let net = "<network><interface><ethernet><entry name='ethernet1/1'><layer3><units>\
                   <entry name='ethernet1/1.5'><tag>102</tag></entry>\
                   <entry name='ethernet1/1.7'/></units></layer3></entry></ethernet></interface>\
                   </network><vsys><entry name='vsys1'><zone><entry name='z'><network><layer3>\
                   <member>ethernet1/1.5</member></layer3></network></entry></zone></entry></vsys>";
        let root = config(&group("DG", "T"), &tmpl("T", net), "<entry name='DG'/>");
        let c = convert(&root, &opts()).unwrap();
        assert_eq!(
            own(&c, "DG", "layer3-subinterfaces"),
            ["$ethernet1_1.102", "$ethernet1_1.7"]
        );
        let sub = &items(&c, "DG", "layer3-subinterfaces")[0];
        assert_eq!(sub["tag"], json!(102));
        assert_eq!(sub["parent_interface"], json!("$ethernet1_1"));
        // What names the subinterface follows the new name.
        let zone = &items(&c, "DG", "zones")[0];
        assert_eq!(zone["network"]["layer3"], json!(["$ethernet1_1.102"]));
    }

    /// Where every folder gets the same ethernet interface nothing moves.
    #[test]
    fn a_subinterface_whose_parent_is_in_its_folder_stays() {
        let root = config(
            &format!("{}{}", group("DG-P", "T"), group("DG-A", "T")),
            &tmpl("T", &network("ethernet", "ethernet1/1", "same", "")),
            "<entry name='DG-P'/><entry name='DG-A'><parent-dg>DG-P</parent-dg></entry>",
        );
        let c = convert(&root, &opts()).unwrap();
        assert_eq!(
            own(&c, "DG-P", "layer3-subinterfaces"),
            ["$ethernet1_1.102"]
        );
        assert_eq!(own(&c, "DG-P", "zones"), ["inside"]);
        assert!(own(&c, "DG-A", "layer3-subinterfaces").is_empty());
        assert!(c.report.placed.is_empty(), "{:?}", c.report.placed);
    }

    /// A subinterface whose parent no folder defines cannot be created
    /// anywhere, so it is not converted and a line names it and the parent.
    #[test]
    fn a_subinterface_without_a_parent_in_the_conversion_is_not_converted() {
        // The units of a parent whose own entry holds nothing but them
        // still give the parent; a layer 3 unit under a hand-written
        // item list without it does not exist in XML, so the parent is
        // taken away by a device group that defines an interface of that
        // name: the test builds the items directly.
        let containers = [Container {
            element: None,
            description: None,
            from: "device group `DG`".to_string(),
            folder: "DG".to_string(),
            below: None,
            parent: None,
        }];
        let mut items: BTreeMap<&'static str, Vec<Value>> = BTreeMap::new();
        items.insert(
            "layer3-subinterfaces",
            vec![json!({"name": "ethernet1/9.5", "folder": "DG",
                        "parent_interface": "ethernet1/9", "tag": 5})],
        );
        items.insert(
            "zones",
            vec![json!({"name": "z", "folder": "DG",
                        "network": {"layer3": ["ethernet1/9.5"]}})],
        );
        let mut own = vec![items];
        let mut report = Report::default();
        place_dependents(&containers, &mut own, &mut report);
        assert!(own[0]["layer3-subinterfaces"].is_empty());
        // The zone names an interface no folder defines; it stays, as a
        // zone that names an interface outside the conversion does.
        assert_eq!(own[0]["zones"].len(), 1);
        assert_eq!(
            report.not_converted,
            [
                "layer3-subinterfaces `ethernet1/9.5` of folder `DG`: its `parent_interface` \
              `ethernet1/9` is an interface that neither this folder, a folder above it, nor a \
              folder below it defines, and the API takes a subinterface only where its parent \
              interface is"
            ]
        );
    }

    /// Review: a variable is what template stacks most often differ in.
    /// The placement rule moves the parent group's value to its
    /// `-firewalls` folder, while the interface that names the variable is
    /// the same in every stack and stays in the parent group's folder,
    /// where no folder in its line defines the variable (seen live: a
    /// write that names a variable the folder does not list is refused).
    #[test]
    fn review_an_object_follows_the_variable_it_names() {
        let t = "<entry name='T'><config><devices><entry name='localhost.localdomain'>\
                 <network><interface><ethernet><entry name='ethernet1/1'><layer3><ip>\
                 <entry name='$ip'/></ip></layer3></entry></ethernet></interface></network>\
                 </entry></devices></config></entry>";
        let stack = |name: &str, value: &str| {
            format!(
                "<entry name='{name}'><templates><member>T</member></templates><variable>\
                 <entry name='$ip'><type><ip-netmask>{value}</ip-netmask></type></entry>\
                 </variable></entry>"
            )
        };
        let doc = format!(
            "<config><shared/><devices><entry name='localhost.localdomain'>\
             <device-group>{}{}</device-group><template>{t}</template>\
             <template-stack>{}{}</template-stack></entry></devices><readonly><devices>\
             <entry name='localhost.localdomain'><device-group><entry name='DG-P'/>\
             <entry name='DG-A'><parent-dg>DG-P</parent-dg></entry></device-group></entry>\
             </devices></readonly></config>",
            group("DG-P", "S-P"),
            group("DG-A", "S-A"),
            stack("S-P", "10.0.0.1/24"),
            stack("S-A", "10.0.1.1/24"),
        );
        let c = convert(&xml::parse(&doc).unwrap(), &opts()).unwrap();
        // Every folder that defines the interface lists the variable its
        // address names (a folder's file holds what the folders above
        // define), or a line says that it does not.
        let mut defining = 0;
        for (dir, name, list) in &c.files {
            if *name != "ethernet-interfaces" {
                continue;
            }
            for interface in list.iter().filter(|v| v["folder"] == json!(dir.as_str())) {
                defining += 1;
                assert_eq!(interface["layer3"]["ip"][0]["name"], json!("$ip"));
                let listed = items(&c, dir, "variables")
                    .iter()
                    .any(|v| v["name"] == json!("$ip"));
                let said = c
                    .report
                    .not_converted
                    .iter()
                    .chain(&c.report.warnings)
                    .chain(&c.report.notes)
                    .any(|l| l.contains("$ip"));
                assert!(
                    listed || said,
                    "folder `{dir}` defines an interface that names `$ip`, and neither it nor \
                     a folder above it defines that variable; placed: {:?}",
                    c.report.placed
                );
            }
        }
        assert!(defining > 0);
    }

    /// Review: a zone that follows its subinterface into the folders below
    /// leaves the device group's own rules behind. The rules stay in the
    /// group's folder and name a zone that only folders below it define.
    /// The reviewer took that for a refused create; the lab tenant took
    /// such rules (the AWS apply of 2026-12-15), so the rule stays and the
    /// assertion was changed from "the zone is in the rule's line" to the
    /// `needed:` line that says where the zone is.
    #[test]
    fn review_a_rule_keeps_the_zone_it_names_in_its_line() {
        let templates: String = [("T-P", "parent"), ("T-A", "a"), ("T-B", "b")]
            .iter()
            .map(|(t, comment)| tmpl(t, &network("ethernet", "ethernet1/1", comment, "")))
            .collect();
        let rule = "<pre-rulebase><security><rules><entry name='R'><from><member>inside</member>\
                    </from><to><member>any</member></to><source><member>any</member></source>\
                    <destination><member>any</member></destination><application>\
                    <member>any</member></application><service><member>any</member></service>\
                    <action>allow</action></entry></rules></security></pre-rulebase>";
        let parent = format!(
            "<entry name='DG-P'><reference-templates><member>T-P</member>\
             </reference-templates>{rule}</entry>"
        );
        let root = config(
            &format!("{parent}{}{}", group("DG-A", "T-A"), group("DG-B", "T-B")),
            &templates,
            "<entry name='DG-P'/><entry name='DG-A'><parent-dg>DG-P</parent-dg></entry>\
             <entry name='DG-B'><parent-dg>DG-P</parent-dg></entry>",
        );
        let c = convert(&root, &opts()).unwrap();
        // The rule is not moved: the lab tenant took security and NAT
        // rules in a folder whose line does not define the zones they name
        // (seen live on 2026-12-15). The output says where the zone is.
        let text = c.report.render(false);
        assert!(
            text.contains(
                "needed: security-rules of folder `DG-P` name the zones `inside`, which the \
                 conversion defines only in folders below that folder, so the folder of the \
                 rule does not list them; a lab tenant took rules that name a zone their \
                 folder does not list\n"
            ),
            "{text}"
        );
        assert!(
            !text.contains("which the conversion does not define"),
            "{text}"
        );
        let mut rules = 0;
        for (dir, name, list) in &c.files {
            if *name != "security-rules" {
                continue;
            }
            for rule in list.iter().filter(|v| v["folder"] == json!(dir.as_str())) {
                rules += 1;
                assert_eq!(dir, "DG-P");
                assert_eq!(rule["from"], json!(["inside"]));
            }
        }
        assert_eq!(rules, 1);
    }
}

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
mod mutation_review29 {
    use super::*;
    use crate::json::json;

    type Own = Vec<BTreeMap<&'static str, Vec<Value>>>;

    /// Folders by name and converted parent, parents first.
    fn folders(pairs: &[(&str, Option<&str>)]) -> Vec<Container<'static>> {
        pairs
            .iter()
            .map(|(folder, parent)| Container {
                element: None,
                description: None,
                from: format!("device group {folder}"),
                folder: folder.to_string(),
                below: None,
                parent: parent.map(str::to_string),
            })
            .collect()
    }

    fn own_of(files: &[&[(&'static str, Vec<Value>)]]) -> Own {
        files
            .iter()
            .map(|folder| folder.iter().cloned().collect())
            .collect()
    }

    fn names(own: &Own, at: usize, collection: &str) -> Vec<String> {
        own[at]
            .get(collection)
            .into_iter()
            .flatten()
            .map(|v| v["name"].as_str().unwrap_or_default().to_string())
            .collect()
    }

    fn ethernet(name: &str, folder: &str, comment: &str) -> Value {
        json!({"name": name, "folder": folder, "comment": comment, "layer3": {}})
    }

    /// A subinterface whose tag is the number behind the dot of its name.
    /// (The reviewer's helper gave every unit the tag 7; since the review
    /// the name is built from the tag, so a unit `.8` with tag 7 would be
    /// named `.7`.)
    fn sub(name: &str, folder: &str, parent: &str) -> Value {
        let tag: u32 = name
            .rsplit('.')
            .next()
            .and_then(|n| n.parse().ok())
            .unwrap();
        json!({"name": name, "folder": folder, "parent_interface": parent, "tag": tag})
    }

    fn zone(name: &str, folder: &str, members: &[&str]) -> Value {
        let members: Vec<Value> = members.iter().map(|m| Value::from(*m)).collect();
        json!({"name": name, "folder": folder, "network": {"layer3": members}})
    }

    /// An interface that a folder above also defines gets the variable
    /// name it has there, without a line: the two are one name in the
    /// tenant, and a number behind it would make them two ports of one
    /// PAN-OS name.
    #[test]
    fn an_interface_a_folder_above_defines_keeps_the_name_it_has_there() {
        let containers = folders(&[("Top", None), ("Low", Some("Top"))]);
        let mut own = own_of(&[
            &[(
                "ethernet-interfaces",
                vec![ethernet("ethernet1/1", "Top", "top")],
            )],
            &[
                (
                    "ethernet-interfaces",
                    vec![ethernet("ethernet1/1", "Low", "low")],
                ),
                ("zones", vec![zone("z", "Low", &["ethernet1/1"])]),
            ],
        ]);
        let mut report = Report::default();
        rename_interfaces(&containers, &mut own, &mut report);
        assert_eq!(names(&own, 0, "ethernet-interfaces"), ["$ethernet1_1"]);
        assert_eq!(names(&own, 1, "ethernet-interfaces"), ["$ethernet1_1"]);
        assert_eq!(
            own[1]["zones"][0]["network"]["layer3"],
            json!(["$ethernet1_1"])
        );
        assert!(report.notes.is_empty(), "{:?}", report.notes);
    }

    /// A `default_value` an item already has is kept, and an interface
    /// that already has a variable name is left as it is: no second `$`,
    /// no `default_value` made of the variable name.
    #[test]
    fn a_default_value_and_a_variable_name_that_are_there_are_kept() {
        let containers = folders(&[("F", None)]);
        let mut held = ethernet("ethernet1/3", "F", "c");
        if let Value::Object(m) = &mut held {
            m.insert("default_value".into(), "ethernet1/13".into());
        }
        let mut own = own_of(&[&[
            (
                "ethernet-interfaces",
                vec![held, ethernet("$uplink", "F", "named")],
            ),
            (
                "layer3-subinterfaces",
                vec![sub("$uplink.7", "F", "$uplink")],
            ),
        ]]);
        let mut report = Report::default();
        rename_interfaces(&containers, &mut own, &mut report);
        let interfaces = &own[0]["ethernet-interfaces"];
        assert_eq!(interfaces[0]["name"], json!("$ethernet1_3"));
        assert_eq!(interfaces[0]["default_value"], json!("ethernet1/13"));
        assert_eq!(interfaces[1]["name"], json!("$uplink"));
        assert!(interfaces[1].get("default_value").is_none());
        let unit = &own[0]["layer3-subinterfaces"][0];
        assert_eq!(unit["name"], json!("$uplink.7"));
        assert_eq!(unit["parent_interface"], json!("$uplink"));
    }

    /// Seen live: a subinterface must be named `<variable name of the
    /// parent>.<tag>`. When the parent got a number behind its name,
    /// because another interface has the plain one, the subinterface is
    /// named after the name the parent really has; and below a parent that
    /// a folder above defines, after the name it has there.
    #[test]
    fn a_subinterface_is_named_after_the_name_its_parent_really_got() {
        let containers = folders(&[("Top", None), ("Low", Some("Top"))]);
        let mut own = own_of(&[
            &[
                (
                    "ethernet-interfaces",
                    vec![
                        ethernet("ethernet1/1", "Top", "slash"),
                        ethernet("ethernet1_1", "Top", "underscore"),
                    ],
                ),
                (
                    "layer3-subinterfaces",
                    vec![sub("ethernet1_1.7", "Top", "ethernet1_1")],
                ),
            ],
            &[(
                "layer3-subinterfaces",
                vec![sub("ethernet1_1.8", "Low", "ethernet1_1")],
            )],
        ]);
        let mut report = Report::default();
        rename_interfaces(&containers, &mut own, &mut report);
        assert_eq!(
            names(&own, 0, "ethernet-interfaces"),
            ["$ethernet1_1", "$ethernet1_1-2"]
        );
        let unit = &own[0]["layer3-subinterfaces"][0];
        assert_eq!(unit["name"], json!("$ethernet1_1-2.7"));
        assert_eq!(unit["parent_interface"], json!("$ethernet1_1-2"));
        let below = &own[1]["layer3-subinterfaces"][0];
        assert_eq!(below["name"], json!("$ethernet1_1-2.8"));
        assert_eq!(below["parent_interface"], json!("$ethernet1_1-2"));
        assert_eq!(report.notes.len(), 1, "{:?}", report.notes);
    }

    /// An object goes to the topmost folders below that define what it
    /// lacks, and to no folder below one of those: a folder further down
    /// lists the copy of the folder above it.
    #[test]
    fn a_dependent_goes_to_the_topmost_folders_that_define_what_it_names_only() {
        let containers = folders(&[
            ("P", None),
            ("A", Some("P")),
            ("A1", Some("A")),
            ("B", Some("P")),
        ]);
        let mut own = own_of(&[
            &[(
                "layer3-subinterfaces",
                vec![sub("ethernet1/1.7", "P", "ethernet1/1")],
            )],
            &[(
                "ethernet-interfaces",
                vec![ethernet("ethernet1/1", "A", "a")],
            )],
            &[("addresses", vec![json!({"name": "x", "folder": "A1"})])],
            &[(
                "ethernet-interfaces",
                vec![ethernet("ethernet1/1", "B", "b")],
            )],
        ]);
        let mut report = Report::default();
        place_dependents(&containers, &mut own, &mut report);
        assert!(names(&own, 0, "layer3-subinterfaces").is_empty());
        assert_eq!(names(&own, 1, "layer3-subinterfaces"), ["ethernet1/1.7"]);
        assert!(names(&own, 2, "layer3-subinterfaces").is_empty());
        assert_eq!(names(&own, 3, "layer3-subinterfaces"), ["ethernet1/1.7"]);
        assert_eq!(own[1]["layer3-subinterfaces"][0]["folder"], json!("A"));
        assert_eq!(own[3]["layer3-subinterfaces"][0]["folder"], json!("B"));
        assert_eq!(report.placed.len(), 1, "{:?}", report.placed);
        assert!(
            report.placed[0].ends_with("(`A`, `B`)"),
            "{:?}",
            report.placed
        );
        assert!(report.not_converted.is_empty());
    }

    /// What names a moved object follows it, round after round: an IKE
    /// gateway goes where its interface is, and the IPsec tunnel that names
    /// the gateway goes after it; a logical router goes where the
    /// interface of its `vrf` is, and the router whose static route names
    /// it goes after it.
    #[test]
    fn a_tunnel_follows_its_gateway_and_a_logical_router_the_router_it_names() {
        let containers = folders(&[("P", None), ("A", Some("P")), ("B", Some("P"))]);
        let gateway = json!({"name": "gw", "folder": "P",
            "local_address": {"interface": "ethernet1/1"}});
        let tunnel = json!({"name": "vpn", "folder": "P",
            "auto_key": {"ike_gateway": [{"name": "gw"}]}});
        let edge = json!({"name": "edge", "folder": "P",
            "vrf": [{"name": "default", "interface": ["ethernet1/1"]}]});
        let hub = json!({"name": "hub", "folder": "P", "vrf": [{"name": "default",
            "routing_table": {"ip": {"static_route": [
                {"name": "r", "destination": "10.0.0.0/8", "nexthop": {"next_lr": "edge"}}]}}}]});
        let mut own = own_of(&[
            &[
                ("ike-gateways", vec![gateway]),
                ("ipsec-tunnels", vec![tunnel]),
                ("logical-routers", vec![edge, hub]),
            ],
            &[(
                "ethernet-interfaces",
                vec![ethernet("ethernet1/1", "A", "a")],
            )],
            &[(
                "ethernet-interfaces",
                vec![ethernet("ethernet1/1", "B", "b")],
            )],
        ]);
        let mut report = Report::default();
        place_dependents(&containers, &mut own, &mut report);
        for collection in ["ike-gateways", "ipsec-tunnels", "logical-routers"] {
            assert!(names(&own, 0, collection).is_empty(), "{collection}");
        }
        for at in [1, 2] {
            assert_eq!(names(&own, at, "ike-gateways"), ["gw"]);
            assert_eq!(names(&own, at, "ipsec-tunnels"), ["vpn"]);
            assert_eq!(names(&own, at, "logical-routers"), ["edge", "hub"]);
        }
        assert!(
            report.not_converted.is_empty(),
            "{:?}",
            report.not_converted
        );
        assert_eq!(report.placed.len(), 1, "{:?}", report.placed);
        assert!(report.placed[0].starts_with("4 object(s) of folder `P`"));
    }

    /// A layer 2 subinterface cannot exist without its parent either
    /// (spec only): with no folder that defines the parent it is not
    /// converted, and a line says so.
    #[test]
    fn a_layer_2_subinterface_without_a_parent_is_not_converted() {
        let containers = folders(&[("P", None)]);
        let mut own = own_of(&[&[(
            "layer2-subinterfaces",
            vec![json!({"name": "ethernet1/9.5", "folder": "P",
                "parent_interface": "ethernet1/9", "vlan_tag": "5"})],
        )]]);
        let mut report = Report::default();
        place_dependents(&containers, &mut own, &mut report);
        assert!(names(&own, 0, "layer2-subinterfaces").is_empty());
        assert_eq!(report.not_converted.len(), 1);
        assert!(
            report.not_converted[0]
                .starts_with("layer2-subinterfaces `ethernet1/9.5` of folder `P`: its"),
            "{:?}",
            report.not_converted
        );
    }

    /// The object a folder below defines under the same name is that
    /// folder's own and wins over the copy that comes down.
    #[test]
    fn a_folders_own_object_wins_over_a_dependent_that_comes_down() {
        let containers = folders(&[("P", None), ("A", Some("P"))]);
        let mut own = own_of(&[
            &[("zones", vec![zone("inside", "P", &["ethernet1/1"])])],
            &[
                (
                    "ethernet-interfaces",
                    vec![ethernet("ethernet1/1", "A", "a")],
                ),
                (
                    "zones",
                    vec![zone("inside", "A", &["ethernet1/1", "ethernet1/2"])],
                ),
            ],
        ]);
        let mut report = Report::default();
        place_dependents(&containers, &mut own, &mut report);
        assert!(names(&own, 0, "zones").is_empty());
        assert_eq!(
            own[1]["zones"],
            [zone("inside", "A", &["ethernet1/1", "ethernet1/2"])]
        );
    }

    /// An object that names two interfaces which no single folder below
    /// defines together stays where it is, with a line: a copy in a folder
    /// that defines only one of them would be refused there as well.
    #[test]
    fn a_dependent_whose_names_no_single_folder_defines_stays_with_a_line() {
        let containers = folders(&[("P", None), ("A", Some("P")), ("B", Some("P"))]);
        let mut own = own_of(&[
            &[(
                "zones",
                vec![zone("both", "P", &["ethernet1/1", "ethernet1/2"])],
            )],
            &[(
                "ethernet-interfaces",
                vec![ethernet("ethernet1/1", "A", "a")],
            )],
            &[(
                "ethernet-interfaces",
                vec![ethernet("ethernet1/2", "B", "b")],
            )],
        ]);
        let mut report = Report::default();
        place_dependents(&containers, &mut own, &mut report);
        assert_eq!(names(&own, 0, "zones"), ["both"]);
        assert!(names(&own, 1, "zones").is_empty());
        assert!(names(&own, 2, "zones").is_empty());
        assert!(report.placed.is_empty(), "{:?}", report.placed);
        assert_eq!(
            report.not_converted,
            [
                "zones `both` of folder `P` names `ethernet1/1`, `ethernet1/2`, which only \
              folders below it define, and no single folder below defines all of them; it stays \
              in `P`, where the tenant will refuse it"
            ]
        );
    }

    fn dns_profile(domains: Value) -> Own {
        own_of(&[&[(
            "dns-security-profiles",
            vec![json!({"name": "AS", "folder": "F", "botnet_domains": domains})],
        )]])
    }

    /// Seen live: a profile whose list or category action is `sinkhole`
    /// is refused without both addresses. A profile that sinkholes only
    /// through a category gets them, and one that sinkholes nothing gets
    /// no sinkhole at all.
    #[test]
    fn a_category_that_sinkholes_gets_the_sinkhole_and_a_profile_without_one_gets_none() {
        let wanted = json!({"ipv4_address": "pan-sinkhole-default-ip", "ipv6_address": "::1"});
        let mut by_category = dns_profile(json!({"dns_security_categories": [
            {"name": "pan-dns-sec-malware", "action": "sinkhole"},
            {"name": "pan-dns-sec-grayware", "action": "block"}]}));
        let mut report = Report::default();
        normalize_sinkholes(&mut by_category, &mut report);
        let profile = &by_category[0]["dns-security-profiles"][0];
        assert_eq!(profile["botnet_domains"]["sinkhole"], wanted);

        let quiet = json!({"dns_security_categories": [
            {"name": "pan-dns-sec-malware", "action": "block"}],
            "lists": [{"name": "default-paloalto-dns", "action": {"alert": {}}}]});
        let mut none = dns_profile(quiet.clone());
        normalize_sinkholes(&mut none, &mut report);
        assert_eq!(none[0]["dns-security-profiles"][0]["botnet_domains"], quiet);
        assert!(
            report.not_converted.is_empty(),
            "{:?}",
            report.not_converted
        );

        // An address Panorama gave is taken to mean that the profile
        // sinkholes, and a custom one has no SCM value: a line says so.
        let mut custom = dns_profile(json!({"sinkhole": {"ipv4_address": "192.0.2.9"}}));
        normalize_sinkholes(&mut custom, &mut report);
        assert_eq!(
            custom[0]["dns-security-profiles"][0]["botnet_domains"]["sinkhole"],
            wanted
        );
        assert_eq!(
            report.not_converted,
            [
                "dns-security-profiles `AS`: the sinkhole address `192.0.2.9`, because SCM takes \
              only 127.0.0.1 or the Palo Alto Networks sinkhole; the profile uses the Palo Alto \
              Networks sinkhole"
            ]
        );
    }

    /// The PAN-OS antivirus and WildFire analysis profiles `default` are
    /// predefined too: a group's antivirus member takes the place of a
    /// missing WildFire member first, and then names `best-practice`, as
    /// `strict file blocking` does. A name PAN-OS does not ship is kept.
    #[test]
    fn a_predefined_antivirus_or_wildfire_member_names_best_practice() {
        let group = |members: &str| {
            let root = xml::parse(&format!(
                "<config><shared><profile-group><entry name='G'>{members}</entry>\
                 </profile-group></shared></config>"
            ))
            .unwrap();
            let opts = Options {
                shared_folder: "ngfw-shared".to_string(),
                ..Options::default()
            };
            let c = convert(&root, &opts).unwrap();
            let groups = &c
                .files
                .iter()
                .find(|(dir, name, _)| dir == "ngfw-shared" && *name == "profile-groups")
                .expect("the profile groups")
                .2;
            groups[0].clone()
        };
        let av = group(
            "<virus><member>default</member></virus>\
             <file-blocking><member>strict file blocking</member></file-blocking>",
        );
        assert_eq!(av["virus_and_wildfire_analysis"], json!(["best-practice"]));
        assert_eq!(av["file_blocking"], json!(["best-practice"]));
        assert!(av.get("virus").is_none(), "{av:?}");
        // Without a replaced anti-spyware member the group gets no DNS
        // security profile.
        assert!(av.get("dns_security").is_none(), "{av:?}");
        let wildfire = group("<wildfire-analysis><member>default</member></wildfire-analysis>");
        assert_eq!(
            wildfire["virus_and_wildfire_analysis"],
            json!(["best-practice"])
        );
        let own = group(
            "<virus><member>strict</member></virus>\
             <url-filtering><member>strict</member></url-filtering>",
        );
        assert_eq!(own["virus_and_wildfire_analysis"], json!(["strict"]));
        assert_eq!(own["url_filtering"], json!(["strict"]));
    }

    /// A group that names its own DNS security profile keeps it when its
    /// anti-spyware member is replaced by `best-practice`.
    #[test]
    fn a_group_keeps_the_dns_security_profile_it_names_when_its_spyware_is_replaced() {
        let containers = folders(&[("F", None)]);
        let mut own = own_of(&[&[(
            "profile-groups",
            vec![json!({"name": "G", "folder": "F", "spyware": ["strict"],
                        "dns_security": ["Mine"], "url_filtering": ["Kept"]})],
        )]]);
        let mut report = Report::default();
        substitute_predefined_profiles(&containers, &mut own, &mut report);
        let group = &own[0]["profile-groups"][0];
        assert_eq!(group["spyware"], json!(["best-practice"]));
        assert_eq!(group["dns_security"], json!(["Mine"]));
        assert_eq!(group["url_filtering"], json!(["Kept"]));
        assert_eq!(report.not_converted.len(), 1, "{:?}", report.not_converted);
    }
}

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
