//! Diff two snapshots: per-collection, object-level (added / removed / changed),
//! with a unified diff of the YAML text for changed objects, and a change of
//! order (`O`) for the ordered collections (the rulebases).

use crate::client::EXPORT_PATHS;
use crate::config::Config;
use crate::error::{bail, Result};
use crate::json::{self, Value};
use crate::snapshot::{self, FolderEntry, Manifest};
use crate::text::printable;
use crate::yaml;
use similar::TextDiff;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Diffs the folders named in `only`, or every folder either snapshot lists
/// when `only` is empty.
pub fn run(_cfg: &Config, a: &str, b: &str, only: &[String]) -> Result<()> {
    // tenant:<name> sides (live diff) are not implemented yet; export first, then diff.
    for side in [a, b] {
        if side.starts_with("tenant:") {
            bail!("live tenant diff not implemented yet; run `scmuggler export` first and diff the snapshots");
        }
    }
    let (a, b) = (Path::new(a), Path::new(b));
    let man_a = snapshot::read_manifest(a)?;
    let man_b = snapshot::read_manifest(b)?;
    for (root, man) in [(a, &man_a), (b, &man_b)] {
        for folder in &man.folders {
            if !root.join(&folder.dir).is_dir() {
                bail!(
                    "{}: manifest.yaml lists folder {}, but the snapshot has no directory \
                     {} for it; the snapshot is incomplete, so export it again",
                    root.display(),
                    printable(&folder.name),
                    printable(&folder.dir)
                );
            }
        }
    }
    let folders = folders_to_diff(&man_a, &man_b, only)?;
    println!("--- {} (tsg {})", a.display(), printable(&man_a.tsg_id));
    println!("+++ {} (tsg {})", b.display(), printable(&man_b.tsg_id));

    let (side_a, side_b) = (Side::new(a, &man_a), Side::new(b, &man_b));
    let mut dirty = false;
    let mut not_compared = 0usize;
    for folder in folders {
        let shown = printable(folder);
        let (entry_a, entry_b) = (man_a.folder(folder), man_b.folder(folder));
        let one_sided = match (entry_a, entry_b) {
            (Some(_), None) => Some((&side_a, &side_b)),
            (None, Some(_)) => Some((&side_b, &side_a)),
            _ => None,
        };
        if let Some((has, lacks)) = one_sided {
            match lacks.why_absent(folder) {
                Absent::Skipped => {
                    println!(
                        "? {shown}: skipped by the export of {} (the API listed no collection \
                         for it), not compared",
                        lacks.shown
                    );
                    not_compared += 1;
                    continue;
                }
                Absent::NotSelected => {
                    println!(
                        "? {shown}: not exported to {} (that export was limited with \
                         --folder), not compared",
                        lacks.shown
                    );
                    not_compared += 1;
                    continue;
                }
                Absent::BeforeDiscovery => {
                    println!(
                        "? {shown}: not exported to {} (written before folder discovery, \
                         when an export covered only the folders it lists), not compared",
                        lacks.shown
                    );
                    not_compared += 1;
                    continue;
                }
                Absent::NotInTenant => {
                    println!("folder {shown} is only in {}", has.shown);
                    dirty = true;
                }
            }
        }
        for c in EXPORT_PATHS {
            let name = c.name;
            let label = format!("{shown}/{name}");
            let refused = |e: Option<&FolderEntry>| {
                e.is_some_and(|e| e.unavailable.iter().any(|u| u == name))
            };
            let (refused_a, refused_b) = (refused(entry_a), refused(entry_b));
            if refused_a || refused_b {
                let other_has_it = if refused_a {
                    entry_b.is_some() && !refused_b
                } else {
                    entry_a.is_some()
                };
                if other_has_it {
                    let lacks = if refused_a { &side_a } else { &side_b };
                    println!(
                        "? {label}: not available in {} (the API did not list it), not compared",
                        lacks.shown
                    );
                    not_compared += 1;
                }
                continue;
            }
            let la = load(a, &man_a, folder, name)?;
            let lb = load(b, &man_b, folder, name)?;
            let unrecorded: Vec<&Side> = [&side_a, &side_b]
                .into_iter()
                .filter(|s| c.ordered && !s.manifest.keeps_order_of(name))
                .collect();
            let places = Places {
                a: c.ordered && man_a.keeps_order_of(name),
                b: c.ordered && man_b.keeps_order_of(name),
            };
            dirty |= diff_collection(folder, &label, &la, &lb, places);
            if !c.ordered {
                continue;
            }
            if unrecorded.is_empty() {
                dirty |= diff_order(folder, &label, &la, &lb);
            } else if la.shared_with(&lb).len() >= 2 {
                match unrecorded[..] {
                    [one] => println!(
                        "? {label}: order not compared ({} was exported before rule order \
                         was kept; export it again)",
                        one.shown
                    ),
                    _ => println!(
                        "? {label}: order not compared (neither snapshot records rule \
                         order; export them again)"
                    ),
                }
                not_compared += 1;
            }
        }
    }
    match (dirty, not_compared) {
        (true, _) => {}
        (false, 0) => println!("no differences"),
        (false, n) => println!("no differences in what was compared; {n} marked `?` not compared"),
    }
    Ok(())
}

/// One snapshot of the two being compared.
struct Side<'a> {
    shown: String,
    manifest: &'a Manifest,
}

/// Why a snapshot has no entry for a folder the other snapshot lists.
enum Absent {
    /// The export recorded it under `skipped_folders`.
    Skipped,
    /// The export was limited with `--folder` to other folders.
    NotSelected,
    /// The snapshot was written before item 8, when an export covered only
    /// the folders its manifest lists.
    BeforeDiscovery,
    /// The export covered every folder and the tenant did not list this one.
    NotInTenant,
}

impl<'a> Side<'a> {
    fn new(root: &Path, manifest: &'a Manifest) -> Self {
        Side {
            shown: root.display().to_string(),
            manifest,
        }
    }

    /// Only `NotInTenant` says something about the tenant; the others
    /// mean the snapshot has no data for the folder, so its objects must
    /// not be reported as added or deleted.
    fn why_absent(&self, folder: &str) -> Absent {
        if self.manifest.skipped_folders.iter().any(|s| s == folder) {
            Absent::Skipped
        } else if !self.manifest.filter.is_empty() {
            Absent::NotSelected
        } else if self.manifest.before_discovery {
            Absent::BeforeDiscovery
        } else {
            Absent::NotInTenant
        }
    }
}

/// Folder names to compare, each once: those of `a` in manifest order, then
/// the ones only `b` lists. With `only`, the names it holds are kept. A name
/// in `only` may also be a folder's `listed_as` name. A name neither
/// manifest lists is an error, with its own wording when an export skipped
/// that folder.
fn folders_to_diff<'a>(a: &'a Manifest, b: &'a Manifest, only: &[String]) -> Result<Vec<&'a str>> {
    let mut names: Vec<&str> = Vec::new();
    for entry in a.folders.iter().chain(&b.folders) {
        if !names.contains(&entry.name.as_str()) {
            names.push(&entry.name);
        }
    }
    if only.is_empty() {
        return Ok(names);
    }
    let mut wanted: Vec<&str> = Vec::new();
    for o in only {
        if let Some(name) = names.iter().find(|n| *n == o) {
            wanted.push(name);
            continue;
        }
        let by_listed_name = a
            .folders
            .iter()
            .chain(&b.folders)
            .find(|e| e.listed_as.as_deref() == Some(o.as_str()));
        if let Some(entry) = by_listed_name {
            wanted.push(&entry.name);
            continue;
        }
        if a.skipped_folders
            .iter()
            .chain(&b.skipped_folders)
            .any(|s| s == o)
        {
            bail!(
                "--folder `{}` was skipped by the export (the API listed no collection for \
                 it), so neither snapshot has anything to compare",
                printable(o)
            );
        }
        let known: Vec<String> = names.iter().map(|n| printable(n)).collect();
        bail!(
            "--folder `{}` is in neither snapshot; names are case-sensitive. Folders: {}",
            printable(o),
            known.join(", ")
        );
    }
    names.retain(|n| wanted.contains(n));
    Ok(names)
}

/// Identifies an object within one collection file. A folder listing also
/// returns objects inherited from ancestor folders and snippets, so the same
/// name can appear once per defining `folder`/`snippet`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    /// `None` for an object without a string `name`.
    name: Option<String>,
    folder: String,
    snippet: Option<String>,
}

impl Key {
    /// An object without a string `folder` counts as defined in the listed
    /// folder, so it pairs with a copy that names that folder.
    fn of(v: &Value, listed_folder: &str) -> Self {
        let field = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
        Key {
            name: field("name"),
            folder: field("folder").unwrap_or_else(|| listed_folder.to_string()),
            snippet: field("snippet"),
        }
    }

    /// Object name, qualified when it is defined outside the listed folder.
    fn label(&self, listed_folder: &str) -> String {
        let mut quals = Vec::new();
        if self.folder != listed_folder {
            quals.push(format!("folder {}", self.folder));
        }
        if let Some(s) = &self.snippet {
            quals.push(format!("snippet {s}"));
        }
        let name = self.name.as_deref().unwrap_or("(no name)");
        let label = if quals.is_empty() {
            name.to_string()
        } else {
            format!("{name} ({})", quals.join(", "))
        };
        printable(&label)
    }

    /// The key as compact JSON with sorted keys. `folder` is left out when it
    /// is the listed folder. Unlike `label`, no two keys give the same text.
    fn as_json(&self, listed_folder: &str) -> String {
        let quote = |s: &str| json::to_string(&Value::from(s));
        let mut fields = Vec::new();
        if self.folder != listed_folder {
            fields.push(format!("\"folder\":{}", quote(&self.folder)));
        }
        let name = self.name.as_deref().map_or("null".to_string(), quote);
        fields.push(format!("\"name\":{name}"));
        if let Some(s) = &self.snippet {
            fields.push(format!("\"snippet\":{}", quote(s)));
        }
        format!("{{{}}}", fields.join(","))
    }
}

/// One collection file: its objects by key, and the keys in file order.
#[derive(Default)]
struct Loaded {
    objects: BTreeMap<Key, Value>,
    order: Vec<Key>,
}

impl Loaded {
    /// The keys `other` holds too, in this file's order.
    fn shared_with(&self, other: &Loaded) -> Vec<&Key> {
        self.order
            .iter()
            .filter(|k| other.objects.contains_key(k))
            .collect()
    }

    /// Where `key` sits in this file, for the line of an added or deleted
    /// rule: its 1-based position and the rule right above it.
    fn place(&self, key: &Key, folder: &str) -> Option<String> {
        let at = self.order.iter().position(|k| k == key)?;
        let above = match at.checked_sub(1) {
            None => "at the top".to_string(),
            Some(i) => format!("after {}", self.order[i].label(folder)),
        };
        Some(format!(
            "position {} of {}, {above}",
            at + 1,
            self.order.len()
        ))
    }
}

/// Which sides of an ordered collection record rule order, so that a place
/// in the file means a place in the rulebase.
#[derive(Clone, Copy)]
struct Places {
    a: bool,
    b: bool,
}

/// The rules of both sides as text, one per line from top to bottom. A line
/// is the rule's label. Two different keys can print the same label (a rule
/// without a name and a rule named `(no name)`, for example); those lines
/// also carry the key as JSON, so a swap of two such rules is visible. A
/// rule whose label equals such a longer line gets its key appended too, and
/// so on until no two rules share a line.
fn order_lines(folder: &str, a: &Loaded, b: &Loaded) -> (String, String) {
    let keys: BTreeSet<&Key> = a.order.iter().chain(&b.order).collect();
    let line = |k: &Key, with_key: bool| {
        let label = k.label(folder);
        if with_key {
            format!("{label} {}\n", printable(&k.as_json(folder)))
        } else {
            label + "\n"
        }
    };
    let mut with_key: BTreeSet<&Key> = BTreeSet::new();
    loop {
        let mut by_line: BTreeMap<String, Vec<&Key>> = BTreeMap::new();
        for k in &keys {
            by_line
                .entry(line(k, with_key.contains(k)))
                .or_default()
                .push(k);
        }
        let before = with_key.len();
        with_key.extend(by_line.into_values().filter(|ks| ks.len() > 1).flatten());
        if with_key.len() == before {
            break;
        }
    }
    let lines = |side: &Loaded| -> String {
        side.order
            .iter()
            .map(|k| line(k, with_key.contains(k)))
            .collect()
    };
    (lines(a), lines(b))
}

/// Objects of one collection of `folder`, read from the directory the
/// snapshot's manifest gives that folder. A folder the manifest does not
/// list has no objects in that snapshot.
fn load(root: &Path, manifest: &Manifest, folder: &str, name: &str) -> Result<Loaded> {
    let mut loaded = Loaded::default();
    let Some(entry) = manifest.folder(folder) else {
        return Ok(loaded);
    };
    let dir = root.join(&entry.dir);
    for v in snapshot::read_collection_if_present(&dir, name)?.unwrap_or_default() {
        let k = Key::of(&v, folder);
        if loaded.objects.contains_key(&k) {
            bail!(
                "{}: duplicate object {}/{name}/{} in one collection; diff cannot tell the copies apart",
                root.display(),
                printable(folder),
                k.label(folder)
            );
        }
        loaded.order.push(k.clone());
        loaded.objects.insert(k, v);
    }
    Ok(loaded)
}

/// Reports a change of order in an ordered collection (a rulebase). The
/// order changed when the objects both sides hold are not in the same
/// sequence, so an added or deleted rule alone is not an order change. The
/// body is a unified diff of the two lists of rules, top to bottom
/// (`order_lines`). The place of an added or deleted rule is printed on its
/// own `A` or `D` line.
fn diff_order(folder: &str, label: &str, a: &Loaded, b: &Loaded) -> bool {
    if a.shared_with(b) == b.shared_with(a) {
        return false;
    }
    println!("O {label}: order changed");
    let (ta, tb) = order_lines(folder, a, b);
    let text = TextDiff::from_lines(&ta, &tb)
        .unified_diff()
        .context_radius(2)
        .to_string();
    for line in text.lines() {
        println!("  {line}");
    }
    true
}

fn diff_collection(folder: &str, label: &str, a: &Loaded, b: &Loaded, places: Places) -> bool {
    let place = |side: &Loaded, recorded: bool, k: &Key, was: &str| {
        recorded
            .then(|| side.place(k, folder))
            .flatten()
            .map(|p| format!(" [{was}{p}]"))
            .unwrap_or_default()
    };
    let mut dirty = false;
    for (k, vb) in &b.objects {
        match a.objects.get(k) {
            None => {
                println!("A {label}/{}{}", k.label(folder), place(b, places.b, k, ""));
                dirty = true;
            }
            Some(va) if va != vb => {
                println!("M {label}/{}", k.label(folder));
                let ta = yaml::emit(va);
                let tb = yaml::emit(vb);
                let text = TextDiff::from_lines(&ta, &tb)
                    .unified_diff()
                    .context_radius(2)
                    .to_string();
                for line in text.lines() {
                    println!("  {}", printable(line));
                }
                dirty = true;
            }
            _ => {}
        }
    }
    for k in a.objects.keys() {
        if !b.objects.contains_key(k) {
            println!(
                "D {label}/{}{}",
                k.label(folder),
                place(a, places.a, k, "was ")
            );
            dirty = true;
        }
    }
    dirty
}
