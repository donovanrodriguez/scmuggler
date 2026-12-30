//! The shared state of one planning pass.

use super::containers::Containers;
use super::{HeldBack, Inherited};
use crate::client::{self, Collection};
use crate::diff::Snapshot;
use crate::folders::Tree;
use crate::import::{ObjectAt, Quiet};
use crate::snapshot::IdMap;
use std::collections::{BTreeMap, BTreeSet};

/// The parameters of a pass, which no phase changes.
pub(super) struct PassInput<'a> {
    /// The tenant as it was read.
    pub(super) live: &'a Snapshot,
    /// The snapshot to import.
    pub(super) snap: &'a Snapshot,
    /// The ids the tenant listed its objects with.
    pub(super) ids: &'a IdMap,
    /// The folder tree of the tenant as it was pulled.
    pub(super) tree: &'a Tree,
    /// What to do about an object a folder above provides.
    pub(super) inherited: Inherited,
    /// What the passes before this one found must be left out.
    pub(super) held_back: &'a HeldBack,
    /// The certificates that got a private key from a file in this run.
    pub(super) keys_from_files: BTreeSet<(String, String)>,
}

/// What every phase after the tenant-level plan reads.
#[derive(Clone, Copy)]
pub(super) struct Pass<'c, 'a> {
    pub(super) inp: &'c PassInput<'a>,
    pub(super) scope: &'c Scope,
    pub(super) cx: &'c Containers<'a>,
}

/// What a pass compares and plans, from the snapshot and `--collection`.
pub(super) struct Scope {
    /// The collections that are compared and planned.
    pub(super) in_scope: Vec<&'static Collection>,
    /// The collections of a snippet that are compared and planned.
    pub(super) of_snippets: Vec<&'static Collection>,
    /// True when the selection covers the default set.
    pub(super) whole: bool,
    /// True for a snapshot that `convert` made, which only creates.
    pub(super) converted: bool,
}

impl Scope {
    /// The scope of an import of `snap`, limited to `collections` when they
    /// are given.
    pub(super) fn of(snap: &Snapshot, collections: Option<&[&'static Collection]>) -> Scope {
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
        Scope {
            in_scope,
            of_snippets,
            whole,
            converted: snap.manifest().converted_from.is_some(),
        }
    }
}

/// What the phases of a pass add to: the notes and problems of the plan,
/// and what the next pass must leave out.
#[derive(Default)]
pub(super) struct PassState {
    /// The `?` notes of the plan, in the order the phases wrote them.
    pub(super) notes: Vec<String>,
    /// The notes that `note_once` wrote already.
    noted: BTreeSet<String>,
    /// The notes the short plan only counts, each with its kind.
    pub(super) quiet: BTreeMap<String, Quiet>,
    /// What keeps the plan from being made; a pass with one fails.
    pub(super) problems: Vec<String>,
    /// What this pass found that the next pass must leave out.
    pub(super) risky: HeldBack,
    /// The creates of this pass that are not planned because another object
    /// holds their value or because they name such a create, each with the
    /// reason as a note says it. What names one of them is held back.
    pub(super) not_created: NotCreated,
    /// The objects whose update is left out because it names an object this
    /// plan does not create, each with the reason. Such an object keeps
    /// naming what it names in the tenant, which can block a delete.
    pub(super) not_updated: BTreeMap<String, String>,
    /// The objects left where they are because they change between two
    /// collections that share their names, by label, each with the reason.
    pub(super) left_in_place: BTreeMap<String, String>,
    /// The rules that are left out because they name an object the plan
    /// does not write. The rules below one are still created, so the plan
    /// says it once more in a line of its own.
    pub(super) rules_left: Vec<String>,
}

/// The creates a pass does not plan, each with its reason, and the same by
/// the name of the object, because a check of a write asks by the name it
/// holds.
#[derive(Default)]
pub(super) struct NotCreated {
    reasons: BTreeMap<ObjectAt, String>,
    by_name: BTreeMap<String, BTreeSet<ObjectAt>>,
}

impl NotCreated {
    /// Records a create that is not planned. Returns the reason it had.
    pub(super) fn insert(&mut self, at: ObjectAt, why: String) -> Option<String> {
        let named = self.by_name.entry(at.name.clone()).or_default();
        named.insert(at.clone());
        self.reasons.insert(at, why)
    }

    /// The creates of objects called `name` with their reasons, in the
    /// order of the objects.
    pub(super) fn named<'s>(
        &'s self,
        name: &str,
    ) -> impl Iterator<Item = (&'s ObjectAt, &'s String)> + 's {
        let named = self.by_name.get(name).into_iter().flatten();
        named.filter_map(|at| self.reasons.get_key_value(at))
    }
}

impl PassState {
    /// Adds a note unless the same text was added through here before.
    pub(super) fn note_once(&mut self, text: String) {
        if self.noted.insert(text.clone()) {
            self.notes.push(text);
        }
    }

    /// The note of an object no write can carry: one to wait for when a
    /// secret is what it lacks.
    pub(super) fn note_unwritable(&mut self, secret: bool, text: String) {
        match secret {
            true => self.note_held(text),
            false => self.note_once(text),
        }
    }

    /// `note_once` for a write that is left out until the reader gives a
    /// secret or decides something, or that names such a write.
    pub(super) fn note_held(&mut self, text: String) {
        self.quiet.insert(text.clone(), Quiet::HeldBack);
        self.note_once(text);
    }
}

#[cfg(test)]
mod not_created {
    use super::NotCreated;
    use crate::import::{ContainerKey, ObjectAt};
    use std::collections::BTreeMap;

    /// The lookup by name gives what a scan of every create gave, in the
    /// same order, and passes no create of another name.
    #[test]
    fn the_creates_of_a_name_are_the_ones_a_scan_of_all_finds_in_its_order() {
        let folders = ["All", "Al", "\u{0}snippet\u{0}s", "Zed"];
        let collections = ["zones", "addresses", "tunnel-interfaces"];
        let names = ["a", "b", "ab", "", "A"];
        let mut held = NotCreated::default();
        let mut scan: BTreeMap<ObjectAt, String> = BTreeMap::new();
        let mut n = 0;
        // Inserted in an order that is not the order of the objects, some
        // of them twice with another reason.
        for round in 0..2 {
            for name in names.iter().rev() {
                for collection in collections {
                    for folder in folders.iter().rev() {
                        n += 1;
                        if (n + round) % 3 == 0 {
                            continue;
                        }
                        let at = ObjectAt::new(ContainerKey::folder(*folder), collection, *name);
                        let why = format!("reason {n}");
                        assert_eq!(held.insert(at.clone(), why.clone()), scan.insert(at, why));
                    }
                }
            }
        }
        for name in names.iter().chain(&["missing"]) {
            let found: Vec<(&ObjectAt, &String)> = held.named(name).collect();
            let wanted: Vec<(&ObjectAt, &String)> =
                scan.iter().filter(|(at, _)| at.name == *name).collect();
            assert_eq!(found.len(), wanted.len());
            assert!(found
                .iter()
                .zip(&wanted)
                .all(|(a, b)| a.0 == b.0 && a.1 == b.1));
            assert!(found.iter().all(|(at, _)| at.name == *name));
        }
        assert_eq!(
            held.named("a").count(),
            scan.keys().filter(|at| at.name == "a").count()
        );
        assert!(held.named("a").count() > 3);
    }
}
