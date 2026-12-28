//! The shared state of one planning pass.

use super::*;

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
