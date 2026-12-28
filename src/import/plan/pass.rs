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
