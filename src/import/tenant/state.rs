//! What the plan of one tenant API adds to.

use super::*;

/// The accumulators of the plan of one API: the notes and problems of the
/// pass, the tenant-level plan, and what the writes leave for the deletes.
pub(super) struct ApiState<'s, 'c, 'r> {
    /// The `?` notes of the plan, in the order the phases wrote them.
    pub(super) notes: &'s mut Vec<String>,
    /// What keeps the plan from being made.
    pub(super) problems: &'s mut Vec<String>,
    /// The tenant-level plan of every API so far.
    pub(super) plan: &'s mut TenantPlan,
    /// What each collection will hold after the plan, as far as the writes
    /// got, with what the APIs planned before this one will hold of the
    /// collections this one names.
    pub(super) after: BTreeMap<&'static str, BTreeSet<String>>,
    /// The creates and updates that were planned, in plan order.
    pub(super) written: Vec<&'c TenantChange<'r>>,
    /// The writes of a collection that is written by number, which go
    /// behind the deletes of that collection.
    pub(super) ranked: BTreeMap<&'static str, Vec<Op>>,
}
