//! Import: apply a snapshot to a target tenant.
//!
//! Dry-run by default: prints the plan (create / update / delete per object).
//! `--apply` executes it. Not implemented yet beyond the plan skeleton.
//!
//! Planned semantics:
//! - plan = diff(target live export, snapshot)
//! - creates POST, updates PUT, deletes DELETE, in dependency order
//!   (tags/objects before rules; deletes in reverse order)
//! - candidate config only; pushing/committing stays a manual step in the SCM
//!   UI until we trust this tool with it

use crate::config::Config;
use crate::error::{bail, Result};

pub fn run(cfg: &Config, tenant_name: &str, from: &str, apply: bool) -> Result<()> {
    let _tenant = cfg.tenant(tenant_name)?;
    if apply {
        bail!("--apply not implemented yet; coming after export/diff are proven");
    }
    println!("dry-run: would compute plan from snapshot {from} against live tenant {tenant_name}");
    println!("(import planning not implemented yet)");
    Ok(())
}
