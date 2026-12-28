//! The end of a pass: the plan fails on its problems, and a rule that is
//! deleted for its place without its create is left alone next time.

use super::*;

/// Fails with every problem of the pass. A failed plan prints no notes, so
/// a problem that an object left in place causes says why it was left.
pub(super) fn fail_on_problems(st: &mut PassState) -> Result<()> {
    for problem in st.problems.iter_mut() {
        for (label, why) in &st.left_in_place {
            if problem.contains(&format!("{label} (")) {
                problem.push_str(&format!(
                    ". {label} {why}: delete {label} in the tenant by hand and run the import \
                     again"
                ));
            }
        }
        for (label, why) in &st.not_updated {
            if problem.contains(&format!("{label} (")) {
                problem.push_str(&format!(
                    ". {label} stays as the tenant has it, because the update of it is not \
                     planned: {why}. Settle that first and run the import again"
                ));
            }
        }
    }
    if !st.problems.is_empty() {
        st.problems.sort();
        st.problems.dedup();
        bail!(
            "the import cannot be planned ({} problem(s)):\n  - {}",
            st.problems.len(),
            st.problems.join("\n  - ")
        );
    }
    Ok(())
}

/// The last word on that rule: in the operations as they will be sent,
/// the delete of a rule for its place is followed at once by its
/// create. Anything else leaves the place alone in the next pass.
pub(super) fn lone_recreate_deletes(ops: &[Op], held_back: &HeldBack, st: &mut PassState) {
    for (i, op) in ops.iter().enumerate() {
        let Op::Delete { at, .. } = op else { continue };
        if at.tenant.is_some() || !held_back.recreates(&at.folder, at.collection, &at.name) {
            continue;
        }
        let paired = matches!(ops.get(i + 1), Some(Op::Create { at: new, .. }) if new == at);
        if !paired {
            st.risky
                .no_recreate
                .insert((at.folder.clone(), at.collection, at.name.clone()));
        }
    }
}
