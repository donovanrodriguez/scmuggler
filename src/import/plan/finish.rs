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

/// The same for a rule that changes its rulebase: the tenant's rule is
/// deleted only right before the create of the snapshot's rule in the
/// other rulebase. Whatever keeps that create out of the plan (a rule
/// without content, a body no request can carry) keeps the delete out of
/// the next pass, so the tenant never loses the rule.
pub(super) fn lone_swap_deletes(ops: &[Op], snap: &Snapshot, st: &mut PassState) -> Result<()> {
    for (i, op) in ops.iter().enumerate() {
        let Op::Delete { at, .. } = op else { continue };
        if at.tenant.is_some() || snippet_of(&at.folder).is_some() {
            continue;
        }
        let Some(twin) =
            client::collection_named(at.collection).and_then(|(_, c)| c.other_rulebase())
        else {
            continue;
        };
        let moved = listing_of(snap, &at.folder, twin.name)?
            .unwrap_or_default()
            .iter()
            .any(|v| {
                v.get("name").and_then(Value::as_str) == Some(&at.name)
                    // A copy of a snippet's rule names its snippet.
                    && v.get("snippet").and_then(Value::as_str).is_none()
                    && v.get("folder").and_then(Value::as_str) == Some(&at.folder)
            });
        let paired = matches!(
            ops.get(i + 1),
            Some(Op::Create { at: new, .. })
                if new.folder == at.folder && new.collection == twin.name && new.name == at.name
        );
        if moved && !paired {
            st.risky
                .rules
                .entry((at.folder.clone(), twin.name, at.name.clone()))
                .or_insert_with(|| {
                    "the snapshot's rule cannot be created as it is (it holds no content, or \
                     something a write request cannot carry), so the tenant would be without \
                     the rule"
                        .to_string()
                });
        }
    }
    Ok(())
}

/// The `note:` line that counts and names the rules a plan leaves out
/// because they name an object it does not write, when there is one.
pub(super) fn rules_left_info(rules_left: &[String]) -> Option<String> {
    if !rules_left.is_empty() {
        let more = rules_left.len().saturating_sub(3);
        let mut names = rules_left[..rules_left.len().min(3)].join(", ");
        if more > 0 {
            names.push_str(&format!(", and {more} more"));
        }
        return Some(format!(
            "{} rule(s) are left out because they name an object this plan does not \
             write ({names}); the other rules of their rulebases are created without \
             them, so check the rulebase before you push",
            rules_left.len()
        ));
    }
    None
}
