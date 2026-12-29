use super::*;

/// For a run that stopped at `failure`: the sentence about a rule that
/// changes its rulebase and may now be in neither. Such a rule is deleted
/// right before it is created again (`plan_in`).
pub(super) fn missing_rule(plan: &Plan, failure: &Failure) -> Option<String> {
    let pair = |delete: &Op, create: &Op| -> Option<(String, String, &'static str, &'static str)> {
        let (Op::Delete { at: old, .. }, Op::Create { at: new, .. }) = (delete, create) else {
            return None;
        };
        let c = client::collection_named(old.collection)?.1;
        // The other rulebase of the path, or the same collection for a
        // rule that is created again for its place.
        let twin = match old.collection == new.collection && c.keeps_creation_order() {
            true => c,
            false => c.other_rulebase()?,
        };
        let same = twin.name == new.collection
            && old.tenant.is_none()
            && new.tenant.is_none()
            && old.folder == new.folder
            && old.name == new.name;
        same.then(|| {
            (
                target_label(old),
                target_label(new),
                old.collection,
                new.collection,
            )
        })
    };
    let at = failure.index;
    let as_create = at
        .checked_sub(1)
        .and_then(|k| pair(plan.ops.get(k)?, plan.ops.get(at)?));
    let as_delete = plan
        .ops
        .get(at)
        .zip(plan.ops.get(at + 1))
        .and_then(|(d, c)| pair(d, c));
    match (failure.outcome, as_create, as_delete) {
        (WriteOutcome::NotApplied, Some((_, new, from, _)), _) => Some(format!(
            "The rule {new} is now missing from the tenant: it was deleted from {from} and was \
             not created again. Run the import again to create it.\n"
        )),
        (WriteOutcome::Unknown, Some((_, new, from, _)), _) => Some(format!(
            "The rule {new} may be missing from the tenant: it was deleted from {from}, and the \
             outcome of its create is unknown. Check the tenant, and run the import again.\n"
        )),
        (WriteOutcome::Unknown, None, Some((old, _, _, to))) => Some(format!(
            "The rule {old} may be missing from the tenant: the outcome of its delete is \
             unknown, and it was not created in {to}. Check the tenant, and run the import \
             again.\n"
        )),
        _ => port_holder(plan, failure),
    }
}

/// True when operation `index` is the second half of something the
/// operation before it began, so a stop that was asked for waits one more
/// operation: the create of a rule or of a port's new holder right after
/// the delete that made room for it, and the update that completes an
/// object that was created without some of its entries.
pub(super) fn completes_a_pair(plan: &Plan, index: usize) -> bool {
    let not_sent = Failure {
        index,
        outcome: WriteOutcome::NotApplied,
        message: String::new(),
    };
    matches!(plan.ops.get(index), Some(Op::Complete { .. }))
        || missing_rule(plan, &not_sent).is_some()
        || port_holder(plan, &not_sent).is_some()
}

/// For a run that stopped at `failure`: the holder of a value the API takes
/// once along a folder's line (a port) that the run deleted right before the
/// create that needed the value, when that create did not go through. The
/// planner puts such a delete right before its create, and no other delete
/// precedes a create in a collection with such a value.
pub(super) fn port_holder(plan: &Plan, failure: &Failure) -> Option<String> {
    let pair = |delete: &Op, create: &Op| -> Option<(String, String)> {
        let (Op::Delete { at: old, .. }, Op::Create { at: new, .. }) = (delete, create) else {
            return None;
        };
        let unique = client::collection_named(old.collection)
            .is_some_and(|(_, c)| !c.shape.unique_in_line.is_empty());
        let same = unique
            && old.collection == new.collection
            && old.tenant.is_none()
            && new.tenant.is_none();
        same.then(|| (target_label(old), target_label(new)))
    };
    let at = failure.index;
    let as_create = at
        .checked_sub(1)
        .and_then(|k| pair(plan.ops.get(k)?, plan.ops.get(at)?));
    let as_delete = plan
        .ops
        .get(at)
        .zip(plan.ops.get(at + 1))
        .and_then(|(d, c)| pair(d, c));
    match (failure.outcome, as_create, as_delete) {
        (WriteOutcome::NotApplied, Some((old, new)), _) => Some(format!(
            "{old} was deleted to free a value {new} needs, and {new} was not created, so the \
             tenant is now missing both. Run the import again to create {new}.\n"
        )),
        (WriteOutcome::Unknown, Some((old, new)), _) => Some(format!(
            "{old} was deleted to free a value {new} needs, and the outcome of that create is \
             unknown, so the tenant may be missing both. Check the tenant, and run the import \
             again.\n"
        )),
        (WriteOutcome::Unknown, None, Some((old, new))) => Some(format!(
            "{old} may be missing from the tenant: the outcome of its delete is unknown, and \
             {new}, which needs its value, was not created. Check the tenant, and run the \
             import again.\n"
        )),
        _ => None,
    }
}

/// For a run that stopped at `failure`: one sentence for each object that
/// was created without the entries a later update adds (`Op::Complete`)
/// when that update did not go through.
pub(super) fn incomplete_objects(plan: &Plan, applied: &Applied, failure: &Failure) -> String {
    let mut out = String::new();
    for (index, op) in plan.ops.iter().enumerate() {
        let Op::Complete { at, left_out, .. } = op else {
            continue;
        };
        let created = plan.ops[..applied.applied.min(index)]
            .iter()
            .any(|earlier| matches!(earlier, Op::Create { at: same, .. } if same == at));
        if !created || index < failure.index {
            continue;
        }
        let what = format!(
            "{} was created without its {}",
            target_label(at),
            shown_left_out(left_out)
        );
        out.push_str(&match (index == failure.index, failure.outcome) {
            (true, WriteOutcome::Applied) => continue,
            (true, WriteOutcome::Unknown) => format!(
                "{what}, and the outcome of the update that adds them is unknown. Check the \
                 tenant, and run the import again.\n"
            ),
            (true, WriteOutcome::NotApplied) => format!(
                "{what}, and the update that adds them failed. Run the import again to add \
                 them (an import of a converted snapshot never updates an object the tenant \
                 has; add them by hand there).\n"
            ),
            (false, _) => format!(
                "{what}, and the update that adds them was not sent. Run the import again to \
                 add them (an import of a converted snapshot never updates an object the tenant \
                 has; add them by hand there).\n"
            ),
        });
    }
    out
}

/// The closing report in its short form: the report of `report`, with a
/// table of what was applied by folder and collection.
pub fn report_brief(plan: &Plan, applied: &Applied) -> String {
    let full = report(plan, applied);
    // The work left for a person is the last thing the report says.
    let by_hand = super::render::by_hand(plan);
    let done = &plan.ops[..applied.applied.min(plan.ops.len())];
    if done.is_empty() {
        return format!("\n{full}{by_hand}");
    }
    let table = done_table(done);
    match &applied.failure {
        None => {
            let (first, rest) = full.split_once(". ").unwrap_or((full.as_str(), ""));
            format!(
                "\n{first} to {}:\n\n{table}\n{rest}{by_hand}",
                plan.target.0
            )
        }
        Some(_) => format!("\n{full}\nApplied before the stop:\n\n{table}{by_hand}"),
    }
}

/// What became of the operation that stopped the run.
pub(super) fn state_of(outcome: WriteOutcome) -> &'static str {
    match outcome {
        WriteOutcome::NotApplied => "1 failed and was not applied",
        WriteOutcome::Applied => "the last of them was accepted but its answer could not be read",
        WriteOutcome::Unknown => "the outcome of 1 is unknown",
    }
}

/// The closing lines of an applied plan: how many operations took effect,
/// which one failed and how, and every operation that was never sent.
pub fn report(plan: &Plan, applied: &Applied) -> String {
    let total = plan.ops.len();
    // The writes of an API without candidate config need no push. The
    // applied ones are in effect, and one whose outcome is unknown may be.
    // For an API where that was never verified the report says so.
    let sent = &plan.ops[..applied.applied.min(total)];
    let open = applied
        .failure
        .as_ref()
        .filter(|f| f.outcome == WriteOutcome::Unknown)
        .and_then(|f| plan.ops.get(f.index))
        .map(std::slice::from_ref)
        .unwrap_or_default();
    let mut pushed = "Nothing was pushed: scmuggler never pushes config, so review and push the \
                      changes in SCM."
        .to_string();
    if let Some(apis) = tenant_apis_of(sent, Effect::AtOnce) {
        pushed.push_str(&format!(
            " The changes to {apis} need no push and are already in effect."
        ));
    }
    if let Some(api) = tenant_apis_of(open, Effect::AtOnce) {
        pushed.push_str(&format!(
            " The change to {api} whose outcome is unknown needs no push and may already be in \
             effect."
        ));
    }
    if let Some(apis) = tenant_apis_of(sent, Effect::Unknown) {
        pushed.push_str(&format!(
            " The changes to {apis} may already be in effect, and it is not known whether they \
             need a push."
        ));
    }
    if let Some(api) = tenant_apis_of(open, Effect::Unknown) {
        pushed.push_str(&format!(
            " The change to {api} whose outcome is unknown may already be in effect, and it is \
             not known whether it needs a push."
        ));
    }
    if let Some(apis) = tenant_apis_of(sent, Effect::Access) {
        pushed.push_str(&format!(
            " The changes to {apis} change who can do what in the tenant and may already be in \
             effect."
        ));
    }
    if let Some(api) = tenant_apis_of(open, Effect::Access) {
        pushed.push_str(&format!(
            " The change to {api} whose outcome is unknown changes who can do what in the \
             tenant and may already be in effect."
        ));
    }
    if let Some(apis) = tenant_apis_of(sent, Effect::Candidate) {
        pushed.push_str(&format!(
            " The changes to {apis} are in a draft and are not in effect until the draft is \
             published; scmuggler never publishes it, so review and publish it there."
        ));
    }
    if let Some(api) = tenant_apis_of(open, Effect::Candidate) {
        pushed.push_str(&format!(
            " The change to {api} whose outcome is unknown may be in its draft, which is not \
             in effect until it is published."
        ));
    }
    pushed.push('\n');
    let pushed = pushed.as_str();
    let Some(failure) = &applied.failure else {
        return format!("applied all {total} operation(s). {pushed}");
    };
    let failed = plan
        .ops
        .get(failure.index)
        .map(describe)
        .unwrap_or_default();
    let word = match failure.outcome {
        WriteOutcome::NotApplied => "FAILED",
        WriteOutcome::Applied => "UNREAD",
        WriteOutcome::Unknown => "UNKNOWN",
    };
    let state = state_of(failure.outcome);
    let mut out = format!("{word} {failed}: {}\n", printable(&failure.message));
    let unsent = &plan.ops[(failure.index + 1).min(total)..];
    out.push_str(&format!(
        "applied {} of {total} operation(s); {state}; {} not sent\n",
        applied.applied,
        unsent.len()
    ));
    for op in unsent {
        out.push_str(&format!("not sent: {}\n", describe(op)));
    }
    if let Some(missing) = missing_rule(plan, failure) {
        out.push_str(&missing);
    }
    out.push_str(&incomplete_objects(plan, applied, failure));
    if applied.applied > 0 || failure.outcome == WriteOutcome::Unknown {
        out.push_str(pushed);
    }
    out
}

/// The report for stderr when stdout can no longer be written: the progress
/// lines may be lost with it, so the applied operations are named again.
pub(super) fn unseen_report(plan: &Plan, applied: &Applied, report: &str) -> String {
    let mut out = String::from("the output could not be written; the report follows here\n");
    for op in plan.ops.iter().take(applied.applied) {
        out.push_str(&format!("applied: {}\n", describe(op)));
    }
    out.push_str(report);
    out
}
