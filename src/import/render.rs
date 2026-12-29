use super::*;

/// `left_out` as a plan line says it.
pub(super) fn shown_left_out(left_out: &[LeftOut]) -> String {
    let parts: Vec<String> = left_out
        .iter()
        .map(|(field, names)| {
            let names: Vec<String> = names.iter().map(|n| printable(n)).collect();
            format!("{field} entries that name {}", names.join(", "))
        })
        .collect();
    parts.join(" and ")
}

/// The last lines of a plan in either form: the `note:` lines and the line
/// with the counts.
pub(super) fn render_tail(plan: &Plan) -> String {
    let mut out = String::new();
    let counts = counts_of(&plan.ops);
    for line in &plan.info {
        out.push_str(&format!("note: {line}\n"));
    }
    if let Some(apis) = tenant_apis_of(&plan.ops, Effect::AtOnce) {
        out.push_str(&format!(
            "note: the operations on {apis} are not candidate config; each one is in effect as \
             soon as it is applied\n"
        ));
    }
    if let Some(apis) = tenant_apis_of(&plan.ops, Effect::Unknown) {
        out.push_str(&format!(
            "note: it is not known whether the operations on {apis} are candidate config that \
             needs a push; each one may be in effect as soon as it is applied\n"
        ));
    }
    if let Some(apis) = tenant_apis_of(&plan.ops, Effect::Access) {
        out.push_str(&format!(
            "note: the operations on {apis} change who can do what in the tenant; each one may \
             be in effect as soon as it is applied, and it is not known whether it needs a \
             push\n"
        ));
    }
    if let Some(apis) = tenant_apis_of(&plan.ops, Effect::Candidate) {
        out.push_str(&format!(
            "note: the operations on {apis} change a draft; they are not in effect until \
             someone publishes the draft, which scmuggler never does\n"
        ));
    }
    let left_out = plan.notes.len();
    match (plan.ops.is_empty(), left_out) {
        (true, 0) => out.push_str("nothing to do: the tenant matches the snapshot\n"),
        (true, n) => out.push_str(&format!(
            "nothing to do in what was planned; {n} marked `?` not planned\n"
        )),
        (false, n) => {
            out.push_str(&format!(
                "plan: {} to create, {} to update, {} to move, {} to delete",
                counts[0], counts[1], counts[2], counts[3]
            ));
            if n > 0 {
                out.push_str(&format!("; {n} marked `?` not planned"));
            }
            out.push('\n');
        }
    }
    out
}

/// The plan as text. The same plan always gives the same bytes. Everything
/// that comes from a snapshot or a tenant goes through `printable`.
pub fn render(plan: &Plan) -> String {
    let completed = completed_of(plan);
    let mut out = format!(
        "import {} (tsg {}) into {} (tsg {})\n",
        plan.source.0,
        printable(&plan.source.1),
        plan.target.0,
        printable(&plan.target.1)
    );
    let indented = |text: &str, sign: &str| -> String {
        text.lines()
            .map(|l| format!("  {sign}{}\n", printable(l)))
            .collect()
    };
    let mut counts = [0usize; 4];
    for op in &plan.ops {
        let label = target_label(at_of(op));
        match op {
            Op::Create { at, body } => {
                counts[0] += 1;
                // A create whose object a later update completes says what
                // it leaves out.
                let reduced =
                    completed
                        .iter()
                        .find(|(same, _)| *same == at)
                        .map(|(_, left_out)| {
                            format!(" (without {}; completed below)", shown_left_out(left_out))
                        });
                out.push_str(&format!(
                    "create {label}{}{}\n",
                    folder_place(at),
                    reduced.unwrap_or_default()
                ));
                out.push_str(&indented(
                    &yaml::emit(&snapshot::masked(&covered(at, body))),
                    "+",
                ));
            }
            Op::Complete {
                at,
                left_out,
                before,
                body,
            } => {
                counts[1] += 1;
                out.push_str(&format!(
                    "update {label}{} (adds the {})\n",
                    folder_place(at),
                    shown_left_out(left_out)
                ));
                let (before, body) = snapshot::shown_pair(before, body);
                let text =
                    linediff::unified(&yaml::emit(&before), &yaml::emit(&body), CONTEXT_LINES);
                out.push_str(&indented(&text, ""));
            }
            Op::Update {
                at, before, body, ..
            } => {
                counts[1] += 1;
                out.push_str(&format!("update {label}{}\n", folder_place(at)));
                let (before, body) = snapshot::shown_pair(&covered(at, before), &covered(at, body));
                let text =
                    linediff::unified(&yaml::emit(&before), &yaml::emit(&body), CONTEXT_LINES);
                out.push_str(&indented(&text, ""));
            }
            Op::Move { to, .. } => {
                counts[2] += 1;
                let place = match to {
                    Anchor::Top => top_of(at_of(op)).to_string(),
                    Anchor::After { name, .. } => format!("after {}", printable(name)),
                };
                out.push_str(&format!("move   {label}: {place}\n"));
            }
            Op::Delete { .. } => {
                counts[3] += 1;
                out.push_str(&format!("delete {label}\n"));
            }
        }
    }
    for note in &plan.notes {
        out.push_str(&format!("? {note}\n"));
    }
    out.push_str(&render_tail(plan));
    out
}

/// The tenant-level APIs with `effect` that the operations write to, as
/// `tenant <api>` joined with commas, or `None` when there is no such
/// operation.
pub(super) fn tenant_apis_of(ops: &[Op], effect: Effect) -> Option<String> {
    let apis: BTreeSet<&str> = ops
        .iter()
        .filter_map(|op| at_of(op).tenant.as_ref())
        .map(|t| t.api)
        .filter(|name| scope::api(name).is_some_and(|api| api.effect == effect))
        .collect();
    let shown: Vec<String> = apis
        .iter()
        .map(|api| diff::tenant_subject(api, None))
        .collect();
    (!shown.is_empty()).then(|| shown.join(", "))
}

/// The heading an operation or a note is listed under in the short forms:
/// its folder, its snippet, or the tenant-level API.
/// The first part tells a folder, a snippet, and an API apart, so a folder
/// whose name reads like the heading of a snippet keeps its own group.
pub(super) fn group_of(at: &Target) -> (u8, String) {
    match (&at.tenant, snippet_of(&at.folder)) {
        (Some(tenant), _) => (2, diff::tenant_subject(tenant.api, None)),
        (None, Some(_)) => (1, shown_container(&at.folder)),
        (None, None) => (0, shown_container(&at.folder)),
    }
}

/// An operation without its folder, for a line below `group_of`.
pub(super) fn within_group(op: &Op) -> String {
    let at = at_of(op);
    let name = match &at.tenant {
        Some(tenant) => {
            let name = printable(&shortened(&at.name));
            match tenant.revision {
                Some(revision) => format!("{name} (revision {revision})"),
                None => name,
            }
        }
        None => printable(&at.name),
    };
    let object = format!("{}/{name}", at.collection);
    match op {
        Op::Create { .. } => format!("create  {object}"),
        Op::Update { .. } | Op::Complete { .. } => format!("update  {object}"),
        Op::Move { to, .. } => match to {
            Anchor::Top => format!("move    {object}: {}", top_of(at)),
            Anchor::After { name, .. } => format!("move    {object}: after {}", printable(name)),
        },
        Op::Delete { .. } => format!("delete  {object}"),
    }
}

/// Values in the order they first appear, each with the items that have it.
pub(super) fn grouped<T, K: PartialEq>(items: impl Iterator<Item = (K, T)>) -> Vec<(K, Vec<T>)> {
    let mut groups: Vec<(K, Vec<T>)> = Vec::new();
    for (key, item) in items {
        match groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, list)) => list.push(item),
            None => groups.push((key, vec![item])),
        }
    }
    groups
}

/// The counts of a plan's operations as its last line gives them.
pub(super) fn counts_of(ops: &[Op]) -> [usize; 4] {
    let mut counts = [0usize; 4];
    for op in ops {
        counts[match op {
            Op::Create { .. } => 0,
            Op::Update { .. } | Op::Complete { .. } => 1,
            Op::Move { .. } => 2,
            Op::Delete { .. } => 3,
        }] += 1;
    }
    counts
}

/// The objects a later update of the plan completes, each with what its
/// create leaves out. Usually none, so a create is checked against a short
/// list and not against every operation.
pub(super) fn completed_of(plan: &Plan) -> Vec<(&Target, &[LeftOut])> {
    plan.ops
        .iter()
        .filter_map(|op| match op {
            Op::Complete { at, left_out, .. } => Some((at, left_out.as_slice())),
            _ => None,
        })
        .collect()
}

/// The plan in its short form, which `import` prints unless `-v` is given:
/// the operations under their folder, one line each and without the body
/// of a create, then the notes that may need a look, those with the same
/// reason as one entry, and a count of the notes that need none. It holds
/// every operation of `render` and no other. The operations of a folder
/// are in the order they are sent; the order across folders is in the full
/// form. An update keeps its diff, because it changes what the tenant has.
pub fn render_brief(plan: &Plan) -> String {
    let completed = completed_of(plan);
    let mut out = format!(
        "import {} (tsg {}) into {} (tsg {})\n",
        plan.source.0,
        printable(&plan.source.1),
        plan.target.0,
        printable(&plan.target.1)
    );
    let counts = counts_of(&plan.ops);
    if !plan.ops.is_empty() {
        out.push_str(&format!(
            "\nPlanned: {} to create, {} to update, {} to move, {} to delete\n",
            counts[0], counts[1], counts[2], counts[3]
        ));
    }
    for ((_, group), ops) in grouped(plan.ops.iter().map(|op| (group_of(at_of(op)), op))) {
        out.push_str(&format!("\n  {group}\n"));
        for op in ops {
            let suffix = match op {
                Op::Create { at, .. } => {
                    completed
                        .iter()
                        .find(|(same, _)| *same == at)
                        .map(|(_, left_out)| {
                            format!(" (without {}; completed below)", shown_left_out(left_out))
                        })
                }
                Op::Complete { left_out, .. } => {
                    Some(format!(" (adds the {})", shown_left_out(left_out)))
                }
                _ => None,
            };
            out.push_str(&format!(
                "    {}{}\n",
                within_group(op),
                suffix.unwrap_or_default()
            ));
            let (at, before, body) = match op {
                Op::Update {
                    at, before, body, ..
                }
                | Op::Complete {
                    at, before, body, ..
                } => (at, before, body),
                _ => continue,
            };
            // A secret field of a tenant-level object is covered whole, as
            // in the full plan.
            let (before, body) = snapshot::shown_pair(&covered(at, before), &covered(at, body));
            let text = linediff::unified(&yaml::emit(&before), &yaml::emit(&body), CONTEXT_LINES);
            for line in text.lines() {
                out.push_str(&format!("      {}\n", printable(line)));
            }
        }
    }
    let loud: Vec<&String> = plan
        .notes
        .iter()
        .filter(|n| !plan.quiet.contains_key(*n))
        .collect();
    if !loud.is_empty() {
        out.push_str(&format!("\nNotes worth a look ({}):\n", loud.len()));
        // A note is `subject: reason`, and its first line is what the short
        // form shows. Notes with one reason are one entry.
        let split = |note: &'_ String| -> (String, String, bool) {
            let mut lines = note.lines();
            let first = lines.next().unwrap_or_default();
            let more = lines.next().is_some();
            match first.split_once(": ") {
                Some((subject, reason)) => (reason.to_string(), subject.to_string(), more),
                None => (first.to_string(), String::new(), more),
            }
        };
        let parts = loud.iter().map(|n| {
            let (reason, subject, more) = split(n);
            ((reason, more), subject)
        });
        for ((reason, more), subjects) in grouped(parts) {
            let detail = match more {
                true => " (-v shows the difference)",
                false => "",
            };
            match subjects.as_slice() {
                [one] if one.is_empty() => out.push_str(&format!("  ? {reason}{detail}\n")),
                [one] => out.push_str(&format!("  ? {one}: {reason}{detail}\n")),
                many => {
                    // Every subject is named: a note can be about a planned
                    // write, and none may drop out of the short form.
                    out.push_str(&format!("  ? {} times: {reason}{detail}\n", many.len()));
                    out.push_str(&format!("      at {}\n", many.join(", ")));
                }
            }
        }
    }
    out.push_str(&by_hand(plan));
    let count = |kind: Quiet| {
        plan.notes
            .iter()
            .filter(|n| plan.quiet.get(*n) == Some(&kind))
            .count()
    };
    let (skipped, there) = (count(Quiet::NotCompared), count(Quiet::AlreadyThere));
    if skipped + there > 0 {
        out.push_str(&format!(
            "\nNotes that need nothing done ({}; -v lists them):\n",
            skipped + there
        ));
        if there > 0 {
            out.push_str(&format!(
                "  {there} note(s) about objects the tenant already has with the same content\n"
            ));
        }
        if skipped > 0 {
            out.push_str(&format!(
                "  {skipped} note(s) about data of the tenant that the snapshot does not hold, \
                 which was not compared\n"
            ));
        }
    }
    let tail = render_tail(plan);
    if !tail.is_empty() {
        out.push('\n');
        out.push_str(&tail);
    }
    out
}

/// What an applied plan did, by folder and collection, for the closing
/// report of the short form.
pub(super) fn done_table(ops: &[Op]) -> String {
    let mut out = String::new();
    for ((_, group), ops) in grouped(ops.iter().map(|op| (group_of(at_of(op)), op))) {
        out.push_str(&format!("  {group}\n"));
        let by_collection = grouped(ops.iter().map(|op| (at_of(op).collection, *op)));
        let width = by_collection
            .iter()
            .map(|(c, _)| c.len())
            .max()
            .unwrap_or(0);
        for (collection, ops) in by_collection {
            let owned: Vec<Op> = ops.into_iter().cloned().collect();
            let counts = counts_of(&owned);
            let words = ["created", "updated", "moved", "deleted"];
            let parts: Vec<String> = counts
                .iter()
                .zip(words)
                .filter(|(n, _)| **n > 0)
                .map(|(n, word)| format!("{n} {word}"))
                .collect();
            out.push_str(&format!("    {collection:<width$}  {}\n", parts.join(", ")));
        }
    }
    out
}

/// One line for an operation in the progress lines and the report.
pub(super) fn describe(op: &Op) -> String {
    let label = target_label(at_of(op));
    match op {
        Op::Create { .. } => format!("create {label}"),
        Op::Update { .. } | Op::Complete { .. } => format!("update {label}"),
        Op::Move { to, .. } => match to {
            Anchor::Top => format!("move {label}: {}", top_of(at_of(op))),
            Anchor::After { name, .. } => format!("move {label}: after {}", printable(name)),
        },
        Op::Delete { .. } => format!("delete {label}"),
    }
}

/// The work a plan leaves for a person, each note whole: what the API has
/// no request for, with what to do in the product. Empty without any.
pub(super) fn by_hand(plan: &Plan) -> String {
    let notes: Vec<&String> = plan
        .notes
        .iter()
        .filter(|n| plan.quiet.get(*n) == Some(&Quiet::ByHand))
        .collect();
    if notes.is_empty() {
        return String::new();
    }
    let mut out = format!("\nTo do by hand in the product ({}):\n", notes.len());
    for note in notes {
        let mut lines = note.lines();
        out.push_str(&format!("  - {}\n", lines.next().unwrap_or_default()));
        for line in lines {
            out.push_str(&format!("    {line}\n"));
        }
    }
    out
}
