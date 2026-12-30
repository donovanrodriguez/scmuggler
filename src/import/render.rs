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
pub(super) fn grouped<T, K: Ord + Clone>(items: impl Iterator<Item = (K, T)>) -> Vec<(K, Vec<T>)> {
    let mut groups: Vec<(K, Vec<T>)> = Vec::new();
    let mut place: BTreeMap<K, usize> = BTreeMap::new();
    for (key, item) in items {
        match place.get(&key) {
            Some(at) => groups[*at].1.push(item),
            None => {
                place.insert(key.clone(), groups.len());
                groups.push((key, vec![item]));
            }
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
    out.push_str(&worth_a_look(plan));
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

/// The widest line of a list of places in the short plan.
const WIDTH: usize = 100;

/// What stands for the name of each object in an entry that holds notes
/// which differ only in that name.
const NAME: &str = "<name>";

/// More collections of one API or folder than this are a count in an
/// entry about data that was not compared.
const FOLD_OVER: usize = 3;

/// The notes of one reason in the short plan.
struct Entry {
    reason: String,
    /// The notes have more lines, which only the full plan shows.
    more: bool,
    /// What each note is about, in the order of the notes.
    subjects: Vec<String>,
    /// `reason` holds `NAME` where each note has the name of its object.
    by_name: bool,
}

/// A note as `(subject, reason, more)`: a note is `subject: reason`, and
/// its first line is what the short form shows.
fn split_note(note: &str) -> (String, String, bool) {
    let mut lines = note.lines();
    let first = lines.next().unwrap_or_default();
    let more = lines.next().is_some();
    match first.split_once(": ") {
        Some((subject, reason)) => (subject.to_string(), reason.to_string(), more),
        None => (String::new(), first.to_string(), more),
    }
}

/// The last part of a subject, the name of its object, when it is long
/// enough to be told from a word of the note.
fn own_name(subject: &str) -> Option<&str> {
    let name = subject.rsplit_once('/')?.1;
    (name.chars().count() >= 3).then_some(name)
}

/// `reason` with `NAME` in place of every whole word that is `name`, or
/// `None` when it holds no such word. A reason that holds `NAME` already
/// is left alone, so that the entry can be read back without doubt.
fn with_name(reason: &str, name: &str) -> Option<String> {
    if reason.contains(NAME) {
        return None;
    }
    let word = |c: char| c.is_alphanumeric() || c == '_' || c == '-';
    let mut out = String::new();
    let (mut done, mut found) = (0, false);
    for (at, _) in reason.match_indices(name) {
        let end = at + name.len();
        let inside = reason[..at].chars().next_back().is_some_and(word)
            || reason[end..].chars().next().is_some_and(word);
        if !inside {
            out.push_str(&reason[done..at]);
            out.push_str(NAME);
            (done, found) = (end, true);
        }
    }
    out.push_str(&reason[done..]);
    found.then_some(out)
}

/// The entries of some notes: notes with one reason are one entry, and so
/// are notes whose reasons differ only in the name of their own object.
fn entries(notes: &[&String]) -> Vec<Entry> {
    let parts = notes.iter().map(|n| {
        let (subject, reason, more) = split_note(n);
        ((reason, more), subject)
    });
    let exact = grouped(parts);
    let templates: Vec<Option<(String, bool)>> = exact
        .iter()
        .map(|((reason, more), subjects)| match subjects.as_slice() {
            [one] => Some((with_name(reason, own_name(one)?)?, *more)),
            _ => None,
        })
        .collect();
    let mut shared: BTreeMap<&(String, bool), usize> = BTreeMap::new();
    for template in templates.iter().flatten() {
        *shared.entry(template).or_default() += 1;
    }
    let mut out: Vec<Entry> = Vec::new();
    let mut placed: BTreeMap<&(String, bool), usize> = BTreeMap::new();
    for (((reason, more), mut subjects), template) in exact.into_iter().zip(&templates) {
        let template = template.as_ref().filter(|t| shared[t] > 1);
        match template.map(|t| (t, placed.get(t).copied())) {
            Some((_, Some(at))) => out[at].subjects.append(&mut subjects),
            Some((t, None)) => {
                placed.insert(t, out.len());
                out.push(Entry {
                    reason: t.0.clone(),
                    more,
                    subjects,
                    by_name: true,
                });
            }
            None => out.push(Entry {
                reason,
                more,
                subjects,
                by_name: false,
            }),
        }
    }
    out
}

/// The places of an entry about data that was not compared: more than
/// `FOLD_OVER` collections of one API or folder are a count. A collection
/// in which the snapshot holds objects (`held`, with their number) is
/// always named, because those objects are not written. Also says whether
/// any were counted.
fn folded(subjects: &[String], held: &BTreeMap<&str, usize>) -> (Vec<String>, bool) {
    let by_parent = grouped(subjects.iter().map(|s| match s.rsplit_once('/') {
        Some((parent, _)) => (Some(parent), s),
        None => (None, s),
    }));
    let mut out = Vec::new();
    let mut any = false;
    for (parent, members) in by_parent {
        let (named, empty): (Vec<&String>, Vec<&String>) = members
            .into_iter()
            .partition(|s| held.contains_key(s.as_str()));
        out.extend(named.into_iter().map(|s| {
            let objects = held[s.as_str()];
            format!("{s} ({objects} object(s) of the snapshot not written)")
        }));
        match parent.filter(|_| empty.len() > FOLD_OVER) {
            Some(parent) => {
                any = true;
                out.push(format!("{parent} ({} collections)", empty.len()));
            }
            None => out.extend(empty.into_iter().cloned()),
        }
    }
    (out, any)
}

/// `places` as the lines below an entry: every place, with commas between
/// them, in lines of at most `WIDTH` characters where a place fits.
fn wrapped(places: &[String], pad: &str) -> String {
    let (first, next) = (format!("{pad}    at "), format!("{pad}       "));
    let mut out = String::new();
    let mut line = first;
    let mut held = 0;
    for (i, place) in places.iter().enumerate() {
        let piece = match i + 1 < places.len() {
            true => format!("{place}, "),
            false => place.clone(),
        };
        let fits = line.chars().count() + piece.trim_end().chars().count() <= WIDTH;
        if held > 0 && !fits {
            out.push_str(line.trim_end());
            out.push('\n');
            line = next.clone();
            held = 0;
        }
        line.push_str(&piece);
        held += 1;
    }
    out.push_str(line.trim_end());
    out.push('\n');
    out
}

/// For a note about a collection the tenant lacks, the number of objects
/// the snapshot holds there, if it holds any.
type Unwritten<'a> = dyn Fn(&str) -> Option<usize> + 'a;

/// One group of notes in the short plan. With `fold`, the notes are about
/// data that was not compared, and many collections of one API or folder
/// are a count, but for the collections whose objects the snapshot holds
/// (`fold` gives their number by note); in every other group each place is
/// named, because a note can be about a write that was left out.
fn listed(notes: &[&String], pad: &str, fold: Option<&Unwritten>) -> String {
    let mut out = String::new();
    let subjects: Vec<(String, usize)> = notes
        .iter()
        .filter_map(|note| Some((split_note(note).0, fold?(note)?)))
        .collect();
    let held: BTreeMap<&str, usize> = subjects.iter().map(|(s, n)| (s.as_str(), *n)).collect();
    let unwritten = |subject: &str| match held.get(subject) {
        Some(objects) => format!(" ({objects} object(s) of the snapshot not written)"),
        None => String::new(),
    };
    for entry in entries(notes) {
        let Entry {
            reason,
            more,
            subjects,
            by_name,
        } = entry;
        let detail = match more {
            true => " (-v shows the difference)",
            false => "",
        };
        match subjects.as_slice() {
            [one] if one.is_empty() => out.push_str(&format!("{pad}? {reason}{detail}\n")),
            [one] => out.push_str(&format!(
                "{pad}? {one}: {reason}{detail}{}\n",
                unwritten(one)
            )),
            many => {
                let naming = match by_name {
                    true => format!(", with {NAME} for the last part of each place"),
                    false => String::new(),
                };
                out.push_str(&format!(
                    "{pad}? {} times{naming}: {reason}{detail}\n",
                    many.len()
                ));
                let (places, counted) = match fold {
                    Some(_) => folded(many, &held),
                    None => (many.to_vec(), false),
                };
                out.push_str(&wrapped(&places, pad));
                if counted {
                    out.push_str(&format!("{pad}    (-v lists every collection)\n"));
                }
            }
        }
    }
    out
}

/// The notes of the short plan that may need a look, those with the same
/// reason as one entry: first the writes that wait for the reader, then
/// the notes of no recorded kind, then what the tenant does not have or
/// did not list. The groups have headings when there is more than the
/// middle one.
fn worth_a_look(plan: &Plan) -> String {
    let of = |wanted: Option<Quiet>| -> Vec<&String> {
        plan.notes
            .iter()
            .filter(|n| plan.quiet.get(*n).copied() == wanted)
            .collect()
    };
    let objects = |note: &str| match plan.quiet.get(note) {
        Some(Quiet::TenantLacksHeld(objects)) => Some(*objects),
        _ => None,
    };
    let lacks: Vec<&String> = plan
        .notes
        .iter()
        .filter(|n| {
            let kind = plan.quiet.get(*n);
            matches!(kind, Some(Quiet::TenantLacks | Quiet::TenantLacksHeld(_)))
        })
        .collect();
    let (held, other) = (of(Some(Quiet::HeldBack)), of(None));
    let all = held.len() + other.len() + lacks.len();
    if all == 0 {
        return String::new();
    }
    let mut out = format!("\nNotes worth a look ({all}):\n");
    if held.is_empty() && lacks.is_empty() {
        out.push_str(&listed(&other, "  ", None));
        return out;
    }
    let fold: &Unwritten = &objects;
    let groups = [
        (
            "Held back: a secret is missing, or the write names something this plan leaves out",
            held,
            None,
        ),
        ("Other notes", other, None),
        (
            "Not in the tenant or not listed by it, so not compared",
            lacks,
            Some(fold),
        ),
    ];
    let mut first = true;
    for (heading, notes, fold) in groups {
        if notes.is_empty() {
            continue;
        }
        if !std::mem::take(&mut first) {
            out.push('\n');
        }
        out.push_str(&format!("  {heading} ({}):\n", notes.len()));
        out.push_str(&listed(&notes, "    ", fold));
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
