use super::*;

/// The subject of a line about tenant-level config: `tenant <api>` or
/// `tenant <api>/<collection>`.
pub fn tenant_subject(api: &str, collection: Option<&str>) -> String {
    match collection {
        None => format!("tenant {}", printable(api)),
        Some(c) => format!("tenant {}/{c}", printable(api)),
    }
}

/// The folders a bound collection exists in, as text for a `?` line.
fn bound_folders(folders: &[&str]) -> String {
    let names: Vec<String> = folders.iter().map(|f| format!("`{f}`")).collect();
    let noun = if names.len() == 1 {
        "folder"
    } else {
        "folders"
    };
    format!("the {noun} {}", names.join(", "))
}

/// What a `?` line says about a selected collection that none of the
/// compared folders has.
pub fn not_served(collection: &str) -> String {
    let bound = client::collection_named(collection).map_or(&[][..], |(_, c)| c.list.bound_to);
    format!(
        "none of the compared folders has this collection (it exists only in {}), not compared",
        bound_folders(bound)
    )
}

/// The text of a `?` line for `Item::PredefinedNotCompared`, with its
/// subject; `None` for any other item.
pub fn predefined_not_compared<'a>(
    item: &Item,
    shown: &dyn Fn(&Which) -> &'a str,
) -> Option<String> {
    let Item::PredefinedNotCompared {
        side,
        folder_objects,
        snippets,
        tenant_objects,
    } = item
    else {
        return None;
    };
    let mut parts: Vec<String> = Vec::new();
    if *folder_objects > 0 {
        parts.push(format!(
            "{folder_objects} object(s) of predefined snippets in folders"
        ));
    }
    if *snippets > 0 {
        parts.push(format!("{snippets} predefined snippet(s)"));
    }
    if *tenant_objects > 0 {
        parts.push(format!("{tenant_objects} locked tenant-level object(s)"));
    }
    let list = match parts.as_slice() {
        [one] => one.clone(),
        [first, second] => format!("{first} and {second}"),
        _ => format!("{}, {}, and {}", parts[0], parts[1], parts[2]),
    };
    Some(format!(
        "predefined content: {} leaves out what SCM ships with, so the {list} that {} holds \
         are not compared (export with --with-predefined to compare them)",
        shown(side),
        shown(&other_side(*side))
    ))
}

/// The text of a `?` line for `Item::ShippedOnOneSide`, with its subject;
/// `None` for any other item.
pub fn shipped_on_one_side<'a>(item: &Item, shown: &dyn Fn(&Which) -> &'a str) -> Option<String> {
    let Item::ShippedOnOneSide { subject, why } = item else {
        return None;
    };
    Some(match why {
        OneSided::Locked { holder } => format!(
            "{subject}: {} holds it as its own object, and {} left it out as content SCM ships \
             with (it is predefined or locked there, or belongs to an object that is), so it is \
             not compared",
            shown(holder),
            shown(&other_side(*holder))
        ),
        OneSided::Unrecorded { side, count, why } => format!(
            "{subject}: {} left out what SCM ships with and does not record which objects of \
             this collection it left out ({}), so the {count} object(s) that only {} holds are \
             not compared; export {} again",
            shown(side),
            printable(why),
            shown(&other_side(*side)),
            shown(side)
        ),
        OneSided::Snippet { holder } => format!(
            "{subject}: {} holds it as a custom snippet, and {} leaves it out as a predefined \
             or read-only snippet, so its objects and their copies in folders are not compared",
            shown(holder),
            shown(&other_side(*holder))
        ),
        OneSided::ParentUnread {
            side,
            parent,
            count,
        } => format!(
            "{subject}: {} did not read this collection for `{}` (the API refused that listing \
             while it answered for other objects, which may be a passing failure), so the \
             {count} object(s) that {} holds there are not compared",
            shown(side),
            printable(parent),
            shown(&other_side(*side))
        ),
        OneSided::ParentOnlyUnread {
            side, collections, ..
        } => format!(
            "{subject}: only {} holds it, and the API refused to list {} for it when {} was \
             read, while it answered for other objects (which may be a passing failure), so \
             what belongs to it there is not known and is not compared: an import from {} \
             writes the object and what was read for it and nothing of those collections, and \
             an import into {} leaves this object alone; read {} again (export it again when \
             it is a snapshot)",
            shown(side),
            collections.join(", "),
            shown(side),
            shown(side),
            shown(side),
            shown(side)
        ),
        OneSided::NamesUnread { side, collection } => format!(
            "{subject}: names an object of `{collection}` that {} holds only by its id, because \
             {} did not read `{collection}` for every object it belongs to (the API refused a \
             listing), where {} names an object that was not read there, so the sides cannot be \
             compared in that reference; the object is not compared, also not in what else it \
             holds",
            shown(side),
            shown(side),
            shown(&other_side(*side))
        ),
        OneSided::OnlyNamesUnread {
            side, collection, ..
        } => format!(
            "{subject}: only {} holds it, and it names an object of `{collection}` by an id \
             where a name belongs, because {} did not read `{collection}` for every object it \
             belongs to (the API refused a listing), so it is not compared, and an import \
             neither creates nor deletes it; read {} again (export it again when it is a \
             snapshot), and the next run can compare it",
            shown(side),
            shown(side),
            shown(side)
        ),
    })
}

/// Why something was not compared, as the text after the subject of a `?`
/// line. `shown` gives the display name of a side.
pub fn why_not_compared<'a>(why: &Why, shown: &dyn Fn(&Which) -> &'a str) -> String {
    match why {
        Why::FolderSkipped(s) => format!(
            "skipped by the export of {} (the API listed no collection for it), \
                 not compared",
            shown(s)
        ),
        Why::FolderNotSelected(s) => format!(
            "not exported to {} (that export was limited with --folder), not compared",
            shown(s)
        ),
        Why::FolderInNoSnippetExport(s) => format!(
            "not exported to {} (that export was limited with --snippet and holds no folder), \
             not compared",
            shown(s)
        ),
        Why::FolderBeforeDiscovery(s) => format!(
            "not exported to {} (written before folder discovery, when an export \
                 covered only the folders it lists), not compared",
            shown(s)
        ),
        Why::Collection(NoData::Refused, s) => format!(
            "not available in {} (the API did not list it), not compared",
            shown(s)
        ),
        Why::Collection(NoData::NotExported, s) => format!(
            "not exported to {} (its manifest does not list this collection), \
                 not compared",
            shown(s)
        ),
        Why::Collection(NoData::NoFile, s) => format!(
            "no file in {} (its manifest is from before collections were listed, \
                 so the file was never written or is lost), not compared",
            shown(s)
        ),
        Why::OrderNotRecorded(Some(s)) => format!(
            "order not compared ({} was exported before rule order was kept; \
                 export it again)",
            shown(s)
        ),
        Why::OrderNotRecorded(None) => "order not compared (neither snapshot \
                                            records rule order; export them again)"
            .to_string(),
        Why::SnippetsNotConverted(s) => format!(
            "not in {}, which was converted from a Panorama config and holds no snippet, not \
             compared",
            shown(s)
        ),
        Why::SnippetsNotExported(s) => format!(
            "not exported to {} (written before snippet rules were exported), not compared",
            shown(s)
        ),
        Why::SnippetsNotSelected(s) => format!(
            "not exported to {} (it was limited with --collection to no rulebase, and when it \
             was written an export read only the rules of a snippet), not compared",
            shown(s)
        ),
        Why::SnippetNotHeld(s) => format!(
            "not exported to {} (the snippet is attached to no folder that export covers, and \
             that export did not read the snippets that are attached to none), not compared",
            shown(s)
        ),
        Why::SnippetSkipped(s) => format!(
            "not available in {} (the API did not list it), not compared",
            shown(s)
        ),
        Why::SnippetNotSelected(s) => format!(
            "not exported to {} (that export was limited with --snippet to other snippets), \
             not compared",
            shown(s)
        ),
        Why::SnippetOnNeitherSide => "neither side holds this snippet, not compared".to_string(),
        Why::SnippetCollectionNotExported(s) => format!(
            "not exported to {} (its snippets hold no file of this collection), not compared",
            shown(s)
        ),
        Why::SnippetCollectionsNotExported(s, lacks, of) => format!(
            "{lacks} of the {of} collections of a snippet are not exported to {} (it holds only \
             the rules of its snippets, or was limited with --collection), not compared",
            shown(s)
        ),
        Why::TenantNotExported(s) => format!(
            "not exported to {} (written before tenant-level config was exported, or limited \
             with --folder), not compared",
            shown(s)
        ),
        Why::TenantApiNotExported(s) => format!(
            "not exported to {} (its manifest does not list this API), not compared",
            shown(s)
        ),
        Why::TenantOlderForm(s) => format!(
            "{} was written by an older version, whose exports held only a part of these \
             objects, so they are not compared (export again to compare or import them)",
            shown(s)
        ),
        Why::TenantApiUnknown(s) => format!(
            "{} holds it, and this version of scmuggler does not know that API, not compared",
            shown(s)
        ),
        Why::OnlyInOther(s, n) => format!(
            "{n} object(s) that {} holds and {} lacks are not compared, because {} was converted \
             from {} and holds only what it converted",
            shown(&other_side(*s)),
            shown(s),
            shown(s),
            converted_source()
        ),
        Why::FolderRenamed(s, bound) => format!(
            "{} holds this folder under another name (--map-folder), and this collection \
             exists only in {}, not compared",
            shown(s),
            bound_folders(bound)
        ),
    }
}

/// The subject of a `?` line about snippet rules, escaped: every snippet,
/// one rule collection of every snippet, one snippet, or one rule
/// collection of one snippet.
pub fn snippet_subject(snippet: &Option<String>, collection: Option<&str>, why: &Why) -> String {
    if matches!(
        why,
        Why::SnippetCollectionsNotExported(..)
            | Why::SnippetsNotSelected(_)
            | Why::SnippetsNotConverted(_)
    ) {
        return "snippets".to_string();
    }
    match (snippet, collection) {
        (None, None) => "snippet rules".to_string(),
        (None, Some(c)) if client::collection_named(c).is_some_and(|(_, c)| c.is_ordered()) => {
            format!("snippet rules/{c}")
        }
        (None, Some(c)) => format!("snippets/{c}"),
        (Some(name), None) => format!("snippet {}", printable(name)),
        (Some(name), Some(c)) => format!("snippet {}/{c}", printable(name)),
    }
}

/// The report as text, every line included. Everything that comes from a
/// snapshot or a tenant goes through `printable`, so it cannot send escape
/// sequences to the terminal or reorder a line.
#[cfg(test)]
pub fn render(report: &Report) -> String {
    render_listing(report, true)
}

/// Whether a line is left out of the short form of the report: a `?` line
/// or a `=` line, which say what was not compared and what a folder above
/// or a snippet already provides, and change nothing. A `=` line of a
/// predefined or read-only provider stays, because it says that content
/// updates can change the provider.
fn listed_only(item: &Item) -> bool {
    matches!(
        item,
        Item::NotCompared { .. }
            | Item::NotHeld { .. }
            | Item::NotServed { .. }
            | Item::SnippetNotCompared { .. }
            | Item::TenantNotCompared { .. }
            | Item::PredefinedNotCompared { .. }
            | Item::ShippedOnOneSide { .. }
            | Item::Provided {
                same: true,
                locked: false,
                ..
            }
    )
}

/// The report as text. With `all` false (the default of the command), the
/// `?` and `=` lines are left out and a last line counts the differences and
/// what was left out; `-v` gives `all`.
pub fn render_listing(report: &Report, all: bool) -> String {
    let shown = |side: &Which| match side {
        Which::A => report.a.0.as_str(),
        Which::B => report.b.0.as_str(),
    };
    let mut out = format!(
        "--- {} (tsg {})\n+++ {} (tsg {})\n",
        report.a.0,
        printable(&report.a.1),
        report.b.0,
        printable(&report.b.1)
    );
    let label = |place: &Place, key: &Key| {
        format!(
            "{}/{}/{}",
            place.shown(),
            place.collection,
            key.label(place.listed())
        )
    };
    let at = |position: &Option<Position>, was: &str| match position {
        None => String::new(),
        Some(p) => {
            let above = match &p.after {
                None => "at the top".to_string(),
                Some(label) => format!("after {label}"),
            };
            format!(" [{was}position {} of {}, {above}]", p.index, p.of)
        }
    };
    // An object without a name has a label that says nothing, so its
    // content is printed under the line.
    let body = |place: &Place, key: &Key, value: &Value, sign: char| -> String {
        let secrets = secret_paths(place);
        match key.content {
            None => String::new(),
            Some(_) => yaml::emit(&snapshot::masked(&snapshot::disguised(value, secrets)))
                .lines()
                .map(|l| format!("  {sign}{}\n", printable(l)))
                .collect(),
        }
    };
    let indented = |text: &str, escape: bool| -> String {
        text.lines()
            .map(|l| match escape {
                true => format!("  {}\n", printable(l)),
                false => format!("  {l}\n"),
            })
            .collect()
    };
    for item in &report.items {
        if !all && listed_only(item) {
            continue;
        }
        match item {
            Item::NotCompared {
                folder,
                collection,
                why,
            } => {
                let subject = match collection {
                    None => printable(folder),
                    Some(c) => format!("{}/{c}", printable(folder)),
                };
                let reason = why_not_compared(why, &shown);
                out.push_str(&format!("? {subject}: {reason}\n"));
            }
            Item::NotHeld { collection } => {
                out.push_str(&format!("? {collection}: {NOT_HELD}\n"));
            }
            Item::PredefinedNotCompared { .. } => {
                let line = predefined_not_compared(item, &shown).unwrap_or_default();
                out.push_str(&format!("? {line}\n"));
            }
            Item::ShippedOnOneSide { .. } => {
                let line = shipped_on_one_side(item, &shown).unwrap_or_default();
                out.push_str(&format!("? {line}\n"));
            }
            Item::NotServed { collection } => {
                out.push_str(&format!("? {collection}: {}\n", not_served(collection)));
            }
            Item::SnippetNotCompared {
                snippet,
                collection,
                why,
            } => {
                let reason = why_not_compared(why, &shown);
                let subject = snippet_subject(snippet, *collection, why);
                out.push_str(&format!("? {subject}: {reason}\n"));
            }
            Item::TenantNotCompared {
                api,
                collection,
                why,
            } => {
                let reason = why_not_compared(why, &shown);
                out.push_str(&format!(
                    "? {}: {reason}\n",
                    tenant_subject(api, *collection)
                ));
            }
            Item::FolderOnlyIn { folder, side } => {
                out.push_str(&format!(
                    "folder {} is only in {}\n",
                    printable(folder),
                    shown(side)
                ));
            }
            Item::Added {
                place,
                key,
                value,
                position,
            } => {
                out.push_str(&format!("A {}{}\n", label(place, key), at(position, "")));
                out.push_str(&body(place, key, value, '+'));
            }
            Item::Deleted {
                place,
                key,
                value,
                position,
            } => {
                out.push_str(&format!(
                    "D {}{}\n",
                    label(place, key),
                    at(position, "was ")
                ));
                out.push_str(&body(place, key, value, '-'));
            }
            Item::Modified {
                place,
                key,
                before,
                after,
            } => {
                out.push_str(&format!("M {}\n", label(place, key)));
                let secrets = secret_paths(place);
                let (before, after) = (
                    snapshot::disguised(before, secrets),
                    snapshot::disguised(after, secrets),
                );
                let (before, after) = snapshot::shown_pair(&before, &after);
                let text =
                    linediff::unified(&yaml::emit(&before), &yaml::emit(&after), CONTEXT_LINES);
                out.push_str(&indented(&text, true));
            }
            Item::Provided {
                place,
                key,
                value,
                by,
                by_collection,
                side,
                same,
                locked,
                named_by,
                names_other,
                ..
            } => {
                let label = label(place, key);
                let at = provided_by(by, *locked);
                if let Some(objects) = names_other {
                    out.push_str(&format!(
                        "~ {label}: {at} has a rule of this name with the same content, {}; \
                         an import plans it like any rule of this folder unless --use-inherited \
                         is given\n",
                        names_other_text(objects)
                    ));
                } else if *same {
                    out.push_str(&format!(
                        "= {label}: already provided by {at} with the same content\n"
                    ));
                } else if *by_collection != place.collection {
                    out.push_str(&format!(
                        "~ {label}: {at} has an object of this name in {by_collection}, and the \
                         API refuses a name that {by_collection} holds in the same folder (across \
                         folders this was not tried), so it cannot be created here\n"
                    ));
                    out.push_str(&named_by_line(named_by));
                } else {
                    let c = client::collection_named(place.collection).map(|(_, c)| c);
                    let rule = c.is_some_and(|c| c.is_ordered());
                    if rule {
                        out.push_str(&format!(
                            "~ {label}: {at} has a rule of this name with other content, which \
                             the tenant evaluates above this folder's own rules, so the converted \
                             rule's policy is not in the tenant\n"
                        ));
                    } else {
                        out.push_str(&format!(
                            "~ {label}: {at} has this object with other content, and creating \
                             it here would override it\n"
                        ));
                    }
                    out.push_str(&named_by_line(named_by));
                    let form = |v: &Value| match c {
                        Some(c) => written_form(c, v).unwrap_or_else(|| v.clone()),
                        None => v.clone(),
                    };
                    let ours = form(value);
                    let theirs = without_server_defaults(place.collection, &form(by), &ours);
                    let (before, after) = match side {
                        Which::A => (ours, theirs),
                        Which::B => (theirs, ours),
                    };
                    let (before, after) = snapshot::shown_pair(&before, &after);
                    let text =
                        linediff::unified(&yaml::emit(&before), &yaml::emit(&after), CONTEXT_LINES);
                    out.push_str(&indented(&text, true));
                }
            }
            Item::OrderChanged {
                place,
                before,
                after,
            } => {
                out.push_str(&format!(
                    "O {}/{}: order changed\n",
                    place.shown(),
                    place.collection
                ));
                let text = linediff::unified(&before.concat(), &after.concat(), CONTEXT_LINES);
                out.push_str(&indented(&text, false));
            }
        }
    }
    if !all {
        out.push_str(&short_summary(report));
        return out;
    }
    match (
        report.differences(),
        report.not_compared(),
        report.provided(),
    ) {
        (0, 0, 0) => out.push_str("no differences\n"),
        (0, n, p) => {
            let mut parts = Vec::new();
            if p > 0 {
                parts.push(format!("{p} provided by a folder above"));
            }
            if n > 0 {
                parts.push(format!("{n} marked `?` not compared"));
            }
            out.push_str(&format!(
                "no differences in what was compared; {}\n",
                parts.join(", ")
            ));
        }
        _ => {}
    }
    out
}

/// The last line of the short form of the report: the number of
/// differences, and what the short form left out with the flag that lists
/// it.
fn short_summary(report: &Report) -> String {
    let n = report.not_compared();
    // A folder only one side has is counted only when none of its objects
    // is: its objects are the differences, and an empty one is one.
    let listed = |folder: &str| {
        report.items.iter().any(|i| match i {
            Item::Added { place, .. } | Item::Deleted { place, .. } => {
                place.scope == Scope::Folder && place.folder == folder
            }
            _ => false,
        })
    };
    let covered = report
        .items
        .iter()
        .filter(|i| matches!(i, Item::FolderOnlyIn { folder, .. } if listed(folder)))
        .count();
    let d = report.differences() - covered;
    let p = report.items.iter().filter(|i| listed_only(i)).count() - n;
    let mut left_out = Vec::new();
    if p > 0 {
        left_out.push(format!("{p} already provided"));
    }
    if n > 0 {
        left_out.push(format!("{n} marked `?` not compared"));
    }
    let hidden = match left_out.is_empty() {
        true => String::new(),
        false => format!("{} (-v lists them)", left_out.join(", ")),
    };
    match (d, hidden.is_empty()) {
        (0, true) => "no differences\n".to_string(),
        (0, false) => format!("no differences in what was compared; {hidden}\n"),
        (d, true) => format!("{d} difference(s)\n"),
        (d, false) => format!("{d} difference(s); {hidden}\n"),
    }
}

/// The line under a `~` line that names the converted objects that name
/// the object, which an import holds back with it; empty when none does.
fn named_by_line(names: &[String]) -> String {
    if names.is_empty() {
        return String::new();
    }
    format!(
        "  named by {}, which an import holds back too unless --use-inherited is given\n",
        short_names(names, 5)
    )
}

/// At most `most` names in backticks, escaped, and a count of the rest.
pub fn short_names(names: &[String], most: usize) -> String {
    let mut shown: Vec<String> = names
        .iter()
        .take(most)
        .map(|n| format!("`{}`", printable(n)))
        .collect();
    if names.len() > most {
        shown.push(format!("and {} more", names.len() - most));
    }
    shown.join(", ")
}

/// Why a rule the other side holds with the same content is not taken as
/// provided (`Item::Provided::names_other`).
pub fn names_other_text(objects: &[OtherObject]) -> String {
    if objects.is_empty() {
        return "but a rule above it in this folder is not taken as provided".to_string();
    }
    let mut parts = Vec::new();
    let other: Vec<String> = objects
        .iter()
        .filter(|o| !o.partner())
        .map(|o| format!("`{}` ({})", printable(&o.name), o.collection))
        .collect();
    if !other.is_empty() {
        parts.push(format!(
            "{}, which the tenant holds with other content than the converted one",
            other.join(", ")
        ));
    }
    for o in objects.iter().filter(|o| o.partner()) {
        parts.push(format!(
            "`{}`, which the tenant holds in {} where the converted one is in {}",
            printable(&o.name),
            o.held_in,
            o.collection
        ));
    }
    format!(
        "but it names {}, so the tenant's rule does not mean the same",
        parts.join(", and ")
    )
}

/// Where the object of an `Item::Provided` is defined, as its line says it.
/// An object of a predefined or read-only snippet (`locked`) can change
/// with a content update of the tenant.
pub fn provided_by(by: &Value, locked: bool) -> String {
    match (by["snippet"].as_str(), by["folder"].as_str()) {
        (Some(snippet), _) if locked => format!(
            "snippet `{}` (predefined; it can change with content updates)",
            printable(snippet)
        ),
        (Some(snippet), _) => format!("snippet `{}`", printable(snippet)),
        (None, Some(folder)) => format!("folder `{}`", printable(folder)),
        (None, None) => "a folder above".to_string(),
    }
}

/// The unified diff of a converted object (`-`) against the object the
/// tenant provides in its place (`+`), both as a write sends them, indented
/// and escaped for a terminal.
pub fn provided_diff(collection: &str, converted: &Value, tenants: &Value) -> String {
    let c = client::collection_named(collection).map(|(_, c)| c);
    let form = |v: &Value| match c {
        Some(c) => written_form(c, v).unwrap_or_else(|| v.clone()),
        None => v.clone(),
    };
    let ours = form(converted);
    let theirs = without_server_defaults(collection, &form(tenants), &ours);
    let (ours, theirs) = snapshot::shown_pair(&ours, &theirs);
    let text = linediff::unified(&yaml::emit(&ours), &yaml::emit(&theirs), CONTEXT_LINES);
    text.lines()
        .map(|l| format!("  {}\n", printable(l)))
        .collect()
}
