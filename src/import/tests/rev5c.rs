//! Review of the quieter short plan and of what names an object a side
//! did not read (`rev5c`). The tests named `rev5c_ok_*` are controls.

use super::item_26::{set, Edit};
use super::revrel::{lan_of_the_second, lines, none, own_ids, tenant, tenant_per, two_sites};
use super::*;

const NOTHING: &str = r#"{"count":0,"items":[]}"#;
const ABSENT: &str = "not available in tenant:lab (the API did not list it), not compared";
const LACKS: &str = "  Not in the tenant or not listed by it, so not compared";

type Refuse<'a> = &'a dyn Fn(&str, usize) -> bool;
type Change<'a> = &'a dyn Fn(&str, usize, String) -> String;

/// Exports with `snap` and plans the import into a tenant read with
/// `live`, in the full form.
fn plan(
    tag: &str,
    snap: (Vec<Edit>, Refuse, Change),
    live: (Vec<Edit>, Refuse, Change),
) -> (Result<()>, String) {
    let base = Scratch::new(&format!("rev5c-{tag}"));
    let (mut exporter, _) = tenant_per("sdwan", &snap.0, snap.1, snap.2);
    export::export(&mut exporter, "tsg-lab", &base.join("snap"), &[]).unwrap();
    let (importer, _) = tenant_per("sdwan", &live.0, live.1, live.2);
    let (result, out, _) = run_with(&base.join("snap"), &[], false, Some(importer));
    (result.map(|_| ()), out)
}

/// A second security zone, `zone-b`.
fn zone_b() -> Edit {
    (
        "securityzones",
        Box::new(|items| {
            let mut other = items[0].clone();
            set(&mut other, "name", json!("zone-b"));
            set(
                &mut other,
                "id",
                json!("00000000-0000-4000-8000-000000001043"),
            );
            items.push(other);
        }),
    )
}

/// The second site has no zone entry.
fn no_zone_of_the_second(name: &str, n: usize, body: String) -> String {
    match name == "site-securityzones" && n == 1 {
        true => NOTHING.to_string(),
        false => own_ids(name, n, body),
    }
}

/// The zone entry of the second site is the one of `zone-b`.
fn zone_b_of_the_second(name: &str, n: usize, body: String) -> String {
    let body = own_ids(name, n, body);
    match name == "site-securityzones" && n == 1 {
        true => body.replace("-000000001042", "-000000001043"),
        false => body,
    }
}

const ENTRY: &str = "tenant sdwan/site-securityzones/zone-b (example-sites-two)";
const ZONE_B: &str = "tenant sdwan/securityzones/zone-b";

/// Control: the tenant holds a zone and its entry at the second site, and
/// the snapshot holds neither. With every listing read, both are deleted,
/// the entry first.
#[test]
fn rev5c_ok_a_zone_and_its_entry_that_only_the_tenant_holds_are_deleted() {
    let (result, out) = plan(
        "zone-read",
        (vec![two_sites()], &none, &no_zone_of_the_second),
        (vec![two_sites(), zone_b()], &none, &zone_b_of_the_second),
    );
    assert!(result.is_ok(), "{result:?}");
    let deletes = lines(&out, "delete tenant sdwan/");
    assert_eq!(
        deletes,
        [format!("delete {ENTRY}"), format!("delete {ZONE_B}")],
        "{out}"
    );
}

/// The same, and the tenant read could not list the LAN networks of the
/// second site, so the entry holds the id of its network and is left
/// alone with a `?` line (`OneSided::OnlyNamesUnread`). The entry still
/// names `zone-b`, whose delete then finds a referrer that stays, and the
/// plan fails with one problem: a listing that the API refused once makes
/// the whole import fail, the problem line says to change the snapshot's
/// source, which does not hold the entry, and the `?` line that gives the
/// refused listing as the reason is never printed, because a failed plan
/// prints no notes. Before the change the entry was deleted like any
/// other. The delete of `zone-b` must be left with a note, or the entry
/// deleted (a delete carries no body, so no id goes anywhere).
#[test]
fn rev5c_a_delete_that_a_left_alone_object_names_does_not_fail_the_plan() {
    let (result, out) = plan(
        "zone-unread",
        (vec![two_sites()], &none, &no_zone_of_the_second),
        (
            vec![two_sites(), zone_b()],
            &lan_of_the_second,
            &zone_b_of_the_second,
        ),
    );
    assert!(
        result.is_ok(),
        "a refused listing of one site fails the whole plan: {result:?}"
    );
    // Whatever is planned, the entry is not left while its zone goes.
    let entry_goes = out.contains(&format!("delete {ENTRY}"));
    let zone_goes = out.contains(&format!("delete {ZONE_B}"));
    assert!(entry_goes || !zone_goes, "{out}");
}

/// What the fix does in that case: the zone is left alone with a line
/// that names the entry and the listing the API refused, and nothing
/// tells the user to change the snapshot's source.
#[test]
fn what_an_object_left_for_a_refused_listing_names_is_left_with_a_line() {
    let (result, out) = plan(
        "zone-unread-line",
        (vec![two_sites()], &none, &no_zone_of_the_second),
        (
            vec![two_sites(), zone_b()],
            &lan_of_the_second,
            &zone_b_of_the_second,
        ),
    );
    assert!(result.is_ok(), "{result:?}");
    assert!(lines(&out, "delete tenant sdwan/").is_empty(), "{out}");
    let told = lines(&out, &format!("? {ZONE_B}: "));
    assert_eq!(told.len(), 1, "{out}");
    assert!(
        told[0].contains(&format!("still named by {ENTRY}")),
        "{out}"
    );
    assert!(
        told[0].contains("tenant:lab did not list `site-lannetworks`"),
        "{out}"
    );
    assert!(told[0].contains("left alone too"), "{out}");
    assert!(!out.contains("snapshot's source"), "{out}");
}

/// The same for what belongs to a parent that is left alone: the tenant
/// alone holds the second site, whose WAN interfaces it could not list,
/// and a zone that the site's entry names. The site stays, its entry
/// stays with it, and the zone stays with a line; the plan does not fail.
#[test]
fn what_the_parts_of_a_parent_left_for_a_refused_listing_name_is_left_too() {
    let wan = |c: &str, n: usize| c == "site-waninterfaces" && n == 1;
    let (result, out) = plan(
        "zone-of-a-left-site",
        (Vec::new(), &none, &own_ids),
        (vec![two_sites(), zone_b()], &wan, &zone_b_of_the_second),
    );
    assert!(result.is_ok(), "{result:?}\n{out}");
    assert!(lines(&out, "delete tenant sdwan/").is_empty(), "{out}");
    let told = lines(&out, &format!("? {ZONE_B}: "));
    assert_eq!(told.len(), 1, "{out}");
    assert!(
        told[0].contains(&format!("still named by {ENTRY}")),
        "{out}"
    );
    assert!(
        told[0].contains("tenant:lab did not list `site-waninterfaces`"),
        "{out}"
    );
}

const SITE: &str = "tenant sdwan/sites/example-sites-two";

/// A site that only the snapshot holds, whose WAN interfaces the export
/// could not list, is created with everything that was read for it. The
/// line about it (`OneSided::ParentOnlyUnread`) has the site as its
/// subject and says "an import from <snapshot> does not create it", which
/// reads as "the site is not created", next to the create of that site.
#[test]
fn rev5c_the_line_of_a_parent_that_the_plan_creates_does_not_say_it_is_not_created() {
    let wan = |c: &str, n: usize| c == "site-waninterfaces" && n == 1;
    let (result, out) = plan(
        "site-created",
        (vec![two_sites()], &wan, &own_ids),
        (Vec::new(), &none, &own_ids),
    );
    assert!(result.is_ok(), "{result:?}");
    assert!(out.lines().any(|l| l == format!("create {SITE}")), "{out}");
    let told = lines(&out, &format!("? {SITE}: "));
    assert_eq!(told.len(), 1, "{out}");
    assert!(told[0].contains("site-waninterfaces"), "{out}");
    assert!(
        !told[0].contains("does not create it"),
        "the plan creates the site, and its line says: {}",
        told[0]
    );
}

/// The line of such a parent says what an import does write and how to
/// get the rest: by exporting the snapshot again.
#[test]
fn the_line_of_a_parent_the_snapshot_read_in_part_says_to_export_again() {
    let wan = |c: &str, n: usize| c == "site-waninterfaces" && n == 1;
    let (result, out) = plan(
        "site-again",
        (vec![two_sites()], &wan, &own_ids),
        (Vec::new(), &none, &own_ids),
    );
    assert!(result.is_ok(), "{result:?}");
    let told = lines(&out, &format!("? {SITE}: "));
    assert_eq!(told.len(), 1, "{out}");
    assert!(
        told[0].contains("writes the object and what was read for it"),
        "{out}"
    );
    assert!(told[0].contains("export it again"), "{out}");
}

/// Control: the same line for a site only the tenant holds is right: the
/// site is left alone, and nothing of it is deleted.
#[test]
fn rev5c_ok_a_parent_only_the_unread_tenant_holds_is_left_with_everything_below_it() {
    let wan = |c: &str, n: usize| c == "site-waninterfaces" && n == 1;
    let (result, out) = plan(
        "site-left",
        (Vec::new(), &none, &own_ids),
        (vec![two_sites()], &wan, &own_ids),
    );
    assert!(result.is_ok(), "{result:?}");
    assert!(lines(&out, "delete tenant sdwan/").is_empty(), "{out}");
    let told = lines(&out, &format!("? {SITE}: "));
    assert_eq!(told.len(), 1, "{out}");
    assert!(told[0].contains("leaves this object alone"), "{out}");
}

/// Control: with no listing refused on either side, the plan and the
/// notes of the same two tenants hold no line about anything unread.
#[test]
fn rev5c_ok_sides_that_read_everything_get_no_line_about_a_refused_listing() {
    let (result, out) = plan(
        "all-read",
        (vec![two_sites()], &none, &own_ids),
        (vec![two_sites()], &none, &own_ids),
    );
    assert!(result.is_ok(), "{result:?}");
    assert!(lines(&out, "refused").is_empty(), "{out}");
    assert!(lines(&out, "did not read").is_empty(), "{out}");
    assert!(out.contains("nothing to do"), "{out}");
}

fn noted(notes: &[(String, Option<Quiet>)]) -> Plan {
    let mut plan = plan_of(Vec::new());
    for (note, kind) in notes {
        plan.notes.push(note.clone());
        if let Some(kind) = kind {
            plan.quiet.insert(note.clone(), *kind);
        }
    }
    plan
}

/// The notes of the short plan, between its header and its last line.
fn notes_of(plan: &Plan) -> String {
    let short = render_brief(plan);
    let (_, rest) = short.split_once("\n\n").unwrap();
    let (notes, _) = rest.rsplit_once("\n\n").unwrap();
    format!("{notes}\n")
}

/// The tenant did not list five collections of a folder, and the snapshot
/// holds a tag in one of them, which this import therefore does not
/// write. The security review of item 43 had such notes taken out of the
/// counted ones, because they are about config of the snapshot that is
/// left out. The short plan now says `Shared (5 collections)`: the
/// collection that holds the unwritten tag is not named, as it was before
/// the change.
#[test]
fn rev5c_a_refused_collection_whose_objects_the_snapshot_holds_is_named_in_the_short_plan() {
    let mut target = manifest("tsg-lab", &["Shared"]);
    target.folders[0].unavailable = ["tags", "services", "schedules", "regions", "zones"]
        .iter()
        .map(|c| c.to_string())
        .collect();
    let live_side = side_with("tenant:lab", target, Vec::new());
    let tag = json!({"id": (id(1)), "name": "prod", "folder": "Shared", "color": "Red"});
    let snap = snap(&["Shared"], vec![("Shared", "tags", vec![tag])]);
    let plan = planned(&live_side, &snap);
    assert!(plan.ops.is_empty());
    let full = render(&plan);
    assert!(
        full.contains(&format!("? Shared/tags: {ABSENT}\n")),
        "{full}"
    );
    let short = render_brief(&plan);
    assert!(
        short.contains("Shared/tags"),
        "the snapshot's tag is not written, and the short plan does not name its collection:\n\
         {short}"
    );
}

/// The same plan in the short form, whole: the collection with the
/// snapshot's tag is named with the number of objects that are not
/// written, the four in which the snapshot holds nothing are a count,
/// and the kind survives a saved plan.
#[test]
fn a_refused_collection_with_snapshot_objects_is_named_with_their_number() {
    let mut target = manifest("tsg-lab", &["Shared"]);
    target.folders[0].unavailable = ["tags", "services", "schedules", "regions", "zones"]
        .iter()
        .map(|c| c.to_string())
        .collect();
    let live_side = side_with("tenant:lab", target, Vec::new());
    let tag = json!({"id": (id(1)), "name": "prod", "folder": "Shared", "color": "Red"});
    let snap = snap(&["Shared"], vec![("Shared", "tags", vec![tag])]);
    let plan = planned(&live_side, &snap);
    assert_eq!(
        notes_of(&plan),
        format!(
            "Notes worth a look (5):\n\
             {LACKS} (5):\n\
             \x20   ? 5 times: {ABSENT}\n\
             \x20       at Shared/tags (1 object(s) of the snapshot not written), Shared (4 collections)\n\
             \x20       (-v lists every collection)\n"
        )
    );
    let note = format!("Shared/tags: {ABSENT}");
    assert_eq!(plan.quiet.get(&note), Some(&Quiet::TenantLacksHeld(1)));
    let key = b"0123456789abcdef0123456789abcdef";
    let text = crate::planfile::encode(&plan, 1_000, key);
    assert!(text.contains("\"kind\":\"tenant_lacks_held\""), "{text}");
    let saved = crate::planfile::decode(&text, key).unwrap();
    assert_eq!(saved.plan.quiet, plan.quiet);
}

/// Control: the fold is a count per folder or API of one entry, and the
/// counts add up to the notes of the entry.
#[test]
fn rev5c_ok_the_folded_counts_add_up_to_the_notes_of_the_entry() {
    let mut texts: Vec<(String, Option<Quiet>)> = Vec::new();
    for c in ["a", "b", "c", "d"] {
        texts.push((format!("Shared/{c}: {ABSENT}"), Some(Quiet::TenantLacks)));
    }
    for c in ["a", "b", "c"] {
        texts.push((format!("Mid/{c}: {ABSENT}"), Some(Quiet::TenantLacks)));
    }
    texts.push((format!("Low: {ABSENT}"), Some(Quiet::TenantLacks)));
    texts.push(("Shared/x/y: other".to_string(), None));
    assert_eq!(
        notes_of(&noted(&texts)),
        format!(
            "Notes worth a look (9):\n\
             \x20 Other notes (1):\n\
             \x20   ? Shared/x/y: other\n\
             \n\
             {LACKS} (8):\n\
             \x20   ? 8 times: {ABSENT}\n\
             \x20       at Shared (4 collections), Mid/a, Mid/b, Mid/c, Low\n\
             \x20       (-v lists every collection)\n"
        )
    );
}

/// Control: an entry with the stand-in reads back to each note. A name
/// that is a word of the sentence, a name inside another word, and a name
/// next to punctuation all give the note they came from.
#[test]
fn rev5c_ok_an_entry_with_the_stand_in_reads_back_to_every_note() {
    let reason = |name: &str| {
        format!("the tenant holds {name}, and {name}.old or sub-{name} or {name}s is not the name")
    };
    let names = ["tenant", "the", "web", "name", "a b", "x, y", "not"];
    let texts: Vec<(String, Option<Quiet>)> = names
        .iter()
        .map(|n| (format!("F/tags/{n}: {}", reason(n)), None))
        .collect();
    let short = notes_of(&noted(&texts));
    let mut read_back: Vec<String> = Vec::new();
    let mut lines = short.lines().skip(1).peekable();
    while let Some(line) = lines.next() {
        let entry = line
            .strip_prefix("  ? ")
            .unwrap_or_else(|| panic!("{short}"));
        let Some((head, reason)) = entry.split_once(": ") else {
            panic!("{short}");
        };
        if !head.ends_with("for the last part of each place") {
            read_back.push(format!("{head}: {reason}"));
            continue;
        }
        let mut places = String::new();
        while let Some(more) = lines.next_if(|l| l.starts_with("      ")) {
            places.push_str(more.trim().trim_start_matches("at "));
            places.push(' ');
        }
        // No name of this test holds `, F/`.
        for place in places.trim().split(", F/") {
            let place = format!("F/{}", place.trim_start_matches("F/"));
            let name = place.rsplit_once('/').unwrap().1.to_string();
            read_back.push(format!("{place}: {}", reason.replace("<name>", &name)));
        }
    }
    let mut wanted: Vec<String> = texts.iter().map(|(t, _)| t.clone()).collect();
    wanted.sort();
    read_back.sort();
    assert_eq!(read_back, wanted, "{short}");
}

/// Control: two notes whose reasons differ in more than the name of
/// their object are two entries, also when one name is a word of the
/// other's reason.
#[test]
fn rev5c_ok_notes_that_differ_in_more_than_the_name_are_two_entries() {
    let texts = vec![
        (
            "F/tags/alpha: alpha is left, beta is kept".to_string(),
            None,
        ),
        ("F/tags/beta: beta is left, alpha is kept".to_string(), None),
        (
            "F/tags/gamma: gamma is left, delta is kept".to_string(),
            None,
        ),
    ];
    assert_eq!(
        notes_of(&noted(&texts)),
        "Notes worth a look (3):\n\
         \x20 ? F/tags/alpha: alpha is left, beta is kept\n\
         \x20 ? F/tags/beta: beta is left, alpha is kept\n\
         \x20 ? F/tags/gamma: gamma is left, delta is kept\n"
    );
}

/// Control: notes of one kind never show under the heading of another,
/// and a note with a kind the short plan counts is in no list.
#[test]
fn rev5c_ok_every_note_is_in_the_group_of_its_kind_and_in_no_other() {
    let kinds = [
        (None, "Other notes (1)"),
        (Some(Quiet::HeldBack), "Held back: "),
        (Some(Quiet::TenantLacks), "Not in the tenant or not listed"),
        (Some(Quiet::ByHand), "To do by hand in the product (1)"),
    ];
    let texts: Vec<(String, Option<Quiet>)> = kinds
        .iter()
        .enumerate()
        .map(|(i, (kind, _))| (format!("F/tags/note-{i}: reason {i}"), *kind))
        .chain([
            (
                "F/tags/quiet-a: there".to_string(),
                Some(Quiet::AlreadyThere),
            ),
            ("F/tags/quiet-b: gone".to_string(), Some(Quiet::NotCompared)),
        ])
        .collect();
    let short = render_brief(&noted(&texts));
    for (i, (_, heading)) in kinds.iter().enumerate() {
        let (_, after) = short
            .split_once(heading)
            .unwrap_or_else(|| panic!("{short}"));
        let group = after.split("\n\n").next().unwrap();
        for j in 0..kinds.len() {
            assert_eq!(group.contains(&format!("note-{j}")), i == j, "{short}");
        }
    }
    assert!(!short.contains("quiet-a") && !short.contains("quiet-b"));
    assert!(short.contains("Notes worth a look (3):"), "{short}");
    assert!(
        short.contains("Notes that need nothing done (2;"),
        "{short}"
    );
    assert!(short.ends_with("6 marked `?` not planned\n"), "{short}");
}

/// Control: a saved plan keeps each new kind, and a kind edited in the file
/// is refused (by the signature, before the kind is read).
#[test]
fn rev5c_ok_a_saved_plan_keeps_the_new_kinds_and_an_edited_kind_is_refused() {
    let key = b"0123456789abcdef0123456789abcdef";
    for (kind, word) in [
        (Quiet::HeldBack, "held_back"),
        (Quiet::TenantLacks, "tenant_lacks"),
    ] {
        let plan = noted(&[("F/tags/t: reason".to_string(), Some(kind))]);
        let text = crate::planfile::encode(&plan, 1_000, key);
        assert!(text.contains(&format!("\"kind\":\"{word}\"")), "{text}");
        let saved = crate::planfile::decode(&text, key).unwrap();
        assert_eq!(saved.plan.quiet, plan.quiet);
        // An edited kind breaks the signature before anything else.
        let edited = text.replace(word, "held_backwards");
        assert!(crate::planfile::decode(&edited, key).is_err());
    }
}

/// Fifty thousand notes: the short plan is made in time that does not
/// grow with the square of their number. The places of an entry about
/// data that was not compared are grouped by a linear search per place
/// (`folded`, new), and so are the reasons of the notes (`grouped` in
/// `entries`, as before the change): 3.7 s and 8.3 s in a debug build,
/// where the full plan takes 6 ms.
#[test]
fn rev5c_fifty_thousand_notes_are_listed_without_a_quadratic_step() {
    let n = 50_000;
    let lacks: Vec<(String, Option<Quiet>)> = (0..n)
        .map(|i| {
            let kind = Some(Quiet::TenantLacks);
            (format!("Folder{}/c{i}: {ABSENT}", i / 2), kind)
        })
        .collect();
    let plan = noted(&lacks);
    let started = std::time::Instant::now();
    let short = render_brief(&plan);
    let took = started.elapsed();
    assert!(short.contains(&format!("? {n} times: {ABSENT}")));
    assert!(
        took.as_millis() < 1_500,
        "{n} places of one entry: {took:?}"
    );
    let held: Vec<(String, Option<Quiet>)> = (0..n)
        .map(|i| {
            let text = format!("Shared/rules/r{i}: its `source` names `o{i}`, which is left out");
            (text, Some(Quiet::HeldBack))
        })
        .collect();
    let plan = noted(&held);
    let started = std::time::Instant::now();
    let short = render_brief(&plan);
    let took = started.elapsed();
    assert!(short.contains("Shared/rules/r49999: "));
    assert!(
        took.as_millis() < 1_500,
        "{n} notes of {n} reasons: {took:?}"
    );
}

/// Data profiles next to the fixture's: name, id, and the id of the
/// profile each names (`-` for none).
fn profiles(named: &'static [(&'static str, &'static str, &'static str)]) -> Edit {
    (
        "data-profiles",
        Box::new(move |items| {
            let one = items[0].clone();
            for (name, id, names) in named {
                let mut dup = one.clone();
                set(&mut dup, "name", json!(*name));
                set(&mut dup, "id", json!(*id));
                let rules = match names.parse::<u64>() {
                    Ok(names) => json!([{"rule_type": "multi_profile", "multi_profile": {
                        "data_profile_ids": [(names)], "operator_type": "or"}}]),
                    Err(_) => json!([]),
                };
                set(&mut dup, "detection_rules", rules);
                items.push(dup);
            }
        }),
    )
}

/// The file of the data profiles of a tenant with `named`.
fn file_of(tag: &str, named: &'static [(&'static str, &'static str, &'static str)]) -> String {
    let base = Scratch::new(&format!("rev5c-copies-{tag}"));
    let (mut exporter, _) = tenant("dlp", &[profiles(named)], &none);
    export::export(&mut exporter, "tsg-lab", &base.join("snap"), &[]).unwrap();
    let file = base.join("snap/tenant/dlp/data-profiles.yaml");
    std::fs::read_to_string(file).unwrap()
}

/// Three profiles of one name that name each other in a ring. Every round
/// of `ranks_by_own_names` leaves them tied, and the ids then decide the
/// numbers. A ring of three has a direction, so the same three profiles
/// under other ids give another file (`dup` names `dup (copy 2)` in one
/// and `dup (copy 3)` in the other), and a diff of two tenants with the
/// same config shows three changes.
#[test]
fn rev5c_copies_in_a_ring_of_three_get_the_same_numbers_under_any_ids() {
    let one = file_of(
        "ring-one",
        &[
            ("dup", "2002", "2003"),
            ("dup", "2003", "2004"),
            ("dup", "2004", "2002"),
        ],
    );
    let two = file_of(
        "ring-two",
        &[
            ("dup", "2002", "2004"),
            ("dup", "2004", "2003"),
            ("dup", "2003", "2002"),
        ],
    );
    assert!(one.contains("copy: 3"), "{one}");
    assert_eq!(one, two, "the same ring under other ids is another file");
}

/// Two profiles of one name that name nothing, and a third profile of
/// another name that names one of them. The ranks look only at what an
/// object names, never at what names it, so the two stay tied, the ids
/// decide which is the copy, and `user` names `dup` in one tenant and
/// `dup (copy 2)` in the other.
#[test]
fn rev5c_copies_that_another_object_tells_apart_get_the_same_numbers_under_any_ids() {
    let one = file_of(
        "named-one",
        &[
            ("dup", "2002", "-"),
            ("dup", "2003", "-"),
            ("user", "2004", "2002"),
        ],
    );
    let two = file_of(
        "named-two",
        &[
            ("dup", "2003", "-"),
            ("dup", "2002", "-"),
            ("user", "2004", "2003"),
        ],
    );
    assert!(one.contains("copy: 2"), "{one}");
    assert_eq!(
        one, two,
        "the same profiles under other ids are another file"
    );
}

/// Control: a ring of two and a self reference next to it are one file
/// under any ids, and so is the listing in another order.
#[test]
fn rev5c_ok_a_ring_of_two_next_to_a_self_reference_is_one_file_under_any_ids() {
    let files = [
        file_of(
            "mixed-one",
            &[
                ("dup", "2002", "2003"),
                ("dup", "2003", "2002"),
                ("dup", "2004", "2004"),
            ],
        ),
        file_of(
            "mixed-two",
            &[
                ("dup", "2004", "2002"),
                ("dup", "2003", "2003"),
                ("dup", "2002", "2004"),
            ],
        ),
        file_of(
            "mixed-three",
            &[
                ("dup", "2003", "2003"),
                ("dup", "2002", "2004"),
                ("dup", "2004", "2002"),
            ],
        ),
    ];
    assert!(files[0].contains("copy: 3"), "{}", files[0]);
    assert_eq!(files[0], files[1]);
    assert_eq!(files[0], files[2]);
}

/// A chain of copies: the first names itself and every other the one
/// before it, under `key`. `seen` is the same with the name for each id.
fn chain(n: usize) -> (Vec<Value>, Vec<Value>) {
    let item = |i: usize, names: String| {
        json!({"id": (format!("{}", 5000 + i)), "name": "dup", "type": "custom",
               "description": names})
    };
    let raw = (0..n).map(|i| item(i, format!("{}", 5000 + i.saturating_sub(1))));
    let seen = (0..n).map(|i| item(i, "dup".to_string()));
    (raw.collect(), seen.collect())
}

/// Control: a chain is numbered from its head on, whatever the order of
/// the listing, and the numbering ends.
#[test]
fn rev5c_ok_a_chain_of_copies_is_numbered_from_its_head() {
    let c = scope::api("dlp")
        .unwrap()
        .collection("data-profiles")
        .unwrap();
    let (mut raw, seen) = chain(40);
    c.number_copies_as(&mut raw, Some(&seen));
    let copy = |v: &Value| v.get("copy").and_then(Value::as_u64).unwrap_or(1);
    let forward: Vec<u64> = raw.iter().map(copy).collect();
    assert_eq!(forward, (1..=40).collect::<Vec<u64>>());
    let (mut raw, mut seen) = chain(40);
    raw.reverse();
    seen.reverse();
    c.number_copies_as(&mut raw, Some(&seen));
    let backward: Vec<u64> = raw.iter().map(copy).collect();
    assert_eq!(backward, (1..=40).rev().collect::<Vec<u64>>());
}

/// The rounds of `ranks_by_own_names` are one per link of the longest
/// chain, and each round sorts every object of the listing with a list of
/// its own: 3,000 copies in a chain take about 4 s in a debug build and
/// 10,000 take 45 s, where 10,000 copies that name nothing take 0.1 s.
#[test]
fn rev5c_a_long_chain_of_copies_is_numbered_in_time_that_does_not_grow_with_its_square() {
    let c = scope::api("dlp")
        .unwrap()
        .collection("data-profiles")
        .unwrap();
    let (mut raw, seen) = chain(3_000);
    let started = std::time::Instant::now();
    c.number_copies_as(&mut raw, Some(&seen));
    let took = started.elapsed();
    assert_eq!(raw[2_999].get("copy").and_then(Value::as_u64), Some(3_000));
    assert!(
        took.as_millis() < 1_000,
        "3,000 copies in a chain: {took:?}"
    );
}

/// Control: names of two characters are not folded (a word of the reason
/// is too easily one of them), a name inside a longer word is not the
/// name, and notes with more lines are not one entry with notes of one.
#[test]
fn rev5c_ok_short_names_parts_of_words_and_longer_notes_are_not_folded() {
    let texts = vec![
        ("F/tags/ab: the tag ab is odd".to_string(), None),
        ("F/tags/cd: the tag cd is odd".to_string(), None),
        ("F/tags/web: the web and webs".to_string(), None),
        ("F/tags/app: the app and apps".to_string(), None),
        ("F/tags/one: one differs".to_string(), None),
        ("F/tags/two: two differs\n  -a\n  +b".to_string(), None),
    ];
    assert_eq!(
        notes_of(&noted(&texts)),
        "Notes worth a look (6):\n\
         \x20 ? F/tags/ab: the tag ab is odd\n\
         \x20 ? F/tags/cd: the tag cd is odd\n\
         \x20 ? F/tags/web: the web and webs\n\
         \x20 ? F/tags/app: the app and apps\n\
         \x20 ? F/tags/one: one differs\n\
         \x20 ? F/tags/two: two differs (-v shows the difference)\n"
    );
}

/// Control: a line of places is as wide as a hundred characters and no
/// wider, and a first place that is longer than a line stays on the line
/// of `at`.
#[test]
fn rev5c_ok_a_line_of_places_is_a_hundred_characters_at_most() {
    // `      at ` is nine characters, and the comma after a place counts.
    let exact = format!("A/tags/{}", "x".repeat(100 - 9 - 7 - 1));
    let long = format!("A/tags/{}", "y".repeat(150));
    let texts = vec![
        (format!("{long}: left"), None),
        (format!("{exact}: left"), None),
        ("A/tags/t: left".to_string(), None),
    ];
    let short = notes_of(&noted(&texts));
    assert_eq!(
        short,
        format!(
            "Notes worth a look (3):\n\
             \x20 ? 3 times: left\n\
             \x20     at {long},\n\
             \x20        {exact},\n\
             \x20        A/tags/t\n"
        )
    );
    let texts = vec![
        ("A/tags/t: left".to_string(), None),
        (
            format!("A/tags/{}: left", "x".repeat(100 - 9 - 10 - 7 - 1)),
            None,
        ),
        ("A/tags/u: left".to_string(), None),
    ];
    let short = notes_of(&noted(&texts));
    let lines: Vec<&str> = short.lines().collect();
    assert_eq!(lines.len(), 4, "{short}");
    assert_eq!(lines[2].chars().count(), 100, "{short}");
    assert_eq!(lines[3], "         A/tags/u", "{short}");
}

/// A WAN network whose name is twelve digits, the form of an id.
fn network_of_digits() -> Edit {
    (
        "wannetworks",
        Box::new(|items| {
            let mut other = items[0].clone();
            set(&mut other, "name", json!("123456789012"));
            set(
                &mut other,
                "id",
                json!("00000000-0000-4000-8000-000000001603"),
            );
            items.push(other);
        }),
    )
}

/// The zone entry of the second site names the WAN network of digits.
fn zone_on_the_network_of_digits(name: &str, n: usize, body: String) -> String {
    let body = own_ids(name, n, body);
    match name == "site-securityzones" && n == 1 {
        true => body.replace("-00000000310c", "-000000001603"),
        false => body,
    }
}

const ZONE: &str = "tenant sdwan/site-securityzones/example-securityzones (example-sites-two)";

/// Control for the test of "an id where a name belongs": the export could
/// not list the LAN networks of the second site, and the zone entry of
/// that site names a WAN network whose name has the form of an id. The
/// snapshot read that network, so the name is a name, and the entry is
/// created like any other.
#[test]
fn rev5c_ok_a_name_in_the_form_of_an_id_that_the_side_read_is_no_id() {
    let (result, out) = plan(
        "digits",
        (
            vec![two_sites(), network_of_digits()],
            &lan_of_the_second,
            &zone_on_the_network_of_digits,
        ),
        (
            vec![two_sites(), network_of_digits()],
            &none,
            &no_zone_of_the_second,
        ),
    );
    assert!(result.is_ok(), "{result:?}");
    assert!(out.lines().any(|l| l == format!("create {ZONE}")), "{out}");
    assert!(
        out.contains("  +  - network_id: \"123456789012\"\n"),
        "{out}"
    );
    assert!(lines(&out, &format!("? {ZONE}: ")).is_empty(), "{out}");
}

fn short_run(snap: &Path, client: ScmClient) -> String {
    let mut client = Some(client);
    let mut connect = |_: &str| -> Result<(ScmClient, String)> {
        Ok((client.take().unwrap(), "tsg-lab".to_string()))
    };
    let limits = Limits {
        map_folders: &[],
        collections: &[],
        snippets: &[],
        with_predefined: false,
        override_inherited: false,
        use_inherited: false,
        brief: true,
        folders: &[],
        exact_folders: false,
    };
    let (mut out, mut notices) = (Vec::new(), Vec::new());
    run_saving(
        "lab",
        snap.to_str().unwrap(),
        &limits,
        Mode::DryRun,
        None,
        &mut connect,
        &mut out,
        &mut notices,
    )
    .unwrap();
    String::from_utf8(out).unwrap()
}

/// Control: the same snapshot, edited so that the entry names a network
/// that exists nowhere. That name has no form of an id, so the line about
/// an id is not the reason: the entry gets the note of a write that names
/// what the tenant will not have, and the short plan has it under the
/// writes that are held back.
#[test]
fn rev5c_ok_a_name_that_nothing_has_is_a_missing_reference_and_is_held_back() {
    let base = Scratch::new("rev5c-ghost");
    let edits = [two_sites(), network_of_digits()];
    let (mut exporter, _) = tenant_per(
        "sdwan",
        &edits,
        &lan_of_the_second,
        &zone_on_the_network_of_digits,
    );
    export::export(&mut exporter, "tsg-lab", &base.join("snap"), &[]).unwrap();
    let file = base.join("snap/tenant/sdwan/site-securityzones.yaml");
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("network_id: \"123456789012\""), "{text}");
    let text = text.replace("network_id: \"123456789012\"", "network_id: ghost-network");
    std::fs::write(&file, text).unwrap();
    let (importer, _) = tenant_per("sdwan", &edits, &none, &no_zone_of_the_second);
    let out = short_run(&base.join("snap"), importer);
    assert!(!out.contains("by an id where a name belongs"), "{out}");
    let (_, held) = out
        .split_once("\n  Held back: ")
        .unwrap_or_else(|| panic!("{out}"));
    let held = held.split("\n\n").next().unwrap();
    let note = format!(
        "? {ZONE}: names `ghost-network` of tenant sdwan/site-lannetworks, which the tenant \
         will not have"
    );
    assert!(held.contains(&note), "{out}");
}

/// Control: a parent both sides hold is not "only" on the side that did
/// not read below it. The tenant read could not list the WAN interfaces
/// of the second site, the snapshot holds that site without any, and no
/// line says that only the tenant holds the site.
#[test]
fn rev5c_ok_a_parent_both_sides_hold_is_not_called_one_only_the_unread_side_holds() {
    let wan = |c: &str, n: usize| c == "site-waninterfaces" && n == 1;
    let no_wan = |name: &str, n: usize, body: String| match name == "site-waninterfaces" && n == 1 {
        true => NOTHING.to_string(),
        false => own_ids(name, n, body),
    };
    let (result, out) = plan(
        "both-hold",
        (vec![two_sites()], &none, &no_wan),
        (vec![two_sites()], &wan, &own_ids),
    );
    assert!(result.is_ok(), "{result:?}");
    assert!(
        lines(&out, "holds it, and the API refused").is_empty(),
        "{out}"
    );
    assert!(lines(&out, "delete tenant sdwan/").is_empty(), "{out}");
}

/// Control: a copy that names itself comes before a copy of the same
/// text that names an object of another collection (an id that no object
/// of its own collection has), under any ids.
#[test]
fn rev5c_ok_a_copy_that_names_itself_is_told_from_one_that_names_another_collection() {
    let c = scope::api("dlp")
        .unwrap()
        .collection("data-profiles")
        .unwrap();
    let item = |id: &str, names: &str| json!({"id": id, "name": "dup", "type": "custom", "description": names});
    for (own, other) in [("5001", "5002"), ("5002", "5001")] {
        let mut raw = vec![item(other, "9999"), item(own, own)];
        let seen = vec![item(other, "dup"), item(own, "dup")];
        c.number_copies_as(&mut raw, Some(&seen));
        let copies: Vec<Option<u64>> = raw
            .iter()
            .map(|v| v.get("copy").and_then(Value::as_u64))
            .collect();
        assert_eq!(copies, [Some(2), None], "own id {own}");
    }
}

/// Review of the fixes after release reviews 4 and 5. The export could not
/// list the security zones of the second site (one refused listing), so
/// the comparison has one line for them and the import leaves the
/// tenant's entries there alone. The tenant holds a zone the snapshot
/// lacks, named by such an entry. The plan then fails with "cannot delete
/// zone-b: still named by ..., remove the reference in the snapshot's
/// source", although the snapshot's source is not what names it: the fix
/// for a refused listing of the tenant (`Deletes::unread`) does not know
/// the parents the snapshot did not read. The zone must be left with a
/// note, as in the other direction.
#[test]
fn rev6b_a_listing_the_export_could_not_read_does_not_fail_the_plan() {
    let entries = |c: &str, n: usize| c == "site-securityzones" && n == 1;
    let (result, out) = plan(
        "rev6b-snap-unread",
        (vec![two_sites()], &entries, &own_ids),
        (vec![two_sites(), zone_b()], &none, &zone_b_of_the_second),
    );
    assert!(
        result.is_ok(),
        "one refused listing of the export fails the whole import: {result:?}"
    );
    assert!(lines(&out, "delete tenant sdwan/").is_empty(), "{out}");
}
