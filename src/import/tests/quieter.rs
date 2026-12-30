//! The groups, the folding, and the wrapping of the notes in the short
//! plan. The full plan (`render`) is pinned next to each short one, because
//! it must stay as it was.
use super::*;

const HELD: &str =
    "  Held back: a secret is missing, or the write names something this plan leaves out";
const LACKS: &str = "  Not in the tenant or not listed by it, so not compared";
const SECRET: &str = "it holds a secret that the snapshot does not have in a form that can be \
                      sent, so a write would be incomplete; not planned (create or change it by \
                      hand)";
const ABSENT: &str = "not available in tenant:lab (the API did not list it), not compared";

fn noted(notes: &[(&str, Option<Quiet>)]) -> Plan {
    let mut plan = plan_of(Vec::new());
    for (note, kind) in notes {
        plan.notes.push(note.to_string());
        if let Some(kind) = kind {
            plan.quiet.insert(note.to_string(), *kind);
        }
    }
    plan
}

/// The part of the short plan between its header and its closing lines.
fn notes_of(plan: &Plan) -> String {
    let short = render_brief(plan);
    let (_, rest) = short
        .split_once("\n\n")
        .unwrap_or_else(|| panic!("{short}"));
    let (notes, _) = rest
        .rsplit_once("\n\n")
        .unwrap_or_else(|| panic!("{short}"));
    format!("{notes}\n")
}

/// The full plan holds every note on a line of its own, as before.
fn full_is_every_note(plan: &Plan) {
    let lines: String = plan.notes.iter().map(|n| format!("? {n}\n")).collect();
    assert_eq!(
        render(plan),
        format!(
            "import snap (tsg tsg-src) into tenant:lab (tsg tsg-lab)\n{lines}nothing to do in \
             what was planned; {} marked `?` not planned\n",
            plan.notes.len()
        )
    );
}

#[test]
fn many_notes_of_one_reason_are_one_entry_with_every_place_in_wrapped_lines() {
    let places: Vec<String> = (1..=14)
        .map(|n| format!("Remote Networks/ike-gateways/gateway-number-{n}: {SECRET}"))
        .collect();
    let notes: Vec<(&str, Option<Quiet>)> = places.iter().map(|p| (p.as_str(), None)).collect();
    let plan = noted(&notes);
    assert_eq!(
        notes_of(&plan),
        format!(
            "Notes worth a look (14):\n\
             \x20 ? 14 times: {SECRET}\n\
             \x20     at Remote Networks/ike-gateways/gateway-number-1,\n\
             \x20        Remote Networks/ike-gateways/gateway-number-2,\n\
             \x20        Remote Networks/ike-gateways/gateway-number-3,\n\
             \x20        Remote Networks/ike-gateways/gateway-number-4,\n\
             \x20        Remote Networks/ike-gateways/gateway-number-5,\n\
             \x20        Remote Networks/ike-gateways/gateway-number-6,\n\
             \x20        Remote Networks/ike-gateways/gateway-number-7,\n\
             \x20        Remote Networks/ike-gateways/gateway-number-8,\n\
             \x20        Remote Networks/ike-gateways/gateway-number-9,\n\
             \x20        Remote Networks/ike-gateways/gateway-number-10,\n\
             \x20        Remote Networks/ike-gateways/gateway-number-11,\n\
             \x20        Remote Networks/ike-gateways/gateway-number-12,\n\
             \x20        Remote Networks/ike-gateways/gateway-number-13,\n\
             \x20        Remote Networks/ike-gateways/gateway-number-14\n"
        )
    );
    assert!(render_brief(&plan)
        .ends_with("\nnothing to do in what was planned; 14 marked `?` not planned\n"));
    full_is_every_note(&plan);
}

/// A place longer than a line is a line of its own and is never cut.
#[test]
fn a_place_longer_than_a_line_is_not_cut() {
    let long = "x".repeat(120);
    let a = format!("A/tags/{long}: never written");
    let plan = noted(&[("A/tags/t1: never written", None), (a.as_str(), None)]);
    assert_eq!(
        notes_of(&plan),
        format!(
            "Notes worth a look (2):\n\
             \x20 ? 2 times: never written\n\
             \x20     at A/tags/t1,\n\
             \x20        A/tags/{long}\n"
        )
    );
}

#[test]
fn notes_that_differ_only_in_the_name_of_their_object_are_one_entry() {
    let marker = |place: &str, name: &str, verb: &str| {
        format!(
            "{place}/{name}: marks where the rules of the snippet {name} sit in this rulebase, \
             so it is not {verb}"
        )
    };
    let texts = [
        marker("Shared/nat-rules", "DNS-Best-Practice", "deleted"),
        marker("Shared/nat-rules", "office365", "deleted"),
        "Shared/tags/t: never written".to_string(),
        marker("All/nat-rules", "default", "deleted"),
        marker("All/nat-rules", "default-2", "created"),
        // Too short to be told from a word, and a name inside a word.
        marker("All/nat-rules", "it", "deleted"),
        "All/nat-rules/rule: the rulebase is not checked for overrules".to_string(),
    ];
    let notes: Vec<(&str, Option<Quiet>)> = texts.iter().map(|t| (t.as_str(), None)).collect();
    let plan = noted(&notes);
    assert_eq!(
        notes_of(&plan),
        "Notes worth a look (7):\n\
         \x20 ? 3 times, with <name> for the last part of each place: marks where the rules of \
         the snippet <name> sit in this rulebase, so it is not deleted\n\
         \x20     at Shared/nat-rules/DNS-Best-Practice, Shared/nat-rules/office365, \
         All/nat-rules/default\n\
         \x20 ? Shared/tags/t: never written\n\
         \x20 ? All/nat-rules/default-2: marks where the rules of the snippet default-2 sit in \
         this rulebase, so it is not created\n\
         \x20 ? All/nat-rules/it: marks where the rules of the snippet it sit in this rulebase, \
         so it is not deleted\n\
         \x20 ? All/nat-rules/rule: the rulebase is not checked for overrules\n"
    );
    full_is_every_note(&plan);
}

/// A reason that already holds the stand-in is never folded, so an entry
/// can always be read back.
#[test]
fn a_reason_that_holds_the_stand_in_is_left_as_it_is() {
    let plan = noted(&[
        ("A/tags/one: the tag one or <name> is odd", None),
        ("A/tags/two: the tag two or <name> is odd", None),
    ]);
    assert_eq!(
        notes_of(&plan),
        "Notes worth a look (2):\n\
         \x20 ? A/tags/one: the tag one or <name> is odd\n\
         \x20 ? A/tags/two: the tag two or <name> is odd\n"
    );
}

fn one_of_each() -> Plan {
    let absent = |place: &str| format!("{place}: {ABSENT}");
    let mut texts: Vec<(String, Option<Quiet>)> = Vec::new();
    for c in [
        "groups",
        "sites",
        "network-segments",
        "subnets",
        "custom-attributes",
    ] {
        texts.push((absent(&format!("tenant iot/{c}")), Some(Quiet::TenantLacks)));
    }
    texts.push((
        format!("Shared/ike-gateways/gw: {SECRET}"),
        Some(Quiet::HeldBack),
    ));
    for c in ["ca-certs", "edls", "custom-fqdns", "profiles"] {
        texts.push((
            absent(&format!("tenant adns/{c}")),
            Some(Quiet::TenantLacks),
        ));
    }
    texts.push((
        "Shared/ipsec-tunnels/t: its `auto_key.ike_gateway.name` names `gw`, which this plan \
         does not create; so this create is not planned either"
            .to_string(),
        Some(Quiet::HeldBack),
    ));
    texts.push((
        absent("tenant compliance/definitions"),
        Some(Quiet::TenantLacks),
    ));
    texts.push((
        "Colo Connect: skipped by the export of tenant:lab (the API listed no collection for \
         it), not compared"
            .to_string(),
        Some(Quiet::TenantLacks),
    ));
    texts.push((absent("Shared/qos-profiles"), Some(Quiet::TenantLacks)));
    texts.push((
        "Mobile Users/security-rules: the order of the rules differs".to_string(),
        None,
    ));
    texts.push((
        "A/rules/r9: uses the tenant's object:\n  -old\n  +new".to_string(),
        None,
    ));
    texts.push((
        "A/addresses: 2 object(s) the tenant already has".to_string(),
        Some(Quiet::AlreadyThere),
    ));
    texts.push((
        "B/zones: not compared".to_string(),
        Some(Quiet::NotCompared),
    ));
    texts.push((
        "tenant dlp/edm-datasets/d: scmuggler never creates an EDM dataset. By hand: upload it"
            .to_string(),
        Some(Quiet::ByHand),
    ));
    let notes: Vec<(&str, Option<Quiet>)> = texts.iter().map(|(t, k)| (t.as_str(), *k)).collect();
    noted(&notes)
}

#[test]
fn the_notes_are_under_headings_by_what_the_reader_must_do() {
    let plan = one_of_each();
    assert_eq!(
        render_brief(&plan),
        format!(
            "import snap (tsg tsg-src) into tenant:lab (tsg tsg-lab)\n\
             \n\
             Notes worth a look (16):\n\
             {HELD} (2):\n\
             \x20   ? Shared/ike-gateways/gw: {SECRET}\n\
             \x20   ? Shared/ipsec-tunnels/t: its `auto_key.ike_gateway.name` names `gw`, which \
             this plan does not create; so this create is not planned either\n\
             \n\
             \x20 Other notes (2):\n\
             \x20   ? Mobile Users/security-rules: the order of the rules differs\n\
             \x20   ? A/rules/r9: uses the tenant's object: (-v shows the difference)\n\
             \n\
             {LACKS} (12):\n\
             \x20   ? 11 times: {ABSENT}\n\
             \x20       at tenant iot (5 collections), tenant adns (4 collections), tenant \
             compliance/definitions,\n\
             \x20          Shared/qos-profiles\n\
             \x20       (-v lists every collection)\n\
             \x20   ? Colo Connect: skipped by the export of tenant:lab (the API listed no \
             collection for it), not compared\n\
             \n\
             To do by hand in the product (1):\n\
             \x20 - tenant dlp/edm-datasets/d: scmuggler never creates an EDM dataset. By hand: \
             upload it\n\
             \n\
             Notes that need nothing done (2; -v lists them):\n\
             \x20 1 note(s) about objects the tenant already has with the same content\n\
             \x20 1 note(s) about data of the tenant that the snapshot does not hold, which was \
             not compared\n\
             \n\
             nothing to do in what was planned; 19 marked `?` not planned\n"
        )
    );
    full_is_every_note(&plan);
}

/// Every note is counted in one group of the short plan and in the last
/// line, so none drops out.
#[test]
fn the_counts_of_the_groups_add_up_to_the_count_of_the_last_line() {
    let plan = one_of_each();
    let short = render_brief(&plan);
    assert_eq!(plan.notes.len(), 16 + 1 + 2);
    for heading in [
        "Notes worth a look (16):",
        "To do by hand in the product (1):",
        "Notes that need nothing done (2; -v lists them):",
        "19 marked `?` not planned",
    ] {
        assert!(short.contains(heading), "{heading}\n{short}");
    }
}

/// Only what was not compared is ever a count: a held-back write and a
/// note of no kind name every place, however many share a folder.
#[test]
fn only_what_was_not_compared_is_folded_to_a_count() {
    for kind in [None, Some(Quiet::HeldBack)] {
        let texts: Vec<String> = (1..=5)
            .map(|n| format!("Shared/ike-gateways/g{n}: {SECRET}"))
            .collect();
        let mut notes: Vec<(&str, Option<Quiet>)> =
            texts.iter().map(|t| (t.as_str(), kind)).collect();
        notes.push(("Shared/tags: left", Some(Quiet::TenantLacks)));
        let short = render_brief(&noted(&notes));
        assert!(
            short.contains(
                "at Shared/ike-gateways/g1, Shared/ike-gateways/g2, Shared/ike-gateways/g3,\n"
            ) && short.contains("   Shared/ike-gateways/g4, Shared/ike-gateways/g5\n"),
            "{short}"
        );
        assert!(!short.contains("collections)"), "{short}");
        assert!(!short.contains("-v lists every"), "{short}");
    }
}

/// Up to three collections of one API or folder are named.
#[test]
fn a_few_collections_that_were_not_compared_are_named() {
    let texts: Vec<String> = ["addresses", "tags", "services"]
        .iter()
        .map(|c| format!("Shared/{c}: {ABSENT}"))
        .collect();
    let notes: Vec<(&str, Option<Quiet>)> = texts
        .iter()
        .map(|t| (t.as_str(), Some(Quiet::TenantLacks)))
        .collect();
    assert_eq!(
        notes_of(&noted(&notes)),
        format!(
            "Notes worth a look (3):\n\
             {LACKS} (3):\n\
             \x20   ? 3 times: {ABSENT}\n\
             \x20       at Shared/addresses, Shared/tags, Shared/services\n"
        )
    );
}

/// A plan whose notes have no recorded kind reads as it did before the
/// headings.
#[test]
fn notes_of_no_kind_alone_have_no_heading_of_their_own() {
    let plan = noted(&[("A/tags/t: never written", None), ("a note", None)]);
    assert_eq!(
        notes_of(&plan),
        "Notes worth a look (2):\n\x20 ? A/tags/t: never written\n\x20 ? a note\n"
    );
}

const HOSTILE: &str = "x\u{1b}[2J\u{202e}, All/tags/fake";

/// Through the planner: the kinds are recorded where the notes are made,
/// and a hostile name is escaped in every group.
#[test]
fn the_planner_records_the_kinds_and_hostile_names_stay_escaped() {
    let mut target = manifest("tsg-lab", &["Shared"]);
    target.folders[0].unavailable = ["tags", "services", "schedules", "regions", "zones"]
        .iter()
        .map(|c| c.to_string())
        .collect();
    let live_side = side_with("tenant:lab", target, Vec::new());
    let ldap = |n: u32, name: &str| {
        json!({"id": (id(n)), "name": name, "folder": "Shared", "base": "dc=x",
               "bind_password": (snapshot::SECRET_PLACEHOLDER)})
    };
    let snap = snap(
        &["Shared"],
        vec![
            (
                "Shared",
                "ldap-server-profiles",
                vec![ldap(1, HOSTILE), ldap(2, "dir")],
            ),
            (
                "Shared",
                "authentication-profiles",
                vec![json!({"id": (id(3)), "name": "auth", "folder": "Shared",
                            "method": {"ldap": {"server_profile": "dir"}}})],
            ),
        ],
    );
    let plan = planned(&live_side, &snap);
    assert!(plan.ops.is_empty(), "{:?}", brief(&plan));
    let kinds: Vec<Option<Quiet>> = plan
        .notes
        .iter()
        .map(|n| plan.quiet.get(n).copied())
        .collect();
    let (lacks, held) = (Some(Quiet::TenantLacks), Some(Quiet::HeldBack));
    assert_eq!(
        kinds,
        [lacks, lacks, lacks, lacks, lacks, held, held, held],
        "{:#?}",
        plan.notes
    );
    let shown = printable(HOSTILE);
    assert_eq!(
        notes_of(&plan),
        format!(
            "Notes worth a look (8):\n\
             {HELD} (3):\n\
             \x20   ? 2 times: {SECRET}\n\
             \x20       at Shared/ldap-server-profiles/dir,\n\
             \x20          Shared/ldap-server-profiles/{shown}\n\
             \x20   ? Shared/authentication-profiles/auth: its `method.ldap.server_profile` names \
             `dir`, which this plan does not create (it holds a secret the snapshot does not have \
             in a form that can be sent); the API refuses a write that names an object the tenant \
             does not have, so this create is not planned either\n\
             \n\
             {LACKS} (5):\n\
             \x20   ? 5 times: {ABSENT}\n\
             \x20       at Shared (5 collections)\n\
             \x20       (-v lists every collection)\n"
        )
    );
    let short = render_brief(&plan);
    assert!(!short.contains('\u{1b}') && !short.contains('\u{202e}'));
    full_is_every_note(&plan);
    // The full plan names each collection that the short one counts.
    for c in ["tags", "services", "schedules", "regions", "zones"] {
        assert!(render(&plan).contains(&format!("? Shared/{c}: {ABSENT}\n")));
    }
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

/// A tenant-level write that waits for a secret is under the same heading.
#[test]
fn a_tenant_level_object_with_a_secret_is_held_back_too() {
    use super::item_26::{exported, lab, Edit};
    let base = Scratch::new("quieter-tenant-secret");
    let snap = exported(&base, "adns", &[], "tsg-lab");
    let gone: Vec<Edit> = vec![("edls", Box::new(|items| items.clear()))];
    let (importer, _) = lab("adns", &gone);
    let out = short_run(&snap, importer);
    let (_, rest) = out
        .split_once(&format!("\n{HELD} ("))
        .unwrap_or_else(|| panic!("{out}"));
    let group = rest.split("\n\n").next().unwrap();
    assert_eq!(
        group,
        format!(
            "2):\n\x20   ? 2 times: {SECRET}\n\x20       at tenant adns/edls/example-edl, tenant \
             adns/edls/example-userinfo-edl"
        ),
        "{out}"
    );
}

/// A saved plan keeps the new kinds, so its short form has the headings.
#[test]
fn a_saved_plan_keeps_the_kinds_of_its_notes() {
    let plan = one_of_each();
    let key = b"0123456789abcdef0123456789abcdef";
    let saved = crate::planfile::decode(&crate::planfile::encode(&plan, 1_000, key), key).unwrap();
    assert_eq!(saved.plan.quiet, plan.quiet);
    assert_eq!(render_brief(&saved.plan), render_brief(&plan));
    assert_eq!(render(&saved.plan), render(&plan));
}
