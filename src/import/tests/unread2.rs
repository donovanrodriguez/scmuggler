//! What a side did not read below a parent, second part: an object that
//! only that side holds, the two lines about one parent, and the delete
//! notes.

use super::item_26::{set, Edit};
use super::revrel::{
    exported, lan_of_the_second, lines, none, own_ids, rules_of_the_second, tenant, tenant_per,
    two_sets, two_sites,
};
use super::*;

const NOTHING: &str = r#"{"count":0,"items":[]}"#;

type Refuse<'a> = &'a dyn Fn(&str, usize) -> bool;
type Change<'a> = &'a dyn Fn(&str, usize, String) -> String;

fn sites_and_sets() -> Vec<Edit> {
    vec![
        two_sites(),
        two_sets("securitypolicysets"),
        two_sets("securitypolicyset-order"),
    ]
}

/// The listings of `own_ids`, with nothing listed for the second parent
/// of `lacking`.
fn without(lacking: &'static str) -> impl Fn(&str, usize, String) -> String {
    move |name, n, body| match name == lacking && n == 1 {
        true => NOTHING.to_string(),
        false => own_ids(name, n, body),
    }
}

/// The listings of `own_ids`, with a zone of the second site that names
/// no network.
fn zone_without_networks(name: &str, n: usize, body: String) -> String {
    let body = own_ids(name, n, body);
    if name != "site-securityzones" || n != 1 {
        return body;
    }
    let mut listed = crate::json::parse(&body).unwrap();
    let Some(Value::Array(items)) = listed.as_object_mut().unwrap().get_mut("items") else {
        panic!("{body}");
    };
    for item in items {
        item.as_object_mut()
            .unwrap()
            .insert("networks".to_string(), json!([]));
    }
    crate::json::to_string(&listed)
}

/// Exports with `snap` and plans the import into a tenant read with
/// `live`: the objects, which listings are refused, and how the answers
/// are changed.
fn plan(
    tag: &str,
    tsg: &str,
    snap: (Vec<Edit>, Refuse, Change),
    live: (Vec<Edit>, Refuse, Change),
) -> String {
    let base = Scratch::new(&format!("unread2-{tag}"));
    let (mut exporter, _) = tenant_per("sdwan", &snap.0, snap.1, snap.2);
    export::export(&mut exporter, tsg, &base.join("snap"), &[]).unwrap();
    let (importer, _) = tenant_per("sdwan", &live.0, live.1, live.2);
    let (result, out, _) = run_with(&base.join("snap"), &[], false, Some(importer));
    assert!(result.is_ok(), "{result:?}\n{out}");
    out
}

const ZONE: &str = "tenant sdwan/site-securityzones/example-securityzones (example-sites-two)";
const ORDER: &str = "tenant sdwan/securitypolicyset-order/example-sets-two";

/// The `?` line of `subject`, which must be the only one.
fn line_of<'a>(out: &'a str, subject: &str) -> &'a str {
    let found = lines(out, &format!("? {subject}: "));
    assert_eq!(found.len(), 1, "{out}");
    found[0]
}

/// The export could not list the LAN networks of one site, so the zone of
/// that site holds the id of its network. The tenant has the site and not
/// the zone. The zone is no object to create: its body would carry an id
/// where the name of a network belongs.
#[test]
fn an_object_only_the_unread_snapshot_holds_is_not_created_with_an_id() {
    let zones = without("site-securityzones");
    let out = plan(
        "only-snap",
        "tsg-lab",
        (sites_and_sets(), &lan_of_the_second, &own_ids),
        (sites_and_sets(), &none, &zones),
    );
    assert!(lines(&out, "create tenant sdwan/").is_empty(), "{out}");
    let line = line_of(&out, ZONE);
    assert!(
        line.contains("only") && line.contains("snap holds it"),
        "{out}"
    );
    assert!(line.contains("`site-lannetworks`"), "{out}");
    assert!(!line.contains("-00000000310c"), "{out}");
}

/// Into another tenant the same object got the note about ids of another
/// tenant. The line now gives the refused listing as the reason.
#[test]
fn the_line_gives_the_refused_listing_as_the_reason_for_another_tenant_too() {
    let zones = without("site-securityzones");
    let out = plan(
        "only-snap-other",
        "tsg-other",
        (sites_and_sets(), &lan_of_the_second, &own_ids),
        (sites_and_sets(), &none, &zones),
    );
    assert!(lines(&out, "create tenant sdwan/").is_empty(), "{out}");
    let line = line_of(&out, ZONE);
    assert!(line.contains("`site-lannetworks`"), "{out}");
    assert!(line.contains("the API refused a listing"), "{out}");
}

/// The other way round: the tenant read was refused, and only the tenant
/// holds the zone. Nothing is planned for it, and the line names the
/// tenant as the side that did not read.
#[test]
fn an_object_only_the_unread_tenant_holds_is_not_deleted() {
    let zones = without("site-securityzones");
    let out = plan(
        "only-live",
        "tsg-lab",
        (sites_and_sets(), &none, &zones),
        (sites_and_sets(), &lan_of_the_second, &own_ids),
    );
    assert!(lines(&out, "delete tenant sdwan/").is_empty(), "{out}");
    let line = line_of(&out, ZONE);
    assert!(line.contains("only tenant:lab holds it"), "{out}");
    assert!(line.contains("tenant:lab did not read"), "{out}");
}

/// The order of a set that only the snapshot holds, whose rules the
/// export could not list: the set is created, and its order, a list of
/// rule ids, is not written.
#[test]
fn the_order_of_a_new_set_whose_rules_were_not_read_is_not_written() {
    let out = plan(
        "only-order",
        "tsg-lab",
        (sites_and_sets(), &rules_of_the_second, &own_ids),
        (vec![two_sites()], &none, &own_ids),
    );
    assert!(
        out.contains("create tenant sdwan/securitypolicysets/example-sets-two"),
        "{out}"
    );
    assert!(lines(&out, &format!("update {ORDER}")).is_empty(), "{out}");
    let line = line_of(&out, ORDER);
    assert!(line.contains("`securitypolicyrules`"), "{out}");
}

/// Control: an object only one side holds that names nothing unread is
/// created as ever, next to a refused listing elsewhere.
#[test]
fn an_object_that_names_nothing_unread_is_still_created() {
    let zones = without("site-securityzones");
    let wan = |c: &str, n: usize| c == "site-waninterfaces" && n == 1;
    let out = plan(
        "only-control",
        "tsg-lab",
        (sites_and_sets(), &wan, &own_ids),
        (sites_and_sets(), &none, &zones),
    );
    assert!(out.contains(&format!("create {ZONE}")), "{out}");
}

/// A real change is no artifact of the refused listing: the snapshot's
/// zone names no network at all, so it holds no id, and the tenant's
/// zone names a network. The update that takes the network off stays.
#[test]
fn a_reference_the_unread_side_does_not_hold_at_all_is_a_change() {
    let out = plan(
        "real-snap",
        "tsg-lab",
        (sites_and_sets(), &lan_of_the_second, &zone_without_networks),
        (sites_and_sets(), &none, &own_ids),
    );
    assert!(out.contains(&format!("update {ZONE}")), "{out}");
    assert!(lines(&out, &format!("? {ZONE}: ")).is_empty(), "{out}");
}

/// The same with the tenant as the side that did not read: the update
/// would name a network the tenant read does not show, so it is not
/// planned, and the note says that the listing was refused.
#[test]
fn a_change_that_names_what_the_tenant_did_not_read_says_so() {
    let out = plan(
        "real-live",
        "tsg-lab",
        (sites_and_sets(), &none, &own_ids),
        (sites_and_sets(), &lan_of_the_second, &zone_without_networks),
    );
    assert!(lines(&out, "update tenant sdwan/").is_empty(), "{out}");
    let line = line_of(&out, ZONE);
    assert!(
        line.contains("tenant:lab did not list that collection for `example-sites-two`"),
        "{out}"
    );
    assert!(line.contains("the update is not planned"), "{out}");
}

/// And a side that holds an id where the other side names nothing that
/// was not read differs for real: the tenant's zone names no network, the
/// snapshot's names one by the id the tenant gave it, and the update that
/// puts it back stays, as for every id that goes back into its own tenant.
#[test]
fn an_id_next_to_nothing_unread_on_the_other_side_is_a_change() {
    let out = plan(
        "real-id",
        "tsg-lab",
        (sites_and_sets(), &lan_of_the_second, &own_ids),
        (sites_and_sets(), &none, &zone_without_networks),
    );
    assert!(out.contains(&format!("update {ZONE}")), "{out}");
    assert!(lines(&out, &format!("? {ZONE}: ")).is_empty(), "{out}");
}

const SITE: &str = "tenant sdwan/sites/example-sites-two";

fn wan_of_the_second(c: &str, n: usize) -> bool {
    c == "site-waninterfaces" && n == 1
}

/// The lines of a plan about the second site itself.
fn about_the_site(out: &str) -> Vec<&str> {
    let start = format!("? {SITE}: ");
    out.lines().filter(|l| l.starts_with(&start)).collect()
}

/// A site that only the tenant holds, and whose WAN interfaces the tenant
/// read could not list, is left alone. One line says so: the line of the
/// comparison about the site and the note about the delete that is not
/// planned were two lines for one fact.
#[test]
fn a_parent_only_the_unread_tenant_holds_gets_one_line() {
    let out = plan(
        "one-line",
        "tsg-lab",
        (Vec::new(), &none, &own_ids),
        (vec![two_sites()], &wan_of_the_second, &own_ids),
    );
    assert!(lines(&out, "delete tenant sdwan/").is_empty(), "{out}");
    let told = about_the_site(&out);
    assert_eq!(told.len(), 1, "{out}");
    let start = format!("? {SITE}: only tenant:lab holds it, and the API refused to list ");
    assert!(told[0].starts_with(&start), "{out}");
    assert!(told[0].contains("site-waninterfaces for it"), "{out}");
    assert!(
        told[0].contains("an import into tenant:lab leaves this object alone"),
        "{out}"
    );
}

/// Two kinds of config that were refused for one site are one line.
#[test]
fn every_collection_that_was_not_read_for_a_parent_is_in_its_one_line() {
    let two = |c: &str, n: usize| wan_of_the_second(c, n) || lan_of_the_second(c, n);
    for (tag, snap, live) in [
        ("snap", vec![two_sites()], Vec::new()),
        ("live", Vec::new(), vec![two_sites()]),
    ] {
        let reads_all = snap.is_empty();
        let (of_snap, of_live): (Refuse, Refuse) = match reads_all {
            true => (&none, &two),
            false => (&two, &none),
        };
        let out = plan(
            &format!("two-kinds-{tag}"),
            "tsg-lab",
            (snap, of_snap, &own_ids),
            (live, of_live, &own_ids),
        );
        let told = about_the_site(&out);
        assert_eq!(told.len(), 1, "{out}");
        assert!(
            told[0].contains("refused to list site-waninterfaces, site-lannetworks for it"),
            "{out}"
        );
        let holder = match reads_all {
            true => "only tenant:lab holds it",
            false => "snap holds it",
        };
        assert!(told[0].contains(holder), "{out}");
    }
}

/// Where the comparison has no such line, because the snapshot holds
/// nothing of that kind of config at all, the note of the planner says
/// why the site is left alone.
#[test]
fn a_parent_without_a_line_of_the_comparison_keeps_the_note_of_the_planner() {
    let wan_of_all = |c: &str, _: usize| c == "site-waninterfaces";
    let out = plan(
        "own-note",
        "tsg-lab",
        (Vec::new(), &wan_of_all, &own_ids),
        (vec![two_sites()], &wan_of_the_second, &own_ids),
    );
    assert!(
        lines(&out, "delete tenant sdwan/sites/").is_empty(),
        "{out}"
    );
    let told = about_the_site(&out);
    assert_eq!(told.len(), 1, "{out}");
    let start = format!("? {SITE}: in the tenant and not in ");
    assert!(told[0].starts_with(&start), "{out}");
    assert!(told[0].contains("it is left alone"), "{out}");
}

/// `count` WAN networks next to the fixture's, named `example-wan-1` on.
fn more_networks(count: usize) -> Edit {
    (
        "wannetworks",
        Box::new(move |items| {
            for n in 1..=count {
                let mut other = items[0].clone();
                set(&mut other, "name", json!(format!("example-wan-{n}")));
                let id = format!("00000000-0000-4000-8000-00000000cc{n:02}");
                set(&mut other, "id", json!(id));
                items.push(other);
            }
        }),
    )
}

/// The plan of an import that deletes `count` WAN networks from a tenant
/// that did not list the WAN interfaces of its second site.
fn deletes_next_to_unread_interfaces(count: usize) -> String {
    let base = exported(&format!("unread2-deletes-{count}"), &[two_sites()], &none);
    let edits = [two_sites(), more_networks(count)];
    let (importer, _) = tenant("sdwan", &edits, &wan_of_the_second);
    let (result, out, _) = run_with(&base.join("snap"), &[], false, Some(importer));
    assert!(result.is_ok(), "{result:?}\n{out}");
    out
}

/// The note about references that were not checked is one note for the
/// collection that was not read, however many deletes it is about: it
/// counts them and names them.
#[test]
fn the_deletes_whose_references_were_not_checked_share_one_note() {
    let out = deletes_next_to_unread_interfaces(2);
    assert_eq!(lines(&out, "delete tenant sdwan/wannetworks/").len(), 2);
    let told = lines(&out, "were not checked");
    assert_eq!(told.len(), 1, "{out}");
    let start = "? tenant sdwan/site-waninterfaces: tenant:lab did not list it for \
                 `example-sites-two` (the API refused that listing), so references from what \
                 belongs there to the 2 object(s) this plan deletes were not checked: ";
    assert!(told[0].starts_with(start), "{out}");
    let end = "tenant sdwan/wannetworks/example-wan-1, tenant sdwan/wannetworks/example-wan-2 \
               (the deletes stay planned)";
    assert!(told[0].ends_with(end), "{out}");
}

/// Up to five deletes are named, and the others are counted.
#[test]
fn the_note_names_five_deletes_and_counts_the_others() {
    let out = deletes_next_to_unread_interfaces(7);
    assert_eq!(lines(&out, "delete tenant sdwan/wannetworks/").len(), 7);
    let told = lines(&out, "were not checked");
    assert_eq!(told.len(), 1, "{out}");
    assert!(
        told[0].contains("to the 7 object(s) this plan deletes"),
        "{out}"
    );
    assert!(told[0].contains("example-wan-5, and 2 more (the"), "{out}");
    assert!(!told[0].contains("example-wan-6"), "{out}");
}

/// One delete keeps its note, in the same form.
#[test]
fn one_delete_whose_references_were_not_checked_is_named() {
    let out = deletes_next_to_unread_interfaces(1);
    let told = lines(&out, "were not checked");
    assert_eq!(told.len(), 1, "{out}");
    assert!(
        told[0].ends_with(
            "to the 1 object(s) this plan deletes were not checked: tenant \
             sdwan/wannetworks/example-wan-1 (the deletes stay planned)"
        ),
        "{out}"
    );
}
