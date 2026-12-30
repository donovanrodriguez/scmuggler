//! What a side did not read below a parent, second part: an object that
//! only that side holds, the two lines about one parent, and the delete
//! notes.

use super::item_26::Edit;
use super::revrel::{
    lan_of_the_second, lines, none, own_ids, rules_of_the_second, tenant_per, two_sets, two_sites,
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
