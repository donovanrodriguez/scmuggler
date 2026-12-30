//! Final review of the fix pass before 1.0.0-rc1 (`f52a9ce..feb32cf`):
//! copy numbers and what a side did not read. Tests named `revfin_*`
//! fail on the code as it is, `revfin_ok_*` are controls and mutant
//! killers.

use super::*;

/// Two profiles named `p` with other content, and two named `dup` that
/// differ only in which `p` they name. `first` is the id of the `p` that
/// the `dup` with the lower id names.
fn dups_of_copies(first: &'static str) -> Edit {
    (
        "data-profiles",
        Box::new(move |items| {
            let one = items[0].clone();
            let naming = |id: &str| {
                let id: u64 = id.parse().unwrap();
                json!([{"rule_type": "multi_profile", "multi_profile": {
                    "data_profile_ids": [(id)], "operator_type": "or"}}])
            };
            for (id, text) in [("3001", "the first"), ("3005", "the second")] {
                let mut p = one.clone();
                set(&mut p, "name", json!("p"));
                set(&mut p, "id", json!(id));
                set(&mut p, "description", json!(text));
                items.push(p);
            }
            let second = match first {
                "3001" => "3005",
                _ => "3001",
            };
            for (id, names) in [("2002", first), ("2003", second)] {
                let mut dup = one.clone();
                set(&mut dup, "name", json!("dup"));
                set(&mut dup, "id", json!(id));
                set(&mut dup, "detection_rules", naming(names));
                items.push(dup);
            }
        }),
    )
}

fn profiles_of(tag: &str, edit: Edit) -> String {
    let base = Scratch::new(&format!("revfin-dups-{tag}"));
    let (mut exporter, _) = tenant("dlp", &[edit], &none);
    export::export(&mut exporter, "tsg-lab", &base.join("snap"), &[]).unwrap();
    let file = base.join("snap/tenant/dlp/data-profiles.yaml");
    std::fs::read_to_string(file).unwrap()
}

/// For the numbering, an id of the collection's own objects is read as
/// the plain name. Two copies that differ only in which copy of another
/// name they name are then equal for the numbering, and the tie is
/// broken by their ids: two tenants with the same config give the two
/// `dup` profiles opposite numbers, so a `diff` of the two shows both as
/// changed and an import swaps what they name.
#[test]
fn revfin_copies_that_name_copies_get_the_same_numbers_in_two_tenants() {
    let one = profiles_of("one", dups_of_copies("3001"));
    let two = profiles_of("two", dups_of_copies("3005"));
    assert!(one.contains("copy: 2"), "{one}");
    assert!(one.contains("p (copy 2)"), "setup: a copy is named:\n{one}");
    assert_eq!(
        one, two,
        "the same profiles under other ids are numbered the other way round"
    );
}

/// Control: three copies that name plain objects get the numbers of
/// their content in every tenant, whatever their ids.
#[test]
fn revfin_ok_three_copies_are_numbered_by_content_under_any_ids() {
    let three = |ids: [&'static str; 3]| -> Edit {
        (
            "data-profiles",
            Box::new(move |items| {
                let one = items[0].clone();
                for (id, text) in ids.iter().zip(["c", "a", "b"]) {
                    let mut p = one.clone();
                    set(&mut p, "name", json!("p"));
                    set(&mut p, "id", json!(*id));
                    set(&mut p, "description", json!(text));
                    items.push(p);
                }
            }),
        )
    };
    let one = profiles_of("three-one", three(["3001", "3002", "3003"]));
    let two = profiles_of("three-two", three(["3003", "3001", "3002"]));
    assert_eq!(one, two);
    let items = crate::yaml::parse(&one).unwrap();
    let told: Vec<(String, String)> = items
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["name"] == json!("p"))
        .map(|v| (v["description"].to_string(), v["copy"].to_string()))
        .collect();
    assert_eq!(
        told,
        [
            ("\"a\"".to_string(), "null".to_string()),
            ("\"b\"".to_string(), "2".to_string()),
            ("\"c\"".to_string(), "3".to_string()),
        ]
    );
}

fn zones_of_another_kind() -> Edit {
    (
        "site-securityzones",
        Box::new(|items| {
            let id = items[0]["networks"][0]["network_id"].clone();
            let networks = json!([{"network_type": "wan_network", "network_id": (id)}]);
            set(&mut items[0], "networks", networks);
        }),
    )
}

/// The export could not list the LAN networks of the second site, so the
/// zone of that site holds an id where the name of its network would be.
/// In the tenant the zones of both sites have changed in another field.
/// For the first site the plan has the update. For the second the whole
/// change becomes a line that says the sides differ "only in what was
/// read", which is not so: the kind of the network differs too, and that
/// was read on both sides.
#[test]
fn revfin_a_change_next_to_an_unread_name_is_not_called_a_difference_of_reading() {
    let base = Scratch::new("revfin-names-unread");
    let (mut exporter, _) = tenant_per("sdwan", &[two_sites()], &lan_of_the_second, &own_ids);
    export::export(&mut exporter, "tsg-lab", &base.join("snap"), &[]).unwrap();
    let edits = [two_sites(), zones_of_another_kind()];
    let (importer, _) = tenant_per("sdwan", &edits, &none, &own_ids);
    let (result, out, _) = run_with(&base.join("snap"), &[], false, Some(importer));
    assert!(result.is_ok(), "{result:?}\n{out}");
    let first = "update tenant sdwan/site-securityzones/example-securityzones (example-sites)";
    assert!(
        out.contains(first),
        "setup: the zone of the first site:\n{out}"
    );
    let second = lines(
        &out,
        "site-securityzones/example-securityzones (example-sites-two)",
    );
    assert!(!second.is_empty(), "setup: {out}");
    assert!(
        !second.iter().any(|l| l.contains("only in what was read")),
        "a zone that changed in a field both sides read is said to differ only in what \
         was read:\n{}",
        second.join("\n")
    );
}

/// Control: without a refused listing no line speaks of what was read,
/// whatever differs.
#[test]
fn revfin_ok_no_line_about_reading_without_a_refused_listing() {
    let base = exported("revfin-names-read", &[two_sites()], &none);
    let edits = [two_sites(), zones_of_another_kind()];
    let (importer, _) = tenant("sdwan", &edits, &none);
    let (result, out, _) = run_with(&base.join("snap"), &[], false, Some(importer));
    assert!(result.is_ok(), "{result:?}\n{out}");
    assert!(!out.contains("what was read"), "{out}");
    assert!(!out.contains("did not read"), "{out}");
    assert_eq!(
        lines(&out, "update tenant sdwan/site-securityzones").len(),
        2,
        "{out}"
    );
}

fn zones_without_networks() -> Edit {
    (
        "site-securityzones",
        Box::new(|items| set(&mut items[0], "networks", json!([]))),
    )
}

const ZONE_TWO: &str = "site-securityzones/example-securityzones (example-sites-two)";
const ZONE_ONE: &str =
    "update tenant sdwan/site-securityzones/example-securityzones (example-sites)";
const NAMES_UNREAD: &str =
    "of tenant sdwan/site-lannetworks, and tenant:lab did not list that collection";

/// Control: the snapshot holds an id where the name of a network it
/// could not read would be, and the tenant's zone names no network at
/// all, so nothing the tenant holds points below the unread site. The
/// zone differs for real, and the update that puts the id back into the
/// tenant that gave it stays planned (main pins the same in
/// `unread2::an_id_next_to_nothing_unread_on_the_other_side_is_a_change`;
/// the review wrote this control for the rule of before, which left the
/// zone alone).
#[test]
fn revfin_ok_an_id_the_snapshot_could_not_name_goes_back_into_its_own_tenant() {
    let base = Scratch::new("revfin-id-kept");
    let (mut exporter, _) = tenant_per("sdwan", &[two_sites()], &lan_of_the_second, &own_ids);
    export::export(&mut exporter, "tsg-lab", &base.join("snap"), &[]).unwrap();
    let edits = [two_sites(), zones_without_networks()];
    let (importer, _) = tenant_per("sdwan", &edits, &none, &own_ids);
    let (result, out, _) = run_with(&base.join("snap"), &[], false, Some(importer));
    assert!(result.is_ok(), "{result:?}\n{out}");
    assert!(out.contains(ZONE_ONE), "setup:\n{out}");
    assert!(
        lines(&out, "update tenant sdwan/site-securityzones").len() == 2,
        "{out}"
    );
    assert!(
        lines(&out, &format!("? tenant sdwan/{ZONE_TWO}")).is_empty(),
        "{out}"
    );
}

/// Mutant killer: the tenant did not list the networks of the second
/// site, and its zones name no network. The snapshot's zone of that site
/// names a network below the site the tenant did not read, which gets
/// the line; the zone of the first site, whose networks both sides read,
/// is updated.
#[test]
fn revfin_ok_a_name_below_a_parent_the_tenant_did_not_read_gets_the_line() {
    let base = Scratch::new("revfin-hidden-name");
    let (mut exporter, _) = tenant_per("sdwan", &[two_sites()], &none, &own_ids);
    export::export(&mut exporter, "tsg-lab", &base.join("snap"), &[]).unwrap();
    let edits = [two_sites(), zones_without_networks()];
    let (importer, _) = tenant_per("sdwan", &edits, &lan_of_the_second, &own_ids);
    let (result, out, _) = run_with(&base.join("snap"), &[], false, Some(importer));
    assert!(result.is_ok(), "{result:?}\n{out}");
    assert!(
        out.contains(ZONE_ONE),
        "the zone of a site that both sides read in whole is not updated:\n{out}"
    );
    let second = lines(&out, ZONE_TWO);
    assert!(second.iter().any(|l| l.contains(NAMES_UNREAD)), "{out}");
    assert!(
        lines(&out, "update tenant sdwan/site-securityzones").len() == 1,
        "{out}"
    );
}

/// Mutant killer: a parent both sides hold, of which the side that could
/// not read below it has company in holding nothing there, gets no line
/// that the other side has no such parent.
#[test]
fn revfin_ok_a_parent_both_sides_hold_is_not_said_to_be_missing() {
    let base = Scratch::new("revfin-parent-held");
    let (mut exporter, _) = tenant_per("sdwan", &[two_sites()], &lan_of_the_second, &own_ids);
    export::export(&mut exporter, "tsg-lab", &base.join("snap"), &[]).unwrap();
    let empty = |name: &str, n: usize, body: String| match name == "site-lannetworks" && n == 1 {
        true => r#"{"count": 0, "items": []}"#.to_string(),
        false => own_ids(name, n, body),
    };
    let (importer, _) = tenant_per("sdwan", &[two_sites()], &none, &empty);
    let (result, out, _) = run_with(&base.join("snap"), &[], false, Some(importer));
    assert!(result.is_ok(), "{result:?}\n{out}");
    assert!(
        !out.contains("has no `example-sites-two`"),
        "both sides hold the site:\n{out}"
    );
}
