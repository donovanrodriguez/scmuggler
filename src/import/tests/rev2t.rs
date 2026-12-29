//! Second review of the tenant-level planner (items 65 to 79).

use super::item_26::{edited, set, Edit};
use super::*;
use crate::scope::fixtures;

/// A fake tenant whose listings of `api` are the fixtures with `edits`.
/// A collection below a parent gets one answer per parent, in the order
/// of the parents' names; `refuse(collection, n)` makes the answer for
/// the n-th parent an HTTP 404.
fn tenant(
    api: &'static str,
    edits: &[Edit],
    refuse: &dyn Fn(&str, usize) -> bool,
) -> (ScmClient, FakeTransport) {
    tenant_with(api, edits, refuse, &|body| body)
}

/// As `tenant`, with every answer changed by `map`.
fn tenant_with(
    api: &'static str,
    edits: &[Edit],
    refuse: &dyn Fn(&str, usize) -> bool,
    map: &dyn Fn(String) -> String,
) -> (ScmClient, FakeTransport) {
    let (client, t) = client(&FOLDERS[1..], &Vec::new());
    let found = scope::api(api).unwrap();
    let body_of = |name: &str| {
        let edit = edits.iter().find(|(n, _)| *n == name);
        edited(api, name, &|items| {
            if let Some((_, f)) = edit {
                f(items);
            }
        })
    };
    for (a, name, _) in fixtures::PRODUCTS.iter().filter(|(a, _, _)| *a == api) {
        let c = found.collection(name).unwrap();
        if c.list.reuse.is_some() {
            continue;
        }
        let times = match c.within {
            None => 1,
            Some(within) => {
                let holder = found.collection(within.parent).unwrap();
                let listed = crate::json::parse(&body_of(within.parent)).unwrap();
                let items = listed[holder.list_key].as_array().cloned();
                let counts = |v: &&Value| {
                    holder.holds(v) && !holder.list.archived.is_some_and(|gone| gone(v))
                };
                items.map_or(0, |items| items.iter().filter(counts).count())
            }
        };
        for n in 0..times {
            match refuse(name, n) {
                true => t.respond_api(a, 404, ""),
                false => t.respond_api(a, 200, &map(body_of(name))),
            };
        }
    }
    (client, t)
}

/// A second site next to the fixture's, which sorts after it.
fn two_sites() -> Edit {
    (
        "sites",
        Box::new(|items| {
            let mut other = items[0].clone();
            set(&mut other, "name", json!("example-sites-two"));
            set(
                &mut other,
                "id",
                json!("00000000-0000-4000-8000-00000000aa02"),
            );
            items.push(other);
        }),
    )
}

/// A site that answers the listing of one family with HTTP 404 while
/// another site answers it is taken to hold none (`list_within`), with a
/// warning. The snapshot records nothing of it, so an import of that
/// snapshot into the tenant, once the site answers again, plans the
/// delete of everything the site holds of that family.
#[test]
fn rev2t_what_a_site_holds_is_not_deleted_because_its_listing_failed_in_the_export() {
    let base = Scratch::new("rev2t-refused-parent");
    let dir = base.join("snap");
    let refuse = |c: &str, n: usize| c == "site-waninterfaces" && n == 1;
    let (mut exporter, _) = tenant("sdwan", &[two_sites()], &refuse);
    export::export(&mut exporter, "tsg-lab", &dir, &[]).unwrap();
    let held = std::fs::read_to_string(dir.join("tenant/sdwan/site-waninterfaces.yaml")).unwrap();
    assert!(!held.contains("example-sites-two"), "{held}");

    let (importer, _) = tenant("sdwan", &[two_sites()], &|_, _| false);
    let (result, out, _) = run_with(&dir, &[], false, Some(importer));
    assert!(result.is_ok(), "{result:?}\n{out}");
    assert!(
        !out.contains("delete tenant sdwan/site-waninterfaces"),
        "the interface of the site whose listing failed is deleted:\n{out}"
    );
}

/// The control: with both sites answering, the same import plans nothing
/// for the family.
#[test]
fn rev2t_ok_two_sites_that_answer_are_no_difference() {
    let base = Scratch::new("rev2t-refused-parent-ok");
    let dir = base.join("snap");
    let (mut exporter, _) = tenant("sdwan", &[two_sites()], &|_, _| false);
    export::export(&mut exporter, "tsg-lab", &dir, &[]).unwrap();
    let (importer, _) = tenant("sdwan", &[two_sites()], &|_, _| false);
    let (result, out, _) = run_with(&dir, &[], false, Some(importer));
    assert!(result.is_ok(), "{result:?}\n{out}");
    assert!(!out.contains("tenant sdwan/site-waninterfaces"), "{out}");
}

/// The same on the other side: a site that fails for the tenant read of an
/// import is taken to hold nothing, so what the snapshot holds of it is
/// planned as creates of objects the site already has, with no word that
/// the site was not read.
#[test]
fn rev2t_what_a_site_holds_is_not_created_again_because_its_listing_failed_in_the_import() {
    let base = Scratch::new("rev2t-refused-parent-live");
    let dir = base.join("snap");
    let (mut exporter, _) = tenant("sdwan", &[two_sites()], &|_, _| false);
    export::export(&mut exporter, "tsg-lab", &dir, &[]).unwrap();
    let refuse = |c: &str, n: usize| c == "site-waninterfaces" && n == 1;
    let (importer, _) = tenant("sdwan", &[two_sites()], &refuse);
    let (result, out, _) = run_with(&dir, &[], false, Some(importer));
    let planned = out.contains("create tenant sdwan/site-waninterfaces");
    assert!(
        result.is_err() || !planned,
        "the interface of the site whose listing failed is created again:\n{out}"
    );
}

/// The requests of an apply to `api` that are no reads: method, URL, body.
fn sent(t: &FakeTransport, api: &'static str) -> Vec<(Method, String, String)> {
    t.api_requests(api)
        .iter()
        .filter(|r| r.method != Method::Get)
        .map(|r| {
            let body = String::from_utf8_lossy(&r.body).into_owned();
            (r.method, r.url.clone(), body)
        })
        .collect()
}

const BASELINE_ID: &str = "00000000-0000-4000-8000-000000000413";

/// A rule of a browser policy is told by its name and its type, not by
/// whether it is the baseline. The snapshot's tenant named its baseline
/// `corp-baseline` and has an ordinary rule under the name the target's
/// baseline has. The plan then updates the target's baseline with the
/// ordinary rule (the update request does not hold `isBaseline`, so the
/// plan does not show it either), deletes the target's ordinary rule, and
/// says that the tenant lists no baseline to change.
#[test]
fn rev2t_an_ordinary_rule_never_overwrites_the_baseline_of_the_tenant() {
    use super::item_26::named;
    let swapped: Edit = (
        "sign-in-policy",
        Box::new(|items| {
            let baseline = named(items, "name", "example-baseline-rule");
            set(baseline, "name", json!("corp-baseline"));
            let rule = named(items, "name", "example-sign-in-rule");
            set(rule, "name", json!("example-baseline-rule"));
            set(rule, "description", json!("an ordinary rule"));
        }),
    );
    let base = Scratch::new("rev2t-baseline");
    let dir = base.join("snap");
    let (mut exporter, _) = tenant("browser", &[swapped], &|_, _| false);
    export::export(&mut exporter, "tsg-lab", &dir, &[]).unwrap();
    let (importer, t) = tenant("browser", &[], &|_, _| false);
    for _ in 0..8 {
        t.respond_api("browser", 200, &format!(r#"{{"id":"{BASELINE_ID}"}}"#));
    }
    let (_, out, _) = run_with(&dir, &[], true, Some(importer));
    for (method, url, body) in sent(&t, "browser") {
        assert!(
            !(url.ends_with(BASELINE_ID) && body.contains("an ordinary rule")),
            "{method:?} {url} writes an ordinary rule over the baseline:\n{body}\n{out}"
        );
    }
}

/// The control: a baseline that only has another name in the tenant is
/// changed as the baseline, and nothing is created or deleted for it.
#[test]
fn rev2t_ok_a_baseline_under_another_name_is_changed_in_place() {
    use super::item_26::named;
    let renamed: Edit = (
        "sign-in-policy",
        Box::new(|items| {
            let baseline = named(items, "name", "example-baseline-rule");
            set(baseline, "name", json!("their-baseline"));
        }),
    );
    let base = Scratch::new("rev2t-baseline-ok");
    let dir = base.join("snap");
    let (mut exporter, _) = tenant("browser", &[], &|_, _| false);
    export::export(&mut exporter, "tsg-lab", &dir, &[]).unwrap();
    let (importer, _) = tenant("browser", &[renamed], &|_, _| false);
    let (result, out, _) = run_with(&dir, &[], false, Some(importer));
    assert!(result.is_ok(), "{result:?}\n{out}");
    assert!(
        out.contains("update tenant browser/sign-in-policy/their-baseline (Rule)"),
        "{out}"
    );
    assert!(
        out.contains("plan: 0 to create, 1 to update, 0 to move, 0 to delete"),
        "{out}"
    );
}

const CHECK_IDS: [&str; 2] = [
    "00000000-0000-0000-0000-0000000000f1",
    "00000000-0000-0000-0000-0000000000f9",
];

/// The tenant with the custom check of the fixture twice, under two ids.
fn the_check_twice() -> Edit {
    use super::item_26::named;
    (
        "checks",
        Box::new(|items| {
            let mut other = named(items, "name", "example-custom-check").clone();
            set(&mut other, "id", json!(CHECK_IDS[1]));
            items.push(other);
        }),
    )
}

/// Two objects of one key and one content are one entry of a snapshot
/// (`same_name_twice`), and the tenant has two objects, each with an id
/// (posture checks are addressed by id). The delete of that entry sends
/// one request, the plan and the report count one delete, and the other
/// check stays in the tenant.
#[test]
fn rev2t_a_delete_removes_every_object_the_entry_stands_for() {
    let base = Scratch::new("rev2t-copies-delete");
    let dir = base.join("snap");
    let none: Edit = (
        "checks",
        Box::new(|items| items.retain(|v| v["type"] != json!("custom"))),
    );
    let (mut exporter, _) = tenant("posture", &[none], &|_, _| false);
    export::export(&mut exporter, "tsg-lab", &dir, &[]).unwrap();
    let (importer, t) = tenant("posture", &[the_check_twice()], &|_, _| false);
    for _ in 0..4 {
        t.respond_api("posture", 204, "");
    }
    let (result, out, _) = run_with(&dir, &[], true, Some(importer));
    assert!(result.is_ok(), "{result:?}\n{out}");
    let deleted = sent(&t, "posture");
    for id in CHECK_IDS {
        assert!(
            deleted.iter().any(|(m, url, _)| *m == Method::Delete && url.ends_with(id)),
            "the check with the id {id} stays in the tenant, and the plan says nothing of it:\n{out}"
        );
    }
}

/// The same for an update: one of the two checks gets the snapshot's
/// content and the other keeps what it had.
#[test]
fn rev2t_an_update_changes_every_object_the_entry_stands_for() {
    use super::item_26::named;
    let base = Scratch::new("rev2t-copies-update");
    let dir = base.join("snap");
    let changed: Edit = (
        "checks",
        Box::new(|items| {
            set(
                named(items, "name", "example-custom-check"),
                "severity",
                json!("High"),
            );
        }),
    );
    let (mut exporter, _) = tenant("posture", &[changed], &|_, _| false);
    export::export(&mut exporter, "tsg-lab", &dir, &[]).unwrap();
    let (importer, t) = tenant("posture", &[the_check_twice()], &|_, _| false);
    for id in CHECK_IDS {
        t.respond_api("posture", 200, &format!(r#"{{"id":"{id}"}}"#));
    }
    let (result, out, _) = run_with(&dir, &[], true, Some(importer));
    assert!(result.is_ok(), "{result:?}\n{out}");
    let written = sent(&t, "posture");
    for id in CHECK_IDS {
        assert!(
            written.iter().any(|(_, url, _)| url.ends_with(id)),
            "the check with the id {id} keeps its old content, and the plan says nothing of it:\n{out}"
        );
    }
}

/// The control: one check, one request.
#[test]
fn rev2t_ok_one_check_is_deleted_with_one_request() {
    let base = Scratch::new("rev2t-copies-ok");
    let dir = base.join("snap");
    let none: Edit = (
        "checks",
        Box::new(|items| items.retain(|v| v["type"] != json!("custom"))),
    );
    let (mut exporter, _) = tenant("posture", &[none], &|_, _| false);
    export::export(&mut exporter, "tsg-lab", &dir, &[]).unwrap();
    let (importer, t) = tenant("posture", &[], &|_, _| false);
    t.respond_api("posture", 204, "");
    let (result, out, _) = run_with(&dir, &[], true, Some(importer));
    assert!(result.is_ok(), "{result:?}\n{out}");
    let deleted = sent(&t, "posture");
    assert_eq!(deleted.len(), 1, "{deleted:?}");
    assert!(deleted[0].1.ends_with(CHECK_IDS[0]), "{deleted:?}");
}

/// The text of `side_effect` is written for a create ("adds a subnet
/// that ..."). A delete gets the same text behind "this delete", so the
/// plan says that the delete adds what it removes.
#[test]
fn rev2t_the_note_of_a_delete_does_not_say_what_a_create_does() {
    let base = Scratch::new("rev2t-side-effect");
    let dir = base.join("snap");
    let none: Edit = ("connection-source-subnets", Box::new(|items| items.clear()));
    let (exporter, _) = tenant("adns", &[none], &|_, _| false);
    let mut exporter = exporter.with_region(Some("de".to_string()));
    export::export(&mut exporter, "tsg-lab", &dir, &[]).unwrap();
    let (importer, _) = tenant("adns", &[], &|_, _| false);
    let importer = importer.with_region(Some("de".to_string()));
    let (result, out, _) = run_with(&dir, &[], false, Some(importer));
    assert!(result.is_ok(), "{result:?}\n{out}");
    assert!(
        out.contains("delete tenant adns/connection-source-subnets"),
        "{out}"
    );
    assert!(!out.contains("this delete adds a subnet"), "{out}");
}

/// Two data profiles named `dup` under the ids `first` and `second`,
/// and, with `outer`, a profile that names the second of them by its id.
fn profiles(first: &'static str, second: &'static str, outer: bool) -> Edit {
    (
        "data-profiles",
        Box::new(move |items| {
            let one = items[0].clone();
            for (id, text) in [(first, "aaa"), (second, "bbb")] {
                let mut dup = one.clone();
                set(&mut dup, "name", json!("dup"));
                set(&mut dup, "id", json!(id));
                set(&mut dup, "description", json!(text));
                items.push(dup);
            }
            if outer {
                let mut naming = one.clone();
                set(&mut naming, "name", json!("outer"));
                set(&mut naming, "id", json!("2009"));
                let id: u64 = second.parse().unwrap();
                set(
                    &mut naming,
                    "detection_rules",
                    json!([{"rule_type": "multi_profile", "multi_profile": {
                        "data_profile_ids": [(id)], "operator_type": "or"}}]),
                );
                items.push(naming);
            }
        }),
    )
}

/// An id that names an object of the collection it is listed in is
/// turned into a name before the copies of that collection are numbered
/// (`shape_tenant_listing`: `localize_with`, then `number_copies`). The
/// profile `outer` names the second `dup` (the one that gets `copy: 2`),
/// and the snapshot says `dup`, which is the first.
#[test]
fn rev2t_an_object_that_names_a_copy_of_its_own_collection_says_which_copy() {
    let base = Scratch::new("rev2t-own-copy");
    let dir = base.join("snap");
    let (mut exporter, _) = tenant("dlp", &[profiles("2002", "2003", true)], &|_, _| false);
    export::export(&mut exporter, "tsg-lab", &dir, &[]).unwrap();
    let text = std::fs::read_to_string(dir.join("tenant/dlp/data-profiles.yaml")).unwrap();
    let items = crate::yaml::parse(&text).unwrap();
    let items = items.as_array().unwrap();
    // The second `dup` is the copy, as the content order says.
    let copy = items.iter().find(|v| v["copy"] == json!(2)).unwrap();
    assert_eq!(copy["description"], json!("bbb"), "{text}");
    let outer = items.iter().find(|v| v["name"] == json!("outer")).unwrap();
    let named = &outer["detection_rules"][0]["multi_profile"]["data_profile_ids"];
    assert_eq!(named, &json!(["dup (copy 2)"]), "{text}");
}

/// What follows from it: the import of that snapshot into a tenant that
/// lacks `outer` creates it with the id of the other profile.
#[test]
fn rev2t_a_create_names_the_copy_the_source_named() {
    let base = Scratch::new("rev2t-own-copy-create");
    let dir = base.join("snap");
    let (mut exporter, _) = tenant("dlp", &[profiles("2002", "2003", true)], &|_, _| false);
    export::export(&mut exporter, "tsg-lab", &dir, &[]).unwrap();
    let (importer, t) = tenant("dlp", &[profiles("3002", "3003", false)], &|_, _| false);
    for _ in 0..6 {
        t.respond_api(
            "dlp",
            200,
            r#"{"id": "3009", "name": "outer", "content": []}"#,
        );
    }
    let (_, out, _) = run_with(&dir, &[], true, Some(importer));
    let created: Vec<String> = sent(&t, "dlp")
        .into_iter()
        .filter(|(m, url, _)| *m == Method::Post && url.ends_with("/data-profiles"))
        .map(|(_, _, body)| body)
        .collect();
    assert_eq!(created.len(), 1, "{created:?}\n{out}");
    assert!(
        created[0].contains("3003") && !created[0].contains("3002"),
        "the new profile names the first `dup`, and the source named the second:\n{}\n{out}",
        created[0]
    );
}

/// The control: a profile that names a profile whose name is its alone.
#[test]
fn rev2t_ok_a_profile_that_names_another_one_is_created_with_its_id() {
    let single = |id: &'static str, outer: bool| -> Edit {
        (
            "data-profiles",
            Box::new(move |items| {
                let one = items[0].clone();
                let mut inner = one.clone();
                set(&mut inner, "name", json!("inner"));
                set(&mut inner, "id", json!(id));
                items.push(inner);
                if outer {
                    let mut naming = one.clone();
                    set(&mut naming, "name", json!("outer"));
                    set(&mut naming, "id", json!("2009"));
                    let id: u64 = id.parse().unwrap();
                    set(
                        &mut naming,
                        "detection_rules",
                        json!([{"rule_type": "multi_profile", "multi_profile": {
                            "data_profile_ids": [(id)], "operator_type": "or"}}]),
                    );
                    items.push(naming);
                }
            }),
        )
    };
    let base = Scratch::new("rev2t-own-copy-ok");
    let dir = base.join("snap");
    let (mut exporter, _) = tenant("dlp", &[single("2002", true)], &|_, _| false);
    export::export(&mut exporter, "tsg-lab", &dir, &[]).unwrap();
    let (importer, t) = tenant("dlp", &[single("3002", false)], &|_, _| false);
    for _ in 0..6 {
        t.respond_api(
            "dlp",
            200,
            r#"{"id": "3009", "name": "outer", "content": []}"#,
        );
    }
    let (_, out, _) = run_with(&dir, &[], true, Some(importer));
    let created: Vec<String> = sent(&t, "dlp")
        .into_iter()
        .filter(|(m, url, _)| *m == Method::Post && url.ends_with("/data-profiles"))
        .map(|(_, _, body)| body)
        .collect();
    assert_eq!(created.len(), 1, "{created:?}\n{out}");
    assert!(created[0].contains("3002"), "{}\n{out}", created[0]);
}

/// Tests written with the fixes of the findings above.
mod fixes {
    use super::*;

    fn exported(name: &str, sites: &[Edit], refuse: &dyn Fn(&str, usize) -> bool) -> Scratch {
        let base = Scratch::new(name);
        let (mut exporter, _) = tenant("sdwan", sites, refuse);
        export::export(&mut exporter, "tsg-lab", &base.join("snap"), &[]).unwrap();
        base
    }

    fn wan_of_the_second(c: &str, n: usize) -> bool {
        c == "site-waninterfaces" && n == 1
    }

    #[test]
    fn a_refused_parent_is_recorded_with_a_marker_and_gets_a_question_mark() {
        let base = exported("fixc-unread-export", &[two_sites()], &wan_of_the_second);
        let dir = base.join("snap");
        let manifest = std::fs::read_to_string(dir.join("manifest.yaml")).unwrap();
        assert!(manifest.contains("unread_parents:"), "{manifest}");
        assert!(manifest.contains("api: Parents_Not_Read"), "{manifest}");
        let (_, _, unread) = snapshot::read_manifest_with(&dir).unwrap();
        let place = ("sdwan".to_string(), "site-waninterfaces".to_string());
        assert_eq!(unread[&place], ["example-sites-two"]);
        assert_eq!(unread.len(), 1);

        let (importer, _) = tenant("sdwan", &[two_sites()], &|_, _| false);
        let (result, out, _) = run_with(&dir, &[], false, Some(importer));
        assert!(result.is_ok(), "{result:?}\n{out}");
        let line = out
            .lines()
            .find(|l| l.starts_with("? tenant sdwan/site-waninterfaces: "))
            .unwrap_or_else(|| panic!("{out}"));
        assert!(
            line.contains("did not read this collection for `example-sites-two`"),
            "{line}"
        );
        assert!(line.contains("the 1 object(s)"), "{line}");
        assert!(out.contains("nothing to do"), "{out}");
    }

    #[test]
    fn a_snapshot_whose_parents_all_answered_has_no_key_and_no_marker() {
        let base = exported("fixc-unread-none", &[two_sites()], &|_, _| false);
        let manifest = std::fs::read_to_string(base.join("snap/manifest.yaml")).unwrap();
        assert!(!manifest.contains("unread_parents"), "{manifest}");
        assert!(!manifest.contains("Parents_Not_Read"), "{manifest}");
    }

    #[test]
    fn the_key_and_its_marker_come_together() {
        let base = exported("fixc-unread-pair", &[two_sites()], &wan_of_the_second);
        let path = base.join("snap/manifest.yaml");
        let manifest = std::fs::read_to_string(&path).unwrap();
        let marker = "  - api: Parents_Not_Read\n    collections: []\n";
        assert!(manifest.contains(marker), "{manifest}");
        std::fs::write(&path, manifest.replace(marker, "")).unwrap();
        let err = snapshot::read_manifest(&base.join("snap")).unwrap_err();
        assert!(
            format!("{err:#}").contains("lacks the `tenant` entry"),
            "{err:#}"
        );

        let (head, _) = manifest.split_once("unread_parents:").unwrap();
        std::fs::write(&path, head).unwrap();
        let err = snapshot::read_manifest(&base.join("snap")).unwrap_err();
        assert!(
            format!("{err:#}").contains("lacks `unread_parents`"),
            "{err:#}"
        );
    }

    #[test]
    fn diff_never_shows_what_is_below_a_refused_parent_as_added_or_deleted() {
        let part = exported("fixc-unread-diff-a", &[two_sites()], &wan_of_the_second);
        let whole = exported("fixc-unread-diff-b", &[two_sites()], &|_, _| false);
        let a = diff::Snapshot::open(&part.join("snap")).unwrap();
        let b = diff::Snapshot::open(&whole.join("snap")).unwrap();
        for (x, y) in [(&a, &b), (&b, &a)] {
            let text = diff::render(&diff::compare(x, y, &[]).unwrap());
            let lines: Vec<&str> = text
                .lines()
                .filter(|l| l.contains("waninterfaces"))
                .collect();
            assert_eq!(lines.len(), 1, "{text}");
            assert!(
                lines[0].starts_with("? tenant sdwan/site-waninterfaces: "),
                "{text}"
            );
        }
    }

    /// The site itself is not deleted while what belongs to it is not
    /// known, and what was read of it stays with it.
    #[test]
    fn a_parent_whose_children_were_not_read_is_not_deleted() {
        let base = exported("fixc-unread-parent", &[], &|_, _| false);
        let (importer, _) = tenant("sdwan", &[two_sites()], &wan_of_the_second);
        let (result, out, _) = run_with(&base.join("snap"), &[], false, Some(importer));
        assert!(result.is_ok(), "{result:?}\n{out}");
        let gone = |l: &&str| l.starts_with("delete tenant") && l.contains("example-sites-two");
        assert_eq!(out.lines().filter(gone).count(), 0, "{out}");
        assert!(
            out.contains("the API refused to list site-waninterfaces for it"),
            "{out}"
        );
    }
}

/// The finding about the baseline, for the two collections that have a
/// standing object.
mod standing {
    use super::*;
    use crate::import::tests::item_26::named;

    #[test]
    fn the_baseline_is_changed_as_the_baseline_and_the_ordinary_rule_waits() {
        let swapped: Edit = (
            "sign-in-policy",
            Box::new(|items| {
                let baseline = named(items, "name", "example-baseline-rule");
                set(baseline, "name", json!("corp-baseline"));
                let rule = named(items, "name", "example-sign-in-rule");
                set(rule, "name", json!("example-baseline-rule"));
                set(rule, "description", json!("an ordinary rule"));
            }),
        );
        let base = Scratch::new("fixc-baseline");
        let dir = base.join("snap");
        let (mut exporter, _) = tenant("browser", &[swapped], &|_, _| false);
        export::export(&mut exporter, "tsg-lab", &dir, &[]).unwrap();
        let (importer, _) = tenant("browser", &[], &|_, _| false);
        let (result, out, _) = run_with(&dir, &[], false, Some(importer));
        assert!(result.is_ok(), "{result:?}\n{out}");
        assert!(out.contains("+name: corp-baseline"), "{out}");
        assert!(!out.contains("an ordinary rule"), "{out}");
        assert!(!out.contains("lists no baseline"), "{out}");
        assert!(
            out.contains("a second one of that name is not created"),
            "{out}"
        );
        assert!(
            out.contains("? tenant browser/sign-in-policy-order/settings: names"),
            "{out}"
        );
        assert!(out.contains("plan: 0 to create, 1 to update"), "{out}");
    }

    const DEFAULT_CLUSTER: &str = "00000000-0000-4000-8000-00000000300e";

    /// A hub cluster is told by its name and site, and the default one
    /// of a site (`default_cluster`) by its flag. The snapshot's default
    /// cluster has another name, and it holds an ordinary cluster under
    /// the name of the tenant's default one.
    #[test]
    fn an_ordinary_cluster_never_overwrites_the_default_cluster_of_a_site() {
        let swapped: Edit = (
            "site-hubclusters",
            Box::new(|items| {
                let mut ordinary = items[0].clone();
                set(&mut ordinary, "default_cluster", json!(false));
                set(&mut ordinary, "description", json!("an ordinary cluster"));
                set(
                    &mut ordinary,
                    "id",
                    json!("00000000-0000-4000-8000-00000000300f"),
                );
                set(&mut items[0], "name", json!("corp-default"));
                items.push(ordinary);
            }),
        );
        let base = Scratch::new("fixc-default-cluster");
        let dir = base.join("snap");
        let (mut exporter, _) = tenant("sdwan", &[swapped], &|_, _| false);
        export::export(&mut exporter, "tsg-lab", &dir, &[]).unwrap();
        let (importer, t) = tenant("sdwan", &[], &|_, _| false);
        let (_, out, _) = run_with(&dir, &[], true, Some(importer));
        assert!(
            out.contains("a second one of that name is not created"),
            "{out}"
        );
        for (method, url, body) in sent(&t, "sdwan") {
            assert!(
                !(url.ends_with(DEFAULT_CLUSTER) && body.contains("an ordinary cluster")),
                "{method:?} {url} writes an ordinary cluster over the default one:\n{body}\n{out}"
            );
        }
        let planned: Vec<&str> = out
            .lines()
            .filter(|l| l.starts_with("update tenant sdwan/site-hubclusters"))
            .collect();
        assert!(planned.is_empty(), "{out}");
    }
}

/// The unconfirmed point of the review: the category of a profile's
/// override is an id of the tenant's catalog, and nothing shows that
/// another tenant has the same ids.
mod category_ids {
    use super::*;

    fn snapshot_of(name: &str, tsg: &str) -> Scratch {
        let base = Scratch::new(name);
        let (exporter, _) = tenant("adns", &[], &|_, _| false);
        let mut exporter = exporter.with_region(Some("de".to_string()));
        export::export(&mut exporter, tsg, &base.join("snap"), &[]).unwrap();
        base
    }

    fn without_the_profile() -> ScmClient {
        let none: Edit = (
            "profiles",
            Box::new(|items| items.retain(|v| v["name"] != json!("example-profile"))),
        );
        let sources: Edit = ("connection-sources", Box::new(|items| items.clear()));
        let subnets: Edit = ("connection-source-subnets", Box::new(|items| items.clear()));
        let (importer, _) = tenant("adns", &[none, sources, subnets], &|_, _| false);
        importer.with_region(Some("de".to_string()))
    }

    /// A category travels by its name (the catalog is read for names
    /// and ids), so a profile with a category override is written into
    /// another tenant, and the plan shows the name and no id of the
    /// source tenant.
    #[test]
    fn a_category_override_goes_into_another_tenant_by_its_name() {
        let base = snapshot_of("fixc-category-other", "tsg-other");
        let (result, out, _) =
            run_with(&base.join("snap"), &[], false, Some(without_the_profile()));
        assert!(result.is_ok(), "{result:?}\n{out}");
        assert!(
            out.contains("create tenant adns/profiles/example-profile"),
            "{out}"
        );
        assert!(out.contains("category_id: example-category"), "{out}");
        assert!(
            !out.contains("00000000-0000-4000-8000-000000000008"),
            "{out}"
        );
    }

    #[test]
    fn a_category_override_goes_back_into_its_own_tenant() {
        let base = snapshot_of("fixc-category-own", "tsg-lab");
        let (result, out, _) =
            run_with(&base.join("snap"), &[], false, Some(without_the_profile()));
        assert!(result.is_ok(), "{result:?}\n{out}");
        assert!(
            out.contains("create tenant adns/profiles/example-profile"),
            "{out}"
        );
    }
}
