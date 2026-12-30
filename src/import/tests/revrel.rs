//! Review of the fixes of the second tenant-level review (`c9658b2..f52a9ce`).

use super::item_26::{edited, set, Edit};
use super::*;
use crate::scope::fixtures;

/// A fake tenant whose listings of `api` are the fixtures with `edits`.
/// A collection below a parent gets one answer per parent, in the order
/// of the parents' names; `refuse(collection, n)` makes the answer for
/// the n-th parent an HTTP 404.
pub(super) fn tenant(
    api: &'static str,
    edits: &[Edit],
    refuse: &dyn Fn(&str, usize) -> bool,
) -> (ScmClient, FakeTransport) {
    tenant_with(api, edits, refuse, &|body| body)
}

/// As `tenant`, with every answer changed by `map`.
pub(super) fn tenant_with(
    api: &'static str,
    edits: &[Edit],
    refuse: &dyn Fn(&str, usize) -> bool,
    map: &dyn Fn(String) -> String,
) -> (ScmClient, FakeTransport) {
    tenant_per(api, edits, refuse, &|_, _, body| map(body))
}

/// As `tenant`, with the answer for the n-th parent changed by `map`.
pub(super) fn tenant_per(
    api: &'static str,
    edits: &[Edit],
    refuse: &dyn Fn(&str, usize) -> bool,
    map: &dyn Fn(&str, usize, String) -> String,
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
                false => t.respond_api(a, 200, &map(name, n, body_of(name))),
            };
        }
    }
    (client, t)
}

/// A second site next to the fixture's, which sorts after it.
pub(super) fn two_sites() -> Edit {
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

/// The requests of an apply to `api` that are no reads: method, URL, body.
pub(super) fn sent(t: &FakeTransport, api: &'static str) -> Vec<(Method, String, String)> {
    t.api_requests(api)
        .iter()
        .filter(|r| r.method != Method::Get)
        .map(|r| {
            let body = String::from_utf8_lossy(&r.body).into_owned();
            (r.method, r.url.clone(), body)
        })
        .collect()
}

pub(super) fn lines<'a>(out: &'a str, word: &str) -> Vec<&'a str> {
    out.lines().filter(|l| l.contains(word)).collect()
}

pub(super) fn exported(
    name: &str,
    edits: &[Edit],
    refuse: &dyn Fn(&str, usize) -> bool,
) -> Scratch {
    let base = Scratch::new(name);
    let (mut exporter, _) = tenant("sdwan", edits, refuse);
    export::export(&mut exporter, "tsg-lab", &base.join("snap"), &[]).unwrap();
    base
}

/// The objects below the second parent get ids of their own.
pub(super) fn own_ids(name: &str, n: usize, body: String) -> String {
    match n == 1 && (name.starts_with("site-") || name == "securitypolicyrules") {
        true => body.replace("-0000000030", "-0000000031"),
        false => body,
    }
}

pub(super) fn two_sets(of: &'static str) -> Edit {
    (
        of,
        Box::new(|items| {
            let mut other = items[0].clone();
            set(&mut other, "name", json!("example-sets-two"));
            set(
                &mut other,
                "id",
                json!("00000000-0000-4000-8000-00000000bb02"),
            );
            set(
                &mut other,
                "policyrule_order",
                json!(["00000000-0000-4000-8000-000000003102"]),
            );
            items.push(other);
        }),
    )
}

pub(super) fn second_network() -> Edit {
    (
        "wannetworks",
        Box::new(|items| {
            let mut other = items[0].clone();
            set(&mut other, "name", json!("example-wan-two"));
            set(
                &mut other,
                "id",
                json!("00000000-0000-4000-8000-00000000cc02"),
            );
            items.push(other);
        }),
    )
}

fn dups(a: &'static str) -> Edit {
    (
        "data-profiles",
        Box::new(move |items| {
            let one = items[0].clone();
            let naming = |id: &str| {
                let id: u64 = id.parse().unwrap();
                json!([{"rule_type": "multi_profile", "multi_profile": {
                    "data_profile_ids": [(id)], "operator_type": "or"}}])
            };
            for (name, id) in [("a", a), ("b", "3005")] {
                let mut p = one.clone();
                set(&mut p, "name", json!(name));
                set(&mut p, "id", json!(id));
                items.push(p);
            }
            for (id, names) in [("2002", a), ("2003", "3005")] {
                let mut dup = one.clone();
                set(&mut dup, "name", json!("dup"));
                set(&mut dup, "id", json!(id));
                set(&mut dup, "detection_rules", naming(names));
                items.push(dup);
            }
        }),
    )
}

/// Two sites and two legacy security policy sets, each parent with
/// objects of its own ids below it. `snap` and `live` say which listings
/// the export and the tenant read of the import refuse. Returns the plan.
pub(super) fn sdwan_plan(
    tag: &str,
    snap: &dyn Fn(&str, usize) -> bool,
    live: &dyn Fn(&str, usize) -> bool,
) -> String {
    let base = Scratch::new(&format!("revrel-{tag}"));
    let edits = || {
        vec![
            two_sites(),
            two_sets("securitypolicysets"),
            two_sets("securitypolicyset-order"),
        ]
    };
    let (mut exporter, _) = tenant_per("sdwan", &edits(), snap, &own_ids);
    export::export(&mut exporter, "tsg-lab", &base.join("snap"), &[]).unwrap();
    let (importer, _) = tenant_per("sdwan", &edits(), live, &own_ids);
    let (result, out, _) = run_with(&base.join("snap"), &[], false, Some(importer));
    assert!(result.is_ok(), "{result:?}\n{out}");
    out
}

pub(super) fn none(_: &str, _: usize) -> bool {
    false
}

pub(super) fn lan_of_the_second(c: &str, n: usize) -> bool {
    c == "site-lannetworks" && n == 1
}

pub(super) fn rules_of_the_second(c: &str, n: usize) -> bool {
    c == "securitypolicyrules" && n == 1
}

/// The control of the helpers: with every listing answered, the tenant
/// matches its own snapshot.
#[test]
fn revrel_ok_two_parents_with_objects_of_their_own_are_no_difference() {
    let out = sdwan_plan("ctl", &none, &none);
    assert!(
        out.contains("nothing to do: the tenant matches the snapshot"),
        "{out}"
    );
}

/// Finding 1 (`17e0716`). The export could not list the LAN networks of
/// one site, so the security zone of that site holds the id of its
/// network where a name would be (the listing that gives the name was
/// refused). `split_unread` takes the networks out of the comparison,
/// and the zone, which is another collection, is compared as it is: the
/// plan updates the zone of a site the snapshot read in part, and shows
/// the update as the removal of the zone's network.
#[test]
fn revrel_what_names_an_object_the_snapshot_did_not_read_is_not_updated() {
    let out = sdwan_plan("zone-snap", &lan_of_the_second, &none);
    assert!(
        out.contains("? tenant sdwan/site-lannetworks: "),
        "the control line is missing:\n{out}"
    );
    let updates = lines(&out, "update tenant sdwan/site-securityzones");
    assert!(
        updates.is_empty(),
        "an update is planned for a zone whose network the snapshot never read:\n{out}"
    );
}

/// The same for the rule order of a policy set: the rules of one set were
/// not listed for the export, so its order holds rule ids, and the plan
/// updates the order of that set (shown as the removal of its rule).
#[test]
fn revrel_the_order_of_a_set_whose_rules_the_snapshot_did_not_read_is_not_updated() {
    let out = sdwan_plan("order-snap", &rules_of_the_second, &none);
    assert!(
        out.contains("? tenant sdwan/securitypolicyrules: "),
        "the control line is missing:\n{out}"
    );
    let updates = lines(&out, "update tenant sdwan/securitypolicyset-order");
    assert!(
        updates.is_empty(),
        "an order update is planned for a set whose rules the snapshot never read:\n{out}"
    );
}

/// Controls: when it is the tenant read that was refused, what names the
/// unread objects gets a note and no write.
#[test]
fn revrel_ok_what_names_an_object_the_tenant_did_not_list_is_noted_and_not_written() {
    let out = sdwan_plan("zone-live", &none, &lan_of_the_second);
    assert!(lines(&out, "update tenant sdwan/").is_empty(), "{out}");
    assert!(lines(&out, "create tenant sdwan/").is_empty(), "{out}");
    assert!(lines(&out, "delete tenant sdwan/").is_empty(), "{out}");
    assert!(
        out.contains(
            "? tenant sdwan/site-securityzones/example-securityzones (example-sites-two): names"
        ),
        "{out}"
    );
    let out = sdwan_plan("order-live", &none, &rules_of_the_second);
    assert!(lines(&out, "update tenant sdwan/").is_empty(), "{out}");
    assert!(lines(&out, "delete tenant sdwan/").is_empty(), "{out}");
    assert!(
        out.contains("? tenant sdwan/securitypolicyset-order/example-sets-two: names"),
        "{out}"
    );
}

/// Finding 2 (`17e0716`). The tenant did not list the WAN interfaces of
/// one site. A WAN network the snapshot lacks is deleted, and nothing
/// says that the interfaces of that site, which may name it, were not
/// read: the delete check counts only what was listed, and the one `?`
/// line speaks of what is not compared.
#[test]
fn revrel_a_delete_that_an_unread_object_may_name_is_left_or_noted() {
    let wan = |c: &str, n: usize| c == "site-waninterfaces" && n == 1;
    let base = exported("revrel-unread-referrer", &[two_sites()], &none);
    let (importer, _) = tenant("sdwan", &[two_sites(), second_network()], &wan);
    let (result, out, _) = run_with(&base.join("snap"), &[], false, Some(importer));
    assert!(result.is_ok(), "{result:?}\n{out}");
    let deleted = out.contains("delete tenant sdwan/wannetworks/example-wan-two");
    let said = out
        .lines()
        .any(|l| l.contains("site-waninterfaces") && l.contains("were not checked"));
    assert!(
        !deleted || said,
        "a WAN network is deleted while the interfaces of a site were not read, without a \
         word that references from them were not checked:\n{out}"
    );
}

/// Finding 3 (`17e0716`). A snapshot that did not read the WAN interfaces
/// of a site is imported into a tenant that lacks the site. The site is
/// created with everything else of it, and the plan has no line that the
/// snapshot never read its WAN interfaces: the `?` line is printed only
/// when the other side holds objects there.
#[test]
fn revrel_a_parent_created_from_a_snapshot_that_did_not_read_below_it_gets_a_line() {
    let wan = |c: &str, n: usize| c == "site-waninterfaces" && n == 1;
    let base = exported("revrel-unread-create", &[two_sites()], &wan);
    let (importer, _) = tenant("sdwan", &[], &none);
    let (result, out, _) = run_with(&base.join("snap"), &[], false, Some(importer));
    assert!(result.is_ok(), "{result:?}\n{out}");
    assert!(
        out.contains("create tenant sdwan/sites/example-sites-two"),
        "{out}"
    );
    let said = out
        .lines()
        .any(|l| l.contains("site-waninterfaces") && l.contains("example-sites-two"));
    assert!(
        said,
        "the site is created and no line says that the snapshot did not read its WAN \
         interfaces:\n{out}"
    );
}

/// Finding 4 (`60347cf`). The copies of a name are numbered by their
/// content while the ids of the collection's own objects are still ids
/// (they become names after the numbering). Two profiles named `dup`
/// that differ only in which other profile they name are therefore
/// ordered by the ids of the profiles they name: two tenants with the
/// same config give the two copies opposite numbers, so a `diff` of the
/// two shows both as changed and an import swaps their content.
#[test]
fn revrel_copies_that_name_objects_of_their_collection_get_the_same_numbers_in_two_tenants() {
    let mut texts = Vec::new();
    for (tag, a) in [("one", "3001"), ("two", "3009")] {
        let base = Scratch::new(&format!("revrel-dups-{tag}"));
        let (mut exporter, _) = tenant("dlp", &[dups(a)], &none);
        export::export(&mut exporter, "tsg-lab", &base.join("snap"), &[]).unwrap();
        let file = base.join("snap/tenant/dlp/data-profiles.yaml");
        texts.push(std::fs::read_to_string(file).unwrap());
    }
    assert!(texts[0].contains("copy: 2"), "{}", texts[0]);
    assert!(!texts[0].contains("3005"), "{}", texts[0]);
    assert_eq!(
        texts[0], texts[1],
        "the same profiles under other ids are numbered the other way round"
    );
}

/// Control for finding 4: the same tenant gives the same numbers twice.
#[test]
fn revrel_ok_two_exports_of_one_tenant_number_the_copies_alike() {
    let mut texts = Vec::new();
    for tag in ["one", "two"] {
        let base = Scratch::new(&format!("revrel-dups-same-{tag}"));
        let (mut exporter, _) = tenant("dlp", &[dups("3001")], &none);
        export::export(&mut exporter, "tsg-lab", &base.join("snap"), &[]).unwrap();
        let file = base.join("snap/tenant/dlp/data-profiles.yaml");
        texts.push(std::fs::read_to_string(file).unwrap());
    }
    assert_eq!(texts[0], texts[1]);
    let items = crate::yaml::parse(&texts[0]).unwrap();
    let copy = items
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["copy"] == json!(2))
        .unwrap();
    let named = &copy["detection_rules"][0]["multi_profile"]["data_profile_ids"];
    assert_eq!(named, &json!(["b"]), "{}", texts[0]);
}

const BASELINE_ID: &str = "00000000-0000-4000-8000-000000000413";
const ORDINARY_ID: &str = "00000000-0000-4000-8000-000000000411";

/// Control for `93e7511`, the other way round: the tenant has an ordinary
/// rule under the name the snapshot's baseline has. The baseline is
/// changed under its own id, the ordinary rule is deleted under its own,
/// and no request writes the one over the other.
#[test]
fn revrel_ok_a_baseline_never_overwrites_an_ordinary_rule_of_its_name() {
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
    let base = Scratch::new("revrel-baseline-reverse");
    let dir = base.join("snap");
    let (mut exporter, _) = tenant("browser", &[], &none);
    export::export(&mut exporter, "tsg-lab", &dir, &[]).unwrap();
    let (importer, t) = tenant("browser", &[swapped], &none);
    for _ in 0..8 {
        let created = r#"{"id":"00000000-0000-4000-8000-000000000499"}"#;
        t.respond_api("browser", 200, created);
    }
    let (result, out, _) = run_with(&dir, &[], true, Some(importer));
    assert!(result.is_ok(), "{result:?}\n{out}");
    assert!(
        out.contains("update tenant browser/sign-in-policy/corp-baseline (Rule)"),
        "{out}"
    );
    assert!(
        out.contains("delete tenant browser/sign-in-policy/example-baseline-rule (Rule)"),
        "{out}"
    );
    assert!(
        out.contains("plan: 1 to create, 2 to update, 0 to move, 1 to delete"),
        "{out}"
    );
    let requests = sent(&t, "browser");
    let to = |id: &str| -> Vec<Method> {
        let at = requests.iter().filter(|(_, url, _)| url.ends_with(id));
        at.map(|(method, _, _)| *method).collect()
    };
    assert_eq!(to(BASELINE_ID), [Method::Patch], "{requests:?}");
    assert_eq!(to(ORDINARY_ID), [Method::Delete], "{requests:?}");
}

/// The tenant of the resolver with its answers changed by `map`, without
/// the profile of the fixture and what names it.
fn resolver_without_the_profile(map: &dyn Fn(String) -> String) -> ScmClient {
    let gone: Edit = (
        "profiles",
        Box::new(|items| items.retain(|v| v["name"] != json!("example-profile"))),
    );
    let sources: Edit = ("connection-sources", Box::new(|items| items.clear()));
    let subnets: Edit = ("connection-source-subnets", Box::new(|items| items.clear()));
    let (importer, _) = tenant_with("adns", &[gone, sources, subnets], &none, map);
    importer.with_region(Some("de".to_string()))
}

fn resolver_snapshot(
    tag: &str,
    refuse: &dyn Fn(&str, usize) -> bool,
    map: &dyn Fn(String) -> String,
) -> (Scratch, String) {
    let base = Scratch::new(&format!("revrel-{tag}"));
    let (exporter, _) = tenant_with("adns", &[], refuse, map);
    let mut exporter = exporter.with_region(Some("de".to_string()));
    export::export(&mut exporter, "tsg-other", &base.join("snap"), &[]).unwrap();
    let file = base.join("snap/tenant/adns/profiles.yaml");
    let text = std::fs::read_to_string(file).unwrap();
    (base, text)
}

const CATEGORY: &str = "00000000-0000-4000-8000-000000000008";

/// Controls for `f52a9ce`. A catalog whose ids are short texts, read by
/// a tenant whose catalog has other ids: the snapshot holds the name, and
/// the create is planned with the name.
#[test]
fn revrel_ok_a_category_with_a_short_id_travels_by_its_name() {
    let (base, text) = resolver_snapshot("category-short", &none, &|b| b.replace(CATEGORY, "8"));
    assert!(text.contains("category_id: example-category"), "{text}");
    let importer = resolver_without_the_profile(&|b| b.replace(CATEGORY, "9"));
    let (result, out, _) = run_with(&base.join("snap"), &[], false, Some(importer));
    assert!(result.is_ok(), "{result:?}\n{out}");
    assert!(
        out.contains("create tenant adns/profiles/example-profile"),
        "{out}"
    );
}

/// When the catalog is refused for the export, the id stays in the
/// snapshot whatever its form, and another tenant never gets a profile
/// with it: a short id is a name no category has, and a long one is an
/// id of another tenant.
#[test]
fn revrel_ok_a_category_id_the_export_could_not_name_is_never_written_into_another_tenant() {
    let refused = |c: &str, _: usize| c == "categories";
    for (tag, id) in [("short", "8"), ("long", CATEGORY)] {
        let (base, text) = resolver_snapshot(&format!("category-refused-{tag}"), &refused, &|b| {
            b.replace(CATEGORY, id)
        });
        assert!(!text.contains("example-category"), "{text}");
        let importer = resolver_without_the_profile(&|b| b.replace(CATEGORY, "9"));
        let (result, out, _) = run_with(&base.join("snap"), &[], false, Some(importer));
        assert!(result.is_ok(), "{result:?}\n{out}");
        assert!(
            lines(&out, "create tenant adns/profiles").is_empty(),
            "{out}"
        );
        assert!(
            out.contains("? tenant adns/profiles/example-profile: "),
            "{out}"
        );
    }
}

/// Mutation killers for `17e0716`.
mod unread {
    use super::*;

    fn wan_of_the_second(c: &str, n: usize) -> bool {
        c == "site-waninterfaces" && n == 1
    }

    /// The line names the side that did not read, and the other side as
    /// the holder, whichever side it was.
    #[test]
    fn revrel_ok_the_line_names_the_side_that_did_not_read() {
        let out = sdwan_plan("side-live", &none, &wan_of_the_second);
        let line = lines(&out, "? tenant sdwan/site-waninterfaces: ");
        assert_eq!(line.len(), 1, "{out}");
        assert!(line[0].contains(": tenant:lab did not read"), "{out}");
        assert!(line[0].contains("snap holds there"), "{out}");
        let out = sdwan_plan("side-snap", &wan_of_the_second, &none);
        let line = lines(&out, "? tenant sdwan/site-waninterfaces: ");
        assert_eq!(line.len(), 1, "{out}");
        assert!(line[0].contains("snap did not read"), "{out}");
        assert!(line[0].contains("that tenant:lab holds there"), "{out}");
    }

    /// Only the parent whose listing was refused is kept for it: an
    /// object of another collection that happens to have its name, and
    /// another parent of the same collection, are deleted as ever.
    #[test]
    fn revrel_ok_only_the_unread_parent_is_left_alone() {
        let namesake: Edit = (
            "natzones",
            Box::new(|items| {
                let mut other = items[0].clone();
                set(&mut other, "name", json!("example-sites-two"));
                set(
                    &mut other,
                    "id",
                    json!("00000000-0000-4000-8000-00000000dd02"),
                );
                set(&mut other, "default_for_public_interfaces", json!(false));
                items.push(other);
            }),
        );
        let base = exported("revrel-unread-namesake", &[two_sites()], &none);
        let (importer, _) = tenant("sdwan", &[two_sites(), namesake], &wan_of_the_second);
        let (result, out, _) = run_with(&base.join("snap"), &[], false, Some(importer));
        assert!(result.is_ok(), "{result:?}\n{out}");
        assert!(
            out.contains("delete tenant sdwan/natzones/example-sites-two"),
            "{out}"
        );

        // The first site was not read and is in the snapshot; the second
        // was read and is not in the snapshot.
        let wan_of_the_first = |c: &str, n: usize| c == "site-waninterfaces" && n == 0;
        let base = exported("revrel-unread-other-parent", &[], &none);
        let (importer, _) = tenant("sdwan", &[two_sites()], &wan_of_the_first);
        let (result, out, _) = run_with(&base.join("snap"), &[], false, Some(importer));
        assert!(result.is_ok(), "{result:?}\n{out}");
        assert!(
            !out.contains("the API refused to list site-waninterfaces for it"),
            "{out}"
        );
    }

    /// What the tenant did list below a parent that is left alone for a
    /// refused listing stays with it: the snapshot says nothing about the
    /// parent, so none of its other config is deleted from under it.
    #[test]
    fn what_was_read_below_an_unread_parent_that_stays_is_not_deleted() {
        let base = exported("revrel-unread-siblings", &[], &none);
        let (importer, _) = tenant_per("sdwan", &[two_sites()], &wan_of_the_second, &own_ids);
        let (result, out, _) = run_with(&base.join("snap"), &[], false, Some(importer));
        assert!(result.is_ok(), "{result:?}\n{out}");
        assert!(
            out.contains("the API refused to list site-waninterfaces for it"),
            "{out}"
        );
        assert!(lines(&out, "delete tenant sdwan/").is_empty(), "{out}");
        assert!(
            out.contains("? tenant sdwan/site-lannetworks: 1 object(s) of"),
            "{out}"
        );
    }

    /// The manifest key is checked as it is read: a list without an
    /// entry, an entry without a parent, and two entries for one
    /// collection do not load, and a parent named twice counts once.
    #[test]
    fn revrel_ok_the_manifest_key_is_read_strictly() {
        let base = exported("revrel-unread-manifest", &[two_sites()], &wan_of_the_second);
        let dir = base.join("snap");
        let path = dir.join("manifest.yaml");
        let manifest = std::fs::read_to_string(&path).unwrap();
        let entry = "unread_parents:\n  - api: sdwan\n    collection: site-waninterfaces\n    \
                     parents:\n      - example-sites-two\n";
        assert!(manifest.contains(entry), "{manifest}");
        let with = |text: &str| {
            std::fs::write(&path, manifest.replace(entry, text)).unwrap();
            snapshot::read_manifest_with(&dir).map_err(|e| format!("{e:#}"))
        };
        let err = with("unread_parents: []\n").unwrap_err();
        assert!(err.contains("is not a list of entries"), "{err}");
        let no_parents =
            "unread_parents:\n  - api: sdwan\n    collection: site-waninterfaces\n    parents: []\n";
        let err = with(no_parents).unwrap_err();
        assert!(err.contains("unread_parents[0] is not"), "{err}");
        let twice = format!(
            "{entry}  - api: sdwan\n    collection: site-waninterfaces\n    parents:\n      - x\n"
        );
        let err = with(&twice).unwrap_err();
        assert!(err.contains("unread_parents[1] repeats"), "{err}");
        let repeated = format!("{entry}      - example-sites-two\n      - a\n");
        let (_, _, unread) = with(&repeated).unwrap();
        let place = ("sdwan".to_string(), "site-waninterfaces".to_string());
        assert_eq!(unread[&place], ["a", "example-sites-two"]);
        // A parent with control characters is escaped where it is printed.
        let hostile = entry.replace("example-sites-two", "\"evil\\u001b[2J\"");
        let (_, _, unread) = with(&hostile).unwrap();
        assert_eq!(unread[&place], ["evil\u{1b}[2J"]);
    }
}

/// Mutation killers for `93e7511`.
mod standing {
    use super::*;
    use crate::import::tests::item_26::named;

    /// The note says which of the two is the default one.
    #[test]
    fn revrel_ok_the_note_says_which_side_has_the_default_object() {
        let swapped: Edit = (
            "sign-in-policy",
            Box::new(|items| {
                let baseline = named(items, "name", "example-baseline-rule");
                set(baseline, "name", json!("corp-baseline"));
                let rule = named(items, "name", "example-sign-in-rule");
                set(rule, "name", json!("example-baseline-rule"));
            }),
        );
        let base = Scratch::new("revrel-standing-note");
        let dir = base.join("snap");
        let (mut exporter, _) = tenant("browser", &[swapped], &none);
        export::export(&mut exporter, "tsg-lab", &dir, &[]).unwrap();
        let (importer, _) = tenant("browser", &[], &none);
        let (result, out, _) = run_with(&dir, &[], false, Some(importer));
        assert!(result.is_ok(), "{result:?}\n{out}");
        let note = lines(&out, "a second one of that name is not created");
        assert_eq!(note.len(), 1, "{out}");
        assert!(
            note[0].contains("tenant:lab holds a ")
                && note[0].contains("that is the default one there"),
            "{out}"
        );
        assert!(note[0].contains("snap is an ordinary one"), "{out}");
    }
}

/// Mutation killer for `646c7fe`: a delete without a text of its own
/// gets no side effect note at all.
#[test]
fn revrel_ok_a_delete_without_a_text_of_its_own_gets_no_side_effect_note() {
    let base = Scratch::new("revrel-delete-effect");
    let dir = base.join("snap");
    let gone: Edit = ("connection-source-subnets", Box::new(|items| items.clear()));
    let (exporter, _) = tenant("adns", &[gone], &none);
    let mut exporter = exporter.with_region(Some("de".to_string()));
    export::export(&mut exporter, "tsg-lab", &dir, &[]).unwrap();
    let (importer, _) = tenant("adns", &[], &none);
    let importer = importer.with_region(Some("de".to_string()));
    let (result, out, _) = run_with(&dir, &[], false, Some(importer));
    assert!(result.is_ok(), "{result:?}\n{out}");
    assert!(
        out.contains("delete tenant adns/connection-source-subnets"),
        "{out}"
    );
    assert!(!out.contains("this delete"), "{out}");
}

/// Finding 5 (`93e7511`). Both tenants have the hub clusters `alpha` and
/// `beta` at a site, and the default flag sits on the other one. Each
/// pair is taken apart into a delete and an add. The add of `beta` (the
/// snapshot's default cluster) is not planned, because the tenant's
/// ordinary `beta` has the name, and the delete of that ordinary `beta`
/// is planned all the same: after the apply the site has no cluster
/// `beta` at all, with a note that says a second one was not created.
/// A delete of one half is planned only with the write of the other.
#[test]
fn revrel_a_cluster_is_not_deleted_for_a_namesake_that_is_not_created() {
    let clusters = |default_first: bool| -> Edit {
        (
            "site-hubclusters",
            Box::new(move |items| {
                let mut beta = items[0].clone();
                set(&mut items[0], "name", json!("alpha"));
                set(&mut items[0], "default_cluster", json!(default_first));
                set(&mut beta, "name", json!("beta"));
                set(&mut beta, "default_cluster", json!(!default_first));
                set(
                    &mut beta,
                    "id",
                    json!("00000000-0000-4000-8000-00000000300f"),
                );
                items.push(beta);
            }),
        )
    };
    let base = Scratch::new("revrel-flag-swap");
    let dir = base.join("snap");
    let (mut exporter, _) = tenant("sdwan", &[clusters(false)], &none);
    export::export(&mut exporter, "tsg-lab", &dir, &[]).unwrap();
    let (importer, _) = tenant("sdwan", &[clusters(true)], &none);
    let (result, out, _) = run_with(&dir, &[], false, Some(importer));
    assert!(result.is_ok(), "{result:?}\n{out}");
    let not_created = out.lines().any(|l| {
        l.starts_with("? tenant sdwan/site-hubclusters/beta (example-sites): ")
            && l.contains("a second one of that name is not created")
    });
    assert!(not_created, "{out}");
    assert!(
        !out.contains("delete tenant sdwan/site-hubclusters/beta (example-sites)"),
        "the cluster is deleted and the one that takes its name is not created:\n{out}"
    );
}

/// Final review of the fix pass before 1.0.0-rc1.
mod revfin;
