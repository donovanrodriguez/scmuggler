use super::{pull, Pulled, Purpose, Wanted};
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::client::{self, ScmClient};
use crate::http::fake::FakeTransport;
use crate::json::{self, json, Value};
use crate::snapshot::Manifest;
use std::collections::BTreeMap;
use std::fmt::Write as _;

const U: [&str; 6] = [
    "00000000-0000-4000-8000-0000000000a1",
    "00000000-0000-4000-8000-0000000000a2",
    "00000000-0000-4000-8000-0000000000a3",
    "00000000-0000-4000-8000-0000000000a4",
    "00000000-0000-4000-8000-0000000000a5",
    "00000000-0000-4000-8000-0000000000a6",
];

fn page(items: Vec<Value>) -> String {
    let total = items.len();
    json!({"data": items, "total": total}).to_string()
}

fn strings(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| n.to_string()).collect()
}

fn picked(names: &[&str]) -> Vec<&'static client::Collection> {
    names
        .iter()
        .map(|n| client::collection_named(n).unwrap().1)
        .collect()
}

/// `All` (snippets `branch` and `locked`), `Mid` below it (snippet `hub`),
/// and `Leaf` below `Mid`.
fn tree_listing() -> String {
    json!({"data": [
        {"name": "All", "parent": "", "type": "container", "snippets": ["branch", "locked"]},
        {"name": "Mid", "parent": "All", "type": "container", "snippets": ["hub"]},
        {"name": "Leaf", "parent": "Mid", "type": "container"},
    ], "total": 3})
    .to_string()
}

/// Two custom snippets and a read-only one.
fn definitions() -> String {
    page(vec![
        json!({"id": (U[0]), "name": "branch", "description": "one", "enable_prefix": false}),
        json!({"id": (U[1]), "name": "hub", "description": "two", "enable_prefix": false}),
        json!({"id": (U[2]), "name": "locked", "type": "readonly"}),
    ])
}

/// What every listing of the main queue answers: an own object, the copy
/// of a locked snippet's object, an object of a device, the marker of
/// `hub` in `Mid`, and an object of the snippet `branch`.
fn generic() -> String {
    page(vec![
        json!({"id": (U[0]), "name": "own", "action": "allow"}),
        json!({"id": (U[1]), "name": "ship", "folder": "All", "snippet": "locked", "action": "allow"}),
        json!({"id": (U[2]), "name": "dev", "device": "fw", "action": "allow"}),
        json!({"id": (U[3]), "name": "hub", "folder": "Mid"}),
        json!({"id": (U[4]), "name": "sr", "snippet": "branch", "action": "allow"}),
        json!({"id": (U[5]), "name": "bare", "folder": "All"}),
    ])
}

fn tenant(queue_products: bool) -> (ScmClient, FakeTransport) {
    tenant_serving(queue_products, true)
}

/// As `tenant`; without `steering`, the tenant does not serve
/// `steering-rules`.
fn tenant_serving(queue_products: bool, steering: bool) -> (ScmClient, FakeTransport) {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    t.respond(200, &tree_listing());
    for _ in 0..120 {
        t.respond(200, &generic());
    }
    for _ in 0..3 {
        t.respond_setup(200, &definitions());
    }
    if queue_products {
        crate::scope::fixtures::queue_all(&t);
    }
    if !steering {
        t.does_not_serve("steering-rules");
    }
    let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
    (client, t)
}

fn dump(out: &mut String, t: &FakeTransport, result: &crate::error::Result<Pulled>) {
    for r in t.all_requests() {
        writeln!(out, "  > {} {}", r.method, r.url).unwrap();
    }
    match result {
        Err(e) => writeln!(out, "  ERR {e:#}").unwrap(),
        Ok(p) => {
            let mut m = p.manifest.clone();
            m.exported_at = String::new();
            writeln!(out, "  manifest {m:?}").unwrap();
            for (dir, c, items) in &p.files {
                let text = json::to_string(&Value::Array(items.clone()));
                writeln!(out, "  file {dir}/{c} {text}").unwrap();
            }
            writeln!(out, "  ids {:?}", p.ids).unwrap();
            writeln!(out, "  tree {:?}", p.tree).unwrap();
            writeln!(out, "  warnings {:#?}", p.warnings).unwrap();
            writeln!(out, "  tenant_warnings {:#?}", p.tenant_warnings).unwrap();
            writeln!(out, "  refused_parents {:?}", p.refused_parents).unwrap();
            writeln!(out, "  unserved {:?}", p.unserved).unwrap();
            writeln!(out, "  left_out {:?}", p.left_out).unwrap();
            let scoped: Vec<String> = p
                .device_scoped
                .iter()
                .map(|(f, c, i)| format!("{f}/{c}:{}", json::to_string(&Value::Array(i.clone()))))
                .collect();
            writeln!(out, "  device_scoped {scoped:?}").unwrap();
        }
    }
}

/// A snapshot of the whole tenant with predefined content, as the
/// manifest an export replaces.
fn previous_manifest(predefined: bool) -> Manifest {
    let (mut client, _) = tenant(true);
    let mut wanted = Wanted::for_export(picked(&["addresses", "tags", "security-rules"]))
        .with_predefined(predefined);
    wanted.tenant_level = true;
    pull(
        &mut client,
        "0",
        &[],
        &wanted,
        Purpose::Export { previous: None },
    )
    .unwrap()
    .manifest
}

/// Runs a pull for every combination of purpose, `--with-predefined`,
/// limit, tenant level, `--no-children`, secrets (with a collection the
/// tenant does not serve), and API selection, and
/// writes the requests and the whole result of each to the file
/// `REVPULL2_DUMP` names. Run on two commits with `--nocapture`, the two
/// files and the two stderr streams show any difference in behavior. It
/// asserts only that nothing panics.
#[test]
fn revpull2_matrix_of_pulls_for_a_comparison_of_two_commits() {
    let previous = [previous_manifest(false), previous_manifest(true)];
    let limits: [(&str, &[&str], &[&str]); 7] = [
        ("all", &[], &[]),
        ("folder", &["Mid"], &[]),
        ("gone", &["Gone"], &[]),
        ("snippet", &[], &["branch"]),
        ("both", &["Mid"], &["branch"]),
        ("locked", &[], &["locked"]),
        ("nosuch", &[], &["nosuch"]),
    ];
    let mut out = String::new();
    let mut count = 0;
    for purpose in ["export", "reexport", "diff", "import"] {
        for predefined in [false, true] {
            for (limit, only, snippets) in limits {
                for (level, with_folders) in [(false, false), (true, false), (true, true)] {
                    for exact in [false, true] {
                        for keep in [false, true] {
                            for apis in ["any", "named", "compared"] {
                                let label = format!(
                                    "{purpose} predefined={predefined} {limit} level={level} \
                                     twf={with_folders} exact={exact} keep={keep} apis={apis}"
                                );
                                eprintln!("== {label}");
                                writeln!(out, "== {label}").unwrap();
                                let (client, t) = tenant_serving(level, !keep);
                                let client = client.with_stored_secrets(keep);
                                let mut client = match apis {
                                    "named" => client.with_tenant_apis(&strings(&["dlp"])),
                                    "compared" => {
                                        client.with_compared_apis(strings(&["airs", "iam"]))
                                    }
                                    _ => client,
                                };
                                let mut names = FOUR.to_vec();
                                names.push("steering-rules");
                                let mut wanted = Wanted::for_export(picked(&names))
                                    .with_predefined(predefined)
                                    .with_snippets(&strings(snippets))
                                    .without_children(exact);
                                wanted.tenant_level = level;
                                wanted.tenant_with_folders = with_folders;
                                if keep {
                                    wanted.snippets =
                                        Some(picked(&["security-rules", "tags", "steering-rules"]));
                                }
                                if limit == "gone" {
                                    wanted.parents = BTreeMap::from([
                                        ("Gone".to_string(), "Up".to_string()),
                                        ("Up".to_string(), "Mid".to_string()),
                                    ]);
                                }
                                let purpose = match purpose {
                                    "export" => Purpose::Export { previous: None },
                                    "reexport" => Purpose::Export {
                                        previous: Some(&previous[usize::from(predefined)]),
                                    },
                                    "diff" => Purpose::Diff,
                                    _ => Purpose::Import,
                                };
                                let result =
                                    pull(&mut client, "0", &strings(only), &wanted, purpose);
                                dump(&mut out, &t, &result);
                                count += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(count, 4 * 2 * 7 * 3 * 2 * 2 * 3);
    if let Ok(path) = std::env::var("REVPULL2_DUMP") {
        std::fs::write(path, out).unwrap();
    }
}

fn purpose_of(label: &str) -> Purpose<'static> {
    match label {
        "export" => Purpose::Export { previous: None },
        "diff" => Purpose::Diff,
        _ => Purpose::Import,
    }
}

fn purposes() -> [(&'static str, Purpose<'static>); 3] {
    [
        ("export", Purpose::Export { previous: None }),
        ("diff", Purpose::Diff),
        ("import", Purpose::Import),
    ]
}

const RULES: [&str; 2] = ["security-rules", "security-rules-post"];
const FOUR: [&str; 4] = ["addresses", "tags", "security-rules", "security-rules-post"];

fn holds_object(pulled: &Pulled, dir: &str, collection: &str, name: &str) -> bool {
    pulled.files.iter().any(|(d, c, items)| {
        d == dir && *c == collection && items.iter().any(|i| i["name"] == name)
    })
}

/// Only an export that leaves out what SCM ships with records the keys of
/// the tenant-level objects it left out and takes the copies of a locked
/// snippet's objects out of its files. Every pull without predefined
/// content names the locked snippets in its manifest, whatever it is for.
#[test]
fn revpull2_only_an_export_without_predefined_content_records_what_it_left_out() {
    for (label, _) in purposes() {
        for predefined in [false, true] {
            let at = format!("{label} predefined={predefined}");
            let (mut client, _) = tenant(true);
            let mut wanted = Wanted::for_export(picked(&FOUR)).with_predefined(predefined);
            wanted.tenant_level = true;
            let pulled = pull(&mut client, "0", &[], &wanted, purpose_of(label)).unwrap();
            let locked = (!predefined).then(|| strings(&["locked"]));
            assert_eq!(pulled.manifest.without_predefined, locked, "{at}");
            let leaves_out = label == "export" && !predefined;
            assert_eq!(
                holds_object(&pulled, "All", "addresses", "ship"),
                !leaves_out,
                "{at}"
            );
            if !leaves_out {
                assert!(pulled.left_out.is_empty(), "{at}: {:?}", pulled.left_out);
                continue;
            }
            assert_eq!(pulled.left_out["setup"]["snippets"], ["locked"], "{at}");
            // Every collection that was read has an entry, also an empty one.
            let entries = pulled.manifest.tenant.as_ref().unwrap();
            let read: Vec<&crate::snapshot::TenantEntry> =
                entries.iter().filter(|t| t.has_dir()).collect();
            assert!(read.len() > 5, "{at}: {}", read.len());
            for entry in read {
                let keys = &pulled.left_out[&entry.api];
                for c in entry.collections.iter().filter(|c| entry.holds(c)) {
                    assert!(keys.contains_key(c), "{at}: {}/{c}", entry.api);
                }
            }
        }
    }
}

/// A pull that is limited to a folder reads no tenant-level config. When
/// it leaves out predefined content it lists the snippet definitions with
/// one request of its own, for every purpose, and records nothing as left
/// out, because it read no tenant-level object.
#[test]
fn revpull2_a_limited_pull_lists_the_snippets_only_to_find_the_locked_ones() {
    for (label, _) in purposes() {
        for predefined in [false, true] {
            let at = format!("{label} predefined={predefined}");
            let (mut client, t) = tenant(false);
            let wanted = Wanted::for_export(picked(&FOUR)).with_predefined(predefined);
            let only = strings(&["Mid"]);
            let pulled = pull(&mut client, "0", &only, &wanted, purpose_of(label)).unwrap();
            assert_eq!(t.setup_requests().len(), usize::from(!predefined), "{at}");
            let locked = (!predefined).then(|| strings(&["locked"]));
            assert_eq!(pulled.manifest.without_predefined, locked, "{at}");
            assert!(pulled.left_out.is_empty(), "{at}");
            assert_eq!(pulled.manifest.tenant, None, "{at}");
            assert!(t.subscription_requests().is_empty(), "{at}");
            // The locked snippet is attached above the folder and is not
            // read; with predefined content it is.
            let read: Vec<&str> = pulled
                .manifest
                .snippets
                .as_ref()
                .unwrap()
                .exported
                .iter()
                .map(|e| e.name.as_str())
                .collect();
            match predefined {
                true => assert_eq!(read, ["branch", "hub", "locked"], "{at}"),
                false => assert_eq!(read, ["branch", "hub"], "{at}"),
            }
            let leaves_out = label == "export" && !predefined;
            assert_eq!(
                holds_object(&pulled, "Mid", "tags", "ship"),
                !leaves_out,
                "{at}"
            );
        }
    }
}

/// What a pull reads of the tenant level: every API (with the
/// subscription first), the definitions of the named snippets alone, or
/// nothing, by the folders and snippets that are named and the two flags
/// of `Wanted`.
#[test]
fn revpull2_the_tenant_level_is_read_whole_for_named_snippets_or_not_at_all() {
    // (folders, snippets, tenant_level, tenant_with_folders, what is read)
    type Case = (
        &'static [&'static str],
        &'static [&'static str],
        bool,
        bool,
        &'static str,
    );
    let cases: [Case; 8] = [
        (&[], &[], true, false, "apis"),
        (&[], &[], true, true, "apis"),
        (&[], &[], false, false, "nothing"),
        (&["Mid"], &[], true, false, "nothing"),
        (&["Mid"], &[], true, true, "apis"),
        (&["Mid"], &[], false, true, "nothing"),
        (&[], &["branch"], true, true, "definitions"),
        (&["Mid"], &["branch"], false, false, "definitions"),
    ];
    for (label, _) in purposes() {
        for (only, snippets, level, with_folders, reads) in cases {
            let at = format!("{label} {only:?} {snippets:?} {level} {with_folders}");
            let (mut client, t) = tenant(reads == "apis");
            let mut wanted = Wanted::for_export(picked(&FOUR))
                .with_predefined(true)
                .with_snippets(&strings(snippets));
            wanted.tenant_level = level;
            wanted.tenant_with_folders = with_folders;
            let only = strings(only);
            let pulled = pull(&mut client, "0", &only, &wanted, purpose_of(label)).unwrap();
            let apis: Option<Vec<&str>> = pulled
                .manifest
                .tenant
                .as_ref()
                .map(|all| all.iter().map(|t| t.api.as_str()).collect());
            let tenant_requests = t.all_requests().len()
                - t.requests().len()
                - t.setup_requests().len()
                - t.snippet_requests().len()
                - t.subscription_requests().len();
            match reads {
                "apis" => {
                    let apis = apis.unwrap_or_else(|| panic!("{at}"));
                    assert!(apis.len() > 5 && apis.contains(&"setup"), "{at}: {apis:?}");
                    assert_eq!(t.subscription_requests().len(), 1, "{at}");
                    // The labels and the snippet definitions, read ahead.
                    assert_eq!(t.setup_requests().len(), 2, "{at}");
                    assert!(tenant_requests > 20, "{at}: {tenant_requests}");
                }
                "definitions" => {
                    assert_eq!(apis, Some(vec!["setup"]), "{at}");
                    let entry = pulled.manifest.tenant_entry("setup").unwrap();
                    assert_eq!(entry.collections, ["snippets"], "{at}");
                    let dir = crate::snapshot::tenant_dir("setup");
                    assert!(holds_object(&pulled, &dir, "snippets", "branch"), "{at}");
                    assert!(!holds_object(&pulled, &dir, "snippets", "hub"), "{at}");
                    assert!(t.subscription_requests().is_empty(), "{at}");
                    assert_eq!(t.setup_requests().len(), 1, "{at}");
                    assert_eq!(tenant_requests, 0, "{at}");
                }
                _ => {
                    assert_eq!(apis, None, "{at}");
                    assert!(t.subscription_requests().is_empty(), "{at}");
                    assert!(t.setup_requests().is_empty(), "{at}");
                    assert_eq!(tenant_requests, 0, "{at}");
                }
            }
        }
    }
}

/// The warnings of one folder listing come in a fixed order: the items of
/// a device, then the rules placed by inference, then the rules without
/// content. The last one names the result by the purpose.
#[test]
fn revpull2_the_warnings_of_a_rule_listing_keep_their_order_and_their_noun() {
    for (label, purpose) in purposes() {
        let (mut client, _) = tenant(false);
        let wanted = Wanted::for_export(picked(&RULES)).with_predefined(true);
        let only = strings(&["All"]);
        let wanted = wanted.without_children(true);
        let pulled = pull(&mut client, "0", &only, &wanted, purpose).unwrap();
        let folder: Vec<&String> = pulled
            .warnings
            .iter()
            .filter(|w| !w.contains("snippet"))
            .collect();
        assert_eq!(folder.len(), 3, "{label}: {:#?}", pulled.warnings);
        assert!(
            folder[0].starts_with("warning: All/security-rules: 1 object(s) scoped to a device"),
            "{label}: {}",
            folder[0]
        );
        assert!(
            folder[1].starts_with("warning: 4 of the security-rules in `All` have no `position`"),
            "{label}: {}",
            folder[1]
        );
        let noun = match label {
            "export" => "this snapshot",
            _ => "this tenant side",
        };
        assert!(
            folder[2].starts_with("warning: 1 of 5 security-rules have no `action`")
                && folder[2].contains(noun),
            "{label}: {}",
            folder[2]
        );
    }
}

/// A tenant with one folder that has the snippet `s` attached and that
/// does not serve `steering-rules`.
fn without_steering() -> (ScmClient, FakeTransport) {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    t.respond(
        200,
        &json!({"data": [{"name": "Top", "parent": "", "type": "container", "snippets": ["s"]}],
                "total": 1})
        .to_string(),
    );
    t.respond(200, &page(vec![json!({"id": (U[0]), "name": "t"})]));
    t.does_not_serve("steering-rules");
    let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
    (client, t)
}

/// An export takes a collection the tenant does not serve out of what its
/// snippet directories hold; a diff and an import side keep the selection
/// as it was asked. Every purpose reports the collection as not served.
#[test]
fn revpull2_only_an_export_forgets_an_unserved_collection_in_its_snippets() {
    for (label, purpose) in purposes() {
        let (mut client, t) = without_steering();
        let wanted = Wanted::for_export(picked(&["tags", "steering-rules"])).with_predefined(true);
        let pulled = pull(&mut client, "0", &[], &wanted, purpose).unwrap();
        assert_eq!(
            pulled.unserved.iter().copied().collect::<Vec<_>>(),
            ["steering-rules"],
            "{label}"
        );
        assert_eq!(t.service_requests().len(), 2, "{label}");
        assert_eq!(
            pulled.manifest.folders[0].unavailable,
            ["steering-rules"],
            "{label}"
        );
        let snippets = pulled.manifest.snippets.as_ref().unwrap();
        assert_eq!(snippets.exported.len(), 1, "{label}");
        match label {
            "export" => assert_eq!(snippets.collections, ["tags"], "{label}"),
            _ => assert_eq!(snippets.collections, ["tags", "steering-rules"], "{label}"),
        }
        // The selection the manifest records is the one that was asked.
        assert_eq!(
            pulled.manifest.collections,
            ["tags", "steering-rules"],
            "{label}"
        );
    }
}

/// An export stops when the snapshot it replaces holds a snippet file of a
/// collection the tenant does not serve now, although no folder held it.
#[test]
fn revpull2_a_snippet_file_of_an_unserved_collection_stops_the_export() {
    let wanted = Wanted::for_export(picked(&["tags", "steering-rules"])).with_predefined(true);
    let (mut client, _) = without_steering();
    let first = pull(
        &mut client,
        "0",
        &[],
        &wanted,
        Purpose::Export { previous: None },
    )
    .unwrap();
    let mut previous = first.manifest;
    // No folder of it held the collection, and a snippet did.
    assert_eq!(previous.folders[0].unavailable, ["steering-rules"]);
    previous.files = Some(strings(&[
        "Top/tags.yaml",
        "snippets/s/steering-rules.yaml",
        "snippets/s/tags.yaml",
    ]));
    let (mut client, _) = without_steering();
    let again = pull(
        &mut client,
        "0",
        &[],
        &wanted,
        Purpose::Export {
            previous: Some(&previous),
        },
    );
    let text = format!("{:#}", again.err().expect("the export goes on"));
    assert_eq!(
        text,
        "the snapshot in --out holds snippets/s/steering-rules.yaml, and the tenant does not \
         serve steering-rules now (its path answers HTTP 404); the export stops and the previous \
         snapshot is unchanged (export to another directory if the tenant no longer serves it)"
    );
    // A previous snapshot without such a file is replaced.
    previous.files = Some(strings(&["Top/tags.yaml", "snippets/s/tags.yaml"]));
    let (mut client, _) = without_steering();
    let purpose = Purpose::Export {
        previous: Some(&previous),
    };
    pull(&mut client, "0", &[], &wanted, purpose).unwrap();
}

/// For a diff or an import, a snippet whose name gives no directory name
/// is kept under `#` and its place among the snippets that were read, and
/// a snippet the API refuses counts for that place too. An export fails
/// on such a name.
#[test]
fn revpull2_a_snippet_without_a_directory_name_is_keyed_by_its_place() {
    let long = |c: &str| c.repeat(300);
    let (a, m, z) = (long("a"), long("m"), long("z"));
    let tenant = || {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.respond(
            200,
            &json!({"data": [{"name": "Top", "parent": "", "type": "container",
                              "snippets": [(z.as_str()), (a.as_str()), "plain", (m.as_str())]}],
                    "total": 1})
            .to_string(),
        );
        // The two rulebases of the folder, then one listing per snippet.
        t.respond(200, &page(Vec::new()));
        t.respond(200, &page(Vec::new()));
        t.respond(
            200,
            &page(vec![
                json!({"id": (U[0]), "name": "r", "snippet": (a.as_str()),
                              "action": "allow"}),
            ]),
        );
        t.respond(
            400,
            include_str!("../../tests/fixtures/api/error-snippet-missing.json"),
        );
        t.respond(200, &page(Vec::new()));
        t.respond(200, &page(Vec::new()));
        let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        (client, t)
    };
    let wanted = Wanted::for_export(picked(&["security-rules"])).with_predefined(true);
    for (label, purpose) in purposes() {
        let (mut client, _) = tenant();
        let result = pull(&mut client, "0", &[], &wanted, purpose);
        if label == "export" {
            let text = format!("{:#}", result.err().expect("an export has no such key"));
            assert!(text.starts_with("directory name of snippet `aaa"), "{text}");
            continue;
        }
        let pulled = result.unwrap();
        let snippets = pulled.manifest.snippets.as_ref().unwrap();
        let read: Vec<(&str, &str)> = snippets
            .exported
            .iter()
            .map(|e| (e.name.as_str(), e.dir.as_str()))
            .collect();
        assert_eq!(
            read,
            [(a.as_str(), "#0"), ("plain", "plain"), (z.as_str(), "#3")],
            "{label}"
        );
        assert_eq!(snippets.skipped, std::slice::from_ref(&m), "{label}");
        let dirs: Vec<&str> = pulled.files.iter().map(|(d, _, _)| d.as_str()).collect();
        assert_eq!(
            dirs,
            ["Top", "snippets/#0", "snippets/plain", "snippets/#3"],
            "{label}"
        );
    }
}

/// A snippet whose marker sits in the rule listing of one folder is read
/// although it is attached to none of the folders that were read, also
/// when another folder is read after the one with the marker.
#[test]
fn revpull2_a_marked_snippet_is_read_after_a_later_folder_was_read() {
    for (label, purpose) in purposes() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.respond(
            200,
            &json!({"data": [
                {"name": "All", "parent": "", "type": "container"},
                {"name": "Mid", "parent": "All", "type": "container", "snippets": ["hub"]},
                {"name": "Side", "parent": "", "type": "container"},
            ], "total": 3})
            .to_string(),
        );
        // `All`: the marker of `hub` in the pre rulebase, an empty post
        // rulebase. `Side`: two empty rulebases. Then the rules of `hub`.
        t.respond(
            200,
            &page(vec![json!({"id": (U[0]), "name": "hub", "folder": "Mid"})]),
        );
        for _ in 0..3 {
            t.respond(200, &page(Vec::new()));
        }
        t.respond(
            200,
            &page(vec![
                json!({"id": (U[1]), "name": "r", "snippet": "hub", "action": "allow"}),
            ]),
        );
        let mut client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        let wanted = Wanted::for_export(picked(&RULES))
            .with_predefined(true)
            .without_children(true);
        let only = strings(&["All", "Side"]);
        let pulled = pull(&mut client, "0", &only, &wanted, purpose).unwrap();
        let folders: Vec<&str> = pulled
            .manifest
            .folders
            .iter()
            .map(|f| f.name.as_str())
            .collect();
        assert_eq!(folders, ["All", "Side"], "{label}");
        let snippets = pulled.manifest.snippets.as_ref().unwrap();
        let read: Vec<&str> = snippets.exported.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(read, ["hub"], "{label}");
        assert!(
            holds_object(&pulled, "snippets/hub", "security-rules", "r"),
            "{label}"
        );
    }
}

/// An object that two folders list under one id has its masked secret
/// read by id once for the whole pull, not once per folder.
#[test]
fn revpull2_a_secret_is_read_by_id_once_for_all_folders() {
    const HASH: &str = "$5$salt$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let user = json!({"id": (U[0]), "name": "fu", "folder": "All", "password": "********"});
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    t.respond(
        200,
        &json!({"data": [
            {"name": "All", "parent": "", "type": "container"},
            {"name": "Mid", "parent": "All", "type": "container"},
        ], "total": 2})
        .to_string(),
    );
    let by_id = json!({"id": (U[0]), "name": "fu", "password": HASH}).to_string();
    t.respond(200, &page(vec![user.clone()]));
    t.respond(200, &by_id);
    t.respond(200, &page(vec![user]));
    // Spare answers, so that a second read by id would not end the test
    // before the count is checked.
    t.respond(200, &by_id);
    t.respond(200, &by_id);
    let mut client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
        .with_stored_secrets(true);
    let wanted = Wanted::for_export(picked(&["local-users"])).with_predefined(true);
    let pulled = pull(
        &mut client,
        "0",
        &[],
        &wanted,
        Purpose::Export { previous: None },
    )
    .unwrap();
    let asked = t
        .all_requests()
        .iter()
        .filter(|r| r.url.contains(U[0]))
        .count();
    assert_eq!(asked, 1);
    for dir in ["All", "Mid"] {
        let held = pulled
            .files
            .iter()
            .find(|(d, c, _)| d == dir && *c == "local-users")
            .unwrap();
        assert_eq!(held.2[0]["password"], HASH, "{dir}");
    }
    assert!(pulled.manifest.secrets_kept && pulled.manifest.tenant_secrets);
}

/// The three texts that list names keep their bytes: the collections a
/// folder lacks end in `more collections`, and the two tenant-level
/// warnings in `more`.
#[test]
fn revpull2_a_list_of_names_is_cut_after_five_and_says_what_is_counted() {
    let names = |n: usize| -> Vec<String> { (1..=n).map(|i| format!("n{i}")).collect() };
    for (of_what, tail) in [(" collections", " more collections"), ("", " more")] {
        let text = |n: usize| match of_what {
            "" => super::first_names(&names(n), ""),
            _ => super::short_list(&names(n)),
        };
        assert_eq!(text(0), "");
        assert_eq!(text(1), "n1");
        assert_eq!(text(5), "n1, n2, n3, n4, n5");
        assert_eq!(text(6), format!("n1, n2, n3, and 3{tail}"));
        assert_eq!(text(9), format!("n1, n2, n3, and 6{tail}"));
    }
    assert_eq!(
        super::first_names(&names(6), " collections"),
        super::short_list(&names(6))
    );
}
