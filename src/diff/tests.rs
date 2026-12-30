use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::http::Method;
use crate::json::json;
use crate::scratch::Scratch;

/// What a fake tenant answers: its folders as `(name, parent)` pairs,
/// and the items of a collection in a folder (empty when not given).
#[derive(Clone, Default)]
struct Tenant {
    folders: Vec<(&'static str, &'static str)>,
    items: Vec<(&'static str, &'static str, Vec<Value>)>,
    refused: Vec<(&'static str, &'static str)>,
}

const REFUSAL: &str = include_str!("../../tests/fixtures/api/error-folder-pattern.json");

impl Tenant {
    fn shared(collection: &'static str, items: Vec<Value>) -> Self {
        Tenant {
            folders: vec![("Shared", "")],
            items: vec![("Shared", collection, items)],
            refused: Vec::new(),
        }
    }

    /// A client with the answers for one pull of `folders`, in request
    /// order, and the transport that records what was sent.
    fn client(&self, folders: &[&str]) -> (ScmClient, FakeTransport) {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let listing: Vec<Value> = self
            .folders
            .iter()
            .map(
                |(name, parent)| json!({"name": (*name), "parent": (*parent), "type": "container"}),
            )
            .collect();
        let total = listing.len();
        t.respond(
            200,
            &json!({"data": listing, "limit": 200, "offset": 0, "total": total}).to_string(),
        );
        for folder in folders {
            for c in EXPORT_PATHS {
                if self.refused.contains(&(*folder, c.name)) {
                    t.respond(400, REFUSAL);
                    continue;
                }
                let mut data = self
                    .items
                    .iter()
                    .find(|(f, n, _)| f == folder && *n == c.name)
                    .map(|(_, _, items)| items.clone())
                    .unwrap_or_default();
                if c.name == "security-rules-post" {
                    for item in &mut data {
                        if let Value::Object(fields) = item {
                            fields.insert("position".to_string(), Value::from("post"));
                        }
                    }
                }
                let total = data.len();
                t.respond(200, &json!({"data": data, "total": total}).to_string());
            }
            // So have the listings behind a predefined catalog.
            for c in client::ON_REQUEST_PATHS
                .iter()
                .filter(|c| c.list.catalog.is_some())
            {
                if self.refused.contains(&(*folder, c.name)) {
                    t.respond_catalog(400, REFUSAL);
                } else {
                    let data = self
                        .items
                        .iter()
                        .find(|(f, n, _)| f == folder && *n == c.name)
                        .map(|(_, _, items)| items.clone())
                        .unwrap_or_default();
                    let total = data.len();
                    t.respond_catalog(200, &json!({"data": data, "total": total}).to_string());
                }
            }
            // The shaped collections have a queue of their own.
            for c in client::SHAPED_PATHS.iter().filter(|c| c.serves(folder)) {
                if self.refused.contains(&(*folder, c.name)) {
                    t.respond_shaped_for(c.name, 400, REFUSAL);
                    continue;
                }
                let data = self
                    .items
                    .iter()
                    .find(|(f, n, _)| f == folder && *n == c.name)
                    .map(|(_, _, items)| items.clone())
                    .unwrap_or_default();
                t.respond_shaped_for(c.name, 200, &client::answer_of(c, &data));
            }
        }
        let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        (client, t)
    }
}

/// Runs `diff` with tenant sides answered by `clients`, by tenant name.
fn run_with(
    a: &str,
    b: &str,
    only: &[&str],
    clients: Vec<(&str, ScmClient)>,
) -> (Result<bool>, String) {
    run_as(a, b, only, false, clients)
}

/// As `run_with`; with `exact`, as `--no-children` runs it.
fn run_as(
    a: &str,
    b: &str,
    only: &[&str],
    exact: bool,
    clients: Vec<(&str, ScmClient)>,
) -> (Result<bool>, String) {
    let mut clients: Vec<(String, Option<ScmClient>)> = clients
        .into_iter()
        .map(|(n, c)| (n.to_string(), Some(c)))
        .collect();
    let mut connect = |name: &str| -> Result<(ScmClient, String)> {
        let Some((_, slot)) = clients.iter_mut().find(|(n, _)| n == name) else {
            bail!("tenant `{name}` is not in the config");
        };
        let client = slot.take().expect("each tenant side connects once");
        Ok((client, format!("tsg-{name}")))
    };
    let only: Vec<String> = only.iter().map(|s| s.to_string()).collect();
    let mut out = Vec::new();
    let limits = Limits {
        folders: &only,
        exact,
        ..Limits::default()
    };
    let result = run_limited(a, b, limits, &mut connect, &mut out);
    (result, String::from_utf8(out).unwrap())
}

fn scratch(name: &str) -> Scratch {
    Scratch::new(&format!("diff-{name}"))
}

/// Every path under `dir` with the bytes of each file, sorted.
fn tree(dir: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                out.push((path.clone(), None));
                todo.push(path);
            } else {
                let bytes = std::fs::read(&path).unwrap();
                out.push((path, Some(bytes)));
            }
        }
    }
    out.sort();
    out
}

fn lines(text: &str) -> Vec<&str> {
    text.lines().collect()
}

fn rules() -> Vec<Value> {
    vec![
        json!({"id": "11111111-1111-4111-8111-111111111111", "name": "web", "folder": "Shared",
                   "action": "allow", "source": ["b", "a"]}),
        json!({"id": "22222222-2222-4222-8222-222222222222", "name": "deny-all", "folder": "Shared",
                   "action": "deny", "source": ["any"]}),
    ]
}

#[test]
fn a_snapshot_against_the_tenant_it_was_exported_from_has_no_differences() {
    let tenant = Tenant {
        folders: vec![("All", ""), ("Shared", "All")],
        items: vec![
            (
                "All",
                "tags",
                vec![json!({"id": "t1", "name": "prod", "folder": "All"})],
            ),
            (
                "Shared",
                "tags",
                vec![json!({"id": "t1", "name": "prod", "folder": "All"})],
            ),
            ("Shared", "security-rules", rules()),
        ],
        refused: vec![("All", "security-rules"), ("All", "security-rules-post")],
    };
    let base = scratch("round-trip");
    let snap = base.join("snap");
    let (mut exporter, _) = tenant.client(&["All", "Shared"]);
    export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();
    let before = tree(&base);

    let (client, t) = tenant.client(&["All", "Shared"]);
    let side = snap.to_str().unwrap();
    let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);

    assert!(result.unwrap(), "{out}");
    assert_eq!(
        lines(&out),
        [
            format!("--- {side} (tsg tsg-lab)").as_str(),
            "+++ tenant:lab (tsg tsg-lab)",
            "no differences"
        ]
    );
    assert_eq!(tree(&base), before, "a tenant side writes no file");
    let requests = t.requests();
    assert_eq!(requests.len(), 2 + 2 * EXPORT_PATHS.len());
    assert!(requests[1..].iter().all(|r| r.method == Method::Get));
    std::fs::remove_dir_all(base).unwrap();
}

/// The tenant side goes through the same canonical form as an export:
/// ids are dropped, set arrays are sorted, and server order outside a
/// rulebase does not matter.
#[test]
fn two_tenants_with_the_same_config_in_another_order_have_no_differences() {
    let a = Tenant {
        folders: vec![("Shared", "")],
        items: vec![
            ("Shared", "security-rules", rules()),
            (
                "Shared",
                "tags",
                vec![
                    json!({"id": "1", "name": "a"}),
                    json!({"id": "2", "name": "b"}),
                ],
            ),
        ],
        refused: Vec::new(),
    };
    let mut other_rules = rules();
    other_rules[0] = json!({"id": "99999999-9999-4999-8999-999999999999", "name": "web",
                                "folder": "Shared", "action": "allow", "source": ["a", "b"]});
    let b = Tenant {
        folders: vec![("Shared", "")],
        items: vec![
            ("Shared", "security-rules", other_rules),
            (
                "Shared",
                "tags",
                vec![
                    json!({"id": "8", "name": "b"}),
                    json!({"id": "7", "name": "a"}),
                ],
            ),
        ],
        refused: Vec::new(),
    };
    let (result, out) = run_with(
        "tenant:lab",
        "tenant:prod",
        &[],
        vec![
            ("lab", a.client(&["Shared"]).0),
            ("prod", b.client(&["Shared"]).0),
        ],
    );
    assert!(result.unwrap(), "{out}");
    assert_eq!(
        lines(&out),
        [
            "--- tenant:lab (tsg tsg-lab)",
            "+++ tenant:prod (tsg tsg-prod)",
            "no differences"
        ]
    );
}

#[test]
fn two_tenants_that_differ_are_reported_with_adds_changes_deletes_and_order() {
    let a = Tenant {
        folders: vec![("Shared", "")],
        items: vec![
            ("Shared", "security-rules", rules()),
            (
                "Shared",
                "tags",
                vec![
                    json!({"name": "gone"}),
                    json!({"name": "kept", "color": "Red"}),
                ],
            ),
        ],
        refused: Vec::new(),
    };
    let mut moved = rules();
    moved.reverse();
    let b = Tenant {
        folders: vec![("Shared", "")],
        items: vec![
            ("Shared", "security-rules", moved),
            (
                "Shared",
                "tags",
                vec![
                    json!({"name": "kept", "color": "Blue"}),
                    json!({"name": "new"}),
                ],
            ),
        ],
        refused: Vec::new(),
    };
    let (result, out) = run_with(
        "tenant:lab",
        "tenant:prod",
        &[],
        vec![
            ("lab", a.client(&["Shared"]).0),
            ("prod", b.client(&["Shared"]).0),
        ],
    );
    assert!(!result.unwrap());
    assert_eq!(
        lines(&out)[2..],
        [
            "M Shared/tags/kept",
            "  @@ -1,2 +1,2 @@",
            "  -color: Red",
            "  +color: Blue",
            "   name: kept",
            "A Shared/tags/new",
            "D Shared/tags/gone",
            "O Shared/security-rules: order changed",
            "  @@ -1,2 +1,2 @@",
            "  -web",
            "   deny-all",
            "  +web",
        ]
    );
}

/// A folder only one tenant has is a real difference, with or without
/// `--folder`, because a tenant side looked for every folder asked for.
#[test]
fn a_folder_only_one_tenant_lists_is_reported_also_when_it_is_named_with_the_filter() {
    let a = Tenant {
        folders: vec![("Shared", ""), ("Branch", "Shared")],
        items: vec![(
            "Branch",
            "tags",
            vec![json!({"name": "t", "folder": "Branch"})],
        )],
        refused: Vec::new(),
    };
    let b = Tenant {
        folders: vec![("Shared", "")],
        ..Tenant::default()
    };
    for only in [&[][..], &["Branch"][..]] {
        let (pull_a, pull_b): (&[&str], &[&str]) = match only.is_empty() {
            true => (&["Shared", "Branch"], &["Shared"]),
            false => (&["Branch"], &[]),
        };
        let (client_b, t) = b.client(pull_b);
        let (result, out) = run_with(
            "tenant:lab",
            "tenant:prod",
            only,
            vec![("lab", a.client(pull_a).0), ("prod", client_b)],
        );
        assert!(!result.unwrap());
        // Without `--folder` the folder definitions are compared too.
        let mut expected = vec!["folder Branch is only in tenant:lab", "D Branch/tags/t"];
        if only.is_empty() {
            expected.push("D tenant setup/folders/Branch");
        }
        assert_eq!(lines(&out)[2..], expected);
        assert_eq!(t.requests().len(), 2 + pull_b.len() * EXPORT_PATHS.len());
    }
}

#[test]
fn a_folder_no_side_has_is_an_error_and_nothing_is_printed() {
    let tenant = Tenant {
        folders: vec![("Shared", "")],
        ..Tenant::default()
    };
    let (result, out) = run_with(
        "tenant:lab",
        "tenant:prod",
        &["Nope"],
        vec![
            ("lab", tenant.client(&[]).0),
            ("prod", tenant.client(&[]).0),
        ],
    );
    let e = result.unwrap_err().to_string();
    assert!(e.contains("--folder `Nope` is on neither side"), "{e}");
    assert_eq!(out, "");
}

/// The live tenant refuses the rule collections of one folder. On a
/// tenant side that is recorded as in an export, so the snapshot's
/// rules are not reported as deleted.
#[test]
fn a_collection_the_tenant_refuses_is_not_compared() {
    let full = Tenant::shared("security-rules", rules());
    let refusing = Tenant {
        folders: vec![("Shared", "")],
        items: Vec::new(),
        refused: vec![
            ("Shared", "security-rules"),
            ("Shared", "security-rules-post"),
        ],
    };
    let (result, out) = run_with(
        "tenant:lab",
        "tenant:prod",
        &[],
        vec![
            ("lab", full.client(&["Shared"]).0),
            ("prod", refusing.client(&["Shared"]).0),
        ],
    );
    assert!(!result.unwrap(), "a `?` line is not a clean diff");
    assert_eq!(
        lines(&out)[2..],
        [
            "? Shared/security-rules: not available in tenant:prod (the API did not list \
                 it), not compared",
            "? Shared/security-rules-post: not available in tenant:prod (the API did not \
                 list it), not compared",
            "no differences in what was compared; 2 marked `?` not compared",
        ]
    );
}

/// A folder the API refuses entirely fails an `export --folder`. A
/// tenant side records it as skipped instead, so `diff` gives its own
/// message for the name.
#[test]
fn a_folder_named_with_the_filter_that_the_tenant_refuses_is_reported_as_skipped() {
    let tenant = Tenant {
        folders: vec![("Shared", ""), ("Links", "Shared")],
        items: Vec::new(),
        refused: client::default_collections()
            .map(|c| ("Links", c.name))
            .collect(),
    };
    let (result, out) = run_with(
        "tenant:lab",
        "tenant:prod",
        &["Links"],
        vec![
            ("lab", tenant.client(&["Links"]).0),
            ("prod", tenant.client(&["Links"]).0),
        ],
    );
    let e = format!("{:#}", result.unwrap_err());
    assert!(e.starts_with("--folder `Links` was skipped"), "{e}");
    assert_eq!(out, "");
}

#[test]
fn a_failed_request_on_a_tenant_side_fails_the_diff_and_prints_nothing() {
    let good = Tenant::shared("tags", vec![json!({"name": "a"})]);
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    t.respond(403, "forbidden");
    let failing = ScmClient::new(Box::new(t), authenticator(&FakeClock::new()));
    let (result, out) = run_with(
        "tenant:lab",
        "tenant:prod",
        &[],
        vec![("lab", good.client(&["Shared"]).0), ("prod", failing)],
    );
    let e = format!("{:#}", result.unwrap_err());
    assert!(e.starts_with("read tenant prod: "), "{e}");
    assert!(e.contains("403"), "{e}");
    assert_eq!(out, "");
}

#[test]
fn a_bad_directory_side_fails_before_any_tenant_is_contacted() {
    let missing = scratch("missing");
    let mut connected = false;
    let mut connect = |_: &str| -> Result<(ScmClient, String)> {
        connected = true;
        bail!("no tenant here")
    };
    let mut out = Vec::new();
    let result = run(
        "tenant:lab",
        missing.to_str().unwrap(),
        &[],
        &mut connect,
        &mut out,
    );
    assert!(result.is_err());
    assert!(!connected);
    assert!(out.is_empty());
}

#[test]
fn an_unknown_tenant_is_an_error() {
    let (result, out) = run_with("tenant:nope", "tenant:nope", &[], Vec::new());
    let e = result.unwrap_err().to_string();
    assert!(e.contains("`nope` is not in the config"), "{e}");
    assert_eq!(out, "");
}

/// A side held in memory with one folder, `Shared`, and its tags.
fn memory(shown: &str, tags: Vec<Value>) -> Snapshot {
    memory_of(shown, "tags", tags)
}

/// A side held in memory with one folder, `Shared`, and one collection.
pub(super) fn memory_of(shown: &str, collection: &'static str, tags: Vec<Value>) -> Snapshot {
    let entries = vec![FolderEntry {
        name: "Shared".to_string(),
        dir: "Shared".to_string(),
        listed_as: None,
        unavailable: Vec::new(),
    }];
    let files = vec![("Shared".to_string(), collection, tags)];
    let names = |ordered_only: bool| {
        EXPORT_PATHS
            .iter()
            .filter(|c| c.is_ordered() || !ordered_only)
            .map(|c| c.name.to_string())
            .collect()
    };
    let manifest = Manifest {
        tsg_id: "1".to_string(),
        exported_at: "2026-12-05T00:00:00Z".to_string(),
        tool_version: "0".to_string(),
        folders: entries,
        skipped_folders: Vec::new(),
        filter: Vec::new(),
        ordered_collections: names(true),
        collections: files.iter().map(|(_, c, _)| c.to_string()).collect(),
        before_discovery: false,
        snippets: None,
        tenant: None,
        converted_from: None,
        snippet_filter: Vec::new(),
        without_predefined: None,
        secrets_kept: false,
        tenant_secrets: false,
        files: None,
    };
    Snapshot::pulled(
        shown,
        Pulled {
            device_scoped: Vec::new(),
            manifest,
            files,
            ids: Default::default(),
            tree: Default::default(),
            warnings: Vec::new(),
            tenant_warnings: Vec::new(),
            refused_parents: Vec::new(),
            unread: Default::default(),
            unserved: Default::default(),
            left_out: Default::default(),
        },
    )
}

/// `compare` gives data that can be inspected without parsing text.
#[test]
fn compare_returns_the_changes_as_data() {
    let a = memory(
        "left",
        vec![json!({"name": "x", "v": 1}), json!({"name": "old"})],
    );
    let b = memory(
        "right",
        vec![json!({"name": "x", "v": 2}), json!({"name": "new"})],
    );
    let report = compare(&a, &b, &[]).unwrap();
    assert_eq!(report.a, ("left".to_string(), "1".to_string()));
    assert_eq!((report.differences(), report.not_compared()), (3, 0));
    assert!(!report.clean());
    let place = Place {
        folder: "Shared".to_string(),
        collection: "tags",
        scope: Scope::Folder,
    };
    let key = |name: &str| Key {
        object: ObjectKey::of(&json!({"name": name}), "Shared"),
        content: None,
        marker: false,
    };
    assert_eq!(
        report.items,
        [
            Item::Added {
                place: place.clone(),
                key: key("new"),
                value: json!({"name": "new"}),
                position: None,
            },
            Item::Modified {
                place: place.clone(),
                key: key("x"),
                before: json!({"name": "x", "v": 1}),
                after: json!({"name": "x", "v": 2}),
            },
            Item::Deleted {
                place,
                key: key("old"),
                value: json!({"name": "old"}),
                position: None,
            },
        ]
    );
    let same = compare(&a, &a, &[]).unwrap();
    assert!(same.clean());
    assert!(same.items.is_empty());
}

/// `render` needs nothing but a `Report`.
/// Item 33: an object a folder above provides with the same content is
/// no difference, and the closing line counts it; one with other content
/// is a `~` line with the objects that name it. Driven through the
/// provider lookup of a converted snapshot against a model tenant.
#[test]
fn a_provided_object_is_counted_and_is_no_difference() {
    use crate::sim::{Home, Sim};
    let base = Scratch::new("diff-provided");
    let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All"), ("F", "ngfw-shared")]);
    for (name, fqdn) in [("x", "x.example.com"), ("y", "tenant.example.com")] {
        sim.seed(
            "addresses",
            Home::folder("All"),
            &json!({"name": name, "fqdn": fqdn}),
        );
    }
    let root = crate::xml::parse(
        "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG'><address><entry name='x'><fqdn>x.example.com</fqdn></entry>\
             <entry name='y'><fqdn>y.example.com</fqdn></entry></address><address-group>\
             <entry name='g'><static><member>y</member></static></entry></address-group>\
             </entry></device-group></entry></devices></config>",
    )
    .unwrap();
    let opts = crate::panorama::Options {
        shared_folder: "All".to_string(),
        device_groups: vec![("DG".to_string(), "F".to_string())],
        ..Default::default()
    };
    let c = crate::panorama::convert(&root, &opts).unwrap();
    let dir = base.join("converted");
    export::write_built(&dir, &c.manifest, &c.files).unwrap();
    let conv = Snapshot::open(&dir).unwrap();
    let only = ["F".to_string()];
    let reading = export::Wanted::for_export(client::default_collections().collect());
    let pulled =
        export::pull(&mut sim.client(), "tsg-lab", &only, &reading, Purpose::Diff).unwrap();
    let live = Snapshot::pulled("tenant:lab", pulled);
    let report = compare(&conv, &live, &only).unwrap();
    assert_eq!(report.provided(), 1, "{:?}", report.items);
    let text = render(&report);
    assert!(
        text.contains("= F/addresses/x: already provided by folder `All` with the same content\n"),
        "{text}"
    );
    assert!(
        text.contains(
            "~ F/addresses/y: folder `All` has this object with other content, and \
                 creating it here would override it\n  named by `F/address-groups/g`, which \
                 an import holds back too unless --use-inherited is given\n"
        ),
        "{text}"
    );
    assert!(
        text.contains("  -fqdn: y.example.com\n  +fqdn: tenant.example.com\n"),
        "{text}"
    );
    assert!(!report.clean());
    let provided = report
        .items
        .iter()
        .filter(|i| matches!(i, Item::Provided { .. }))
        .count();
    assert_eq!(
        report.differences(),
        report.items.len() - report.not_compared() - 1
    );
    assert_eq!(provided, 2);
    // Only same-content items leave the comparison clean.
    let same: Vec<Item> = report
        .items
        .iter()
        .filter(|i| matches!(i, Item::Provided { same: true, .. }))
        .cloned()
        .collect();
    let clean = Report {
        items: same,
        warnings: Vec::new(),
        ..report
    };
    assert!(clean.clean());
    assert!(render(&clean)
        .ends_with("no differences in what was compared; 1 provided by a folder above\n"));
}

/// Review of item 40 (security): a `=` line whose provider is an object
/// of a predefined or read-only snippet carries the warning that its
/// content can change with content updates. The short form of `diff`
/// drops every `=` line and counts it as "provided by a folder above",
/// so that warning is gone from the default output.
#[test]
fn rev40v_sec_the_short_form_keeps_the_warning_of_a_predefined_provider() {
    use crate::sim::{Home, Sim};
    let base = Scratch::new("diff-rev40v-sec");
    let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All"), ("F", "ngfw-shared")]);
    for (name, fqdn) in [("x", "x.example.com"), ("y", "tenant.example.com")] {
        sim.seed(
            "addresses",
            Home::folder("All"),
            &json!({"name": name, "fqdn": fqdn}),
        );
    }
    let root = crate::xml::parse(
        "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG'><address><entry name='x'><fqdn>x.example.com</fqdn></entry>\
             <entry name='y'><fqdn>y.example.com</fqdn></entry></address><address-group>\
             <entry name='g'><static><member>y</member></static></entry></address-group>\
             </entry></device-group></entry></devices></config>",
    )
    .unwrap();
    let opts = crate::panorama::Options {
        shared_folder: "All".to_string(),
        device_groups: vec![("DG".to_string(), "F".to_string())],
        ..Default::default()
    };
    let c = crate::panorama::convert(&root, &opts).unwrap();
    let dir = base.join("converted");
    export::write_built(&dir, &c.manifest, &c.files).unwrap();
    let conv = Snapshot::open(&dir).unwrap();
    let only = ["F".to_string()];
    let reading = export::Wanted::for_export(client::default_collections().collect());
    let pulled =
        export::pull(&mut sim.client(), "tsg-lab", &only, &reading, Purpose::Diff).unwrap();
    let live = Snapshot::pulled("tenant:lab", pulled);
    let report = compare(&conv, &live, &only).unwrap();
    let mut items: Vec<Item> = report
        .items
        .iter()
        .filter(|i| matches!(i, Item::Provided { same: true, .. }))
        .cloned()
        .collect();
    for i in &mut items {
        if let Item::Provided { locked, by, .. } = i {
            *locked = true;
            *by = json!({"name": "x", "snippet": "default"});
        }
    }
    let locked = Report {
        items,
        warnings: Vec::new(),
        ..report
    };
    assert!(render_listing(&locked, true).contains("predefined"));
    let short = render_listing(&locked, false);
    assert!(short.contains("predefined"), "{short}");
}

/// Security audit: a snapshot file can hold an item of a collection that
/// leaves out the predefined catalog (`regions`, `applications`) with
/// `snippet: predefined-snippet` (hand-edited, or a shared file). When
/// the other side is a converted snapshot that holds an object of that
/// name in the folder, the provider lookup calls `written_form`, whose
/// `canonicalize` drops the item, and `.expect("canonicalize keeps every
/// item")` panics: `diff` ends with status 101 and prints nothing. The
/// import planner's `body` has the same `expect`.
#[test]
fn audit_a_predefined_catalog_item_in_a_listing_does_not_crash_the_comparison() {
    let mut conv = memory_of(
        "converted",
        "regions",
        vec![json!({"name": "r", "folder": "Shared", "address": ["10.0.0.0/8"]})],
    );
    conv.change().manifest.converted_from = Some("panorama".to_string());
    let other = memory_of(
        "other",
        "regions",
        vec![json!({"name": "r", "folder": "All", "snippet": "predefined-snippet"})],
    );
    let run = std::panic::catch_unwind(|| compare(&conv, &other, &[]).map(|r| render(&r)));
    assert!(
        run.is_ok(),
        "diff panicked on an item of the predefined catalog in the other side's listing"
    );
}

#[test]
fn render_prints_a_report_built_by_hand() {
    let place = Place {
        folder: "F\u{1b}".to_string(),
        collection: "security-rules",
        scope: Scope::Folder,
    };
    let key = Key {
        object: ObjectKey::of(&json!({"name": "r2"}), "F\u{1b}"),
        content: None,
        marker: false,
    };
    let report = Report {
        a: ("left".to_string(), "1".to_string()),
        b: ("right".to_string(), "2".to_string()),
        items: vec![
            Item::Added {
                place: place.clone(),
                key,
                value: json!({"name": "r2"}),
                position: Some(Position {
                    index: 2,
                    of: 2,
                    after: Some("r1".to_string()),
                }),
            },
            Item::NotCompared {
                folder: "G".to_string(),
                collection: None,
                why: Why::FolderSkipped(Which::B),
            },
        ],
        warnings: Vec::new(),
    };
    assert_eq!(
        render(&report),
        "--- left (tsg 1)\n+++ right (tsg 2)\n\
             A F\\u{1b}/security-rules/r2 [position 2 of 2, after r1]\n\
             ? G: skipped by the export of right (the API listed no collection for it), \
             not compared\n"
    );
    let empty = Report {
        items: Vec::new(),
        ..report
    };
    assert_eq!(
        render(&empty),
        "--- left (tsg 1)\n+++ right (tsg 2)\nno differences\n"
    );
}

/// Mutation review of item 40: the short form leaves out every kind of
/// `?` line and a `=` line, keeps a `~` line, and counts what it left
/// out; `-v` lists them all.
#[test]
fn rev40v_mut_the_short_form_leaves_out_every_kind_of_question_line() {
    let place = Place {
        folder: "Shared".to_string(),
        collection: "addresses",
        scope: Scope::Folder,
    };
    let key = |name: &str| Key {
        object: ObjectKey::of(&json!({"name": name}), "Shared"),
        content: None,
        marker: false,
    };
    let provided = |name: &str, same: bool| Item::Provided {
        place: place.clone(),
        key: key(name),
        value: json!({"name": name, "fqdn": "a.example"}),
        by: json!({"name": name, "folder": "All", "fqdn": "b.example"}),
        by_collection: "addresses",
        side: Which::B,
        same,
        locked: false,
        named_by: Vec::new(),
        also: Vec::new(),
        names_other: None,
    };
    let report = Report {
        a: ("left".to_string(), "1".to_string()),
        b: ("right".to_string(), "2".to_string()),
        items: vec![
            Item::NotCompared {
                folder: "G".to_string(),
                collection: None,
                why: Why::FolderSkipped(Which::B),
            },
            Item::NotHeld {
                collection: "addresses",
            },
            Item::NotServed {
                collection: "remote-networks",
            },
            Item::SnippetNotCompared {
                snippet: None,
                collection: None,
                why: Why::SnippetsNotExported(Which::B),
            },
            Item::TenantNotCompared {
                api: "airs".to_string(),
                collection: None,
                why: Why::FolderSkipped(Which::B),
            },
            Item::PredefinedNotCompared {
                side: Which::B,
                folder_objects: 1,
                snippets: 0,
                tenant_objects: 0,
            },
            Item::ShippedOnOneSide {
                subject: "tenant x/y/z".to_string(),
                why: OneSided::Locked { holder: Which::A },
            },
            provided("same", true),
            provided("other", false),
        ],
        warnings: Vec::new(),
    };
    let short = render_listing(&report, false);
    assert!(
        !short
            .lines()
            .any(|l| l.starts_with("? ") || l.starts_with("= ")),
        "{short}"
    );
    assert!(short.lines().any(|l| l.starts_with("~ ")), "{short}");
    assert!(
        short.ends_with(
            "\n1 difference(s); 1 already provided, 7 marked `?` not compared \
                 (-v lists them)\n"
        ),
        "{short}"
    );
    let all = render_listing(&report, true);
    assert_eq!(
        all.lines().filter(|l| l.starts_with("? ")).count(),
        7,
        "{all}"
    );
    assert_eq!(
        all.lines().filter(|l| l.starts_with("= ")).count(),
        1,
        "{all}"
    );
}

/// Mutation review of item 40: a converted side without snippets gets
/// its own line, also when its collections name no rulebase, and on
/// either side of the comparison.
#[test]
fn rev40v_mut_a_converted_side_without_snippets_says_so_on_either_side() {
    let new = snippet_side(
        "new",
        shared_rules(),
        vec![("s-all", Some(vec![snippet_rule("r", "s-all", "allow")]))],
    );
    let mut conv = memory_of(
        "conv",
        "addresses",
        vec![json!({"name": "a", "folder": "Shared", "fqdn": "a.example"})],
    );
    conv.change().manifest.converted_from = Some("panorama".to_string());
    assert!(conv.manifest.snippets.is_none());
    let line = "? snippets: not in conv, which was converted from a Panorama config \
                    and holds no snippet, not compared\n";
    for text in [rendered(&conv, &new, &[]), rendered(&new, &conv, &[])] {
        assert!(text.contains(line), "{text}");
    }
}

/// Bug review of item 40: the short summary counts the line
/// `folder X is only in ...` as a difference next to the `A` lines of
/// that folder's objects, so one added object reads as `2 difference(s)`.
#[test]
fn rev40v_bug_a_folder_only_in_one_side_is_not_counted_on_top_of_its_objects() {
    let place = Place {
        folder: "New".to_string(),
        collection: "addresses",
        scope: Scope::Folder,
    };
    let key = Key {
        object: ObjectKey::of(&json!({"name": "a1"}), "New"),
        content: None,
        marker: false,
    };
    let report = Report {
        a: ("left".to_string(), "1".to_string()),
        b: ("right".to_string(), "2".to_string()),
        items: vec![
            Item::FolderOnlyIn {
                folder: "New".to_string(),
                side: Which::B,
            },
            Item::Added {
                place,
                key,
                value: json!({"name": "a1"}),
                position: None,
            },
        ],
        warnings: Vec::new(),
    };
    let text = render_listing(&report, false);
    assert!(text.ends_with("\n1 difference(s)\n"), "{text}");
}

/// Nameless objects never collide, and stderr is told how they were
/// matched.
#[test]
fn nameless_objects_get_their_own_keys_and_a_warning() {
    let items = vec![json!({"v": 1}), json!({"v": 1}), json!({"v": 2})];
    let a = memory("left", items.clone());
    let b = memory("right", items[1..].to_vec());
    let report = compare(&a, &b, &[]).unwrap();
    assert_eq!(report.items.len(), 1);
    let Item::Deleted { key, value, .. } = &report.items[0] else {
        panic!("{:?}", report.items);
    };
    assert_eq!(key.content, Some(("{\"v\":1}".to_string(), 1)));
    assert_eq!(value, &json!({"v": 1}));
    assert_eq!(
        report.warnings,
        [
            "left: Shared/tags holds 3 object(s) without a name; they are matched by their \
                 whole content, so a changed one is reported as deleted and added",
            "right: Shared/tags holds 2 object(s) without a name; they are matched by their \
                 whole content, so a changed one is reported as deleted and added",
        ]
    );
}

/// The copy numbers of identical nameless rules follow the pairing that
/// keeps the rulebase in sequence, so deleting the first of two copies
/// is one delete at the top and no change of order.
#[test]
fn deleting_the_first_of_two_identical_nameless_rules_is_not_an_order_change() {
    let twin = json!({"action": "allow"});
    let (r, z) = (json!({"name": "r"}), json!({"name": "z"}));
    let a = memory_of(
        "left",
        "security-rules",
        vec![twin.clone(), r.clone(), twin.clone(), z.clone()],
    );
    let b = memory_of("right", "security-rules", vec![r, twin, z]);

    let report = compare(&a, &b, &[]).unwrap();
    assert_eq!(report.items.len(), 1, "{:?}", report.items);
    let Item::Deleted { position, .. } = &report.items[0] else {
        panic!("{:?}", report.items);
    };
    assert_eq!(
        position,
        &Some(Position {
            index: 1,
            of: 4,
            after: None
        })
    );

    let report = compare(&b, &a, &[]).unwrap();
    assert_eq!(report.items.len(), 1, "{:?}", report.items);
    let Item::Added { position, .. } = &report.items[0] else {
        panic!("{:?}", report.items);
    };
    assert_eq!(position.as_ref().map(|p| p.index), Some(1));
}

/// A copy that sits elsewhere on the other side is still a move.
#[test]
fn an_identical_nameless_rule_that_moved_is_an_order_change() {
    let twin = json!({"action": "allow"});
    let (r, z) = (json!({"name": "r"}), json!({"name": "z"}));
    let a = memory_of(
        "left",
        "security-rules",
        vec![twin.clone(), r.clone(), z.clone()],
    );
    let b = memory_of("right", "security-rules", vec![r, z, twin]);
    let report = compare(&a, &b, &[]).unwrap();
    assert_eq!(report.items.len(), 1, "{:?}", report.items);
    assert!(
        matches!(report.items[0], Item::OrderChanged { .. }),
        "{:?}",
        report.items
    );
}

fn two_folder_tenant() -> Tenant {
    Tenant {
        folders: vec![("All", ""), ("Shared", "All")],
        items: vec![
            ("All", "tags", vec![json!({"name": "top", "folder": "All"})]),
            (
                "Shared",
                "tags",
                vec![json!({"name": "prod", "folder": "Shared"})],
            ),
        ],
        refused: Vec::new(),
    }
}

/// An export limited with `--folder` records its selection, and a
/// tenant side reads only those folders when the diff names none.
#[test]
fn a_tenant_side_reads_only_the_folders_a_filtered_snapshot_holds() {
    let tenant = two_folder_tenant();
    let base = scratch("filtered");
    let snap = base.join("snap");
    let (mut exporter, _) = tenant.client(&["Shared"]);
    export::export(&mut exporter, "tsg-lab", &snap, &["Shared".to_string()]).unwrap();

    let side = snap.to_str().unwrap();
    for (a, b) in [(side, "tenant:lab"), ("tenant:lab", side)] {
        let (client, t) = tenant.client(&["Shared"]);
        let (result, out) = run_with(a, b, &[], vec![("lab", client)]);
        assert!(result.unwrap(), "{out}");
        assert_eq!(lines(&out).len(), 3, "{out}");
        assert_eq!(lines(&out)[2], "no differences");
        assert_eq!(t.requests().len(), 2 + EXPORT_PATHS.len());
    }
    std::fs::remove_dir_all(base).unwrap();
}

/// A snapshot from before folder discovery lists its folders as bare
/// strings and covered only those, so a tenant side reads no other.
#[test]
fn a_tenant_side_reads_only_the_folders_a_snapshot_from_before_discovery_holds() {
    let tenant = two_folder_tenant();
    let base = scratch("before-discovery");
    let snap = base.join("snap");
    let (mut exporter, _) = tenant.client(&["Shared"]);
    export::export(&mut exporter, "tsg-lab", &snap, &["Shared".to_string()]).unwrap();
    snapshot::write_every_file(&snap);
    let old = "exported_at: \"2026-12-04T00:00:00Z\"\nfolders:\n  - Shared\n\
                   tool_version: \"0.1.0\"\ntsg_id: tsg-lab\n";
    std::fs::write(snap.join("manifest.yaml"), old).unwrap();
    let manifest = snapshot::read_manifest(&snap).unwrap();
    assert!(manifest.before_discovery && manifest.filter.is_empty());

    let side = snap.to_str().unwrap();
    for (a, b) in [(side, "tenant:lab"), ("tenant:lab", side)] {
        let (client, t) = tenant.client(&["Shared"]);
        let (result, out) = run_with(a, b, &[], vec![("lab", client)]);
        assert!(result.unwrap(), "{out}");
        assert_eq!(lines(&out).len(), 3, "{out}");
        assert_eq!(lines(&out)[2], "no differences");
        // Such a manifest lists no collections, so the tenant side
        // reads the seven that exports of that time wrote.
        assert_eq!(t.requests().len(), 2 + snapshot::FIRST_COLLECTIONS.len());
    }
}

/// The folders listing calls the `Shared` folder `Prisma Access`, and
/// `--folder` takes either name on a tenant side too.
#[test]
fn a_tenant_side_accepts_the_listed_name_of_a_folder() {
    let tenant = Tenant {
        folders: vec![("All", ""), ("Prisma Access", "All")],
        items: vec![
            ("All", "tags", vec![json!({"name": "top", "folder": "All"})]),
            (
                "Shared",
                "tags",
                vec![json!({"name": "prod", "folder": "Shared"})],
            ),
        ],
        refused: Vec::new(),
    };
    let base = scratch("listed-name");
    let snap = base.join("snap");
    let (mut exporter, _) = tenant.client(&["All", "Shared"]);
    export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();
    assert_eq!(
        snapshot::read_collection(&snap.join("Shared"), "tags").unwrap(),
        vec![json!({"name": "prod", "folder": "Shared"})]
    );

    let side = snap.to_str().unwrap();
    for only in [&["Prisma Access"][..], &["Shared"][..]] {
        for (a, b) in [(side, "tenant:lab"), ("tenant:lab", side)] {
            let (client, t) = tenant.client(&["Shared"]);
            let (result, out) = run_with(a, b, only, vec![("lab", client)]);
            assert!(result.unwrap(), "{out}");
            assert_eq!(lines(&out)[2..], ["no differences"], "{out}");
            assert_eq!(t.requests().len(), 2 + EXPORT_PATHS.len());
            let asked = &t.requests()[2].url;
            assert!(asked.contains("folder=Shared"), "{asked}");
        }
    }
}

/// A tenant side records no `filter`, so a named folder it does not
/// list is a difference, also when it lists another named folder.
#[test]
fn a_named_folder_one_tenant_lacks_is_a_difference_when_it_lists_another_named_one() {
    let lab = two_folder_tenant();
    let prod = Tenant {
        folders: vec![("All", "")],
        items: vec![("All", "tags", vec![json!({"name": "top", "folder": "All"})])],
        refused: Vec::new(),
    };
    let (client_b, t) = prod.client(&["All"]);
    let (result, out) = run_with(
        "tenant:lab",
        "tenant:prod",
        &["All", "Shared"],
        vec![
            ("lab", lab.client(&["All", "Shared"]).0),
            ("prod", client_b),
        ],
    );
    assert!(!result.unwrap());
    assert_eq!(
        lines(&out)[2..],
        ["folder Shared is only in tenant:lab", "D Shared/tags/prod"],
        "{out}"
    );
    assert_eq!(t.requests().len(), 2 + EXPORT_PATHS.len());
}

/// A `--folder` given to `diff` decides what a tenant side reads, also
/// when the other side is a snapshot limited to other folders.
#[test]
fn a_named_folder_wins_over_the_scope_of_a_filtered_snapshot() {
    let tenant = two_folder_tenant();
    let base = scratch("filter-and-only");
    let snap = base.join("snap");
    let (mut exporter, _) = tenant.client(&["Shared"]);
    export::export(&mut exporter, "tsg-lab", &snap, &["Shared".to_string()]).unwrap();

    let (client, t) = tenant.client(&["All"]);
    let (result, out) = run_as(
        snap.to_str().unwrap(),
        "tenant:lab",
        &["All"],
        true,
        vec![("lab", client)],
    );
    assert!(!result.unwrap(), "{out}");
    let body = &lines(&out)[2..];
    assert_eq!(body.len(), 2, "{out}");
    assert!(body[0].starts_with("? All: not exported to "), "{out}");
    assert!(
        body[1].starts_with("no differences in what was compared; 1 "),
        "{out}"
    );
    assert_eq!(t.requests().len(), 2 + EXPORT_PATHS.len());
    let asked = &t.requests()[2].url;
    assert!(asked.contains("folder=All"), "{asked}");
}

/// Item 31: a folder named with `--folder` brings the folders below it.
mod children {
    use super::*;

    fn tag(name: &str, folder: &str) -> Value {
        json!({"name": name, "folder": folder})
    }

    /// `All` with `Mid` and `Other` below it and `Leaf` below `Mid`,
    /// each with one tag of its own. `leaf_tag` names the tag of `Leaf`.
    fn deep(leaf_tag: &str) -> Tenant {
        Tenant {
            folders: vec![
                ("All", ""),
                ("Mid", "All"),
                ("Leaf", "Mid"),
                ("Other", "All"),
            ],
            items: vec![
                ("Mid", "tags", vec![tag("mid", "Mid")]),
                ("Leaf", "tags", vec![tag(leaf_tag, "Leaf")]),
                ("Other", "tags", vec![tag("other", "Other")]),
            ],
            refused: Vec::new(),
        }
    }

    const EVERY: &[&str] = &["All", "Mid", "Leaf", "Other"];

    /// A snapshot of every folder of `tenant`, so with its definitions.
    fn whole(tenant: &Tenant, dir: &Path) -> String {
        let (mut exporter, _) = tenant.client(EVERY);
        export::export(&mut exporter, "tsg-lab", dir, &[]).unwrap();
        dir.to_str().unwrap().to_string()
    }

    /// A snapshot of the named folders alone, so without definitions.
    fn limited(tenant: &Tenant, dir: &Path, folders: &[&str]) -> String {
        let (mut exporter, _) = tenant.client(folders);
        let only: Vec<String> = folders.iter().map(|f| f.to_string()).collect();
        export::export_exact(&mut exporter, "tsg-lab", dir, &only).unwrap();
        dir.to_str().unwrap().to_string()
    }

    fn folders_asked(t: &FakeTransport) -> Vec<String> {
        let mut asked: Vec<String> = Vec::new();
        for r in t.requests() {
            let Some(rest) = r.url.split("?folder=").nth(1) else {
                continue;
            };
            let name = rest.split('&').next().unwrap().replace("%20", " ");
            if asked.last() != Some(&name) {
                asked.push(name);
            }
        }
        asked
    }

    #[test]
    fn a_tenant_side_is_read_and_compared_for_the_folders_below_the_named_one() {
        let base = scratch("children-tenant");
        let snap = limited(&deep("old"), &base.join("snap"), &["Mid", "Leaf"]);
        let now = deep("new");
        for (a, b) in [(snap.as_str(), "tenant:lab"), ("tenant:lab", snap.as_str())] {
            let (client, t) = now.client(&["Mid", "Leaf"]);

            let (result, out) = run_with(a, b, &["Mid"], vec![("lab", client)]);

            assert!(!result.unwrap(), "{out}");
            assert_eq!(folders_asked(&t), ["Mid", "Leaf"]);
            assert!(out.contains(" Leaf/tags/new"), "{out}");
            assert!(out.contains(" Leaf/tags/old"), "{out}");
            assert!(!out.contains("Other") && !out.contains("All/"), "{out}");
        }
    }

    #[test]
    fn without_children_the_named_folder_alone_is_read_and_compared() {
        let base = scratch("children-exact");
        let snap = limited(&deep("old"), &base.join("snap"), &["Mid", "Leaf"]);
        let now = deep("new");
        let (client, t) = now.client(&["Mid"]);

        let (result, out) = run_as(&snap, "tenant:lab", &["Mid"], true, vec![("lab", client)]);

        assert!(result.unwrap(), "{out}");
        assert_eq!(folders_asked(&t), ["Mid"]);
        assert_eq!(lines(&out)[2..], ["no differences"]);
    }

    /// Two snapshots of whole tenants hold the folder definitions,
    /// which say what is below the named folder.
    #[test]
    fn two_snapshots_with_folder_definitions_compare_the_folders_below() {
        let base = scratch("children-definitions");
        let a = whole(&deep("old"), &base.join("a"));
        let b = whole(&deep("new"), &base.join("b"));

        let (result, out) = run_with(&a, &b, &["Mid"], Vec::new());

        assert!(!result.unwrap(), "{out}");
        assert!(out.contains("D Leaf/tags/old"), "{out}");
        assert!(out.contains("A Leaf/tags/new"), "{out}");
        assert!(!out.contains("Other"), "{out}");

        let (result, out) = run_as(&a, &b, &["Mid"], true, Vec::new());
        assert!(result.unwrap(), "{out}");
    }

    /// One side with definitions is enough, and the other side says
    /// why it lacks a folder below.
    #[test]
    fn the_definitions_of_one_snapshot_give_the_folders_below() {
        let base = scratch("children-one-tree");
        let a = whole(&deep("x"), &base.join("a"));
        let b = limited(&deep("x"), &base.join("b"), &["Mid"]);

        let (result, out) = run_with(&a, &b, &["Mid"], Vec::new());

        assert!(!result.unwrap(), "{out}");
        let body = &lines(&out)[2..];
        assert_eq!(body.len(), 2, "{out}");
        assert!(body[0].starts_with("? Leaf: not exported to "), "{out}");
    }

    /// Snapshots limited with `--folder` hold no definitions: the named
    /// folders alone are compared, and a note says so.
    #[test]
    fn without_a_tree_the_named_folders_are_compared_and_a_note_says_so() {
        let base = scratch("children-no-tree");
        let a = limited(&deep("old"), &base.join("a"), &["Mid", "Leaf"]);
        let b = limited(&deep("new"), &base.join("b"), &["Mid", "Leaf"]);
        let (a, b) = (Snapshot::open(Path::new(&a)), Snapshot::open(Path::new(&b)));
        let (a, b) = (a.unwrap(), b.unwrap());
        assert!(a.folder_tree().unwrap().is_none());

        let named = vec!["Mid".to_string()];
        let (compared, notes) = with_folders_below(&a, &b, &named).unwrap();

        assert_eq!(compared, ["Mid"]);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].starts_with("neither side records which folder is below which"),
            "{notes:?}"
        );
        assert!(notes[0].contains("only the named folders"), "{notes:?}");
    }

    #[test]
    fn a_snapshot_tree_and_no_note_when_a_side_holds_definitions() {
        let base = scratch("children-tree-note");
        let a = whole(&deep("x"), &base.join("a"));
        let a = Snapshot::open(Path::new(&a)).unwrap();
        let tree = a.folder_tree().unwrap().unwrap();
        assert_eq!(tree.lineage("Leaf"), ["Leaf", "Mid", "All"]);

        let named = vec!["All".to_string()];
        let (compared, notes) = with_folders_below(&a, &a, &named).unwrap();

        assert_eq!(compared, ["All", "Leaf", "Mid", "Other"]);
        assert!(notes.is_empty(), "{notes:?}");
    }

    /// The folder the listing calls `Prisma Access` is defined under
    /// that name and compared as `Shared`; both names select it and
    /// what is below it.
    #[test]
    fn the_listed_name_brings_the_children_from_definitions_and_from_a_tenant() {
        let tenant = |leaf: &str| Tenant {
            folders: vec![
                ("All", ""),
                ("Prisma Access", "All"),
                ("Mobile", "Prisma Access"),
            ],
            items: vec![("Mobile", "tags", vec![tag(leaf, "Mobile")])],
            refused: Vec::new(),
        };
        let base = scratch("children-listed");
        let (mut exporter, _) = tenant("old").client(&["All", "Shared", "Mobile"]);
        let a = base.join("a");
        export::export(&mut exporter, "tsg-lab", &a, &[]).unwrap();
        let (mut exporter, _) = tenant("new").client(&["All", "Shared", "Mobile"]);
        let b = base.join("b");
        export::export(&mut exporter, "tsg-lab", &b, &[]).unwrap();
        let (a, b) = (a.to_str().unwrap(), b.to_str().unwrap());

        for name in ["Prisma Access", "Shared"] {
            let (result, out) = run_with(a, b, &[name], Vec::new());
            assert!(!result.unwrap(), "{out}");
            assert!(out.contains("D Mobile/tags/old"), "{name}: {out}");

            let (client, t) = tenant("new").client(&["Shared", "Mobile"]);
            let (result, out) = run_with(a, "tenant:lab", &[name], vec![("lab", client)]);
            assert!(!result.unwrap(), "{out}");
            assert!(out.contains("D Mobile/tags/old"), "{name}: {out}");
            assert_eq!(t.requests().len(), 2 + 2 * EXPORT_PATHS.len());
        }
    }

    /// A folder the snapshot has below the named one is asked of the
    /// tenant by name, also where the tenant has it somewhere else.
    #[test]
    fn a_tenant_is_asked_for_the_folders_a_snapshot_has_below_the_named_one() {
        let base = scratch("children-snapshot-tree");
        let snap = whole(&deep("x"), &base.join("snap"));
        let moved = Tenant {
            folders: vec![
                ("All", ""),
                ("Leaf", "All"),
                ("Mid", "All"),
                ("Other", "All"),
            ],
            ..deep("x")
        };
        let (client, t) = moved.client(&["Leaf", "Mid"]);

        let (result, out) = run_with(&snap, "tenant:lab", &["Mid"], vec![("lab", client)]);

        assert!(result.unwrap(), "{out}");
        assert_eq!(folders_asked(&t), ["Leaf", "Mid"]);
    }

    /// Two tenants: a folder that is below the named one in the first
    /// and elsewhere in the second was not read there, so it is not
    /// reported as missing from the second.
    #[test]
    fn a_folder_a_tenant_has_elsewhere_and_did_not_read_is_not_compared() {
        let one = deep("x");
        let other = Tenant {
            folders: vec![
                ("All", ""),
                ("Leaf", "All"),
                ("Mid", "All"),
                ("Other", "All"),
            ],
            ..deep("x")
        };
        let (first, _) = one.client(&["Mid", "Leaf"]);
        let (second, t) = other.client(&["Mid"]);

        let clients = vec![("one", first), ("two", second)];
        let (result, out) = run_with("tenant:one", "tenant:two", &["Mid"], clients);

        assert!(result.unwrap(), "{out}");
        assert_eq!(folders_asked(&t), ["Mid"]);
        assert!(!out.contains("Leaf"), "{out}");
    }

    /// A folder below that the API refuses on the tenant side is
    /// skipped there, as in a diff of every folder, and is no error.
    #[test]
    fn a_refused_folder_below_the_named_one_is_no_error() {
        let base = scratch("children-refused");
        let mut refusing = deep("x");
        refusing.refused = client::default_collections()
            .map(|c| ("Leaf", c.name))
            .collect();
        let snap = limited(&deep("x"), &base.join("snap"), &["Mid", "Leaf"]);
        let (client, _) = refusing.client(&["Mid", "Leaf"]);

        let (result, out) = run_with(&snap, "tenant:lab", &["Mid"], vec![("lab", client)]);

        assert!(!result.unwrap(), "{out}");
        let body = &lines(&out)[2..];
        assert_eq!(body.len(), 2, "{out}");
        assert!(body[0].starts_with("? Leaf: "), "{out}");

        // Refused on both sides: nothing to compare, and no line.
        let (one, _) = refusing.client(&["Mid", "Leaf"]);
        let (two, _) = refusing.client(&["Mid", "Leaf"]);
        let clients = vec![("one", one), ("two", two)];
        let (result, out) = run_with("tenant:one", "tenant:two", &["Mid"], clients);
        assert!(result.unwrap(), "{out}");
    }

    /// The folders a limited snapshot holds are read as they are
    /// named: a folder below one of them is not in that snapshot.
    #[test]
    fn the_scope_of_a_limited_snapshot_brings_no_children() {
        let base = scratch("children-scope");
        let snap = limited(&deep("x"), &base.join("snap"), &["Mid"]);
        let (client, t) = deep("x").client(&["Mid"]);

        let (result, out) = run_with(&snap, "tenant:lab", &[], vec![("lab", client)]);

        assert!(result.unwrap(), "{out}");
        assert_eq!(folders_asked(&t), ["Mid"]);
    }

    #[test]
    fn a_name_on_neither_side_is_still_an_error() {
        let base = scratch("children-unknown");
        let a = whole(&deep("x"), &base.join("a"));
        let (result, out) = run_with(&a, &a, &["Nowhere"], Vec::new());
        let e = result.unwrap_err().to_string();
        assert!(e.contains("--folder `Nowhere` is on neither side"), "{e}");
        assert_eq!(out, "");
    }
}

/// The manifest an export writes lists its collections, so a collection
/// file that is lost afterwards fails the diff.
#[test]
fn a_collection_file_lost_from_an_export_fails_the_diff() {
    let tenant = two_folder_tenant();
    let base = scratch("lost-file");
    let (mut exporter, _) = tenant.client(&["All", "Shared"]);
    export::export(&mut exporter, "tsg-lab", &base.join("a"), &[]).unwrap();
    let (mut exporter, _) = tenant.client(&["All", "Shared"]);
    export::export(&mut exporter, "tsg-lab", &base.join("b"), &[]).unwrap();
    std::fs::remove_file(base.join("b/Shared/tags.yaml")).unwrap();

    let (a, b) = (base.join("a"), base.join("b"));
    let (result, out) = run_with(a.to_str().unwrap(), b.to_str().unwrap(), &[], Vec::new());
    let e = result.unwrap_err().to_string();
    assert!(
        e.contains("Shared/tags.yaml: manifest.yaml lists this file, and the snapshot"),
        "{e}"
    );
    assert_eq!(out, "");
    std::fs::remove_dir_all(base).unwrap();
}

/// `export` refuses a tenant that lists no config folder, and a diff
/// must not read the same answer as "every folder was deleted".
#[test]
fn a_tenant_that_lists_no_config_folder_fails_the_diff() {
    let tenant = two_folder_tenant();
    let base = scratch("empty-listing");
    let snap = base.join("snap");
    let (mut exporter, _) = tenant.client(&["All", "Shared"]);
    export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();

    let empty = Tenant::default();
    let (client, _) = empty.client(&[]);
    let (result, out) = run_with(
        snap.to_str().unwrap(),
        "tenant:lab",
        &[],
        vec![("lab", client)],
    );
    let e = format!("{:#}", result.unwrap_err());
    assert!(e.starts_with("read tenant lab: "), "{e}");
    assert!(e.contains("no container or cloud folder"), "{e}");
    assert_eq!(out, "");
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn a_tenant_whose_every_folder_is_refused_fails_the_diff() {
    let refused = Tenant {
        folders: vec![("Shared", "")],
        items: Vec::new(),
        refused: client::default_collections()
            .map(|c| ("Shared", c.name))
            .collect(),
    };
    let (result, out) = run_with(
        "tenant:lab",
        "tenant:prod",
        &[],
        vec![
            ("lab", refused.client(&["Shared"]).0),
            ("prod", refused.client(&["Shared"]).0),
        ],
    );
    let e = format!("{:#}", result.unwrap_err());
    assert!(e.contains("lists no collection for any"), "{e}");
    assert_eq!(out, "");
}

/// A wrong name or secret for the second tenant is reported before the
/// first tenant is asked for anything.
#[test]
fn every_tenant_side_connects_before_the_first_one_is_read() {
    let (client, t) = two_folder_tenant().client(&["All", "Shared"]);
    let mut first = Some(client);
    let mut connect = |name: &str| -> Result<(ScmClient, String)> {
        match name {
            "lab" => Ok((first.take().unwrap(), "tsg-lab".to_string())),
            _ => bail!("tenant `{name}` is not in the config"),
        }
    };
    let mut out = Vec::new();
    let result = run("tenant:lab", "tenant:typo", &[], &mut connect, &mut out);
    let e = result.unwrap_err().to_string();
    assert!(e.contains("`typo` is not in the config"), "{e}");
    assert!(t.requests().is_empty(), "{:?}", t.requests().len());
}

struct ClosedPipe;

impl Write for ClosedPipe {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct FullDisk;

impl Write for FullDisk {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::StorageFull.into())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `diff a b | head -1` closes the pipe early. The comparison still
/// ran, so the result is the one the report calls for.
#[test]
fn a_reader_that_closes_the_pipe_does_not_turn_the_result_into_an_error() {
    let base = scratch("pipe");
    let tenant = two_folder_tenant();
    let (mut exporter, _) = tenant.client(&["All", "Shared"]);
    export::export(&mut exporter, "tsg-lab", &base.join("a"), &[]).unwrap();
    let mut other = tenant.clone();
    other.items.pop();
    let (mut exporter, _) = other.client(&["All", "Shared"]);
    export::export(&mut exporter, "tsg-lab", &base.join("b"), &[]).unwrap();
    let (a, b) = (base.join("a"), base.join("b"));
    let (a, b) = (a.to_str().unwrap(), b.to_str().unwrap());
    let mut connect = |_: &str| -> Result<(ScmClient, String)> { bail!("no tenant") };

    let differ = run(a, b, &[], &mut connect, &mut ClosedPipe);
    assert!(!differ.unwrap());
    let same = run(a, a, &[], &mut connect, &mut ClosedPipe);
    assert!(same.unwrap());
    let failed = run(a, b, &[], &mut connect, &mut FullDisk);
    assert_eq!(failed.unwrap_err().to_string(), "write the diff");
    std::fs::remove_dir_all(base).unwrap();
}

fn marker(name: &str, folder: &str) -> Value {
    json!({"name": name, "folder": folder, "policy_type": "Security"})
}

fn snippet_rule(name: &str, snippet: &str, action: &str) -> Value {
    json!({"name": name, "snippet": snippet, "action": action})
}

/// A side held in memory, as an export since item 9.5 writes it: the
/// pre rulebase of each folder, and the rules of each snippet (`None`
/// for one the API refused). `s-all` is attached to `All` and
/// `s-shared` to `Shared`.
fn snippet_side(
    shown: &str,
    folders: Vec<(&str, Vec<Value>)>,
    snippets: Vec<(&str, Option<Vec<Value>>)>,
) -> Snapshot {
    let mut side = memory_of(shown, "security-rules", Vec::new());
    let mut files = Vec::new();
    side.change().manifest.folders.clear();
    for (name, rules) in folders {
        side.change().manifest.folders.push(FolderEntry {
            name: name.to_string(),
            dir: name.to_string(),
            listed_as: None,
            unavailable: Vec::new(),
        });
        files.push(((name.to_string(), "security-rules".to_string()), rules));
    }
    let mut data = snapshot::Snippets {
        attached: BTreeMap::from([
            ("All".to_string(), vec!["s-all".to_string()]),
            ("Shared".to_string(), vec!["s-shared".to_string()]),
        ]),
        ..Default::default()
    };
    for (name, rules) in snippets {
        let Some(rules) = rules else {
            data.skipped.push(name.to_string());
            continue;
        };
        data.exported.push(SnippetEntry {
            name: name.to_string(),
            dir: name.to_string(),
        });
        files.push((
            (snapshot::snippet_dir(name), "security-rules".to_string()),
            rules,
        ));
    }
    side.change().manifest.snippets = Some(data);
    side.change().source = Source::Memory(files.into_iter().collect());
    side
}

fn shared_rules() -> Vec<(&'static str, Vec<Value>)> {
    vec![(
        "Shared",
        vec![marker("s-all", "All"), marker("s-shared", "Shared")],
    )]
}

fn rendered(a: &Snapshot, b: &Snapshot, only: &[&str]) -> String {
    let only: Vec<String> = only.iter().map(|s| s.to_string()).collect();
    let report = compare(a, b, &only).unwrap();
    let text = render(&report);
    text.lines().skip(2).map(|l| format!("{l}\n")).collect()
}

#[test]
fn snippet_rules_are_compared_by_name_and_order() {
    let before = vec![
        snippet_rule("first", "s-all", "allow"),
        snippet_rule("second", "s-all", "allow"),
        snippet_rule("gone", "s-all", "deny"),
        snippet_rule("third", "s-all", "allow"),
    ];
    let after = vec![
        snippet_rule("new", "s-all", "allow"),
        snippet_rule("second", "s-all", "allow"),
        snippet_rule("first", "s-all", "deny"),
        snippet_rule("third", "s-all", "allow"),
    ];
    let side = |shown: &str, rules: Vec<Value>| {
        snippet_side(
            shown,
            shared_rules(),
            vec![("s-all", Some(rules)), ("s-shared", Some(Vec::new()))],
        )
    };
    let a = side("left", before.clone());
    let b = side("right", after);
    assert_eq!(
        rendered(&a, &b, &[]),
        "M snippet s-all/security-rules/first\n\
             \x20 @@ -1,3 +1,3 @@\n\
             \x20 -action: allow\n\
             \x20 +action: deny\n\
             \x20  name: first\n\
             \x20  snippet: s-all\n\
             A snippet s-all/security-rules/new [position 1 of 4, at the top]\n\
             D snippet s-all/security-rules/gone [was position 3 of 4, after second]\n\
             O snippet s-all/security-rules: order changed\n\
             \x20 @@ -1,4 +1,4 @@\n\
             \x20 -first\n\
             \x20 +new\n\
             \x20  second\n\
             \x20 -gone\n\
             \x20 +first\n\
             \x20  third\n"
    );
    assert_eq!(rendered(&a, &side("same", before), &[]), "no differences\n");
}

#[test]
fn a_side_from_before_snippet_rules_gets_one_note_and_no_adds_or_deletes() {
    let new = snippet_side(
        "new",
        shared_rules(),
        vec![("s-all", Some(vec![snippet_rule("r", "s-all", "allow")]))],
    );
    let mut old = snippet_side("old", shared_rules(), Vec::new());
    old.change().manifest.snippets = None;
    let note = "? snippet rules: not exported to old (written before snippet rules were \
                    exported), not compared\n\
                    no differences in what was compared; 1 marked `?` not compared\n";
    assert_eq!(rendered(&old, &new, &[]), note);
    assert_eq!(rendered(&new, &old, &[]), note);
    assert_eq!(rendered(&old, &old, &[]), "no differences\n");
    // A new side that holds no snippet rules lacks nothing the old one could have.
    let empty = snippet_side("empty", shared_rules(), Vec::new());
    assert_eq!(rendered(&old, &empty, &[]), "no differences\n");
    assert!(!compare(&old, &new, &[]).unwrap().clean());
}

#[test]
fn a_snippet_only_one_side_holds_is_not_compared() {
    let rules = || Some(vec![snippet_rule("r", "s-all", "allow")]);
    let held = snippet_side("held", shared_rules(), vec![("s-all", rules())]);
    let skipped = snippet_side("skipped", shared_rules(), vec![("s-all", None)]);
    let absent = snippet_side("absent", shared_rules(), Vec::new());
    assert_eq!(
        rendered(&held, &skipped, &[]),
        "? snippet s-all: not available in skipped (the API did not list it), not \
             compared\n\
             no differences in what was compared; 1 marked `?` not compared\n"
    );
    assert_eq!(
        rendered(&absent, &held, &[]),
        "? snippet s-all: not exported to absent (the snippet is attached to no folder \
             that export covers, and that export did not read the snippets that are attached \
             to none), not compared\n\
             no differences in what was compared; 1 marked `?` not compared\n"
    );
    assert_eq!(rendered(&skipped, &skipped, &[]), "no differences\n");
    assert_eq!(rendered(&skipped, &absent, &[]), "no differences\n");
}

#[test]
fn a_folder_selection_compares_only_the_snippets_marked_in_those_folders() {
    let folders = || {
        vec![
            ("All", vec![marker("s-all", "All")]),
            (
                "Shared",
                vec![marker("s-all", "All"), marker("s-shared", "Shared")],
            ),
        ]
    };
    let a = snippet_side(
        "left",
        folders(),
        vec![
            ("s-all", Some(Vec::new())),
            (
                "s-shared",
                Some(vec![snippet_rule("r", "s-shared", "allow")]),
            ),
        ],
    );
    // As a tenant side read with `--folder All`: no `s-shared`.
    let b = snippet_side(
        "right",
        vec![("All", vec![marker("s-all", "All")])],
        vec![("s-all", Some(Vec::new()))],
    );
    assert_eq!(rendered(&a, &b, &["All"]), "no differences\n");
    let c = snippet_side(
        "changed",
        folders(),
        vec![
            ("s-all", Some(Vec::new())),
            (
                "s-shared",
                Some(vec![snippet_rule("r", "s-shared", "deny")]),
            ),
        ],
    );
    assert_eq!(rendered(&a, &c, &["All"]), "no differences\n");
    let text = rendered(&a, &c, &["Shared"]);
    assert!(
        text.starts_with("M snippet s-shared/security-rules/r\n"),
        "{text}"
    );
}

#[test]
fn a_marker_is_diffed_like_any_rule_of_its_folder() {
    let a = snippet_side("left", shared_rules(), Vec::new());
    let b = snippet_side(
        "right",
        vec![(
            "Shared",
            vec![marker("s-shared", "Shared"), marker("s-all", "All")],
        )],
        Vec::new(),
    );
    let text = rendered(&a, &b, &[]);
    assert!(
        text.starts_with("O Shared/security-rules: order changed\n"),
        "{text}"
    );
}

#[test]
fn two_snippet_rules_with_one_name_fail_the_diff() {
    let twice = vec![
        snippet_rule("r", "s-all", "allow"),
        snippet_rule("r", "s-all", "deny"),
    ];
    let a = snippet_side("left\u{1b}", shared_rules(), vec![("s-all", Some(twice))]);
    let err = compare(&a, &a, &[]).unwrap_err().to_string();
    assert_eq!(
        err,
        "left\\u{1b}: duplicate object snippet s-all/security-rules/r in one collection; \
             diff cannot tell the copies apart"
    );
}

#[test]
fn a_rename_keeps_the_snippet_rules_and_renames_the_attached_folder() {
    let side = snippet_side(
        "snap",
        vec![("Shared", vec![marker("s-shared", "Shared")])],
        vec![(
            "s-shared",
            Some(vec![snippet_rule("r", "s-shared", "allow")]),
        )],
    );
    let renamed = side
        .renamed(&[("Shared".to_string(), "Lab".to_string())])
        .unwrap();
    let rules = renamed.listing("Lab", "security-rules").unwrap().unwrap();
    assert_eq!(rules, [marker("s-shared", "Lab")]);
    assert!(renamed.manifest().is_marker(&rules[0], "Lab"));
    let held = renamed.snippet_rules("s-shared").unwrap().unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].0.name, "security-rules");
    assert_eq!(held[0].1, [snippet_rule("r", "s-shared", "allow")]);
    assert!(renamed.snippet_rules("other").unwrap().is_none());
}

/// A tenant with one folder that has the snippet `s` attached and marked.
fn tenant_with_a_snippet(rules: Vec<Value>) -> ScmClient {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let page = |items: Vec<Value>| {
        let total = items.len();
        json!({"data": items, "total": total}).to_string()
    };
    t.respond(
        200,
        &page(vec![
            json!({"name": "Shared", "parent": "", "type": "container", "snippets": ["s"]}),
        ]),
    );
    for c in EXPORT_PATHS {
        let items = match c.name {
            "security-rules" => vec![json!({"id": "m", "name": "s", "folder": "Shared"})],
            _ => Vec::new(),
        };
        t.respond(200, &page(items));
    }
    // The snippet's security rules, then its other rulebases.
    let all: Vec<&Collection> = EXPORT_PATHS.iter().collect();
    t.respond(200, &page(rules));
    for _ in 1..client::snippet_collections(&all).len() {
        t.respond(200, &page(Vec::new()));
    }
    ScmClient::new(Box::new(t), authenticator(&FakeClock::new()))
}

#[test]
fn snippet_rules_round_trip_through_an_export_and_a_tenant_side() {
    let rules = || {
        vec![
            json!({"id": "1", "name": "b", "snippet": "s", "action": "allow"}),
            json!({"id": "2", "name": "a", "snippet": "s", "action": "deny"}),
        ]
    };
    let base = scratch("snippet-round-trip");
    let snap = base.join("snap");
    export::export(&mut tenant_with_a_snippet(rules()), "tsg-lab", &snap, &[]).unwrap();
    let side = snap.to_str().unwrap();

    let same = tenant_with_a_snippet(rules());
    let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", same)]);
    assert!(result.unwrap(), "{out}");

    let mut moved = rules();
    moved.reverse();
    let (result, out) = run_with(
        side,
        "tenant:lab",
        &["Shared"],
        vec![("lab", tenant_with_a_snippet(moved))],
    );
    assert!(!result.unwrap());
    assert_eq!(
        lines(&out)[2..],
        [
            "O snippet s/security-rules: order changed",
            "  @@ -1,2 +1,2 @@",
            "  -b",
            "   a",
            "  +b"
        ]
    );

    std::fs::remove_file(snap.join("snippets/s/security-rules.yaml")).unwrap();
    let (result, _) = run_with(side, side, &[], Vec::new());
    let err = format!("{:#}", result.unwrap_err());
    assert!(
        err.contains("snippets/s/security-rules.yaml: manifest.yaml lists this file"),
        "{err}"
    );
}

#[test]
fn the_side_that_lacks_a_snippet_is_the_one_named() {
    let rules = || Some(vec![snippet_rule("r", "s-all", "allow")]);
    let held = snippet_side("held", shared_rules(), vec![("s-all", rules())]);
    let skipped = snippet_side("skipped", shared_rules(), vec![("s-all", None)]);
    let absent = snippet_side("absent", shared_rules(), Vec::new());
    let why = |a: &Snapshot, b: &Snapshot| {
        let report = compare(a, b, &[]).unwrap();
        assert_eq!(report.items.len(), 1);
        match &report.items[0] {
            Item::SnippetNotCompared { snippet, why, .. } => {
                assert_eq!(snippet.as_deref(), Some("s-all"));
                why.clone()
            }
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(why(&held, &skipped), Why::SnippetSkipped(Which::B));
    assert_eq!(why(&skipped, &held), Why::SnippetSkipped(Which::A));
    assert_eq!(why(&held, &absent), Why::SnippetNotHeld(Which::B));
    assert_eq!(why(&absent, &held), Why::SnippetNotHeld(Which::A));
    assert!(rendered(&skipped, &held, &[]).contains("not available in skipped "));
    assert!(rendered(&held, &absent, &[]).contains("not exported to absent "));
}

fn with_post(mut side: Snapshot, folder: &str, rules: Vec<Value>) -> Snapshot {
    let Source::Memory(files) = &mut side.change().source else {
        panic!("a side held in memory");
    };
    files.insert(
        (folder.to_string(), "security-rules-post".to_string()),
        rules,
    );
    side.change()
        .manifest
        .collections
        .push("security-rules-post".to_string());
    side
}

#[test]
fn a_folder_selection_takes_a_snippet_marked_in_the_post_rulebase_or_attached_to_the_folder() {
    let side = |shown: &str, action: &str, post: Vec<Value>| {
        let rules = vec![("All", Vec::new()), ("Shared", Vec::new())];
        let all = Some(vec![snippet_rule("r", "s-all", action)]);
        let shared = Some(vec![snippet_rule("r", "s-shared", action)]);
        let side = snippet_side(shown, rules, vec![("s-all", all), ("s-shared", shared)]);
        let side = with_post(side, "All", Vec::new());
        with_post(side, "Shared", post)
    };
    // `s-shared` is attached to Shared and has no marker; `s-all` is
    // attached to All, and only a marker brings it into Shared's scope.
    let a = side("left", "allow", Vec::new());
    let b = side("right", "deny", Vec::new());
    let text = rendered(&a, &b, &["Shared"]);
    assert!(
        text.starts_with("M snippet s-shared/security-rules/r\n"),
        "{text}"
    );
    assert!(!text.contains("s-all"), "{text}");

    let marked = side("marked", "deny", vec![marker("s-all", "All")]);
    let text = rendered(&a, &marked, &["Shared"]);
    assert!(
        text.contains("M snippet s-all/security-rules/r\n"),
        "{text}"
    );
}

#[test]
fn a_rule_named_like_a_marker_of_its_folder_does_not_collide_with_it() {
    let rule = |action: &str| json!({"name": "s-shared", "folder": "Shared", "action": action});
    let side = |shown: &str, action: &str, marker_first: bool| {
        let mut rules = vec![marker("s-shared", "Shared"), rule(action)];
        if !marker_first {
            rules.reverse();
        }
        snippet_side(shown, vec![("Shared", rules)], Vec::new())
    };
    let a = side("left", "allow", true);
    assert_eq!(
        rendered(&a, &side("same", "allow", true), &[]),
        "no differences\n"
    );
    assert_eq!(
        rendered(&a, &side("right", "deny", false), &[]),
        "M Shared/security-rules/s-shared\n\
             \x20 @@ -1,3 +1,3 @@\n\
             \x20 -action: allow\n\
             \x20 +action: deny\n\
             \x20  folder: Shared\n\
             \x20  name: s-shared\n\
             O Shared/security-rules: order changed\n\
             \x20 @@ -1,2 +1,2 @@\n\
             \x20 -s-shared {\"marker\":true,\"name\":\"s-shared\"}\n\
             \x20  s-shared {\"name\":\"s-shared\"}\n\
             \x20 +s-shared {\"marker\":true,\"name\":\"s-shared\"}\n"
    );
    // A side without snippet data cannot tell the two apart.
    let mut old = side("old", "allow", true);
    old.change().manifest.snippets = None;
    let err = compare(&a, &old, &[]).unwrap_err().to_string();
    assert!(
        err.contains("duplicate object Shared/security-rules/s-shared"),
        "{err}"
    );
}

#[test]
fn a_marker_pairs_with_the_same_item_of_a_side_without_snippet_data() {
    let a = snippet_side("new", shared_rules(), Vec::new());
    let mut old = snippet_side("old", shared_rules(), Vec::new());
    old.change().manifest.snippets = None;
    assert_eq!(rendered(&old, &a, &[]), "no differences\n");
}

#[test]
fn nameless_and_foreign_snippet_rules_are_diffed_like_those_of_a_rulebase() {
    let nameless = || json!({"snippet": "s-all", "action": "deny"});
    let foreign = json!({"name": "f", "snippet": "other", "action": "allow"});
    let named = snippet_rule("n", "s-all", "allow");
    let side = |shown: &str, rules: Vec<Value>| {
        snippet_side(shown, shared_rules(), vec![("s-all", Some(rules))])
    };
    let a = side(
        "left",
        vec![nameless(), named.clone(), nameless(), foreign.clone()],
    );
    let b = side("right", vec![named, nameless()]);
    let report = compare(&a, &b, &[]).unwrap();
    assert_eq!(
        report.warnings,
        [
            "left: snippet s-all/security-rules holds 2 object(s) without a name; they are \
                 matched by their whole content, so a changed one is reported as deleted and added",
            "right: snippet s-all/security-rules holds 1 object(s) without a name; they are \
                 matched by their whole content, so a changed one is reported as deleted and added"
        ]
    );
    assert_eq!(
            rendered(&a, &b, &[]),
            "D snippet s-all/security-rules/(no name) [was position 1 of 4, at the top]\n\
             \x20 -action: deny\n\
             \x20 -snippet: s-all\n\
             D snippet s-all/security-rules/f (snippet other) [was position 4 of 4, after (no name)]\n"
        );
}

#[test]
fn a_snapshot_whose_snippet_directory_is_gone_does_not_open() {
    let base = scratch("snippet-dir-gone");
    let snap = base.join("snap");
    let rules = vec![json!({"id": "1", "name": "b", "snippet": "s", "action": "allow"})];
    export::export(&mut tenant_with_a_snippet(rules), "tsg-lab", &snap, &[]).unwrap();
    assert!(Snapshot::open(&snap).is_ok());
    std::fs::remove_dir_all(snap.join("snippets/s")).unwrap();
    let err = Snapshot::open(&snap).err().unwrap().to_string();
    assert!(
        err.ends_with(
            "manifest.yaml lists the snippet s, but the snapshot has no directory \
                 snippets/s for it; the snapshot is incomplete, so export it again"
        ),
        "{err}"
    );
}

mod tenant_scope {
    use super::*;
    use crate::snapshot::TenantEntry;

    const TOPICS: &str = include_str!("../../tests/fixtures/api/airs-topics.json");
    const PROFILES: &str = include_str!("../../tests/fixtures/api/airs-profiles.json");

    fn entry(unavailable: &[&str]) -> Vec<TenantEntry> {
        vec![TenantEntry {
            api: "airs".to_string(),
            collections: vec!["topics".to_string(), "profiles".to_string()],
            unavailable: unavailable.iter().map(|s| s.to_string()).collect(),
        }]
    }

    /// A side with the folder `Shared`, no folder objects, and the given
    /// tenant-level data.
    fn side(
        shown: &str,
        tenant: Option<Vec<TenantEntry>>,
        topics: Option<Vec<Value>>,
        profiles: Option<Vec<Value>>,
    ) -> Snapshot {
        let mut snap = memory(shown, Vec::new());
        snap.change().manifest.tenant = tenant;
        let Source::Memory(files) = &mut snap.change().source else {
            panic!("memory builds a snapshot in memory")
        };
        for (name, items) in [("topics", topics), ("profiles", profiles)] {
            if let Some(items) = items {
                files.insert(("tenant/airs".to_string(), name.to_string()), items);
            }
        }
        snap
    }

    fn full(shown: &str, topics: Vec<Value>, profiles: Vec<Value>) -> Snapshot {
        side(shown, Some(entry(&[])), Some(topics), Some(profiles))
    }

    fn topic(name: &str, description: &str) -> Value {
        json!({"topic_name": name, "description": description, "examples": ["e"]})
    }

    fn profile(name: &str, latency: u64) -> Value {
        json!({"profile_name": name, "active": true,
                   "policy": {"latency": latency}})
    }

    fn body(report: &Report) -> Vec<String> {
        render(report).lines().skip(2).map(str::to_string).collect()
    }

    #[test]
    fn tenant_objects_are_compared_by_name_and_shown_under_tenant_and_api() {
        let a = full(
            "left",
            vec![topic("kept", "d"), topic("old", "d")],
            vec![profile("p", 5)],
        );
        let b = full(
            "right",
            vec![topic("kept", "d"), topic("new", "d")],
            vec![profile("p", 6)],
        );
        let report = compare(&a, &b, &[]).unwrap();
        assert_eq!((report.differences(), report.not_compared()), (3, 0));
        assert_eq!(
            body(&report),
            [
                "A tenant airs/topics/new",
                "D tenant airs/topics/old",
                "M tenant airs/profiles/p",
                "  @@ -1,4 +1,4 @@",
                "   active: true",
                "   policy:",
                "  -  latency: 5",
                "  +  latency: 6",
                "   profile_name: p",
            ]
        );
        let Item::Added { place, key, .. } = &report.items[0] else {
            panic!("{:?}", report.items[0])
        };
        assert_eq!(place.scope, Scope::Tenant);
        assert_eq!(
            (place.folder.as_str(), place.collection),
            ("airs", "topics")
        );
        assert_eq!(key.object.name.as_deref(), Some("new"));
        assert_eq!(key.object.folder, "");
    }

    #[test]
    fn equal_tenant_config_in_another_file_order_has_no_differences() {
        let a = full("left", vec![topic("a", "d"), topic("b", "d")], vec![]);
        let b = full("right", vec![topic("b", "d"), topic("a", "d")], vec![]);
        let report = compare(&a, &b, &[]).unwrap();
        assert!(report.clean(), "{}", render(&report));
    }

    #[test]
    fn a_side_without_tenant_data_gets_one_line_and_no_adds_or_deletes() {
        let old = side("old-snapshot", None, None, None);
        let new = full("tenant:lab", vec![topic("t", "d")], vec![profile("p", 5)]);
        for (a, b) in [(&old, &new), (&new, &old)] {
            let report = compare(a, b, &[]).unwrap();
            assert_eq!((report.differences(), report.not_compared()), (0, 1));
            assert!(!report.clean());
            assert_eq!(
                body(&report),
                [
                    "? tenant airs: not exported to old-snapshot (written before tenant-level \
                         config was exported, or limited with --folder), not compared",
                    "no differences in what was compared; 1 marked `?` not compared",
                ]
            );
        }
    }

    #[test]
    fn nothing_is_printed_for_tenant_data_both_sides_lack() {
        let none = || side("a", None, None, None);
        let refused = || side("b", Some(entry(&["topics", "profiles"])), None, None);
        let unknown_api = || side("c", Some(Vec::new()), None, None);
        let pairs = [
            (none(), none()),
            (none(), refused()),
            (refused(), none()),
            (refused(), refused()),
            (unknown_api(), none()),
            (unknown_api(), refused()),
        ];
        for (a, b) in pairs {
            let report = compare(&a, &b, &[]).unwrap();
            assert!(report.clean(), "{}", render(&report));
        }
    }

    #[test]
    fn a_side_whose_export_did_not_know_the_api_gets_one_line() {
        let a = side("older", Some(Vec::new()), None, None);
        let b = full("newer", vec![topic("t", "d")], vec![]);
        let report = compare(&a, &b, &[]).unwrap();
        assert_eq!(
            body(&report)[0],
            "? tenant airs: not exported to older (its manifest does not list this API), not \
                 compared"
        );
        assert_eq!(report.differences(), 0);
    }

    #[test]
    fn a_collection_one_side_was_refused_is_not_compared_and_the_other_one_is() {
        let a = side(
            "tenant:lab",
            Some(entry(&["profiles"])),
            Some(vec![topic("t", "now")]),
            None,
        );
        let b = full("snap", vec![topic("t", "then")], vec![profile("p", 5)]);
        let report = compare(&a, &b, &[]).unwrap();
        let text = render(&report);
        assert!(text.contains("M tenant airs/topics/t\n"), "{text}");
        assert!(
            text.contains(
                "? tenant airs/profiles: not available in tenant:lab (the API did not list \
                     it), not compared\n"
            ),
            "{text}"
        );
        assert!(!text.contains("tenant airs/profiles/p"), "{text}");
        assert_eq!((report.differences(), report.not_compared()), (1, 1));
    }

    #[test]
    fn a_collection_a_manifest_does_not_list_is_not_compared() {
        let mut partial = entry(&[]);
        partial[0].collections = vec!["topics".to_string()];
        let a = side("older", Some(partial), Some(vec![]), None);
        let b = full("newer", vec![], vec![profile("p", 5)]);
        let report = compare(&a, &b, &[]).unwrap();
        assert_eq!(
            body(&report)[0],
            "? tenant airs/profiles: not exported to older (its manifest does not list this \
                 collection), not compared"
        );
        assert_eq!(report.differences(), 0);
    }

    /// The side that holds the data comes first here, so neither arm
    /// of the comparison may take the missing side for an empty one.
    #[test]
    fn a_collection_only_the_first_side_holds_is_not_compared_either() {
        let a = full("snap", vec![topic("t", "then")], vec![profile("p", 5)]);
        let refused = side(
            "tenant:lab",
            Some(entry(&["profiles"])),
            Some(vec![topic("t", "then")]),
            None,
        );
        let report = compare(&a, &refused, &[]).unwrap();
        assert_eq!(
            body(&report),
            [
                "? tenant airs/profiles: not available in tenant:lab (the API did not list \
                     it), not compared",
                "no differences in what was compared; 1 marked `?` not compared",
            ]
        );

        let mut partial = entry(&[]);
        partial[0].collections = vec!["topics".to_string()];
        let older = side("older", Some(partial), Some(vec![topic("t", "then")]), None);
        let report = compare(&a, &older, &[]).unwrap();
        assert_eq!(
            body(&report),
            [
                "? tenant airs/profiles: not exported to older (its manifest does not list \
                     this collection), not compared",
                "no differences in what was compared; 1 marked `?` not compared",
            ]
        );
    }

    #[test]
    fn files_of_an_api_this_version_does_not_know_get_one_line_naming_the_side() {
        let mut future = entry(&[]);
        future.push(TenantEntry {
            api: "future-api".to_string(),
            collections: vec!["things".to_string()],
            unavailable: Vec::new(),
        });
        let newer = || side("newer", Some(future.clone()), Some(vec![]), Some(vec![]));
        let mine = || full("mine", vec![], vec![]);
        for (a, b) in [(newer(), mine()), (mine(), newer()), (newer(), newer())] {
            let report = compare(&a, &b, &[]).unwrap();
            assert_eq!(
                body(&report),
                [
                    "? tenant future-api: newer holds it, and this version of scmuggler does \
                         not know that API, not compared",
                    "no differences in what was compared; 1 marked `?` not compared",
                ]
            );
        }
        // An unknown API the export was refused holds no data.
        future[1].unavailable = vec!["things".to_string()];
        let refused = side("newer", Some(future.clone()), Some(vec![]), Some(vec![]));
        assert!(compare(&refused, &mine(), &[]).unwrap().clean());
    }

    #[test]
    fn a_folder_filter_leaves_tenant_config_out() {
        let a = full("left", vec![topic("old", "d")], vec![]);
        let b = full("right", vec![topic("new", "d")], vec![]);
        let report = compare(&a, &b, &["Shared".to_string()]).unwrap();
        assert!(report.clean(), "{}", render(&report));
    }

    #[test]
    fn names_from_tenant_config_are_escaped() {
        let a = full("left", vec![], vec![]);
        let b = full("right", vec![topic("x\u{1b}[2K\u{202e}", "d\u{7}")], vec![]);
        let text = render(&compare(&a, &b, &[]).unwrap());
        assert!(
            text.contains("A tenant airs/topics/x\\u{1b}[2K\\u{202e}\n"),
            "{text:?}"
        );
        assert!(!text.contains('\u{1b}') && !text.contains('\u{202e}'));
    }

    #[test]
    fn two_objects_with_one_name_in_a_tenant_file_fail_the_diff() {
        let a = full("left", vec![topic("t", "1"), topic("t", "2")], vec![]);
        let b = full("right", vec![], vec![]);
        let err = compare(&a, &b, &[]).unwrap_err().to_string();
        assert_eq!(
            err,
            "left: duplicate object tenant airs/topics/t in one collection; diff cannot tell \
                 the copies apart"
        );
    }

    #[test]
    fn an_object_without_a_name_is_keyed_by_its_content() {
        let a = full("left", vec![json!({"description": "x"})], vec![]);
        let b = full("right", vec![json!({"description": "y"})], vec![]);
        let report = compare(&a, &b, &[]).unwrap();
        assert_eq!(report.differences(), 2);
        assert_eq!(report.warnings.len(), 2, "{:?}", report.warnings);
        assert!(report.warnings[0].contains("tenant airs/topics holds 1 object(s) without a name"));
    }

    #[test]
    fn a_rename_of_a_folder_keeps_the_tenant_config() {
        let a = full("left", vec![topic("t", "d")], vec![profile("p", 5)])
            .renamed(&[("Shared".to_string(), "Other".to_string())])
            .unwrap();
        let api = &scope::AIRS;
        let topics = a
            .tenant_listing(api, api.collection("topics").unwrap())
            .unwrap();
        assert_eq!(topics.unwrap().len(), 1);
        let profiles = a
            .tenant_listing(api, api.collection("profiles").unwrap())
            .unwrap();
        assert_eq!(profiles.unwrap().len(), 1);
    }

    fn written(name: &str, tenant: Option<Vec<TenantEntry>>) -> Scratch {
        let dir = scratch(name);
        let mut m = memory("x", Vec::new()).manifest.clone();
        m.tenant = tenant;
        snapshot::write_manifest(&dir, &m).unwrap();
        snapshot::write_collection(&dir.join("Shared"), "tags", &[]).unwrap();
        dir
    }

    #[test]
    fn a_snapshot_directory_with_tenant_files_is_read() {
        let dir = written("tenant-dir", Some(entry(&[])));
        let at = dir.join("tenant/airs");
        snapshot::write_collection(&at, "topics", &[topic("t", "d")]).unwrap();
        snapshot::write_collection(&at, "profiles", &[]).unwrap();
        let a = Snapshot::open(&dir).unwrap();
        let b = full("right", vec![topic("t", "changed")], vec![]);
        let text = render(&compare(&a, &b, &[]).unwrap());
        assert!(text.contains("M tenant airs/topics/t\n"), "{text}");
    }

    #[test]
    fn a_snapshot_whose_manifest_lists_tenant_config_must_have_the_files() {
        let dir = written("tenant-no-dir", Some(entry(&[])));
        let err = Snapshot::open(&dir).err().unwrap().to_string();
        assert!(
            err.ends_with(
                "manifest.yaml lists tenant-level config of airs, but the snapshot has no \
                     directory tenant/airs for it; the snapshot is incomplete, so export it again"
            ),
            "{err}"
        );

        let at = dir.join("tenant/airs");
        snapshot::write_collection(&at, "topics", &[]).unwrap();
        let a = Snapshot::open(&dir).unwrap();
        let b = full("right", vec![], vec![]);
        let err = compare(&a, &b, &[]).unwrap_err().to_string();
        assert!(
            err.ends_with(
                "manifest.yaml lists the tenant-level collection airs/profiles, but the \
                     snapshot has no file for it; the snapshot is incomplete, so export it again"
            ),
            "{err}"
        );
    }

    #[test]
    fn a_snapshot_whose_tenant_api_was_refused_needs_no_directory() {
        let dir = written("tenant-refused", Some(entry(&["topics", "profiles"])));
        let a = Snapshot::open(&dir).unwrap();
        let b = side("right", None, None, None);
        assert!(compare(&a, &b, &[]).unwrap().clean());
    }

    #[test]
    fn a_corrupt_tenant_file_fails_the_diff() {
        let dir = written("tenant-corrupt", Some(entry(&[])));
        let at = dir.join("tenant/airs");
        snapshot::write_collection(&at, "topics", &[]).unwrap();
        std::fs::write(at.join("profiles.yaml"), "- [\n").unwrap();
        let a = Snapshot::open(&dir).unwrap();
        let b = full("right", vec![], vec![profile("p", 5)]);
        let err = format!("{:#}", compare(&a, &b, &[]).unwrap_err());
        assert!(err.contains("profiles.yaml"), "{err}");
    }

    /// A fake tenant with the folder `Shared` and tenant-level answers.
    fn lab(t: &FakeTransport) {
        t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
    }

    #[test]
    fn a_snapshot_against_the_tenant_it_was_exported_from_has_no_differences() {
        let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
        let base = scratch("tenant-round-trip");
        let snap = base.join("snap");
        let (mut exporter, t) = tenant.client(&["Shared"]);
        lab(&t);
        export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();
        let before = tree(&base);

        let (client, t) = tenant.client(&["Shared"]);
        lab(&t);
        let side = snap.to_str().unwrap();
        let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
        assert!(result.unwrap(), "{out}");
        assert_eq!(lines(&out)[2], "no differences");
        assert_eq!(tree(&base), before, "a tenant side writes no file");
        assert_eq!(t.tenant_requests().len(), 2);
        assert!(t.all_requests()[1..]
            .iter()
            .all(|r| r.method == Method::Get));
    }

    #[test]
    fn a_changed_profile_in_the_tenant_is_reported_against_the_snapshot() {
        let tenant = Tenant::shared("tags", vec![]);
        let base = scratch("tenant-changed");
        let snap = base.join("snap");
        let (mut exporter, t) = tenant.client(&["Shared"]);
        lab(&t);
        export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();

        // The tenant now holds revision 3 with another latency, and no topic.
        let changed = PROFILES
            .replacen(
                "\"revision\": 2,\n      \"tsg_id\"",
                "\"revision\": 3,\n      \"tsg_id\"",
                1,
            )
            .replacen("\"max-inline-latency\": 5", "\"max-inline-latency\": 9", 1);
        assert_ne!(changed, PROFILES);
        let (client, t) = tenant.client(&["Shared"]);
        t.respond_tenant(
            200,
            r#"{"custom_topics": [], "next_offset": 0, "pagination": {"total_items": 0}}"#,
        )
        .respond_tenant(200, &changed);
        let side = snap.to_str().unwrap();
        let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
        assert!(!result.unwrap(), "{out}");
        assert!(
            out.contains("D tenant airs/topics/example-internal-projects\n"),
            "{out}"
        );
        assert!(
            out.contains("M tenant airs/profiles/example-profile\n"),
            "{out}"
        );
        let changed_line = |sign: &str, value: u8| {
            let end = format!("max-inline-latency: {value}");
            out.lines()
                .any(|l| l.starts_with(sign) && l.ends_with(&end))
        };
        assert!(changed_line("  -", 5) && changed_line("  +", 9), "{out}");
        assert!(!out.contains("revision"), "{out}");
    }

    #[test]
    fn an_older_snapshot_against_a_tenant_with_tenant_config_gets_one_question_mark_line_per_api() {
        let tenant = Tenant::shared("tags", vec![]);
        let base = scratch("tenant-older");
        let snap = base.join("snap");
        let (mut exporter, _) = tenant.client(&["Shared"]);
        export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();
        snapshot::write_every_file(&snap);
        // An older export wrote no `tenant` key at all.
        let manifest = snap.join("manifest.yaml");
        let text = std::fs::read_to_string(&manifest).unwrap();
        let at = text.find("tenant:\n").unwrap();
        let end = text.find("tool_version:").unwrap();
        std::fs::write(&manifest, format!("{}{}", &text[..at], &text[end..])).unwrap();

        let (client, t) = tenant.client(&["Shared"]);
        lab(&t);
        let side = snap.to_str().unwrap();
        let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
        assert!(!result.unwrap(), "{out}");
        assert_eq!(
            lines(&out)[2..],
            [
                format!(
                    "? tenant airs: not exported to {side} (written before tenant-level \
                         config was exported, or limited with --folder), not compared"
                )
                .as_str(),
                format!(
                    "? tenant setup: not exported to {side} (written before tenant-level \
                         config was exported, or limited with --folder), not compared"
                )
                .as_str(),
                "no differences in what was compared; 2 marked `?` not compared",
            ]
        );
    }
}

mod collections {
    use super::*;
    use crate::snapshot::{SnippetEntry, Snippets, FIRST_COLLECTIONS};

    const TOPICS: &str = include_str!("../../tests/fixtures/api/airs-topics.json");
    const PROFILES: &str = include_str!("../../tests/fixtures/api/airs-profiles.json");

    /// A tenant with the folder `Shared` that answers the collections
    /// `names` in registry order with one object each, named `item`.
    fn tenant(names: &[&str], item: &str) -> (ScmClient, FakeTransport) {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let folders = json!({"data": [{"name": "Shared", "parent": "", "type": "container"}],
                                 "limit": 200, "offset": 0, "total": 1});
        t.respond(200, &folders.to_string());
        for c in client::all_collections().filter(|c| names.contains(&c.name)) {
            let object = match c.name {
                "security-rules-post" => json!({"name": item, "position": "post"}),
                _ => json!({"name": item}),
            };
            t.respond(200, &json!({"data": [object], "total": 1}).to_string());
        }
        let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        (client, t)
    }

    fn every() -> Vec<&'static str> {
        EXPORT_PATHS.iter().map(|c| c.name).collect()
    }

    /// Runs `diff` with `--collection` values and one tenant, `lab`.
    fn run_named(
        a: &str,
        b: &str,
        collections: &[&str],
        lab: Option<ScmClient>,
    ) -> (Result<bool>, String) {
        let mut lab = lab;
        let mut connect = |name: &str| -> Result<(ScmClient, String)> {
            assert_eq!(name, "lab");
            Ok((lab.take().expect("one connection"), "0".to_string()))
        };
        let collections: Vec<String> = collections.iter().map(|c| c.to_string()).collect();
        let mut out = Vec::new();
        let result = run_in(a, b, &[], &collections, &[], &mut connect, &mut out);
        (result, String::from_utf8(out).unwrap())
    }

    /// A snapshot as item 16 wrote it: the first seven collections and
    /// the tenant-level AIRS files.
    fn item_16_snapshot(dir: &Path) {
        let (mut exporter, t) = tenant(&every(), "x");
        t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
        export::export(&mut exporter, "0", dir, &[]).unwrap();
        let mut manifest = snapshot::read_manifest(dir).unwrap();
        assert!(manifest.tenant.is_some());
        manifest.collections = FIRST_COLLECTIONS.iter().map(|c| c.to_string()).collect();
        snapshot::write_manifest(dir, &manifest).unwrap();
    }

    /// A snapshot that holds fewer collections than the tenant can
    /// still hold tenant-level config, which is then compared. The
    /// tenant side reads the seven collections and the tenant level.
    #[test]
    fn a_tenant_side_is_compared_at_the_tenant_level_against_an_older_snapshot() {
        let base = scratch("collections-item16");
        let snap = base.join("snap");
        item_16_snapshot(&snap);
        let side = snap.to_str().unwrap();
        for (a, b) in [(side, "tenant:lab"), ("tenant:lab", side)] {
            let (client, t) = tenant(FIRST_COLLECTIONS, "x");
            t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
            let (result, out) = run_named(a, b, &[], Some(client));
            assert!(result.unwrap(), "{out}");
            assert!(out.ends_with("no differences\n"), "{out}");
            assert!(!out.contains('?'), "{out}");
            assert_eq!(t.requests().len(), 2 + FIRST_COLLECTIONS.len());
            assert_eq!(t.tenant_requests().len(), 2);
        }
    }

    /// A changed topic in the tenant shows against the older snapshot.
    #[test]
    fn a_tenant_level_change_is_reported_against_an_older_snapshot() {
        let base = scratch("collections-item16-change");
        let snap = base.join("snap");
        item_16_snapshot(&snap);
        let (client, t) = tenant(FIRST_COLLECTIONS, "x");
        let no_topics =
            json!({"custom_topics": [], "pagination": {"limit": 100, "skip": 0, "total_items": 0}});
        t.respond_tenant(200, &no_topics.to_string())
            .respond_tenant(200, PROFILES);
        let (result, out) = run_named(snap.to_str().unwrap(), "tenant:lab", &[], Some(client));
        assert!(!result.unwrap(), "{out}");
        assert!(out.contains("D tenant airs/topics/"), "{out}");
    }

    /// With `--collection`, a tenant side reads those collections and
    /// nothing at the tenant level.
    #[test]
    fn a_tenant_side_reads_only_the_named_collections() {
        let base = scratch("collections-named");
        let snap = base.join("snap");
        item_16_snapshot(&snap);
        let (client, t) = tenant(&["tags"], "x");
        let (result, out) = run_named(
            snap.to_str().unwrap(),
            "tenant:lab",
            &["tags"],
            Some(client),
        );
        assert!(result.unwrap(), "{out}");
        assert_eq!(t.requests().len(), 2 + 1, "token, folders, and tags");
        assert!(t.requests()[2].url.contains("/tags?folder=Shared"));
        assert!(t.tenant_requests().is_empty());
        assert!(out.ends_with("no differences\n"), "{out}");
    }

    /// A selection that covers the default set is no narrower than no
    /// selection: the tenant level is read and compared.
    #[test]
    fn a_selection_of_the_default_set_reads_and_compares_the_tenant_level() {
        let base = scratch("collections-default");
        let snap = base.join("snap");
        let (mut exporter, t) = tenant(&every(), "x");
        t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
        export::export(&mut exporter, "0", &snap, &[]).unwrap();
        let (client, t) = tenant(&every(), "x");
        let no_topics =
            json!({"custom_topics": [], "pagination": {"limit": 100, "skip": 0, "total_items": 0}});
        t.respond_tenant(200, &no_topics.to_string())
            .respond_tenant(200, PROFILES);
        let (result, out) = run_named(
            snap.to_str().unwrap(),
            "tenant:lab",
            &["default"],
            Some(client),
        );
        assert!(!result.unwrap(), "{out}");
        assert!(out.contains("D tenant airs/topics/"), "{out}");
        assert_eq!(t.tenant_requests().len(), 2);
    }

    /// A narrow selection leaves the tenant level out of the comparison
    /// of two snapshots that differ there.
    #[test]
    fn a_narrow_selection_does_not_compare_the_tenant_level() {
        let base = scratch("collections-narrow");
        let (a, b) = (base.join("a"), base.join("b"));
        for dir in [&a, &b] {
            let (mut exporter, t) = tenant(&every(), "x");
            t.respond_tenant(200, TOPICS).respond_tenant(200, PROFILES);
            export::export(&mut exporter, "0", dir, &[]).unwrap();
        }
        std::fs::write(b.join("tenant/airs/topics.yaml"), "[]\n").unwrap();
        let (a, b) = (a.to_str().unwrap(), b.to_str().unwrap());
        let (all, out) = run_named(a, b, &[], None);
        assert!(!all.unwrap(), "{out}");
        assert!(out.contains("tenant airs/topics/"), "{out}");
        let (narrow, out) = run_named(a, b, &["tags"], None);
        assert!(narrow.unwrap(), "{out}");
        assert!(!out.contains("tenant"), "{out}");
        let (whole, out) = run_named(a, b, &["default", "applications"], None);
        assert!(!whole.unwrap(), "{out}");
        assert!(out.contains("tenant airs/topics/"), "{out}");
    }

    /// Comparing nothing must not read as a clean result.
    #[test]
    fn a_named_collection_neither_side_holds_gets_a_question_mark_line() {
        let base = scratch("collections-not-held");
        let snap = base.join("snap");
        item_16_snapshot(&snap);
        let side = snap.to_str().unwrap();
        let (result, out) = run_named(side, side, &["zones", "tags"], None);
        assert!(!result.unwrap(), "a `?` line is not a clean result: {out}");
        assert_eq!(
            lines(&out)[2..],
            [
                "? zones: neither side holds this collection, not compared",
                "no differences in what was compared; 1 marked `?` not compared"
            ],
            "{out}"
        );
        // Without a selection the same pair is simply equal.
        let (result, out) = run_named(side, side, &[], None);
        assert!(result.unwrap(), "{out}");
    }

    fn with_snippet_rule(shown: &str, action: &str) -> Snapshot {
        let names = |ordered: bool| -> Vec<String> {
            EXPORT_PATHS
                .iter()
                .filter(|c| c.is_ordered() || !ordered)
                .map(|c| c.name.to_string())
                .collect()
        };
        let manifest = Manifest {
            tsg_id: "0".into(),
            exported_at: "2026-12-06T00:00:00Z".into(),
            tool_version: "0.1.0".into(),
            folders: vec![FolderEntry::plain("Shared")],
            skipped_folders: Vec::new(),
            filter: Vec::new(),
            ordered_collections: names(true),
            collections: names(false),
            before_discovery: false,
            snippets: Some(Snippets {
                attached: [("Shared".to_string(), vec!["s".to_string()])].into(),
                exported: vec![SnippetEntry {
                    name: "s".into(),
                    dir: "s".into(),
                }],
                skipped: Vec::new(),
                collections: Vec::new(),
            }),
            tenant: None,
            converted_from: None,
            snippet_filter: Vec::new(),
            without_predefined: None,
            secrets_kept: false,
            tenant_secrets: false,
            files: None,
        };
        let mut files: Vec<(String, &'static str, Vec<Value>)> = EXPORT_PATHS
            .iter()
            .map(|c| ("Shared".to_string(), c.name, Vec::new()))
            .collect();
        files.push((
            snapshot::snippet_dir("s"),
            client::SNIPPET_SECURITY_RULES,
            vec![json!({"name": "r", "snippet": "s", "action": action})],
        ));
        Snapshot::pulled(
            shown,
            Pulled {
                device_scoped: Vec::new(),
                manifest,
                files,
                ids: Default::default(),
                tree: Default::default(),
                warnings: Vec::new(),
                tenant_warnings: Vec::new(),
                refused_parents: Vec::new(),
                unread: Default::default(),
                unserved: Default::default(),
                left_out: Default::default(),
            },
        )
    }

    /// Snippets hold security rules, so they are compared when a
    /// rulebase is in the selection and left out otherwise.
    #[test]
    fn snippet_rules_are_compared_only_with_a_rulebase_in_the_selection() {
        let (a, b) = (
            with_snippet_rule("a", "allow"),
            with_snippet_rule("b", "deny"),
        );
        let pick = |names: &[&str]| -> Vec<&'static Collection> {
            let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
            client::select_collections(&names).unwrap()
        };
        let all = compare(&a, &b, &[]).unwrap();
        assert_eq!(all.items.len(), 1, "{:?}", all.items);
        for with_rules in [vec!["security-rules"], vec!["tags", "security-rules-post"]] {
            let report = compare_in(&a, &b, &[], Some(&pick(&with_rules))).unwrap();
            assert_eq!(report.items.len(), 1, "{with_rules:?}");
        }
        let report = compare_in(&a, &b, &[], Some(&pick(&["tags", "addresses"]))).unwrap();
        assert!(report.clean(), "{:?}", report.items);
    }
}
/// Item 18: every rulebase is an ordered collection, and a snippet has
/// one rules file per rulebase.
mod other_rulebases {
    use super::*;

    fn rule(name: &str, action: &str) -> Value {
        json!({"name": name, "snippet": "s-all", "action": action})
    }

    /// A side whose snippet `s-all` holds `decryption` next to its
    /// security rules, or only the security rules when it is `None`,
    /// as a snapshot from before item 18 does.
    fn side(shown: &str, decryption: Option<Vec<Value>>) -> Snapshot {
        let mut side = snippet_side(shown, shared_rules(), vec![("s-all", Some(Vec::new()))]);
        let Some(rules) = decryption else {
            return side;
        };
        let data = side.change().manifest.snippets.as_mut().unwrap();
        data.collections = vec!["security-rules".into(), "decryption-rules".into()];
        let Source::Memory(files) = &mut side.change().source else {
            panic!("a side in memory");
        };
        let key = (
            snapshot::snippet_dir("s-all"),
            "decryption-rules".to_string(),
        );
        files.insert(key, rules);
        side
    }

    #[test]
    fn the_rules_of_a_snippet_are_compared_per_rulebase() {
        let a = side(
            "a",
            Some(vec![rule("first", "decrypt"), rule("second", "decrypt")]),
        );
        let b = side(
            "b",
            Some(vec![
                rule("second", "decrypt"),
                rule("first", "no-decrypt"),
                rule("new", "decrypt"),
            ]),
        );
        let text = rendered(&a, &b, &[]);
        let lines: Vec<&str> = text.lines().filter(|l| !l.starts_with(' ')).collect();
        assert_eq!(
            lines,
            [
                "M snippet s-all/decryption-rules/first",
                "A snippet s-all/decryption-rules/new [position 3 of 3, after first]",
                "O snippet s-all/decryption-rules: order changed",
            ],
            "{text}"
        );
        assert_eq!(rendered(&a, &a, &[]), "no differences\n");
    }

    /// A snapshot from before item 18 holds only the security rules of
    /// its snippets. The other rulebases get one `?` line each, for all
    /// snippets, and never an add or a delete.
    #[test]
    fn snippet_rules_of_a_rulebase_one_side_lacks_are_not_compared() {
        let old = side("old", None);
        let new = side("new", Some(vec![rule("r", "decrypt")]));
        let note = |shown: &str| {
            format!(
                    "? snippet rules/decryption-rules: not exported to {shown} (its snippets hold no file of this collection), not compared\n\
                     no differences in what was compared; 1 marked `?` not compared\n"
                )
        };
        assert_eq!(rendered(&old, &new, &[]), note("old"));
        assert_eq!(rendered(&new, &old, &[]), note("old"));
        assert_eq!(rendered(&old, &old, &[]), "no differences\n");

        // The line follows the selection of collections.
        let pick = |names: &[&str]| {
            let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
            client::select_collections(&names).unwrap()
        };
        let limited = compare_in(&old, &new, &[], Some(&pick(&["security-rules"]))).unwrap();
        assert!(limited.clean(), "{:?}", limited.items);
        let asked = compare_in(&old, &new, &[], Some(&pick(&["decryption-rules-post"]))).unwrap();
        // Neither side holds the folder collection, which is one more
        // item.
        assert_eq!(asked.items.len(), 2, "{:?}", asked.items);
        assert!(matches!(asked.items[0], Item::NotHeld { .. }));
        assert!(matches!(
            &asked.items[1],
            Item::SnippetNotCompared {
                snippet: None,
                collection: Some("decryption-rules"),
                why: Why::SnippetCollectionNotExported(Which::A),
            }
        ));
    }

    /// A folder rulebase the older snapshot does not list is `?`, and
    /// its rules in the newer one are no adds.
    #[test]
    fn a_rulebase_an_older_snapshot_does_not_list_is_not_compared() {
        let nat = json!({"name": "n", "folder": "Shared", "service": "any"});
        let old = memory_of("old", "security-rules", Vec::new());
        let new = memory_of("new", "nat-rules", vec![nat]);
        let report = compare(&old, &new, &[]).unwrap();
        let text = render(&report);
        assert!(!text.contains("\nA ") && !text.contains("\nD "), "{text}");
        assert!(
            text.contains("? Shared/nat-rules: not exported to old"),
            "{text}"
        );
        assert!(
            text.contains("? Shared/security-rules: not exported to new"),
            "{text}"
        );
    }

    /// Order is reported for every rulebase whose order both manifests
    /// record, with the place of an added rule.
    #[test]
    fn a_moved_rule_is_an_order_change_in_every_rulebase() {
        for c in EXPORT_PATHS.iter().filter(|c| c.is_ordered()) {
            let rule = |name: &str| json!({"name": name, "folder": "Shared", "x": "y"});
            let a = memory_of("a", c.name, vec![rule("one"), rule("two")]);
            let b = memory_of("b", c.name, vec![rule("two"), rule("one"), rule("three")]);
            let text = rendered(&a, &b, &[]);
            let lines: Vec<&str> = text.lines().filter(|l| !l.starts_with(' ')).collect();
            assert_eq!(
                lines,
                [
                    format!("A Shared/{}/three [position 3 of 3, after one]", c.name),
                    format!("O Shared/{}: order changed", c.name),
                ],
                "{}",
                c.name
            );
        }
    }
}

/// Roadmap item 19: settings objects, objects identified by another
/// field, ordered collections that are no rulebase, and collections
/// bound to one folder.
mod other_shapes {
    use super::*;

    /// A side in memory that holds `collections` for `folders`, with
    /// the given items and empty lists elsewhere.
    fn side(
        shown: &str,
        folders: &[&str],
        collections: Vec<&'static Collection>,
        items: Vec<(&str, &'static str, Vec<Value>)>,
    ) -> Snapshot {
        let mut files = Vec::new();
        for folder in folders {
            for c in collections.iter().filter(|c| c.serves(folder)) {
                let held = items
                    .iter()
                    .find(|(f, n, _)| f == folder && *n == c.name)
                    .map(|(_, _, held)| held.clone())
                    .unwrap_or_default();
                files.push((folder.to_string(), c.name, snapshot::canonicalize(held, c)));
            }
        }
        let names = |ordered_only: bool| {
            collections
                .iter()
                .filter(|c| c.is_ordered() || !ordered_only)
                .map(|c| c.name.to_string())
                .collect()
        };
        let manifest = Manifest {
            tsg_id: "1".to_string(),
            exported_at: "2026-12-07T00:00:00Z".to_string(),
            tool_version: "0".to_string(),
            folders: folders
                .iter()
                .map(|f| FolderEntry {
                    name: f.to_string(),
                    dir: f.to_string(),
                    listed_as: None,
                    unavailable: Vec::new(),
                })
                .collect(),
            skipped_folders: Vec::new(),
            filter: Vec::new(),
            ordered_collections: names(true),
            collections: names(false),
            before_discovery: false,
            snippets: None,
            tenant: None,
            converted_from: None,
            snippet_filter: Vec::new(),
            without_predefined: None,
            secrets_kept: false,
            tenant_secrets: false,
            files: None,
        };
        Snapshot::pulled(
            shown,
            Pulled {
                device_scoped: Vec::new(),
                manifest,
                files,
                ids: snapshot::IdMap::default(),
                tree: crate::folders::Tree::default(),
                warnings: Vec::new(),
                tenant_warnings: Vec::new(),
                refused_parents: Vec::new(),
                unread: Default::default(),
                unserved: Default::default(),
                left_out: Default::default(),
            },
        )
    }

    fn default_set() -> Vec<&'static Collection> {
        client::default_collections().collect()
    }

    /// The lines of a rendered report that name a difference or
    /// something that was not compared.
    fn heads(report: &Report) -> Vec<String> {
        render(report)
            .lines()
            .filter(|l| {
                ["A ", "M ", "D ", "O ", "? "]
                    .iter()
                    .any(|p| l.starts_with(p))
            })
            .map(str::to_string)
            .collect()
    }

    const FOLDERS: &[&str] = &["All", "Service Connections", "Mobile Users"];

    fn profiles(names: &[&str]) -> Vec<Value> {
        names
            .iter()
            .map(|n| json!({"name": (*n), "folder": "Mobile Users", "os": ["any"]}))
            .collect()
    }

    /// A settings object and a signature have no name. Each is paired
    /// by what the registry says identifies it, so a change is one `M`
    /// line and never a delete and an add.
    #[test]
    fn a_changed_settings_object_or_signature_is_modified() {
        let items = |domain: &str, accept: bool, severity: &str, order: &[&str]| {
            vec![
                (
                    "All",
                    "general-settings",
                    vec![json!({"id": "1", "folder": "All", "general": {"domain": domain}})],
                ),
                (
                    "All",
                    "anti-spyware-signatures",
                    vec![json!({"id": "2", "folder": "All", "threat_id": "15001",
                                    "threatname": "example", "severity": severity})],
                ),
                (
                    "Service Connections",
                    "bgp-routing",
                    vec![json!({"folder": "Service Connections", "accept_route_over_SC": accept})],
                ),
                ("Mobile Users", "agent-profiles", profiles(order)),
            ]
        };
        let a = side(
            "a",
            FOLDERS,
            default_set(),
            items("a.example.com", false, "high", &["x", "y"]),
        );
        let b = side(
            "b",
            FOLDERS,
            default_set(),
            items("b.example.com", true, "low", &["y", "x"]),
        );

        let report = compare(&a, &b, &[]).unwrap();

        assert_eq!(
            heads(&report),
            [
                "M All/anti-spyware-signatures/15001",
                "M All/general-settings/settings",
                "M Service Connections/bgp-routing/settings",
                "O Mobile Users/agent-profiles: order changed",
            ]
        );
        let text = render(&report);
        assert!(
            text.contains("  -  domain: a.example.com\n  +  domain: b.example.com\n"),
            "{text}"
        );
        assert!(
            text.contains("  -accept_route_over_SC: false\n  +accept_route_over_SC: true\n"),
            "{text}"
        );
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        let same = compare(&a, &a, &[]).unwrap();
        assert!(same.items.is_empty());
    }

    /// A settings object each folder defines is told apart by its
    /// folder, also in the listing of a folder that inherits one.
    #[test]
    fn an_inherited_and_a_local_settings_object_are_two_objects() {
        let inherited = json!({"folder": "All", "snippet": "default", "update_schedule": {"x": 1}});
        let local = json!({"id": "1", "folder": "Mobile Users", "update_schedule": {"x": 2}});
        let a = side(
            "a",
            FOLDERS,
            default_set(),
            vec![("Mobile Users", "update-schedule", vec![inherited.clone()])],
        );
        let b = side(
            "b",
            FOLDERS,
            default_set(),
            vec![("Mobile Users", "update-schedule", vec![inherited, local])],
        );
        let report = compare(&a, &b, &[]).unwrap();
        assert_eq!(heads(&report), ["A Mobile Users/update-schedule/settings"]);
    }

    /// A snapshot from before item 19 does not hold the shaped
    /// collections. Nothing of them is an add or a delete: each gets
    /// one `?` line where the other side has it.
    #[test]
    fn a_snapshot_without_the_shaped_collections_gets_question_marks_only() {
        let standard: Vec<&'static Collection> = EXPORT_PATHS.iter().collect();
        let old = side("old", &["Remote Networks"], standard, Vec::new());
        let network = json!({"id": "1", "name": "branch", "folder": "Remote Networks"});
        let new = side(
            "new",
            &["Remote Networks"],
            default_set(),
            vec![("Remote Networks", "remote-networks", vec![network])],
        );
        for (a, b) in [(&old, &new), (&new, &old)] {
            let report = compare(a, b, &[]).unwrap();
            let lines = heads(&report);
            let shaped = client::SHAPED_PATHS
                .iter()
                // Both sides are of an older version, which says nothing
                // about these two here.
                .filter(|c| c.serves("Remote Networks") && c.everywhere_since.is_none())
                .count();
            // And one for the applications, which are read by default
            // since item 68.
            assert_eq!(lines.len(), shaped + 1);
            assert!(lines.iter().all(|l| l.starts_with("? ")), "{lines:?}");
            assert!(
                lines.contains(
                    &"? Remote Networks/remote-networks: not exported to old (its manifest does \
                          not list this collection), not compared"
                        .to_string()
                ),
                "{lines:?}"
            );
            let text = render(&report);
            assert!(
                text.ends_with(&format!(
                    "no differences in what was compared; {} marked `?` not compared\n",
                    shaped + 1
                )),
                "{text}"
            );
        }
    }

    /// A collection that is bound to other folders has no file in this
    /// one on either side, which is no difference and no gap. A lost
    /// file of any other collection still fails the diff.
    #[test]
    fn a_bound_collection_is_not_looked_for_in_another_folder() {
        let a = side("a", &["Branch"], default_set(), Vec::new());
        let b = side("b", &["Branch"], default_set(), Vec::new());
        assert!(compare(&a, &b, &[]).unwrap().items.is_empty());
        assert!(a.listing("Branch", "remote-networks").unwrap().is_none());
        assert!(a.listing("Branch", "general-settings").unwrap().is_some());

        let mut broken = side("broken", &["Branch"], default_set(), Vec::new());
        let Source::Memory(files) = &mut broken.change().source else {
            panic!("a side in memory");
        };
        files.remove(&("Branch".to_string(), "general-settings".to_string()));
        let err = compare(&a, &broken, &[]).unwrap_err().to_string();
        assert!(
            err.contains("lists the collection general-settings, but folder Branch has no file"),
            "{err}"
        );
    }

    fn pair(from: &str, to: &str) -> (String, String) {
        (from.to_string(), to.to_string())
    }

    /// A folder that was renamed is not the folder a bound collection
    /// was read for, in either direction, so the collection is not
    /// compared there. When a side holds data of it, that is said with
    /// a `?` line, so the data cannot drop out of a comparison unseen.
    #[test]
    fn a_bound_collection_in_a_renamed_folder_is_marked_when_a_side_holds_data() {
        let tenant = side(
            "tenant",
            &["Mobile Users"],
            default_set(),
            vec![("Mobile Users", "agent-profiles", profiles(&["x"]))],
        );
        let renamed = side("snap", &["Lab"], default_set(), Vec::new())
            .renamed(&[pair("Lab", "Mobile Users")])
            .unwrap();
        let report = compare(&tenant, &renamed, &[]).unwrap();
        assert_eq!(
            heads(&report),
            [
                "? Mobile Users/agent-profiles: snap holds this folder under another name \
                  (--map-folder), and this collection exists only in the folder `Mobile Users`, \
                  not compared"
            ]
        );
        assert!(!report.clean());
        // The other order of the sides names the same side.
        let report = compare(&renamed, &tenant, &[]).unwrap();
        assert_eq!(report.items.len(), 1);
        assert!(matches!(
            report.items[0],
            Item::NotCompared {
                why: Why::FolderRenamed(Which::A, _),
                ..
            }
        ));
        // Neither side holds anything of a bound collection: no line.
        let empty = side("tenant", &["Mobile Users"], default_set(), Vec::new());
        assert!(compare(&empty, &renamed, &[]).unwrap().items.is_empty());

        let away = side(
            "snap",
            &["Mobile Users"],
            default_set(),
            vec![("Mobile Users", "agent-profiles", profiles(&["x"]))],
        )
        .renamed(&[pair("Mobile Users", "Lab")])
        .unwrap();
        let lab = side("tenant", &["Lab"], default_set(), Vec::new());
        let report = compare(&lab, &away, &[]).unwrap();
        assert_eq!(
            heads(&report),
            [
                "? Lab/agent-profiles: snap holds this folder under another name \
                  (--map-folder), and this collection exists only in the folder `Mobile Users`, \
                  not compared"
            ]
        );
        // The file is still there, and the listing does not give it.
        assert!(away.listing("Lab", "agent-profiles").unwrap().is_none());
        assert!(away.listing("Lab", "tags").unwrap().is_some());
    }

    /// A folder that a second rename gives its own name again was not
    /// renamed, so its bound collections are compared (`--map-folder
    /// Shared="Prisma Access"` ends this way).
    #[test]
    fn a_folder_renamed_back_to_its_own_name_keeps_its_bound_collections() {
        let server = json!({"id": "1", "name": "dns", "domain_name": ["example.com"]});
        let snap = side(
            "snap",
            &["Shared"],
            default_set(),
            vec![("Shared", "internal-dns-servers", vec![server])],
        )
        .renamed(&[pair("Shared", "Prisma Access")])
        .unwrap();
        assert!(snap
            .listing("Prisma Access", "internal-dns-servers")
            .unwrap()
            .is_none());
        let back = snap.renamed(&[pair("Prisma Access", "Shared")]).unwrap();
        assert_eq!(
            back.listing("Shared", "internal-dns-servers")
                .unwrap()
                .map(|l| l.len()),
            Some(1)
        );
        let tenant = side("tenant", &["Shared"], default_set(), Vec::new());
        let report = compare(&tenant, &back, &[]).unwrap();
        assert_eq!(heads(&report), ["A Shared/internal-dns-servers/dns"]);

        // Two folders that swap names are both renamed.
        let swapped = side(
            "snap",
            &["Mobile Users", "Remote Networks"],
            default_set(),
            vec![("Mobile Users", "agent-profiles", profiles(&["x"]))],
        )
        .renamed(&[
            pair("Mobile Users", "Remote Networks"),
            pair("Remote Networks", "Mobile Users"),
        ])
        .unwrap();
        let tenant = side(
            "tenant",
            &["Mobile Users", "Remote Networks"],
            default_set(),
            Vec::new(),
        );
        let lines = heads(&compare(&tenant, &swapped, &[]).unwrap());
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].starts_with("? Remote Networks/agent-profiles: snap holds this folder"),
            "{lines:?}"
        );

        // A rename through a third name is still a rename.
        let moved = side("snap", &["Shared"], default_set(), Vec::new())
            .renamed(&[pair("Shared", "X")])
            .unwrap()
            .renamed(&[pair("X", "Y")])
            .unwrap();
        assert!(moved
            .listing("Y", "internal-dns-servers")
            .unwrap()
            .is_none());
    }

    /// A file in a place its collection is not served for is never
    /// read, whoever put it there.
    #[test]
    fn a_stray_file_of_a_bound_collection_is_not_listed() {
        let mut stray = side("stray", &["Branch"], default_set(), Vec::new());
        let Source::Memory(files) = &mut stray.change().source else {
            panic!("a side in memory");
        };
        files.insert(
            ("Branch".to_string(), "remote-networks".to_string()),
            vec![json!({"name": "stray", "folder": "Branch"})],
        );
        assert!(stray
            .listing("Branch", "remote-networks")
            .unwrap()
            .is_none());
        let clean = side("clean", &["Branch"], default_set(), Vec::new());
        assert!(compare(&clean, &stray, &[]).unwrap().items.is_empty());
    }

    /// A comparison limited to a collection that none of the compared
    /// folders has compares nothing, and says so.
    #[test]
    fn a_selected_collection_that_no_compared_folder_has_gets_a_question_mark() {
        let folders = &["Branch", "Service Connections"];
        let a = side("a", folders, default_set(), Vec::new());
        let b = side("b", folders, default_set(), Vec::new());
        let (_, routing) = client::collection_named("bgp-routing").unwrap();
        let (_, tags) = client::collection_named("tags").unwrap();
        let branch = ["Branch".to_string()];

        let report = compare_in(&a, &b, &branch, Some(&[routing])).unwrap();
        assert_eq!(
            report.items,
            [Item::NotServed {
                collection: "bgp-routing"
            }]
        );
        assert!(!report.clean());
        assert_eq!(report.not_compared(), 1);
        assert_eq!(
            heads(&report),
            [
                "? bgp-routing: none of the compared folders has this collection (it exists \
                  only in the folder `Service Connections`), not compared"
            ]
        );
        assert!(render(&report)
            .ends_with("no differences in what was compared; 1 marked `?` not compared\n"));

        // The folder that has it is compared, so there is no line.
        assert!(compare_in(&a, &b, &[], Some(&[routing])).unwrap().clean());
        // A collection every folder has is never marked this way, and a
        // comparison of everything gets no line per bound collection.
        assert!(compare_in(&a, &b, &branch, Some(&[tags])).unwrap().clean());
        assert!(compare_in(&a, &b, &branch, None).unwrap().clean());
        // A collection neither side holds has its own line and no second.
        let none = side("none", folders, vec![tags], Vec::new());
        let report = compare_in(&none, &none, &branch, Some(&[routing])).unwrap();
        assert_eq!(
            report.items,
            [Item::NotHeld {
                collection: "bgp-routing"
            }]
        );
    }

    /// Only a rulebase has snippet rules. A comparison of an ordered
    /// collection that is none does not look at snippets.
    #[test]
    fn an_ordered_collection_that_is_no_rulebase_compares_no_snippet() {
        let folders = &["Mobile Users"];
        let a = side("a", folders, default_set(), Vec::new());
        let mut b = side("b", folders, default_set(), Vec::new());
        b.change().manifest.snippets = Some(snapshot::Snippets {
            skipped: vec!["s".to_string()],
            ..snapshot::Snippets::default()
        });
        let (_, profiles) = client::collection_named("agent-profiles").unwrap();
        let (_, rules) = client::collection_named("security-rules").unwrap();
        let report = compare_in(&a, &b, &[], Some(&[profiles])).unwrap();
        assert!(report.items.is_empty(), "{:?}", report.items);
        let report = compare_in(&a, &b, &[], Some(&[rules])).unwrap();
        assert_eq!(
            heads(&report),
            [
                "? snippet rules: not exported to a (written before snippet rules were \
                  exported), not compared"
            ]
        );
    }

    /// The items of an object collection and of a bare one come from a
    /// tenant side as from a snapshot.
    #[test]
    fn a_tenant_side_reads_bare_and_object_answers() {
        let tenant = |accept: bool| Tenant {
            folders: vec![("Service Connections", "")],
            items: vec![
                (
                    "Service Connections",
                    "bgp-routing",
                    vec![json!({"folder": "Service Connections", "accept_route_over_SC": accept})],
                ),
                (
                    "Service Connections",
                    "tcp-settings",
                    vec![
                        json!({"id": "1", "folder": "Service Connections", "tcp": {"urgent_data": "clear"}}),
                    ],
                ),
            ],
            refused: Vec::new(),
        };
        let (result, out) = run_with(
            "tenant:lab",
            "tenant:prod",
            &[],
            vec![
                ("lab", tenant(false).client(&["Service Connections"]).0),
                ("prod", tenant(true).client(&["Service Connections"]).0),
            ],
        );
        assert!(!result.unwrap());
        assert_eq!(lines(&out)[2], "M Service Connections/bgp-routing/settings");
        assert!(!out.contains("tcp-settings"), "{out}");
    }
}

mod snippet_selection {
    use super::*;
    use crate::snapshot::{SnippetEntry, Snippets, TenantEntry};

    fn tag(name: &str, snippet: &str, color: &str) -> Value {
        json!({"name": name, "snippet": snippet, "color": color})
    }

    fn definition(name: &str) -> Value {
        json!({"name": name, "description": "", "enable_prefix": false})
    }

    /// A side with the folder `Shared` and one tag in it, the snippets
    /// `held` with their tags, a label, and the definitions `defined`.
    fn full(shown: &str, held: Vec<(&str, Vec<Value>)>, defined: &[&str]) -> Snapshot {
        let folder_tag = json!({"name": shown, "folder": "Shared"});
        let mut snap = memory(shown, vec![folder_tag]);
        let inputs = snap.change();
        let Source::Memory(files) = &mut inputs.source else {
            panic!("memory builds a snapshot in memory")
        };
        let mut data = Snippets {
            collections: vec!["tags".to_string()],
            ..Snippets::default()
        };
        for (name, tags) in held {
            data.exported.push(SnippetEntry {
                name: name.to_string(),
                dir: name.to_string(),
            });
            files.insert((snapshot::snippet_dir(name), "tags".to_string()), tags);
        }
        inputs.manifest.snippets = Some(data);
        let api = &scope::SETUP;
        let dir = snapshot::tenant_dir(api.name);
        let label = json!({"name": shown});
        files.insert((dir.clone(), "labels".to_string()), vec![label]);
        let definitions = defined.iter().map(|n| definition(n)).collect();
        files.insert((dir.clone(), "snippets".to_string()), definitions);
        files.insert((dir, "folders".to_string()), Vec::new());
        inputs.manifest.tenant = Some(vec![TenantEntry {
            api: api.name.to_string(),
            collections: api.collections.iter().map(|c| c.name.to_string()).collect(),
            unavailable: Vec::new(),
        }]);
        snap
    }

    /// What `export --snippet` writes for `names`: no folder, the
    /// snippets `held`, and the definitions `defined` among the names.
    fn limited(
        shown: &str,
        names: &[&str],
        held: Vec<(&str, Vec<Value>)>,
        defined: &[&str],
    ) -> Snapshot {
        let mut snap = full(shown, held, defined);
        snap.change().manifest.folders.clear();
        snap.change().manifest.snippet_filter = names.iter().map(|n| n.to_string()).collect();
        let Source::Memory(files) = &mut snap.change().source else {
            panic!("memory builds a snapshot in memory")
        };
        files.retain(|(dir, name), _| {
            dir.starts_with("snippets/") || (dir == "tenant/setup" && name == "snippets")
        });
        snap.change().manifest.tenant = Some(vec![TenantEntry {
            api: scope::SETUP.name.to_string(),
            collections: vec!["snippets".to_string()],
            unavailable: Vec::new(),
        }]);
        snap
    }

    fn body(a: &Snapshot, b: &Snapshot, only: &[&str], snippets: &[&str]) -> Vec<String> {
        let strings = |v: &[&str]| -> Vec<String> { v.iter().map(|s| s.to_string()).collect() };
        let report = compare_with(a, b, &strings(only), &strings(snippets), None).unwrap();
        let text = render(&report);
        text.lines().skip(2).map(str::to_string).collect()
    }

    /// A snapshot of one snippet says nothing about the folders, the
    /// other snippets, the labels, or the other definitions of the
    /// tenant it came from, so none of them is a difference.
    #[test]
    fn a_snapshot_of_one_snippet_is_compared_in_that_snippet_alone() {
        let part = limited(
            "part",
            &["mine"],
            vec![("mine", vec![tag("x", "mine", "Red")])],
            &["mine"],
        );
        let whole = full(
            "whole",
            vec![
                ("mine", vec![tag("x", "mine", "Blue")]),
                ("other", vec![tag("y", "other", "Red")]),
            ],
            &["mine", "other"],
        );
        let lines = body(&part, &whole, &[], &[]);
        assert_eq!(lines[0], "M snippet mine/tags/x", "{lines:#?}");
        let marked: Vec<&String> = lines
            .iter()
            .filter(|l| {
                ["A ", "D ", "M ", "O ", "? ", "folder "]
                    .iter()
                    .any(|p| l.starts_with(p))
            })
            .collect();
        assert_eq!(marked.len(), 1, "{lines:#?}");
        let lines = body(&whole, &part, &[], &[]);
        assert_eq!(lines[0], "M snippet mine/tags/x", "{lines:#?}");
        // Equal in the snippet: nothing to report.
        let same = full(
            "same",
            vec![
                ("mine", vec![tag("x", "mine", "Red")]),
                ("other", vec![tag("y", "other", "Red")]),
            ],
            &["mine", "other"],
        );
        assert_eq!(body(&part, &same, &[], &[]), ["no differences"]);
    }

    /// A side that looked for the snippet and holds its definitions
    /// without it has no such snippet, which is a real difference.
    #[test]
    fn a_snippet_the_other_tenant_lacks_is_compared_with_nothing() {
        let part = limited(
            "part",
            &["mine"],
            vec![("mine", vec![tag("x", "mine", "Red")])],
            &["mine"],
        );
        let without = limited("tenant:b", &["mine"], Vec::new(), &[]);
        let lines = body(&without, &part, &[], &[]);
        assert_eq!(
            &lines[..2],
            ["A snippet mine/tags/x", "A tenant setup/snippets/mine"],
            "{lines:#?}"
        );
    }

    /// An export of a folder and a named snippet defines only that
    /// snippet. The other definitions of a whole export are not
    /// compared with it, and no other snippet is read as deleted.
    #[test]
    fn a_side_limited_to_other_snippets_says_nothing_about_this_one() {
        let mut part = limited(
            "part",
            &["mine"],
            vec![("mine", vec![tag("x", "mine", "Red")])],
            &["mine"],
        );
        part.change()
            .manifest
            .folders
            .push(FolderEntry::plain("Shared"));
        part.change().manifest.filter = vec!["Shared".to_string()];
        let Source::Memory(files) = &mut part.change().source else {
            panic!("memory builds a snapshot in memory")
        };
        let folder_tag = json!({"name": "whole", "folder": "Shared"});
        files.insert(("Shared".to_string(), "tags".to_string()), vec![folder_tag]);
        assert!(!part.snippets_alone());
        let whole = full(
            "whole",
            vec![
                ("mine", vec![tag("x", "mine", "Red")]),
                ("other", vec![tag("y", "other", "Red")]),
            ],
            &["mine", "other"],
        );
        let lines = body(&part, &whole, &[], &[]);
        assert!(
            lines
                .iter()
                .all(|l| !l.starts_with("A ") && !l.starts_with("D ")),
            "{lines:#?}"
        );
        let other = "? snippet other: not exported to part (that export was limited with \
                         --snippet to other snippets), not compared";
        assert!(lines.iter().any(|l| l == other), "{lines:#?}");
    }

    #[test]
    fn a_named_snippet_limits_a_comparison_of_two_whole_sides() {
        let side = |shown: &str, color: &str| {
            full(
                shown,
                vec![
                    ("mine", vec![tag("x", "mine", color)]),
                    ("other", vec![tag("y", "other", color)]),
                ],
                &["mine", "other"],
            )
        };
        let (a, b) = (side("a", "Red"), side("b", "Blue"));
        let lines = body(&a, &b, &[], &["mine"]);
        assert_eq!(lines[0], "M snippet mine/tags/x", "{lines:#?}");
        assert!(
            !lines
                .iter()
                .any(|l| l.contains("other") || l.contains("Shared") || l.contains("labels")),
            "{lines:#?}"
        );
        // With a folder, that folder is compared too.
        let lines = body(&a, &b, &["Shared"], &["mine"]);
        assert!(lines.contains(&"D Shared/tags/a".to_string()), "{lines:#?}");
        assert!(
            lines.contains(&"M snippet mine/tags/x".to_string()),
            "{lines:#?}"
        );
        assert!(!lines.iter().any(|l| l.contains("other")), "{lines:#?}");
    }

    /// Nothing compared is never `no differences`.
    #[test]
    fn a_named_snippet_neither_side_holds_gets_a_line() {
        let side = |shown: &str| full(shown, vec![("mine", Vec::new())], &["mine"]);
        let (a, b) = (side("a"), side("b"));
        let strings = vec!["nope\u{1b}".to_string()];
        let report = compare_with(&a, &b, &[], &strings, None).unwrap();
        assert!(!report.clean());
        let text = render(&report);
        assert!(
            text.contains("? snippet nope\\u{1b}: neither side holds this snippet, not compared\n"),
            "{text}"
        );
        assert!(
            text.contains("no differences in what was compared"),
            "{text}"
        );
        // Also when neither side has any snippet data.
        let (a, b) = (memory("a", Vec::new()), memory("b", Vec::new()));
        let report = compare_with(&a, &b, &[], &["nope".to_string()], None).unwrap();
        assert_eq!(report.not_compared(), 1, "{:?}", report.items);
    }

    fn marked(lines: &[String]) -> Vec<&str> {
        let starts = ["A ", "D ", "M ", "O ", "? ", "folder "];
        lines
            .iter()
            .filter(|l| starts.iter().any(|p| l.starts_with(p)))
            .map(String::as_str)
            .collect()
    }

    fn not_selected(snippet: &str, side: &str) -> String {
        format!(
            "? snippet {snippet}: not exported to {side} (that export was limited with \
                 --snippet to other snippets), not compared"
        )
    }

    /// Two exports of different snippets say nothing about each other's
    /// snippet: no object and no definition is an add or a delete, and
    /// each snippet gets a line that names the side that lacks it.
    #[test]
    fn mut30_two_exports_of_different_snippets_share_nothing_to_compare() {
        let a = limited(
            "a",
            &["mine"],
            vec![("mine", vec![tag("x", "mine", "Red")])],
            &["mine"],
        );
        let b = limited(
            "b",
            &["other"],
            vec![("other", vec![tag("y", "other", "Red")])],
            &["other"],
        );
        let lines = body(&a, &b, &[], &[]);
        assert_eq!(
            marked(&lines),
            [not_selected("mine", "b"), not_selected("other", "a")],
            "{lines:#?}"
        );
        let lines = body(&b, &a, &[], &[]);
        assert_eq!(
            marked(&lines),
            [not_selected("mine", "b"), not_selected("other", "a")],
            "{lines:#?}"
        );
    }

    /// A folder that is named next to a snapshot of snippets alone is
    /// not in that snapshot. Its objects on the other side are no adds
    /// or deletes, and the line says why.
    #[test]
    fn mut30_a_named_folder_that_a_snapshot_of_snippets_lacks_is_not_compared() {
        let part = limited(
            "part",
            &["mine"],
            vec![("mine", vec![tag("x", "mine", "Red")])],
            &["mine"],
        );
        let whole = full(
            "whole",
            vec![("mine", vec![tag("x", "mine", "Red")])],
            &["mine"],
        );
        let why = "? Shared: not exported to part (that export was limited with --snippet and \
                       holds no folder), not compared";
        for lines in [
            body(&part, &whole, &["Shared"], &[]),
            body(&whole, &part, &["Shared"], &[]),
        ] {
            assert_eq!(marked(&lines), [why], "{lines:#?}");
        }
    }

    /// A selection of snippets compares the definitions of those
    /// snippets and of no other, and only in a comparison that is not
    /// limited to some collections.
    #[test]
    fn mut30_only_the_definitions_of_the_selected_snippets_are_compared() {
        let held = || {
            vec![
                ("mine", vec![tag("x", "mine", "Red")]),
                ("other", vec![tag("y", "other", "Red")]),
            ]
        };
        let a = full("a", held(), &["mine", "other"]);
        // The second side defines neither snippet as the first does.
        let mut b = full("b", held(), &["mine"]);
        let Source::Memory(files) = &mut b.change().source else {
            panic!("memory builds a snapshot in memory")
        };
        let changed = json!({"name": "mine", "description": "changed", "enable_prefix": false});
        files.insert(
            ("tenant/setup".to_string(), "snippets".to_string()),
            vec![changed],
        );
        let lines = body(&a, &b, &[], &["mine"]);
        assert_eq!(
            marked(&lines),
            ["M tenant setup/snippets/mine"],
            "{lines:#?}"
        );
        // With `--collection tags` the definitions are left out, as
        // every other tenant-level object is.
        let tags = client::select_collections(&["tags".to_string()]).unwrap();
        let report = compare_with(&a, &b, &[], &["mine".to_string()], Some(&tags)).unwrap();
        assert!(report.items.is_empty(), "{}", render(&report));
    }

    /// A side from before tenant-level config was exported has no
    /// definitions. That is said once when the other side defines a
    /// selected snippet, and not at all when it defines none of them.
    #[test]
    fn mut30_a_side_without_definitions_is_named_when_the_other_defines_the_snippet() {
        let held = || vec![("mine", vec![tag("x", "mine", "Red")])];
        let new = full("new", held(), &["mine"]);
        let mut old = full("old", held(), &["mine"]);
        old.change().manifest.tenant = None;
        let line = "? tenant setup: not exported to old (written before tenant-level config \
                        was exported, or limited with --folder), not compared";
        for lines in [
            body(&new, &old, &[], &["mine"]),
            body(&old, &new, &[], &["mine"]),
        ] {
            assert_eq!(marked(&lines), [line], "{lines:#?}");
        }
        // The side with definitions does not define `nope`.
        let lines = body(&new, &old, &[], &["nope"]);
        assert_eq!(
            marked(&lines),
            ["? snippet nope: neither side holds this snippet, not compared"],
            "{lines:#?}"
        );
    }

    /// A tenant side that was read for a folder and a snippet, and was
    /// refused the folder, holds no folder either. It is no snapshot of
    /// snippets alone: the folder of the other side still gets its line.
    #[test]
    fn mut30_a_side_whose_folder_was_refused_is_no_snapshot_of_snippets_alone() {
        let held = || vec![("mine", vec![tag("x", "mine", "Red")])];
        let mut refused = limited("tenant:x", &["mine"], held(), &["mine"]);
        refused.change().manifest.skipped_folders = vec!["Shared".to_string()];
        assert!(!refused.snippets_alone());
        let mut part = limited("part", &["mine"], held(), &["mine"]);
        part.change()
            .manifest
            .folders
            .push(FolderEntry::plain("Shared"));
        part.change().manifest.filter = vec!["Shared".to_string()];
        let Source::Memory(files) = &mut part.change().source else {
            panic!("memory builds a snapshot in memory")
        };
        let folder_tag = json!({"name": "t", "folder": "Shared"});
        files.insert(("Shared".to_string(), "tags".to_string()), vec![folder_tag]);
        let lines = body(&refused, &part, &[], &[]);
        let found = marked(&lines);
        assert_eq!(found.len(), 1, "{lines:#?}");
        assert!(found[0].starts_with("? Shared: "), "{lines:#?}");
    }

    /// The names given with `--snippet` are the whole selection, also
    /// next to a snapshot of other snippets: the snippet that snapshot
    /// holds is not compared along with them.
    #[test]
    fn mut30_named_snippets_replace_the_ones_a_snapshot_is_limited_to() {
        let part = limited(
            "part",
            &["mine"],
            vec![("mine", vec![tag("x", "mine", "Red")])],
            &["mine"],
        );
        let whole = full(
            "whole",
            vec![
                ("mine", vec![tag("x", "mine", "Blue")]),
                ("other", vec![tag("y", "other", "Red")]),
            ],
            &["mine", "other"],
        );
        let lines = body(&part, &whole, &[], &["other"]);
        assert_eq!(
            marked(&lines),
            [not_selected("other", "part")],
            "{lines:#?}"
        );
    }

    /// A collection that exists only in some folders gets its line
    /// about the compared folders only when nothing of the selection
    /// can be compared in a snippet.
    #[test]
    fn mut30_a_bound_collection_next_to_a_snippet_selection() {
        let side = |shown: &str| {
            let mut s = full(
                shown,
                vec![("mine", vec![tag("x", "mine", "Red")])],
                &["mine"],
            );
            s.change()
                .manifest
                .collections
                .push("remote-networks".to_string());
            s
        };
        let (a, b) = (side("a"), side("b"));
        let pick = |names: &[&str]| {
            let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
            client::select_collections(&names).unwrap()
        };
        let run = |collections: &[&str]| {
            let report =
                compare_with(&a, &b, &[], &["mine".to_string()], Some(&pick(collections))).unwrap();
            let text = render(&report);
            text.lines().skip(2).map(str::to_string).collect::<Vec<_>>()
        };
        let lines = run(&["tags", "remote-networks"]);
        assert_eq!(marked(&lines), Vec::<&str>::new(), "{lines:#?}");
        let lines = run(&["remote-networks"]);
        let line = format!("? remote-networks: {}", not_served("remote-networks"));
        assert_eq!(marked(&lines), [line], "{lines:#?}");
    }

    #[test]
    fn a_selection_of_collections_no_snippet_holds_is_a_usage_error() {
        let mut connect = |_: &str| -> Result<(ScmClient, String)> {
            panic!("no connection is made");
        };
        let mut out = Vec::new();
        let err = run_in(
            "tenant:a",
            "tenant:b",
            &[],
            &["remote-networks".to_string()],
            &["mine".to_string()],
            &mut connect,
            &mut out,
        )
        .unwrap_err();
        assert!(err.to_string().contains(NO_SNIPPET_COLLECTION), "{err}");
    }

    /// What `export --folder Shared --snippet mine` writes.
    fn folder_and_snippet(shown: &str) -> Snapshot {
        let mut part = limited(
            shown,
            &["mine"],
            vec![("mine", vec![tag("x", "mine", "Red")])],
            &["mine"],
        );
        part.change()
            .manifest
            .folders
            .push(FolderEntry::plain("Shared"));
        part.change().manifest.filter = vec!["Shared".to_string()];
        let Source::Memory(files) = &mut part.change().source else {
            panic!("memory builds a snapshot in memory")
        };
        let folder_tag = json!({"name": "wanted", "folder": "Shared"});
        files.insert(("Shared".to_string(), "tags".to_string()), vec![folder_tag]);
        part
    }

    /// What `export::pull` gives for the tenant side of that snapshot
    /// when the tenant lists no folder `Shared` (pinned by
    /// `rev30_ok_a_tenant_side_without_the_named_folder_holds_snippets_and_no_folder`
    /// in `export.rs`): the snippet, its definition, no folder, and no
    /// `filter`.
    fn tenant_without_the_folder() -> Snapshot {
        limited(
            "tenant:b",
            &["mine"],
            vec![("mine", vec![tag("x", "mine", "Red")])],
            &["mine"],
        )
    }

    /// Review of item 30. A snapshot of a folder and a snippet against
    /// a tenant that has the snippet and lacks the folder. A snapshot
    /// limited with `--folder` alone gets `folder Shared is only in
    /// ...` and its objects as differences. Here the tenant side counts
    /// as an export of snippets alone, the folders drop out of the
    /// comparison, and `diff` says `no differences` with exit status 0.
    #[test]
    fn rev30_a_folder_the_tenant_lacks_is_not_dropped_from_a_folder_and_snippet_snapshot() {
        let part = folder_and_snippet("part");
        let tenant = tenant_without_the_folder();
        assert!(tenant.snippets_alone() && !part.snippets_alone());
        let lines = body(&tenant, &part, &[], &[]);
        assert!(
            lines.iter().any(|l| l.contains("Shared")),
            "the folder `Shared`, which the snapshot holds and the tenant lacks, got no \
                 line: {lines:#?}"
        );
    }

    /// Review of item 30. The same two sides through the import
    /// planner: the plan must say something about the folder the
    /// snapshot holds, as it does for a snapshot limited with
    /// `--folder` alone (a `?` note for a folder only the snapshot
    /// has). It ends with no operation and no note, which `render`
    /// prints as `nothing to do: the tenant matches the snapshot`.
    #[test]
    fn rev30_an_import_of_a_folder_and_snippet_snapshot_notes_the_folder_the_tenant_lacks() {
        let part = folder_and_snippet("part");
        let tenant = tenant_without_the_folder();
        let ids = crate::snapshot::IdMap::default();
        let tree = crate::folders::Tree::from_pairs(&[("All", "")]);
        let plan = crate::import::plan_for(&tenant, &part, &ids, &tree, None, &[]).unwrap();
        let text = crate::import::render(&plan);
        assert!(
            text.contains("Shared"),
            "nothing in the plan mentions the folder `Shared`:\n{text}"
        );
    }

    /// Review of item 30. The same sides with `--folder Shared --snippet
    /// mine` given: the folder is compared, and the line about it must
    /// say that the tenant has no such folder. It says that the folder
    /// was `not exported` to the tenant side because `that export was
    /// limited with --snippet and holds no folder`, which is wrong: the
    /// tenant was asked for the folder and does not list it.
    #[test]
    fn rev30_a_named_folder_the_tenant_lacks_is_a_difference_and_no_question_mark() {
        let part = folder_and_snippet("part");
        // Changed from the reviewer's test: a tenant side that was read
        // for `--folder Shared` says so since the fix, which is the one
        // thing that tells it from an export of snippets alone.
        let tenant = tenant_without_the_folder().asked_for_folders(true);
        let lines = body(&tenant, &part, &["Shared"], &["mine"]);
        assert!(
            !lines
                .iter()
                .any(|l| l.starts_with("? Shared") && l.contains("limited with --snippet")),
            "{lines:#?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("Shared") && !l.starts_with('?')),
            "{lines:#?}"
        );
    }

    /// A tenant side that was read for the folders of the snapshot
    /// and lists none of them is no side of snippets alone: without
    /// a flag the folder is only in the snapshot, and its objects are
    /// differences.
    #[test]
    fn a_tenant_side_that_was_asked_for_folders_is_never_snippets_alone() {
        let part = folder_and_snippet("part");
        let tenant = tenant_without_the_folder().asked_for_folders(true);
        assert!(!tenant.snippets_alone());
        let lines = body(&tenant, &part, &[], &[]);
        assert!(
            lines.iter().any(|l| l == "folder Shared is only in part"),
            "{lines:#?}"
        );
        assert!(
            lines.iter().any(|l| l.starts_with("A Shared/tags/wanted")),
            "{lines:#?}"
        );
        assert!(
            !lines.iter().any(|l| l.starts_with("? Shared")),
            "{lines:#?}"
        );
    }

    /// Two directories: a snapshot of a folder and a snippet against an
    /// export of the snippet alone. The folder is not compared, and a
    /// `?` line says that the export of snippets holds no folder.
    #[test]
    fn a_folder_of_a_limited_snapshot_gets_a_line_against_an_export_of_snippets() {
        let part = folder_and_snippet("part");
        let alone = tenant_without_the_folder();
        let lines = body(&alone, &part, &[], &[]);
        let about: Vec<&String> = lines.iter().filter(|l| l.contains("Shared")).collect();
        assert_eq!(about.len(), 1, "{lines:#?}");
        assert!(
            about[0].starts_with("? Shared") && about[0].contains("--snippet"),
            "{lines:#?}"
        );
    }

    /// The control for the two tests above: without the snippet
    /// selection on either side, the folder is reported.
    #[test]
    fn rev30_ok_a_folder_the_tenant_lacks_is_reported_without_a_snippet_selection() {
        let mut part = folder_and_snippet("part");
        part.change().manifest.snippet_filter.clear();
        let mut tenant = tenant_without_the_folder();
        tenant.change().manifest.snippet_filter.clear();
        let lines = body(&tenant, &part, &[], &[]);
        assert!(lines.iter().any(|l| l.contains("Shared")), "{lines:#?}");
    }
}

mod item_20 {
    use super::*;
    use crate::snapshot::{SnippetEntry, Snippets, TenantEntry};

    /// The files of one snippet, by collection.
    type Held = Vec<(&'static str, Vec<Value>)>;

    /// A side with one folder, `Shared`, the snippets `held` with the
    /// given files, and, when `defined` is given, the setup data with
    /// those snippet definitions and the given folder definitions.
    fn side(
        shown: &str,
        held: Vec<(&str, Held)>,
        collections: &[&'static str],
        defined: Option<Vec<Value>>,
        folders: Vec<Value>,
    ) -> Snapshot {
        let mut snap = memory(shown, Vec::new());
        let inputs = snap.change();
        inputs.manifest.collections = EXPORT_PATHS.iter().map(|c| c.name.to_string()).collect();
        let Source::Memory(files) = &mut inputs.source else {
            panic!("memory builds a snapshot in memory")
        };
        for c in EXPORT_PATHS.iter().filter(|c| c.name != "tags") {
            files.insert(("Shared".to_string(), c.name.to_string()), Vec::new());
        }
        let mut data = Snippets {
            collections: collections.iter().map(|c| c.to_string()).collect(),
            ..Snippets::default()
        };
        for (name, given) in held {
            data.exported.push(SnippetEntry {
                name: name.to_string(),
                dir: name.to_string(),
            });
            for c in collections {
                let found = given.iter().find(|(n, _)| n == c);
                let items = found.map(|(_, items)| items.clone()).unwrap_or_default();
                files.insert((snapshot::snippet_dir(name), c.to_string()), items);
            }
        }
        inputs.manifest.snippets = Some(data);
        if let Some(defined) = defined {
            let api = &scope::SETUP;
            let dir = snapshot::tenant_dir(api.name);
            files.insert((dir.clone(), "labels".to_string()), Vec::new());
            files.insert((dir.clone(), "snippets".to_string()), defined);
            files.insert((dir, "folders".to_string()), folders);
            inputs.manifest.tenant = Some(vec![TenantEntry {
                api: api.name.to_string(),
                collections: api.collections.iter().map(|c| c.name.to_string()).collect(),
                unavailable: Vec::new(),
            }]);
        }
        snap
    }

    fn tag(name: &str, color: &str) -> Value {
        json!({"name": name, "snippet": "mine", "color": color})
    }

    const HELD: &[&str] = &["tags", "security-rules"];

    #[test]
    fn the_objects_of_a_snippet_are_compared_by_name_and_without_order() {
        let a = side(
            "a",
            vec![(
                "mine",
                vec![("tags", vec![tag("x", "Red"), tag("gone", "Red")])],
            )],
            HELD,
            None,
            Vec::new(),
        );
        let b = side(
            "b",
            vec![(
                "mine",
                vec![("tags", vec![tag("new", "Red"), tag("x", "Blue")])],
            )],
            HELD,
            None,
            Vec::new(),
        );
        let text = rendered(&a, &b, &[]);
        assert!(
            text.starts_with("A snippet mine/tags/new\nM snippet mine/tags/x\n"),
            "{text}"
        );
        assert!(text.ends_with("D snippet mine/tags/gone\n"), "{text}");
        assert!(
            !text.contains("order changed") && !text.contains("position"),
            "{text}"
        );
        assert!(text.contains("  -color: Red\n  +color: Blue\n"), "{text}");
    }

    /// A snippet the other tenant does not have is a difference, and one
    /// the other side did not read is not compared.
    #[test]
    fn a_snippet_the_other_tenant_lacks_is_added_and_one_it_did_not_read_is_not_compared() {
        let mine = || vec![("mine", vec![("tags", vec![tag("x", "Red")])])];
        let definition = json!({"name": "mine"});
        let with = side(
            "with",
            mine(),
            HELD,
            Some(vec![definition.clone()]),
            Vec::new(),
        );
        let without = side("without", Vec::new(), HELD, Some(Vec::new()), Vec::new());
        assert_eq!(
            rendered(&without, &with, &[]),
            "A snippet mine/tags/x\nA tenant setup/snippets/mine\n"
        );
        assert_eq!(
            rendered(&with, &without, &[]),
            "D snippet mine/tags/x\nD tenant setup/snippets/mine\n"
        );

        // The tenant has the snippet, and the export did not read it.
        let unread = side(
            "unread",
            Vec::new(),
            HELD,
            Some(vec![definition]),
            Vec::new(),
        );
        let text = rendered(&unread, &with, &[]);
        assert!(
            text.starts_with("? snippet mine: not exported to unread (the snippet is"),
            "{text}"
        );
        assert!(text.ends_with("no differences in what was compared; 1 marked `?` not compared\n"));

        // A side without the definitions says nothing about its tenant.
        let older = side("older", Vec::new(), HELD, None, Vec::new());
        let text = rendered(&older, &with, &[]);
        assert!(
            text.starts_with("? snippet mine: not exported to older"),
            "{text}"
        );
        assert!(!text.contains("\nA "), "{text}");
    }

    /// A snapshot from before item 20 holds the ten rule files of each
    /// snippet. The many collections it lacks get one line together.
    #[test]
    fn the_collections_an_older_snapshots_snippets_lack_get_one_line() {
        let all: Vec<&'static str> =
            client::snippet_collections(&client::default_collections().collect::<Vec<_>>())
                .iter()
                .map(|c| c.name)
                .collect();
        let rules: Vec<&'static str> = all
            .iter()
            .copied()
            .filter(|c| client::collection_named(c).unwrap().1.is_ordered())
            .collect();
        let new = side(
            "new",
            vec![("mine", vec![("tags", vec![tag("x", "Red")])])],
            &all,
            None,
            Vec::new(),
        );
        let old = side("old", vec![("mine", Vec::new())], &rules, None, Vec::new());
        let lacking = all.len() - rules.len();
        assert_eq!(
            rendered(&old, &new, &[]),
            format!(
                "? snippets: {lacking} of the {} collections of a snippet are not exported \
                     to old (it holds only the rules of its snippets, or was limited with \
                     --collection), not compared\n\
                     no differences in what was compared; 1 marked `?` not compared\n",
                all.len()
            )
        );

        // Four lacking collections are still more than get a line each.
        let five = side(
            "five",
            vec![("mine", Vec::new())],
            &["addresses", "services", "tags", "regions", "security-rules"],
            None,
            Vec::new(),
        );
        let one = side(
            "one",
            vec![("mine", Vec::new())],
            &["security-rules"],
            None,
            Vec::new(),
        );
        assert_eq!(
            rendered(&one, &five, &[]),
            "? snippets: 4 of the 5 collections of a snippet are not exported to one (it \
                 holds only the rules of its snippets, or was limited with --collection), not \
                 compared\n\
                 no differences in what was compared; 1 marked `?` not compared\n"
        );

        // One lacking collection gets a line of its own.
        let two = side(
            "two",
            vec![("mine", Vec::new())],
            &["tags", "security-rules"],
            None,
            Vec::new(),
        );
        let one = side(
            "one",
            vec![("mine", Vec::new())],
            &["security-rules"],
            None,
            Vec::new(),
        );
        assert_eq!(
            rendered(&one, &two, &[]),
            "? snippets/tags: not exported to one (its snippets hold no file of this \
                 collection), not compared\n\
                 no differences in what was compared; 1 marked `?` not compared\n"
        );
    }

    #[test]
    fn the_definitions_of_folders_snippets_and_labels_are_compared() {
        let folder = |name: &str, description: &str, snippets: &[&str]| {
            let snippets: Vec<Value> = snippets.iter().map(|s| Value::from(*s)).collect();
            json!({"name": name, "parent": "", "type": "container",
                       "description": description, "snippets": snippets})
        };
        let a = side(
            "a",
            Vec::new(),
            HELD,
            Some(vec![json!({"name": "mine", "description": "one"})]),
            vec![folder("Shared", "", &[]), folder("Gone", "", &[])],
        );
        let b = side(
            "b",
            Vec::new(),
            HELD,
            Some(vec![json!({"name": "mine", "description": "two"})]),
            vec![folder("Shared", "branch offices", &["mine"])],
        );
        let text = rendered(&a, &b, &[]);
        for line in [
            "M tenant setup/snippets/mine\n",
            "M tenant setup/folders/Shared\n",
            "D tenant setup/folders/Gone\n",
            "  +description: branch offices\n",
            "  +  - mine\n",
        ] {
            assert!(text.contains(line), "{line}: {text}");
        }
        // A folder selection leaves the definitions out.
        assert_eq!(rendered(&a, &b, &["Shared"]), "no differences\n");
    }

    #[test]
    fn a_renamed_folder_is_renamed_in_the_definitions_with_its_children() {
        let folder =
            |name: &str, parent: &str| json!({"name": name, "parent": parent, "type": "container"});
        let snap = side(
            "snap",
            Vec::new(),
            HELD,
            Some(Vec::new()),
            vec![folder("Shared", "All"), folder("Child", "Shared")],
        );
        let renamed = snap
            .renamed(&[("Shared".to_string(), "Lab".to_string())])
            .unwrap();
        assert!(renamed.was_renamed("Lab") && !renamed.was_renamed("Shared"));
        let folders = scope::SETUP.collection(scope::SETUP_FOLDERS).unwrap();
        let defined = renamed
            .tenant_listing(&scope::SETUP, folders)
            .unwrap()
            .unwrap();
        assert_eq!(defined, [folder("Lab", "All"), folder("Child", "Lab")]);

        // A target the tenant lists under another name gets that name.
        let listed = renamed
            .with_listed_definitions(&[("Lab".to_string(), "Lab as listed".to_string())])
            .unwrap();
        let defined = listed
            .tenant_listing(&scope::SETUP, folders)
            .unwrap()
            .unwrap();
        assert_eq!(
            defined,
            [
                folder("Lab as listed", "All"),
                folder("Child", "Lab as listed")
            ]
        );
    }

    #[test]
    fn three_lacking_collections_get_a_line_each_and_none_without_a_snippet() {
        let few = side(
            "few",
            vec![("mine", Vec::new())],
            &["security-rules"],
            None,
            Vec::new(),
        );
        let more = side(
            "more",
            vec![("mine", Vec::new())],
            &["addresses", "services", "tags", "security-rules"],
            None,
            Vec::new(),
        );
        let text = rendered(&few, &more, &[]);
        assert_eq!(
            text.lines()
                .filter(|l| l.starts_with("? snippets/"))
                .count(),
            3,
            "{text}"
        );
        assert!(!text.contains("? snippets:"), "{text}");

        // No snippet is in scope, so there is nothing to say.
        let all: Vec<&'static str> =
            client::snippet_collections(&client::default_collections().collect::<Vec<_>>())
                .iter()
                .map(|c| c.name)
                .collect();
        let few = side("few", Vec::new(), &["security-rules"], None, Vec::new());
        let more = side("more", Vec::new(), &all, None, Vec::new());
        assert_eq!(rendered(&few, &more, &[]), "no differences\n");
    }

    #[test]
    fn a_rename_leaves_a_snippet_that_has_the_folders_name_alone() {
        let snippet = json!({"name": "Shared", "description": "a snippet"});
        let snap = side(
            "snap",
            Vec::new(),
            HELD,
            Some(vec![snippet.clone()]),
            vec![json!({"name": "Shared", "parent": "All", "type": "container"})],
        );
        let renamed = snap
            .renamed(&[("Shared".to_string(), "Lab".to_string())])
            .unwrap();
        let snippets = scope::SETUP.collection(scope::SETUP_SNIPPETS).unwrap();
        let defined = renamed
            .tenant_listing(&scope::SETUP, snippets)
            .unwrap()
            .unwrap();
        assert_eq!(defined, [snippet]);
    }

    /// Against a snapshot whose snippets hold only security rules, the
    /// tenant's snippets are asked for security rules and nothing else.
    #[test]
    fn a_tenant_side_reads_its_snippets_for_what_an_older_snapshot_holds() {
        let rules = || vec![json!({"id": "1", "name": "b", "snippet": "s", "action": "allow"})];
        let base = scratch("snippet-older");
        let snap = base.join("snap");
        export::export(&mut tenant_with_a_snippet(rules()), "tsg-lab", &snap, &[]).unwrap();
        let mut manifest = snapshot::read_manifest(&snap).unwrap();
        manifest.snippets.as_mut().unwrap().collections = Vec::new();
        snapshot::write_manifest(&snap, &manifest).unwrap();

        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let page = |items: Vec<Value>| {
            let total = items.len();
            json!({"data": items, "total": total}).to_string()
        };
        t.respond(
            200,
            &page(vec![
                json!({"name": "Shared", "parent": "", "type": "container", "snippets": ["s"]}),
            ]),
        );
        for c in EXPORT_PATHS {
            let items = match c.name {
                "security-rules" => vec![json!({"id": "m", "name": "s", "folder": "Shared"})],
                _ => Vec::new(),
            };
            t.respond(200, &page(items));
        }
        t.respond(200, &page(rules()));
        let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        let (result, out) = run_with(
            snap.to_str().unwrap(),
            "tenant:lab",
            &[],
            vec![("lab", client)],
        );
        assert!(result.unwrap(), "{out}");
        assert!(t.snippet_requests().is_empty());
        let asked = t
            .requests()
            .iter()
            .filter(|r| r.url.contains("snippet=s"))
            .count();
        assert_eq!(asked, 1);
    }

    /// A snapshot made with `--collection tags` before item 20 holds no
    /// snippet data at all, and it was not written before snippet rules
    /// were exported. The line says what is true for it.
    #[test]
    fn a_narrow_older_snapshot_without_snippet_data_is_not_called_older_than_snippet_rules() {
        let new = side(
            "new",
            vec![("mine", vec![("tags", vec![tag("x", "Red")])])],
            &["tags"],
            None,
            Vec::new(),
        );
        let mut old = side("old", Vec::new(), &["tags"], None, Vec::new());
        old.change().manifest.snippets = None;
        for s in [&new, &old] {
            assert!(s.manifest.may_hold("tags"));
        }
        let narrow = |mut s: Snapshot| {
            s.change().manifest.collections = vec!["tags".to_string()];
            s
        };
        let (new, old) = (narrow(new), narrow(old));
        let tags = client::collection_named("tags").unwrap().1;
        let report = compare_in(&old, &new, &[], Some(&[tags])).unwrap();
        assert_eq!(
            render(&report).lines().skip(2).collect::<Vec<_>>(),
            [
                "? snippets: not exported to old (it was limited with --collection to no \
                     rulebase, and when it was written an export read only the rules of a \
                     snippet), not compared",
                "no differences in what was compared; 1 marked `?` not compared",
            ]
        );
    }
}

/// The product APIs of item 26 in a comparison.
mod item_26 {
    use super::*;
    use crate::scope::fixtures;

    #[test]
    fn a_snapshot_of_the_product_apis_diffs_clean_and_a_tenant_change_shows() {
        let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
        let base = scratch("item26-diff");
        let snap = base.join("snap");
        let (mut exporter, t) = tenant.client(&["Shared"]);
        fixtures::queue_all(&t);
        export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();

        let (client, t) = tenant.client(&["Shared"]);
        fixtures::queue_all(&t);
        let side = snap.to_str().unwrap();
        let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
        assert!(result.unwrap(), "{out}");
        assert_eq!(lines(&out)[2], "no differences");

        let (client, t) = tenant.client(&["Shared"]);
        for (api, c, body) in fixtures::listings() {
            match (*api, *c) {
                ("iot", "sites") => t.respond_api(
                    api,
                    200,
                    &body.replace("\"An example site\"", "\"Another site\""),
                ),
                ("iam", "custom-roles") => t.respond_api(api, 200, r#"{"count": 0, "items": []}"#),
                _ => t.respond_api(api, 200, body),
            };
        }
        let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
        assert!(!result.unwrap(), "{out}");
        let shown = lines(&out);
        assert!(shown.contains(&"M tenant iot/sites/example-site"), "{out}");
        assert!(
            shown.contains(&"D tenant iam/custom-roles/example_viewer"),
            "{out}"
        );
        assert!(out.contains("-description: An example site\n"), "{out}");
    }

    /// An export that keeps secrets holds what the API lists at the
    /// secret paths of tenant-level objects. A change there is a line
    /// that shows neither value, and against a snapshot without them
    /// it is no difference.
    #[test]
    fn a_tenant_level_secret_is_kept_compared_and_never_printed() {
        let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
        let base = scratch("secrets53-tenant");
        let export_to = |dir: &Path, keep: bool| {
            let (exporter, t) = tenant.client(&["Shared"]);
            let mut exporter = exporter.with_stored_secrets(keep);
            fixtures::queue_all(&t);
            export::export(&mut exporter, "tsg-lab", dir, &[]).unwrap();
        };
        let (kept, plain) = (base.join("kept"), base.join("plain"));
        export_to(&kept, true);
        export_to(&plain, false);
        let file = |dir: &Path| {
            std::fs::read_to_string(dir.join("tenant/log-forwarding/syslog-profiles.yaml")).unwrap()
        };
        assert!(file(&kept).contains("profileToken: example-secret-value"));
        assert!(file(&plain).contains(snapshot::SECRET_PLACEHOLDER));
        assert!(!file(&plain).contains("example-secret-value"));
        let manifest = |dir: &Path| std::fs::read_to_string(dir.join("manifest.yaml")).unwrap();
        assert!(manifest(&kept).contains("secrets: all\n"));
        assert!(!manifest(&plain).contains("secrets:"));

        let against = |dir: &Path, token: &str| {
            let (client, t) = tenant.client(&["Shared"]);
            for (api, c, body) in fixtures::listings() {
                match (*api, *c) {
                    ("log-forwarding", "syslog-profiles") => {
                        t.respond_api(api, 200, &body.replace("example-secret-value", token))
                    }
                    _ => t.respond_api(api, 200, body),
                };
            }
            run_with(
                dir.to_str().unwrap(),
                "tenant:lab",
                &[],
                vec![("lab", client)],
            )
        };
        let (result, out) = against(&kept, "example-secret-value");
        assert!(result.unwrap(), "{out}");
        let (result, out) = against(&kept, "another-token-value");
        assert!(!result.unwrap(), "{out}");
        assert!(
            out.contains("M tenant log-forwarding/syslog-profiles/example-syslog\n"),
            "{out}"
        );
        assert!(
            !out.contains("example-secret-value") && !out.contains("another-token-value"),
            "{out}"
        );
        assert!(
            out.contains(&format!("-  profileToken: {}", snapshot::SECRET_SHOWN)),
            "{out}"
        );
        assert!(
            out.contains(&format!(
                "+  profileToken: {}",
                snapshot::SECRET_SHOWN_CHANGED
            )),
            "{out}"
        );
        // A snapshot without the secrets cannot see the change.
        let (result, out) = against(&plain, "another-token-value");
        assert!(result.unwrap(), "{out}");
    }

    fn rev53_export(dir: &Path, keep: bool) {
        let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
        let (exporter, t) = tenant.client(&["Shared"]);
        let mut exporter = exporter.with_stored_secrets(keep);
        fixtures::queue_all(&t);
        export::export(&mut exporter, "tsg-lab", dir, &[]).unwrap();
    }

    fn rev53_tokens(side: &Snapshot) -> String {
        let api = scope::api("log-forwarding").unwrap();
        let c = api.collection("syslog-profiles").unwrap();
        let items = side.tenant_listing(api, c).unwrap().unwrap();
        Value::Array(items).to_string()
    }

    /// Two snapshot directories compare their tenant-level secrets
    /// only when both hold them: against a snapshot without them, in
    /// either order, there is no difference, and a snapshot whose
    /// manifest says `kept` never has such a value read.
    #[test]
    fn rev53_mut_tenant_secrets_are_compared_only_when_both_snapshots_hold_them() {
        let base = scratch("rev53-mut-dirs");
        let (kept, plain, claims) = (base.join("kept"), base.join("plain"), base.join("claims"));
        rev53_export(&kept, true);
        rev53_export(&plain, false);
        // The files of a snapshot with every secret under a manifest
        // that says only `kept`.
        rev53_export(&claims, true);
        let manifest = std::fs::read_to_string(claims.join("manifest.yaml")).unwrap();
        assert!(manifest.contains("secrets: all\n"));
        std::fs::write(
            claims.join("manifest.yaml"),
            manifest.replace("secrets: all\n", "secrets: kept\n"),
        )
        .unwrap();
        let text = |p: &Path| p.to_str().unwrap().to_string();
        for (a, b) in [
            (&kept, &plain),
            (&plain, &kept),
            (&kept, &claims),
            (&claims, &kept),
        ] {
            let (result, out) = run_with(&text(a), &text(b), &[], Vec::new());
            assert!(result.unwrap(), "{out}");
            assert!(!out.contains("syslog-profiles"), "{out}");
        }
        // The control: two snapshots that hold them are compared.
        let syslog = kept.join("tenant/log-forwarding/syslog-profiles.yaml");
        let file = std::fs::read_to_string(&syslog).unwrap();
        let other = base.join("other");
        rev53_export(&other, true);
        std::fs::write(
            other.join("tenant/log-forwarding/syslog-profiles.yaml"),
            file.replace("example-secret-value", "another-token-value"),
        )
        .unwrap();
        let (result, out) = run_with(&text(&kept), &text(&other), &[], Vec::new());
        assert!(!result.unwrap(), "{out}");
        assert!(
            out.contains("M tenant log-forwarding/syslog-profiles/example-syslog\n"),
            "{out}"
        );
        assert!(
            !out.contains("-token-value") && !out.contains("example-secret"),
            "{out}"
        );
    }

    /// What a side hands out of its tenant-level secrets follows its
    /// manifest when it is opened or pulled, the side it is compared
    /// with after that, and stays so through a rename.
    #[test]
    fn rev53_mut_a_side_hands_out_tenant_secrets_by_its_manifest_and_its_partner() {
        let base = scratch("rev53-mut-sides");
        let (kept, claims) = (base.join("kept"), base.join("claims"));
        rev53_export(&kept, true);
        rev53_export(&claims, true);
        let manifest = std::fs::read_to_string(claims.join("manifest.yaml")).unwrap();
        std::fs::write(
            claims.join("manifest.yaml"),
            manifest.replace("secrets: all\n", "secrets: kept\n"),
        )
        .unwrap();
        let holds = |side: &Snapshot| rev53_tokens(side).contains("example-secret-value");
        let hides = |side: &Snapshot| {
            let text = rev53_tokens(side);
            text.contains(snapshot::SECRET_PLACEHOLDER) && !text.contains("example-secret")
        };
        let open = |dir: &Path| Snapshot::open(dir).unwrap();
        assert!(open(&kept).holds_tenant_secrets() && holds(&open(&kept)));
        assert!(!open(&claims).holds_tenant_secrets() && hides(&open(&claims)));
        assert!(holds(&open(&kept).tenant_secrets_as(true)));
        assert!(hides(&open(&kept).tenant_secrets_as(false)));
        assert!(hides(&open(&claims).tenant_secrets_as(true)));
        let renames = [("Shared".to_string(), "Elsewhere".to_string())];
        assert!(holds(&open(&kept).renamed(&renames).unwrap()));
        assert!(hides(
            &open(&kept)
                .tenant_secrets_as(false)
                .renamed(&renames)
                .unwrap()
        ));

        let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
        let pull = |keep: bool| {
            let (client, t) = tenant.client(&["Shared"]);
            let mut client = client.with_stored_secrets(keep);
            fixtures::queue_all(&t);
            let reading = export::Wanted::for_export(client::default_collections().collect());
            let pulled =
                export::pull(&mut client, "tsg-lab", &[], &reading, Purpose::Diff).unwrap();
            Snapshot::pulled("tenant:lab", pulled)
        };
        assert!(pull(true).holds_tenant_secrets() && holds(&pull(true)));
        assert!(!pull(false).holds_tenant_secrets() && hides(&pull(false)));
    }

    /// A `private_key` that is not exactly one PEM block (the output of
    /// `openssl pkcs12`, which starts with `Bag Attributes`, or a key
    /// followed by its chain) is masked nowhere, because the carried
    /// keys of a certificate are hidden by their form and not by their
    /// place. `diff` prints it, and the passphrase next to it, in the
    /// body of a changed certificate.
    #[test]
    fn rev54_sec_a_private_key_in_another_form_is_not_printed_by_diff() {
        const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
        let key = "Bag Attributes\n    localKeyID: 01\nKey Attributes: <No Attributes>\n\
                       -----BEGIN PRIVATE KEY-----\nBBBBKEYBBBB\n-----END PRIVATE KEY-----\n";
        let place = Place {
            folder: "Shared".to_string(),
            collection: "certificates",
            scope: Scope::Folder,
        };
        let cert = |pem: &str| {
            json!({"name": "c", "folder": "Shared", "public_key": pem,
                       "private_key": key, "passphrase": "Typed-Pass-Phrase-9"})
        };
        let key_of = Key {
            object: ObjectKey {
                name: Some("c".to_string()),
                folder: "Shared".to_string(),
                snippet: None,
            },
            content: None,
            marker: false,
        };
        let report = Report {
            a: ("a".to_string(), "tsg-a".to_string()),
            b: ("b".to_string(), "tsg-b".to_string()),
            items: vec![Item::Modified {
                place,
                key: key_of,
                before: cert(PEM),
                after: cert(&PEM.replace('A', "C")),
            }],
            warnings: Vec::new(),
        };
        let out = render_listing(&report, true);
        assert!(out.contains("M Shared/certificates/c"), "{out}");
        assert!(!out.contains("BBBBKEYBBBB"), "{out}");
        assert!(!out.contains("Typed-Pass-Phrase-9"), "{out}");
    }

    /// A tenant-level object without a name is printed under its line,
    /// and what is at its secret paths is not.
    #[test]
    fn rev53_mut_the_body_of_a_nameless_tenant_object_shows_no_secret() {
        let place = Place {
            folder: "log-forwarding".to_string(),
            collection: "syslog-profiles",
            scope: Scope::Tenant,
        };
        assert!(place.tenant_collection().is_some());
        let value = json!({"destination": {"port": 6514, "profileToken": "plain-token-value"}});
        let key = Key {
            object: ObjectKey {
                name: None,
                folder: String::new(),
                snippet: None,
            },
            content: Some((value.to_string(), 0)),
            marker: false,
        };
        let item = |added: bool| match added {
            true => Item::Added {
                place: place.clone(),
                key: key.clone(),
                value: value.clone(),
                position: None,
            },
            false => Item::Deleted {
                place: place.clone(),
                key: key.clone(),
                value: value.clone(),
                position: None,
            },
        };
        let report = Report {
            a: ("a".to_string(), "tsg-a".to_string()),
            b: ("b".to_string(), "tsg-b".to_string()),
            items: vec![item(true), item(false)],
            warnings: Vec::new(),
        };
        let out = render_listing(&report, true);
        assert!(out.contains("port: 6514"), "{out}");
        assert!(!out.contains("plain-token-value"), "{out}");
        assert!(
            out.contains(&format!("+  profileToken: {}", snapshot::SECRET_SHOWN))
                && out.contains(&format!("-  profileToken: {}", snapshot::SECRET_SHOWN)),
            "{out}"
        );
    }

    /// A snapshot from before item 26 holds none of the product APIs, so
    /// a tenant that has them gets one `?` line each and no add.
    #[test]
    fn an_older_snapshot_gets_one_line_per_product_api() {
        let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
        let base = scratch("item26-older");
        let snap = base.join("snap");
        let (mut exporter, _) = tenant.client(&["Shared"]);
        export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();
        let mut manifest = crate::snapshot::read_manifest(&snap).unwrap();
        if let Some(entries) = manifest.tenant.as_mut() {
            entries.retain(|e| e.api == "airs" || e.api == "setup");
        }
        crate::snapshot::write_manifest(&snap, &manifest).unwrap();

        let (client, t) = tenant.client(&["Shared"]);
        fixtures::queue_all(&t);
        let side = snap.to_str().unwrap();
        let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
        assert!(!result.unwrap(), "{out}");
        for api in ["dlp", "iot", "log-forwarding", "posture", "iam"] {
            assert!(
                out.contains(&format!("? tenant {api}: not exported to")),
                "{out}"
            );
        }
        assert!(!out.contains("\nA "), "{out}");
    }

    /// Locked copies of one posture check with other content are
    /// compared by their content: the same copies on both sides are no
    /// difference, and a changed copy is a delete and an add.
    #[test]
    fn locked_copies_of_one_key_are_compared_as_a_set() {
        let dup = include_str!("../../tests/fixtures/api/posture-checks-duplicates.json");
        let queue = |t: &FakeTransport, posture: &str| {
            for (api, c, body) in fixtures::listings() {
                match (*api, *c) {
                    ("posture", "checks") => t.respond_api(api, 200, posture),
                    _ => t.respond_api(api, 200, body),
                };
            }
        };
        let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
        let base = scratch("item26-posture-set");
        let snap = base.join("snap");
        let (mut exporter, t) = tenant.client(&["Shared"]);
        queue(&t, dup);
        export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();
        let side = snap.to_str().unwrap();

        let (client, t) = tenant.client(&["Shared"]);
        queue(&t, dup);
        let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
        assert!(result.unwrap(), "{out}");

        let (client, t) = tenant.client(&["Shared"]);
        queue(&t, &dup.replace("second copy", "third copy"));
        let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
        assert!(!result.unwrap(), "{out}");
        let shown = lines(&out);
        assert!(
            shown.contains(&"D tenant posture/checks/example-differ (cloud, address)"),
            "{out}"
        );
        assert!(
            shown.contains(&"A tenant posture/checks/example-differ (cloud, address)"),
            "{out}"
        );
        assert!(!out.contains("example-twice"), "{out}");
    }
}

/// The product APIs of item 27, which no tenant was seen to answer.
mod item_27 {
    use super::*;
    use crate::scope::fixtures;

    /// Item 77: between two tenants the id of an uploaded file says
    /// nothing, so a rule that has a file in the same place on both
    /// sides is no difference. A place only one side fills is one, and
    /// so is any other difference.
    #[test]
    fn item77_a_file_in_the_same_place_is_no_difference_between_two_tenants() {
        let c = crate::scope::api("browser")
            .unwrap()
            .collections
            .iter()
            .find(|c| c.name == "customization-policy")
            .unwrap();
        let rule = |logo: Option<&str>, description: &str| {
            let mut controls = crate::json::Map::new();
            if let Some(logo) = logo {
                controls.insert("companyLogoId".to_string(), Value::from(logo));
            }
            json!({
                "name": "branding", "type": "Rule", "description": description,
                "controls": {"branding": (Value::Object(controls))},
            })
        };
        let first = vec![rule(Some("id-of-a"), "x")];
        let same = same_but_files(c, &first, vec![rule(Some("id-of-b"), "x")]);
        assert_eq!(same, first);
        for other in [rule(None, "x"), rule(Some("id-of-b"), "y")] {
            let kept = same_but_files(c, &first, vec![other.clone()]);
            assert_eq!(kept, [other]);
        }
        // The planner's own form in the place of an id is never a twin.
        let path = json!({
            "name": "branding", "type": "Rule", "description": "x",
            "controls": {"branding": {"companyLogoId": {"path": "/p", "sha256": "00"}}},
        });
        assert_eq!(same_but_files(c, &first, vec![path.clone()]), [path]);
        // A collection without such files is left as it is.
        let tags = crate::scope::api("browser")
            .unwrap()
            .collections
            .iter()
            .find(|c| c.name == "tags")
            .unwrap();
        let b = vec![json!({"name": "branding", "x": 1})];
        assert_eq!(same_but_files(tags, &first, b.clone()), b);
    }

    #[test]
    fn a_snapshot_of_the_apis_of_item_27_diffs_clean_and_a_change_shows_by_name() {
        let region = || Some("americas".to_string());
        let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
        let base = scratch("item27-diff");
        let snap = base.join("snap");
        let (exporter, t) = tenant.client(&["Shared"]);
        fixtures::queue_all(&t);
        let mut exporter = exporter.with_region(region());
        export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();

        let (client, t) = tenant.client(&["Shared"]);
        fixtures::queue_all(&t);
        let side = snap.to_str().unwrap();
        let client = client.with_region(region());
        let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
        assert!(result.unwrap(), "{out}");
        assert_eq!(lines(&out)[2], "no differences");

        // The tenant's source now names the other profile, by its id.
        let (client, t) = tenant.client(&["Shared"]);
        for (api, c, body) in fixtures::listings() {
            match (*api, *c) {
                ("adns", "connection-sources") => t.respond_api(
                    api,
                    200,
                    &body.replace(
                        "00000000-0000-4000-8000-00000000000e",
                        "00000000-0000-4000-8000-00000000000f",
                    ),
                ),
                ("compliance", "definitions") => t.respond_api(api, 200, r#"{"data": []}"#),
                _ => t.respond_api(api, 200, body),
            };
        }
        let client = client.with_region(region());
        let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
        assert!(!result.unwrap(), "{out}");
        let shown = lines(&out);
        assert!(
            shown.contains(&"M tenant adns/connection-sources/example-source"),
            "{out}"
        );
        assert!(out.contains("-profile_id: example-profile\n"), "{out}");
        assert!(
            out.contains("+profile_id: example-default-profile\n"),
            "{out}"
        );
        assert!(
            shown.contains(&"D tenant compliance/definitions/example-framework"),
            "{out}"
        );
        assert!(!out.contains("00000000-0000-4000-8000"), "{out}");
    }

    /// A side that could not ask an API (no region) says nothing about
    /// it, so the other side's objects are no adds.
    #[test]
    fn an_api_one_side_could_not_ask_is_not_compared() {
        let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
        let base = scratch("item27-diff-region");
        let snap = base.join("snap");
        let (exporter, t) = tenant.client(&["Shared"]);
        fixtures::queue_all(&t);
        let mut exporter = exporter.with_region(Some("americas".to_string()));
        export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();

        let (client, t) = tenant.client(&["Shared"]);
        fixtures::queue_all(&t);
        let side = snap.to_str().unwrap();
        let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
        assert!(!result.unwrap(), "{out}");
        let about: Vec<&str> = lines(&out)
            .into_iter()
            .filter(|line| line.contains("compliance"))
            .collect();
        assert_eq!(about.len(), 1, "{out}");
        assert!(
            about[0].starts_with("? tenant compliance/definitions"),
            "{out}"
        );
        assert!(!out.contains("\nA ") && !out.contains("\nD "), "{out}");
    }
}

/// Item 28: the rules of the Prisma SD-WAN policy sets.
/// Roadmap item 32: what SCM ships with is not compared when a side
/// left it out, here at the tenant level and through the command.
mod predefined {
    use super::*;
    use crate::scope::fixtures;

    /// A tenant whose NAT zone is a default one, which locks it, with
    /// the description `zone`.
    fn tenant(zone: &'static str) -> ScmClient {
        let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
        let (client, t) = tenant.client(&["Shared"]);
        for (api, c, body) in fixtures::listings() {
            let body = match (*api, *c) {
                ("sdwan", "natzones") => {
                    let locked = body.replace(
                        "\"default_for_public_interfaces\": false",
                        "\"default_for_public_interfaces\": true",
                    );
                    assert_ne!(&locked, body);
                    let described = locked.replace("example-description", zone);
                    assert_ne!(described, locked);
                    described
                }
                _ => body.to_string(),
            };
            t.respond_api(api, 200, &body);
        }
        client.with_region(Some("americas".to_string()))
    }

    fn diff_as(
        a: &str,
        b: &str,
        with_predefined: bool,
        clients: Vec<(&'static str, ScmClient)>,
    ) -> (bool, Vec<String>) {
        let mut clients = clients;
        let mut connect = |name: &str| -> Result<(ScmClient, String)> {
            let at = clients
                .iter()
                .position(|(n, _)| *n == name)
                .unwrap_or_else(|| panic!("no client for {name}"));
            Ok((clients.remove(at).1, "tsg-lab".to_string()))
        };
        let limits = Limits {
            leave_out_predefined: !with_predefined,
            ..Limits::default()
        };
        let mut out = Vec::new();
        let clean = run_limited(a, b, limits, &mut connect, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        (clean, text.lines().skip(2).map(str::to_string).collect())
    }

    /// Two tenants that differ only in a locked object: by default it
    /// is left out of both, and with the flag it is compared.
    #[test]
    fn two_tenants_are_compared_without_their_locked_objects_unless_the_flag_is_given() {
        let sides = || vec![("one", tenant("first")), ("two", tenant("second"))];
        let (clean, lines) = diff_as("tenant:one", "tenant:two", false, sides());
        assert!(clean, "{lines:#?}");
        assert_eq!(lines, ["no differences"]);
        let (clean, lines) = diff_as("tenant:one", "tenant:two", true, sides());
        assert!(!clean);
        assert_eq!(
            lines[0], "M tenant sdwan/natzones/example-natzones",
            "{lines:#?}"
        );
    }

    /// A snapshot without predefined content against its tenant: the
    /// tenant is read the same way by default. With the flag it is read
    /// in full, and the locked objects it holds are one `?` line.
    #[test]
    fn a_tenant_side_follows_the_snapshot_and_the_flag_reads_it_in_full() {
        let base = scratch("predefined-tenant-side");
        let snap = base.join("snap");
        let mut exporter = tenant("first");
        export::export_default(&mut exporter, "tsg-lab", &snap, &[], &[], &[]).unwrap();
        let side = snap.to_str().unwrap();
        let (clean, lines) = diff_as(side, "tenant:lab", false, vec![("lab", tenant("second"))]);
        assert!(clean, "{lines:#?}");
        let (clean, lines) = diff_as(side, "tenant:lab", true, vec![("lab", tenant("second"))]);
        assert!(!clean);
        assert_eq!(lines.len(), 2, "{lines:#?}");
        assert!(
            lines[0].starts_with("? predefined content: ")
                && lines[0].contains("locked tenant-level object(s) that tenant:lab holds")
                && !lines[0].contains("in folders")
                && !lines[0].contains("predefined snippet(s)"),
            "{lines:#?}"
        );
        assert_eq!(
            lines[1],
            "no differences in what was compared; 1 marked `?` not compared"
        );

        // A snapshot with the content is compared with the tenant in
        // full, whatever the flag says.
        let kept = base.join("kept");
        let mut exporter = tenant("first");
        export::export(&mut exporter, "tsg-lab", &kept, &[]).unwrap();
        let side = kept.to_str().unwrap();
        for flag in [false, true] {
            let (_, lines) = diff_as(side, "tenant:lab", flag, vec![("lab", tenant("second"))]);
            assert_eq!(
                lines[0], "M tenant sdwan/natzones/example-natzones",
                "{lines:#?}"
            );
        }
    }
}

mod item_28 {
    use super::*;
    use crate::scope::fixtures;

    /// Queues every product fixture, with the body `change` gives for
    /// a collection in place of the fixture's.
    fn queue(t: &FakeTransport, change: &dyn Fn(&str, &str, &str) -> Option<String>) {
        for (api, c, body) in fixtures::listings() {
            match change(api, c, body) {
                Some(other) => t.respond_api(api, 200, &other),
                None => t.respond_api(api, 200, body),
            };
        }
    }

    fn exported(base: &Path, tenant: &Tenant) -> PathBuf {
        let snap = base.join("snap");
        let (exporter, t) = tenant.client(&["Shared"]);
        fixtures::queue_all(&t);
        let mut exporter = exporter.with_region(Some("americas".to_string()));
        export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();
        snap
    }

    /// A changed rule shows under the name of its set and its own, a
    /// reference shows by name, and a changed rule order shows as a
    /// change of the set's order.
    #[test]
    fn a_changed_rule_and_a_changed_order_show_by_set_and_name() {
        let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
        let base = scratch("item28-diff");
        let snap = exported(&base, &tenant);
        let side = snap.to_str().unwrap();

        let (client, t) = tenant.client(&["Shared"]);
        queue(&t, &|_, _, _| None);
        let client = client.with_region(Some("americas".to_string()));
        let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
        assert!(result.unwrap(), "{out}");
        assert_eq!(lines(&out)[2], "no differences");

        // The tenant's NAT rule now uses the local prefix filter as its
        // source, the security rule has another action, and the order
        // of the security set is empty.
        let (client, t) = tenant.client(&["Shared"]);
        queue(&t, &|api, c, body| match (api, c) {
            ("sdwan", "natpolicyrules") => Some(body.replace(
                "\"source_prefixes_id\": \"00000000-0000-4000-8000-000000001102\"",
                "\"source_prefixes_id\": \"00000000-0000-4000-8000-000000001142\"",
            )),
            ("sdwan", "ngfwsecuritypolicyrules") => {
                Some(body.replace("\"action\": \"allow\"", "\"action\": \"deny\""))
            }
            ("sdwan", "ngfwsecuritypolicyset-order") => {
                Some(body.replace("\"00000000-0000-4000-8000-000000002102\"", ""))
            }
            _ => None,
        });
        let client = client.with_region(Some("americas".to_string()));
        let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
        assert!(!result.unwrap(), "{out}");
        let shown = lines(&out);
        for line in [
            "M tenant sdwan/natpolicyrules/example-natpolicyrules (example-natpolicysets)",
            "M tenant sdwan/ngfwsecuritypolicyrules/example-ngfwsecuritypolicyrules \
                 (example-ngfwsecuritypolicysets)",
            "M tenant sdwan/ngfwsecuritypolicyset-order/example-ngfwsecuritypolicysets",
        ] {
            assert!(shown.contains(&line), "{line}\n{out}");
        }
        assert!(
            out.contains(
                "  -source_prefixes_id: example-natglobalprefixes\n  \
                     +source_prefixes_id: example-natlocalprefixes\n"
            ),
            "{out}"
        );
        assert!(out.contains("  -action: allow\n  +action: deny\n"), "{out}");
        assert!(
            out.contains(
                "  -policyrule_order:\n  -  - example-ngfwsecuritypolicyrules \
                     (example-ngfwsecuritypolicysets)\n  +policyrule_order: []\n"
            ),
            "{out}"
        );
        assert_eq!(
            shown.iter().filter(|l| l.starts_with("M ")).count(),
            3,
            "{out}"
        );
        assert!(!shown
            .iter()
            .any(|l| l.starts_with("A ") || l.starts_with("D ")));
        assert!(!out.contains("sdwan/appdefs"), "{out}");
    }

    /// A snapshot from before the rules were exported lists none of the
    /// rule collections: each gets a `?` line, and no rule is an add or
    /// a delete.
    #[test]
    fn a_snapshot_without_rule_files_gets_one_line_per_rule_collection() {
        let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
        let base = scratch("item28-diff-old");
        let snap = exported(&base, &tenant);
        let manifest = snap.join("manifest.yaml");
        let mut text = std::fs::read_to_string(&manifest).unwrap();
        let newer: Vec<&str> = crate::sdwan::SDWAN
            .collections
            .iter()
            .filter(|c| c.within.is_some() || c.links.view_of.is_some())
            .map(|c| c.name)
            .collect();
        assert_eq!(newer.len(), 35);
        for name in &newer {
            let line = format!("      - {name}\n");
            assert!(text.contains(&line), "{line}");
            text = text.replace(&line, "");
            std::fs::remove_file(snap.join(format!("tenant/sdwan/{name}.yaml"))).unwrap();
        }
        std::fs::write(&manifest, text).unwrap();
        let side = snap.to_str().unwrap();
        for old_first in [true, false] {
            let (client, t) = tenant.client(&["Shared"]);
            queue(&t, &|_, _, _| None);
            let client = client.with_region(Some("americas".to_string()));
            let sides = match old_first {
                true => (side, "tenant:lab"),
                false => ("tenant:lab", side),
            };
            let (result, out) = run_with(sides.0, sides.1, &[], vec![("lab", client)]);
            assert!(!result.unwrap(), "{out}");
            let shown = lines(&out);
            for name in &newer {
                let start = format!("? tenant sdwan/{name}: not exported to ");
                assert!(shown.iter().any(|l| l.starts_with(&start)), "{name}\n{out}");
            }
            let changes = |l: &&&str| ["A ", "D ", "M "].iter().any(|p| l.starts_with(p));
            assert_eq!(shown.iter().filter(changes).count(), 0, "{out}");
            assert_eq!(
                *shown.last().unwrap(),
                "no differences in what was compared; 35 marked `?` not compared"
            );
        }
    }
}

mod audit {
    use super::*;

    fn tag(name: &str, folder: &str) -> Value {
        json!({"name": name, "folder": folder})
    }

    #[test]
    fn folder_definitions_that_form_a_loop_are_an_error_naming_no_folder() {
        let mut side = memory("looped", Vec::new());
        side.change().tree = None;
        side.change().manifest.tenant = Some(vec![snapshot::TenantEntry {
            api: scope::SETUP.name.to_string(),
            collections: vec!["folders".to_string()],
            unavailable: Vec::new(),
        }]);
        let looped = vec![
            json!({"name": "secret-a", "parent": "secret-b", "type": "container"}),
            json!({"name": "secret-b", "parent": "secret-a", "type": "container"}),
        ];
        let Source::Memory(files) = &mut side.change().source else {
            unreachable!("a memory side");
        };
        files.insert(
            (snapshot::tenant_dir("setup"), "folders".to_string()),
            looped,
        );
        let e = format!("{:#}", side.folder_tree().unwrap_err());
        assert!(
            e.contains("form a loop of parents") && !e.contains("secret"),
            "{e}"
        );
    }

    /// Two tenants hold `Leaf` with the same tag. In the first it is
    /// below `Mid`; in the second it is a root of its own (its parent is
    /// no folder the listing keeps), so `diff --folder Mid` does not read
    /// it there. A folder the second side did not read must not be
    /// reported as missing from that tenant.
    #[test]
    fn audit_a_root_folder_a_tenant_did_not_read_is_not_reported_as_missing() {
        let one = Tenant {
            folders: vec![("All", ""), ("Mid", "All"), ("Leaf", "Mid")],
            items: vec![("Leaf", "tags", vec![tag("x", "Leaf")])],
            refused: Vec::new(),
        };
        let two = Tenant {
            folders: vec![("All", ""), ("Mid", "All"), ("Leaf", "")],
            ..one.clone()
        };
        let (first, _) = one.client(&["Mid", "Leaf"]);
        let (second, _) = two.client(&["Mid"]);

        let clients = vec![("one", first), ("two", second)];
        let (result, out) = run_with("tenant:one", "tenant:two", &["Mid"], clients);

        assert!(
            !out.contains("Leaf is only in") && !out.contains("D Leaf/tags/x"),
            "{out}"
        );
        assert!(result.unwrap(), "{out}");
    }

    /// `export --folder Mid` takes the folders below `Mid` along and
    /// lists them all in the manifest's `filter`. A folder created below
    /// `Mid` in the tenant afterwards is inside what that export covers,
    /// and a diff of the snapshot against the tenant must not end in
    /// `no differences` with exit status 0 because it was never read.
    #[test]
    fn audit_a_folder_added_below_an_exported_subtree_is_not_hidden() {
        let base = scratch("audit-new-child");
        let then = Tenant {
            folders: vec![("All", ""), ("Mid", "All"), ("Leaf", "Mid")],
            items: vec![("Leaf", "tags", vec![tag("x", "Leaf")])],
            refused: Vec::new(),
        };
        let (mut exporter, _) = then.client(&["Mid", "Leaf"]);
        let snap = base.join("snap");
        export::export(&mut exporter, "tsg-lab", &snap, &["Mid".to_string()]).unwrap();
        let now = Tenant {
            folders: vec![("All", ""), ("Mid", "All"), ("Leaf", "Mid"), ("New", "Mid")],
            items: vec![
                ("Leaf", "tags", vec![tag("x", "Leaf")]),
                ("New", "tags", vec![tag("fresh", "New")]),
            ],
            refused: Vec::new(),
        };
        let (client, _) = now.client(&["Mid", "Leaf", "New"]);

        let snap = snap.to_str().unwrap();
        let (result, out) = run_with(snap, "tenant:lab", &[], vec![("lab", client)]);

        assert!(!result.unwrap(), "{out}");
    }

    /// The folder added below the subtree is a difference with its
    /// objects; an export with `--no-children` records no such scope and
    /// is compared in the folders it names, as before.
    #[test]
    fn a_new_folder_below_a_subtree_is_a_difference_and_an_exact_export_is_not_widened() {
        let base = scratch("new-child-difference");
        let then = Tenant {
            folders: vec![("All", ""), ("Mid", "All"), ("Leaf", "Mid")],
            items: vec![("Leaf", "tags", vec![tag("x", "Leaf")])],
            refused: Vec::new(),
        };
        let now = Tenant {
            folders: vec![("All", ""), ("Mid", "All"), ("Leaf", "Mid"), ("New", "Mid")],
            items: vec![
                ("Leaf", "tags", vec![tag("x", "Leaf")]),
                ("New", "tags", vec![tag("fresh", "New")]),
            ],
            refused: Vec::new(),
        };
        let wide = base.join("wide");
        let (mut exporter, _) = then.client(&["Mid", "Leaf"]);
        export::export(&mut exporter, "tsg-lab", &wide, &["Mid".to_string()]).unwrap();
        let (client, _) = now.client(&["Mid", "Leaf", "New"]);
        let (_, out) = run_with(
            wide.to_str().unwrap(),
            "tenant:lab",
            &[],
            vec![("lab", client)],
        );
        assert!(out.contains("folder New is only in tenant:lab"), "{out}");
        assert!(out.contains("A New/tags/fresh"), "{out}");

        let exact = base.join("exact");
        let (mut exporter, _) = then.client(&["Mid", "Leaf"]);
        let named = ["Mid".to_string(), "Leaf".to_string()];
        export::export_exact(&mut exporter, "tsg-lab", &exact, &named).unwrap();
        let (client, _) = now.client(&["Mid", "Leaf"]);
        let (result, out) = run_with(
            exact.to_str().unwrap(),
            "tenant:lab",
            &[],
            vec![("lab", client)],
        );
        assert!(result.unwrap(), "{out}");
    }
}

/// Bug review of the licensed products and `--tenant-api` (2026-12-18).
mod rev38_bugs {
    use super::*;
    use crate::scope::fixtures;

    fn full_snapshot(base: &Scratch) -> std::path::PathBuf {
        let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
        let snap = base.join("snap");
        let (exporter, t) = tenant.client(&["Shared"]);
        fixtures::queue_all(&t);
        let mut exporter = exporter.with_region(Some("americas".to_string()));
        export::export(&mut exporter, "tsg-lab", &snap, &[]).unwrap();
        snap
    }

    /// A product the tenant side did not ask because the subscription
    /// lacks it is no add and no delete.
    #[test]
    fn rev38_an_unlicensed_product_the_snapshot_holds_is_a_question_mark() {
        let base = scratch("rev38-unlicensed");
        let snap = full_snapshot(&base);
        let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
        let (client, t) = tenant.client(&["Shared"]);
        fixtures::queue_all(&t);
        t.respond_subscription(200, r#"[{"app_id": "dlp"}]"#);
        let client = client.with_region(Some("americas".to_string()));
        let side = snap.to_str().unwrap();
        let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
        assert!(!result.unwrap(), "{out}");
        assert!(out.contains("? tenant adns"), "{out}");
        assert!(!out.contains("\nA ") && !out.contains("\nD "), "{out}");
    }

    /// `diff --tenant-api dlp` against a snapshot that holds more than
    /// DLP: only DLP (and setup) should be compared, as `--collection`
    /// limits both sides, so an unchanged tenant ends clean. The tenant
    /// side omits the other APIs while the directory side keeps them,
    /// so every other API is a `?` line and the diff can never exit 0.
    #[test]
    fn rev38_a_diff_limited_with_tenant_api_ends_clean_for_an_unchanged_tenant() {
        let base = scratch("rev38-named");
        let snap = full_snapshot(&base);
        let tenant = Tenant::shared("tags", vec![json!({"name": "prod"})]);
        let (client, t) = tenant.client(&["Shared"]);
        fixtures::queue_all(&t);
        let client = client
            .with_region(Some("americas".to_string()))
            .with_tenant_apis(&["dlp".to_string()]);
        let side = snap.to_str().unwrap();
        let (result, out) = run_with(side, "tenant:lab", &[], vec![("lab", client)]);
        assert!(result.unwrap(), "{out}");
    }
}

/// Security review of item 52 (stored secrets). Each test fails as
/// long as the finding it names stands.
mod rev52_sec {
    use super::*;

    const STORED: &str =
        "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

    /// `snapshot::masked` promises that nothing which prints an object
    /// shows a text in the stored form, wherever it sits. The order
    /// listing of an ordered collection bypasses it: when two keys
    /// share a label (an object without a name next to one named
    /// `(no name)`, or two objects without a name), each line carries
    /// the key as compact JSON (`Key::as_json`), and the key of an
    /// object without a name holds its whole content. The ordered
    /// collection with secret paths is `agent-profiles`; a rulebase
    /// shows the same with the text in any field.
    #[test]
    fn rev52_sec_the_order_listing_shows_no_stored_secret_of_a_nameless_object() {
        let nameless = json!({"action": "allow", "description": STORED});
        let named = json!({"name": "(no name)", "action": "deny"});
        let r = json!({"name": "r", "action": "allow"});
        let a = memory_of(
            "left",
            "security-rules",
            vec![nameless.clone(), named.clone(), r.clone()],
        );
        let b = memory_of("right", "security-rules", vec![r, nameless, named]);
        let report = compare(&a, &b, &[]).unwrap();
        let text = render(&report);
        assert!(text.contains("order changed"), "{text}");
        assert!(
            !text.contains("-AQ=="),
            "the order listing prints a stored secret: {text}"
        );
    }
}

/// The listings a side keeps (`Handed`): each is read and put into its
/// handed-out form once, and no setting of the side changes without the
/// kept listings being dropped.
mod kept_listings {
    use super::*;
    use std::sync::Arc;

    const STORED: &str =
        "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

    fn fixture(name: &str) -> Snapshot {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name);
        Snapshot::open(&root).unwrap()
    }

    fn radius() -> Value {
        json!({"name": "r", "folder": "Shared", "protocol": {"PAP": {}},
               "server": [{"name": "s1", "ip_address": "192.0.2.11", "port": 1812,
                           "secret": STORED}]})
    }

    /// A side in memory that keeps the stored secret of its one object.
    fn keeping() -> Snapshot {
        let mut side = memory_of("m", "radius-server-profiles", vec![radius()]);
        side.change().manifest.secrets_kept = true;
        side.secrets_as(true)
    }

    fn secret_of(side: &Snapshot) -> Value {
        let items = side
            .shared_listing("Shared", "radius-server-profiles")
            .unwrap()
            .unwrap();
        items[0]["server"][0]["secret"].clone()
    }

    fn all_once(side: &Snapshot) {
        let reads = side.reads();
        assert!(!reads.is_empty());
        for (place, count) in reads {
            assert_eq!(count, 1, "{place:?} was read {count} times");
        }
    }

    #[test]
    fn a_snapshot_directory_is_parsed_once_however_often_a_listing_is_asked_for() {
        let side = fixture("snap_snippet_whole");
        let first = side.shared_listing("Shared", "tags").unwrap().unwrap();
        for _ in 0..3 {
            let again = side.shared_listing("Shared", "tags").unwrap().unwrap();
            assert!(Arc::ptr_eq(&first, &again));
            assert_eq!(side.listing("Shared", "tags").unwrap().unwrap(), *first);
        }
        let snippet = side
            .shared_snippet_listing("mine", "tags")
            .unwrap()
            .unwrap();
        let copy = side.snippet_listing("mine", "tags").unwrap().unwrap();
        assert_eq!(copy, *snippet);
        let rules = side.snippet_rules("mine").unwrap().unwrap();
        assert!(rules
            .iter()
            .any(|(c, items)| c.name == "tags" && *items == copy));
        let c = scope::SETUP.collection(scope::SETUP_SNIPPETS).unwrap();
        let defined = side
            .shared_tenant_listing(&scope::SETUP, c)
            .unwrap()
            .unwrap();
        let again = side.shared_snippet_definitions().unwrap().unwrap();
        assert!(Arc::ptr_eq(&defined, &again));
        assert_eq!(
            side.tenant_listing(&scope::SETUP, c).unwrap().unwrap(),
            *defined
        );
        side.folder_tree().unwrap();
        side.defined_parents().unwrap();
        let reads = side.reads();
        let at = |dir: &str, name: &str| reads.get(&(dir.to_string(), name.to_string())).copied();
        assert_eq!(at("Shared", "tags"), Some(1));
        assert_eq!(at("snippets/mine", "tags"), Some(1));
        assert_eq!(at("tenant/setup", "snippets"), Some(1));
        assert_eq!(at("tenant/setup", "folders"), Some(1));
        all_once(&side);
    }

    #[test]
    fn two_comparisons_of_two_directories_parse_each_file_once() {
        let (a, b) = (fixture("snap_snippet_part"), fixture("snap_snippet_whole"));
        let first = render(&compare(&a, &b, &[]).unwrap());
        let second = render(&compare(&a, &b, &[]).unwrap());
        assert_eq!(first, second);
        all_once(&a);
        all_once(&b);
        let (a, b) = (fixture("snap_a"), fixture("snap_b"));
        let first = render(&compare(&a, &b, &[]).unwrap());
        assert_eq!(first, render(&compare(&a, &b, &[]).unwrap()));
        all_once(&a);
        all_once(&b);
        assert!(b.reads().len() >= 3, "{:?}", b.reads());
    }

    /// The planner asks for the listings of both sides from many places
    /// and in at least two passes.
    #[test]
    fn an_import_plan_parses_each_file_of_both_sides_once() {
        let (live, snap) = (fixture("snap_a"), fixture("snap_b"));
        let tree = folders::Tree::from_parents([("Shared", "")]);
        let ids = snapshot::IdMap::default();
        // Without ids the plan has problems; the listings are read all
        // the same.
        let _ = crate::import::plan(&live, &snap, &ids, &tree);
        all_once(&live);
        all_once(&snap);
        for side in [&live, &snap] {
            assert!(side.reads().len() >= 3, "{:?}", side.reads());
        }
        let same = fixture("snap_b");
        crate::import::plan(&same, &snap, &ids, &tree).unwrap();
        all_once(&same);
        all_once(&snap);
    }

    #[test]
    fn an_unreadable_file_is_an_error_at_every_read_and_is_not_kept() {
        let side = fixture("snap_bad_yaml");
        let first = format!("{:#}", side.listing("Shared", "tags").unwrap_err());
        let again = format!("{:#}", side.shared_listing("Shared", "tags").unwrap_err());
        assert_eq!(first, again);
        assert!(first.contains("tags.yaml"), "{first}");
        assert!(side.reads().is_empty());
    }

    #[test]
    fn a_side_whose_secret_setting_changes_hands_out_the_new_form() {
        let side = keeping();
        assert_eq!(secret_of(&side), Value::from(STORED));
        assert_eq!(secret_of(&side), Value::from(STORED));
        all_once(&side);
        let side = side.secrets_as(false);
        assert!(side.reads().is_empty());
        assert_eq!(secret_of(&side), Value::from(snapshot::SECRET_PLACEHOLDER));
        let side = side.secrets_as(true);
        assert_eq!(secret_of(&side), Value::from(STORED));
    }

    #[test]
    fn the_file_of_missing_secrets_is_asked_at_the_first_read_after_it_is_set() {
        let side = keeping();
        assert_eq!(secret_of(&side), Value::from(STORED));
        let missing = Arc::new(MissingSecrets {
            foreign: true,
            records: true,
            ..Default::default()
        });
        let side = side.with_missing_secrets(missing.clone());
        assert!(missing.lacking.lock().unwrap().is_empty());
        for _ in 0..3 {
            assert_eq!(secret_of(&side), Value::from(snapshot::SECRET_PLACEHOLDER));
        }
        let place = "Shared/radius-server-profiles/r/server[s1].secret".to_string();
        let lacking: Vec<String> = missing.lacking.lock().unwrap().keys().cloned().collect();
        assert_eq!(lacking, vec![place]);
        all_once(&side);
    }

    /// A comparison loads the objects of a folder and of a snippet as the
    /// items of the listing the side keeps, and a change of a loaded
    /// object (a renamed entry) leaves that listing as it was.
    #[test]
    fn a_comparison_loads_the_kept_items_and_copies_none() {
        let side = fixture("snap_snippet_whole");
        let (_, c) = client::collection_named("tags").unwrap();
        let kept = side.shared_listing("Shared", "tags").unwrap().unwrap();
        let Have::Items(mut loaded) = side
            .have("Shared", c, false, None, &mut Vec::new())
            .unwrap()
        else {
            panic!("the folder holds tags");
        };
        assert_eq!(loaded.objects.len(), kept.len());
        for (at, key) in loaded.order.iter().enumerate() {
            match &loaded.objects[key] {
                Held::Kept(items, index) => {
                    assert!(Arc::ptr_eq(items, &kept));
                    assert_eq!(*index, at);
                }
                Held::Own(_) => panic!("{key:?} was copied"),
            }
        }
        let SnippetState::Held(rules) = side.snippet_state("mine").unwrap() else {
            panic!("the snippet is held");
        };
        let of_snippet = side
            .shared_snippet_listing("mine", "tags")
            .unwrap()
            .unwrap();
        let found = rules.iter().find(|(c, _)| c.name == "tags").unwrap();
        assert!(Arc::ptr_eq(&found.1, &of_snippet));
        // A renamed entry is a copy of its own.
        let before = kept.to_vec();
        let old = loaded.order[0].clone();
        let mut new = old.clone();
        new.object.name = Some("another name".to_string());
        rename_entries(&mut loaded, &BTreeMap::from([(old, new.clone())]));
        assert!(matches!(&loaded.objects[&new], Held::Own(v) if v["name"] == "another name"));
        assert_eq!(
            *side.shared_listing("Shared", "tags").unwrap().unwrap(),
            before
        );
        all_once(&side);
    }

    /// A snippet listing is there for exactly the collections
    /// `snippet_collections` names, which the lookup of one name no
    /// longer builds.
    #[test]
    fn a_snippet_listing_is_held_for_the_collections_of_the_snippets_and_no_other() {
        for name in [
            "snap_snippet_whole",
            "snap_snippet_part",
            "snap_predefined_kept",
        ] {
            let side = fixture(name);
            let held: Vec<&str> = side.snippet_collections().iter().map(|c| c.name).collect();
            assert!(!held.is_empty());
            let snippets = side.manifest.snippets.clone().unwrap();
            let names = client::all_collections().map(|c| c.name);
            for collection in names.chain(["nothing", ""]) {
                for entry in &snippets.exported {
                    let found = side
                        .shared_snippet_listing(&entry.name, collection)
                        .unwrap();
                    assert_eq!(found.is_some(), held.contains(&collection), "{collection}");
                }
                assert!(side
                    .snippet_listing("no such snippet", collection)
                    .unwrap()
                    .is_none());
            }
        }
        // A post rulebase and a collection bound to folders are in no
        // snippet, whatever a manifest says.
        let mut side = fixture("snap_snippet_whole");
        let data = side.change().manifest.snippets.as_mut().unwrap();
        data.collections = vec![
            "security-rules-post".to_string(),
            "remote-networks".to_string(),
        ];
        let side = side.secrets_as(false);
        assert!(side.snippet_collections().is_empty());
        for collection in ["security-rules-post", "remote-networks", "tags"] {
            assert!(side
                .shared_snippet_listing("mine", collection)
                .unwrap()
                .is_none());
        }
    }

    #[test]
    fn every_method_that_changes_a_side_drops_what_it_kept() {
        let read = || {
            let side = keeping();
            secret_of(&side);
            assert_eq!(side.reads().len(), 1);
            side
        };
        let pair = [("Shared".to_string(), "Elsewhere".to_string())];
        let other = memory("other", Vec::new());
        type Change<'a> = Box<dyn Fn(Snapshot) -> Snapshot + 'a>;
        let changes: Vec<(&str, Change)> = vec![
            ("secrets_as", Box::new(|s| s.secrets_as(true))),
            ("tenant_secrets_as", Box::new(|s| s.tenant_secrets_as(true))),
            (
                "tenant_secrets_sent",
                Box::new(|s| s.tenant_secrets_sent(true)),
            ),
            (
                "with_missing_secrets",
                Box::new(|s| s.with_missing_secrets(Arc::new(MissingSecrets::default()))),
            ),
            (
                "with_tenant_apis",
                Box::new(|s| s.with_tenant_apis(&["airs".to_string()])),
            ),
            (
                "with_lookup_only",
                Box::new(|s| s.with_lookup_only(BTreeSet::new())),
            ),
            ("asked_for_folders", Box::new(|s| s.asked_for_folders(true))),
            ("renamed", Box::new(|s| s.renamed(&pair).unwrap())),
            (
                "with_config_names",
                Box::new(|s| s.with_config_names(&pair).unwrap()),
            ),
            (
                "with_listed_definitions",
                Box::new(|s| s.with_listed_definitions(&pair).unwrap()),
            ),
            (
                "with_snippet_rules",
                Box::new(|mut s| {
                    s.change().manifest.snippets = Some(Default::default());
                    s.with_snippet_rules(vec![("x".to_string(), None)])
                }),
            ),
            (
                "only_folders",
                Box::new(|s| s.only_folders(&["Shared".to_string()], true).unwrap().0),
            ),
            ("covered_by", Box::new(|s| s.covered_by(&other).unwrap())),
        ];
        for (name, change) in &changes {
            let side = change(read());
            assert!(side.reads().is_empty(), "{name} kept a listing");
        }
    }
}

/// The place of an added or deleted rule comes from an index of its
/// rulebase that is built once, and is the place a scan of the file gives.
mod position_index {
    use super::*;

    fn rules(n: usize) -> Vec<Value> {
        // Not in name order, so the file order and the key order differ.
        (0..n)
            .map(|i| json!({"name": (format!("rule-{}", (i * 7919) % n)), "action": "allow"}))
            .collect()
    }

    fn built() -> usize {
        POSITION_INDEXES.with(|n| n.get())
    }

    #[test]
    fn the_places_of_many_added_rules_come_from_one_index() {
        const N: usize = 3000;
        let listed = rules(N);
        let names: Vec<&str> = listed.iter().map(|r| r["name"].as_str().unwrap()).collect();
        let none = memory_of("none", "security-rules", Vec::new());
        let full = memory_of("full", "security-rules", listed.clone());
        for (a, b, added) in [(&none, &full, true), (&full, &none, false)] {
            let before = built();
            let report = compare(a, b, &[]).unwrap();
            assert_eq!(built() - before, 1);
            let mut seen = 0;
            for item in &report.items {
                let (key, position) = match item {
                    Item::Added { key, position, .. } if added => (key, position),
                    Item::Deleted { key, position, .. } if !added => (key, position),
                    other => panic!("{other:?}"),
                };
                let name = key.object.name.as_deref().unwrap();
                let at = names.iter().position(|n| *n == name).unwrap();
                let expected = Position {
                    index: at + 1,
                    of: N,
                    after: at.checked_sub(1).map(|i| names[i].to_string()),
                };
                assert_eq!(position.as_ref(), Some(&expected));
                seen += 1;
            }
            assert_eq!(seen, N);
        }
    }

    #[test]
    fn the_index_gives_the_first_place_of_a_key_and_none_for_a_stranger() {
        let side = memory_of("m", "security-rules", Vec::new());
        let place = Place {
            folder: "Shared".to_string(),
            collection: "security-rules",
            scope: Scope::Folder,
        };
        let items = vec![
            json!({"name": "c"}),
            json!({"name": "a"}),
            json!({"name": "b"}),
        ];
        let mut loaded = side.load(items, &place, false, &mut Vec::new()).unwrap();
        let stranger = side
            .load(vec![json!({"name": "z"})], &place, false, &mut Vec::new())
            .unwrap();
        let linear = |l: &Loaded, k: &Key| l.order.iter().position(|o| o == k).map(|i| i + 1);
        let keys: Vec<Key> = loaded
            .order
            .iter()
            .chain(&stranger.order)
            .cloned()
            .collect();
        for key in &keys {
            let found = loaded.position(key, "Shared").map(|p| p.index);
            assert_eq!(found, linear(&loaded, key));
        }
        // A change of the order drops the index.
        let renamed = BTreeMap::from([(keys[0].clone(), keys[3].clone())]);
        rename_entries(&mut loaded, &renamed);
        assert_eq!(
            loaded.position(&keys[3], "Shared").map(|p| p.index),
            Some(1)
        );
        assert_eq!(loaded.position(&keys[0], "Shared"), None);
        // Of two equal keys the first in the file counts, as in a scan.
        loaded.order.push(keys[1].clone());
        loaded.order.swap(0, 3);
        let mut again = Loaded::default();
        again.order = loaded.order.clone();
        for key in &keys {
            let found = again.position(key, "Shared").map(|p| p.index);
            assert_eq!(found, linear(&again, key));
        }
    }
}

/// What a kept listing looks like follows the tenant secret settings of
/// its side, for a tenant-level listing and for a folder listing.
mod reveff_kept {
    use super::*;

    const TOKEN: &str = "token-of-the-receiver";
    const HASH: &str = "$5$simsalt$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRS";

    fn syslog() -> (&'static TenantApi, &'static TenantCollection) {
        scope::TENANT_APIS
            .iter()
            .find_map(|api| {
                let c = api
                    .collections
                    .iter()
                    .find(|c| c.secret.paths.contains(&"destination.profileToken"))?;
                Some((*api, c))
            })
            .expect("a collection with a token of its receiver")
    }

    fn side() -> Snapshot {
        let (api, c) = syslog();
        let user = json!({"name": "u", "folder": "Shared", "password": HASH});
        let mut side = memory_of("m", "local-users", vec![user]);
        side.change().manifest.secrets_kept = true;
        side.change().manifest.tenant_secrets = true;
        side.change().manifest.tenant = Some(vec![snapshot::TenantEntry {
            api: api.name.to_string(),
            collections: vec![c.name.to_string()],
            unavailable: Vec::new(),
        }]);
        let Source::Memory(files) = &mut side.change().source else {
            panic!("memory builds a snapshot in memory")
        };
        let profile = json!({"destination": {"displayName": "d", "profileToken": TOKEN}});
        files.insert(
            (snapshot::tenant_dir(api.name), c.name.to_string()),
            vec![profile],
        );
        side.secrets_as(true)
    }

    fn token(side: &Snapshot) -> Value {
        let (api, c) = syslog();
        let listed = side.shared_tenant_listing(api, c).unwrap().unwrap();
        let copy = side.tenant_listing(api, c).unwrap().unwrap();
        assert_eq!(copy.len(), listed.len());
        listed[0]["destination"]["profileToken"].clone()
    }

    fn password(side: &Snapshot) -> Value {
        let listed = side.shared_listing("Shared", "local-users").unwrap();
        listed.unwrap()[0]["password"].clone()
    }

    #[test]
    fn reveff_a_tenant_listing_read_before_follows_tenant_secrets_as() {
        let hidden = Value::from(snapshot::SECRET_PLACEHOLDER);
        let side = side().tenant_secrets_as(false);
        for _ in 0..2 {
            assert_eq!(token(&side), hidden);
            assert_eq!(password(&side), hidden);
        }
        let side = side.tenant_secrets_as(true);
        for _ in 0..2 {
            assert_eq!(token(&side), Value::from(TOKEN));
            assert_eq!(password(&side), Value::from(HASH));
        }
        let side = side.tenant_secrets_as(false);
        assert_eq!(token(&side), hidden);
        assert_eq!(password(&side), hidden);
    }

    #[test]
    fn reveff_a_tenant_listing_read_before_follows_tenant_secrets_sent() {
        let side = side().tenant_secrets_as(true);
        assert_eq!(token(&side), Value::from(TOKEN));
        let side = side.tenant_secrets_sent(true);
        for _ in 0..2 {
            let sent = token(&side);
            assert_ne!(sent, Value::from(TOKEN));
            assert_eq!(snapshot::plain_text(&sent).as_deref(), Some(TOKEN));
        }
        let side = side.tenant_secrets_sent(false);
        assert_eq!(token(&side), Value::from(TOKEN));
    }

    /// The values of the file of missing secrets are those of the handle
    /// the side holds now: a listing read under an earlier handle is read
    /// again, and the place is recorded in the new handle and no longer
    /// in the old one.
    #[test]
    fn reveff_a_second_handle_of_missing_secrets_replaces_the_first() {
        use std::sync::Arc;
        let stored =
            "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
        let radius = json!({"name": "r", "folder": "Shared", "protocol": {"PAP": {}},
            "server": [{"name": "s1", "ip_address": "192.0.2.11", "port": 1812, "secret": stored}]});
        let mut side = memory_of("m", "radius-server-profiles", vec![radius]);
        side.change().manifest.secrets_kept = true;
        let place = "Shared/radius-server-profiles/r/server[s1].secret".to_string();
        let handle = |value: Option<&str>| {
            Arc::new(MissingSecrets {
                values: value
                    .map(|v| (place.clone(), v.to_string()))
                    .into_iter()
                    .collect(),
                foreign: true,
                records: true,
                ..Default::default()
            })
        };
        let secret = |side: &Snapshot| {
            let listed = side.shared_listing("Shared", "radius-server-profiles");
            listed.unwrap().unwrap()[0]["server"][0]["secret"].clone()
        };
        let places = |of: &std::sync::Mutex<BTreeMap<String, String>>| -> Vec<String> {
            of.lock().unwrap().keys().cloned().collect()
        };
        let first = handle(None);
        let side = side.secrets_as(true).with_missing_secrets(first.clone());
        assert_eq!(secret(&side), Value::from(snapshot::SECRET_PLACEHOLDER));
        assert_eq!(places(&first.lacking), vec![place.clone()]);
        let second = handle(Some("given"));
        let side = side.with_missing_secrets(second.clone());
        for _ in 0..2 {
            assert_eq!(
                snapshot::plain_text(&secret(&side)).as_deref(),
                Some("given")
            );
        }
        assert_eq!(places(&second.filled), vec![place.clone()]);
        assert!(places(&second.lacking).is_empty());
        assert!(places(&first.filled).is_empty());
        // The copy a caller got is its own: a change of it is in no later
        // listing.
        let mut copy = side
            .listing("Shared", "radius-server-profiles")
            .unwrap()
            .unwrap();
        copy[0] = json!({"name": "changed"});
        assert_eq!(
            snapshot::plain_text(&secret(&side)).as_deref(),
            Some("given")
        );
    }
}
