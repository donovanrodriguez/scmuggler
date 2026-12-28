use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::json::json;

const FOLDER_MISSING: &str = include_str!("../../tests/fixtures/api/error-folder-missing.json");
const FOLDER_ID: &str = "11111111-2222-3333-4444-555555555555";
const SNIPPET_ID: &str = "66666666-7777-8888-9999-000000000000";
const HASH: &str = "$5$salt$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn wanted(names: &[&str]) -> Wanted {
    let collections = names
        .iter()
        .map(|n| client::collection_named(n).unwrap().1)
        .collect();
    Wanted::for_export(collections)
}

fn folders(snippets: &[&str]) -> String {
    json!({
        "data": [{"name": "Shared", "parent": "", "type": "container", "snippets": (snippets.iter().map(|s| Value::from(*s)).collect::<Vec<Value>>())}],
        "limit": 200, "offset": 0, "total": 1
    })
    .to_string()
}

fn listing(items: &[Value]) -> String {
    json!({"data": (items.to_vec()), "total": (items.len())}).to_string()
}

fn purposes() -> [(&'static str, Purpose<'static>); 3] {
    [
        ("export", Purpose::Export { previous: None }),
        ("diff", Purpose::Diff),
        ("import", Purpose::Import),
    ]
}

/// A collection the API refuses for a folder is in the folder's
/// `unavailable` list and has no entry among the files, for every
/// purpose: an entry with no items would read as an empty collection.
#[test]
fn revpull_a_refused_collection_gets_no_file_entry() {
    for (label, purpose) in purposes() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &folders(&[]))
            .respond(400, FOLDER_MISSING)
            .respond(200, &listing(&[json!({"name": "t"})]));
        let mut client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        let pulled = pull(
            &mut client,
            "0",
            &[],
            &wanted(&["addresses", "tags"]),
            purpose,
        )
        .unwrap();
        let held: Vec<(&str, &str, usize)> = pulled
            .files
            .iter()
            .map(|(d, c, items)| (d.as_str(), *c, items.len()))
            .collect();
        assert_eq!(held, [("Shared", "tags", 1)], "{label}");
        assert_eq!(pulled.manifest.folders.len(), 1, "{label}");
        assert_eq!(
            pulled.manifest.folders[0].unavailable,
            ["addresses"],
            "{label}"
        );
        assert!(pulled.manifest.skipped_folders.is_empty(), "{label}");
    }
}

/// Only an import pull keeps the items scoped to a device (for its delete
/// check); an export and a diff side drop them and keep nothing of them.
#[test]
fn revpull_only_an_import_pull_keeps_the_items_scoped_to_a_device() {
    for (label, purpose) in purposes() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &folders(&[]))
            .respond(
                200,
                &listing(&[
                    json!({"id": "id-1", "name": "own", "folder": "Shared"}),
                    json!({"id": "id-2", "name": "fw", "device": "007951000123456"}),
                ]),
            );
        let mut client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        let pulled = pull(&mut client, "0", &[], &wanted(&["tags"]), purpose).unwrap();
        let kept: Vec<(&str, &str, usize)> = pulled
            .device_scoped
            .iter()
            .map(|(f, c, items)| (f.as_str(), *c, items.len()))
            .collect();
        match label {
            "import" => assert_eq!(kept, [("Shared", "tags", 1)], "{label}"),
            _ => assert!(kept.is_empty(), "{label}: {kept:?}"),
        }
        assert_eq!(pulled.files[0].2.len(), 1, "{label}");
    }
}

fn masked_users(t: &FakeTransport) -> ScmClient {
    t.respond(200, &token_body("tok-1", 900))
        .respond(200, &folders(&["s1"]))
        .respond(
            200,
            &listing(&[
                json!({"id": FOLDER_ID, "name": "fu", "folder": "Shared", "password": "********"}),
            ]),
        );
    t.respond_snippet(
        "local-users",
        200,
        &listing(&[
            json!({"id": SNIPPET_ID, "name": "su", "snippet": "s1", "password": "********"}),
        ]),
    );
    ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new())).with_stored_secrets(true)
}

fn by_id(t: &FakeTransport) -> Vec<String> {
    t.all_requests()
        .into_iter()
        .map(|r| r.url)
        .filter(|u| u.contains(FOLDER_ID) || u.contains(SNIPPET_ID))
        .collect()
}

/// An export that keeps secrets reads the masked password of a local user
/// by id, in a folder and in a snippet.
#[test]
fn revpull_an_export_reads_a_masked_secret_by_id_in_a_folder_and_in_a_snippet() {
    let t = FakeTransport::default();
    let mut client = masked_users(&t);
    t.respond(
        200,
        &json!({"id": FOLDER_ID, "name": "fu", "password": HASH}).to_string(),
    )
    .respond(
        200,
        &json!({"id": SNIPPET_ID, "name": "su", "password": HASH}).to_string(),
    );
    let pulled = pull(
        &mut client,
        "0",
        &[],
        &wanted(&["local-users"]),
        Purpose::Export { previous: None },
    )
    .unwrap();
    let asked = by_id(&t);
    assert_eq!(asked.len(), 2, "{asked:?}");
    assert!(
        asked[0].contains(FOLDER_ID) && asked[1].contains(SNIPPET_ID),
        "{asked:?}"
    );
    for (dir, _, items) in &pulled.files {
        assert_eq!(items[0]["password"], HASH, "{dir}");
    }
    assert_eq!(pulled.files.len(), 2);
}

/// An import pull that keeps secrets asks for no secret by id, neither for
/// a folder object nor for a snippet object: it hands a hash out as the
/// placeholder anyway.
#[test]
fn revpull_an_import_pull_reads_no_secret_by_id() {
    let t = FakeTransport::default();
    let mut client = masked_users(&t);
    let pulled = pull(
        &mut client,
        "0",
        &[],
        &wanted(&["local-users"]),
        Purpose::Import,
    )
    .unwrap();
    assert_eq!(by_id(&t), Vec::<String>::new());
    assert_eq!(pulled.files.len(), 2);
}

/// A listing of a collection no tenant was seen to answer that is read and
/// cannot be shaped (a tag value whose tag no listing holds) is left out
/// with a warning and no file, and the collections after it are still
/// asked, because it is not the first collection of its API.
#[test]
fn revpull_a_listing_that_cannot_be_shaped_is_left_out_and_the_rest_is_still_asked() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900))
        .respond(200, &folders(&[]));
    for _ in client::EXPORT_PATHS {
        t.respond(200, &listing(&[]));
    }
    t.respond_api("tls-protect", 200, r#"{"count": 0, "tags": []}"#)
        .respond_api("tls-protect", 200, r#"{"policies": []}"#)
        .respond_api(
            "tls-protect",
            200,
            r#"{"count": 1, "values": [{"id": "00000000-0000-4000-8000-000000000520",
                "tagId": "00000000-0000-4000-8000-000000000599", "value": "v"}]}"#,
        );
    let mut client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
    let all = Wanted::for_export(client::default_collections().collect());
    let pulled = pull(
        &mut client,
        "0",
        &[],
        &all,
        Purpose::Export { previous: None },
    )
    .unwrap();
    let warning = pulled
        .tenant_warnings
        .iter()
        .find(|w| w.starts_with("warning: tenant tls-protect/tag-values is left out"))
        .unwrap_or_else(|| panic!("{:#?}", pulled.tenant_warnings));
    assert!(
        warning.contains("by an id its listing does not hold"),
        "{warning}"
    );
    let entry = pulled.manifest.tenant_entry("tls-protect").unwrap();
    assert_eq!(entry.collections.len(), 9);
    assert!(entry.unavailable.iter().any(|u| u == "tag-values"));
    assert!(!entry
        .unavailable
        .iter()
        .any(|u| u == "tags" || u == "issuer-policies"));
    let dir = snapshot::tenant_dir("tls-protect");
    let held: Vec<&str> = pulled
        .files
        .iter()
        .filter(|(d, _, _)| *d == dir)
        .map(|(_, c, _)| *c)
        .collect();
    assert_eq!(held, ["tags", "issuer-policies"]);
    assert_eq!(t.api_requests("tls-protect").len(), 9);
}
