use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::json::json;

const ID: &str = "11111111-2222-3333-4444-555555555555";
const ID2: &str = "11111111-2222-3333-4444-666666666666";
const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
const OLD_KEY: &str =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\nOLD\n-----END ENCRYPTED PRIVATE KEY-----";
const NEW_KEY: &str =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\nNEW\n-----END ENCRYPTED PRIVATE KEY-----";
const OLD_PASS: &str = "scmk1-000000000000000000000000";
const NEW_PASS: &str = "scmk1-111111111111111111111111";

fn client(t: &FakeTransport) -> ScmClient {
    ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
}

fn certs() -> &'static Collection {
    client::collection_named("certificates").unwrap().1
}

/// An object without an id or with an id that is no UUID, and a
/// collection without keys, cost no request and stay as listed.
#[test]
fn rev54_mut_only_an_object_with_a_uuid_is_asked_for_its_key() {
    let listed = vec![
        json!({"id": "not-a-uuid", "name": "odd-id", "public_key": PEM}),
        json!({"name": "no-id", "public_key": PEM}),
    ];
    let t = FakeTransport::default();
    let mut keys = KeysRead::new(false).unwrap();
    let mut items = listed.clone();
    keys.read(&mut client(&t), certs(), &mut items, &|_| false)
        .unwrap();
    assert_eq!(items, listed);
    let (_, tags) = client::collection_named("tags").unwrap();
    let mut items = vec![json!({"id": ID, "name": "t"})];
    keys.read(&mut client(&t), tags, &mut items, &|_| false)
        .unwrap();
    assert_eq!(items, [json!({"id": ID, "name": "t"})]);
    assert!(t.all_requests().is_empty(), "{:?}", t.all_requests());
    assert!(keys.warnings().is_empty());
}

/// An export the API refuses with HTTP 400 leaves the object as
/// listed, is not asked again, and is counted once per object in one
/// warning. Any other failure ends the read.
#[test]
fn rev54_mut_a_refused_key_export_is_counted_and_another_failure_is_an_error() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900))
        .respond(
            400,
            r#"{"_errors": [{"code": "API_I00013", "message": "not exportable"}]}"#,
        )
        .respond(
            400,
            r#"{"_errors": [{"code": "API_I00013", "message": "not exportable"}]}"#,
        );
    let mut c = client(&t);
    let mut keys = KeysRead::new(false).unwrap();
    let listed = vec![json!({"id": ID, "name": "a", "public_key": PEM})];
    for _ in 0..2 {
        let mut items = listed.clone();
        keys.read(&mut c, certs(), &mut items, &|_| false).unwrap();
        assert_eq!(items, listed);
    }
    assert_eq!(t.requests().len(), 2, "{:?}", t.requests());
    assert_eq!(
        keys.warnings(),
        [
            "warning: the API refused to export 1 object(s) of certificates; each is in this \
              snapshot without its private key"
        ]
    );
    let mut items = vec![json!({"id": ID2, "name": "b", "public_key": PEM})];
    keys.read(&mut c, certs(), &mut items, &|_| false).unwrap();
    assert_eq!(keys.warnings().len(), 1);
    assert!(keys.warnings()[0].contains("export 2 object(s) of certificates"));

    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900))
        .respond(500, r#"{"_errors": [{"code": "E", "message": "no"}]}"#);
    let mut keys = KeysRead::new(false).unwrap();
    let mut items = listed.clone();
    let e = keys
        .read(&mut client(&t), certs(), &mut items, &|_| false)
        .unwrap_err();
    assert!(
        format!("{e:#}").contains("export the key of one object of certificates"),
        "{e:#}"
    );
    assert!(keys.warnings().is_empty());
}

fn cert(name: &str, key: &str, pass: &str) -> Value {
    json!({"name": name, "folder": "All", "public_key": PEM,
               "private_key": key, "passphrase": pass})
}

/// The certificates file of folder `All` after `reuse_keys` ran with a
/// previous snapshot that holds `before`.
fn reused(case: &str, before: &[Value], now: Vec<Value>) -> Vec<Value> {
    let base = crate::scratch::Scratch::new(&format!("rev54-mut-reuse-{case}"));
    snapshot::write_collection(&base.join("All"), "certificates", before).unwrap();
    let mut files = vec![("All".to_string(), "certificates", now)];
    reuse_keys(&base, &mut files, &Default::default());
    files.remove(0).2
}

/// The key and passphrase of the previous snapshot are kept only for
/// the certificate of the same name, folder, snippet, and PEM text,
/// and only when what the previous snapshot holds is a key block with
/// a passphrase of scmuggler.
#[test]
fn rev54_mut_a_key_is_reused_only_for_the_same_certificate_and_a_sound_pair() {
    let new = || cert("a", NEW_KEY, NEW_PASS);
    let old = cert("a", OLD_KEY, OLD_PASS);
    let same = reused("same", std::slice::from_ref(&old), vec![new()]);
    assert_eq!(same, std::slice::from_ref(&old));

    let with = |key: &str, value: Value| {
        let mut changed = old.clone();
        changed
            .as_object_mut()
            .unwrap()
            .insert(key.to_string(), value);
        changed
    };
    let others = [
        ("name", with("name", json!("b"))),
        ("folder", with("folder", json!("Mid"))),
        ("snippet", with("snippet", json!("s"))),
        ("pem", with("public_key", json!(PEM.replace('A', "C")))),
        ("key", with("private_key", json!("typed by hand"))),
        ("pass", with("passphrase", json!("typed by hand"))),
    ];
    for (case, before) in others {
        assert_eq!(reused(case, &[before], vec![new()]), [new()], "{case}");
    }
}

/// A certificate that now has no key gets none from the previous
/// snapshot, also when another certificate of the file has one.
#[test]
fn rev54_mut_a_certificate_without_a_key_gets_none_from_the_previous_snapshot() {
    let bare = json!({"name": "a", "folder": "All", "public_key": PEM});
    let before = [cert("a", OLD_KEY, OLD_PASS), cert("z", OLD_KEY, OLD_PASS)];
    let after = reused(
        "bare",
        &before,
        vec![bare.clone(), cert("z", NEW_KEY, NEW_PASS)],
    );
    assert_eq!(after, [bare, cert("z", OLD_KEY, OLD_PASS)]);
}

/// The settings a folder holds as its own lose the `snippet` key the
/// API lists them with; a copy of the snippet's settings keeps it.
#[test]
fn the_own_settings_of_a_folder_are_no_copy_of_a_snippet() {
    let attached = ["default".to_string()];
    let mut own = json!({"folder": "Mid", "snippet": "default", "ssl_decrypt": {}});
    snapshot::own_settings(&mut own, "Mid", &[]);
    assert_eq!(own, json!({"folder": "Mid", "ssl_decrypt": {}}));
    let mut inherited = json!({"folder": "All", "snippet": "default", "ssl_decrypt": {}});
    let before = inherited.clone();
    snapshot::own_settings(&mut inherited, "Mid", &[]);
    assert_eq!(inherited, before);
    let mut of_snippet = json!({"folder": "All", "snippet": "default", "ssl_decrypt": {}});
    snapshot::own_settings(&mut of_snippet, "All", &attached);
    assert_eq!(of_snippet, before);
    let mut plain = json!({"folder": "Mid", "ssl_decrypt": {}});
    snapshot::own_settings(&mut plain, "Mid", &attached);
    assert_eq!(plain, json!({"folder": "Mid", "ssl_decrypt": {}}));
}
