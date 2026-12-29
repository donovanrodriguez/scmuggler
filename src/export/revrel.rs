//! Review of the fixes of the second export review (`4ed19a3`,
//! `17e0716`): mutation killers.

use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::json::json;

const ID: &str = "11111111-2222-4333-8444-555555555555";
const REFUSED: &str = include_str!("../../tests/fixtures/api/error-folder-missing-prisma.json");

/// A tenant with the folders `All` and `Colo Connect`, both of which list
/// one tag.
fn two_folders() -> (ScmClient, FakeTransport) {
    let folders = [("All", ""), ("Colo Connect", "All")].map(|(name, parent)| {
        json!({"name": name, "parent": parent, "type": "container", "snippets": []})
    });
    let listing = json!({"data": (Value::Array(folders.to_vec())), "limit": 200, "offset": 0,
                         "total": 2});
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    t.respond(200, &listing.to_string());
    let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
    for folder in ["All", "Colo Connect"] {
        t.respond(
            200,
            &json!({"data": [{"id": ID, "name": "t", "folder": folder}], "total": 1}).to_string(),
        );
    }
    (client, t)
}

/// An older version read the device context collections for the root
/// folder, so its snapshot does hold them there: a refusal of the root
/// folder still stops a re-export into that snapshot.
#[test]
fn revrel_ok_the_root_folder_of_an_older_snapshot_still_stops_the_re_export_when_it_refuses() {
    let segments = client::collection_named("device-context-segments")
        .unwrap()
        .1;
    let tags = client::collection_named("tags").unwrap().1;
    let wanted = Wanted::for_export(vec![tags, segments]);
    let (mut client, _) = two_folders();
    let purpose = Purpose::Export { previous: None };
    let mut previous = pull(&mut client, "0", &[], &wanted, purpose)
        .unwrap()
        .manifest;
    previous.tool_version = "0.3.2".to_string();

    let (mut client, t) = two_folders();
    t.respond_shaped_for("device-context-segments", 400, REFUSED)
        .respond_shaped_for(
            "device-context-segments",
            200,
            r#"{"data": [], "limit": 200, "offset": 0, "total": 0}"#,
        );
    let purpose = Purpose::Export {
        previous: Some(&previous),
    };
    let text = match pull(&mut client, "0", &[], &wanted, purpose) {
        Ok(_) => panic!("the refusal of the root folder did not stop the re-export"),
        Err(e) => format!("{e:#}"),
    };
    assert!(
        text.contains("the previous snapshot is unchanged"),
        "{text}"
    );
}

/// The refused parents of a pull as a snapshot records them: by API and
/// collection, each parent once, sorted.
#[test]
fn revrel_ok_refused_parents_are_recorded_once_and_sorted() {
    let refused = |parents: &[&str]| RefusedParents {
        dir: snapshot::tenant_dir("sdwan"),
        collection: "site-waninterfaces",
        key: "site",
        parents: parents.iter().map(|p| p.to_string()).collect(),
    };
    let other = RefusedParents {
        dir: snapshot::tenant_dir("airs-model-security"),
        collection: "rule-instances",
        key: "security_group",
        parents: vec!["g".to_string()],
    };
    let unread = unread_parents(&[refused(&["b", "a"]), other, refused(&["a", "c"])]);
    let place = |api: &str, c: &str| (api.to_string(), c.to_string());
    assert_eq!(unread.len(), 2);
    assert_eq!(
        unread[&place("sdwan", "site-waninterfaces")],
        ["a", "b", "c"]
    );
    assert_eq!(
        unread[&place("airs-model-security", "rule-instances")],
        ["g"]
    );
    assert!(unread_parents(&[]).is_empty());
}

const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
const KEY: &str =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\nBBBB\n-----END ENCRYPTED PRIVATE KEY-----";

/// What tells a certificate in `Unread::keys`.
fn told(item: &Value) -> String {
    let parts = ["name", "folder", "snippet", "public_key"].map(|key| item[key].clone());
    let all = std::iter::once(Value::from("certificates")).chain(parts);
    Value::Array(all.collect()).to_string()
}

/// `reuse_keys` counts only the keys it kept for a refused export, keeps
/// none for a certificate that was not refused or whose public part
/// changed, and keeps the bytes of a key that was exported again without
/// counting it.
#[test]
fn revrel_ok_only_a_refused_key_of_the_same_certificate_is_kept_and_counted() {
    let out = crate::scratch::Scratch::new("revrel-reuse-keys");
    let folders = json!({"data": [{"name": "Shared", "parent": "", "type": "container",
                                   "snippets": []}],
                         "limit": 200, "offset": 0, "total": 1})
    .to_string();
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    t.respond(200, &folders);
    let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
    let mut client = client.with_stored_secrets(true);
    let page = json!({"data": [{"id": ID, "name": "leaf", "folder": "Shared", "public_key": PEM}],
                      "limit": 200, "offset": 0, "total": 1});
    t.respond(200, &page.to_string());
    t.respond(
        200,
        &json!({"certificate": (format!("{PEM}\n{KEY}\n"))}).to_string(),
    );
    export_of(&mut client, "0", &out, &[], &["certificates"]).unwrap();
    let held = snapshot::read_collection_in(&out, "Shared", "certificates")
        .unwrap()
        .unwrap();
    let old = held[0].clone();
    assert!(snapshot::is_key_block(&old["private_key"]), "{old:?}");

    let files = |item: Value| vec![("Shared".to_string(), "certificates", vec![item])];
    let without = |item: &Value| {
        let mut item = item.clone();
        let fields = item.as_object_mut().unwrap();
        fields.remove("private_key");
        fields.remove("passphrase");
        item
    };
    let none = BTreeSet::new();
    let refused = BTreeSet::from([told(&old)]);

    // Exported again under another passphrase: the old bytes, not counted.
    let mut again = old.clone();
    let other = snapshot::key_passphrase(&[7; 12]);
    again
        .as_object_mut()
        .unwrap()
        .insert("passphrase".to_string(), Value::from(other.as_str()));
    let mut new = files(again);
    assert_eq!(keys::reuse_keys(&out, &mut new, &none), 0);
    assert_eq!(new[0].2[0], old);

    // Refused this time: kept and counted.
    let mut new = files(without(&old));
    assert_eq!(keys::reuse_keys(&out, &mut new, &refused), 1);
    assert_eq!(new[0].2[0], old);

    // Without a key and not refused (the certificate lost its key).
    let mut new = files(without(&old));
    assert_eq!(keys::reuse_keys(&out, &mut new, &none), 0);
    assert_eq!(new[0].2[0], without(&old));

    // Refused, and the certificate is another one under the same name.
    let mut replaced = without(&old);
    let other_pem = PEM.replace("AAAA", "CCCC");
    replaced
        .as_object_mut()
        .unwrap()
        .insert("public_key".to_string(), Value::from(other_pem.as_str()));
    let refused_new = BTreeSet::from([told(&replaced)]);
    let mut new = files(replaced.clone());
    assert_eq!(keys::reuse_keys(&out, &mut new, &refused_new), 0);
    assert_eq!(new[0].2[0], replaced);
}

/// An answer that is read as "the folder has none" stops a re-export
/// only when the snapshot in `--out` holds an object there: a file with
/// no object (the form older versions wrote) and a missing file do not.
#[test]
fn revrel_ok_an_unset_answer_stops_only_for_a_file_that_holds_an_object() {
    let out = crate::scratch::Scratch::new("revrel-unset");
    let dir = out.join("Mobile Users");
    std::fs::create_dir_all(&dir).unwrap();
    let unset = [(
        "Mobile Users".to_string(),
        "mobile-agent-locations",
        "Mobile Users".to_string(),
    )];
    assert!(ensure_no_unset_dropped(&out, &unset).is_ok());
    let file = dir.join("mobile-agent-locations.yaml");
    std::fs::write(&file, "[]\n").unwrap();
    assert!(ensure_no_unset_dropped(&out, &unset).is_ok());
    std::fs::write(&file, "- name: settings\n").unwrap();
    let err = ensure_no_unset_dropped(&out, &unset).unwrap_err();
    let text = format!("{err:#}");
    assert!(
        text.contains("holds Mobile Users/mobile-agent-locations"),
        "{text}"
    );
    assert!(text.contains("export to another directory"), "{text}");
    assert!(ensure_no_unset_dropped(&out, &[]).is_ok());
}
