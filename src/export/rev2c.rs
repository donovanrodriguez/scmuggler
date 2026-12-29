//! Second review (2c) of the fix passes of items 54, 67, and 76, for the
//! export: what a re-export or a narrow export records and keeps.
//! A test without `ok` in its name fails as long as its finding stands.

use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::json::json;

const ID: &str = "11111111-2222-4333-8444-555555555555";
const RULE: &str = "11111111-2222-4333-8444-666666666666";
const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
const KEY: &str =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\nBBBB\n-----END ENCRYPTED PRIVATE KEY-----";

fn scratch(name: &str) -> crate::scratch::Scratch {
    crate::scratch::Scratch::new(name)
}

fn listing(folders: &[(&str, &str, &[&str])]) -> String {
    let data: Vec<Value> = folders
        .iter()
        .map(|(name, parent, snippets)| {
            let snippets: Vec<Value> = snippets.iter().map(|s| Value::from(*s)).collect();
            json!({"name": (*name), "parent": (*parent), "type": "container",
                   "snippets": snippets})
        })
        .collect();
    let total = data.len();
    json!({"data": data, "limit": 200, "offset": 0, "total": total}).to_string()
}

/// A client that answers the token request and the folders listing.
fn client_for(listing: &str) -> (ScmClient, FakeTransport) {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    t.respond(200, listing);
    let client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
    (client, t)
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Finding 1 (item 76, second fix pass). `forget_unserved` takes a
/// collection the tenant does not serve out of what the snippet directories
/// hold. When that leaves nothing, the list is empty, and an empty list is
/// how a manifest says "the snippets hold `security-rules` alone" (the form
/// from before item 18). An export of `--collection steering-rules` from a
/// tenant that does not serve them therefore writes a snapshot that claims
/// to hold the security rules of each snippet it names, which it never
/// read: `diff` against the tenant then reads the tenant's snippet rules
/// and prints each as a difference, and `import --collection
/// security-rules` from it plans their deletes.
#[test]
fn rev2c_an_unserved_collection_never_leaves_a_snippet_holding_rules_it_did_not_read() {
    let out = scratch("rev2c-unserved-snippet-rules");
    let (mut client, t) = client_for(&listing(&[("Top", "", &["s"])]));
    t.does_not_serve("steering-rules");
    export_of(&mut client, "0", &out, &[], &["steering-rules"]).unwrap();
    let manifest = snapshot::read_manifest(&out).unwrap();
    assert_eq!(manifest.collections, ["steering-rules"]);
    let held: Vec<String> = manifest
        .snippets
        .iter()
        .filter(|s| !s.exported.is_empty())
        .flat_map(|s| s.held())
        .map(str::to_string)
        .collect();
    assert!(
        !held.contains(&"security-rules".to_string()),
        "the export read no security rule of snippet `s`, and its manifest says the snippet \
         directories hold {held:?}"
    );
    // What a comparison takes the snapshot's snippets to hold.
    let side = crate::diff::Snapshot::open(&out).unwrap();
    let compared: Vec<&str> = side.snippet_collections().iter().map(|c| c.name).collect();
    assert!(
        !compared.contains(&"security-rules"),
        "a diff or an import compares {compared:?} inside the snippets of this snapshot"
    );
}

/// Control for finding 1: next to a collection the tenant serves, the
/// unserved one is taken out and the other stays, and no rule collection
/// appears.
#[test]
fn rev2c_ok_an_unserved_collection_next_to_a_served_one_leaves_the_served_one() {
    let out = scratch("rev2c-ok-unserved-snippet");
    let (mut client, t) = client_for(&listing(&[("Top", "", &["s"])]));
    t.does_not_serve("steering-rules");
    t.respond(
        200,
        &json!({"data": [{"id": ID, "name": "t", "folder": "Top"}], "total": 1}).to_string(),
    );
    export_of(&mut client, "0", &out, &[], &["tags", "steering-rules"]).unwrap();
    let side = crate::diff::Snapshot::open(&out).unwrap();
    let compared: Vec<&str> = side.snippet_collections().iter().map(|c| c.name).collect();
    assert_eq!(compared, ["tags"]);
}

/// Finding 2 (item 67). The mobile user locations answer HTTP 500 for a
/// tenant whose mobile users are not set up, so `unset_answers(&[500])`
/// reads any HTTP 500 of that path as "the folder has none". A passing
/// HTTP 500 of a tenant that has the object is read the same way, and a
/// re-export then replaces a snapshot that holds the locations with one
/// that does not, without an error: a refused collection that the previous
/// snapshot holds stops an export (`was_held`), and this one does not.
#[test]
fn rev2c_a_server_error_never_drops_the_locations_the_snapshot_holds() {
    let out = scratch("rev2c-locations-500");
    let folders = listing(&[("All", "", &[]), ("Mobile Users", "All", &[])]);
    let held = json!({"region": [{"name": "americas", "locations": ["us-east-1"]}]}).to_string();
    let (mut client, t) = client_for(&folders);
    t.respond_shaped_for("mobile-agent-locations", 200, &held);
    export_of(&mut client, "0", &out, &[], &["mobile-agent-locations"]).unwrap();
    let file = out.join("Mobile Users/mobile-agent-locations.yaml");
    assert!(read(&file).contains("us-east-1"));

    let (mut client, t) = client_for(&folders);
    t.respond_shaped_for(
        "mobile-agent-locations",
        500,
        r#"{"_errors":[{"code":"E003","message":"An internal server error occurred"}]}"#,
    );
    let again = export_of(&mut client, "0", &out, &[], &["mobile-agent-locations"]);
    assert!(
        again.is_err() && file.exists(),
        "an HTTP 500 was read as a tenant without locations: the export {} and the file of the \
         previous snapshot {}",
        if again.is_ok() { "succeeded" } else { "failed" },
        if file.exists() { "is there" } else { "is gone" }
    );
}

/// Control for finding 2: a tenant that never had the object is still
/// exported when the path answers HTTP 500.
#[test]
fn rev2c_ok_a_tenant_without_mobile_users_is_exported_past_the_server_error() {
    let out = scratch("rev2c-ok-locations-500");
    let folders = listing(&[("All", "", &[]), ("Mobile Users", "All", &[])]);
    let (mut client, t) = client_for(&folders);
    t.respond_shaped_for("mobile-agent-locations", 500, "{}");
    export_of(&mut client, "0", &out, &[], &["mobile-agent-locations"]).unwrap();
    assert!(!out
        .join("Mobile Users/mobile-agent-locations.yaml")
        .exists());
    // And again into the same directory, which holds no locations.
    let (mut client, t) = client_for(&folders);
    t.respond_shaped_for("mobile-agent-locations", 500, "{}");
    export_of(&mut client, "0", &out, &[], &["mobile-agent-locations"]).unwrap();
}

fn certificate_page() -> String {
    json!({"data": [{"id": ID, "name": "leaf", "folder": "Shared", "public_key": PEM}],
           "limit": 200, "offset": 0, "total": 1})
    .to_string()
}

/// Finding 3 (item 54). A key export the API refuses with HTTP 400, 403,
/// or 404 leaves the certificate in the new snapshot without its key, with
/// a warning. When the snapshot in `--out` holds that key (the same
/// certificate, exported with its key before), the re-export replaces it
/// with a snapshot without the key, and the API gives a key to nobody who
/// lost the right to export it. A passing refusal (a role that lost the
/// export right for a while) so removes a private key from `--out`.
#[test]
fn rev2c_a_refused_key_export_never_drops_the_key_the_snapshot_holds() {
    let out = scratch("rev2c-key-refused");
    let folders = listing(&[("Shared", "", &[])]);
    let (client, t) = client_for(&folders);
    let mut client = client.with_stored_secrets(true);
    t.respond(200, &certificate_page());
    t.respond(
        200,
        &json!({"certificate": (format!("{PEM}\n{KEY}\n"))}).to_string(),
    );
    export_of(&mut client, "0", &out, &[], &["certificates"]).unwrap();
    let file = out.join("Shared/certificates.yaml");
    assert!(read(&file).contains("private_key"), "{}", read(&file));

    let (client, t) = client_for(&folders);
    let mut client = client.with_stored_secrets(true);
    t.respond(200, &certificate_page());
    t.respond(
        403,
        r#"{"_errors":[{"code":"E","message":"refused"}],"_request_id":"x"}"#,
    );
    let again = export_of(&mut client, "0", &out, &[], &["certificates"]);
    let kept = read(&file).contains("private_key");
    assert!(
        again.is_err() || kept,
        "the key export was refused, the export went on, and the private key the snapshot in \
         --out held is gone: {}",
        read(&file)
    );
}

/// Control for finding 3: the same certificate, exported again with its
/// key, keeps the key and passphrase of the previous snapshot.
#[test]
fn rev2c_ok_a_key_that_is_exported_again_keeps_the_bytes_of_the_previous_snapshot() {
    let out = scratch("rev2c-ok-key-again");
    let folders = listing(&[("Shared", "", &[])]);
    let mut texts = Vec::new();
    for _ in 0..2 {
        let (client, t) = client_for(&folders);
        let mut client = client.with_stored_secrets(true);
        t.respond(200, &certificate_page());
        t.respond(
            200,
            &json!({"certificate": (format!("{PEM}\n{KEY}\n"))}).to_string(),
        );
        export_of(&mut client, "0", &out, &[], &["certificates"]).unwrap();
        texts.push(read(&out.join("Shared/certificates.yaml")));
    }
    assert_eq!(texts[0], texts[1]);
}

/// Finding 1 through `diff`: the snapshot of the first test against the
/// tenant it was exported from. The tenant's snippet `s` holds one security
/// rule, which the export never read, and the diff reports it as added.
#[test]
fn rev2c_a_diff_of_such_a_snapshot_against_its_tenant_shows_no_rule_it_never_read() {
    let out = scratch("rev2c-unserved-snippet-diff");
    let folders = listing(&[("Top", "", &["s"])]);
    let (mut client, t) = client_for(&folders);
    t.does_not_serve("steering-rules");
    export_of(&mut client, "0", &out, &[], &["steering-rules"]).unwrap();

    let (tenant, t) = client_for(&folders);
    t.does_not_serve("steering-rules");
    let rule = json!({"id": RULE, "name": "allow-web", "snippet": "s", "action": "allow"});
    for _ in 0..4 {
        t.respond(
            200,
            &json!({"data": (vec![rule.clone()]), "total": 1}).to_string(),
        );
    }
    let mut tenant = Some(tenant);
    let mut connect =
        |_: &str| -> Result<(ScmClient, String)> { Ok((tenant.take().unwrap(), "0".to_string())) };
    let limits = crate::diff::Limits {
        folders: &[],
        exact: false,
        collections: &[],
        snippets: &[],
        leave_out_predefined: false,
    };
    let mut text = Vec::new();
    let a = out.to_str().unwrap().to_string();
    crate::diff::run_listing(&a, "tenant:lab", limits, &mut connect, &mut text, true).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(
        !text.contains("allow-web"),
        "the diff compares snippet security rules the snapshot never read:\n{text}"
    );
}

const REFUSED: &str = include_str!("../../tests/fixtures/api/error-folder-missing-prisma.json");

fn picked(names: &[&str]) -> Vec<&'static Collection> {
    names
        .iter()
        .map(|n| client::collection_named(n).unwrap().1)
        .collect()
}

/// A tenant with the folders `All` and `Colo Connect`, both of which list
/// one tag.
fn two_folders() -> (ScmClient, FakeTransport) {
    let (client, t) = client_for(&listing(&[("All", "", &[]), ("Colo Connect", "All", &[])]));
    for folder in ["All", "Colo Connect"] {
        t.respond(
            200,
            &json!({"data": [{"id": ID, "name": "t", "folder": folder}], "total": 1}).to_string(),
        );
    }
    (client, t)
}

/// Finding 5 (item 72, `everywhere_since`). Until version 0.4 the device
/// context collections were read for `All` alone, so a snapshot of an older
/// version says nothing of them for any other folder: its manifest lists
/// the collection, and the entry of a folder that was never asked names it
/// under no `unavailable`. `diff` knows that (`everywhere_since`), and
/// `was_held` does not: when a folder refuses the collection now (a folder
/// such as `Colo Connect`, which the lab tenant lists and which refuses
/// almost every collection), a re-export into the directory of that older
/// snapshot stops and says the snapshot holds the collection for that
/// folder, which it never did. Every later export into that directory
/// fails the same way.
#[test]
fn rev2c_a_folder_an_older_version_never_asked_does_not_stop_the_re_export() {
    let wanted = Wanted::for_export(picked(&["tags", "device-context-segments"]));
    // What a version before 0.4 wrote: both folders, the collection in the
    // manifest, and no word about it for `Colo Connect`, which it did not
    // ask.
    let (mut client, _) = two_folders();
    let purpose = Purpose::Export { previous: None };
    let mut previous = pull(&mut client, "0", &[], &wanted, purpose)
        .unwrap()
        .manifest;
    previous.tool_version = "0.3.2".to_string();
    assert!(previous.folders.iter().all(|f| f.unavailable.is_empty()));

    let (mut client, t) = two_folders();
    t.respond_shaped_for(
        "device-context-segments",
        200,
        r#"{"data": [], "limit": 200, "offset": 0, "total": 0}"#,
    )
    .respond_shaped_for("device-context-segments", 400, REFUSED);
    let purpose = Purpose::Export {
        previous: Some(&previous),
    };
    let again = pull(&mut client, "0", &[], &wanted, purpose);
    let pulled = again.unwrap_or_else(|e| {
        panic!("the re-export into the snapshot of an older version stops: {e:#}")
    });
    let colo = pulled.manifest.folder("Colo Connect").unwrap();
    assert_eq!(colo.unavailable, ["device-context-segments"]);
}

/// Control for finding 5: a snapshot of this version does hold the
/// collection for that folder, and the refusal stops the re-export.
#[test]
fn rev2c_ok_a_folder_this_version_asked_stops_the_re_export_when_it_refuses() {
    let wanted = Wanted::for_export(picked(&["tags", "device-context-segments"]));
    let (mut client, _) = two_folders();
    let purpose = Purpose::Export { previous: None };
    let previous = pull(&mut client, "0", &[], &wanted, purpose)
        .unwrap()
        .manifest;
    let (mut client, t) = two_folders();
    t.respond_shaped_for(
        "device-context-segments",
        200,
        r#"{"data": [], "limit": 200, "offset": 0, "total": 0}"#,
    )
    .respond_shaped_for("device-context-segments", 400, REFUSED);
    let purpose = Purpose::Export {
        previous: Some(&previous),
    };
    let text = match pull(&mut client, "0", &[], &wanted, purpose) {
        Ok(_) => panic!("the refusal did not stop the re-export"),
        Err(e) => format!("{e:#}"),
    };
    assert!(
        text.contains("the previous snapshot is unchanged"),
        "{text}"
    );
}

/// Finding 1 through `import`: the snapshot of the first test, imported
/// into a tenant whose snippet `s` holds a security rule the export never
/// read. Neither `--collection security-rules` nor `--collection default`
/// may plan the delete of that rule. This also passed before the fix of
/// finding 1: an import reads the tenant for the collections the snapshot
/// holds, so the tenant side held no snippet rule to delete.
#[test]
fn rev2c_an_import_of_such_a_snapshot_plans_no_delete_of_a_snippet_rule_it_never_read() {
    use crate::sim::{Home, Sim};
    let out = scratch("rev2c-unserved-snippet-import");
    let (mut client, t) = client_for(&listing(&[("Top", "", &["s"])]));
    t.does_not_serve("steering-rules");
    export_of(&mut client, "0", &out, &[], &["steering-rules"]).unwrap();

    let sim = Sim::new(&[("Top", "")]);
    sim.add_snippet("s");
    sim.attach("Top", "s");
    let rule = json!({"name": "allow-web", "action": "allow", "from": ["any"], "to": ["any"],
                      "source": ["any"], "destination": ["any"], "source_user": ["any"],
                      "application": ["any"], "service": ["any"], "category": ["any"]});
    sim.seed("security-rules", Home::snippet("s"), &rule);
    for selection in ["security-rules", "default"] {
        let collections = [selection.to_string()];
        let limits = crate::import::Limits {
            map_folders: &[],
            collections: &collections,
            snippets: &[],
            with_predefined: false,
            override_inherited: false,
            use_inherited: false,
            brief: false,
            folders: &[],
            exact_folders: false,
        };
        let mut connect =
            |_: &str| -> Result<(ScmClient, String)> { Ok((sim.client(), "0".to_string())) };
        let (mut plan, mut notices) = (Vec::new(), Vec::new());
        crate::import::run_for(
            "lab",
            out.to_str().unwrap(),
            &limits,
            crate::import::Mode::DryRun,
            &mut connect,
            &mut plan,
            &mut notices,
        )
        .unwrap();
        let plan = String::from_utf8(plan).unwrap();
        assert!(
            !plan.contains("allow-web") && !plan.lines().any(|l| l.starts_with("delete")),
            "--collection {selection}:\n{plan}"
        );
    }
    assert!(sim.written().is_empty());
}
