//! Review of the migration fixes of 2026-12-29: the replace that follows
//! the create of settings their folder names when the answer does not
//! hold what was sent. Tests named `revmig_ok_*` pin what the change
//! does; the others are findings and fail until the code is changed.

use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::http::{Method, Request};
use crate::json::json;

const SETTINGS: &str = "/config/security/v1/ssl-decryption-settings";

fn client(t: &FakeTransport) -> ScmClient {
    t.respond(200, &token_body("tok-1", 900));
    ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
}

fn of(name: &str) -> &'static Collection {
    collection_named(name).unwrap().1
}

fn text(r: &Request) -> String {
    String::from_utf8_lossy(&r.body).to_string()
}

fn trust() -> Value {
    json!({"ssl_decrypt": {"forward_trust_certificate": {"rsa": "My-CA"},
        "trusted_root_CA": ["a", "b"]}})
}

/// The answer to the create holds the server's content: the same body
/// follows as a `PUT`, with the folder under the name that was sent, no
/// query, and without a repeat.
#[test]
fn revmig_ok_settings_created_with_other_content_are_sent_again_as_a_replace() {
    let t = FakeTransport::default();
    let mut c = client(&t);
    t.respond_shaped(
        201,
        r#"{"folder": "Prisma Access", "snippet": "default",
            "ssl_decrypt": {"forward_trust_certificate": {"rsa": "Forward-Trust-CA"},
                "trusted_root_CA": ["a", "b"]}}"#,
    );
    t.respond_shaped(200, r#"{"status": "ok"}"#);
    let stored = c
        .create_in(
            of("ssl-decryption-settings"),
            Container::Folder("Prisma Access"),
            &trust(),
        )
        .unwrap();
    assert_eq!(stored["snippet"], json!("default"));
    let sent = t.shaped_requests();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].method, Method::Post);
    assert_eq!(sent[1].method, Method::Put);
    assert_eq!(
        sent[1].url,
        format!("https://api.strata.paloaltonetworks.com{SETTINGS}")
    );
    assert_eq!(text(&sent[1]), text(&sent[0]));
    assert!(text(&sent[1]).contains(r#""folder":"Prisma Access""#));
    assert!(!sent[1].retry_safe);
}

/// A key the answer lacks, and a value inside a list that differs, are
/// content that was not stored too.
#[test]
fn revmig_ok_a_missing_key_or_another_list_counts_as_not_stored() {
    for answer in [
        r#"{"folder": "Prisma Access"}"#,
        r#"{"folder": "Prisma Access", "ssl_decrypt": {"trusted_root_CA": ["a", "b"]}}"#,
        r#"{"folder": "Prisma Access", "ssl_decrypt": {
            "forward_trust_certificate": {"rsa": "My-CA"}, "trusted_root_CA": ["a"]}}"#,
        r#"{"folder": "Prisma Access", "ssl_decrypt": "x"}"#,
    ] {
        let t = FakeTransport::default();
        let mut c = client(&t);
        t.respond_shaped(201, answer);
        t.respond_shaped(200, "{}");
        c.create_in(
            of("ssl-decryption-settings"),
            Container::Folder("Prisma Access"),
            &trust(),
        )
        .unwrap();
        let methods: Vec<Method> = t.shaped_requests().iter().map(|r| r.method).collect();
        assert_eq!(methods, [Method::Post, Method::Put], "{answer}");
    }
}

/// The answer holds what was sent: nothing follows, also when the
/// server names the folder otherwise, adds keys of its own at any
/// depth, and for `autoscale`.
#[test]
fn revmig_ok_settings_stored_as_sent_get_no_second_request() {
    let t = FakeTransport::default();
    let mut c = client(&t);
    t.respond_shaped(
        201,
        r#"{"folder": "Shared", "snippet": "default", "id": "x",
            "ssl_decrypt": {"forward_trust_certificate": {"rsa": "My-CA", "ecdsa": "E"},
                "trusted_root_CA": ["a", "b"], "more": 1}}"#,
    );
    c.create_in(
        of("ssl-decryption-settings"),
        Container::Folder("Prisma Access"),
        &trust(),
    )
    .unwrap();
    assert_eq!(t.shaped_requests().len(), 1);
    t.respond_shaped(
        201,
        r#"{"folder": "Prisma Access", "id": "x", "virtualization": {}}"#,
    );
    c.create_in(
        of("autoscale"),
        Container::Folder("Prisma Access"),
        &json!({"virtualization": {}}),
    )
    .unwrap();
    assert_eq!(t.shaped_requests().len(), 2);
}

/// Only settings that their folder names are sent again: any other
/// collection takes the answer to its create as it is.
#[test]
fn revmig_ok_no_other_collection_is_sent_again() {
    let t = FakeTransport::default();
    let mut c = client(&t);
    t.respond(201, r#"{"id": "x", "name": "a", "folder": "Shared"}"#);
    c.create_in(
        of("addresses"),
        Container::Folder("Shared"),
        &json!({"name": "a", "ip_netmask": "10.0.0.1/32"}),
    )
    .unwrap();
    let writes: Vec<Method> = t
        .all_requests()
        .iter()
        .filter(|r| r.url.contains("/config/"))
        .map(|r| r.method)
        .collect();
    assert_eq!(writes, [Method::Post]);
}

/// Finding 5. The `POST` answered 201, so the settings exist, with the
/// server's content. When the `PUT` that follows is refused, `create_in`
/// returns the error of the `PUT`, whose outcome reads "not applied":
/// the report of the apply then says that the create failed and was not
/// applied, while the folder holds new settings.
#[test]
fn revmig_a_refused_replace_after_the_create_is_not_reported_as_nothing_applied() {
    let t = FakeTransport::default();
    let mut c = client(&t);
    t.respond_shaped(201, r#"{"folder": "Prisma Access", "snippet": "default"}"#);
    t.respond_shaped(
        400,
        r#"{"_errors":[{"code":"API_I00013","message":"refused"}]}"#,
    );
    let err = c
        .create_in(
            of("ssl-decryption-settings"),
            Container::Folder("Prisma Access"),
            &trust(),
        )
        .unwrap_err();
    assert_ne!(
        err.write_outcome(),
        WriteOutcome::NotApplied,
        "the create was applied and the error says it was not: {err}"
    );
}

/// Finding 6. `put_in_folder` creates the settings with a `POST` when
/// its `PUT` finds none (item 69). That `POST` is the request the live
/// fact of 2026-12-29 is about: it can store the server's content and
/// not the body. `create_in` now checks the answer and sends the body
/// again; this path does not, so the update of settings a folder only
/// seems to hold still ends with the server's defaults.
#[test]
fn revmig_settings_created_after_a_put_found_none_are_checked_too() {
    let t = FakeTransport::default();
    let mut c = client(&t);
    t.respond_shaped(404, r#"{"_errors":[{"message":"No object to edit"}]}"#);
    t.respond_shaped(
        201,
        r#"{"folder": "Prisma Access", "snippet": "default",
            "ssl_decrypt": {"forward_trust_certificate": {"rsa": "Forward-Trust-CA"}}}"#,
    );
    t.respond_shaped(200, "{}");
    c.put_in_folder(of("ssl-decryption-settings"), "Prisma Access", &trust())
        .unwrap();
    let methods: Vec<Method> = t.shaped_requests().iter().map(|r| r.method).collect();
    assert_eq!(methods, [Method::Put, Method::Post, Method::Put]);
}
