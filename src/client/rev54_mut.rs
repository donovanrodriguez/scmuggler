use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::json::json;

const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
const KEY: &str =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\nBBBB\n-----END ENCRYPTED PRIVATE KEY-----";

fn client(t: &FakeTransport) -> ScmClient {
    ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new())).with_stored_secrets(true)
}

fn certs() -> &'static Collection {
    collection_named("certificates").unwrap().1
}

fn b64(text: &str) -> String {
    crate::http::base64_encode(text.as_bytes())
}

/// A `public_key` that is no PEM certificate and an empty passphrase
/// are refused, and a passphrase of 31 characters is the longest one
/// that is taken.
#[test]
fn rev54_mut_an_import_needs_a_pem_certificate_and_a_passphrase_of_1_to_31() {
    let keyed = certs().secret.keyed.unwrap();
    let with = |pass: &str| json!({"name": "a", "public_key": PEM, "private_key": KEY, "passphrase": pass});
    assert_eq!(keyed.refusal(&with(&"p".repeat(31))), None);
    assert_eq!(keyed.refusal(&with("p")), None);
    assert!(keyed.refusal(&with(&"p".repeat(32))).is_some());
    assert_eq!(
        keyed.refusal(&with("")),
        Some("the passphrase of the private key is empty or too long")
    );
    for public in [json!("MIIBraw"), json!(""), json!(7), json!(null)] {
        let cert = json!({"name": "a", "public_key": public});
        assert_eq!(
            keyed.refusal(&cert),
            Some("the object holds no certificate in PEM form"),
            "{cert}"
        );
    }
    let t = FakeTransport::default();
    let raw = json!({"name": "a", "public_key": "MIIBraw"});
    let e = client(&t).create(certs(), "Shared", &raw).unwrap_err();
    assert!(e.to_string().contains("no certificate in PEM form"), "{e}");
    // At a secret path only scmuggler's own passphrase form is sent.
    let e = client(&t).create(certs(), "Shared", &with("")).unwrap_err();
    assert!(e.to_string().contains("secret field"), "{e}");
    assert!(t.all_requests().is_empty(), "something was sent");
}

/// A certificate of a snippet is imported with `snippet` in the body,
/// and each PEM text is sent without the whitespace around it and
/// with one line end.
#[test]
fn rev54_mut_an_import_into_a_snippet_names_it_and_trims_the_pem_texts() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900)).respond(200, "{}");
    let cert = json!({"name": "a", "public_key": (format!("\n  {PEM}\n\n")),
                          "private_key": (format!("{KEY}\n")), "passphrase": "scmk1-0123456789abcdef01234567"});
    client(&t)
        .create_in(certs(), Container::Snippet("snip"), &cert)
        .unwrap();
    let reqs = t.requests();
    assert_eq!(reqs.len(), 2);
    assert!(
        reqs[1].url.ends_with("/certificates:import"),
        "{}",
        reqs[1].url
    );
    assert_eq!(
        json::parse_bytes(&reqs[1].body).unwrap(),
        json!({"name": "a", "snippet": "snip", "format": "pem",
                   "certificate_file": (b64(&format!("{PEM}\n"))),
                   "key_file": (b64(&format!("{KEY}\n"))), "passphrase": "scmk1-0123456789abcdef01234567"})
    );
}

/// An import the API refuses is an error with its status, and an
/// answer of HTTP 200 without a JSON object is still a create.
#[test]
fn rev54_mut_a_refused_import_is_an_error_and_an_empty_answer_is_none() {
    let cert = json!({"name": "a", "public_key": PEM});
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900)).respond(
        400,
        r#"{"_errors": [{"code": "API_I00013", "message": "certificate_file is invalid"}]}"#,
    );
    let e = client(&t).create(certs(), "Shared", &cert).unwrap_err();
    assert!(
        matches!(e, ClientError::Status { status: 400, .. }),
        "{e:?}"
    );
    assert!(e.to_string().contains("certificate_file is invalid"), "{e}");
    for body in ["", "[]", "done"] {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900)).respond(200, body);
        let stored = client(&t).create(certs(), "Shared", &cert).unwrap();
        assert_eq!(stored, json!({}), "{body}");
    }
}

/// A refusal that repeats the import request shows neither the
/// passphrase, also one that is not in scmuggler's own form, nor the
/// base64 of the key file.
#[test]
fn rev54_mut_an_answer_that_echoes_an_import_shows_no_key_and_no_passphrase() {
    let pass = "scmk1-0123456789abcdef01234567";
    let cert = json!({"name": "a", "public_key": PEM, "private_key": KEY, "passphrase": pass});
    let key_file = b64(&format!("{KEY}\n"));
    for echoed in [pass.to_string(), key_file.clone()] {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(400, &format!("value {echoed} is invalid"));
        let e = client(&t).create(certs(), "Shared", &cert).unwrap_err();
        assert!(matches!(e, ClientError::KeyRefused(_)), "{e:?}");
        let text = format!("{e} {e:?}");
        assert!(!text.contains(pass) && !text.contains(&key_file), "{text}");
        assert!(text.contains("<hidden>"), "{text}");
    }
}

/// A key block that any write carries is hidden in a refusal that
/// repeats it in another spelling than the one it was sent in, as a
/// stored secret is.
#[test]
fn rev54_mut_an_answer_that_echoes_a_key_block_percent_encoded_shows_none() {
    let (_, addresses) = collection_named("addresses").unwrap();
    let object = json!({"name": "a", "fqdn": "a.example.com", "description": KEY});
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900)).respond(
        400,
        &format!("value {} is invalid", crate::http::percent_encode(KEY)),
    );
    let e = client(&t).create(addresses, "Shared", &object).unwrap_err();
    assert!(matches!(e, ClientError::Status { .. }), "{e:?}");
    let text = format!("{e} {e:?}");
    assert!(!text.contains("BBBB"), "{text}");
}
