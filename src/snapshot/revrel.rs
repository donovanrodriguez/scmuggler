//! Review of the fixes of 2026-12-29: `hidden_urls` and
//! `carries_secrets_of`. Controls and mutation killers, which pass.
use super::*;
use crate::json::json;

const EDL: &[&str] = &["type.ip.auth.password", "type.*.url@url"];
const HIDDEN: &str = SECRET_PLACEHOLDER;

fn radius() -> &'static crate::client::Collection {
    crate::client::collection_named("radius-server-profiles")
        .unwrap()
        .1
}

/// Which texts `hidden_urls` gives: every text in the plain form at an
/// `@url` path, with or without a scheme, a text with a scheme at any
/// other secret path, and nothing that is not in the plain form.
#[test]
fn revrel_ok_the_hidden_urls_are_the_plain_texts_at_url_paths_and_urls_elsewhere() {
    let list = |url: &str, password: &str| json!({"name": "feed", "type": {"ip": {"url": url, "auth": {"password": password}}}});
    let url = "https://u:p@lists.example/x";
    let got = hidden_urls(&list(&plain(url), &plain("pw")), EDL);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got.get("type.ip.url").map(String::as_str), Some(url));
    // Without a scheme it is still what the object fetches.
    let got = hidden_urls(&list(&plain("lists.example/x?token=abcdefgh"), HIDDEN), EDL);
    assert_eq!(
        got.get("type.ip.url").map(String::as_str),
        Some("lists.example/x?token=abcdefgh")
    );
    // A URL in the place of a password is named too; a password is not.
    let got = hidden_urls(&list("https://lists.example/x", &plain("ftp://h/x")), EDL);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(
        got.get("type.ip.auth.password").map(String::as_str),
        Some("ftp://h/x")
    );
    // A URL that is shown, a placeholder, and a stored secret are none.
    let stored = "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
    assert!(hidden_urls(&list("https://lists.example/x", stored), EDL).is_empty());
    assert!(hidden_urls(&list(HIDDEN, HIDDEN), EDL).is_empty());
    assert!(hidden_urls(&list(url, HIDDEN), &[]).is_empty());
}

fn profile(servers: &[(&str, &str)]) -> Value {
    let servers: Vec<Value> = servers
        .iter()
        .map(|(name, secret)| json!({"name": (*name), "secret": (*secret)}))
        .collect();
    json!({"name": "r", "server": (Value::Array(servers))})
}

fn carries(old: &Value, new: &Value, c: &crate::client::Collection) -> bool {
    carries_secrets_of(old, new, c.secret.paths, &|v| c.holds_unsendable_secret(v))
}

/// `carries_secrets_of`, case by case, for the servers of a RADIUS profile.
#[test]
fn revrel_ok_a_body_carries_the_secrets_of_another_only_place_by_place() {
    let c = radius();
    let given = plain("the real secret");
    let stored = "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
    let one = profile(&[("s1", HIDDEN)]);
    let two = profile(&[("s1", HIDDEN), ("s2", HIDDEN)]);
    // A text in the plain form and a stored secret are carried.
    assert!(carries(&one, &profile(&[("s1", &given)]), c));
    assert!(carries(&one, &profile(&[("s1", stored)]), c));
    assert!(carries(
        &two,
        &profile(&[("s1", &given), ("s2", stored)]),
        c
    ));
    // Nothing a request can carry, in any place: not carried.
    assert!(!carries(&one, &profile(&[("s1", HIDDEN)]), c));
    assert!(!carries(&one, &profile(&[("s1", "typed by hand")]), c));
    assert!(!carries(&one, &profile(&[]), c));
    // One of two places, and a secret under another name: not carried.
    assert!(!carries(&two, &profile(&[("s1", &given)]), c));
    assert!(!carries(
        &two,
        &profile(&[("s1", &given), ("s2", HIDDEN)]),
        c
    ));
    assert!(!carries(&one, &profile(&[("s9", &given)]), c));
    // More than the tenant holds is fine.
    assert!(carries(
        &one,
        &profile(&[("s1", &given), ("s2", &given)]),
        c
    ));
}

/// A password in the form scmuggler makes, typed at the snapshot's place,
/// is nothing a request carries in an update, so it carries no secret.
#[test]
fn revrel_ok_a_made_password_carries_no_secret() {
    let users = crate::client::collection_named("local-users").unwrap().1;
    let user = |password: &str| json!({"name": "u", "password": password});
    let made = "scmp1-0123456789abcdef0123456789abcdef";
    assert!(is_new_password(&Value::from(made)));
    assert!(!carries(&user("********"), &user(made), users));
    assert!(!carries(&user(HIDDEN), &user(made), users));
}
