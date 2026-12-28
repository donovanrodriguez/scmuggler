use super::*;
use crate::json::json;

const SECRETS: &[&str] = &["server.secret"];

/// A text that holds a secret in the plain form shows none of its hex.
#[test]
fn rev58_mut_a_plain_secret_in_a_text_is_masked_with_its_hex() {
    let secret = plain("hunter2-hunter2");
    let hex = secret.strip_prefix(PLAIN_PREFIX).unwrap();
    let shown = masked_text(&format!("value {secret} is invalid"));
    assert!(!shown.contains(hex) && !shown.contains("scmx1"), "{shown}");
    assert_eq!(shown, format!("value {SECRET_SHOWN} is invalid"));
}

/// At a secret path of a converted snapshot only what `convert` writes
/// stays: a typed text, a password hash, and a stored form go.
#[test]
fn rev58_mut_a_converted_side_keeps_only_what_convert_writes_at_a_secret_path() {
    let kept = plain("fine");
    let hash = format!("$5$salt${}", "b".repeat(43));
    let mut v = json!({"name": "x", "server": [
            {"name": "a", "secret": (kept.clone())},
            {"name": "b", "secret": "typed-by-hand"},
            {"name": "c", "secret": (hash)},
            {"name": "d", "secret": (format!("-AQ=={}", "A".repeat(72)))}]});
    converted_only(&mut v, SECRETS);
    assert_eq!(v["server"][0]["secret"], kept.as_str());
    for i in 1..4 {
        assert_eq!(v["server"][i]["secret"], SECRET_PLACEHOLDER, "{i}");
    }
}

/// A passphrase in the runtime form of a key file is no content of a
/// converted snapshot, wherever it sits.
#[test]
fn rev58_mut_a_converted_side_hands_out_no_supplied_passphrase() {
    let typed = supplied("typed");
    let mut v = json!({"name": "x", "description": (typed.clone()),
            "server": [{"name": "a", "secret": (typed)}]});
    converted_only(&mut v, SECRETS);
    assert_eq!(v["description"], HIDDEN_TEXT);
    assert_eq!(v["server"][0]["secret"], SECRET_PLACEHOLDER);
    let mut bare = json!({"description": (supplied("typed"))});
    converted_only(&mut bare, &[]);
    assert_eq!(bare["description"], HIDDEN_TEXT);
}

/// A plain secret in a list outside the secret paths is found, and one
/// at a secret path inside a list is none.
#[test]
fn rev58_mut_a_plain_secret_in_a_list_outside_the_secret_paths_is_found() {
    let outside = json!({"name": "x", "tag": ["a", (plain("oops"))]});
    assert!(plain_outside_secrets(&outside, SECRETS));
    let placed = json!({"name": "x", "tag": ["a"],
            "server": [{"name": "a", "secret": (plain("fine"))}]});
    assert!(!plain_outside_secrets(&placed, SECRETS));
}
