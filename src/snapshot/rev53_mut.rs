use super::*;
use crate::json::json;

const STORED: &str =
    "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

/// The scheme of a hash is one to three letters or digits, its body
/// may hold a comma, the whole is 30 to 512 characters, and a text
/// that goes on after the hash is no hash.
#[test]
fn rev53_mut_the_bounds_of_a_password_hash() {
    let body = |n: usize| "a".repeat(n);
    let is = |text: String| is_password_hash(&Value::from(text));
    assert!(is(format!("$y${}", body(40))), "a letter as the scheme");
    assert!(is(format!("$2a${}", body(40))), "letters and digits");
    assert!(is(format!("$abc${}", body(40))), "three characters");
    assert!(!is(format!("$abcd${}", body(40))), "four characters");
    assert!(
        is(format!("$7$m=65536,t=3,p=4${}", body(30))),
        "a comma in the parameters"
    );
    assert!(!is(format!("$5${}", body(26))), "29 characters");
    assert!(is(format!("$5${}", body(27))), "30 characters");
    assert!(is(format!("$5${}", body(509))), "512 characters");
    assert!(!is(format!("$5${}", body(510))), "513 characters");
    assert!(!is(format!("$5${} and more", body(40))), "text after it");
    assert!(!is(format!("$5${}\n", body(40))), "a line end after it");
}

/// A value that is already in a kept form stays as it is, and a list
/// at a secret path stays a list with a token per member.
#[test]
fn rev53_mut_a_disguise_leaves_a_kept_form_and_keeps_a_list_a_list() {
    let hash = format!("$5$salt${}", "b".repeat(43));
    let v = json!({"name": "n", "key": STORED, "hash": (hash.clone()),
                       "keys": ["one", null, "two", "one"]});
    let d = disguised(&v, &["key", "hash", "keys"]);
    assert_eq!(d["key"], STORED);
    assert_eq!(d["hash"], hash.as_str());
    let keys = d["keys"].as_array().expect("still a list");
    assert_eq!(keys.len(), 4, "{d}");
    assert_eq!(keys[1], Value::Null);
    assert!(
        is_stored_secret(&keys[0]) && is_stored_secret(&keys[2]),
        "{d}"
    );
    assert_ne!(keys[0], keys[2]);
    assert_eq!(keys[0], keys[3]);
    assert!(!d.to_string().contains("one") && !d.to_string().contains("two"));
}
