use super::*;
use crate::json::json;

const KEY: &str =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIB\nxyz=\n-----END ENCRYPTED PRIVATE KEY-----";

fn is(text: &str) -> bool {
    is_key_block(&Value::from(text))
}

/// The words before `PRIVATE KEY` are upper-case letters and spaces,
/// at most 32 characters of them.
#[test]
fn rev54_mut_the_label_of_a_key_block_is_short_and_upper_case() {
    let block = |label: &str| {
        format!("-----BEGIN {label}PRIVATE KEY-----\nAA\n-----END {label}PRIVATE KEY-----")
    };
    assert!(is(&block("")));
    assert!(is(&block("RSA ")));
    assert!(is(&block(&format!("{} ", "A".repeat(31)))), "32 characters");
    assert!(
        !is(&block(&format!("{} ", "A".repeat(32)))),
        "33 characters"
    );
    assert!(!is(&block("rsa ")), "lower case");
    assert!(!is(&block("EC-")), "a dash");
    assert!(!is(&block("X\n")), "a line end");
    // A certificate right before a key is no part of the key's label.
    let both = "-----BEGIN A-----\n-----BEGIN PRIVATE KEY-----\nAA\n-----END PRIVATE KEY-----";
    assert!(!is(both));
    assert_eq!(key_block_in(both), Some(&both[18..]));
}

/// A block without its end line, or with an end line that is cut off,
/// reaches to the end of the text, so a key that was cut short is
/// still a secret. Whitespace around a block is no part of it, and a
/// block is at most 64 KiB.
#[test]
fn rev54_mut_a_cut_key_block_reaches_to_the_end_and_a_block_has_a_size() {
    let open = "-----BEGIN PRIVATE KEY-----\nMIIBsecretbody";
    assert!(is(open));
    assert_eq!(key_block_in(&format!("cert\n{open}")), Some(open));
    let out = masked_text(&format!("a {open}"));
    assert_eq!(out, format!("a {SECRET_SHOWN}"));
    let cut = "-----BEGIN PRIVATE KEY-----\nMIIBsecretbody\n-----END PRIVATE KEY";
    assert!(is(cut));
    assert_eq!(masked_text(cut), SECRET_SHOWN);

    assert!(is(&format!("  {KEY}\n")), "a file ends with a line end");
    assert!(!is(&format!("x {KEY}")));

    let sized = |len: usize| {
        let (head, tail) = (
            "-----BEGIN PRIVATE KEY-----\n",
            "\n-----END PRIVATE KEY-----",
        );
        format!("{head}{}{tail}", "A".repeat(len - head.len() - tail.len()))
    };
    assert_eq!(sized(65_536).len(), 65_536);
    assert!(is(&sized(65_536)));
    assert!(!is(&sized(65_537)));
}

/// A passphrase of scmuggler is the prefix and exactly 24 lower-case
/// hex digits: no other letter, no more digits, and nothing after it.
#[test]
fn rev54_mut_the_form_of_a_key_passphrase_is_exact() {
    let pass = key_passphrase(&[0xab; 12]);
    assert_eq!(pass, format!("{PASSPHRASE_PREFIX}{}", "ab".repeat(12)));
    let is = |text: &str| is_key_passphrase(&Value::from(text));
    assert!(is(&pass));
    assert!(!is(&format!("{pass} and more")), "text after it");
    assert!(!is(&format!("{pass}\n")), "a line end after it");
    assert!(!is(&pass.replace("ab", "AB")), "upper case");
    assert!(!is(&pass.replace("ab", "zg")), "other letters");
    assert!(!is(&pass[..pass.len() - 1]), "23 digits");
    // In a text the first 24 digits are masked whatever follows, so a
    // passphrase next to another hex digit is not shown.
    assert_eq!(
        masked_text(&format!("p={pass}, next")),
        format!("p={SECRET_SHOWN}, next")
    );
    let longer = format!("p={pass}0 next");
    assert_eq!(masked_text(&longer), format!("p={SECRET_SHOWN}0 next"));
    let other = format!("p={} next", pass.replace("ab", "zg"));
    assert_eq!(masked_text(&other), other);
}

/// A side that hands out only what can be sent keeps a key block and a
/// passphrase at a secret path. Whether a write may carry them is the
/// collection's rule: at a secret path of any collection only the
/// stored form passes `has_secret_field`, and a certificate carries
/// its key and passphrase in their own two places.
#[test]
fn rev54_mut_a_key_and_a_passphrase_at_a_secret_path_are_sendable() {
    let pass = key_passphrase(&[1; 12]);
    let secrets = &["key", "pass", "typed"];
    let v = json!({"name": "n", "key": KEY, "pass": (pass.as_str())});
    assert!(has_secret_field(&v, secrets));
    let certs = crate::client::collection_named("certificates").unwrap().1;
    let cert = json!({"name": "n", "private_key": KEY, "passphrase": (pass.as_str())});
    assert!(!certs.holds_unsendable_secret(&cert));
    let swapped = json!({"name": "n", "private_key": (pass.as_str()), "passphrase": KEY});
    assert!(certs.holds_unsendable_secret(&swapped));
    let radius = crate::client::collection_named("radius-server-profiles")
        .unwrap()
        .1;
    let typed_key = json!({"name": "r", "server": [{"name": "s", "secret": (pass.as_str())}]});
    assert!(radius.holds_unsendable_secret(&typed_key));
    let typed = json!({"name": "n", "key": KEY, "typed": "by hand"});
    assert!(has_secret_field(&typed, secrets));
    let mut out = json!({"name": "n", "key": KEY, "pass": (pass.as_str()), "typed": "by hand"});
    keep_sendable_only(&mut out, secrets);
    assert_eq!(out["key"], KEY);
    assert_eq!(out["pass"], pass.as_str());
    assert_eq!(out["typed"], SECRET_PLACEHOLDER);
}
