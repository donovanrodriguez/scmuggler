use super::*;
use crate::json::json;

const KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----";

/// A made password is the prefix and exactly 32 lower-case hex digits
/// from the 16 bytes, with nothing after them.
#[test]
fn rev56_mut_the_form_of_a_made_password_is_exact() {
    let made = new_password(&[0xab; 16]);
    assert_eq!(made, format!("scmp1-{}", "ab".repeat(16)));
    assert_eq!(made.len(), 38);
    let is = |text: &str| is_new_password(&Value::from(text));
    assert!(is(&made));
    assert!(is(&new_password(&[0x09; 16])), "digits alone");
    assert!(!is(&format!("{made} and more")), "text after it");
    assert!(!is(&format!("{made}0")), "33 digits");
    assert!(!is(&made[..made.len() - 1]), "31 digits");
    assert!(!is(&made.replace("ab", "AB")), "upper case");
    assert!(!is(&made.replace("ab", "zg")), "other letters");
    assert!(!is(&format!(" {made}")), "a space before it");
    assert!(!is(&key_passphrase(&[0xab; 12])), "a key passphrase");
    assert!(!is_new_password(&json!(7)));
    assert!(!is_key_passphrase(&Value::from(made.as_str())));
}

/// A made password inside a text (a server answer, a trace line) is
/// masked whole, whatever follows it, and a text that only starts like
/// one is left as it is.
#[test]
fn rev56_mut_a_made_password_in_a_text_is_masked() {
    let made = new_password(&[0xab; 16]);
    assert_eq!(
        masked_text(&format!("p={made}, next")),
        format!("p={SECRET_SHOWN}, next")
    );
    assert_eq!(
        masked_text(&format!("{{\"password\":\"{made}\"}}")),
        format!("{{\"password\":\"{SECRET_SHOWN}\"}}")
    );
    assert_eq!(
        masked_text(&format!("p={made}0 next")),
        format!("p={SECRET_SHOWN}0 next")
    );
    let two = format!("{made} {}", new_password(&[1; 16]));
    assert_eq!(masked_text(&two), format!("{SECRET_SHOWN} {SECRET_SHOWN}"));
    let short = format!("p={} next", &made[..made.len() - 1]);
    assert_eq!(masked_text(&short), short);
    let other = format!("p={} next", made.replace("ab", "zg"));
    assert_eq!(masked_text(&other), other);
    assert_eq!(masked_text("scmp1- and scmp1"), "scmp1- and scmp1");
}

/// A printed object shows neither a made password nor a text with a
/// private key inside, wherever they sit.
#[test]
fn rev56_mut_a_printed_object_masks_a_made_password_and_a_text_with_a_key() {
    let made = new_password(&[3; 16]);
    let with_key = format!("-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n{KEY}");
    assert!(!is_kept_secret(&Value::from(with_key.as_str())));
    assert!(!is_kept_secret(&Value::from(made.as_str())));
    let v = json!({"name": "n", "description": (made.as_str()),
                       "nested": [{"public_key": (with_key.as_str())}], "plain": "text"});
    assert_eq!(
        masked(&v),
        json!({"name": "n", "description": SECRET_SHOWN,
                   "nested": [{"public_key": SECRET_SHOWN}], "plain": "text"})
    );
    let (before, after) = shown_pair(&json!({"name": "n"}), &v);
    assert_eq!(before, json!({"name": "n"}));
    let text = after.to_string();
    assert!(!text.contains(&made) && !text.contains("MIIB"), "{text}");
}

/// A side that keeps no secrets hands out the placeholder for a text
/// with a private key inside, and leaves a made password where it is:
/// a made password is no secret of a snapshot.
#[test]
fn rev56_mut_a_text_with_a_key_is_guarded_and_a_made_password_is_not() {
    let made = new_password(&[3; 16]);
    let with_key = format!("-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n{KEY}");
    let mut v = json!({"name": "n", "public_key": (with_key.as_str()),
                           "description": (made.as_str())});
    without_stored(&mut v, &[]);
    assert_eq!(
        v,
        json!({"name": "n", "public_key": HIDDEN_TEXT,
                   "description": (made.as_str())})
    );
    assert!(holds_stored_secret(&json!({"k": (with_key.as_str())})));
    assert!(!holds_stored_secret(&json!({"k": (made.as_str())})));
}

/// Only the stored form passes at a secret path: a made password, a
/// key block, and a passphrase there are for the collection to allow.
#[test]
fn rev56_mut_only_the_stored_form_is_no_secret_field() {
    let stored = "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
    assert!(is_stored_secret(&Value::from(stored)));
    let secrets = &["secret"];
    assert!(!has_secret_field(&json!({"secret": stored}), secrets));
    assert!(!has_secret_field(&json!({"other": "typed"}), secrets));
    for value in [
        new_password(&[1; 16]),
        key_passphrase(&[1; 12]),
        KEY.to_string(),
        SECRET_PLACEHOLDER.to_string(),
    ] {
        assert!(
            has_secret_field(&json!({"secret": (value.as_str())}), secrets),
            "{value}"
        );
    }
}
