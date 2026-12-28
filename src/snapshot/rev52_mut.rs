use super::*;
use crate::json::json;

fn stored(len: usize) -> String {
    format!("{STORED_SECRET_PREFIX}{}", "A".repeat(len))
}

/// The bounds of the stored form: 28 to 4096 characters after the
/// prefix.
#[test]
fn rev52_mut_the_stored_form_has_28_to_4096_characters_after_its_prefix() {
    for (len, is_stored) in [(27, false), (28, true), (4096, true), (4097, false)] {
        assert_eq!(
            is_stored_secret(&Value::from(stored(len))),
            is_stored,
            "{len} characters after the prefix"
        );
    }
}

/// A list at a secret path is handled member by member: a stored form
/// stays when secrets are kept, a `null` always, and nothing else.
#[test]
fn rev52_mut_the_members_of_a_list_at_a_secret_path_are_kept_one_by_one() {
    let secrets = &["keys"];
    let item = json!({"name": "p", "keys": [(stored(40)), "typed", null]});
    let mut kept = item.clone();
    hide_below(
        &mut kept,
        &mut Vec::new(),
        secrets,
        None,
        Some(&is_kept_secret),
    );
    assert_eq!(
        kept["keys"],
        json!([(stored(40)), SECRET_PLACEHOLDER, null])
    );
    let mut hidden = item.clone();
    hide_below(&mut hidden, &mut Vec::new(), secrets, None, None);
    assert_eq!(
        hidden["keys"],
        json!([SECRET_PLACEHOLDER, SECRET_PLACEHOLDER, null])
    );
    // The stored member alone does not make the object writable.
    assert!(has_secret_field(&item, secrets));
    assert_eq!(stored_secrets(&item, secrets), [stored(40).as_str()]);
}

/// An empty list at a secret path is still a value there, as it was
/// before stored secrets were kept, so the object is not written.
#[test]
fn rev52_mut_an_empty_list_at_a_secret_path_still_counts_as_a_secret_field() {
    let secrets = &["keys"];
    assert!(has_secret_field(&json!({"name": "p", "keys": []}), secrets));
    assert!(stored_secrets(&json!({"name": "p", "keys": []}), secrets).is_empty());
}

/// One value that is no stored form is enough, wherever it sits among
/// the stored ones.
#[test]
fn rev52_mut_one_secret_that_is_no_stored_form_counts_wherever_it_sits() {
    let secrets = &["server.secret"];
    let object = |first: &str, second: &str| json!({"name": "r", "server": [{"name": "a", "secret": first}, {"name": "b", "secret": second}]});
    let one = stored(40);
    assert!(has_secret_field(&object("typed", &one), secrets));
    assert!(has_secret_field(&object(&one, "typed"), secrets));
    assert!(!has_secret_field(&object(&one, &one), secrets));
    assert_eq!(stored_secrets(&object(&one, "typed"), secrets).len(), 1);
}
