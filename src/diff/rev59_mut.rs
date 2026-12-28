use super::*;
use crate::json::json;

const STORED: &str =
    "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

fn place() -> Place {
    Place {
        folder: "Mid".to_string(),
        collection: "http-server-profiles",
        scope: Scope::Folder,
    }
}

fn profile(address: &str, first: &str, second: &str) -> Value {
    json!({"name": "hook", "server": [{"name": "s1", "address": address}],
               "format": {"system": {"headers": [
                   {"name": "A", "value": first},
                   {"name": "B", "value": second}]}}})
}

fn kept(text: &str) -> String {
    snapshot::plain(text)
}

/// Two objects with the same kept texts that differ outside the secret
/// places differ.
#[test]
fn rev59_mut_a_change_outside_the_secret_places_is_still_a_difference() {
    let (one, two) = (kept("one"), kept("two"));
    let a = profile("192.0.2.5", &one, &two);
    let b = profile("192.0.2.9", &one, &two);
    assert!(differ(&place(), &a, &b));
}

/// One changed text among equal ones is a difference.
#[test]
fn rev59_mut_one_changed_text_among_equal_ones_is_a_difference() {
    let (one, two, three) = (kept("one"), kept("two"), kept("three"));
    let a = profile("192.0.2.5", &one, &two);
    let b = profile("192.0.2.5", &one, &three);
    assert!(differ(&place(), &a, &b));
    assert!(differ(&place(), &b, &a));
}

/// The placeholder against a kept text is no difference on either
/// side, also next to a place that holds the same text on both sides.
#[test]
fn rev59_mut_the_placeholder_against_a_kept_text_is_no_difference_either_way() {
    let (one, two) = (kept("one"), kept("two"));
    let older = profile("192.0.2.5", &one, snapshot::SECRET_PLACEHOLDER);
    let newer = profile("192.0.2.5", &one, &two);
    assert!(!differ(&place(), &older, &newer));
    assert!(!differ(&place(), &newer, &older));
}

/// The placeholder against a value that is no kept text is a
/// difference in an object that holds a kept text elsewhere.
#[test]
fn rev59_mut_the_placeholder_against_another_form_is_a_difference() {
    let one = kept("one");
    let a = profile("192.0.2.5", &one, snapshot::SECRET_PLACEHOLDER);
    let b = profile("192.0.2.5", &one, STORED);
    assert!(differ(&place(), &a, &b));
    assert!(differ(&place(), &b, &a));
}
