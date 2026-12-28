use super::*;
use crate::json::json;

const STORED: &str =
    "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
const OTHER: &str = "-AQ==CCCCCCCCCCCCCCCCCCCCCCCCCCC=DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=";

fn radius(secret: &str) -> Value {
    json!({"name": "r", "folder": "Mid", "protocol": {"PAP": {}},
               "server": [{"name": "s1", "ip_address": "192.0.2.11", "port": 1812, "secret": secret}]})
}

/// The form a write sends keeps a stored secret, so two objects that
/// differ only in it are not the same, and holds the placeholder for
/// anything else at a secret path.
#[test]
fn rev52_mut_the_written_form_keeps_a_stored_secret_and_nothing_else_at_its_place() {
    let (_, c) = client::collection_named("radius-server-profiles").unwrap();
    let one = written_form(c, &radius(STORED)).unwrap();
    let two = written_form(c, &radius(OTHER)).unwrap();
    assert_eq!(one["server"][0]["secret"], Value::from(STORED));
    assert_ne!(one, two);
    let typed = written_form(c, &radius("typed")).unwrap();
    assert_eq!(
        typed["server"][0]["secret"],
        Value::from(snapshot::SECRET_PLACEHOLDER)
    );
}

/// The diff an import note prints of a converted object against the
/// tenant's shows that a secret differs and neither value.
#[test]
fn rev52_mut_the_diff_of_a_provided_object_shows_no_stored_secret() {
    let text = provided_diff("radius-server-profiles", &radius(STORED), &radius(OTHER));
    assert!(!text.contains("-AQ=="), "{text}");
    assert!(
        text.contains(&format!("-    secret: {}\n", snapshot::SECRET_SHOWN)),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "+    secret: {}\n",
            snapshot::SECRET_SHOWN_CHANGED
        )),
        "{text}"
    );
}
