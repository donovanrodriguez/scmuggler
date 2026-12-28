use super::*;
use crate::json::json;

/// A secret that did not change is not marked as changed because
/// another entry with a secret was added or removed next to it.
#[test]
fn rev52_an_unchanged_secret_is_not_marked_changed_when_an_entry_is_added() {
    let one = format!("{STORED_SECRET_PREFIX}{}", "A".repeat(40));
    let two = format!("{STORED_SECRET_PREFIX}{}", "B".repeat(40));
    let before = json!({"name": "r", "server": [{"name": "s1", "secret": (one.clone())}]});
    let after = json!({"name": "r", "server": [
            {"name": "s1", "secret": (one.clone())},
            {"name": "s2", "secret": (two.clone())}]});
    let (old, new) = shown_pair(&before, &after);
    assert_eq!(old["server"][0]["secret"], Value::from(SECRET_SHOWN));
    // The secret of s1 is the same on both sides.
    assert_eq!(new["server"][0]["secret"], Value::from(SECRET_SHOWN));
    let text = crate::linediff::unified(&crate::yaml::emit(&old), &crate::yaml::emit(&new), 3);
    assert!(!text.contains("-    secret: <secret>"), "{text}");
    // And the other way round, when an entry goes.
    let (_, new) = shown_pair(&after, &before);
    assert_eq!(new["server"][0]["secret"], Value::from(SECRET_SHOWN));
}
