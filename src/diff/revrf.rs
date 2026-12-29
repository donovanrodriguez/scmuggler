//! Review of the refactor of 2026-12-29 (`21d63cc..f3075b6`): a side
//! keeps no listing over a change of its inputs, whatever it was opened
//! from and whichever method makes the change.

use super::*;
use std::path::Path;
use std::sync::Arc;

fn fixture() -> Snapshot {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/snap_snippet_whole");
    Snapshot::open(&root).unwrap()
}

/// A directory side that handed out a folder listing and a snippet
/// listing.
fn read() -> Snapshot {
    let side = fixture();
    side.shared_listing("Shared", "tags").unwrap().unwrap();
    side.shared_snippet_listing("mine", "tags")
        .unwrap()
        .unwrap();
    assert_eq!(side.reads().len(), 2);
    side
}

/// Every method that changes a side empties what a directory side kept,
/// also the two that return a directory side as it is
/// (`with_snippet_rules` and `with_listed_definitions`).
#[test]
fn revrf_a_directory_side_keeps_nothing_over_any_change() {
    let pair = [("Shared".to_string(), "Elsewhere".to_string())];
    let other = fixture();
    type Change<'a> = Box<dyn Fn(Snapshot) -> Snapshot + 'a>;
    let changes: Vec<(&str, Change)> = vec![
        (
            "change",
            Box::new(|mut s| {
                s.change();
                s
            }),
        ),
        ("secrets_as", Box::new(|s| s.secrets_as(true))),
        ("tenant_secrets_as", Box::new(|s| s.tenant_secrets_as(true))),
        (
            "tenant_secrets_sent",
            Box::new(|s| s.tenant_secrets_sent(true)),
        ),
        (
            "with_missing_secrets",
            Box::new(|s| s.with_missing_secrets(Arc::new(MissingSecrets::default()))),
        ),
        ("with_tenant_apis", Box::new(|s| s.with_tenant_apis(&[]))),
        (
            "with_lookup_only",
            Box::new(|s| s.with_lookup_only(BTreeSet::new())),
        ),
        (
            "asked_for_folders",
            Box::new(|s| s.asked_for_folders(false)),
        ),
        ("renamed", Box::new(|s| s.renamed(&pair).unwrap())),
        (
            "with_listed_definitions",
            Box::new(|s| s.with_listed_definitions(&pair).unwrap()),
        ),
        (
            "with_snippet_rules",
            Box::new(|s| s.with_snippet_rules(vec![("x".to_string(), None)])),
        ),
        (
            "only_folders",
            Box::new(|s| s.only_folders(&["Shared".to_string()], true).unwrap().0),
        ),
        ("covered_by", Box::new(|s| s.covered_by(&other).unwrap())),
    ];
    for (name, change) in &changes {
        let side = change(read());
        assert!(side.reads().is_empty(), "{name} kept a listing");
    }
}

/// A listing handed out after a change is made from the changed inputs
/// and is no handle to the one handed out before.
#[test]
fn revrf_a_listing_after_a_change_is_read_anew_from_the_changed_inputs() {
    let mut side = read();
    let before = side.shared_listing("Shared", "tags").unwrap().unwrap();
    side.change();
    let after = side.shared_listing("Shared", "tags").unwrap().unwrap();
    assert!(!Arc::ptr_eq(&before, &after));
    assert_eq!(*before, *after);
    assert_eq!(side.reads().len(), 1);
    // The same listing again is the kept one.
    let again = side.shared_listing("Shared", "tags").unwrap().unwrap();
    assert!(Arc::ptr_eq(&after, &again));
    // A side that no longer lists the folder hands out nothing for it,
    // although it read the folder's file before.
    side.change().manifest.folders.clear();
    assert!(side.shared_listing("Shared", "tags").unwrap().is_none());
    // And one whose snippet is gone from the manifest has no listing of it.
    let mut side = read();
    side.change().manifest.snippets = None;
    assert!(side
        .shared_snippet_listing("mine", "tags")
        .unwrap()
        .is_none());
}

/// Reading through `Deref` gives the inputs and changes nothing: the
/// kept listings stay.
#[test]
fn revrf_reading_the_inputs_of_a_side_keeps_its_listings() {
    let side = read();
    let first = side.shared_listing("Shared", "tags").unwrap().unwrap();
    assert_eq!(side.manifest().tsg_id, side.manifest.tsg_id);
    assert!(side.limited_to().is_none());
    let _ = side.collections();
    let again = side.shared_listing("Shared", "tags").unwrap().unwrap();
    assert!(Arc::ptr_eq(&first, &again));
    assert_eq!(side.reads().len(), 2);
}
