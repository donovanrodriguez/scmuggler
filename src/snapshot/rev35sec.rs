use super::*;
use crate::yaml;

fn with_list() -> Manifest {
    let mut m = super::tests::manifest_with_folders(&["Shared"]);
    m.collections = vec!["tags".into()];
    m.files = Some(Vec::new());
    m
}

/// Security review of the file list: `Snapshot::open` checked every
/// `tenant/<api>` directory with `real_dir` before it read
/// `left_out.yaml` there. With a file list it checks only a directory
/// the list names a file in, so an API whose collections are all
/// empty gets no check, and `read_left_out` follows a symbolic link
/// put in the place of `tenant/<api>` to a file outside the snapshot.
/// Rule: every directory inside a snapshot is checked with `real_dir`
/// before a file in it is read.
#[cfg(unix)]
#[test]
fn rev35sec_left_out_is_not_read_through_a_linked_tenant_directory() {
    let base = crate::scratch::Scratch::new("rev35sec-left-out-link");
    let root = base.join("snap");
    let elsewhere = base.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("left_out.yaml"), "topics:\n  - forged\n").unwrap();
    let mut m = with_list();
    m.without_predefined = Some(Vec::new());
    m.tenant = Some(vec![TenantEntry {
        api: "airs".into(),
        collections: vec!["topics".into(), "profiles".into()],
        unavailable: Vec::new(),
    }]);
    std::fs::create_dir_all(root.join("tenant")).unwrap();
    write_manifest(&root, &m).unwrap();
    std::os::unix::fs::symlink(&elsewhere, root.join("tenant/airs")).unwrap();
    let opened = crate::diff::Snapshot::open(&root);
    assert!(
        opened.is_err(),
        "a linked tenant/airs was accepted and its left_out.yaml read from outside the snapshot"
    );
}

/// Security review of the file list: a manifest with `files` and no
/// `collections` (the form of a snapshot from before item 11) reads
/// every missing file of the seven first collections as an empty
/// collection, where without `files` such a file is a `?` line and
/// never a delete. No export writes `files` without `collections`, so
/// such a manifest is a hand edit, and an ordinary import of it plans
/// the delete of every address, tag, and rule of every folder. The
/// combination should not load.
#[test]
fn rev35sec_a_file_list_without_collections_is_refused() {
    let mut m = with_list();
    m.collections = Vec::new();
    let text = yaml::emit(&m.to_value());
    let loaded = Manifest::from_value(&yaml::parse(&text).unwrap());
    assert!(
        loaded.is_err(),
        "a file list without `collections` loads, so every missing file reads as empty"
    );
}
