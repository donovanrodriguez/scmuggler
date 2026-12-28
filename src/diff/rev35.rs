use super::*;
use crate::scratch::Scratch;
use crate::snapshot::{FolderEntry, Manifest, TenantEntry};

/// Review of the empty-file change. The `left_out.yaml` of a tenant
/// API is read from `tenant/<api>`, and before the change
/// `Snapshot::open` refused that directory when it was a symbolic
/// link (`real_dir`). With a file list that names no collection file
/// of the API (every collection is empty, the usual case for DLP,
/// whose objects are all predefined), the directory is no longer
/// checked, so `left_out.yaml` is read through a link from outside the
/// snapshot.
#[cfg(unix)]
#[test]
fn rev35_a_linked_tenant_directory_with_only_left_out_is_refused() {
    let base = Scratch::new("rev35-linked-left-out");
    let outside = base.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("left_out.yaml"), "profiles: []\ntopics: []\n").unwrap();
    let snap = base.join("snap");
    std::fs::create_dir_all(snap.join("tenant")).unwrap();
    std::os::unix::fs::symlink(&outside, snap.join("tenant/airs")).unwrap();
    let m = Manifest {
        tsg_id: "1".into(),
        exported_at: "2026-12-04T10:20:30Z".into(),
        tool_version: "0.1.0".into(),
        folders: Vec::<FolderEntry>::new(),
        skipped_folders: Vec::new(),
        filter: Vec::new(),
        ordered_collections: Vec::new(),
        collections: vec!["tags".into()],
        before_discovery: false,
        snippets: None,
        tenant: Some(vec![TenantEntry {
            api: "airs".into(),
            collections: vec!["topics".into(), "profiles".into()],
            unavailable: Vec::new(),
        }]),
        converted_from: None,
        snippet_filter: Vec::new(),
        without_predefined: Some(Vec::new()),
        secrets_kept: false,
        tenant_secrets: false,
        files: Some(Vec::new()),
    };
    // The control: the same snapshot in the older form, without a file
    // list, is refused for the link.
    let older = Manifest {
        files: None,
        ..m.clone()
    };
    snapshot::write_manifest(&snap, &older).unwrap();
    assert!(Snapshot::open(&snap).is_err(), "the older form is refused");
    snapshot::write_manifest(&snap, &m).unwrap();
    let result = Snapshot::open(&snap);
    assert!(
        result.is_err(),
        "tenant/airs is a link out of the snapshot and its left_out.yaml was read"
    );
}
