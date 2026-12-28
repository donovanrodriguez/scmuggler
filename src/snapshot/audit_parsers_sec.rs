use super::*;
use crate::json::json;
use std::time::{Duration, Instant};

fn scratch(name: &str) -> crate::scratch::Scratch {
    crate::scratch::Scratch::new(name)
}

const HEAD: &str =
    "exported_at: \"2026-12-04T00:00:00Z\"\ntool_version: \"0.1.0\"\ntsg_id: \"1\"\n";

/// A hostile manifest of 20,000 folders (about 1 MB) must not take
/// minutes to load: `check_folders` compares every pair of entries and
/// allocates two lower-case strings per pair.
#[test]
fn audit_a_manifest_with_many_folders_loads_in_linear_time() {
    let dir = scratch("audit-many-folders");
    std::fs::create_dir_all(&dir).unwrap();
    let mut text = String::from("exported_at: \"2026-12-04T00:00:00Z\"\nfolders:\n");
    for i in 0..20_000 {
        text.push_str(&format!("  - dir: d{i}\n    name: n{i}\n"));
    }
    text.push_str("tool_version: \"0.1.0\"\ntsg_id: \"1\"\n");
    std::fs::write(dir.join(MANIFEST), text).unwrap();
    let started = Instant::now();
    read_manifest(&dir).unwrap();
    let took = started.elapsed();
    assert!(took < Duration::from_secs(2), "took {took:?}");
}

/// The same for `snippets`, which `check_snippets` compares pair by pair.
#[test]
fn audit_a_manifest_with_many_snippets_loads_in_linear_time() {
    let dir = scratch("audit-many-snippets");
    std::fs::create_dir_all(&dir).unwrap();
    let mut text = String::from(
        "attached_snippets: []\nexported_at: \"2026-12-04T00:00:00Z\"\nfolders: []\nsnippets:\n",
    );
    for i in 0..20_000 {
        text.push_str(&format!("  - dir: d{i}\n    name: n{i}\n"));
    }
    text.push_str("tool_version: \"0.1.0\"\ntsg_id: \"1\"\n");
    std::fs::write(dir.join(MANIFEST), text).unwrap();
    let started = Instant::now();
    read_manifest(&dir).unwrap();
    let took = started.elapsed();
    assert!(took < Duration::from_secs(2), "took {took:?}");
}

/// A collection file of a hostile snapshot that is a symbolic link to a
/// file outside the snapshot is read through the link, so `diff` and
/// `import` take another directory's objects (or `/dev/zero`, or a
/// FIFO) for this snapshot's.
#[cfg(unix)]
#[test]
fn audit_a_collection_file_that_links_out_of_the_snapshot_is_refused() {
    let root = scratch("audit-link-out");
    let outside = root.join("outside");
    let snap = root.join("snap").join("Shared");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(&snap).unwrap();
    write_collection(
        &outside,
        "tags",
        &[json!({"name": "foreign", "folder": "Shared"})],
    )
    .unwrap();
    std::os::unix::fs::symlink(outside.join("tags.yaml"), snap.join("tags.yaml")).unwrap();
    let read = read_collection_if_present(&snap, "tags");
    assert!(
        read.is_err(),
        "the link was followed and read {:?}",
        read.unwrap()
    );
}

/// The manifest is read through a link in the same way.
#[cfg(unix)]
#[test]
fn audit_a_manifest_that_links_out_of_the_snapshot_is_refused() {
    let root = scratch("audit-manifest-link");
    let outside = root.join("outside");
    let snap = root.join("snap");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(&snap).unwrap();
    std::fs::write(outside.join(MANIFEST), format!("{HEAD}folders: []\n")).unwrap();
    std::os::unix::fs::symlink(outside.join(MANIFEST), snap.join(MANIFEST)).unwrap();
    assert!(read_manifest(&snap).is_err(), "the link was followed");
}

/// No read of a snapshot file has a size limit: `read_to_string` takes
/// the whole file into memory before the parser sees a byte, so a
/// sparse file of several GiB (or a link to `/dev/zero`) exhausts
/// memory. This test uses a sparse file one byte over the cap of 256 MiB
/// (the review used 160 MiB, which is under the cap that was decided)
/// and asks for a refusal that names the size.
#[test]
fn audit_a_huge_collection_file_is_refused_by_its_size() {
    let dir = scratch("audit-huge-file");
    std::fs::create_dir_all(&dir).unwrap();
    let f = std::fs::File::create(dir.join("tags.yaml")).unwrap();
    f.set_len(MAX_FILE_BYTES + 1).unwrap();
    drop(f);
    let err = format!(
        "{:#}",
        read_collection_if_present(&dir, "tags").unwrap_err()
    );
    assert!(
        err.contains("large") || err.contains("size") || err.contains("bytes"),
        "{err}"
    );
}

/// `is_plain_dir` accepts the device names Windows reserves, which
/// `folders::dir_name` never writes. On Windows `CON\addresses.yaml` or
/// `NUL` are no directories of the snapshot, and a re-export removes
/// every `dir` the previous manifest lists.
#[test]
fn audit_a_windows_device_name_is_no_plain_dir() {
    for dir in ["CON", "nul", "Aux", "COM1", "lpt9", "con.yaml", "NUL.txt"] {
        assert!(!is_plain_dir(dir), "{dir} was accepted as a folder dir");
    }
}
