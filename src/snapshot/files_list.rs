use super::*;
use crate::json::json;
use crate::yaml;

/// `from_value` checks the file list, so a manifest that names a file
/// outside the snapshot does not load.
#[test]
fn mut35_a_manifest_whose_file_list_leaves_the_snapshot_does_not_load() {
    let good = listed(&["Shared/tags.yaml"]);
    let text = yaml::emit(&good.to_value());
    Manifest::from_value(&yaml::parse(&text).unwrap()).unwrap();
    let bad = text.replace("  - Shared/tags.yaml\n", "  - ../tags.yaml\n");
    assert_ne!(bad, text);
    let e = Manifest::from_value(&yaml::parse(&bad).unwrap()).unwrap_err();
    assert!(format!("{e:#}").contains("files[0]"), "{e:#}");
}

/// A file directly in a directory counts only when a `/` follows the
/// directory name: `tenant/airsx.yaml` is no file of `tenant/airs`.
#[test]
fn mut35_a_file_list_names_a_file_in_a_directory_only_after_a_slash() {
    let m = listed(&["tenant/airsx.yaml"]);
    check_files(&m).unwrap();
    assert!(m.lists_files_in("tenant"));
    assert!(!m.lists_files_in("tenant/airs"));
}

fn listed(files: &[&str]) -> Manifest {
    let mut m = super::tests::manifest_with_folders(&["Shared"]);
    m.collections = vec!["addresses".into(), "tags".into()];
    m.files = Some(files.iter().map(|f| f.to_string()).collect());
    m
}

/// The file list goes with a marker entry that an older reader
/// refuses, and key and marker must come together.
#[test]
fn a_file_list_round_trips_with_a_marker_that_an_older_reader_refuses() {
    let m = listed(&["Shared/tags.yaml"]);
    let text = yaml::emit(&m.to_value());
    assert!(text.contains("files:\n  - Shared/tags.yaml\n"), "{text}");
    let marker = format!("  - api: {FILES_MARKER}\n    collections: []\n");
    assert!(text.contains(&marker), "{text}");
    let back = Manifest::from_value(&yaml::parse(&text).unwrap()).unwrap();
    assert_eq!(back, m);
    assert!(
        back.tenant.is_none(),
        "a list of markers alone is no tenant data"
    );

    let mut old = m.clone();
    old.files = None;
    old.tenant = Some(vec![TenantEntry {
        api: FILES_MARKER.into(),
        collections: Vec::new(),
        unavailable: Vec::new(),
    }]);
    let e = check_tenant(&old).unwrap_err();
    assert!(e.to_string().contains("not a plain name"), "{e}");

    let no_marker = text.replace(&format!("tenant:\n{marker}"), "");
    let e = Manifest::from_value(&yaml::parse(&no_marker).unwrap()).unwrap_err();
    assert!(format!("{e:#}").contains("has `files` and lacks"), "{e:#}");
    let no_key = text.replace("files:\n  - Shared/tags.yaml\n", "");
    let e = Manifest::from_value(&yaml::parse(&no_key).unwrap()).unwrap_err();
    assert!(format!("{e:#}").contains("lacks `files`"), "{e:#}");
}

/// An entry can name only a collection file inside the snapshot.
#[test]
fn a_file_list_names_only_collection_files_inside_the_snapshot() {
    for good in [
        &["Shared/tags.yaml"][..],
        &["Shared/addresses.yaml", "Shared/tags.yaml"],
        &["snippets/s/tags.yaml", "tenant/airs/topics.yaml"],
        &[],
    ] {
        check_files(&listed(good)).unwrap();
    }
    for bad in [
        &["../x.yaml"][..],
        &["Shared/../tags.yaml"],
        &["/etc/x.yaml"],
        &["tags.yaml"],
        &["Shared/tags.json"],
        &["Shared/.yaml"],
        &["Shared/x/tags.yaml"],
        &["snippets/s/x/tags.yaml"],
        &["Shared//tags.yaml"],
        &["Shared/tags.yaml", "Shared/addresses.yaml"],
        &["Shared/tags.yaml", "Shared/tags.yaml"],
        &["Shared\\tags.yaml"],
    ] {
        assert!(check_files(&listed(bad)).is_err(), "{bad:?}");
    }
}

/// A listed file must exist, an unlisted one must not, and an
/// unlisted missing file is empty only where the manifest holds
/// the collection.
#[test]
fn a_listed_file_must_exist_and_an_unlisted_one_reads_as_empty_or_absent() {
    let base = crate::scratch::Scratch::new("files-list-read");
    write_collection(&base.join("Shared"), "tags", &[json!({"name": "t"})]).unwrap();
    let files = vec!["Shared/tags.yaml".to_string()];
    let read = |name: &str, held: bool| read_listed(&base, "Shared", name, Some(&files), held);
    assert_eq!(read("tags", true).unwrap().unwrap().len(), 1);
    assert_eq!(read("addresses", true).unwrap(), Some(Vec::new()));
    assert_eq!(read("addresses", false).unwrap(), None);
    assert_eq!(
        read_listed(&base, "Other", "addresses", Some(&files), true).unwrap(),
        Some(Vec::new()),
        "a folder without a directory holds nothing"
    );

    write_collection(&base.join("Shared"), "addresses", &[]).unwrap();
    let e = read("addresses", true).unwrap_err().to_string();
    assert!(e.contains("does not name this file"), "{e}");
    assert!(read_listed(&base, "Shared", "addresses", None, true)
        .unwrap()
        .is_some());

    std::fs::remove_file(base.join("Shared/tags.yaml")).unwrap();
    let e = read("tags", true).unwrap_err().to_string();
    assert!(
        e.contains("lists this file, and the snapshot does not have it"),
        "{e}"
    );
}

/// `expects_files_in` follows the file list, so a folder whose
/// collections are all empty needs no directory.
#[test]
fn a_folder_needs_a_directory_only_when_the_list_names_a_file_in_it() {
    let m = listed(&["Shared/tags.yaml", "snippets/s/tags.yaml"]);
    assert!(m.expects_files_in(&m.folders[0]));
    assert!(m.lists_files_in("snippets/s"));
    assert!(!m.lists_files_in("snippets"));
    assert!(!m.lists_files_in("Share"));
    let none = listed(&[]);
    assert!(!none.expects_files_in(&none.folders[0]));
}
