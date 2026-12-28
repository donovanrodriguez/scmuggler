use super::*;

/// A snapshot that `convert` made holds no secret SCM stored: a
/// Panorama config encrypts its secrets under its own master key, in
/// the same `-AQ==` form, and `convert` writes the placeholder. A
/// manifest with `converted_from` and `secrets: kept` (both with their
/// markers) is a contradiction that loads all the same, and an import
/// of it sends every `-AQ==` text at a secret path of its files, which
/// can only be Panorama's or typed by hand.
#[test]
fn rev52_sec_a_converted_manifest_that_claims_stored_secrets_does_not_load() {
    let m = Manifest {
        tsg_id: "panorama".to_string(),
        exported_at: "2026-12-23T00:00:00Z".to_string(),
        tool_version: "0".to_string(),
        folders: vec![FolderEntry {
            name: "DG".to_string(),
            dir: "DG".to_string(),
            listed_as: None,
            unavailable: Vec::new(),
        }],
        skipped_folders: Vec::new(),
        filter: vec!["DG".to_string()],
        ordered_collections: Vec::new(),
        collections: vec!["ike-gateways".to_string()],
        before_discovery: false,
        snippets: None,
        tenant: Some(Vec::new()),
        converted_from: Some("panorama".to_string()),
        snippet_filter: Vec::new(),
        without_predefined: None,
        secrets_kept: false,
        tenant_secrets: false,
        files: None,
    };
    let plain = m.to_value();
    assert!(Manifest::from_value(&plain).is_ok(), "the control");
    let claims = Manifest {
        secrets_kept: true,
        tenant_secrets: false,
        ..m
    };
    let loaded = Manifest::from_value(&claims.to_value());
    assert!(
        loaded.is_err(),
        "a converted manifest with `secrets: kept` loads, so its import would send the \
             `-AQ==` texts of a Panorama config"
    );
}
