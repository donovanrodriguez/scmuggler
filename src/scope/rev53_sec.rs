use super::*;
use crate::json;

/// `attributes.serialNumber.serials` of a browser device group is a
/// `secrets` path only so that the serial numbers of devices stay out
/// of a snapshot. An export that keeps tenant-level secrets must not
/// write them.
#[test]
fn rev53_sec_the_serial_numbers_of_a_device_group_stay_out_of_a_snapshot_that_keeps_secrets() {
    let api = TENANT_APIS.iter().find(|a| a.name == "browser").unwrap();
    let c = api.collection("device-groups").unwrap();
    let item = json::parse(
        r#"{"name": "g", "attributes": {"serialNumber": {"serials": ["SN-0000001"]}}}"#,
    )
    .unwrap();
    let kept = c.canonicalize_keeping(vec![item], true);
    let text = kept[0].to_string();
    assert!(
        !text.contains("SN-0000001"),
        "a device serial number is in the snapshot: {text}"
    );
}

/// A path that is never kept is a secret path, so the object is still
/// never written.
#[test]
fn every_never_kept_path_is_a_secret_path() {
    for api in TENANT_APIS {
        for c in api.collections {
            for path in c.secret.never_kept {
                assert!(
                    c.secret.paths.contains(path),
                    "{}/{}: {path}",
                    api.name,
                    c.name
                );
            }
        }
    }
}
