use super::*;
use crate::json;
use crate::json::json;

/// The fix pass hides a URL with a credential in its query in the
/// tenant-level `secret_urls` fields and refuses such a URL in a
/// Panorama list, but the folder-scoped `external-dynamic-lists` of an
/// SCM tenant hide only `auth.password`. An export of a tenant whose
/// list fetches `https://feed/list.txt?token=...` writes the token into
/// the snapshot, and so does one with user info in the URL.
#[test]
fn fix34sec_a_folder_edl_url_with_a_credential_is_hidden_in_the_snapshot() {
    let (_, edls) = crate::client::collection_named("external-dynamic-lists").unwrap();
    let items = vec![
        json!({"id": "00000000-0000-4000-8000-000000000001", "name": "q",
                   "folder": "All", "type": {"ip": {"url":
                   "https://feeds.example/list.txt?token=feedsecret0123456789",
                   "recurring": {"hourly": {}}}}}),
        json!({"id": "00000000-0000-4000-8000-000000000002", "name": "u",
                   "folder": "All", "type": {"url": {"url":
                   "https://user:pwsecret0123456789@feeds.example/list.txt",
                   "recurring": {"hourly": {}}}}}),
    ];
    let text = json::to_string(&Value::Array(canonicalize(items, edls)));
    assert!(
        !text.contains("feedsecret0123456789") && !text.contains("pwsecret0123456789"),
        "a list URL credential is in the snapshot: {text}"
    );
}
