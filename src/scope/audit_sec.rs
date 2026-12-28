use super::*;
use crate::json::json;

/// An AIRS profile names DLP data profiles by name (item 72): the ids
/// of the source tenant are not in a snapshot, and the request leaves
/// the list the API fills empty.
#[test]
fn an_airs_profile_names_dlp_profiles_by_name() {
    let profiles = AIRS.collection("profiles").unwrap();
    let mut items = vec![
        json!({"profile_name": "p", "profile_id": "1", "revision": 1,
            "active": true, "policy": {
            "dlp-data-profiles": [{"name": "PCI", "uuid": "", "id": "11995", "version": "2"}],
            "ai-security-profiles": [{"model-configuration": {"data-protection": {
                "data-leak-detection": {"action": "block",
                    "member": [{"text": "PCI", "id": "11995", "version": "2"}]}}}}]}}),
    ];
    profiles.localize(&mut items, &|_, _| None).unwrap();
    let item = profiles.canonicalize(items).remove(0);
    let text = item.to_string();
    assert!(text.contains("PCI") && !text.contains("11995"), "{text}");
    let body = profiles.write_body(&item, &|_, _| None).unwrap();
    assert_eq!(body["policy"]["dlp-data-profiles"], json!([]));
    assert_eq!(texts_at(&body, profiles.links.needs[0].0), ["PCI"]);
}

/// A resolver connection source that is listed without `type` is not
/// locked (`Lock::Other` alone), so a predefined source an API version
/// lists without the field would be written and could be deleted. The
/// rule is that an unknown value locks; a missing one should too, as
/// posture checks, compliance frameworks, and DLP objects add
/// `Lock::Empty`.
#[test]
fn audit_a_connection_source_without_a_type_is_locked() {
    let sources = ADNS.collection("connection-sources").unwrap();
    let listed = json!({"id": "1", "name": "Default", "profile_id": "1"});
    assert!(
        sources.is_locked(&listed),
        "a source without `type` is writable"
    );
}

/// A browser user group listed without `provider` is not locked, so a
/// group of the identity provider that a listing gives without the
/// field would be created as a local group in another tenant.
#[test]
fn audit_a_browser_user_group_without_a_provider_is_locked() {
    let groups = BROWSER.collection("user-groups").unwrap();
    assert!(
        groups.is_locked(&json!({"id": "g", "name": "Engineering"})),
        "a user group without `provider` is writable"
    );
}

/// `has_user_info` looks for the authority after `://` only, so a
/// scheme-relative URL with credentials passes as plain and reaches the
/// snapshot in a `secret_urls` field.
#[test]
fn audit_a_scheme_relative_url_with_user_info_is_a_secret() {
    assert!(has_user_info("//svc:hunter2@edl.example.com/list"));
    let edls = ADNS.collection("edls").unwrap();
    let kept = edls
        .canonical_one(json!({"id": "1", "name": "e", "url": "//svc:hunter2@edl.example.com/l"}));
    assert!(!crate::json::to_string(&kept).contains("hunter2"), "{kept}");
}

/// A `secret_urls` field hides a URL only for user info. A token in the
/// query (`?api_key=`, `?token=`) is written to the snapshot as it is,
/// while the HTTP server profiles hide their URL format whole for that
/// very reason.
#[test]
fn audit_a_url_with_a_token_in_its_query_is_not_written_to_the_snapshot() {
    let edls = ADNS.collection("edls").unwrap();
    let kept = edls.canonical_one(json!({"id": "1", "name": "e",
            "url": "https://edl.example.com/list.txt?api_key=EDL-TOKEN-1234"}));
    assert!(
        !crate::json::to_string(&kept).contains("EDL-TOKEN-1234"),
        "{kept}"
    );
    let apps = BROWSER.collection("applications").unwrap();
    let kept = apps.canonical_one(json!({"id": "i", "name": "wiki", "type": "private",
            "primaryUrl": "https://wiki.example.com/?access_token=WIKI-TOKEN-5678"}));
    assert!(
        !crate::json::to_string(&kept).contains("WIKI-TOKEN-5678"),
        "{kept}"
    );
}

/// The AI Security collections have no `keep` allowlist, so any key the
/// listing adds beyond the stripped ones reaches the snapshot, a person's
/// address included. The rule asks for an allowlist on a collection
/// whose listing can describe more than the object's own config.
#[test]
fn audit_an_unknown_airs_key_with_a_person_does_not_reach_the_snapshot() {
    let profiles = AIRS.collection("profiles").unwrap();
    let out = profiles.canonicalize(vec![json!({"profile_name": "p", "profile_id": "x",
            "revision": 1, "policy": {}, "last_modified_by": "jdoe@example.com"})]);
    assert!(
        !out[0].to_string().contains("jdoe@example.com"),
        "{}",
        out[0]
    );
    let topics = AIRS.collection("topics").unwrap();
    let out = topics.canonicalize(vec![json!({"topic_name": "t", "topic_id": "x",
            "revision": 1, "owner_email": "jdoe@example.com"})]);
    assert!(
        !out[0].to_string().contains("jdoe@example.com"),
        "{}",
        out[0]
    );
}
