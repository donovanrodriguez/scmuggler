use super::*;
use crate::json::json;

#[test]
fn a_url_with_user_info_after_one_slash_or_none_is_a_secret() {
    assert!(has_user_info("https:/svc:pw@host/x"));
    assert!(has_user_info("https:svc:pw@host/x"));
    assert!(has_user_info("///svc:pw@host"));
    assert!(!has_user_info("//host/a@b"));
    assert!(!has_user_info("https:/host/x?mail=a@b"));
}

#[test]
fn a_query_parameter_named_like_a_credential_makes_a_url_secret() {
    for url in [
        "https://h/x?api_key=1",
        "https://h/x?a=1&Access_Token=2",
        "https://h/x?SIG=3#f",
        "https://h/x?x-amz-signature=4",
        "https://h/x?authorization=5",
        "https://h/x?client_secret=6",
        "https://h/x?Password=7",
        "https://h/x?creds;credential=8",
    ] {
        assert!(has_query_secret(url), "{url}");
        assert!(is_secret_url(url), "{url}");
    }
    for url in [
        "https://h/x",
        "https://h/x?page=2&limit=5",
        "https://h/x?keyword=a&design=b&monkey=c&author=d",
    ] {
        assert!(!has_query_secret(url), "{url}");
    }
    assert!(has_query_secret("https://h/x#token=1"));
}

#[test]
fn a_group_at_the_top_sends_a_null_parent_only_with_an_update() {
    let groups = IOT.collection("groups").unwrap();
    let top = json!({"name": "g"});
    assert_eq!(groups.sent_for(true, &top), json!({"parent": null}));
    assert_eq!(groups.sent_for(false, &top), json!({"name": "g"}));
    let below = json!({"name": "g", "parent": "r"});
    assert_eq!(groups.sent_for(true, &below), json!({"parent": "r"}));
    let sites = IOT.collection("sites").unwrap();
    let site = json!({"external_id": "s"});
    assert_eq!(sites.sent_for(true, &site), sites.sent_for(false, &site));
}

#[test]
fn the_airs_and_label_allowlists_keep_the_spec_keys() {
    let topics = AIRS.collection("topics").unwrap();
    let out = topics.canonicalize(vec![json!({"topic_name": "t", "topic_id": "x",
            "revision": 1, "description": "d", "examples": ["e"], "active": true})]);
    assert_eq!(
        out[0],
        json!({"topic_name": "t", "description": "d", "examples": ["e"], "active": true})
    );
    let labels = SETUP.collection("labels").unwrap();
    let out = labels.canonicalize(vec![json!({"id": "i", "name": "l",
            "description": "d", "owner": "jdoe@example.com"})]);
    assert_eq!(out[0], json!({"name": "l", "description": "d"}));
    let profiles = AIRS.collection("profiles").unwrap();
    let empty_member = json!({"profile_name": "p", "policy": {"ai-security-profiles": [{
            "model-configuration": {"data-protection": {"data-leak-detection": {
                "member": [{"text": "PCI", "id": "", "version": "2"}]}}}}]}});
    assert!(
        !profiles.holds_ids(&empty_member),
        "an empty id names nothing"
    );
}
