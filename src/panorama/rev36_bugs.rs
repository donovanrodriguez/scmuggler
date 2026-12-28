use super::*;

fn rule(profile: &str, rulebase: &str, collection: &str) -> Option<Value> {
    let doc = format!(
        "<config><shared><{rulebase}><security><rules><entry name='R'>\
            <from><member>any</member></from><to><member>any</member></to>\
            <source><member>any</member></source><destination><member>any</member>\
            </destination><service><member>any</member></service><application>\
            <member>any</member></application><action>allow</action>\
            {profile}</entry></rules></security></{rulebase}></shared></config>"
    );
    let opts = Options {
        shared_folder: "ngfw-shared".to_string(),
        ..Options::default()
    };
    let c = convert(&xml::parse(&doc).unwrap(), &opts).unwrap();
    c.files
        .iter()
        .filter(|(_, n, _)| *n == collection)
        .flat_map(|(_, _, items)| items)
        .find(|v| v["name"].as_str() == Some("R"))
        .cloned()
}

fn no_empty_profile(profile: &str, rulebase: &str, collection: &str) {
    if let Some(r) = rule(profile, rulebase, collection) {
        assert!(
            !matches!(r.get("profile_setting"), Some(Value::Object(o)) if o.is_empty()),
            "{profile}: {r:?}"
        );
    }
}

#[test]
fn rev36_a_bare_profile_setting_gives_no_empty_object() {
    no_empty_profile("<profile-setting/>", "pre-rulebase", "security-rules");
}

#[test]
fn rev36_an_open_and_closed_empty_group_gives_no_profile_setting() {
    no_empty_profile(
        "<profile-setting><group></group></profile-setting>",
        "pre-rulebase",
        "security-rules",
    );
    no_empty_profile(
        "<profile-setting>\n  <group>\n  </group>\n</profile-setting>",
        "pre-rulebase",
        "security-rules",
    );
    no_empty_profile(
        "<profile-setting><group x='1'/></profile-setting>",
        "pre-rulebase",
        "security-rules",
    );
}

#[test]
fn rev36_an_empty_group_in_a_post_rule_gives_no_profile_setting() {
    let r = rule(
        "<profile-setting><group/></profile-setting>",
        "post-rulebase",
        "security-rules-post",
    )
    .expect("the post rule converts");
    assert!(r.get("profile_setting").is_none(), "{r:?}");
}

#[test]
fn rev36_a_group_with_a_member_is_kept() {
    let r = rule(
        "<profile-setting><group><member>PG</member></group></profile-setting>",
        "pre-rulebase",
        "security-rules",
    )
    .expect("converts");
    assert_eq!(r["profile_setting"]["group"][0].as_str(), Some("PG"));
}

#[test]
fn rev36_an_unknown_child_next_to_an_empty_group_refuses_the_rule() {
    assert!(rule(
        "<profile-setting><group/><foo/></profile-setting>",
        "pre-rulebase",
        "security-rules",
    )
    .is_none());
}
