use super::*;

fn rule(setting: &str) -> Option<Value> {
    let doc = format!(
        "<config><shared><pre-rulebase><security><rules><entry name='R'>\
            <from><member>any</member></from><to><member>any</member></to>\
            <source><member>any</member></source><destination><member>any</member>\
            </destination><service><member>any</member></service><application>\
            <member>any</member></application><action>allow</action>{setting}\
            </entry></rules></security></pre-rulebase></shared></config>"
    );
    let opts = Options {
        shared_folder: "ngfw-shared".to_string(),
        ..Options::default()
    };
    let c = convert(&xml::parse(&doc).unwrap(), &opts).unwrap();
    c.files
        .iter()
        .filter(|(_, n, _)| *n == "security-rules")
        .flat_map(|(_, _, items)| items)
        .find(|v| v["name"].as_str() == Some("R"))
        .cloned()
}

#[test]
fn rev36_a_second_group_with_a_member_refuses_the_rule() {
    for s in [
        "<profile-setting><group/><group><member>PG</member></group></profile-setting>",
        "<profile-setting><group><member>PG</member></group><group/></profile-setting>",
        "<profile-setting><group/><group/></profile-setting>",
    ] {
        assert!(rule(s).is_none(), "{s}");
    }
}

#[test]
fn rev36_single_profiles_next_to_an_empty_group_refuse_the_rule() {
    for s in [
        "<profile-setting><group/><profiles><virus><member>AV</member></virus>\
             </profiles></profile-setting>",
        "<profile-setting><group/><profiles/></profile-setting>",
        "<profile-setting><profiles/><group/></profile-setting>",
    ] {
        assert!(rule(s).is_none(), "{s}");
    }
}

#[test]
fn rev36_text_or_an_unknown_child_next_to_an_empty_group_refuses_the_rule() {
    for s in [
        "<profile-setting>PG<group/></profile-setting>",
        "<profile-setting><group/><tag/></profile-setting>",
        "<profile-setting><group/><x:group/></profile-setting>",
        "<profile-setting><group>PG</group></profile-setting>",
        "<profile-setting><group> <member/> </group></profile-setting>",
    ] {
        assert!(rule(s).is_none(), "{s}");
    }
}

#[test]
fn rev36_a_group_with_a_member_is_kept() {
    let r = rule("<profile-setting><group><member>PG</member></group></profile-setting>")
        .expect("converted");
    assert_eq!(r["profile_setting"]["group"][0].as_str(), Some("PG"));
}

#[test]
fn rev36_only_an_empty_group_drops_the_field() {
    for s in [
        "<profile-setting><group/></profile-setting>",
        "<profile-setting><group uuid='x'/></profile-setting>",
        "<profile-setting><group>  </group></profile-setting>",
        "<tag/><profile-setting><group/></profile-setting>",
    ] {
        let r = rule(s).unwrap_or_else(|| panic!("refused: {s}"));
        assert!(r.get("profile_setting").is_none(), "{s}: {r:?}");
    }
}

/// Not a weakening (SCM refuses the import loudly), but an empty
/// `<profile-setting/>` still gives the `profile_setting: {}` the fix
/// was made for, because `!e.children.is_empty()` keeps it.
#[test]
fn rev36_an_empty_profile_setting_element_gives_no_field() {
    let r = rule("<profile-setting/>").expect("converted");
    assert!(r.get("profile_setting").is_none(), "{r:?}");
}
