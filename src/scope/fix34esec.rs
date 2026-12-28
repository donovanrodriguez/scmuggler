use super::*;

/// Info, a word list gap. The fifth pass added the strong word
/// `phpsessid` where the last review suggested `sessid`. PHP takes any
/// session name (`session_name()`, `session.name`), and servers that
/// shorten it to `sessid` or prefix it with their own name
/// (`MYAPPSESSID`) are not caught. `sessid` would cover `phpsessid` and
/// these.
#[test]
fn fix34esec_a_session_id_named_sessid_is_found() {
    let missed: Vec<&str> = [
        "https://h.example/list.txt?sessid=0123abcd",
        "https://h.example/list.txt?MYAPPSESSID=0123abcd",
    ]
    .into_iter()
    .filter(|u| !is_secret_url(u))
    .collect();
    assert!(missed.is_empty(), "not taken for credentials: {missed:?}");
}

// Second security review of the fix pass of item 45 (2026-12-23). Goes at
// the end of src/scope.rs, inside its last test module (it names what it uses by
// full path, so any test module of the file will do).
mod rev2_sec {
    use crate::json::json;

    /// Since item 45 an application is shipped content unless its `type`
    /// is one of the four a tenant can create, and a missing type locks
    /// too. The member lock of the application groups still unlocks by a
    /// list of the values known to be locked (`catalog` alone), against
    /// the rule that an unknown value locks: a group whose applications
    /// are all of the desktop catalog, or all without a type, is written.
    #[test]
    fn rev2_sec_a_group_of_only_shipped_applications_is_member_locked_whatever_their_type() {
        let api = crate::scope::api("browser").unwrap();
        let groups = api.collection("application-groups").unwrap();
        let apps = api.collection("applications").unwrap();
        let group = json!({"name": "G", "applications": ["A"]});
        for app in [
            json!({"name": "A", "type": "catalog"}),
            json!({"name": "A", "type": "localdesktopcatalog"}),
            json!({"name": "A"}),
            json!({"name": "A", "type": "a-type-of-a-later-version"}),
        ] {
            assert!(apps.is_locked(&app), "{app:?} is shipped content");
            let field_of = |_: &str, _: &str, field: &str| -> Option<String> {
                app.get(field)?.as_str().map(str::to_string)
            };
            assert!(
                groups.locked_by_members(&group, &field_of),
                "a group of only {app:?} is not member-locked"
            );
        }
        // The control: a group with an application someone made.
        let own = json!({"name": "A", "type": "private"});
        let field_of = |_: &str, _: &str, field: &str| -> Option<String> {
            own.get(field)?.as_str().map(str::to_string)
        };
        assert!(!groups.locked_by_members(&group, &field_of));
    }
}
