use super::*;
use crate::json::json;

/// Every string at a secret path is given with its place, a list
/// member by its name or its index, and what `f` returns takes its
/// place. A value that is no string and a skipped top-level key are
/// never given.
#[test]
fn rev66_mut_each_secret_is_given_once_with_its_place() {
    let mut item = json!({
        "name": "x",
        "password": "top",
        "keys": ["first", 7, "third"],
        "count": 5,
        "server": [{"name": "s1", "secret": "one"}, {"secret": "two"}],
        "auth": {"md5": {"key": "deep"}},
    });
    let secrets = ["password", "keys", "count", "server.secret", "auth.md5.key"];
    let mut seen = Vec::new();
    each_secret_mut(&mut item, &secrets, &["password"], &mut |place, value| {
        seen.push((place.to_string(), value.clone()));
        Some(Value::from("new"))
    });
    seen.sort_by(|a, b| a.0.cmp(&b.0));
    let places: Vec<(&str, &str)> = seen
        .iter()
        .map(|(place, value)| (place.as_str(), value.as_str().expect("a string")))
        .collect();
    assert_eq!(
        places,
        [
            ("auth.md5.key", "deep"),
            ("keys[0]", "first"),
            ("keys[2]", "third"),
            ("server[1].secret", "two"),
            ("server[s1].secret", "one"),
        ]
    );
    assert_eq!(
        item,
        json!({
            "name": "x",
            "password": "top",
            "keys": ["new", 7, "new"],
            "count": 5,
            "server": [{"name": "s1", "secret": "new"}, {"secret": "new"}],
            "auth": {"md5": {"key": "new"}},
        })
    );
    // Nothing is changed when `f` gives nothing.
    let before = item.clone();
    each_secret_mut(&mut item, &secrets, &[], &mut |_, _| None);
    assert_eq!(item, before);
}

/// Test review of item 71: a listed text is wrapped at any depth, a
/// mask and an encrypted or hashed copy become the placeholder, and
/// what is no text stays.
#[test]
fn rev71_mut_the_listed_form_wraps_texts_and_drops_masks_and_copies() {
    let mut v = json!({
        "name": "x",
        "secret": "text",
        "masked": "********",
        "secret_encrypted": "copy",
        "secret_hash": {"value": "copy"},
        "conf": {"psk": "deep", "list": ["one", {"two": "three"}], "n": 5, "none": null},
        "other": "kept",
    });
    let secrets = [
        "secret",
        "masked",
        "secret_encrypted",
        "secret_hash",
        "conf",
    ];
    listed_form(&mut v, &secrets);
    assert_eq!(
        v,
        json!({
            "name": "x",
            "secret": (plain("text")),
            "masked": SECRET_PLACEHOLDER,
            "secret_encrypted": SECRET_PLACEHOLDER,
            "secret_hash": {"value": SECRET_PLACEHOLDER},
            "conf": {
                "psk": (plain("deep")),
                "list": [(plain("one")), {"two": (plain("three"))}],
                "n": 5,
                "none": null,
            },
            "other": "kept",
        })
    );
}

/// Test review of item 71: a text goes out only in the plain form, a
/// `null` alone only when the caller takes it, and a list or object
/// when every member of it can go.
#[test]
fn rev71_mut_only_plain_texts_numbers_and_flags_are_sendable_as_listed() {
    let given = plain("a");
    let given = given.as_str();
    let cases = [
        (json!(given), true, true),
        (json!("a"), false, false),
        (json!(SECRET_PLACEHOLDER), false, false),
        (json!(null), false, true),
        (json!(5), true, true),
        (json!(false), true, true),
        (json!([given, null, 1]), true, true),
        (json!([given, "a"]), false, false),
        (json!({"x": given, "y": null}), true, true),
        (json!({"x": given, "y": "a"}), false, false),
    ];
    for (v, strict, with_null) in cases {
        assert_eq!(sendable_as_listed(&v, false), strict, "{v}");
        assert_eq!(sendable_as_listed(&v, true), with_null, "{v}");
    }
}

/// Test review of item 71: a secret that is an object names each of
/// its texts by the keys below it.
#[test]
fn rev71_mut_the_texts_of_a_secret_object_are_told_by_their_keys() {
    let mut item = json!({"conf": {"a": {"b": ["one", "two"]}, "c": "three", "n": 1}});
    let mut seen = Vec::new();
    each_secret_mut(&mut item, &["conf"], &[], &mut |place, value| {
        seen.push((place.to_string(), value.clone()));
        Some(Value::from("new"))
    });
    assert_eq!(
        seen,
        [
            ("conf.a.b[0]".to_string(), json!("one")),
            ("conf.a.b[1]".to_string(), json!("two")),
            ("conf.c".to_string(), json!("three")),
        ]
    );
    assert_eq!(
        item,
        json!({"conf": {"a": {"b": ["new", "new"]}, "c": "new", "n": 1}})
    );
}

/// Test review of item 71: one collection is forgotten, and the others
/// of its API and its namesake in another API stay.
#[test]
fn rev71_mut_only_the_named_collection_is_forgotten() {
    let mut ids = IdMap::default();
    for (api, collection) in [("a", "one"), ("a", "two"), ("b", "one")] {
        let listed = scope::Listed {
            name: "x".to_string(),
            id: "1".to_string(),
            revision: None,
            names: Vec::new(),
        };
        ids.record_tenant(api, collection, listed);
    }
    ids.forget_tenant("a", "one");
    assert!(ids.revisions("a", "one", "x").is_empty());
    assert_eq!(ids.revisions("a", "two", "x").len(), 1);
    assert_eq!(ids.revisions("b", "one", "x").len(), 1);
}
