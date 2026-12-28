use super::*;
use crate::json::json;

/// A URL with a credential at an `@url` path is kept in the plain
/// form, and the place still counts as a secret place afterwards. A
/// URL without a credential stays as it is.
#[test]
fn rev59_mut_a_kept_url_is_still_a_secret_place() {
    const SECRETS: &[&str] = &["type.*.url@url"];
    let url = "https://user:invented-pw@lists.example/a.txt";
    let mut v = json!({"name": "l", "type": {"ip": {"url": url}}});
    encode_listed_secrets(&mut v, SECRETS);
    let kept = v["type"]["ip"]["url"].clone();
    assert_eq!(plain_text(&kept).as_deref(), Some(url));
    assert_eq!(secret_values(&v, SECRETS), vec![kept]);
    assert!(!plain_outside_secrets(&v, SECRETS));
    hide_secret_values(&mut v, SECRETS);
    assert_eq!(v["type"]["ip"]["url"], Value::from(SECRET_PLACEHOLDER));

    let harmless = "https://lists.example/a.txt";
    let mut v = json!({"name": "l", "type": {"ip": {"url": harmless}}});
    encode_listed_secrets(&mut v, SECRETS);
    assert_eq!(v["type"]["ip"]["url"], Value::from(harmless));
}

/// The placeholder, a mask, and anything that is no text are left as
/// they are. Since the reviews of item 59 an empty text and a text
/// that looks like one of scmuggler's own forms are texts like any
/// other and are wrapped.
#[test]
fn rev59_mut_only_a_listed_text_is_put_into_the_plain_form() {
    const SECRETS: &[&str] = &["secret"];
    let made = new_password(&[7; 16]);
    let typed = supplied("invented passphrase");
    let left = [
        Value::from(SECRET_PLACEHOLDER),
        Value::from("***"),
        Value::from("********"),
        Value::Null,
        json!(5),
        json!(true),
        json!({"k": "text"}),
    ];
    for value in left {
        let mut v = json!({"name": "n", "secret": (value.clone())});
        encode_listed_secrets(&mut v, SECRETS);
        assert_eq!(v["secret"], value, "{value:?}");
    }
    for text in [
        "a*b",
        "*x",
        "x*",
        "*",
        "listed text",
        "",
        made.as_str(),
        typed.as_str(),
    ] {
        let mut v = json!({"name": "n", "secret": text});
        encode_listed_secrets(&mut v, SECRETS);
        assert_eq!(v["secret"], Value::from(plain(text)), "{text}");
        assert_eq!(v["name"], Value::from("n"));
    }
}

/// Each text of a list at a secret path is put into the plain form on
/// its own, and a mask among them stays.
#[test]
fn rev59_mut_the_texts_of_a_list_at_a_secret_path_are_kept_one_by_one() {
    let mut v = json!({"name": "n", "keys": ["one", "********", "two"]});
    encode_listed_secrets(&mut v, &["keys"]);
    assert_eq!(
        v["keys"],
        json!([(plain("one")), "********", (plain("two"))])
    );
}

/// In a list of name and value pairs with allowed names, the value of
/// an allowed entry and every name stay as listed, and the value of
/// any other entry is put into the plain form.
#[test]
fn rev59_mut_an_allowed_entry_of_a_name_and_value_list_stays_as_listed() {
    const SECRETS: &[&str] = &["gp_app_config.config.value@!connect-method,tunnel-mtu"];
    let mut v = json!({"name": "p", "gp_app_config": {"config": [
        {"name": "connect-method", "value": "user-logon"},
        {"name": "uninstall", "value": "allowed"}
    ]}});
    encode_listed_secrets(&mut v, SECRETS);
    assert_eq!(
        v["gp_app_config"]["config"],
        json!([
            {"name": "connect-method", "value": "user-logon"},
            {"name": "uninstall", "value": (plain("allowed"))}
        ])
    );
}
