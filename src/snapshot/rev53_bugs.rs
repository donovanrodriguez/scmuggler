use super::*;

/// `masked_text` reads every server answer that an error quotes and
/// every trace line, so it must be linear in the text.
#[test]
fn rev53_bug_masking_a_text_of_many_dollar_signs_is_linear() {
    let text = "$1".repeat(30_000);
    let start = std::time::Instant::now();
    let out = masked_text(&text);
    let took = start.elapsed();
    assert_eq!(out.len(), text.len());
    assert!(
        took < std::time::Duration::from_secs(2),
        "60 KB took {took:?}"
    );
}

/// A side that keeps no secrets must not rewrite ordinary config: a
/// text outside every secret path that only looks like a crypt string
/// stays as it is.
#[test]
fn rev53_bug_a_text_outside_a_secret_path_is_never_replaced_as_a_hash() {
    for text in [
        "$USD$1,000,000.00/year,billed=monthly",
        "$1$2$3$4$5$6$7$8$9$10$11$12$13$14$15",
    ] {
        let mut v = crate::json::parse(r#"{"name":"n","password":"x"}"#).unwrap();
        v.as_object_mut()
            .unwrap()
            .insert("description".to_string(), Value::from(text));
        without_stored(&mut v, &["password"]);
        assert_eq!(v["password"], SECRET_PLACEHOLDER);
        assert_eq!(v["description"], text);
    }
}
