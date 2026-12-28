use super::*;
use crate::json::json;

const SECRETS: &[&str] = &["format.*.headers.value"];

fn profile(value: &str) -> Value {
    json!({"name": "hook", "format": {"system": {
            "headers": [{"name": "X-Key", "value": value}]}}})
}

/// A listed text that happens to have the plain form (`scmx1-` and an
/// even run of hex of UTF-8 bytes) is left as it is, so the snapshot
/// holds it as the plain form of ANOTHER text, and a write sends that
/// other text (`decode_plain`): here `hi` for the listed `scmx1-6869`.
/// The plan shows `<secret>` either way.
#[test]
fn rev59_sec_a_listed_text_in_the_plain_form_is_sent_back_as_it_was_listed() {
    for listed in ["scmx1-6869", "scmx1-00", "scmx1-c3bc"] {
        let mut v = profile(listed);
        encode_listed_secrets(&mut v, SECRETS);
        let kept = &v["format"]["system"]["headers"][0]["value"];
        let mut wire = v.clone();
        decode_plain(&mut wire, &mut Vec::new());
        assert_eq!(
            wire["format"]["system"]["headers"][0]["value"], listed,
            "a write would send another text than the tenant listed (kept as {kept:?})"
        );
    }
}

/// A mask of asterisks is the only mask that is not taken for the
/// secret. Bullets, which is how a UI masks a password, are kept and
/// would be sent to another tenant as the secret, with `<secret>` in
/// the plan and no word about it.
#[test]
fn rev59_sec_a_mask_of_bullets_is_not_kept_as_the_secret() {
    for mask in [
        "\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}",
        "\u{25cf}\u{25cf}\u{25cf}\u{25cf}",
    ] {
        let mut v = profile(mask);
        encode_listed_secrets(&mut v, SECRETS);
        let kept = canonicalize_keeping(
            vec![v],
            crate::client::collection_named("http-server-profiles")
                .unwrap()
                .1,
            true,
        );
        assert_eq!(
            kept[0]["format"]["system"]["headers"][0]["value"], SECRET_PLACEHOLDER,
            "the mask {mask:?} is kept as a secret"
        );
    }
}

/// `shown_pair` looks every masked string of the new side up in a list
/// of the old side's. Until item 59 an object held a handful of stored
/// secrets; now every listed header value or app setting is one, so an
/// update of an object with many of them prints in quadratic time
/// (20,000 entries: 2.4 s in a debug build, 100,000: about a minute).
#[test]
fn rev59_sec_a_printed_update_with_many_listed_secrets_is_linear() {
    let headers: Vec<Value> = (0..40_000)
        .map(|i| json!({"name": (format!("h{i}")), "value": (plain(&format!("v{i}")))}))
        .collect();
    let v = json!({"name": "x", "format": {"system": {"headers": (Value::Array(headers))}}});
    let started = std::time::Instant::now();
    let _ = shown_pair(&v, &v);
    let took = started.elapsed();
    // A loaded CI runner took 2.1 s for the linear form (2026-12-28); the
    // quadratic form takes about 10 s on a fast machine.
    assert!(took < std::time::Duration::from_secs(6), "took {took:?}");
}
