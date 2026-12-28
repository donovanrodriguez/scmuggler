use super::*;

/// `without_keys` searches the whole rest of the text for a key and
/// for a passphrase prefix at every candidate, and `key_block`
/// searches the whole rest for `PRIVATE KEY-----`, so a text of many
/// `-----BEGIN ` that holds no key costs the square of its length.
/// `masked_text` runs over every trace line (a level-3 body of up to
/// 64 MiB) and every quoted server answer.
#[test]
fn rev54_sec_masking_a_text_of_many_begin_lines_is_linear() {
    let text = "-----BEGIN CERTIFICATE-----\\nAAAA\\n".repeat(20_000);
    let started = std::time::Instant::now();
    let out = masked_text(&text);
    let took = started.elapsed();
    assert_eq!(out, text);
    assert!(
        took < std::time::Duration::from_secs(2),
        "masking {} bytes took {took:?}",
        text.len()
    );
}

/// The export answer as a level-3 trace line holds it (control).
#[test]
fn rev54_sec_ok_a_key_block_in_a_json_line_is_masked() {
    let line = r#"{"response_body":{"certificate":"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nBBBBKEY\n-----END ENCRYPTED PRIVATE KEY-----\n"}}"#;
    let out = masked_text(line);
    assert!(!out.contains("BBBBKEY") && out.contains("AAAA"), "{out}");
    let multi = "é-----BEGIN é PRIVATE KEY-----é scmk1-é -----BEGIN ";
    assert_eq!(masked_text(multi), multi);
}
