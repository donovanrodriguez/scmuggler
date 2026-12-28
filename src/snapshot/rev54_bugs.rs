use super::*;

/// `masked_text` runs over every trace line and every quoted server
/// answer. A text with many PEM begin lines and no key in it (a
/// listing of certificates, or a hostile answer) must be masked in
/// time linear in its length: each begin line may not cost a scan of
/// the rest of the text.
#[test]
fn rev54_bug_masking_a_text_with_many_begin_lines_is_linear() {
    let text = "-----BEGIN CERTIFICATE-----\\nAAAA\\n-----END CERTIFICATE-----\\n".repeat(10_000);
    let started = std::time::Instant::now();
    let out = masked_text(&text);
    let took = started.elapsed();
    assert_eq!(out, text);
    assert!(
        took < std::time::Duration::from_secs(1),
        "{} bytes took {took:?}",
        text.len()
    );
}
