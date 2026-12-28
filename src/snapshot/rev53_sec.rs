use super::*;

/// `masked_text` runs over every quoted server answer and every trace
/// line, so it must stay linear in a text of many `$`.
#[test]
fn rev53_sec_masking_a_text_of_many_dollar_signs_takes_linear_time() {
    let text = "$a".repeat(100_000);
    let started = std::time::Instant::now();
    let out = masked_text(&text);
    let took = started.elapsed();
    assert!(!out.is_empty());
    assert!(
        took < std::time::Duration::from_secs(2),
        "masking 200 KB took {took:?}"
    );
}
