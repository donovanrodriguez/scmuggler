//! Second review of the secrets area: `hide_values` on hostile input.
//! Tests named `rev2s_ok_*` are controls.
use super::*;

const SECRET: &str = "Zq7-invented-secret-value";

/// A server answer that repeats the first nine characters of a value the
/// request carried.
fn hostile(times: usize) -> String {
    SECRET.chars().take(9).collect::<String>().repeat(times)
}

/// Finding 5. `hide_values` hides a value that a server quotes cut short:
/// for every place where the first eight characters of a value of twelve
/// or more start, it replaces the run that follows the value with
/// `<hidden>` through `String::replace_range`. A run of another length
/// than eight moves the rest of the text each time, so an answer that
/// repeats the first nine characters of a sent secret costs the square of
/// its length: 0.7 MB took 0.4 s and 2.9 MB took 11 s in a debug build (each doubling takes
/// about four times as long), which is hours for the 64 MiB a body
/// may have. Every error answer of a write goes through it
/// (`body_snippet_hiding`, before the text is cut to 300 characters), and
/// with a trace every answer does (`trace::without_credentials`). The
/// server knows the value, because the request carried it.
#[test]
fn rev2s_an_answer_that_repeats_the_start_of_a_sent_value_is_hidden_in_linear_time() {
    let body = hostile(200_000);
    let started = std::time::Instant::now();
    let out = hide_values(&body, &[SECRET.to_string()]);
    let took = started.elapsed();
    assert!(!out.contains(&SECRET[..8]), "the starts are still there");
    assert!(
        took < std::time::Duration::from_millis(1500),
        "hiding in {} bytes took {took:?}",
        body.len()
    );
}

/// Control: what the cut-short rule is for. A value quoted whole, and one
/// quoted without its end, are both hidden.
#[test]
fn rev2s_ok_a_value_quoted_whole_or_cut_short_is_hidden() {
    let hidden = [SECRET.to_string()];
    let whole = hide_values(&format!("value '{SECRET}' is invalid"), &hidden);
    assert_eq!(whole, format!("value '{HIDDEN}' is invalid"));
    let cut = hide_values(&format!("value '{}' is too long", &SECRET[..14]), &hidden);
    assert_eq!(cut, format!("value '{HIDDEN}' is too long"));
    let small = hide_values(&hostile(50), &hidden);
    assert!(!small.contains(&SECRET[..8]), "{small}");
}
