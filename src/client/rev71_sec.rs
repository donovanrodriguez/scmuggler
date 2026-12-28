use super::*;
use crate::json::json;

fn upload(api: &str, c: &str) -> scope::Upload {
    let c = scope::api(api).unwrap().collection(c).unwrap();
    c.request.upload.unwrap()
}

/// RFC 2046 allows a boundary of 70 characters, and one that grows by
/// two characters per scan costs the square of a hostile text.
#[test]
fn rev71_sec_a_text_that_holds_the_boundary_gives_a_short_one_quickly() {
    let words = format!("scmuggler-form{}", "-x".repeat(20_000));
    let body = json!({"name": "d", "keywords": [(words)]});
    let started = std::time::Instant::now();
    let (kind, _) = form_of(upload("dlp", "dictionaries"), &body).unwrap();
    let boundary = kind.split_once("boundary=").unwrap().1;
    assert!(
        boundary.len() <= 70,
        "{} characters after {:?}",
        boundary.len(),
        started.elapsed()
    );
}

/// An entry in the form the detail fixture has is a line of the file.
#[test]
fn rev71_sec_no_entry_of_a_list_is_dropped_from_its_file_in_silence() {
    let body = json!({"name": "l", "fqdns": {"data": ["a.example.com"], "total": 1}});
    let (_, form) = form_of(upload("adns", "custom-fqdns"), &body).unwrap();
    let form = String::from_utf8(form).unwrap();
    assert!(form.contains("a.example.com"), "{form}");
}

/// One entry of a list is one line, so an entry with a line break in
/// it must not become two entries of the tenant.
#[test]
fn rev71_sec_one_entry_never_becomes_two_lines() {
    let one = json!({"name": "d", "keywords": ["alpha\nbeta"]});
    let two = json!({"name": "d", "keywords": ["alpha", "beta"]});
    let form = |v: &Value| form_of(upload("dlp", "dictionaries"), v).map(|(_, form)| form);
    assert_ne!(form(&one), form(&two));
}
