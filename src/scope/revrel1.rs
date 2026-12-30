//! The hosts a plan names for a hidden URL (review of 2026-12-29).
use super::url_host;

#[test]
fn a_url_that_reads_one_way_has_one_host_without_its_user_info() {
    for (url, host) in [
        ("https://lists.example/a?b#c", "lists.example"),
        ("https://user:pw@lists.example:8443/a", "lists.example:8443"),
        ("https:/user:pw@lists.example/a", "lists.example"),
        ("//user:pw@lists.example/a", "lists.example"),
        ("user:pw@lists.example/a", "lists.example"),
        ("lists.example", "lists.example"),
        ("https://u@[2001:db8::1]:8443/a", "[2001:db8::1]:8443"),
        ("https://[::1]/a", "[::1]"),
    ] {
        assert_eq!(url_host(url), Some(host), "{url}");
    }
}

/// A backslash in front of an `@` reads as the end of the host for some
/// parsers and as user info for others, so no host and no part of the
/// URL is named.
#[test]
fn a_backslash_in_the_authority_names_no_host() {
    for url in [
        "https://lists.evil.example\\@lists.good.example/a?token=x",
        "https://tok-Zq7Lm2Xw9\\@lists.example/",
        "https://lists.example\\evil/a",
    ] {
        assert_eq!(url_host(url), None, "{url}");
    }
}

#[test]
fn a_url_whose_host_is_in_doubt_names_none() {
    for url in [
        "https://user:pw/9@lists.example/a",
        "https://user:12345?x@lists.example/a",
        "https://user:12345#x@lists.example/a",
        "https://lists.example/a?mail=a@b",
        "https://user:pw\\@lists.example/a",
        "https://a@b\\c/d",
        "https://user:pw",
        "https://host:/a",
        "https://[::1]x/a",
        "",
    ] {
        assert!(url_host(url).is_none(), "{url}: {:?}", url_host(url));
    }
}
