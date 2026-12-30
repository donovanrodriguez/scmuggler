//! Final review of the fix pass before 1.0.0-rc1 (`f52a9ce..feb32cf`):
//! the hosts a plan names for a hidden URL. Tests named `revfin_*` fail
//! on the code as it is, `revfin_ok_*` are controls and mutant killers.
use super::url_host;

/// Both readings of a backslash are given only when the backslash sits in
/// front of an `@` of the authority (behind the last `@` the host itself
/// holds the backslash and no host is named). For a parser that does not
/// end the authority at a backslash, what stands in front of that `@` is
/// the user info. A user and a password of digits read as a host and a
/// port, so the note prints them.
#[test]
fn revfin_a_user_and_a_password_in_front_of_a_backslash_are_not_named_as_a_host() {
    for url in [
        "https://feeduser:20261230\\@lists.example/block.txt",
        "https://feeduser:20261230\\x@lists.example/block.txt",
    ] {
        let hosts = url_host(url);
        assert!(
            !hosts.iter().any(|h| h.contains("20261230")),
            "{url}: the password is named as a port: {hosts:?}"
        );
        assert!(
            !hosts.iter().any(|h| h.contains("feeduser")),
            "{url}: the user is named as a host: {hosts:?}"
        );
    }
}

/// Control: no part of the user info is named for the forms a parser
/// reads one way, whatever the scheme, the port, or the address form.
#[test]
fn revfin_ok_no_reading_of_a_plain_url_names_its_user_info() {
    for (url, hosts) in [
        (
            "HTTPS://u53r:pw0rd@Lists.Example./a",
            Some("Lists.Example."),
        ),
        ("https://u53r:@lists.example/a", Some("lists.example")),
        (
            "https://u53r%40corp:pw0rd@lists.example/a",
            Some("lists.example"),
        ),
        ("https://u53r:pw0rd@[2001:db8::1]/a", Some("[2001:db8::1]")),
        (
            "https://u53r:pw0rd@[2001:db8::1]:8443",
            Some("[2001:db8::1]:8443"),
        ),
        (
            "https://u53r:pw0rd@b\u{fc}cher.example:444/a",
            Some("b\u{fc}cher.example:444"),
        ),
        ("https:///u53r:pw0rd@lists.example", Some("lists.example")),
        ("https:u53r:pw0rd@lists.example", Some("lists.example")),
        // Read as no host at all.
        ("https://u53r:pw0rd%40lists.example/a", None),
        ("https://u53r:pw0rd@", None),
        ("https://u53r:pw0rd@:8443/a", None),
        ("https://u53r:pw0rd@[::1]:x/a", None),
        ("https://u53r:pw0rd@lists.example:80:80/a", None),
        (" https://u53r:pw0rd@lists.example/a", None),
        ("ht\ntps://u53r:pw0rd@lists.example/a", None),
        ("https:\\\\u53r:pw0rd@lists.example/a", None),
        ("https://u53r:pw0rd@lists.example\\.evil/a", None),
    ] {
        let found = url_host(url);
        assert_eq!(found, hosts, "{url}");
        assert!(
            !found
                .iter()
                .any(|h| h.contains("u53r") || h.contains("pw0rd")),
            "{url}: {found:?}"
        );
    }
}
