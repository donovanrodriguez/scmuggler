use super::*;

/// The second fix pass changed the name match from "holds one of the
/// words" to "has a part, split at every character that is no ASCII
/// letter or digit, that is one of the words", so that `keyword` and
/// `monkey` no longer match. A name written in camel case or run
/// together is one part, so the common credential parameters below no
/// longer match, where the tree before the second pass found every one
/// of them. Such a URL reaches a snapshot (`secret_urls`, the `@url`
/// of the external dynamic lists) and passes the Panorama refusal
/// (`credential_parameter`). Splitting at a lower-to-upper case change
/// and matching the longer words (`token`, `secret`, `password`,
/// `passwd`, `credential`, `signature`) anywhere in a part would keep
/// `keyword`, `design`, `monkey`, and `author` out.
#[test]
fn fix34bsec_a_credential_parameter_in_camel_case_or_run_together_is_found() {
    let missed: Vec<&str> = [
        "https://h/l.txt?clientSecret=s3cr3t",
        "https://h/l.txt?apiToken=t0k3n",
        "https://h/l.txt?authToken=t0k3n",
        "https://h/l.txt?sessionToken=t0k3n",
        "https://h/l.txt?privateKey=k3y",
        "https://h/l.txt?CLIENTSECRET=s3cr3t",
        "https://h/l.txt?userpassword=pw",
        "https://h/l.txt?sharedSecret=s3cr3t",
    ]
    .into_iter()
    .filter(|url| !has_query_secret(url))
    .collect();
    assert!(
        missed.is_empty(),
        "these URLs carry a credential in their query and are not secret: {missed:?}"
    );
    for url in [
        "https://h/x?keyword=a",
        "https://h/x?design=b",
        "https://h/x?monkey=c",
        "https://h/x?author=d",
    ] {
        assert!(!has_query_secret(url), "{url}");
    }
}
