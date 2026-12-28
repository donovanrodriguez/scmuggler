use super::*;

/// `secret_parameter` splits a name at characters that are no ASCII
/// letter or digit and matches whole parts, so a camelCase or run-on
/// name made of two words is no credential: `authToken`, `apiToken`,
/// `sessionToken`, `clientSecret`, `privateKey`, `accessKey`,
/// `authkey`, `apitoken`. The first fix pass, which matched the words
/// anywhere in the name, took every one of them for a credential, so a
/// tenant URL with one now reaches a snapshot in clear and is written
/// back.
#[test]
fn fix34b_a_credential_name_of_two_joined_words_still_makes_a_url_secret() {
    let missed: Vec<&str> = [
        "https://feeds.example/list.txt?authToken=feedsecret",
        "https://feeds.example/list.txt?apiToken=feedsecret",
        "https://feeds.example/list.txt?sessionToken=feedsecret",
        "https://feeds.example/list.txt?clientSecret=feedsecret",
        "https://feeds.example/list.txt?privateKey=feedsecret",
        "https://feeds.example/list.txt?accessKey=feedsecret",
        "https://feeds.example/list.txt?authkey=feedsecret",
        "https://feeds.example/list.txt?apitoken=feedsecret",
    ]
    .into_iter()
    .filter(|url| !is_secret_url(url))
    .collect();
    assert!(missed.is_empty(), "not taken for secret URLs: {missed:?}");
}

/// The fragment is now checked like a query, and a fragment part
/// without `=` counts as a nameless credential when one of its words is
/// a credential word. A single-page application route
/// (`#/auth/login`) or a heading anchor (`#key-features`) is no
/// credential, but makes the URL secret: a `secret_urls` field (a
/// browser application or a browser rule redirect) then holds the
/// placeholder in a snapshot and the object is never written.
#[test]
fn fix34b_a_route_or_anchor_in_the_fragment_is_no_credential() {
    let hidden: Vec<&str> = [
        "https://app.example.com/#/auth/login",
        "https://portal.example.com/#/signature",
        "https://docs.example.com/product#key-features",
    ]
    .into_iter()
    .filter(|url| is_secret_url(url))
    .collect();
    assert!(
        hidden.is_empty(),
        "taken for secret URLs although they hold no credential: {hidden:?}"
    );
}
