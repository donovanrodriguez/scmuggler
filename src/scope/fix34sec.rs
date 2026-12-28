use super::*;

/// `has_query_secret` compares the raw parameter name. A server or a
/// feed decodes a percent-encoded name before it reads it, so
/// `%74oken` is `token` and `p%61ssword` is `password`, and the URL
/// with that credential reaches the snapshot in clear. A credential in
/// the fragment (`#access_token=`, the OAuth implicit form) is not
/// looked at either.
#[test]
fn fix34sec_an_encoded_or_fragment_credential_makes_a_url_secret() {
    let missed = [
        "https://feeds.example/list.txt?%74oken=feedsecret",
        "https://feeds.example/list.txt?p%61ssword=feedsecret",
        "https://feeds.example/list.txt?%6Bey=feedsecret",
        "https://feeds.example/list.txt#access_token=feedsecret",
    ]
    .into_iter()
    .filter(|url| !is_secret_url(url))
    .collect::<Vec<_>>();
    assert!(missed.is_empty(), "not taken for secret URLs: {missed:?}");
}
