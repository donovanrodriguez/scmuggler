use super::*;
use crate::json::json;

/// Every other secret path hides whatever value it finds (a list member
/// by member, an object whole). The `@url` form of the second pass
/// hides only a string that is a secret URL (`secret_here`), so a URL
/// with a credential inside an object at that place is kept, and
/// `hide_below` then walks into it, where no path matches (a list is
/// walked member by member at the same path, so it is hidden). The
/// registry gives `type.<kind>.url` a string; an answer of another
/// shape fails open here where every other secret fails closed, and
/// `has_secret_field` says the object holds no secret, so it would be
/// written.
#[test]
fn fix34bsec_a_secret_url_in_a_list_or_object_at_an_url_place_is_hidden() {
    let c = crate::client::collection_named("external-dynamic-lists")
        .unwrap()
        .1;
    let mut leaked = Vec::new();
    for (shape, url) in [
        (
            "list",
            json!(["https://u:pw0123456789@feeds.example/l.txt"]),
        ),
        (
            "object",
            json!({"value": "https://feeds.example/l.txt?token=pw0123456789"}),
        ),
    ] {
        let item = json!({"name": "feed", "folder": "Shared", "type": {"ip": {"url": url}}});
        let out = canonicalize(vec![item.clone()], c);
        if crate::json::to_string(&out[0]).contains("pw0123456789")
            || !has_secret_field(&item, c.secret.paths)
        {
            leaked.push(shape);
        }
    }
    assert!(leaked.is_empty(), "a secret URL was kept as: {leaked:?}");
}
