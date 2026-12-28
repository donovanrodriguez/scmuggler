use super::*;

/// A path parameter (`;name=value` inside the path) is read by Java
/// servlet containers: Tomcat and Jetty take `;jsessionid=` from the
/// path as the session id, so a list URL with one carries a live
/// session. `secret_parameter` looks only after `?` and `#`, so such a
/// URL reaches a snapshot and passes the Panorama refusal, although
/// its name holds the strong word `sessionid`. `docs/limitations.md`
/// says a credential "in a path segment such as `/api/<key>/list.txt`"
/// is not caught, which does not cover a named path parameter.
#[test]
fn fix34csec_a_named_path_parameter_is_a_credential() {
    for url in [
        "https://h.example/list.txt;jsessionid=0123ABCD",
        "https://h.example/feeds;token=abc/list.txt",
    ] {
        assert!(is_secret_url(url), "{url}");
    }
}

/// Credential parameter names in common use that hold none of the
/// strong words and no weak word as a whole part: `jwt` (a JSON web
/// token, as feed services take it), `bearer`, `passcode`, and `pw`.
/// Each such URL reaches a snapshot and passes the Panorama refusal.
#[test]
fn fix34csec_common_credential_parameter_names_are_found() {
    let missed: Vec<&str> = ["jwt", "bearer", "passcode", "pw"]
        .into_iter()
        .filter(|n| !is_credential_name(n))
        .collect();
    assert!(missed.is_empty(), "not taken for credentials: {missed:?}");
}

/// Informational. ASP.NET (`HttpUtility.UrlDecode`, and with it
/// `Request.QueryString`) decodes the IIS form `%uXXXX`, so
/// `?%u0074oken=x` is the parameter `token` to such a server.
/// `percent_decode` leaves `%u` as it is. Only an author who means to
/// hide the credential writes this, so it matters for the Panorama
/// refusal of a hostile config at most.
#[test]
fn fix34csec_an_iis_unicode_escape_in_a_parameter_name_is_decoded() {
    assert!(is_credential_name("%u0074oken"));
}
