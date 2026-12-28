use super::*;

/// Low, a word list gap that the previous review named without a test.
/// PHP's session id parameter is `PHPSESSID` (`session.use_trans_sid`
/// puts it into URLs), which holds `sessid` but not `sessionid`, and
/// `sid` is the session id parameter of many other servers. Since this
/// pass a named path parameter is read, but `;jsessionid=` is the only
/// session name of that kind the words cover.
#[test]
fn fix34dsec_common_session_id_parameter_names_are_found() {
    let missed: Vec<&str> = [
        "https://h.example/list.txt?PHPSESSID=0123abcd",
        "https://h.example/list.txt?sid=0123abcd",
    ]
    .into_iter()
    .filter(|u| !is_secret_url(u))
    .collect();
    assert!(missed.is_empty(), "not taken for credentials: {missed:?}");
}
