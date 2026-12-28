use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::json::json;

fn client(t: &FakeTransport) -> ScmClient {
    ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
}

/// A list URL with a credential is kept and sent since item 59. The
/// client hides the sent text in a server answer only as one whole
/// string, so a refusal that names the authority of the URL or its
/// credential parameter puts the password into the error on stderr.
#[test]
fn rev59_sec_a_refusal_that_names_part_of_a_sent_list_url_does_not_show_the_credential() {
    let (_, c) = collection_named("external-dynamic-lists").unwrap();
    let url = "https://feeduser:Ed1-pw77@feeds.example/l.txt?token=Tk9-zz8812";
    let list = json!({"name": "e", "type": {"ip": {
            "url": (crate::snapshot::plain(url)), "recurring": {"daily": {"at": "03"}}}}});
    assert_eq!(write_refusal(c, "Mid", &list), None);
    for (answer, secret) in [
        (
            "cannot reach feeduser:Ed1-pw77@feeds.example".to_string(),
            "Ed1-pw77",
        ),
        (
            "the parameter token=Tk9-zz8812 was rejected".to_string(),
            "Tk9-zz8812",
        ),
    ] {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(400, &answer);
        let e = client(&t)
            .with_stored_secrets(true)
            .create_in(c, Container::Folder("Mid"), &list)
            .unwrap_err();
        let sent = t.requests();
        let body = String::from_utf8_lossy(&sent[1].body).to_string();
        assert!(body.contains(url), "{body}");
        let text = format!("{e} {e:?}");
        assert!(!text.contains(secret), "{text}");
    }
}
