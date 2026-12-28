use super::*;
use crate::auth::test_support::{token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::json::json;

/// An answer fetched ahead by a worker thread was sent with the token
/// of the moment of the prefetch. When the main thread takes it, the
/// token may have been refreshed (it is refreshed 60 s before expiry,
/// so the old one still works). `send_with` hides the current token
/// and the authenticator's values, not the token the kept request
/// carried, so an error page that echoes the request prints a token
/// the server still accepts.
#[test]
fn fix34sec_a_kept_answer_that_echoes_the_token_it_was_sent_with_hides_it() {
    let t = FakeTransport::default();
    let clock = FakeClock::new();
    let auth = Authenticator::new(
        "svc@1234567890.iam.panserviceaccount.com",
        Secret::new("s3cret"),
        "1234567890",
        Box::new(clock.clone()),
    );
    let mut c = ScmClient::new(Box::new(t.clone()), auth);
    c.page_size = 2;
    t.respond(200, &token_body("tok-old-0123456789abcdef", 900));
    let first = c.auth.token(c.transport.as_ref()).unwrap();
    assert_eq!(first, "tok-old-0123456789abcdef");
    let url = format!("{BASE_URL}/config/objects/v1/tags?folder=Shared&limit=2&offset=0");
    c.prefetched.insert(
            url,
            Ok(Response {
                status: 403,
                headers: Vec::new(),
                body: json!({"message": "denied", "echo": "Authorization: Bearer tok-old-0123456789abcdef"})
                    .to_string()
                    .into_bytes(),
            }),
        );
    clock.advance(std::time::Duration::from_secs(850));
    t.respond(200, &token_body("tok-new-fedcba9876543210", 900));
    let (_, tags) = collection_named("tags").unwrap();
    let err = c.list_collection(tags, "Shared").unwrap_err();
    let text = format!("{err} {err:?}");
    assert!(
        !text.contains("tok-old-0123456789abcdef"),
        "the token the kept request carried reached the error: {text}"
    );
}

/// The client is the second line behind the planner. The planner
/// refuses a snippet whose name is a locked one in another letter
/// case (`writable_snippet`), but `write_body_in` compares
/// `LOCKED_SNIPPETS` exactly, so a create into `Predefined-Snippet`
/// or `PREDEFINED` passes the client.
#[test]
fn fix34sec_the_client_refuses_a_locked_snippet_name_in_any_letter_case() {
    let (_, tags) = collection_named("tags").unwrap();
    for name in ["Predefined-Snippet", "PREDEFINED", "Predefined"] {
        let t = FakeTransport::default();
        let clock = FakeClock::new();
        let auth = Authenticator::new(
            "svc@1234567890.iam.panserviceaccount.com",
            Secret::new("s3cret"),
            "1234567890",
            Box::new(clock.clone()),
        );
        let mut c = ScmClient::new(Box::new(t.clone()), auth);
        t.respond(200, &token_body("tok-1", 900)).respond(
            201,
            &json!({"id": "00000000-0000-4000-8000-000000000001", "name": "x"}).to_string(),
        );
        let got = c.create_in(tags, Container::Snippet(name), &json!({"name": "x"}));
        assert!(
            matches!(got, Err(ClientError::BadArgument(_))),
            "a write into snippet `{name}` was not refused before sending: {got:?}"
        );
    }
}
