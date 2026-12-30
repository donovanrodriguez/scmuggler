use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::json::json;

const NOT_FOUND: &str = r#"{"statusCode": 404, "error": "Not Found"}"#;

fn client(t: &FakeTransport, page_size: usize) -> ScmClient {
    let mut c = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
    c.page_size = page_size;
    c
}

/// The first page of two: two items of three.
fn first_page(container: (&str, &str)) -> String {
    let item = |n: &str| {
        let mut object = json::Map::new();
        for (key, value) in [("id", n), ("name", n), container] {
            object.insert(key.to_string(), Value::from(value));
        }
        Value::from(object)
    };
    json!({"data": [(item("a")), (item("b"))], "limit": 2, "offset": 0, "total": 3}).to_string()
}

/// A path that answered its first page is served. An HTTP 404 for a
/// later page is a failure of that listing, as for every other
/// collection (and as a tenant-level listing treats a later page): it
/// is no refusal that an export records, and the collection is still
/// asked for the next folder.
#[test]
fn rev76_bug_a_404_for_a_later_page_does_not_mean_the_tenant_does_not_serve_the_path() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let mut c = client(&t, 2);
    let steering = collection_named("steering-rules").unwrap().1;
    t.respond_shaped_for(steering.name, 200, &first_page(("folder", "Branch")));
    t.respond_shaped_for(steering.name, 404, NOT_FOUND);
    let listed = c.list_collection(steering, "Branch");
    assert!(
        matches!(listed, Err(ClientError::Status { status: 404, .. })),
        "{listed:?}"
    );
    // The next folder is asked: the path was seen to answer.
    let before = t.shaped_requests().len();
    let next = c.list_collection(steering, "Other");
    assert!(
        matches!(next, Ok(ref items) if items.is_empty()),
        "{next:?}"
    );
    assert_eq!(t.shaped_requests().len(), before + 1);
}

/// The same for a snippet, where the answer of the change is an empty
/// listing: the two objects of the first page are gone without an
/// error.
#[test]
fn rev76_bug_a_404_for_a_later_page_of_a_snippet_is_not_an_empty_listing() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let mut c = client(&t, 2);
    let steering = collection_named("steering-rules").unwrap().1;
    t.respond_snippet(steering.name, 200, &first_page(("snippet", "s")));
    t.respond_snippet(steering.name, 404, NOT_FOUND);
    let listed = c.list_in(steering, Container::Snippet("s"));
    assert!(
        matches!(listed, Err(ClientError::Status { status: 404, .. })),
        "{listed:?}"
    );
}

/// Only the HTTP 404 of a path that does not exist says that a tenant
/// does not serve a collection: a 403 fails the read as before, and
/// the path is asked again.
#[test]
fn rev76_mut_a_403_is_no_sign_of_a_path_the_tenant_does_not_serve() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let mut c = client(&t, 200);
    let steering = collection_named("steering-rules").unwrap().1;
    t.respond_shaped_for(steering.name, 403, r#"{"error": "AUTHZ_DENIED"}"#);
    let listed = c.list_collection(steering, "Branch");
    assert!(
        matches!(listed, Err(ClientError::Status { status: 403, .. })),
        "{listed:?}"
    );
    let before = t.shaped_requests().len();
    assert!(c.list_collection(steering, "Other").unwrap().is_empty());
    assert_eq!(t.shaped_requests().len(), before + 1);
}

/// A worker transport that answers the steering rules with the HTTP
/// 404 of a path that does not exist and everything else with an
/// empty listing.
#[derive(Clone, Default)]
struct Workers {
    seen: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl Transport for Workers {
    fn send(&self, req: &Request) -> Result<Response, HttpError> {
        self.seen.lock().unwrap().push(req.url.clone());
        let (status, body) = match req.url.contains("/steering-rules?") {
            true => (404, NOT_FOUND.to_string()),
            false => (
                200,
                r#"{"data": [], "limit": 200, "offset": 0, "total": 0}"#.to_string(),
            ),
        };
        Ok(Response {
            status,
            headers: Vec::new(),
            body: body.into_bytes(),
        })
    }
}

/// The answer a worker fetched ahead settles the question like one
/// received in order, and the listings of the next folder are fetched
/// ahead without the path the tenant does not serve.
#[test]
fn rev76_mut_an_unserved_path_is_not_fetched_ahead_for_the_next_folder() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let workers = Workers::default();
    let mut c = client(&t, 200);
    let shared = workers.clone();
    c.workers = Some(std::sync::Arc::new(Box::new(move || {
        Ok(Box::new(shared.clone()) as Box<dyn Transport>)
    })));
    c.jobs = 2;
    let of = |name: &str| collection_named(name).unwrap().1;
    let (steering, templates, tags) = (of("steering-rules"), of("ha-templates"), of("tags"));
    let listings = |folder: &'static str| [(steering, folder), (templates, folder), (tags, folder)];
    // The question is settled before anything is fetched ahead.
    t.does_not_serve(steering.name);
    assert!(!c.serves(steering).unwrap());
    let asked = |workers: &Workers, folder: &str| {
        let seen = workers.seen.lock().unwrap();
        seen.iter()
            .filter(|u| u.contains("/steering-rules?"))
            .filter(|u| u.contains(&format!("folder={folder}")))
            .count()
    };
    for folder in ["One", "Two"] {
        c.prefetch(&listings(folder)).unwrap();
        assert_eq!(asked(&workers, folder), 0);
        assert!(matches!(
            c.list_collection(steering, folder),
            Err(ClientError::FolderUnavailable { status: 404, .. })
        ));
        assert!(c.list_collection(templates, folder).unwrap().is_empty());
    }
    assert_eq!(workers.seen.lock().unwrap().len(), 4);
    // The token and the two questions went through the main transport.
    assert_eq!(t.all_requests().len(), 3);
}
