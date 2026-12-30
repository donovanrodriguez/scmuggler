//! Review of the listings that a worker follows ahead (rel5a). The tests
//! named `rev5a_ok_*` are controls and pass; the others fail as long as
//! the finding they name stands.

use super::pages::{client, with_workers, ByUrl};
use super::*;
use crate::auth::test_support::token_body;
use crate::http::fake::FakeTransport;
use crate::json::json;
use std::sync::{Arc, Condvar, Mutex};

fn browser() -> &'static TenantApi {
    &crate::scope::BROWSER
}

fn of(name: &str) -> &'static TenantCollection {
    browser().collection(name).unwrap()
}

fn page(ids: &[usize], next: Option<&str>) -> String {
    let data: Vec<Value> = ids
        .iter()
        .map(|i| json!({"id": (format!("id-{i}")), "name": (format!("n{i}")), "type": "private"}))
        .collect();
    let mut info = json!({"hasNextPage": (next.is_some())});
    if let (Value::Object(fields), Some(next)) = (&mut info, next) {
        fields.insert("cursor".to_string(), Value::from(next));
    }
    json!({"pageInfo": (info), "data": (Value::Array(data))}).to_string()
}

fn first(c: &ScmClient, name: &str) -> String {
    c.first_page_url(browser(), of(name))
}

fn later(c: &ScmClient, name: &str, cursor: &str) -> String {
    format!("{}&cursor={cursor}", first(c, name))
}

fn following(t: &FakeTransport) -> (ScmClient, ByUrl) {
    t.respond(200, &token_body("tok-1", 900));
    let (mut c, by_url) = with_workers(client(t, 2), 2);
    c.tenant_page_size = Some(2);
    (c, by_url)
}

fn listings() -> Vec<Following<'static>> {
    vec![Following {
        api: browser(),
        gate: of("user-groups"),
        collections: vec![of("user-groups"), of("applications")],
    }]
}

/// A second group of listings behind a gate of its own, to see whether
/// the worker went on after the first group.
fn second_group() -> Following<'static> {
    Following {
        api: browser(),
        gate: of("application-groups"),
        collections: vec![of("application-groups"), of("device-groups")],
    }
}

fn three_pages(c: &ScmClient, by_url: &ByUrl) {
    by_url.answer(&first(c, "user-groups"), 200, &page(&[], None));
    let apps = "applications";
    by_url.answer(&first(c, apps), 200, &page(&[1, 2], Some("c1")));
    by_url.answer(&later(c, apps, "c1"), 200, &page(&[3, 4], Some("c2")));
    by_url.answer(&later(c, apps, "c2"), 200, &page(&[5], None));
}

fn settle(c: &mut ScmClient) {
    if let Some(follower) = c.follower.as_mut() {
        follower.settle();
    }
}

fn asked_in_order(t: &FakeTransport) -> Vec<String> {
    t.api_requests("browser")
        .iter()
        .map(|r| r.url.clone())
        .collect()
}

/// Control for the next test: a listing behind a gate of one page that
/// is refused ends the worker, so the gate of the next group is not asked.
#[test]
fn rev5a_ok_a_refusal_behind_a_gate_of_one_page_ends_the_worker() {
    let t = FakeTransport::default();
    let (mut c, by_url) = following(&t);
    three_pages(&c, &by_url);
    by_url.answer(&first(&c, "applications"), 403, "no role");
    by_url.answer(&first(&c, "application-groups"), 200, &page(&[], None));
    let mut all = listings();
    all.push(second_group());
    c.follow_ahead(&all).unwrap();
    settle(&mut c);
    assert_eq!(
        *by_url.seen.lock().unwrap(),
        vec![first(&c, "user-groups"), first(&c, "applications")]
    );
}

/// `Group::gated` is cleared only when the gate's listing ends with its
/// first page (`Step::Listing` with `first`). A gate of two pages leaves
/// the group gated for good: every later listing of the API is then
/// handled as the gate (a refusal skips the group, where it ends the
/// worker behind a gate of one page), and `State::unqueue` drops the
/// whole group when the main thread reads the next listing itself.
#[test]
fn rev5a_a_gate_of_two_pages_opens_its_group_like_a_gate_of_one() {
    let t = FakeTransport::default();
    let (mut c, by_url) = following(&t);
    three_pages(&c, &by_url);
    let gate = "user-groups";
    by_url.answer(&first(&c, gate), 200, &page(&[1, 2], Some("g1")));
    by_url.answer(&later(&c, gate, "g1"), 200, &page(&[3], None));
    by_url.answer(&first(&c, "applications"), 403, "no role");
    by_url.answer(&first(&c, "application-groups"), 200, &page(&[], None));
    let mut all = listings();
    all.push(second_group());
    c.follow_ahead(&all).unwrap();
    settle(&mut c);
    assert_eq!(
        *by_url.seen.lock().unwrap(),
        vec![
            first(&c, gate),
            later(&c, gate, "g1"),
            first(&c, "applications")
        ],
        "the refusal behind a gate of two pages was handled as a refused gate"
    );
}

/// A transport that waits at one URL and then panics there.
#[derive(Clone)]
struct Dies {
    inner: ByUrl,
    url: String,
    gate: Arc<(Mutex<bool>, Condvar)>,
    reached: Arc<(Mutex<bool>, Condvar)>,
}

fn set(pair: &(Mutex<bool>, Condvar)) {
    *pair.0.lock().unwrap() = true;
    pair.1.notify_all();
}

fn wait(pair: &(Mutex<bool>, Condvar)) {
    let mut done = pair.0.lock().unwrap();
    while !*done {
        done = pair.1.wait(done).unwrap();
    }
}

impl Transport for Dies {
    fn send(&self, req: &Request) -> Result<Response, HttpError> {
        if req.url == self.url {
            set(&self.reached);
            wait(&self.gate);
            panic!("the worker dies in the middle of a request (a test)");
        }
        self.inner.send(req)
    }
}

/// Control: the main thread waits for a page the worker is asking for,
/// the worker's thread dies there, and the main thread asks for that page
/// and the rest itself. Without `Finish` this test never ends.
#[test]
fn rev5a_ok_a_worker_that_dies_leaves_no_one_waiting() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let mut c = client(&t, 2);
    c.tenant_page_size = Some(2);
    let dies = Dies {
        inner: ByUrl::default(),
        url: later(&c, "applications", "c1"),
        gate: Arc::default(),
        reached: Arc::default(),
    };
    let shared = dies.clone();
    let mut c = c.with_workers(
        Box::new(move || Ok(Box::new(shared.clone()) as Box<dyn Transport>)),
        2,
    );
    three_pages(&c, &dies.inner);
    c.follow_ahead(&listings()).unwrap();
    wait(&dies.reached);
    let gate = dies.gate.clone();
    let release = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(50));
        set(&gate);
    });
    t.respond_api("browser", 200, &page(&[3, 4], Some("c2")));
    t.respond_api("browser", 200, &page(&[5], None));
    let listed = c.list_tenant(browser(), of("applications")).unwrap();
    release.join().unwrap();
    assert_eq!(listed.len(), 5);
    assert_eq!(
        asked_in_order(&t),
        vec![
            later(&c, "applications", "c1"),
            later(&c, "applications", "c2")
        ]
    );
}

/// Control: a worker that gets no transport asks for nothing, and the
/// main thread reads everything itself without waiting.
#[test]
fn rev5a_ok_a_worker_without_a_transport_follows_nothing() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let mut c = client(&t, 2).with_workers(
        Box::new(|| Err(HttpError::Tls("no roots (a test)".to_string()))),
        2,
    );
    c.tenant_page_size = Some(2);
    c.follow_ahead(&listings()).unwrap();
    t.respond_api("browser", 200, &page(&[], None));
    assert!(c
        .list_tenant(browser(), of("user-groups"))
        .unwrap()
        .is_empty());
    assert_eq!(asked_in_order(&t), vec![first(&c, "user-groups")]);
}

/// Control: the token a worker sent is hidden in the text of an answer
/// the worker kept, also after the main thread got a new token.
#[test]
fn rev5a_ok_the_token_of_the_worker_is_hidden_in_an_answer_it_kept() {
    let t = FakeTransport::default();
    let (mut c, by_url) = following(&t);
    three_pages(&c, &by_url);
    by_url.answer(
        &later(&c, "applications", "c1"),
        400,
        "{\"echo\":\"Bearer tok-1\"}",
    );
    c.follow_ahead(&listings()).unwrap();
    settle(&mut c);
    c.auth.invalidate();
    t.respond(200, &token_body("tok-2", 900));
    let e = c.list_tenant(browser(), of("applications")).unwrap_err();
    let text = e.to_string();
    assert!(
        matches!(e, ClientError::Status { status: 400, .. }),
        "{text}"
    );
    assert!(!text.contains("tok-1"), "{text}");
    assert!(asked_in_order(&t).is_empty(), "the kept answer was the one");
    assert!(c.follower.is_none());
}

/// Control: a request that is no GET never takes a kept answer, also for
/// the URL of one.
#[test]
fn rev5a_ok_a_write_never_takes_a_followed_answer() {
    let t = FakeTransport::default();
    let (mut c, by_url) = following(&t);
    three_pages(&c, &by_url);
    c.follow_ahead(&listings()).unwrap();
    settle(&mut c);
    let kept = c.follower.as_ref().unwrap().kept();
    assert_eq!(kept.len(), 4);
    let gate = of("user-groups");
    let size = "2".to_string();
    let query = tenant_page_query(gate, Paging::Cursor, &size, "", "");
    t.respond_api("browser", 201, "{}");
    c.send_with(
        browser().base_url,
        Method::Post,
        gate.list_path,
        &query,
        Some(&json!({"name": "g"})),
        &[],
    )
    .unwrap();
    let sent = t.api_requests("browser");
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].method, Method::Post);
    assert_eq!(sent[0].url, first(&c, "user-groups"));
    assert_eq!(c.follower.as_ref().unwrap().kept(), kept);
}

/// Control: the worker asks for no more pages of one listing than the
/// main thread would, and a kept answer is taken once: a second read of
/// the same listing is asked for in order.
#[test]
fn rev5a_ok_the_worker_stops_at_the_page_limit_and_an_answer_is_taken_once() {
    let t = FakeTransport::default();
    let (mut c, by_url) = following(&t);
    three_pages(&c, &by_url);
    c.max_pages = 2;
    c.follow_ahead(&listings()).unwrap();
    settle(&mut c);
    assert_eq!(
        *by_url.seen.lock().unwrap(),
        vec![
            first(&c, "user-groups"),
            first(&c, "applications"),
            later(&c, "applications", "c1")
        ]
    );
    let e = c.list_tenant(browser(), of("applications")).unwrap_err();
    assert!(matches!(e, ClientError::Pagination { .. }), "{e}");
    assert!(asked_in_order(&t).is_empty());

    let t = FakeTransport::default();
    let (mut c, by_url) = following(&t);
    three_pages(&c, &by_url);
    c.follow_ahead(&listings()).unwrap();
    settle(&mut c);
    assert!(c
        .list_tenant(browser(), of("user-groups"))
        .unwrap()
        .is_empty());
    t.respond_api("browser", 200, &page(&[9], None));
    assert_eq!(
        c.list_tenant(browser(), of("user-groups")).unwrap().len(),
        1
    );
    assert_eq!(asked_in_order(&t), vec![first(&c, "user-groups")]);
}

/// Control: a 401 that the worker kept for a later page is the main
/// thread's cue for a new token, and the page is then asked in order;
/// it is not the refusal of a product.
#[test]
fn rev5a_ok_a_kept_401_of_a_later_page_costs_one_token_and_no_data() {
    let t = FakeTransport::default();
    let (mut c, by_url) = following(&t);
    three_pages(&c, &by_url);
    by_url.answer(&later(&c, "applications", "c1"), 401, "expired");
    c.follow_ahead(&listings()).unwrap();
    settle(&mut c);
    assert_eq!(by_url.seen.lock().unwrap().len(), 3);
    t.respond(200, &token_body("tok-2", 900));
    t.respond_api("browser", 200, &page(&[3, 4], Some("c2")));
    t.respond_api("browser", 200, &page(&[5], None));
    let listed = c.list_tenant(browser(), of("applications")).unwrap();
    assert_eq!(listed.len(), 5);
    let sent = t.api_requests("browser");
    assert_eq!(sent.len(), 2);
    assert!(sent
        .iter()
        .all(|r| r.header_value("Authorization") == Some("Bearer tok-2")));
    assert!(c.follower.is_none());
}

/// Control: the later pages of an offset listing are not fetched ahead
/// for an API that takes the tenant's region in a header, because a
/// worker sends `Authorization` alone; every page is asked for in order
/// with the header.
#[test]
fn rev5a_ok_offset_pages_of_an_api_with_a_region_header_are_read_in_order() {
    let ztna = &crate::scope::ZTNA;
    let groups = ztna.collection("connector-groups").unwrap();
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let plain = client(&t, 200).with_region(Some("americas".to_string()));
    let (mut c, by_url) = with_workers(plain, 3);
    c.tenant_page_size = Some(2);
    let page = |offset: usize, count: usize| {
        let data: Vec<Value> = (offset..offset + count)
            .map(|i| json!({"oid": (format!("o-{i}")), "name": (format!("g{i}"))}))
            .collect();
        json!({"data": (Value::Array(data)), "total": 7, "limit": 2, "offset": offset}).to_string()
    };
    for (offset, count) in [(0, 2), (2, 2), (4, 2), (6, 1)] {
        t.respond_api(ztna.name, 200, &page(offset, count));
    }
    let listed = c.list_tenant(ztna, groups).unwrap();
    assert_eq!(listed.len(), 7);
    assert!(by_url.seen().is_empty(), "{:?}", by_url.seen());
    let sent = t.api_requests(ztna.name);
    assert_eq!(sent.len(), 4);
    assert!(sent
        .iter()
        .all(|r| r.header_value("x-panw-region") == Some("americas")));
}
