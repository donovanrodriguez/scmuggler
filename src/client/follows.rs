//! Cursor listings that a worker follows ahead (`follow_ahead`).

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

/// One page of a cursor listing with the items `ids`.
fn page(ids: &[usize], next: Option<&str>, total: Option<usize>) -> String {
    let data: Vec<Value> = ids
        .iter()
        .map(|i| json!({"id": (format!("id-{i}")), "name": (format!("n{i}")), "type": "private"}))
        .collect();
    let mut info = json!({"hasNextPage": (next.is_some())});
    if let (Value::Object(fields), Some(next)) = (&mut info, next) {
        fields.insert("cursor".to_string(), Value::from(next));
    }
    if let (Value::Object(fields), Some(total)) = (&mut info, total) {
        fields.insert("totalCount".to_string(), Value::from(total as u64));
    }
    json!({"pageInfo": (info), "data": (Value::Array(data))}).to_string()
}

fn first(c: &ScmClient, name: &str) -> String {
    c.first_page_url(browser(), of(name))
}

fn later(c: &ScmClient, name: &str, cursor: &str) -> String {
    format!("{}&cursor={cursor}", first(c, name))
}

/// A client with workers, a token, and a tenant page size of two.
fn following(t: &FakeTransport, jobs: usize) -> (ScmClient, ByUrl) {
    t.respond(200, &token_body("tok-1", 900));
    let (mut c, by_url) = with_workers(client(t, 2), jobs);
    c.tenant_page_size = Some(2);
    (c, by_url)
}

fn listings() -> Vec<Following<'static>> {
    vec![Following {
        api: browser(),
        gate: of("user-groups"),
        collections: vec![of("user-groups"), of("tags"), of("applications")],
    }]
}

/// Three pages of applications behind a gate that answers.
fn three_pages(c: &ScmClient, by_url: &ByUrl) {
    by_url.answer(&first(c, "user-groups"), 200, &page(&[], None, None));
    let apps = "applications";
    by_url.answer(&first(c, apps), 200, &page(&[1, 2], Some("c1"), Some(5)));
    by_url.answer(&later(c, apps, "c1"), 200, &page(&[3, 4], Some("c2"), None));
    by_url.answer(&later(c, apps, "c2"), 200, &page(&[5], None, None));
}

fn settle(c: &mut ScmClient) {
    if let Some(follower) = c.follower.as_mut() {
        follower.settle();
    }
}

fn listing_requests(t: &FakeTransport) -> Vec<String> {
    t.api_requests("browser")
        .iter()
        .map(|r| r.url.clone())
        .collect()
}

#[test]
fn a_cursor_listing_is_followed_page_after_page_and_taken_in_order() {
    let t = FakeTransport::default();
    let (mut c, by_url) = following(&t, 2);
    three_pages(&c, &by_url);
    c.follow_ahead(&listings()).unwrap();
    settle(&mut c);
    let apps = "applications";
    assert_eq!(
        *by_url.seen.lock().unwrap(),
        vec![
            first(&c, "user-groups"),
            first(&c, apps),
            later(&c, apps, "c1"),
            later(&c, apps, "c2")
        ],
        "the gate first, then each page with the cursor of the one before"
    );
    assert!(by_url.other_headers.lock().unwrap().is_empty());
    assert!(c
        .list_tenant(browser(), of("user-groups"))
        .unwrap()
        .is_empty());
    let listed = c.list_tenant(browser(), of(apps)).unwrap();
    let ids: Vec<&str> = listed.iter().filter_map(|i| i["id"].as_str()).collect();
    assert_eq!(ids, ["id-1", "id-2", "id-3", "id-4", "id-5"]);
    assert!(
        listing_requests(&t).is_empty(),
        "{:?}",
        listing_requests(&t)
    );
    assert!(c.follower.as_ref().unwrap().kept().is_empty());
}

#[test]
fn the_checks_of_a_listing_run_on_what_was_followed() {
    let t = FakeTransport::default();
    let (mut c, by_url) = following(&t, 2);
    three_pages(&c, &by_url);
    // The total of the first page does not fit what arrives.
    let apps = "applications";
    by_url.answer(&first(&c, apps), 200, &page(&[1, 2], Some("c1"), Some(9)));
    c.follow_ahead(&listings()).unwrap();
    settle(&mut c);
    let e = c.list_tenant(browser(), of(apps)).unwrap_err();
    assert!(matches!(e, ClientError::Pagination { .. }), "{e}");
    assert!(c.follower.is_none(), "a failed listing leaves nothing kept");
}

#[test]
fn a_refused_gate_is_kept_and_nothing_else_of_the_api_is_asked() {
    let t = FakeTransport::default();
    let (mut c, by_url) = following(&t, 2);
    three_pages(&c, &by_url);
    by_url.answer(&first(&c, "user-groups"), 403, "no role");
    c.follow_ahead(&listings()).unwrap();
    settle(&mut c);
    assert_eq!(by_url.seen(), vec![first(&c, "user-groups")]);
    let e = c.list_tenant(browser(), of("user-groups")).unwrap_err();
    assert!(
        matches!(e, ClientError::TenantApiUnavailable { status: 403, .. }),
        "{e}"
    );
    assert!(listing_requests(&t).is_empty());
}

#[test]
fn nothing_is_followed_without_workers_with_one_job_or_after_a_stop() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let mut plain = client(&t, 2);
    plain.follow_ahead(&listings()).unwrap();
    assert!(plain.follower.is_none());
    assert!(t.all_requests().is_empty(), "not even a token");

    let (mut one, by_url) = following(&FakeTransport::default(), 1);
    one.follow_ahead(&listings()).unwrap();
    assert!(one.follower.is_none() && by_url.seen().is_empty());

    let t = FakeTransport::default();
    let (c, by_url) = following(&t, 2);
    let stop = crate::interrupt::Interrupt::new();
    let mut c = c.with_interrupt(stop.clone());
    stop.request();
    c.follow_ahead(&listings()).unwrap();
    assert!(c.follower.is_none() && by_url.seen().is_empty());
    assert!(t.all_requests().is_empty(), "no token after a stop");
}

#[test]
fn a_collection_with_headers_or_a_parent_is_left_to_the_main_thread() {
    let t = FakeTransport::default();
    let (mut c, by_url) = following(&t, 2);
    three_pages(&c, &by_url);
    let mut all = listings();
    all[0].collections.push(of("user-group-members"));
    c.follow_ahead(&all).unwrap();
    settle(&mut c);
    let tags = first(&c, "tags");
    assert!(by_url
        .seen()
        .iter()
        .all(|url| *url != tags && !url.contains("/members")));

    // A gate the worker may not ask for: the API is not followed.
    let t = FakeTransport::default();
    let (mut c, by_url) = following(&t, 2);
    let gated = vec![Following {
        api: browser(),
        gate: of("tags"),
        collections: vec![of("applications")],
    }];
    c.follow_ahead(&gated).unwrap();
    assert!(c.follower.is_none() && by_url.seen().is_empty());
}

#[test]
fn a_401_ends_the_worker_and_the_main_thread_goes_on_with_a_new_token() {
    let t = FakeTransport::default();
    let (mut c, by_url) = following(&t, 2);
    three_pages(&c, &by_url);
    let apps = "applications";
    by_url.answer(&later(&c, apps, "c1"), 401, "expired");
    c.follow_ahead(&listings()).unwrap();
    settle(&mut c);
    assert_eq!(
        by_url.seen.lock().unwrap().len(),
        3,
        "nothing after the 401"
    );
    t.respond(200, &token_body("tok-2", 900));
    t.respond_api("browser", 200, &page(&[3, 4], Some("c2"), None));
    t.respond_api("browser", 200, &page(&[5], None, None));
    let listed = c.list_tenant(browser(), of(apps)).unwrap();
    assert_eq!(listed.len(), 5);
    assert_eq!(
        listing_requests(&t),
        vec![later(&c, apps, "c1"), later(&c, apps, "c2")]
    );
    let auth = t.api_requests("browser")[0]
        .header_value("authorization")
        .map(str::to_string);
    assert_eq!(auth.as_deref(), Some("Bearer tok-2"));
    assert!(c.follower.is_none(), "the kept answers went with the token");
}

#[test]
fn a_server_error_is_not_kept_and_the_main_thread_asks_again() {
    for status in [429, 503] {
        let t = FakeTransport::default();
        let (mut c, by_url) = following(&t, 2);
        three_pages(&c, &by_url);
        let apps = "applications";
        by_url.answer(&later(&c, apps, "c1"), status, "later");
        c.follow_ahead(&listings()).unwrap();
        settle(&mut c);
        t.respond_api("browser", 200, &page(&[3, 4], Some("c2"), None));
        t.respond_api("browser", 200, &page(&[5], None, None));
        assert_eq!(c.list_tenant(browser(), of(apps)).unwrap().len(), 5);
        assert_eq!(listing_requests(&t).len(), 2, "status {status}");
    }
}

#[test]
fn a_repeated_cursor_is_followed_no_further_and_is_the_error_it_was() {
    let t = FakeTransport::default();
    let (mut c, by_url) = following(&t, 2);
    three_pages(&c, &by_url);
    let apps = "applications";
    by_url.answer(
        &later(&c, apps, "c1"),
        200,
        &page(&[3, 4], Some("c1"), None),
    );
    c.follow_ahead(&listings()).unwrap();
    settle(&mut c);
    assert_eq!(by_url.seen.lock().unwrap().len(), 3);
    let e = c.list_tenant(browser(), of(apps)).unwrap_err();
    assert!(e.to_string().contains("repeats a cursor"), "{e}");
    assert!(listing_requests(&t).is_empty());
}

#[test]
fn stopping_drops_what_was_kept() {
    let t = FakeTransport::default();
    let (mut c, by_url) = following(&t, 2);
    three_pages(&c, &by_url);
    c.follow_ahead(&listings()).unwrap();
    settle(&mut c);
    assert_eq!(c.follower.as_ref().unwrap().kept().len(), 4);
    c.stop_following();
    t.respond_api("browser", 200, &page(&[], None, None));
    c.list_tenant(browser(), of("user-groups")).unwrap();
    assert_eq!(listing_requests(&t).len(), 1, "asked for again in order");
}

/// A worker transport that holds the answer to one URL until it is let go.
#[derive(Clone)]
struct Held {
    inner: ByUrl,
    url: String,
    gate: Arc<(Mutex<bool>, Condvar)>,
    /// Set once the worker waits at the held URL.
    reached: Arc<(Mutex<bool>, Condvar)>,
}

impl Held {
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
}

impl Transport for Held {
    fn send(&self, req: &Request) -> Result<Response, HttpError> {
        if req.url == self.url {
            Held::set(&self.reached);
            Held::wait(&self.gate);
        }
        self.inner.send(req)
    }
}

fn held_at(t: &FakeTransport, url_of: impl Fn(&ScmClient) -> String) -> (ScmClient, Held) {
    t.respond(200, &token_body("tok-1", 900));
    let mut c = client(t, 2);
    c.tenant_page_size = Some(2);
    let held = Held {
        inner: ByUrl::default(),
        url: url_of(&c),
        gate: Arc::default(),
        reached: Arc::default(),
    };
    let shared = held.clone();
    let c = c.with_workers(
        Box::new(move || Ok(Box::new(shared.clone()) as Box<dyn Transport>)),
        2,
    );
    three_pages(&c, &held.inner);
    (c, held)
}

#[test]
fn the_main_thread_waits_for_the_page_the_worker_is_asking_for() {
    let t = FakeTransport::default();
    let (mut c, held) = held_at(&t, |c| later(c, "applications", "c1"));
    c.follow_ahead(&listings()).unwrap();
    Held::wait(&held.reached);
    let gate = held.gate.clone();
    let release = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(50));
        Held::set(&gate);
    });
    let listed = c.list_tenant(browser(), of("applications")).unwrap();
    release.join().unwrap();
    assert_eq!(listed.len(), 5);
    assert!(
        listing_requests(&t).is_empty(),
        "no page was asked for twice"
    );
    assert_eq!(held.inner.seen.lock().unwrap().len(), 4);
}

#[test]
fn no_further_page_is_asked_for_after_a_stop() {
    let t = FakeTransport::default();
    let (c, held) = held_at(&t, |c| later(c, "applications", "c1"));
    let stop = crate::interrupt::Interrupt::new();
    let mut c = c.with_interrupt(stop.clone());
    c.follow_ahead(&listings()).unwrap();
    Held::wait(&held.reached);
    stop.request();
    Held::set(&held.gate);
    settle(&mut c);
    let seen = held.inner.seen.lock().unwrap().clone();
    assert_eq!(
        seen.len(),
        3,
        "the request under way was the last: {seen:?}"
    );
    let e = c.list_tenant(browser(), of("applications")).unwrap_err();
    assert!(matches!(e, ClientError::Interrupted { .. }), "{e}");
    assert!(listing_requests(&t).is_empty());
}

/// The main thread waits for a page while a stop is asked for, and the
/// worker's answer is one that is not kept: the main thread does not
/// send that read itself after the stop.
#[test]
fn a_page_the_worker_did_not_keep_is_not_asked_for_after_a_stop() {
    let t = FakeTransport::default();
    let (c, held) = held_at(&t, |c| later(c, "applications", "c1"));
    held.inner
        .answer(&later(&c, "applications", "c1"), 503, "down");
    let stop = crate::interrupt::Interrupt::new();
    let mut c = c.with_interrupt(stop.clone());
    c.follow_ahead(&listings()).unwrap();
    Held::wait(&held.reached);
    let gate = held.gate.clone();
    let release = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(50));
        stop.request();
        Held::set(&gate);
    });
    let e = c.list_tenant(browser(), of("applications")).unwrap_err();
    release.join().unwrap();
    assert!(matches!(e, ClientError::Interrupted { .. }), "{e}");
    assert!(
        listing_requests(&t).is_empty(),
        "a read went out after the stop"
    );
}

#[test]
fn a_listing_the_main_thread_reads_first_is_not_asked_for_by_the_worker() {
    let t = FakeTransport::default();
    let (mut c, held) = held_at(&t, |c| first(c, "user-groups"));
    let mut all = listings();
    all[0].collections.push(of("application-groups"));
    let groups = first(&c, "application-groups");
    held.inner.answer(&groups, 200, &page(&[], None, None));
    c.follow_ahead(&all).unwrap();
    Held::wait(&held.reached);
    t.respond_api("browser", 200, &page(&[7], None, None));
    let listed = c.list_tenant(browser(), of("application-groups")).unwrap();
    assert_eq!(listed.len(), 1);
    Held::set(&held.gate);
    settle(&mut c);
    assert_eq!(listing_requests(&t), vec![groups.clone()]);
    assert!(!held.inner.seen().contains(&groups));
    assert_eq!(
        held.inner.seen.lock().unwrap().len(),
        4,
        "the rest was read"
    );
}

#[test]
fn the_gate_the_main_thread_asks_for_itself_ends_the_following_of_its_api() {
    let t = FakeTransport::default();
    let (mut c, by_url) = following(&t, 2);
    // No worker thread has started a request when the client is built
    // with a queue alone, so the state is driven by hand.
    three_pages(&c, &by_url);
    let gate = first(&c, "user-groups");
    let mut state = super::follow::tests_support::queued(&mut c, &listings());
    state.unqueue(&gate);
    assert!(state.is_idle());
}

fn until(what: &str, done: impl Fn() -> bool) {
    for _ in 0..500 {
        if done() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("never: {what}");
}

fn asked(by_url: &ByUrl) -> usize {
    by_url.seen.lock().unwrap().len()
}

#[test]
fn a_worker_keeps_no_more_than_its_room_until_an_answer_is_taken() {
    let t = FakeTransport::default();
    let (mut c, by_url) = following(&t, 2);
    three_pages(&c, &by_url);
    c.follow_ahead_keeping(&listings(), 2).unwrap();
    until("two answers are kept", || {
        c.follower.as_ref().unwrap().kept().len() == 2
    });
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(asked(&by_url), 2, "a third page was asked for with no room");
    assert!(c
        .list_tenant(browser(), of("user-groups"))
        .unwrap()
        .is_empty());
    let listed = c.list_tenant(browser(), of("applications")).unwrap();
    assert_eq!(listed.len(), 5);
    assert!(
        listing_requests(&t).is_empty(),
        "no page was asked for twice"
    );
    assert_eq!(asked(&by_url), 4);
}

/// The worker is full and the main thread asks for the page that comes
/// next without taking a kept one first: the worker goes on for it, so
/// neither waits for the other.
#[test]
fn a_full_worker_goes_on_for_the_page_the_main_thread_waits_for() {
    let t = FakeTransport::default();
    let (mut c, by_url) = following(&t, 2);
    three_pages(&c, &by_url);
    c.follow_ahead_keeping(&listings(), 1).unwrap();
    until("the gate is kept", || {
        c.follower.as_ref().unwrap().kept().len() == 1
    });
    let listed = c.list_tenant(browser(), of("applications")).unwrap();
    assert_eq!(listed.len(), 5);
    assert!(listing_requests(&t).is_empty());
    assert_eq!(asked(&by_url), 4);
    assert_eq!(
        c.follower.as_ref().unwrap().kept(),
        [first(&c, "user-groups")]
    );
}

#[test]
fn a_stop_ends_a_worker_that_waits_for_room() {
    let t = FakeTransport::default();
    let (mut c, by_url) = following(&t, 2);
    three_pages(&c, &by_url);
    c.follow_ahead_keeping(&listings(), 1).unwrap();
    until("the gate is kept", || {
        c.follower.as_ref().unwrap().kept().len() == 1
    });
    let held = Arc::strong_count(&by_url.seen);
    c.stop_following();
    until("the worker ended and dropped its transport", || {
        Arc::strong_count(&by_url.seen) < held
    });
    assert_eq!(asked(&by_url), 1);
}
