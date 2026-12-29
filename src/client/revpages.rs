//! Review of the answers fetched ahead beyond the first pages of folder
//! listings (later pages, Spring pages, first pages of tenant-level
//! collections).

use super::pages::{client, with_workers};
use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::auth::{Authenticator, Clock, Secret};
use crate::http::fake::FakeTransport;
use crate::json::json;
use std::cell::Cell;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const API: &str = "https://api.strata.paloaltonetworks.com";
const TAGS: &str = "/config/objects/v1/tags";

fn page(offset: usize, count: usize, total: usize) -> String {
    let data: Vec<Value> = (offset..offset + count)
        .map(|i| json!({"id": (format!("id-{i}")), "name": (format!("n{i}"))}))
        .collect();
    json!({"data": (Value::Array(data)), "limit": 2, "offset": offset, "total": total}).to_string()
}

fn url_at(offset: usize) -> String {
    format!("{API}{TAGS}?folder=Shared&limit=2&offset={offset}")
}

fn sdwan_pair() -> (&'static TenantApi, Vec<&'static TenantCollection>) {
    let api = &crate::sdwan::SDWAN;
    let pair = ["securityzones", "networkcontexts"]
        .iter()
        .map(|n| api.collection(n).unwrap())
        .collect();
    (api, pair)
}

/// Defect 1. Once a stop was asked for, nothing is sent, not even a token
/// request (`rev51_bug_a_prefetch_after_a_stop_sends_no_token_request`
/// pins that for the folder prefetch). The guard of an API with a session
/// call asks for the token before `keep_ahead` looks at the stop.
#[test]
fn revpages_no_token_is_asked_for_after_a_stop_by_the_first_pages_of_a_session_api() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let stop = crate::interrupt::Interrupt::new();
    let (c, by_url) = with_workers(client(&t, 2), 3);
    let mut c = c.with_interrupt(stop.clone());
    stop.request();
    let (api, pair) = sdwan_pair();
    let asked = c.prefetch_tenant(api, &pair).unwrap();
    assert!(asked.is_empty());
    assert!(by_url.seen().is_empty());
    assert!(
        t.all_requests().is_empty(),
        "sent after a stop: {:?}",
        t.all_requests()
            .iter()
            .map(|r| r.url.clone())
            .collect::<Vec<_>>()
    );
}

/// A clock that is late from its `late_from`-th reading on.
#[derive(Clone)]
struct Tick {
    start: Instant,
    calls: Rc<Cell<usize>>,
    late_from: Rc<Cell<usize>>,
}

impl Clock for Tick {
    fn now(&self) -> Instant {
        let n = self.calls.get();
        self.calls.set(n + 1);
        match n >= self.late_from.get() {
            true => self.start + Duration::from_secs(100_000),
            false => self.start,
        }
    }
}

/// A worker transport that records the token of each request.
#[derive(Clone, Default)]
struct Tokens(Arc<Mutex<Vec<String>>>);

impl Transport for Tokens {
    fn send(&self, req: &Request) -> Result<Response, HttpError> {
        let token = req.header_value("authorization").unwrap_or("").to_string();
        self.0.lock().unwrap().push(token);
        Ok(Response {
            status: 403,
            headers: Vec::new(),
            body: Vec::new(),
        })
    }
}

/// Defect 2. The guard says that the session call was made "with the
/// present token", and `keep_ahead` then asks the authenticator for the
/// token again. When the token is renewed between the two (the cached one
/// reaches its refresh time), the workers send the first pages of a
/// session API with a token the session call was never made with, which
/// Prisma SD-WAN answers with 403, a status that on a first page means
/// "the tenant does not have this" and leaves the collection out.
#[test]
fn revpages_workers_never_carry_a_token_the_session_call_was_not_made_with() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let clock = Tick {
        start: Instant::now(),
        calls: Rc::new(Cell::new(0)),
        late_from: Rc::new(Cell::new(usize::MAX)),
    };
    let auth = Authenticator::new(
        "svc@1234567890.iam.panserviceaccount.com",
        Secret::new("s3cret"),
        "1234567890",
        Box::new(clock.clone()),
    );
    let mut c = ScmClient::new(Box::new(t.clone()), auth);
    let tokens = Tokens::default();
    let shared = tokens.clone();
    let mut c = {
        c.page_size = 2;
        c.with_workers(
            Box::new(move || Ok(Box::new(shared.clone()) as Box<dyn Transport>)),
            2,
        )
    };
    let (api, pair) = sdwan_pair();
    t.respond_api("sdwan", 200, r#"{"count": 0, "items": []}"#);
    c.list_tenant(api, pair[0]).unwrap();
    assert_eq!(t.session_requests().len(), 1, "the session call with tok-1");
    // The guard reads the clock once for each of the two collections; the
    // reading after those is the one of `keep_ahead`.
    clock.late_from.set(clock.calls.get() + 2);
    t.respond(200, &token_body("tok-2", 900));
    let _ = c.prefetch_tenant(api, &pair);
    let sent = tokens.0.lock().unwrap().clone();
    let with_session: Vec<String> = t
        .session_requests()
        .iter()
        .filter_map(|r| r.header_value("authorization").map(str::to_string))
        .collect();
    assert!(
        sent.iter().all(|token| with_session.contains(token)),
        "workers sent {sent:?}, and the session call was made with {with_session:?}"
    );
}

/// Survivor of the mutation pass (a kept answer served to a write): a
/// POST, PUT, PATCH, or DELETE of a URL whose answer is kept is sent, and
/// the kept answer stays for the GET it was fetched for.
#[test]
fn revpages_a_write_never_takes_a_kept_answer() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let mut c = client(&t, 2);
    let url = format!("{API}{TAGS}");
    let kept = Response {
        status: 200,
        headers: Vec::new(),
        body: br#"{"kept": true}"#.to_vec(),
    };
    c.authenticate().unwrap();
    for method in [Method::Post, Method::Put, Method::Patch, Method::Delete] {
        c.prefetched.insert(url.clone(), Ok(kept.clone()));
        t.respond(200, r#"{"sent": true}"#);
        let before = t.requests().len();
        let resp = c
            .send_with(API, method, TAGS, &[], Some(&json!({"name": "x"})), &[])
            .unwrap();
        assert_eq!(resp.body, br#"{"sent": true}"#, "{method:?}");
        assert_eq!(t.requests().len(), before + 1, "{method:?}");
        assert!(c.prefetched.contains_key(&url), "{method:?}");
    }
    let resp = c.send_with(API, Method::Get, TAGS, &[], None, &[]).unwrap();
    assert_eq!(resp.body, br#"{"kept": true}"#);
    assert!(c.prefetched.is_empty());
}

/// Survivor candidates: the leftovers of each listing that fetches ahead
/// are dropped when it fails, also for a Spring listing and for a listing
/// that ends in an interrupt, and the first pages of an API are dropped
/// by the caller's `forget_ahead`.
#[test]
fn revpages_a_failed_spring_listing_and_an_interrupted_listing_leave_nothing_kept() {
    use crate::scope::DLP;
    let patterns = DLP.collection("data-patterns").unwrap();
    let spring = |n: usize, count: usize| {
        let items: Vec<Value> = (2 * n..2 * n + count)
            .map(|i| json!({"id": (format!("{i}")), "name": (format!("n{i}")), "type": "custom"}))
            .collect();
        json!({"content": items, "number": n, "total_elements": 9, "size": 2}).to_string()
    };
    let at = |n: usize| {
        format!("https://api.dlp.paloaltonetworks.com/v2/api/data-patterns?page={n}&size=2&sort=id%2Casc")
    };
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let mut c = client(&t, 200);
    c.tenant_page_size = Some(2);
    let (mut c, by_url) = with_workers(c, 2);
    t.respond_api("dlp", 200, &spring(0, 2));
    by_url.answer(&at(1), 503, "down");
    for n in 2..5 {
        by_url.answer(&at(n), 200, &spring(n, 2));
    }
    let err = c.list_tenant(&DLP, patterns).unwrap_err();
    assert!(
        matches!(err, ClientError::Status { status: 503, .. }),
        "{err:?}"
    );
    assert_eq!(by_url.seen().len(), 4);
    assert!(c.prefetched.is_empty(), "{:?}", c.prefetched.keys());

    // A stop while the kept second page is taken: the listing ends as
    // interrupted, takes no kept answer after the stop, and keeps none.
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let stop = crate::interrupt::Interrupt::new();
    let (c, by_url) = with_workers(client(&t, 2), 2);
    let mut c = c.with_interrupt(stop.clone());
    for k in 1..5 {
        by_url.answer(&url_at(2 * k), 200, &page(2 * k, 2, 10));
    }
    let mut ahead = Vec::new();
    ahead.extend(
        c.keep_ahead((1..5).map(|k| url_at(2 * k)).collect())
            .unwrap(),
    );
    assert_eq!(c.prefetched.len(), 4);
    stop.request();
    let err = c
        .send_with(
            API,
            Method::Get,
            TAGS,
            &[("folder", "Shared"), ("limit", "2"), ("offset", "2")],
            None,
            &[],
        )
        .unwrap_err();
    assert!(matches!(err, ClientError::Interrupted { .. }), "{err:?}");
    assert_eq!(
        c.prefetched.len(),
        4,
        "a kept answer is not taken after a stop"
    );
    c.forget_ahead(&ahead);
    assert!(c.prefetched.is_empty());
    let _ = authenticator(&FakeClock::new());
}

/// A transport that answers the token request and every page of a tags
/// listing of `total` items by the offset in the URL, and records the URLs.
#[derive(Clone)]
struct Listing {
    total: usize,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Transport for Listing {
    fn send(&self, req: &Request) -> Result<Response, HttpError> {
        let body = match req.method {
            Method::Get => {
                self.seen.lock().unwrap().push(req.url.clone());
                let offset: usize = req.url.rsplit("offset=").next().unwrap().parse().unwrap();
                page(offset, self.total.saturating_sub(offset).min(2), self.total)
            }
            _ => token_body("tok-1", 900),
        };
        Ok(Response {
            status: 200,
            headers: Vec::new(),
            body: body.into_bytes(),
        })
    }
}

/// Batches at the boundary: with 1, 15, 16, 17, 31, 32, and 33 pages
/// after the first, and a last page that is full or not, each page is
/// asked for exactly once (by a worker or in order), the listing is
/// whole, no more than the bound is asked for at once, and nothing stays
/// kept.
#[test]
fn revpages_each_page_is_asked_once_at_the_batch_boundaries() {
    for later in [1usize, 2, 15, 16, 17, 18, 31, 32, 33] {
        for last in [1usize, 2] {
            let total = 2 * later + last;
            let main = Listing {
                total,
                seen: Arc::default(),
            };
            let workers = Listing {
                total,
                seen: Arc::default(),
            };
            let shared = workers.clone();
            let mut c = ScmClient::new(Box::new(main.clone()), authenticator(&FakeClock::new()));
            c.page_size = 2;
            let mut c = c.with_workers(
                Box::new(move || Ok(Box::new(shared.clone()) as Box<dyn Transport>)),
                4,
            );
            let items = c.list_all(TAGS, "Shared", &[]).unwrap();
            assert_eq!(items.len(), total, "{later} {last}");
            let in_order = main.seen.lock().unwrap().clone();
            let ahead = workers.seen.lock().unwrap().clone();
            let pages = total.div_ceil(2);
            let mut all = [in_order.clone(), ahead.clone()].concat();
            all.sort();
            let mut wanted: Vec<String> = (0..pages).map(|k| url_at(2 * k)).collect();
            wanted.sort();
            assert_eq!(all, wanted, "{later} {last}");
            // Only the first page and a page that is alone in its batch
            // are asked for in order.
            let alone = usize::from((pages - 1) % AHEAD_AT_ONCE == 1);
            assert_eq!(in_order.len(), 1 + alone, "{later} {last}: {in_order:?}");
            assert!(c.prefetched.is_empty());
        }
    }
}

/// `max_pages` bounds what is fetched ahead: a listing that may read
/// three pages asks for no fourth one.
#[test]
fn revpages_no_page_past_the_page_limit_is_fetched_ahead() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let (mut c, by_url) = with_workers(client(&t, 2), 4);
    c.max_pages = 3;
    t.respond(200, &page(0, 2, 20));
    for k in 1..10 {
        by_url.answer(&url_at(2 * k), 200, &page(2 * k, 2, 20));
    }
    let err = c.list_all(TAGS, "Shared", &[]).unwrap_err();
    assert!(format!("{err}").contains("stopped after 3 pages"), "{err}");
    assert_eq!(by_url.seen(), [url_at(2), url_at(4)]);
    assert!(c.prefetched.is_empty());
}

/// A kept answer of one host is not served to the same path and query on
/// another host.
#[test]
fn revpages_a_kept_answer_is_bound_to_its_host() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let mut c = client(&t, 2);
    let path = "/v2/api/data-patterns";
    let kept = Response {
        status: 200,
        headers: Vec::new(),
        body: b"kept".to_vec(),
    };
    c.prefetched.insert(
        format!("https://api.sase.paloaltonetworks.com{path}"),
        Ok(kept),
    );
    t.respond_api("dlp", 200, "sent");
    let resp = c
        .send_with(
            "https://api.dlp.paloaltonetworks.com",
            Method::Get,
            path,
            &[],
            None,
            &[],
        )
        .unwrap();
    assert_eq!(resp.body, b"sent");
    assert_eq!(c.prefetched.len(), 1);
}

/// Survivor of the mutation pass: a Spring listing asks for no page past
/// the page limit.
#[test]
fn revpages_no_spring_page_past_the_page_limit_is_fetched_ahead() {
    use crate::scope::DLP;
    let patterns = DLP.collection("data-patterns").unwrap();
    let spring = |n: usize| {
        let items: Vec<Value> = (2 * n..2 * n + 2)
            .map(|i| json!({"id": (format!("{i}")), "name": (format!("n{i}")), "type": "custom"}))
            .collect();
        json!({"content": items, "number": n, "total_elements": 40, "size": 2}).to_string()
    };
    let at = |n: usize| {
        format!("https://api.dlp.paloaltonetworks.com/v2/api/data-patterns?page={n}&size=2&sort=id%2Casc")
    };
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let mut c = client(&t, 200);
    c.tenant_page_size = Some(2);
    c.max_pages = 3;
    let (mut c, by_url) = with_workers(c, 2);
    t.respond_api("dlp", 200, &spring(0));
    for n in 1..20 {
        by_url.answer(&at(n), 200, &spring(n));
    }
    let err = c.list_tenant(&DLP, patterns).unwrap_err();
    assert!(matches!(err, ClientError::Pagination { .. }), "{err:?}");
    assert_eq!(by_url.seen(), [at(1), at(2)]);
    assert!(c.prefetched.is_empty());
}

const ID_A: &str = "11111111-1111-4111-8111-111111111111";
const ID_B: &str = "22222222-2222-4222-8222-222222222222";
const ID_C: &str = "33333333-3333-4333-8333-333333333333";
const ID_D: &str = "44444444-4444-4444-8444-444444444444";

/// Survivor of the mutation pass: the reads by id that were fetched ahead
/// and not taken, because one of them failed, do not stay in the client.
#[test]
fn revpages_reads_by_id_that_fail_leave_nothing_kept() {
    let folders = scope::SETUP.collection(scope::SETUP_FOLDERS).unwrap();
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let (mut c, by_url) = with_workers(client(&t, 200), 2);
    let at = |id: &str| format!("{API}/config/setup/v1/folders/{id}");
    by_url.answer(&at(ID_A), 503, "down");
    by_url.answer(&at(ID_B), 200, r#"{"description": "", "labels": []}"#);
    by_url.answer(&at(ID_C), 200, r#"{"description": "", "labels": []}"#);
    let mut items = vec![
        json!({"id": ID_A, "name": "A", "parent": ""}),
        json!({"id": ID_B, "name": "B", "parent": "A"}),
        json!({"id": ID_C, "name": "C", "parent": "A"}),
    ];
    let err = c
        .tenant_details(&scope::SETUP, folders, &mut items)
        .unwrap_err();
    assert!(
        matches!(err, ClientError::Status { status: 503, .. }),
        "{err:?}"
    );
    assert_eq!(by_url.seen().len(), 3);
    assert!(c.prefetched.is_empty(), "{:?}", c.prefetched.keys());
}

/// Survivor of the mutation pass: the listings below parents that were
/// fetched ahead and not taken, because one failed, do not stay either.
#[test]
fn revpages_listings_below_parents_that_fail_leave_nothing_kept() {
    let api = scope::api("airs-model-security").unwrap();
    let rules = api.collection("rule-instances").unwrap();
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let (mut c, by_url) = with_workers(client(&t, 200), 2);
    let parents: Vec<(String, String)> = [ID_A, ID_B, ID_C, ID_D]
        .iter()
        .map(|id| (id.to_string(), format!("group {id}")))
        .collect();
    // Every worker answer is HTTP 500, which is no refusal of a parent.
    let err = c.list_within(api, rules, &parents).unwrap_err();
    assert!(format!("{err:?}").contains("500"), "{err:?}");
    assert!(by_url.seen().len() >= 2, "{:?}", by_url.seen());
    assert!(c.prefetched.is_empty(), "{:?}", c.prefetched.keys());
}
