//! Tests of the answers that are fetched ahead beyond the first pages of
//! folder listings: the additive form, later pages of paged listings, and
//! the first pages of tenant-level collections.

use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
use crate::json::json;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

const API: &str = "https://api.strata.paloaltonetworks.com";

/// A transport every worker thread shares: it records the URLs and
/// answers by URL, with HTTP 500 for a URL nobody told it about.
#[derive(Clone, Default)]
pub(super) struct ByUrl {
    pub(super) seen: Arc<Mutex<Vec<String>>>,
    pub(super) answers: Arc<Mutex<BTreeMap<String, (u16, String)>>>,
    /// Headers other than `Authorization` that a worker request carried.
    pub(super) other_headers: Arc<Mutex<Vec<String>>>,
}

impl ByUrl {
    pub(super) fn answer(&self, url: &str, status: u16, body: &str) {
        self.answers
            .lock()
            .unwrap()
            .insert(url.to_string(), (status, body.to_string()));
    }

    pub(super) fn seen(&self) -> Vec<String> {
        let mut seen = self.seen.lock().unwrap().clone();
        seen.sort();
        seen
    }
}

impl Transport for ByUrl {
    fn send(&self, req: &Request) -> Result<Response, HttpError> {
        assert_eq!(req.method, Method::Get, "only a GET goes to a worker");
        self.seen.lock().unwrap().push(req.url.clone());
        for (name, _) in &req.headers {
            if !name.eq_ignore_ascii_case("authorization") {
                self.other_headers.lock().unwrap().push(name.clone());
            }
        }
        let (status, body) = self
            .answers
            .lock()
            .unwrap()
            .get(&req.url)
            .cloned()
            .unwrap_or((500, "a URL the test did not expect".to_string()));
        Ok(Response {
            status,
            headers: Vec::new(),
            body: body.into_bytes(),
        })
    }
}

pub(super) fn client(t: &FakeTransport, page_size: usize) -> ScmClient {
    let mut c = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
    c.page_size = page_size;
    c
}

pub(super) fn with_workers(c: ScmClient, jobs: usize) -> (ScmClient, ByUrl) {
    let workers = ByUrl::default();
    let shared = workers.clone();
    let c = c.with_workers(
        Box::new(move || Ok(Box::new(shared.clone()) as Box<dyn Transport>)),
        jobs,
    );
    (c, workers)
}

fn urls(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| format!("{API}/x/{n}")).collect()
}

fn kept(c: &ScmClient) -> Vec<String> {
    let mut kept: Vec<String> = c.prefetched.keys().cloned().collect();
    kept.sort();
    kept
}

mod additive {
    use super::*;

    /// The additive form keeps what an earlier round fetched: the first
    /// pages of a folder still wait there while a listing pages on.
    #[test]
    fn more_answers_are_added_to_the_ones_that_are_kept() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let (mut c, workers) = with_workers(client(&t, 2), 3);
        let tags = collection_named("tags").unwrap().1;
        let regions = collection_named("regions").unwrap().1;
        c.prefetch(&[(tags, "Shared"), (regions, "Shared")])
            .unwrap();
        assert_eq!(c.prefetched.len(), 2);
        let asked = c.keep_ahead(urls(&["a", "b"])).unwrap();
        assert_eq!(asked, urls(&["a", "b"]));
        assert_eq!(c.prefetched.len(), 4, "{:?}", kept(&c));
        assert_eq!(workers.seen().len(), 4);
        assert_eq!(t.requests().len(), 1, "the token alone");
    }

    #[test]
    fn a_url_that_is_kept_is_not_asked_again_and_one_new_url_is_left_alone() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let (mut c, workers) = with_workers(client(&t, 2), 2);
        c.keep_ahead(urls(&["a", "b"])).unwrap();
        // One URL is new: nothing is sent for it, and it is asked in order.
        assert!(c.keep_ahead(urls(&["a", "c"])).unwrap().is_empty());
        assert_eq!(workers.seen(), urls(&["a", "b"]));
        // Two are new, one of them named twice.
        let asked = c.keep_ahead(urls(&["b", "c", "c", "d"])).unwrap();
        assert_eq!(asked, urls(&["c", "d"]));
        assert_eq!(workers.seen(), urls(&["a", "b", "c", "d"]));
        assert_eq!(kept(&c), urls(&["a", "b", "c", "d"]));
    }

    #[test]
    fn no_more_than_a_fixed_number_of_answers_is_fetched_at_once() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let (mut c, workers) = with_workers(client(&t, 2), 4);
        let many: Vec<String> = (0..40).map(|i| format!("{API}/x/{i:02}")).collect();
        let asked = c.prefetch_more(many.clone()).unwrap();
        assert_eq!(asked, many[..AHEAD_AT_ONCE]);
        assert_eq!(workers.seen(), many[..AHEAD_AT_ONCE]);
        assert_eq!(c.prefetched.len(), AHEAD_AT_ONCE);
    }

    #[test]
    fn what_a_caller_did_not_use_is_dropped_and_the_rest_stays() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let (mut c, _) = with_workers(client(&t, 2), 2);
        c.keep_ahead(urls(&["a", "b"])).unwrap();
        let mine = c.keep_ahead(urls(&["c", "d"])).unwrap();
        c.forget_ahead(&mine);
        assert_eq!(kept(&c), urls(&["a", "b"]));
    }

    #[test]
    fn a_client_without_workers_fetches_nothing_ahead() {
        let t = FakeTransport::default();
        let mut c = client(&t, 2);
        assert!(c.keep_ahead(urls(&["a", "b"])).unwrap().is_empty());
        assert!(c.prefetched.is_empty());
        assert!(t.all_requests().is_empty(), "not even a token request");
    }

    /// Once a stop was asked for, nothing more is fetched ahead: no worker
    /// transport is made and no token is asked for.
    #[test]
    fn nothing_is_fetched_ahead_after_a_stop_was_asked_for() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let t = FakeTransport::default();
        let made = Arc::new(AtomicUsize::new(0));
        let counter = made.clone();
        let stop = crate::interrupt::Interrupt::new();
        let mut c = client(&t, 2)
            .with_workers(
                Box::new(move || {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Ok(Box::new(ByUrl::default()) as Box<dyn Transport>)
                }),
                2,
            )
            .with_interrupt(stop.clone());
        stop.request();
        assert!(c.keep_ahead(urls(&["a", "b"])).unwrap().is_empty());
        assert_eq!(made.load(Ordering::SeqCst), 0);
        assert!(c.prefetched.is_empty());
        assert!(t.all_requests().is_empty());
    }
}

/// A main transport that asks for a stop once it sent `after` requests.
struct Stopping {
    inner: FakeTransport,
    stop: crate::interrupt::Interrupt,
    after: usize,
}

impl Transport for Stopping {
    fn send(&self, req: &Request) -> Result<Response, HttpError> {
        let answer = self.inner.send(req);
        if self.inner.all_requests().len() >= self.after {
            self.stop.request();
        }
        answer
    }
}

mod config_pages {
    use super::*;

    const TAGS: &str = "/config/objects/v1/tags";

    /// The page of a listing of `total` items that starts at `offset` and
    /// holds `count` items, named by their index.
    fn page(offset: usize, count: usize, total: usize) -> String {
        let data: Vec<Value> = (offset..offset + count)
            .map(|i| json!({"id": (format!("id-{i}")), "name": (format!("n{i}"))}))
            .collect();
        json!({"data": (Value::Array(data)), "limit": 2, "offset": offset, "total": total})
            .to_string()
    }

    fn url_at(offset: usize) -> String {
        format!("{API}{TAGS}?folder=Shared&limit=2&offset={offset}")
    }

    /// Reads the listing whose pages, in order, are `pages` (status and
    /// body; page k starts at offset 2k): in order, or with the first page
    /// in order and the later ones from workers. The result is the listing
    /// as text, the URLs the main transport saw after the token, and the
    /// URLs the workers saw.
    fn read(pages: &[(u16, String)], workers: bool) -> (String, Vec<String>, Vec<String>) {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let (mut c, by_url) = match workers {
            true => with_workers(client(&t, 2), 3),
            false => (client(&t, 2), ByUrl::default()),
        };
        for (k, (status, body)) in pages.iter().enumerate() {
            match workers && k > 0 {
                true => by_url.answer(&url_at(2 * k), *status, body),
                false => {
                    t.respond(*status, body);
                }
            }
        }
        let listed = c.list_all(TAGS, "Shared", &[]);
        assert!(c.prefetched.is_empty(), "left behind: {:?}", kept(&c));
        let main = t.requests()[1..].iter().map(|r| r.url.clone()).collect();
        (format!("{listed:?}"), main, by_url.seen())
    }

    fn ok(pages: &[String]) -> Vec<(u16, String)> {
        pages.iter().map(|p| (200, p.clone())).collect()
    }

    /// The later pages come from workers under the URL the loop asks for:
    /// the main transport sends the first page alone. With a URL that
    /// differs in one byte the kept answers would never be found, and the
    /// main transport would send every page.
    #[test]
    fn later_pages_are_fetched_ahead_under_the_url_the_listing_asks_for() {
        let pages = ok(&[page(0, 2, 7), page(2, 2, 7), page(4, 2, 7), page(6, 1, 7)]);
        let (plain, in_order, none) = read(&pages, false);
        assert!(none.is_empty());
        assert_eq!(in_order, [url_at(0), url_at(2), url_at(4), url_at(6)]);
        let (ahead, main, workers) = read(&pages, true);
        assert_eq!(ahead, plain);
        assert!(ahead.contains("n6"), "{ahead}");
        assert_eq!(main, [url_at(0)]);
        assert_eq!(workers, [url_at(2), url_at(4), url_at(6)]);
    }

    /// A long listing is fetched in batches: each page is asked for once,
    /// and never more than the bound at a time.
    #[test]
    fn a_long_listing_is_fetched_ahead_in_batches() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let (mut c, by_url) = with_workers(client(&t, 2), 4);
        let total = 2 * (AHEAD_AT_ONCE + 6);
        for k in 1..total / 2 {
            by_url.answer(&url_at(2 * k), 200, &page(2 * k, 2, total));
        }
        t.respond(200, &page(0, 2, total));
        // The first batch is asked for when the second page is due.
        let first = c
            .list_paged_from(TAGS, &[("folder", "Shared")], &|_| false, 0)
            .unwrap();
        assert_eq!(first.len(), total);
        let seen = by_url.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), total / 2 - 1, "each later page once");
        let mut first_batch = seen[..AHEAD_AT_ONCE].to_vec();
        first_batch.sort();
        let mut wanted: Vec<String> = (1..=AHEAD_AT_ONCE).map(|k| url_at(2 * k)).collect();
        wanted.sort();
        assert_eq!(first_batch, wanted);
        assert_eq!(t.requests().len(), 2, "the token and the first page");
        assert!(c.prefetched.is_empty());
    }

    /// Every paging check gives the error it gives for pages asked in
    /// order when the page that breaks the listing was fetched ahead.
    #[test]
    fn each_paging_error_is_the_same_for_a_page_that_was_fetched_ahead() {
        let good = |k: usize| page(2 * k, 2, 9);
        let other_offset =
            json!({"data": [{"id": "x", "name": "x"}, {"id": "y", "name": "y"}], "limit": 2,
                   "offset": 6, "total": 9})
            .to_string();
        let no_total = json!({"data": [{"id": "x", "name": "x"}, {"id": "y", "name": "y"}],
                              "limit": 2, "offset": 4})
        .to_string();
        let no_data = json!({"limit": 2, "offset": 4, "total": 9}).to_string();
        let not_objects =
            json!({"data": ["x", "y"], "limit": 2, "offset": 4, "total": 9}).to_string();
        let cases: Vec<(&str, Vec<(u16, String)>)> = vec![
            (
                "total changed from 9 to 8",
                ok(&[good(0), good(1), page(4, 2, 8), good(3), good(4)]),
            ),
            (
                "empty page after 4 of 9",
                ok(&[good(0), good(1), page(4, 0, 9), good(3), good(4)]),
            ),
            (
                "repeats the previous page",
                ok(&[
                    good(0),
                    good(1),
                    page(2, 2, 9).replace("\"offset\":2", "\"offset\":4"),
                    good(3),
                    good(4),
                ]),
            ),
            (
                "an item id appeared more than once",
                ok(&[
                    good(0),
                    good(1),
                    page(4, 2, 9).replace("id-5", "id-0"),
                    good(3),
                    good(4),
                ]),
            ),
            (
                "the response says offset 6",
                ok(&[good(0), good(1), other_offset, good(3), good(4)]),
            ),
            (
                "has no total",
                ok(&[good(0), good(1), no_total, good(3), good(4)]),
            ),
            (
                "response has no",
                ok(&[good(0), good(1), no_data, good(3), good(4)]),
            ),
            (
                "is not an object",
                ok(&[good(0), good(1), not_objects, good(3), good(4)]),
            ),
            (
                "more than the total of 9",
                ok(&[good(0), good(1), good(2), good(3), page(8, 2, 9)]),
            ),
            (
                "status: 503",
                vec![
                    (200, good(0)),
                    (200, good(1)),
                    (503, "down".to_string()),
                    (200, good(3)),
                    (200, good(4)),
                ],
            ),
        ];
        for (text, pages) in cases {
            let (plain, _, _) = read(&pages, false);
            assert!(
                plain.starts_with("Err(") && plain.contains(text),
                "{text}: {plain}"
            );
            let (ahead, main, workers) = read(&pages, true);
            assert_eq!(ahead, plain, "{text}");
            assert_eq!(main, [url_at(0)], "{text}");
            // A listing that fails has asked for later pages it did not
            // read: at most the rest of the batch.
            assert_eq!(workers.len(), 4, "{text}");
        }
    }

    /// What a listing fetched ahead and did not take is dropped when it
    /// returns, and what waited there before stays.
    #[test]
    fn a_listing_that_ends_early_leaves_none_of_its_answers_behind() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let (mut c, by_url) = with_workers(client(&t, 2), 2);
        let waiting = format!("{API}/config/objects/v1/regions?folder=Shared&limit=2&offset=0");
        let empty = Response {
            status: 200,
            headers: Vec::new(),
            body: page(0, 0, 0).into_bytes(),
        };
        c.prefetched.insert(waiting.clone(), Ok(empty));
        t.respond(200, &page(0, 2, 9));
        by_url.answer(&url_at(2), 200, &page(2, 0, 9));
        by_url.answer(&url_at(4), 200, &page(4, 2, 9));
        let err = c.list_all(TAGS, "Shared", &[]).unwrap_err();
        assert!(matches!(err, ClientError::Pagination { .. }), "{err:?}");
        assert_eq!(by_url.seen().len(), 4);
        assert_eq!(kept(&c), [waiting]);
    }

    /// A 401 for a page that was fetched ahead: a new token, that page
    /// again in order, and the other kept answers dropped, as for a first
    /// page.
    #[test]
    fn a_401_for_a_kept_later_page_gets_a_new_token_and_the_page_in_order() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let (mut c, by_url) = with_workers(client(&t, 2), 2);
        t.respond(200, &page(0, 2, 8));
        by_url.answer(&url_at(2), 200, &page(2, 2, 8));
        by_url.answer(&url_at(4), 401, "expired");
        by_url.answer(&url_at(6), 200, &page(6, 2, 8));
        t.respond(200, &token_body("tok-2", 900));
        t.respond(200, &page(4, 2, 8));
        t.respond(200, &page(6, 2, 8));
        let items = c.list_all(TAGS, "Shared", &[]).unwrap();
        assert_eq!(items.len(), 8);
        let sent = t.requests();
        let urls: Vec<&str> = sent[3..].iter().map(|r| r.url.as_str()).collect();
        assert_eq!(urls, [url_at(4), url_at(6)]);
        assert!(sent[3..]
            .iter()
            .all(|r| r.header_value("authorization") == Some("Bearer tok-2")));
        assert_eq!(by_url.seen(), [url_at(2), url_at(4), url_at(6)]);
        assert!(c.prefetched.is_empty());
    }

    /// A server that answers pages shorter than were asked for gives no
    /// way to know where the next pages start, so nothing is sent ahead.
    #[test]
    fn nothing_is_fetched_ahead_after_a_short_page() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let (mut c, by_url) = with_workers(client(&t, 2), 2);
        for offset in 0..5 {
            t.respond(200, &page(offset, 1, 5));
        }
        assert_eq!(c.list_all(TAGS, "Shared", &[]).unwrap().len(), 5);
        assert!(by_url.seen().is_empty());
        assert_eq!(t.requests().len(), 6);
    }

    /// One page is left: it is asked for in order.
    #[test]
    fn a_single_later_page_is_asked_for_in_order() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let (mut c, by_url) = with_workers(client(&t, 2), 2);
        t.respond(200, &page(0, 2, 3));
        t.respond(200, &page(2, 1, 3));
        assert_eq!(c.list_all(TAGS, "Shared", &[]).unwrap().len(), 3);
        assert!(by_url.seen().is_empty());
        assert_eq!(t.requests().len(), 3);
    }

    /// A stop that is asked for while the first page is read: no later
    /// page is fetched ahead, and the listing ends as interrupted.
    #[test]
    fn no_later_page_is_fetched_ahead_once_a_stop_was_asked_for() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.respond(200, &page(0, 2, 9));
        let stop = crate::interrupt::Interrupt::new();
        let main = Stopping {
            inner: t.clone(),
            stop: stop.clone(),
            after: 2,
        };
        let mut c = ScmClient::new(Box::new(main), authenticator(&FakeClock::new()));
        c.page_size = 2;
        let (c, by_url) = with_workers(c, 2);
        let mut c = c.with_interrupt(stop);
        let err = c.list_all(TAGS, "Shared", &[]).unwrap_err();
        assert!(matches!(err, ClientError::Interrupted { .. }), "{err:?}");
        assert!(by_url.seen().is_empty());
        assert_eq!(t.all_requests().len(), 2);
    }
}

mod spring_pages {
    use super::*;
    use crate::scope::DLP;

    const PATTERNS: &str = "https://api.dlp.paloaltonetworks.com/v2/api/data-patterns";

    fn patterns() -> &'static TenantCollection {
        DLP.collection("data-patterns").unwrap()
    }

    /// Page `number` of a listing of `total` items in pages of two, with
    /// `count` items, and the page size the server says when `echo`.
    fn page(number: usize, count: usize, total: usize, echo: Option<usize>) -> String {
        let items: Vec<Value> = (2 * number..2 * number + count)
            .map(|i| json!({"id": (format!("{i}")), "name": (format!("n{i}")), "type": "custom"}))
            .collect();
        let mut body = json!({"content": items, "number": number, "total_elements": total});
        if let (Some(size), Some(fields)) = (echo, body.as_object_mut()) {
            fields.insert("size".to_string(), Value::from(size as u64));
        }
        body.to_string()
    }

    fn url_at(page: usize, size: usize) -> String {
        format!("{PATTERNS}?page={page}&size={size}&sort=id%2Casc")
    }

    fn dlp_client(t: &FakeTransport, size: usize) -> ScmClient {
        t.respond(200, &token_body("tok-1", 900));
        let mut c = client(t, 200);
        c.tenant_page_size = Some(size);
        c
    }

    /// Reads the patterns whose pages, in order, are `pages`: in order,
    /// or with the first page in order and the later ones from workers.
    fn read(pages: &[(u16, String)], workers: bool) -> (String, Vec<String>, Vec<String>) {
        let t = FakeTransport::default();
        let (mut c, by_url) = match workers {
            true => with_workers(dlp_client(&t, 2), 3),
            false => (dlp_client(&t, 2), ByUrl::default()),
        };
        for (k, (status, body)) in pages.iter().enumerate() {
            match workers && k > 0 {
                true => by_url.answer(&url_at(k, 2), *status, body),
                false => {
                    t.respond_api("dlp", *status, body);
                }
            }
        }
        let listed = c.list_tenant(&DLP, patterns());
        assert!(c.prefetched.is_empty(), "left behind: {:?}", kept(&c));
        let main = t
            .api_requests("dlp")
            .iter()
            .map(|r| r.url.clone())
            .collect();
        assert!(by_url.other_headers.lock().unwrap().is_empty());
        (format!("{listed:?}"), main, by_url.seen())
    }

    fn ok(pages: &[String]) -> Vec<(u16, String)> {
        pages.iter().map(|p| (200, p.clone())).collect()
    }

    /// The later Spring pages come from workers under the URL the loop
    /// asks for, so the main transport sends the first page alone, and
    /// the listing and the set of requests are the ones of a listing
    /// that is read in order.
    #[test]
    fn later_spring_pages_are_fetched_ahead_under_the_url_the_listing_asks_for() {
        for echo in [None, Some(2)] {
            let pages = ok(&[
                page(0, 2, 7, echo),
                page(1, 2, 7, echo),
                page(2, 2, 7, echo),
                page(3, 1, 7, echo),
            ]);
            let (plain, in_order, none) = read(&pages, false);
            assert!(none.is_empty());
            let all: Vec<String> = (0..4).map(|k| url_at(k, 2)).collect();
            assert_eq!(in_order, all);
            let (ahead, main, workers) = read(&pages, true);
            assert_eq!(ahead, plain);
            assert!(ahead.starts_with("Ok(") && ahead.contains("n6"), "{ahead}");
            assert_eq!(main, all[..1]);
            assert_eq!(workers, all[1..]);
        }
    }

    /// The server pages by a smaller size than was asked for and says so:
    /// the pages that follow are counted by that size.
    #[test]
    fn the_pages_are_counted_by_the_size_the_server_says() {
        let t = FakeTransport::default();
        let (mut c, by_url) = with_workers(dlp_client(&t, 50), 2);
        t.respond_api("dlp", 200, &page(0, 2, 5, Some(2)));
        by_url.answer(&url_at(1, 50), 200, &page(1, 2, 5, Some(2)));
        by_url.answer(&url_at(2, 50), 200, &page(2, 1, 5, Some(2)));
        assert_eq!(c.list_tenant(&DLP, patterns()).unwrap().len(), 5);
        assert_eq!(by_url.seen(), [url_at(1, 50), url_at(2, 50)]);
        assert_eq!(t.api_requests("dlp").len(), 1);
    }

    /// A first page that holds fewer items than a page should does not
    /// say where the next pages start: nothing is sent ahead.
    #[test]
    fn nothing_is_fetched_ahead_after_a_spring_page_that_is_not_full() {
        let t = FakeTransport::default();
        let (mut c, by_url) = with_workers(dlp_client(&t, 3), 2);
        t.respond_api("dlp", 200, &page(0, 2, 6, None));
        t.respond_api("dlp", 200, &page(1, 2, 6, None));
        t.respond_api("dlp", 200, &page(2, 2, 6, None));
        assert_eq!(c.list_tenant(&DLP, patterns()).unwrap().len(), 6);
        assert!(by_url.seen().is_empty());
    }

    #[test]
    fn each_spring_error_is_the_same_for_a_page_that_was_fetched_ahead() {
        let good = |k: usize| page(k, 2, 9, Some(2));
        let cases: Vec<(&str, Vec<(u16, String)>)> = vec![
            (
                "total_elements changed from 9 to 8",
                ok(&[good(0), good(1), page(2, 2, 8, Some(2)), good(3), good(4)]),
            ),
            (
                "empty page after 4 of 9",
                ok(&[good(0), good(1), page(2, 0, 9, Some(2)), good(3), good(4)]),
            ),
            (
                "requested page 2 but the response says page 3",
                ok(&[good(0), good(1), good(3), good(3), good(4)]),
            ),
            (
                "repeats the previous page",
                ok(&[
                    good(0),
                    good(1),
                    good(1).replace("\"number\":1", "\"number\":2"),
                    good(3),
                    good(4),
                ]),
            ),
            (
                "an item id appeared more than once",
                ok(&[
                    good(0),
                    good(1),
                    good(2).replace("\"id\":\"5\"", "\"id\":\"0\""),
                    good(3),
                    good(4),
                ]),
            ),
            (
                "the page size changed from 2 to 3",
                ok(&[good(0), good(1), page(2, 2, 9, Some(3)), good(3), good(4)]),
            ),
            (
                "items before the end",
                ok(&[good(0), good(1), page(2, 1, 9, Some(2)), good(3), good(4)]),
            ),
            (
                "9",
                ok(&[good(0), good(1), good(2), good(3), page(4, 2, 9, Some(2))]),
            ),
            (
                "status: 403",
                vec![
                    (200, good(0)),
                    (200, good(1)),
                    (403, "no".to_string()),
                    (200, good(3)),
                    (200, good(4)),
                ],
            ),
        ];
        for (text, pages) in cases {
            let (plain, _, _) = read(&pages, false);
            assert!(
                plain.starts_with("Err(") && plain.contains(text),
                "{text}: {plain}"
            );
            let (ahead, main, workers) = read(&pages, true);
            assert_eq!(ahead, plain, "{text}");
            assert_eq!(main, [url_at(0, 2)], "{text}");
            assert_eq!(workers.len(), 4, "{text}");
        }
    }

    /// A 401 for a Spring page that was fetched ahead: a new token and the
    /// page again in order. It is no first page, so it is no sign of a
    /// product the tenant lacks.
    #[test]
    fn a_401_for_a_kept_spring_page_gets_a_new_token_and_the_page_in_order() {
        let t = FakeTransport::default();
        let (mut c, by_url) = with_workers(dlp_client(&t, 2), 2);
        t.respond_api("dlp", 200, &page(0, 2, 6, None));
        by_url.answer(&url_at(1, 2), 401, "expired");
        by_url.answer(&url_at(2, 2), 200, &page(2, 2, 6, None));
        t.respond(200, &token_body("tok-2", 900));
        t.respond_api("dlp", 200, &page(1, 2, 6, None));
        t.respond_api("dlp", 200, &page(2, 2, 6, None));
        assert_eq!(c.list_tenant(&DLP, patterns()).unwrap().len(), 6);
        let sent = t.api_requests("dlp");
        assert_eq!(sent.len(), 3);
        assert!(sent[1..]
            .iter()
            .all(|r| r.header_value("authorization") == Some("Bearer tok-2")));
        assert!(c.prefetched.is_empty());
    }
}

mod guard {
    use super::*;
    use crate::scope;

    /// A worker sends `Authorization` and nothing else, so a request that
    /// needs another header never goes to one, and neither does a request
    /// of an API with a session call before that call was made with the
    /// token.
    #[test]
    fn a_request_that_needs_more_than_the_token_is_never_sent_ahead() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let mut c = client(&t, 2).with_region(Some("americas".to_string()));
        let mut plain = 0;
        for api in scope::TENANT_APIS {
            for coll in api.collections.iter().filter(|c| c.within.is_none()) {
                let may = c
                    .may_go_ahead(Some((api, coll)), api.base_url, coll.list_path)
                    .unwrap();
                let needs_more = api.region_header.is_some()
                    || !coll.list.headers.is_empty()
                    || api.session_path.is_some();
                assert_eq!(may, !needs_more, "{}/{}", api.name, coll.name);
                plain += usize::from(may);
            }
        }
        assert!(plain > 20, "{plain}");
        let with_region: Vec<&str> = scope::TENANT_APIS
            .iter()
            .filter(|api| api.region_header.is_some())
            .map(|api| api.name)
            .collect();
        assert_eq!(with_region, ["compliance", "ztna-connector"]);
        let tags = scope::api("browser").unwrap().collection("tags").unwrap();
        assert!(!tags.list.headers.is_empty());
    }

    /// After the session call was made with the present token, a request
    /// of that API may go ahead; a new token takes that away again.
    #[test]
    fn a_session_api_goes_ahead_only_after_its_session_call_with_the_token() {
        let api = &crate::sdwan::SDWAN;
        let zones = api.collection("securityzones").unwrap();
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let mut c = client(&t, 2);
        let may = |c: &mut ScmClient| {
            c.may_go_ahead(Some((api, zones)), api.base_url, zones.list_path)
                .unwrap()
        };
        assert!(!may(&mut c));
        t.respond_api("sdwan", 200, r#"{"count": 0, "items": []}"#);
        c.list_tenant(api, zones).unwrap();
        assert_eq!(t.session_requests().len(), 1);
        assert!(may(&mut c));
        c.auth.invalidate();
        t.respond(200, &token_body("tok-2", 900));
        assert!(!may(&mut c));
    }
}

mod first_pages {
    use super::*;
    use crate::scope::{self, fixtures};

    /// The first request `list_tenant` sends for a collection has the URL
    /// that is fetched ahead for it, for every collection of every product
    /// API that is listed without a parent. With another URL the kept
    /// answer would never be found.
    #[test]
    fn the_first_request_of_every_tenant_listing_has_the_url_that_is_fetched_ahead() {
        let t = FakeTransport::default();
        fixtures::queue_all(&t);
        t.respond(200, &token_body("tok-1", 900));
        let mut c = client(&t, 200).with_region(Some("americas".to_string()));
        c.tenant_page_size = Some(100);
        let mut checked = 0;
        for (name, found, _) in fixtures::listings() {
            let api = scope::api(name).unwrap();
            let coll = api.collection(found).unwrap();
            if coll.within.is_some() {
                c.list_tenant_in(api, coll, Some("7")).unwrap();
                continue;
            }
            let before = t.all_requests().len();
            c.list_tenant(api, coll).unwrap();
            let sent = t.all_requests();
            let first = sent[before..]
                .iter()
                .find(|r| {
                    r.method == Method::Get && api.session_path.is_none_or(|s| !r.url.ends_with(s))
                })
                .unwrap_or_else(|| panic!("{name}/{found} sent no request"));
            assert_eq!(first.url, c.first_page_url(api, coll), "{name}/{found}");
            checked += 1;
        }
        assert!(checked > 100, "{checked}");
    }

    /// The setup listings have the list shape of the config API and go to
    /// its host.
    #[test]
    fn a_setup_listing_is_fetched_ahead_on_the_config_api() {
        let t = FakeTransport::default();
        let c = client(&t, 2);
        let labels = scope::SETUP.collection("labels").unwrap();
        assert_eq!(
            c.first_page_url(&scope::SETUP, labels),
            format!("{API}/config/setup/v1/labels?limit=200&offset=0")
        );
    }

    /// Of the collections it is given, the client sends ahead the ones a
    /// worker may ask: none below a parent, none with headers of its own,
    /// none of an API with a region header, and no single one.
    #[test]
    fn only_requests_a_worker_may_send_are_fetched_ahead() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let (c, by_url) = with_workers(client(&t, 2), 3);
        let mut c = c.with_region(Some("americas".to_string()));
        // A cursor listing is never asked ahead: its first page holds the
        // cursor of the second.
        let browser = scope::api("browser").unwrap();
        let all: Vec<&TenantCollection> = browser.collections.iter().collect();
        assert!(c.prefetch_tenant(browser, &all).unwrap().is_empty());
        assert!(by_url.seen().is_empty());
        let dlp = &scope::DLP;
        let all: Vec<&TenantCollection> = dlp.collections.iter().collect();
        let asked = c.prefetch_tenant(dlp, &all[..3]).unwrap();
        let wanted: Vec<String> = all[..3]
            .iter()
            .filter(|coll| coll.within.is_none() && coll.list.headers.is_empty())
            .map(|coll| c.first_page_url(dlp, coll))
            .collect();
        assert!(wanted.len() >= 2, "{wanted:?}");
        assert_eq!(asked, wanted);
        assert!(by_url.other_headers.lock().unwrap().is_empty());
        c.forget_ahead(&asked);
        assert!(c.prefetched.is_empty());

        let ztna = scope::api("ztna-connector").unwrap();
        let all: Vec<&TenantCollection> = ztna.collections.iter().collect();
        assert!(c.prefetch_tenant(ztna, &all).unwrap().is_empty());
        let one: Vec<&TenantCollection> = dlp.collections.iter().take(1).collect();
        assert!(c.prefetch_tenant(dlp, &one).unwrap().is_empty());
        assert_eq!(by_url.seen().len(), wanted.len());
    }
}

/// The exact URLs that are fetched ahead for the first pages of folder
/// and snippet listings and for the reads by id of a tenant-level
/// collection. A kept answer is found by its URL, so these are the URLs
/// the requests themselves have.
mod first_urls {
    use super::*;
    use crate::scope;

    fn named(name: &str) -> &'static Collection {
        collection_named(name).unwrap().1
    }

    #[test]
    fn the_first_pages_of_folder_and_snippet_listings_have_these_urls() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let (mut c, by_url) = with_workers(client(&t, 200), 3);
        let listings = [
            (named("addresses"), Container::Folder("Prisma Access")),
            (named("security-rules-post"), Container::Folder("All")),
            (named("service-settings"), Container::Folder("a&b=c/d é")),
            (named("tags"), Container::Snippet("s 1")),
            (named("applications"), Container::Snippet("s+2")),
        ];
        c.prefetch_in(&listings).unwrap();
        let mut wanted = vec![
            format!("{API}/config/objects/v1/addresses?folder=Prisma%20Access&limit=200&offset=0"),
            format!(
                "{API}/config/security/v1/security-rules?folder=All&position=post&limit=200&offset=0"
            ),
            format!("{API}/config/device/v1/service-settings?folder=a%26b%3Dc%2Fd%20%C3%A9"),
            format!("{API}/config/objects/v1/tags?snippet=s%201&limit=200&offset=0"),
            format!("{API}/config/objects/v1/applications?snippet=s%2B2&limit=1000&offset=0"),
        ];
        wanted.sort();
        assert_eq!(by_url.seen(), wanted);
    }

    #[test]
    fn the_reads_by_id_of_a_tenant_collection_have_these_urls() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let (mut c, by_url) = with_workers(client(&t, 200), 3);
        let adns = scope::api("adns").unwrap();
        let lists = adns.collection("custom-fqdns").unwrap();
        let mut items = vec![
            json!({"id": "7", "name": "a"}),
            json!({"id": "8", "name": "b"}),
        ];
        let _ = c.tenant_details(adns, lists, &mut items);
        let base = adns.base_url;
        assert_eq!(
            by_url.seen(),
            vec![
                format!("{base}/adns-resolver/v1/custom-fqdns/7?fqdn-limit=1000&fqdn-offset=0"),
                format!("{base}/adns-resolver/v1/custom-fqdns/8?fqdn-limit=1000&fqdn-offset=0"),
            ]
        );
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let (mut c, by_url) = with_workers(client(&t, 200), 3);
        let folders = scope::SETUP.collection("folders").unwrap();
        let id = |n: u8| format!("00000000-0000-0000-0000-0000000000{n:02}");
        let mut items = vec![
            json!({"id": (id(1)), "name": "A", "parent": "All", "type": "container"}),
            json!({"id": (id(2)), "name": "B", "parent": "All", "type": "container"}),
        ];
        let _ = c.tenant_details(&scope::SETUP, folders, &mut items);
        assert_eq!(
            by_url.seen(),
            vec![
                format!("{API}/config/setup/v1/folders/{}", id(1)),
                format!("{API}/config/setup/v1/folders/{}", id(2)),
            ]
        );
    }

    /// The paging parameters of a read by id need no encoding, so the
    /// query of the first page is the same text with and without it.
    #[test]
    fn no_paging_parameter_of_a_read_by_id_needs_encoding() {
        let mut checked = 0;
        for api in scope::TENANT_APIS {
            for c in api.collections {
                let Some(pages) = c.detail.pages else {
                    continue;
                };
                let size = pages.limit.1.to_string();
                let plain = format!("{}={size}&{}=0", pages.limit.0, pages.offset);
                let pairs = [(pages.limit.0, size.as_str()), (pages.offset, "0")];
                assert_eq!(http::encode_pairs(&pairs), plain, "{}/{}", api.name, c.name);
                checked += 1;
            }
        }
        assert!(checked > 0);
    }
}

mod offset_pages {
    use super::*;
    use crate::scope::ADNS;

    fn domains() -> &'static TenantCollection {
        ADNS.collection("internal-domains").unwrap()
    }

    /// The page at `offset` with `count` items, of a listing of `total`.
    fn page(offset: usize, count: usize, total: Option<usize>) -> String {
        let data: Vec<Value> = (offset..offset + count)
            .map(|i| json!({"id": (format!("id-{i}")), "domain": (format!("d{i}.example"))}))
            .collect();
        let mut body = json!({"data": (Value::Array(data)), "limit": 2, "offset": offset});
        if let (Some(total), Some(fields)) = (total, body.as_object_mut()) {
            fields.insert("total".to_string(), Value::from(total as u64));
        }
        body.to_string()
    }

    fn url_at(c: &ScmClient, offset: usize) -> String {
        c.first_page_url(&ADNS, domains())
            .replace("offset=0", &format!("offset={offset}"))
    }

    fn adns_client(t: &FakeTransport) -> ScmClient {
        t.respond(200, &token_body("tok-1", 900));
        let mut c = client(t, 200);
        c.tenant_page_size = Some(2);
        c
    }

    /// Reads the domains whose pages, in order, are `pages`: in order, or
    /// with the first page in order and the pages below the total from
    /// workers.
    fn read(pages: &[String], total: usize, workers: bool) -> (String, Vec<String>, Vec<String>) {
        let t = FakeTransport::default();
        let (mut c, by_url) = match workers {
            true => with_workers(adns_client(&t), 3),
            false => (adns_client(&t), ByUrl::default()),
        };
        for (k, body) in pages.iter().enumerate() {
            match workers && k > 0 && 2 * k < total {
                true => by_url.answer(&url_at(&c, 2 * k), 200, body),
                false => {
                    t.respond_api("adns", 200, body);
                }
            }
        }
        let listed = c.list_tenant(&ADNS, domains());
        assert!(c.prefetched.is_empty(), "left behind: {:?}", kept(&c));
        let main = t
            .api_requests("adns")
            .iter()
            .map(|r| r.url.clone())
            .collect();
        assert!(by_url.other_headers.lock().unwrap().is_empty());
        (format!("{listed:?}"), main, by_url.seen())
    }

    /// The pages below the total come from workers under the URL the
    /// loop asks for, and the listing and the set of requests are the
    /// ones of a listing that is read in order.
    #[test]
    fn later_offset_pages_are_fetched_ahead_once_a_full_page_gave_the_total() {
        let c = adns_client(&FakeTransport::default());
        // Seven items end with a short page; six end with an empty one,
        // which lies at the total and is asked for in order.
        for (total, last) in [(7, 1), (6, 0)] {
            let pages = [
                page(0, 2, Some(total)),
                page(2, 2, Some(total)),
                page(4, 2, Some(total)),
                page(6, last, Some(total)),
            ];
            let (plain, in_order, none) = read(&pages, total, false);
            assert!(none.is_empty());
            let all: Vec<String> = (0..4).map(|k| url_at(&c, 2 * k)).collect();
            assert_eq!(in_order, all);
            let (ahead, main, workers) = read(&pages, total, true);
            assert_eq!(ahead, plain);
            assert!(ahead.starts_with("Ok(") && ahead.contains("d5.example"));
            let below: Vec<String> = all[1..].iter().take((total - 1) / 2).cloned().collect();
            assert_eq!(workers, below, "total {total}");
            let mut asked = main.clone();
            asked.extend(workers);
            asked.sort();
            assert_eq!(asked, all, "total {total}");
        }
    }

    /// Without a total nothing says how many pages follow.
    #[test]
    fn nothing_is_fetched_ahead_for_an_offset_listing_without_a_total() {
        let t = FakeTransport::default();
        let (mut c, by_url) = with_workers(adns_client(&t), 2);
        for body in [page(0, 2, None), page(2, 2, None), page(4, 1, None)] {
            t.respond_api("adns", 200, &body);
        }
        assert_eq!(c.list_tenant(&ADNS, domains()).unwrap().len(), 5);
        assert!(by_url.seen().is_empty());
    }

    /// A total that counts each page (`page_total`) says nothing about
    /// the pages that follow.
    #[test]
    fn nothing_is_fetched_ahead_when_the_total_counts_the_page() {
        let iot = &crate::scope::IOT;
        let segments = iot.collections.iter().find(|c| c.list.page_total).unwrap();
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let mut c = client(&t, 200);
        c.tenant_page_size = Some(2);
        let (mut c, by_url) = with_workers(c, 2);
        let item = |i: usize| {
            let mut item = json!({"name": (format!("n{i}"))});
            if let Some(fields) = item.as_object_mut() {
                fields.insert(segments.id_key.to_string(), Value::from(format!("id-{i}")));
            }
            item
        };
        let body = |items: Vec<Value>| {
            let mut body = json!({"total": (items.len())});
            if let Some(fields) = body.as_object_mut() {
                fields.insert(segments.list_key.to_string(), Value::Array(items));
            }
            body.to_string()
        };
        t.respond_api("iot", 200, &body(vec![item(0), item(1)]));
        t.respond_api("iot", 200, &body(vec![item(2), item(3)]));
        t.respond_api("iot", 200, &body(vec![item(4)]));
        assert_eq!(c.list_tenant(iot, segments).unwrap().len(), 5);
        assert!(by_url.seen().is_empty());
    }

    /// A listing that fails leaves none of the pages it asked for ahead.
    #[test]
    fn a_failed_offset_listing_leaves_nothing_kept() {
        let t = FakeTransport::default();
        let (mut c, by_url) = with_workers(adns_client(&t), 2);
        t.respond_api("adns", 200, &page(0, 2, Some(7)));
        by_url.answer(&url_at(&c, 2), 200, &page(0, 2, Some(7)));
        by_url.answer(&url_at(&c, 4), 200, &page(4, 2, Some(7)));
        by_url.answer(&url_at(&c, 6), 200, &page(6, 1, Some(7)));
        let e = c.list_tenant(&ADNS, domains()).unwrap_err();
        assert!(matches!(e, ClientError::Pagination { .. }), "{e}");
        assert!(c.prefetched.is_empty(), "left behind: {:?}", kept(&c));
    }
}
