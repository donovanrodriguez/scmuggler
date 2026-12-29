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
