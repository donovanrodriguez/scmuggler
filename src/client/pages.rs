//! Tests of the answers that are fetched ahead beyond the first pages of
//! folder listings: the additive form, later pages of paged listings, and
//! the first pages of tenant-level collections.

use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;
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
