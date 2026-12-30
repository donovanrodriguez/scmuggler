//! Review of the followed cursor listings (rel6a): controls that pass.

use super::pages::{client, ByUrl};
use super::*;
use crate::auth::test_support::token_body;
use crate::http::fake::FakeTransport;
use crate::json::json;
use std::sync::mpsc;
use std::time::Duration;

const PAGES: usize = 12;

fn of(name: &str) -> &'static TenantCollection {
    crate::scope::BROWSER.collection(name).unwrap()
}

fn page(name: &str, at: usize) -> String {
    let data: Vec<Value> = (0..2)
        .map(|i| json!({"id": (format!("{name}-{at}-{i}")), "name": (format!("n{at}-{i}")), "type": "private"}))
        .collect();
    let mut info = json!({"hasNextPage": (at + 1 < PAGES)});
    if let (Value::Object(fields), true) = (&mut info, at + 1 < PAGES) {
        fields.insert(
            "cursor".to_string(),
            Value::from(format!("c{}", at + 1).as_str()),
        );
    }
    json!({"pageInfo": (info), "data": (Value::Array(data))}).to_string()
}

/// Answers after a wait that depends on the URL and the seed.
#[derive(Clone)]
struct Jitter {
    inner: ByUrl,
    seed: u64,
    who: u64,
}

impl Transport for Jitter {
    fn send(&self, req: &Request) -> Result<Response, HttpError> {
        if req.method == Method::Post {
            return Ok(Response {
                status: 200,
                headers: Vec::new(),
                body: token_body("tok-1", 900).into_bytes(),
            });
        }
        let mut x = self.seed ^ self.who;
        for b in req.url.bytes() {
            x = x.wrapping_mul(31).wrapping_add(u64::from(b));
        }
        x ^= x >> 7;
        std::thread::sleep(Duration::from_micros(x % 700));
        self.inner.send(req)
    }
}

/// Whatever the timing, the room, and the order the main thread reads in,
/// each listing gives every item once and in order, no page is asked for
/// twice, and nothing hangs.
#[test]
fn rev6a_ok_any_timing_gives_every_item_once_and_never_hangs() {
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        for seed in 0..240u64 {
            let by_url = ByUrl::default();
            let names = ["user-groups", "applications", "application-groups"];
            let main = Jitter {
                inner: by_url.clone(),
                seed,
                who: 1,
            };
            let theirs = Jitter {
                inner: by_url.clone(),
                seed,
                who: 2,
            };
            let mut c = client(&FakeTransport::default(), 2);
            c.transport = Box::new(main);
            c.tenant_page_size = Some(2);
            let mut c = c.with_workers(
                Box::new(move || Ok(Box::new(theirs.clone()) as Box<dyn Transport>)),
                2,
            );
            let api = &crate::scope::BROWSER;
            for name in names {
                let first = c.first_page_url(api, of(name));
                by_url.answer(&first, 200, &page(name, 0));
                for at in 1..PAGES {
                    by_url.answer(&format!("{first}&cursor=c{at}"), 200, &page(name, at));
                }
            }
            let listings = [Following {
                api,
                gate: of(names[0]),
                collections: names.iter().map(|n| of(n)).collect(),
            }];
            c.follow_ahead_keeping(&listings, 1 + (seed % 4) as usize)
                .unwrap();
            let mut order = names;
            order.rotate_left((seed % 3) as usize);
            for name in order {
                std::thread::sleep(Duration::from_micros(seed * 7 % 900));
                let listed = c.list_tenant(api, of(name)).unwrap();
                let ids: Vec<&str> = listed.iter().map(|v| v["id"].as_str().unwrap()).collect();
                let wanted: Vec<String> = (0..PAGES)
                    .flat_map(|at| (0..2).map(move |i| format!("{name}-{at}-{i}")))
                    .collect();
                assert_eq!(ids, wanted, "seed {seed}");
            }
            c.stop_following();
            assert_eq!(by_url.seen().len(), 3 * PAGES, "seed {seed}");
        }
        done.send(()).unwrap();
    });
    finished
        .recv_timeout(Duration::from_secs(120))
        .expect("a listing hung or gave other items");
}

/// A 401 ends the worker: no later listing is asked for with a token the
/// service refused.
#[test]
fn rev6a_ok_a_401_ends_the_worker_for_every_listing() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let (mut c, by_url) = super::pages::with_workers(client(&t, 2), 2);
    c.tenant_page_size = Some(2);
    let api = &crate::scope::BROWSER;
    let names = ["user-groups", "applications", "application-groups"];
    let firsts: Vec<String> = names.iter().map(|n| c.first_page_url(api, of(n))).collect();
    let empty = json!({"pageInfo": {"hasNextPage": false}, "data": []}).to_string();
    by_url.answer(&firsts[0], 200, &empty);
    by_url.answer(&firsts[1], 401, "expired");
    by_url.answer(&firsts[2], 200, &empty);
    c.follow_ahead(&[Following {
        api,
        gate: of(names[0]),
        collections: names.iter().map(|n| of(n)).collect(),
    }])
    .unwrap();
    c.follower.as_mut().unwrap().settle();
    assert_eq!(*by_url.seen.lock().unwrap(), firsts[..2]);
}
