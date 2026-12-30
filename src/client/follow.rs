//! Cursor listings that are followed ahead.
//!
//! A cursor listing gives the cursor of each page with the page before,
//! so its pages cannot be asked for side by side. One worker thread reads
//! such listings from their first page on while the main thread reads
//! other things, and keeps each answer by its URL. `send_with` takes a
//! kept answer like one it just received, so every check of the listing
//! runs on the main thread as it does without the worker.

use super::*;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

/// The listings of one tenant-level API to follow ahead.
pub struct Following<'a> {
    pub api: &'a TenantApi,
    /// The collection whose first answer says whether the pull reads the
    /// others: nothing else of the API is asked for unless that answer is
    /// a success.
    pub gate: &'a TenantCollection,
    /// The collections the pull lists when the gate answers, the gate
    /// among them when it is listed like the others.
    pub collections: Vec<&'a TenantCollection>,
}

/// One listing: its first URL, and for a cursor listing what the URL of
/// a later page is made of.
struct Chain {
    first: String,
    cursor: Option<Later>,
}

struct Later {
    base: String,
    path: String,
    query: Vec<(String, String)>,
}

impl Later {
    fn url(&self, cursor: &str) -> String {
        let mut query: Vec<(&str, &str)> = self
            .query
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        query.push(("cursor", cursor));
        request_url(&self.base, &self.path, &query)
    }
}

/// The listings of one API. While `gated`, the first of them decides
/// whether the others are read.
struct Group {
    gated: bool,
    chains: VecDeque<Chain>,
}

#[derive(Default)]
struct State {
    kept: HashMap<String, Response>,
    /// The URL the worker is asking for.
    in_flight: Option<String>,
    /// The main thread waits for the answer to that URL.
    wanted: bool,
    /// The group the worker is at, and the ones after it.
    current: Option<Group>,
    queue: VecDeque<Group>,
}

impl State {
    /// Takes a listing the main thread asks for itself out of what the
    /// worker has yet to start, so that it is not asked for twice. When
    /// that listing is the one that decides for its group, the group goes
    /// with it, because the worker will not see the answer.
    fn unqueue(&mut self, url: &str) {
        let gone = |group: &mut Group| {
            let Some(at) = group.chains.iter().position(|c| c.first == url) else {
                return false;
            };
            group.chains.remove(at);
            group.gated && at == 0
        };
        if self.current.as_mut().is_some_and(gone) {
            self.current = None;
        }
        self.queue.retain_mut(|group| !gone(group));
    }

    fn next_chain(&mut self) -> Option<(Chain, bool)> {
        loop {
            if self.current.as_ref().is_none_or(|g| g.chains.is_empty()) {
                self.current = Some(self.queue.pop_front()?);
            }
            let group = self.current.as_mut()?;
            if let Some(chain) = group.chains.pop_front() {
                self.in_flight = Some(chain.first.clone());
                return Some((chain, group.gated));
            }
        }
    }

    fn end(&mut self) {
        self.in_flight = None;
        self.wanted = false;
        self.current = None;
        self.queue.clear();
    }
}

struct Shared {
    state: Mutex<State>,
    changed: Condvar,
    stop: AtomicBool,
    /// How many answers the worker keeps before it waits for the main
    /// thread to take one.
    room: usize,
}

/// The answers a worker keeps at most while nobody takes them. A listing
/// can have thousands of pages, and each kept page is held whole. The
/// number is far above the one long listing a tenant showed (76 pages),
/// so that listing is still read to its end while the folders are read.
pub(super) const KEPT_AT_ONCE: usize = 256;

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits while the kept answers are at the bound. It does not wait
    /// while the main thread waits for the request that comes next, so the
    /// two never wait for each other, and a stop ends the wait.
    fn wait_for_room(&self) {
        let mut state = self.lock();
        while state.kept.len() >= self.room && !state.wanted && !self.stop.load(Ordering::SeqCst) {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// Ends the worker's part when its thread ends, however it ends, so that
/// the main thread never waits for an answer that will not come.
struct Finish(Arc<Shared>);

impl Drop for Finish {
    fn drop(&mut self) {
        self.0.lock().end();
        self.0.changed.notify_all();
    }
}

/// What the worker does after an answer.
enum Step {
    /// Ask for the next page of the listing.
    Page(String),
    /// The listing is read; go on with the next one.
    Listing,
    /// The answer says that the API's other listings are not read.
    Group,
    /// Stop following.
    All,
}

/// The step after `answer` and whether the answer is kept. A transport
/// error, a 429, and a server error are not kept: the main thread asks
/// again when it gets there, as if nothing had been asked ahead.
fn step_after(
    answer: &Result<Response, HttpError>,
    chain: &Chain,
    gate: bool,
    cursors: &mut HashSet<String>,
    more_allowed: bool,
) -> (Step, bool) {
    let Ok(resp) = answer else {
        return (Step::All, false);
    };
    match resp.status {
        429 | 500.. => return (Step::All, false),
        _ if resp.is_success() => {}
        401 => return (Step::All, true),
        _ if gate => return (Step::Group, true),
        _ => return (Step::All, true),
    }
    let next = chain.cursor.as_ref().and_then(|later| {
        let body = json::parse_bytes(&resp.body).ok()?;
        let info = body.get("pageInfo")?;
        if info.get("hasNextPage") != Some(&Value::Bool(true)) {
            return None;
        }
        let cursor = info.get("cursor").and_then(Value::as_str)?;
        (!cursor.is_empty() && cursors.insert(cursor.to_string())).then(|| later.url(cursor))
    });
    match next.filter(|_| more_allowed) {
        Some(url) => (Step::Page(url), true),
        None => (Step::Listing, true),
    }
}

/// The worker: reads `job` and then what is queued, one request at a time.
/// The next request is marked as under way in the same step that keeps
/// an answer, so the main thread finds each URL kept, under way, or not
/// started, and never asks for one the worker is about to ask for.
fn run(
    shared: Arc<Shared>,
    factory: Arc<TransportFactory>,
    token: String,
    interrupt: crate::interrupt::Interrupt,
    max_pages: usize,
    mut job: Option<(Chain, bool)>,
) {
    let _finish = Finish(shared.clone());
    let Ok(transport) = factory() else {
        return;
    };
    // The transport retries on its own. Once this worker is told to stop,
    // nobody waits for it, so it must not repeat the request under way or
    // print a retry line into what the main thread prints by then.
    let (told, asked) = (shared.clone(), interrupt.clone());
    crate::retry::end_retries_when(move || told.stop.load(Ordering::SeqCst) || asked.requested());
    while let Some((chain, gated)) = job.take() {
        let mut url = chain.first.clone();
        let mut cursors = HashSet::new();
        let mut pages = 0;
        loop {
            shared.wait_for_room();
            if shared.stop.load(Ordering::SeqCst) || interrupt.requested() {
                return;
            }
            let request = Request::get(&url).header("Authorization", format!("Bearer {token}"));
            let answer = transport.send(&request);
            pages += 1;
            let first = pages == 1;
            let (step, keep) = step_after(
                &answer,
                &chain,
                gated && first,
                &mut cursors,
                pages < max_pages,
            );
            let mut state = shared.lock();
            if shared.stop.load(Ordering::SeqCst) {
                return;
            }
            if let (true, Ok(resp)) = (keep, answer) {
                state.kept.insert(url.clone(), resp);
            }
            state.in_flight = None;
            state.wanted = false;
            let next_page = match step {
                Step::Page(next) => {
                    state.in_flight = Some(next.clone());
                    Some(next)
                }
                Step::Listing => {
                    // The gate's listing ended well, on whichever page.
                    if let (true, Some(group)) = (gated, state.current.as_mut()) {
                        group.gated = false;
                    }
                    job = state.next_chain();
                    None
                }
                Step::Group => {
                    state.current = None;
                    job = state.next_chain();
                    None
                }
                Step::All => {
                    state.end();
                    None
                }
            };
            drop(state);
            shared.changed.notify_all();
            match next_page {
                Some(next) => url = next,
                None => break,
            }
        }
    }
}

/// The worker that follows listings ahead, and what it kept.
pub(super) struct Follower {
    shared: Arc<Shared>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Follower {
    /// The kept answer for `url`. When the worker is asking for that URL
    /// right now, this waits for its answer. `None` means that the caller
    /// sends the request itself; the worker then leaves that listing out.
    pub(super) fn take(&self, url: &str) -> Option<Response> {
        let mut state = self.shared.lock();
        loop {
            if let Some(resp) = state.kept.remove(url) {
                // The worker may be waiting for room.
                self.shared.changed.notify_all();
                return Some(resp);
            }
            if state.in_flight.as_deref() != Some(url) {
                state.unqueue(url);
                return None;
            }
            if !state.wanted {
                state.wanted = true;
                self.shared.changed.notify_all();
            }
            state = self
                .shared
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    #[cfg(test)]
    pub(super) fn kept(&self) -> Vec<String> {
        let mut kept: Vec<String> = self.shared.lock().kept.keys().cloned().collect();
        kept.sort();
        kept
    }

    /// Waits until the worker has nothing left to ask for (tests).
    #[cfg(test)]
    pub(super) fn settle(&mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Follower {
    /// Tells the worker to stop and drops what it kept. A worker in the
    /// middle of a request is not waited for: it ends after that request,
    /// which its retry layer does not repeat, sends no other, and prints
    /// nothing.
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        {
            let mut state = self.shared.lock();
            state.kept.clear();
            state.end();
        }
        self.shared.changed.notify_all();
        if let Some(thread) = self.thread.take() {
            if thread.is_finished() {
                let _ = thread.join();
            }
        }
    }
}

impl ScmClient {
    /// Starts one worker that reads the cursor listings of `listings`
    /// ahead, page after page, and keeps the answers for the `list_tenant`
    /// calls that follow. Those calls handle a kept answer like one they
    /// just received, with every check they make, so the result of a
    /// listing is the same with and without the worker.
    ///
    /// The worker asks for the first page of an API's gate first and for
    /// nothing else of that API unless the answer is a success. A
    /// collection whose request a worker may not send (`may_go_ahead`) or
    /// that belongs to a parent is left to the main thread, and an API
    /// whose gate is such a collection is not followed at all. A 401, a
    /// 429, a server error, and a transport error end the worker; the 401
    /// is kept, so that the main thread handles it as it handles a kept
    /// one, and the others are dropped, so that the main thread asks
    /// again itself. Nothing is started by a client without workers, with
    /// one job, after a stop was asked for, or while a worker runs.
    pub fn follow_ahead(&mut self, listings: &[Following]) -> Result<(), ClientError> {
        self.follow_ahead_keeping(listings, KEPT_AT_ONCE)
    }

    /// `follow_ahead` with a worker that keeps at most `room` answers
    /// that nobody took yet.
    pub(super) fn follow_ahead_keeping(
        &mut self,
        listings: &[Following],
        room: usize,
    ) -> Result<(), ClientError> {
        let Some(factory) = self.workers.clone() else {
            return Ok(());
        };
        if self.jobs < 2 || self.follower.is_some() || self.interrupt.requested() {
            return Ok(());
        }
        let mut queue = VecDeque::new();
        for listing in listings {
            if let Some(group) = self.group_of(listing)? {
                queue.push_back(group);
            }
        }
        if queue.is_empty() {
            return Ok(());
        }
        let token = self.auth.token(self.transport.as_ref())?;
        // As in `keep_ahead`: the token can be a new one since the guard
        // looked, and a request of an API with a session call goes ahead
        // only with the token that call was made with.
        let sessions = &self.sessions;
        queue.retain(|group: &Group| {
            group
                .chains
                .iter()
                .all(|chain| session_made(sessions, &chain.first, &token))
        });
        if queue.is_empty() {
            return Ok(());
        }
        let mut state = State {
            queue,
            ..State::default()
        };
        // The first request is under way from here on, so a listing the
        // main thread reaches before the worker started waits for it.
        let job = state.next_chain();
        let shared = Arc::new(Shared {
            state: Mutex::new(state),
            changed: Condvar::new(),
            stop: AtomicBool::new(false),
            room: room.max(1),
        });
        let (theirs, interrupt, max_pages) =
            (shared.clone(), self.interrupt.clone(), self.max_pages);
        let thread = std::thread::Builder::new()
            .spawn(move || run(theirs, factory, token, interrupt, max_pages, job))
            .ok();
        if thread.is_some() {
            self.follower = Some(Follower { shared, thread });
        }
        Ok(())
    }

    /// The listings of one API as the worker reads them, or `None` when
    /// nothing of the API is followed.
    fn group_of(&mut self, listing: &Following) -> Result<Option<Group>, ClientError> {
        let api = listing.api;
        let mut chains = VecDeque::new();
        let cursor_listings = listing
            .collections
            .iter()
            .filter(|c| matches!(c.paging.unwrap_or(api.paging), Paging::Cursor))
            .filter(|c| !std::ptr::eq(**c, listing.gate));
        for c in std::iter::once(&listing.gate).chain(cursor_listings) {
            let is_gate = std::ptr::eq(*c, listing.gate);
            let paging = c.paging.unwrap_or(api.paging);
            let base = match paging {
                Paging::OffsetWithTotal => BASE_URL,
                _ => api.base_url,
            };
            if c.within.is_some() || !self.may_go_ahead(Some((api, c)), base, c.list_path)? {
                if is_gate {
                    return Ok(None);
                }
                continue;
            }
            let size = self.tenant_page_size.unwrap_or(api.page_size).to_string();
            let cursor = matches!(paging, Paging::Cursor).then(|| Later {
                base: base.to_string(),
                path: c.list_path.to_string(),
                query: tenant_page_query(c, paging, &size, "", "")
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            });
            chains.push_back(Chain {
                first: self.first_page_url(api, c),
                cursor,
            });
        }
        let follows = chains.iter().any(|chain| chain.cursor.is_some());
        Ok(follows.then_some(Group {
            gated: true,
            chains,
        }))
    }

    /// Ends the worker that follows listings ahead and drops what it
    /// kept and nothing took.
    pub fn stop_following(&mut self) {
        self.follower = None;
    }
}

/// False for a URL of an API with a session call when that call was not
/// made with `token`.
pub(super) fn session_made(
    sessions: &HashMap<&'static str, String>,
    url: &str,
    token: &str,
) -> bool {
    scope::TENANT_APIS.iter().all(|api| {
        api.session_path.is_none()
            || !url.starts_with(&format!("{}{}/", api.base_url, api.prefix))
            || sessions.get(api.name).map(String::as_str) == Some(token)
    })
}

#[cfg(test)]
pub(super) mod tests_support {
    use super::*;

    /// What the worker would be given for `listings`, with no worker.
    pub(in super::super) struct Queued(State);

    pub(in super::super) fn queued(c: &mut ScmClient, listings: &[Following]) -> Queued {
        let queue = listings
            .iter()
            .filter_map(|l| c.group_of(l).unwrap())
            .collect();
        Queued(State {
            queue,
            ..State::default()
        })
    }

    impl Queued {
        pub(in super::super) fn unqueue(&mut self, url: &str) {
            self.0.unqueue(url);
        }

        pub(in super::super) fn is_idle(&mut self) -> bool {
            self.0.next_chain().is_none()
        }
    }
}
