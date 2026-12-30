//! Retry with exponential backoff around any `Transport`.
//!
//! Only a request marked `retry_safe` is repeated: every GET, and the token
//! POST, which opts in. The SCM write requests (POST, PUT, DELETE) are not
//! marked, so they are sent once. A marked request is repeated after HTTP 429, 500, 502, 503, or 504
//! and after a transient network error (`HttpError::is_transient`). A TLS
//! failure, a malformed response, and a redirect are returned at once.

use crate::http::{HttpError, Request, Response, Transport};
use crate::text::printable;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total sends per request, the first one included.
    pub max_attempts: u32,
    /// Wait before the second attempt; it doubles for each later one.
    pub base_delay: Duration,
    pub max_delay: Duration,
    /// A `Retry-After` longer than this ends the retries, and the caller gets
    /// the response as it is.
    pub max_retry_after: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 4,
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(30),
            max_retry_after: Duration::from_secs(60),
        }
    }
}

impl RetryPolicy {
    /// Backoff after the given attempt (1-based) failed.
    fn backoff(&self, attempt: u32) -> Duration {
        let doubled = 1u32
            .checked_shl(attempt.saturating_sub(1))
            .and_then(|factor| self.base_delay.checked_mul(factor));
        doubled.map_or(self.max_delay, |d| d.min(self.max_delay))
    }
}

/// What the retry loop needs from the outside world, so tests can replace it.
pub trait RetryEnv {
    fn sleep(&self, d: Duration);
    /// Seconds since the Unix epoch, to read a `Retry-After` date.
    fn unix_now(&self) -> u64;
    fn notice(&self, msg: &str);
}

pub struct SystemEnv;

impl RetryEnv for SystemEnv {
    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }

    fn unix_now(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    fn notice(&self, msg: &str) {
        eprintln!("{msg}");
    }
}

thread_local! {
    static ENDED: std::cell::RefCell<Option<Box<dyn Fn() -> bool>>> =
        const { std::cell::RefCell::new(None) };
}

/// From here on, every retry layer that sends on this thread repeats no
/// request and prints no notice once `ended` says so: the request under
/// way is the last one. A worker thread that reads ahead calls this with
/// the flag that tells it to stop, so that a worker nobody waits for any
/// more does not write retry lines into what the main thread prints later.
pub fn end_retries_when(ended: impl Fn() -> bool + 'static) {
    ENDED.with(|slot| *slot.borrow_mut() = Some(Box::new(ended)));
}

fn retries_ended() -> bool {
    ENDED.with(|slot| slot.borrow().as_ref().is_some_and(|ended| ended()))
}

pub struct RetryTransport<T> {
    inner: T,
    policy: RetryPolicy,
    env: Box<dyn RetryEnv>,
}

impl<T: Transport> RetryTransport<T> {
    pub fn new(inner: T) -> Self {
        Self::with(inner, RetryPolicy::default(), Box::new(SystemEnv))
    }

    pub fn with(inner: T, policy: RetryPolicy, env: Box<dyn RetryEnv>) -> Self {
        Self { inner, policy, env }
    }

    #[cfg(test)]
    pub fn policy(&self) -> RetryPolicy {
        self.policy
    }

    #[cfg(test)]
    pub fn inner(&self) -> &T {
        &self.inner
    }
}

fn is_retryable_status(status: u16) -> bool {
    matches!(status, 429 | 500 | 502 | 503 | 504)
}

/// The URL without its query, escaped for the terminal.
fn describe(req: &Request) -> String {
    let url = req.url.split('?').next().unwrap_or_default();
    format!("{} {}", req.method, printable(url))
}

impl<T: Transport> Transport for RetryTransport<T> {
    fn send(&self, req: &Request) -> Result<Response, HttpError> {
        let mut attempt = 1;
        loop {
            let result = self.inner.send(req);
            if !req.retry_safe || attempt >= self.policy.max_attempts {
                return result;
            }
            let (reason, hint) = match &result {
                Ok(resp) if is_retryable_status(resp.status) => (
                    format!("HTTP {}", resp.status),
                    resp.header("retry-after")
                        .and_then(|v| parse_retry_after(v, self.env.unix_now())),
                ),
                Err(e) if e.is_transient() => (e.to_string(), None),
                _ => return result,
            };
            let backoff = self.policy.backoff(attempt);
            let delay = match hint {
                Some(asked) if asked > self.policy.max_retry_after => return result,
                Some(asked) => asked.max(backoff),
                None => backoff,
            };
            if retries_ended() {
                return result;
            }
            attempt += 1;
            self.env.notice(&format!(
                "{}: {reason}; retrying in {:.1}s (attempt {attempt} of {})",
                describe(req),
                delay.as_secs_f64(),
                self.policy.max_attempts
            ));
            self.env.sleep(delay);
            if retries_ended() {
                return result;
            }
        }
    }
}

/// Reads a `Retry-After` value: a number of seconds, or an HTTP date in the
/// IMF-fixdate form (`Sun, 06 Nov 1994 08:49:37 GMT`), which becomes the time
/// left until then. Anything else is `None`, and the caller falls back to its
/// own backoff.
pub fn parse_retry_after(value: &str, unix_now: u64) -> Option<Duration> {
    let value = value.trim_matches([' ', '\t']);
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        return Some(Duration::from_secs(value.parse().unwrap_or(u64::MAX)));
    }
    let at = parse_imf_fixdate(value)?;
    Some(Duration::from_secs(at.saturating_sub(unix_now)))
}

fn parse_imf_fixdate(s: &str) -> Option<u64> {
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let b = s.as_bytes();
    if b.len() != 29 || !s.is_ascii() {
        return None;
    }
    let fixed = [(3, b','), (4, b' '), (7, b' '), (11, b' '), (16, b' ')];
    let fixed_ok = fixed.iter().all(|&(i, c)| b[i] == c);
    if !fixed_ok || !DAYS.contains(&&s[..3]) || &s[19..20] != ":" || &s[22..23] != ":" {
        return None;
    }
    if &s[25..] != " GMT" {
        return None;
    }
    let num = |range: std::ops::Range<usize>| -> Option<u64> {
        let part = &s[range];
        if part.bytes().all(|b| b.is_ascii_digit()) {
            part.parse().ok()
        } else {
            None
        }
    };
    let day = num(5..7)?;
    let month = MONTHS.iter().position(|m| *m == &s[8..11])? as u64 + 1;
    let year = num(12..16)?;
    let (hour, minute, second) = (num(17..19)?, num(20..22)?, num(23..25)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_len = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if year < 1970 || day == 0 || day > month_len || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

/// Days from 1970-01-01 to the given date, for years from 1970 on (Howard
/// Hinnant's `days_from_civil`, without the branch for negative years).
fn days_from_civil(year: u64, month: u64, day: u64) -> u64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::fake::FakeTransport;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[derive(Clone, Default)]
    struct FakeEnv {
        sleeps: Rc<RefCell<Vec<Duration>>>,
        notices: Rc<RefCell<Vec<String>>>,
        now: u64,
    }

    impl RetryEnv for FakeEnv {
        fn sleep(&self, d: Duration) {
            self.sleeps.borrow_mut().push(d);
        }

        fn unix_now(&self) -> u64 {
            self.now
        }

        fn notice(&self, msg: &str) {
            self.notices.borrow_mut().push(msg.to_string());
        }
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn setup() -> (FakeTransport, FakeEnv, RetryTransport<FakeTransport>) {
        let t = FakeTransport::default();
        let env = FakeEnv::default();
        let retry = RetryTransport::with(t.clone(), RetryPolicy::default(), Box::new(env.clone()));
        (t, env, retry)
    }

    fn get() -> Request {
        Request::get("https://api.example.com/v1/tags?folder=Shared")
    }

    #[test]
    fn success_is_returned_without_waiting() {
        let (t, env, retry) = setup();
        t.respond(200, "ok");
        assert_eq!(retry.send(&get()).unwrap().body, b"ok");
        assert_eq!(t.requests().len(), 1);
        assert!(env.sleeps.borrow().is_empty());
        assert!(env.notices.borrow().is_empty());
    }

    #[test]
    fn retryable_statuses_are_retried_with_doubling_backoff() {
        for status in [429, 500, 502, 503, 504] {
            let (t, env, retry) = setup();
            t.respond(status, "busy")
                .respond(status, "busy")
                .respond(status, "busy")
                .respond(200, "ok");
            let resp = retry.send(&get()).unwrap();
            assert_eq!(resp.status, 200, "status {status}");
            assert_eq!(t.requests().len(), 4);
            assert_eq!(*env.sleeps.borrow(), [ms(500), ms(1000), ms(2000)]);
        }
    }

    /// Runs `body` on a thread of its own, because `end_retries_when`
    /// holds for the rest of its thread.
    fn on_a_thread<R: Send + 'static>(body: impl FnOnce() -> R + Send + 'static) -> R {
        std::thread::spawn(body).join().unwrap()
    }

    #[test]
    fn a_thread_that_was_told_to_stop_repeats_nothing_and_prints_nothing() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        let (sent, slept, notices) = on_a_thread(|| {
            let ended = Arc::new(AtomicBool::new(false));
            let flag = ended.clone();
            end_retries_when(move || flag.load(Ordering::SeqCst));
            let (t, env, retry) = setup();
            t.respond(503, "busy")
                .respond(200, "ok")
                .respond(503, "busy");
            assert_eq!(retry.send(&get()).unwrap().status, 200);
            ended.store(true, Ordering::SeqCst);
            assert_eq!(retry.send(&get()).unwrap().status, 503);
            let counts = (
                t.requests().len(),
                env.sleeps.borrow().len(),
                env.notices.borrow().len(),
            );
            counts
        });
        assert_eq!((sent, slept, notices), (3, 1, 1));
    }

    struct EndsWhileItWaits(std::sync::Arc<std::sync::atomic::AtomicBool>);

    impl RetryEnv for EndsWhileItWaits {
        fn sleep(&self, _: Duration) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        fn unix_now(&self) -> u64 {
            0
        }
        fn notice(&self, _: &str) {}
    }

    #[test]
    fn a_stop_that_comes_during_the_wait_sends_no_further_attempt() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let sent = on_a_thread(|| {
            let ended = std::sync::Arc::new(AtomicBool::new(false));
            let flag = ended.clone();
            end_retries_when(move || flag.load(Ordering::SeqCst));
            let t = FakeTransport::default();
            t.respond(503, "busy").respond(200, "ok");
            let env = Box::new(EndsWhileItWaits(ended));
            let retry = RetryTransport::with(t.clone(), RetryPolicy::default(), env);
            assert_eq!(retry.send(&get()).unwrap().status, 503);
            t.requests().len()
        });
        assert_eq!(sent, 1);
    }

    #[test]
    fn the_same_request_is_sent_each_time() {
        let (t, _, retry) = setup();
        t.respond(503, "").respond(200, "");
        let req = get().header("Authorization", "Bearer abc");
        retry.send(&req).unwrap();
        assert_eq!(t.requests(), [req.clone(), req]);
    }

    #[test]
    fn the_last_response_is_returned_when_attempts_run_out() {
        let (t, env, retry) = setup();
        for n in 1..=4 {
            t.respond(503, &format!("attempt {n}"));
        }
        let resp = retry.send(&get()).unwrap();
        assert_eq!(
            (resp.status, resp.body.as_slice()),
            (503, &b"attempt 4"[..])
        );
        assert_eq!(t.requests().len(), 4);
        assert_eq!(env.sleeps.borrow().len(), 3);
    }

    #[test]
    fn other_statuses_are_not_retried() {
        for status in [200, 204, 400, 401, 403, 404, 409, 501, 505] {
            let (t, env, retry) = setup();
            t.respond(status, "x");
            assert_eq!(retry.send(&get()).unwrap().status, status);
            assert_eq!(t.requests().len(), 1, "status {status}");
            assert!(env.sleeps.borrow().is_empty());
        }
    }

    #[test]
    fn transient_network_errors_are_retried() {
        let (t, env, retry) = setup();
        t.fail("connection reset")
            .fail("timed out")
            .respond(200, "ok");
        assert_eq!(retry.send(&get()).unwrap().status, 200);
        assert_eq!(*env.sleeps.borrow(), [ms(500), ms(1000)]);

        let (t, _, retry) = setup();
        t.fail("1").fail("2").fail("3").fail("4");
        let e = retry.send(&get()).unwrap_err();
        assert_eq!(e.to_string(), "network error: 4");
        assert_eq!(t.requests().len(), 4);
    }

    #[test]
    fn permanent_errors_are_not_retried() {
        let errors = [
            HttpError::Tls("invalid peer certificate: UnknownIssuer".into()),
            HttpError::Protocol("bad".into()),
            HttpError::Redirect {
                status: 302,
                location: None,
            },
            HttpError::TooLarge { limit: 1 },
            HttpError::InvalidRequest("bad".into()),
            HttpError::Proxy("refused".into()),
        ];
        for e in errors {
            let (t, env, retry) = setup();
            let text = e.to_string();
            t.fail_with(e);
            assert_eq!(retry.send(&get()).unwrap_err().to_string(), text);
            assert_eq!(t.requests().len(), 1, "{text}");
            assert!(env.sleeps.borrow().is_empty());
        }
    }

    #[test]
    fn a_post_is_retried_only_when_marked_retry_safe() {
        let (t, env, retry) = setup();
        t.respond(503, "busy");
        let resp = retry.send(&Request::post("https://h/create")).unwrap();
        assert_eq!(resp.status, 503);
        assert_eq!(t.requests().len(), 1);

        t.fail("reset");
        assert!(retry.send(&Request::post("https://h/create")).is_err());
        assert_eq!(t.requests().len(), 2);
        assert!(env.sleeps.borrow().is_empty());

        t.respond(503, "busy").fail("reset").respond(200, "ok");
        let resp = retry
            .send(&Request::post("https://h/token").retry_safe())
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(t.requests().len(), 5);
        assert_eq!(env.sleeps.borrow().len(), 2);
    }

    #[test]
    fn write_requests_are_sent_once_whatever_the_failure() {
        let body = crate::json::json!({"name": "a"});
        let writes = [
            Request::post("https://h/addresses").json(&body),
            Request::put("https://h/addresses/1").json(&body),
            Request::delete("https://h/addresses/1"),
            Request::post("https://h/security-rules/1:move").json(&body),
        ];
        for req in writes {
            for status in [429, 500, 502, 503, 504] {
                let (t, env, retry) = setup();
                t.respond_with_headers(status, &[("Retry-After", "1")], b"busy");
                assert_eq!(retry.send(&req).unwrap().status, status);
                assert_eq!(t.requests().len(), 1, "{} {status}", req.method);
                assert!(env.sleeps.borrow().is_empty());
                assert!(env.notices.borrow().is_empty());
            }
            let (t, env, retry) = setup();
            t.fail_with(HttpError::closed_early());
            assert!(retry.send(&req).unwrap_err().is_transient());
            assert_eq!(t.requests().len(), 1, "{}", req.method);
            assert!(env.sleeps.borrow().is_empty());
        }
    }

    #[test]
    fn the_retry_notice_names_put_and_delete() {
        for (req, name) in [
            (Request::put("https://h/x?folder=a").retry_safe(), "PUT"),
            (
                Request::delete("https://h/x?folder=a").retry_safe(),
                "DELETE",
            ),
        ] {
            let (t, env, retry) = setup();
            t.respond(503, "busy").respond(200, "ok");
            assert_eq!(retry.send(&req).unwrap().status, 200);
            let notices = env.notices.borrow();
            assert!(
                notices[0].contains(&format!("{name} https://h/x")),
                "{notices:?}"
            );
            assert!(!notices[0].contains("folder"), "{notices:?}");
        }
    }

    #[test]
    fn retry_after_seconds_extends_the_wait() {
        let (t, env, retry) = setup();
        t.respond_with_headers(429, &[("Retry-After", "7")], b"")
            .respond_with_headers(503, &[("retry-after", "0")], b"")
            .respond(200, "ok");
        assert_eq!(retry.send(&get()).unwrap().status, 200);
        assert_eq!(*env.sleeps.borrow(), [Duration::from_secs(7), ms(1000)]);
    }

    #[test]
    fn retry_after_date_is_measured_from_now() {
        let t = FakeTransport::default();
        let env = FakeEnv {
            now: 784_111_777 - 12,
            ..FakeEnv::default()
        };
        let retry = RetryTransport::with(t.clone(), RetryPolicy::default(), Box::new(env.clone()));
        t.respond_with_headers(
            503,
            &[("Retry-After", "Sun, 06 Nov 1994 08:49:37 GMT")],
            b"",
        )
        .respond(200, "ok");
        assert_eq!(retry.send(&get()).unwrap().status, 200);
        assert_eq!(*env.sleeps.borrow(), [Duration::from_secs(12)]);
    }

    #[test]
    fn a_retry_after_beyond_the_cap_ends_the_retries() {
        for value in ["61", "3600", "99999999999999999999999999"] {
            let (t, env, retry) = setup();
            t.respond_with_headers(429, &[("Retry-After", value)], b"slow down");
            let resp = retry.send(&get()).unwrap();
            assert_eq!(
                (resp.status, resp.body.as_slice()),
                (429, &b"slow down"[..])
            );
            assert_eq!(t.requests().len(), 1, "{value}");
            assert!(env.sleeps.borrow().is_empty());
        }
        let (t, env, retry) = setup();
        t.respond_with_headers(429, &[("Retry-After", "60")], b"")
            .respond(200, "");
        assert_eq!(retry.send(&get()).unwrap().status, 200);
        assert_eq!(*env.sleeps.borrow(), [Duration::from_secs(60)]);
    }

    #[test]
    fn an_unreadable_retry_after_falls_back_to_backoff() {
        let (t, env, retry) = setup();
        t.respond_with_headers(503, &[("Retry-After", "soon")], b"")
            .respond(200, "");
        retry.send(&get()).unwrap();
        assert_eq!(*env.sleeps.borrow(), [ms(500)]);
    }

    #[test]
    fn backoff_is_capped() {
        let policy = RetryPolicy {
            max_attempts: 200,
            ..RetryPolicy::default()
        };
        let waits: Vec<u64> = (1..=8)
            .map(|a| policy.backoff(a).as_millis() as u64)
            .collect();
        assert_eq!(waits, [500, 1000, 2000, 4000, 8000, 16_000, 30_000, 30_000]);
        for attempt in [31, 32, 33, 64, 100, u32::MAX] {
            assert_eq!(
                policy.backoff(attempt),
                Duration::from_secs(30),
                "{attempt}"
            );
        }
    }

    #[test]
    fn a_policy_of_one_attempt_never_retries() {
        let t = FakeTransport::default();
        let env = FakeEnv::default();
        let policy = RetryPolicy {
            max_attempts: 1,
            ..RetryPolicy::default()
        };
        let retry = RetryTransport::with(t.clone(), policy, Box::new(env.clone()));
        t.respond(503, "");
        assert_eq!(retry.send(&get()).unwrap().status, 503);
        assert!(env.sleeps.borrow().is_empty());
    }

    #[test]
    fn notices_name_the_request_without_its_query_or_headers() {
        let (t, env, retry) = setup();
        t.respond(503, "").fail("reset").respond(200, "");
        let req = Request::get("https://api.example.com/v1/tags?folder=Sh\u{1b}ared")
            .header("Authorization", "Bearer hunter2");
        retry.send(&req).unwrap();
        assert_eq!(
            *env.notices.borrow(),
            [
                "GET https://api.example.com/v1/tags: HTTP 503; retrying in 0.5s (attempt 2 of 4)",
                "GET https://api.example.com/v1/tags: network error: reset; retrying in 1.0s \
                 (attempt 3 of 4)",
            ]
        );
    }

    #[test]
    fn retry_after_forms() {
        let secs = |v: &str| parse_retry_after(v, 1_000_000).map(|d| d.as_secs());
        assert_eq!(secs("0"), Some(0));
        assert_eq!(secs(" 120 "), Some(120));
        assert_eq!(secs("99999999999999999999999"), Some(u64::MAX));
        for bad in ["", " ", "-1", "+1", "1.5", "1s", "0x10", "soon"] {
            assert_eq!(secs(bad), None, "{bad:?}");
        }
        assert_eq!(secs("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(secs("Mon, 12 Jan 1970 13:46:40 GMT"), Some(0));
        assert_eq!(secs("Mon, 12 Jan 1970 13:46:41 GMT"), Some(1));
    }

    #[test]
    fn imf_fixdate_matches_known_instants() {
        let cases = [
            ("Thu, 01 Jan 1970 00:00:00 GMT", 0),
            ("Sun, 06 Nov 1994 08:49:37 GMT", 784_111_777),
            ("Tue, 29 Feb 2000 23:59:59 GMT", 951_868_799),
            ("Wed, 01 Mar 2000 00:00:00 GMT", 951_868_800),
            ("Fri, 04 Dec 2026 10:20:30 GMT", 1_796_379_630),
            ("Thu, 31 Dec 2099 23:59:60 GMT", 4_102_444_800),
        ];
        for (text, expected) in cases {
            assert_eq!(parse_imf_fixdate(text), Some(expected), "{text}");
        }
    }

    #[test]
    fn imf_fixdate_rejects_other_shapes() {
        for bad in [
            "Sun, 06 Nov 1994 08:49:37 UTC",
            "Sun, 06 Nov 1994 08:49:37 gmt",
            "Sun, 6 Nov 1994 08:49:37 GMT",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            "Xyz, 06 Nov 1994 08:49:37 GMT",
            "Sun, 06 Foo 1994 08:49:37 GMT",
            "Sun, 31 Nov 1994 08:49:37 GMT",
            "Sun, 00 Nov 1994 08:49:37 GMT",
            "Tue, 29 Feb 2001 00:00:00 GMT",
            "Sun, 06 Nov 1994 24:00:00 GMT",
            "Sun, 06 Nov 1994 08:60:00 GMT",
            "Sun, 06 Nov 1994 08:49:61 GMT",
            "Sun, 06 Nov 1969 08:49:37 GMT",
            "Sun, +6 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 GMTé",
            "Sün, 06 Nov 1994 08:49:37 GT",
        ] {
            assert_eq!(parse_imf_fixdate(bad), None, "{bad}");
        }
    }
}
