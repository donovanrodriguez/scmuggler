//! OAuth2 client-credentials flow against the Palo Alto Networks identity service.
//!
//! POST https://auth.apps.paloaltonetworks.com/oauth2/access_token
//! Basic auth client_id:client_secret, form grant_type=client_credentials&scope=tsg_id:<TSG>.
//! Tokens live 15 minutes. `Authenticator` caches the token and fetches a new
//! one shortly before expiry or when the caller reports a 401.

use crate::http::{self, HttpError, Request, Transport};
use crate::json::{self, Value};
use std::fmt;
use std::time::{Duration, Instant};

pub const TOKEN_URL: &str = "https://auth.apps.paloaltonetworks.com/oauth2/access_token";

/// Used when the token response has no usable `expires_in`.
const DEFAULT_LIFETIME: Duration = Duration::from_secs(15 * 60);

/// Upper bound on a server-stated lifetime, so a huge `expires_in` cannot
/// overflow `Instant` arithmetic.
const MAX_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// Refresh this long before the server-stated expiry, so a token never
/// expires between being handed out and the request reaching the API. A
/// token that lives this long or less is refreshed after half its
/// lifetime, so it is still used for more than one request.
const REFRESH_MARGIN: Duration = Duration::from_secs(60);

pub trait Clock {
    fn now(&self) -> Instant;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Holds a secret without ever printing it.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

#[derive(Debug)]
pub enum AuthError {
    Network(HttpError),
    /// 400/401/403: wrong client ID, secret, or TSG ID, or the service account lacks access.
    Rejected {
        status: u16,
        body: String,
    },
    /// Any other non-2xx from the token endpoint.
    Server {
        status: u16,
        body: String,
    },
    InvalidResponse(String),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::Network(e) => write!(f, "token request failed: {e}"),
            AuthError::Rejected { status, body } => write!(
                f,
                "token request rejected (HTTP {status}); check client_id, client_secret, \
                 and tsg_id of this tenant in the config file. Server said: {body}"
            ),
            AuthError::Server { status, body } => {
                write!(f, "token endpoint returned HTTP {status}: {body}")
            }
            AuthError::InvalidResponse(msg) => write!(f, "invalid token response: {msg}"),
        }
    }
}

impl std::error::Error for AuthError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AuthError::Network(e) => Some(e),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenInfo {
    pub lifetime: Duration,
}

struct CachedToken {
    value: Secret,
    refresh_at: Instant,
}

pub struct Authenticator {
    client_id: String,
    client_secret: Secret,
    tsg_id: String,
    clock: Box<dyn Clock>,
    cached: Option<CachedToken>,
    issued: Vec<Secret>,
}

impl Authenticator {
    pub fn new(
        client_id: impl Into<String>,
        client_secret: Secret,
        tsg_id: impl Into<String>,
        clock: Box<dyn Clock>,
    ) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret,
            tsg_id: tsg_id.into(),
            clock,
            cached: None,
            issued: Vec::new(),
        }
    }

    /// Returns a valid bearer token, fetching a new one if none is cached or
    /// the cached one is within `REFRESH_MARGIN` of expiry.
    pub fn token(&mut self, transport: &dyn Transport) -> Result<String, AuthError> {
        let now = self.clock.now();
        if let Some(c) = &self.cached {
            if now < c.refresh_at {
                return Ok(c.value.expose().to_string());
            }
        }
        self.fetch(transport)?;
        Ok(self.cached.as_ref().unwrap().value.expose().to_string())
    }

    /// The credentials this authenticator sends, to be taken out of any
    /// server text that may echo a request: every token it handed out in
    /// this run (an answer fetched ahead can carry an older one), the
    /// client secret, and the Basic credential in its base64 and decoded
    /// forms.
    pub fn hidden_values(&self) -> Vec<String> {
        let mut out = http::credentials_of(&http::basic_auth(
            &self.client_id,
            self.client_secret.expose(),
        ));
        out.push(self.client_secret.expose().to_string());
        out.extend(self.issued.iter().map(|t| t.expose().to_string()));
        out
    }

    /// A key for `purpose` that only the holder of the client secret can
    /// compute: HMAC-SHA256 of the purpose under the secret. The secret
    /// itself never leaves this type.
    pub fn derived_key(&self, purpose: &str) -> [u8; 32] {
        crate::sha256::hmac(self.client_secret.expose().as_bytes(), purpose.as_bytes())
    }

    /// The id of the tenant service group the tokens are for.
    pub fn tsg_id(&self) -> &str {
        &self.tsg_id
    }

    /// Drops the cached token. Call this after the API answers 401.
    pub fn invalidate(&mut self) {
        self.cached = None;
    }

    /// Fetches a new token unconditionally and reports its lifetime.
    pub fn fetch(&mut self, transport: &dyn Transport) -> Result<TokenInfo, AuthError> {
        let req = Request::post(TOKEN_URL)
            .retry_safe()
            .header(
                "Authorization",
                http::basic_auth(&self.client_id, self.client_secret.expose()),
            )
            .form(&[
                ("grant_type", "client_credentials"),
                ("scope", &format!("tsg_id:{}", self.tsg_id)),
            ]);
        let resp = transport.send(&req).map_err(AuthError::Network)?;
        match resp.status {
            200..=299 => {}
            400 | 401 | 403 => {
                return Err(AuthError::Rejected {
                    status: resp.status,
                    body: resp.body_snippet_hiding(&self.hidden_values()),
                })
            }
            status => {
                return Err(AuthError::Server {
                    status,
                    body: resp.body_snippet_hiding(&self.hidden_values()),
                })
            }
        }

        let (token, lifetime) = parse_token_response(&resp.body)?;
        let margin = if lifetime > REFRESH_MARGIN {
            REFRESH_MARGIN
        } else {
            lifetime / 2
        };
        let refresh_at = self.clock.now() + lifetime.saturating_sub(margin);
        self.issued.push(Secret::new(token.clone()));
        self.cached = Some(CachedToken {
            value: Secret::new(token),
            refresh_at,
        });
        Ok(TokenInfo { lifetime })
    }
}

fn parse_token_response(body: &[u8]) -> Result<(String, Duration), AuthError> {
    let v = json::parse_bytes(body).map_err(|e| AuthError::InvalidResponse(e.to_string()))?;
    let token = v
        .get("access_token")
        .and_then(|t| t.as_str())
        .filter(|t| !t.is_empty())
        .ok_or_else(|| AuthError::InvalidResponse("missing access_token".into()))?;
    let secs = match v.get("expires_in") {
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(s)) => s.parse().ok(),
        _ => None,
    };
    let lifetime = secs
        .map(|s| Duration::from_secs(s).min(MAX_LIFETIME))
        .unwrap_or(DEFAULT_LIFETIME);
    Ok((token.to_string(), lifetime))
}

#[cfg(test)]
pub mod test_support {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;

    #[derive(Clone)]
    pub struct FakeClock(Rc<Cell<Instant>>);

    impl FakeClock {
        pub fn new() -> Self {
            Self(Rc::new(Cell::new(Instant::now())))
        }

        pub fn advance(&self, d: Duration) {
            self.0.set(self.0.get() + d);
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> Instant {
            self.0.get()
        }
    }

    pub fn authenticator(clock: &FakeClock) -> Authenticator {
        Authenticator::new(
            "svc@1234567890.iam.panserviceaccount.com",
            Secret::new("s3cret"),
            "1234567890",
            Box::new(clock.clone()),
        )
    }

    pub fn token_body(token: &str, expires_in: u64) -> String {
        format!(r#"{{"access_token":"{token}","token_type":"Bearer","expires_in":{expires_in}}}"#)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use crate::http::fake::FakeTransport;
    use crate::http::Method;

    #[test]
    fn token_request_matches_documented_shape() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 899));
        let clock = FakeClock::new();
        authenticator(&clock).token(&t).unwrap();

        let req = &t.requests()[0];
        assert_eq!(req.method, Method::Post);
        assert!(req.retry_safe, "the token POST may be repeated");
        assert_eq!(
            req.url,
            "https://auth.apps.paloaltonetworks.com/oauth2/access_token"
        );
        assert_eq!(
            req.header_value("authorization"),
            Some(http::basic_auth("svc@1234567890.iam.panserviceaccount.com", "s3cret").as_str())
        );
        assert_eq!(
            String::from_utf8(req.body.clone()).unwrap(),
            "grant_type=client_credentials&scope=tsg_id%3A1234567890"
        );
    }

    #[test]
    fn token_is_cached_until_near_expiry() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &token_body("tok-2", 900));
        let clock = FakeClock::new();
        let mut auth = authenticator(&clock);

        assert_eq!(auth.token(&t).unwrap(), "tok-1");
        clock.advance(Duration::from_secs(839));
        assert_eq!(auth.token(&t).unwrap(), "tok-1");
        assert_eq!(t.requests().len(), 1);

        clock.advance(Duration::from_secs(1));
        assert_eq!(auth.token(&t).unwrap(), "tok-2");
        assert_eq!(t.requests().len(), 2);
    }

    #[test]
    fn invalidate_forces_refetch() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &token_body("tok-2", 900));
        let clock = FakeClock::new();
        let mut auth = authenticator(&clock);

        assert_eq!(auth.token(&t).unwrap(), "tok-1");
        auth.invalidate();
        assert_eq!(auth.token(&t).unwrap(), "tok-2");
    }

    #[test]
    fn missing_expires_in_defaults_to_fifteen_minutes() {
        let t = FakeTransport::default();
        t.respond(200, r#"{"access_token":"tok-1"}"#);
        let clock = FakeClock::new();
        let info = authenticator(&clock).fetch(&t).unwrap();
        assert_eq!(info.lifetime, Duration::from_secs(900));
    }

    #[test]
    fn string_expires_in_is_accepted() {
        let t = FakeTransport::default();
        t.respond(200, r#"{"access_token":"tok-1","expires_in":"600"}"#);
        let clock = FakeClock::new();
        let info = authenticator(&clock).fetch(&t).unwrap();
        assert_eq!(info.lifetime, Duration::from_secs(600));
    }

    #[test]
    fn huge_expires_in_is_capped_instead_of_overflowing() {
        for body in [
            token_body("tok-1", u64::MAX),
            r#"{"access_token":"tok-1","expires_in":"18446744073709551615"}"#.to_string(),
        ] {
            let t = FakeTransport::default();
            t.respond(200, &body);
            t.respond(200, &token_body("tok-2", 899));
            let clock = FakeClock::new();
            let mut auth = authenticator(&clock);
            assert_eq!(auth.fetch(&t).unwrap().lifetime, MAX_LIFETIME);
            clock.advance(MAX_LIFETIME);
            auth.token(&t).unwrap();
            assert_eq!(t.requests().len(), 2, "capped token must still expire");
        }
    }

    #[test]
    fn bad_credentials_are_reported_as_rejected() {
        let t = FakeTransport::default();
        t.respond(401, r#"{"error":"invalid_client"}"#);
        let clock = FakeClock::new();
        let err = authenticator(&clock).token(&t).unwrap_err();
        assert!(
            matches!(err, AuthError::Rejected { status: 401, .. }),
            "{err:?}"
        );
        assert!(err.to_string().contains("invalid_client"));
    }

    #[test]
    fn server_errors_are_distinct_from_rejections() {
        let t = FakeTransport::default();
        t.respond(503, "unavailable");
        let clock = FakeClock::new();
        let err = authenticator(&clock).token(&t).unwrap_err();
        assert!(
            matches!(err, AuthError::Server { status: 503, .. }),
            "{err:?}"
        );
    }

    #[test]
    fn network_failure_is_reported() {
        let t = FakeTransport::default();
        t.fail("connection refused");
        let clock = FakeClock::new();
        let err = authenticator(&clock).token(&t).unwrap_err();
        assert!(matches!(err, AuthError::Network(_)), "{err:?}");
    }

    #[test]
    fn malformed_bodies_are_invalid_responses() {
        for body in ["not json", "{}", r#"{"access_token":""}"#] {
            let t = FakeTransport::default();
            t.respond(200, body);
            let clock = FakeClock::new();
            let err = authenticator(&clock).token(&t).unwrap_err();
            assert!(
                matches!(err, AuthError::InvalidResponse(_)),
                "{body}: {err:?}"
            );
        }
    }

    #[test]
    fn token_response_that_is_not_utf8_is_invalid() {
        let t = FakeTransport::default();
        t.respond_bytes(200, b"{\"access_token\": \"tok\xff\", \"expires_in\": 900}");
        let clock = FakeClock::new();
        let err = authenticator(&clock).token(&t).unwrap_err();
        assert!(matches!(err, AuthError::InvalidResponse(_)), "{err:?}");
        assert!(err.to_string().contains("UTF-8"), "{err}");
    }

    #[test]
    fn secrets_never_appear_in_debug_or_errors() {
        let t = FakeTransport::default();
        t.respond(401, "denied");
        let clock = FakeClock::new();
        let mut auth = authenticator(&clock);
        let err = auth.token(&t).unwrap_err();
        assert!(!format!("{err:?} {err}").contains("s3cret"));
        assert!(!format!("{:?}", Secret::new("s3cret")).contains("s3cret"));
    }
}

/// Tests of the transport security audit of 2026-12-17. Each fails as long
/// as the finding it names stands.
#[cfg(test)]
mod audit {
    use super::test_support::*;
    use crate::http::fake::FakeTransport;

    /// `AuthError::Rejected` and `AuthError::Server` print the token
    /// endpoint's answer. An answer that echoes the request (a proxy or WAF
    /// error page, a debug response) prints the Basic credentials, which
    /// are the client ID and the client secret in base64, on stderr. The
    /// authenticator knows both and could take them out.
    #[test]
    fn audit_a_token_rejection_that_reflects_the_basic_credentials_does_not_print_them() {
        let basic = crate::http::basic_auth("svc@1234567890.iam.panserviceaccount.com", "s3cret");
        for status in [401, 502] {
            let t = FakeTransport::default();
            t.respond(
                status,
                &format!("<pre>POST /oauth2/access_token\nAuthorization: {basic}</pre>"),
            );
            let err = authenticator(&FakeClock::new()).token(&t).unwrap_err();
            let text = format!("{err} {err:?}");
            let encoded = basic.trim_start_matches("Basic ");
            assert!(
                !text.contains(encoded),
                "HTTP {status}: the error prints the base64 client secret: {text}"
            );
        }
    }

    #[test]
    fn a_token_rejection_hides_the_decoded_credential_and_the_secret() {
        let t = FakeTransport::default();
        t.respond(
            400,
            "client svc@1234567890.iam.panserviceaccount.com:s3cret, secret s3cret",
        );
        let err = authenticator(&FakeClock::new()).token(&t).unwrap_err();
        let text = format!("{err}");
        assert!(!text.contains("s3cret"), "{text}");
        assert!(text.contains("<hidden>"), "{text}");
    }

    /// A token that lives no longer than the refresh margin is still
    /// cached for half its lifetime, so it is not fetched again for every
    /// request.
    #[test]
    fn a_short_lived_token_is_used_for_half_its_lifetime() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 30))
            .respond(200, &token_body("tok-2", 30));
        let clock = FakeClock::new();
        let mut auth = authenticator(&clock);
        assert_eq!(auth.token(&t).unwrap(), "tok-1");
        clock.advance(std::time::Duration::from_secs(14));
        assert_eq!(auth.token(&t).unwrap(), "tok-1");
        clock.advance(std::time::Duration::from_secs(1));
        assert_eq!(auth.token(&t).unwrap(), "tok-2");
    }
}

/// Review of the audit fix pass (2026-12-17).
#[cfg(test)]
mod fix34_auth {
    use super::test_support::*;
    use crate::http::fake::FakeTransport;
    use std::time::Duration;

    /// CLAUDE.md: the authenticator "refreshes 60 s before expiry". The fix
    /// for tokens that live no longer than the margin changed the margin to
    /// `min(60 s, lifetime / 2)` for every lifetime under 120 s, so a token
    /// of 100 s is now handed out until 50 s before it expires, where HEAD
    /// refreshed it with 60 s left. Only lifetimes up to 60 s needed the
    /// change (they were never cached); a token of 61 to 119 s was cached
    /// before and now keeps a smaller safety margin than documented.
    #[test]
    fn fix34_a_token_of_100_seconds_is_still_refreshed_60_seconds_before_expiry() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 100))
            .respond(200, &token_body("tok-2", 100));
        let clock = FakeClock::new();
        let mut auth = authenticator(&clock);
        assert_eq!(auth.token(&t).unwrap(), "tok-1");
        clock.advance(Duration::from_secs(45));
        assert_eq!(
            auth.token(&t).unwrap(),
            "tok-2",
            "a 100 s token was still handed out with 55 s left, inside the 60 s margin"
        );
    }
}
/// Security review of the fix pass of 2026-12-17 (fix34-sec). Each test
/// fails as long as the finding it names stands.
#[cfg(test)]
mod fix34sec {
    use super::test_support::*;
    use super::{Authenticator, Secret};
    use crate::http::fake::FakeTransport;

    /// A secret whose Basic credential holds both `/` and `+` in base64:
    /// `c3ZjQDEuZXhhbXBsZTprPz4/d35+fg==`.
    fn odd_authenticator(clock: &FakeClock) -> Authenticator {
        Authenticator::new(
            "svc@1.example",
            Secret::new("k?>?w~~~"),
            "1234567890",
            Box::new(clock.clone()),
        )
    }

    const ENCODED_HEAD: &str = "c3ZjQDEuZXhhbXBsZTprPz4";

    /// A token endpoint (or the proxy or WAF in front of it) that answers
    /// with JSON echoing the request escapes `/` as `\/`, which JSON allows
    /// and several common serializers do by default. `hide_values` compares
    /// literal text only, so the base64 client credential passes through
    /// into `AuthError` with only its slash escaped, which anyone can undo.
    #[test]
    fn fix34sec_a_json_escaped_basic_credential_in_a_token_error_is_hidden() {
        let t = FakeTransport::default();
        t.respond(
            401,
            r#"{"error":"invalid_client","request":{"authorization":"Basic c3ZjQDEuZXhhbXBsZTprPz4\/d35+fg=="}}"#,
        );
        let err = odd_authenticator(&FakeClock::new()).token(&t).unwrap_err();
        let text = format!("{err} {err:?}");
        assert!(
            !text.contains(ENCODED_HEAD),
            "the JSON-escaped base64 client credential reached the error: {text}"
        );
    }

    /// The same credential echoed in a form or URL (`%2F`, `%2B`, `%3D`).
    /// Listed as a known limitation by the fixers; the test pins it.
    #[test]
    fn fix34sec_a_percent_encoded_basic_credential_in_a_token_error_is_hidden() {
        let t = FakeTransport::default();
        t.respond(
            400,
            "denied: authorization=Basic%20c3ZjQDEuZXhhbXBsZTprPz4%2Fd35%2Bfg%3D%3D",
        );
        let err = odd_authenticator(&FakeClock::new()).token(&t).unwrap_err();
        let text = format!("{err} {err:?}");
        assert!(
            !text.contains(ENCODED_HEAD),
            "the percent-encoded base64 client credential reached the error: {text}"
        );
    }
}

/// Security review of the second fix pass of item 34 (fix34b-sec). Each
/// test fails as long as the finding it names stands.
#[cfg(test)]
mod fix34bsec {
    use super::test_support::*;
    use super::{Authenticator, Secret};
    use crate::http::fake::FakeTransport;

    /// The Basic credential of this secret is
    /// `c3ZjQDEuZXhhbXBsZTprPz4/d35+fg==` (it holds `/`, `+`, and `=`).
    fn odd_authenticator(clock: &FakeClock) -> Authenticator {
        Authenticator::new(
            "svc@1.example",
            Secret::new("k?>?w~~~"),
            "1234567890",
            Box::new(clock.clone()),
        )
    }

    /// `hide_values` looks for each value raw, JSON-escaped with `\"`,
    /// `\\`, and `\/`, and fully percent-encoded in upper or lower case.
    /// Common echoes use other spellings, and each leaves most of the
    /// credential readable:
    /// - System.Text.Json (.NET) escapes `+` as `\u002B` by default;
    /// - Python's `urllib.parse.quote` keeps `/` and encodes `+` and `=`;
    /// - an HTML error page escapes `/` as `&#x2F;` (OWASP) and `>` as
    ///   `&gt;`;
    /// - a URL encoded twice gives `%252F`;
    /// - mixed-case hex (`%2f%2B`).
    #[test]
    fn fix34bsec_a_basic_credential_echoed_in_other_common_encodings_is_hidden() {
        let forms = [
            (
                "json-unicode",
                r#"{"authorization":"Basic c3ZjQDEuZXhhbXBsZTprPz4/d35\u002Bfg=="}"#,
                "c3ZjQDEuZXhhbXBsZTprPz4",
            ),
            (
                "partly-percent",
                "authorization=Basic%20c3ZjQDEuZXhhbXBsZTprPz4/d35%2Bfg%3D%3D",
                "c3ZjQDEuZXhhbXBsZTprPz4",
            ),
            (
                "html",
                "<pre>Authorization: Basic c3ZjQDEuZXhhbXBsZTprPz4&#x2F;d35+fg==</pre>",
                "c3ZjQDEuZXhhbXBsZTprPz4",
            ),
            (
                "double-percent",
                "next=%2Fx%3Fa%3DBasic%2520c3ZjQDEuZXhhbXBsZTprPz4%252Fd35%252Bfg%253D%253D",
                "c3ZjQDEuZXhhbXBsZTprPz4",
            ),
            (
                "mixed-hex",
                "auth=c3ZjQDEuZXhhbXBsZTprPz4%2fd35%2Bfg%3d%3D",
                "c3ZjQDEuZXhhbXBsZTprPz4",
            ),
            (
                "html-secret",
                "<p>client_secret=k?&gt;?w~~~</p>",
                "k?&gt;?w~~~",
            ),
        ];
        let mut leaked = Vec::new();
        for (form, body, readable) in forms {
            let t = FakeTransport::default();
            t.respond(401, body);
            let err = odd_authenticator(&FakeClock::new()).token(&t).unwrap_err();
            let text = format!("{err} {err:?}");
            if text.contains(readable) {
                leaked.push(form);
            }
        }
        assert!(
            leaked.is_empty(),
            "the client credential reached the error in these forms: {leaked:?}"
        );
    }
}
