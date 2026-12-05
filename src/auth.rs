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
/// expires between being handed out and the request reaching the API.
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
                "token request rejected (HTTP {status}); check client_id, the secret env var, \
                 and tsg_id for this tenant. Server said: {body}"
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
                    body: resp.body_snippet(),
                })
            }
            status => {
                return Err(AuthError::Server {
                    status,
                    body: resp.body_snippet(),
                })
            }
        }

        let (token, lifetime) = parse_token_response(&resp.body)?;
        let refresh_at = self.clock.now() + lifetime.saturating_sub(REFRESH_MARGIN);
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
