//! Second review of the secrets area: a short secret at a registry path
//! that ends in `.value`. Tests named `rev2s_ok_*` are controls.
use super::*;
use crate::json::json;
use std::collections::VecDeque;
use std::sync::Mutex as M;

#[derive(Clone, Default)]
struct Shared(Arc<M<Vec<u8>>>);
impl Write for Shared {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct Canned(M<VecDeque<Response>>);
impl Transport for Canned {
    fn send(&self, _: &Request) -> std::result::Result<Response, HttpError> {
        Ok(self.0.lock().unwrap().pop_front().expect("an answer"))
    }
}

const ADAPTERS: &str =
    "https://api.sase.paloaltonetworks.com/ai-red-teaming/mgmt-plane/v1/adapters";

/// The trace of a refused create of a red teaming adapter whose secret
/// variable holds `secret`, where the refusal words the value.
fn traced_refusal(level: u8, secret: &str) -> String {
    let sent = json!({"name": "a", "variables": [
        {"key": "API_PIN", "type": "SECRET", "value": secret}]});
    let body = json!({"detail": (format!("variable API_PIN: '{secret}' is not accepted"))});
    let out = Shared::default();
    let sink = Sink::to(Box::new(out.clone()), level, "");
    let answers = VecDeque::from([Response {
        status: 422,
        headers: Vec::new(),
        body: body.to_string().into_bytes(),
    }]);
    let t = Traced::new(Canned(M::new(answers)), Some(sink));
    let req = Request::post(ADAPTERS)
        .header("Authorization", "Bearer tok-1")
        .json(&sent);
    t.send(&req).unwrap();
    let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
    text
}

/// Finding 6. `snapshot::secrets_to_hide` hides a text under eight
/// characters only at a path that holds "a real secret", and takes every
/// registry path that ends in `.value` for one whose values the API lists
/// as plain text (the header and parameter values of an HTTP server
/// profile). `variables.value` of an AIRS red teaming adapter ends in
/// `.value` too, and is the value of a variable of type `SECRET` (a PIN, a
/// short key). So such a value of fewer than eight characters that a
/// refusal quotes is in the trace's `error_text` at every level, and in
/// the `ClientError` on stderr (`ScmClient::decode_given` uses the same
/// function for `also_hidden`). A short secret at any other registry path
/// is hidden (`final_bug_a_short_secret_at_a_registry_secret_path_...`).
#[test]
fn rev2s_a_short_secret_variable_that_a_refusal_quotes_is_not_traced() {
    for level in 1..=3 {
        let text = traced_refusal(level, "Zq7-41");
        assert!(
            !text.contains("Zq7-41"),
            "level {level}: the trace holds the sent secret: {text}"
        );
    }
    let paths = ["script_b64", "variables.value"];
    let sent = json!({"variables": [{"key": "API_PIN", "value": "Zq7-41"}]});
    assert_eq!(
        crate::snapshot::secrets_to_hide(&sent, &paths, &[]),
        ["Zq7-41".to_string()],
        "the value of a secret variable is no text to hide in an answer"
    );
}

/// Control: the same value with eight characters or more is hidden at
/// every level, and so is the request body's copy at level 3.
#[test]
fn rev2s_ok_a_longer_secret_variable_that_a_refusal_quotes_is_hidden() {
    for level in 1..=3 {
        let text = traced_refusal(level, "Zq7-41-longer");
        assert!(!text.contains("Zq7-41-longer"), "level {level}: {text}");
        assert!(text.contains("\"status\":422"), "{text}");
    }
    // The level-3 request body hides the short one by its path.
    let text = traced_refusal(3, "Zq7-41");
    let request = text.split("\"response_headers\"").next().unwrap();
    assert!(!request.contains("Zq7-41"), "{request}");
}

/// The paths a registry marks as listed in plain text are secret paths of
/// the same collection, and the value of a secret variable is none of them.
#[test]
fn rev2s_every_listed_path_is_a_secret_path_of_its_collection() {
    for c in crate::client::all_collections() {
        for path in c.secret.listed {
            assert!(c.secret.paths.contains(path), "{}: {path}", c.name);
        }
    }
    for api in crate::scope::TENANT_APIS {
        for c in api.collections {
            for path in c.secret.listed {
                assert!(c.secret.paths.contains(path), "{}: {path}", c.name);
                assert!(!path.contains("variable"), "{}: {path}", c.name);
            }
        }
    }
}
