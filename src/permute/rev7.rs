//! Review of the marks in the record of sent secrets (rel7), against the
//! model.

use super::*;
use crate::http::{HttpError, Request, Response, Transport};

const RADIUS: &str = "radius-server-profiles";
const STORED: &str =
    "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

fn give(kept: &Path, values: [&str; 2]) {
    let file = kept.join(snapshot::MISSING_SECRETS_FILE);
    let line = |name: &str, v: &str| format!("Mid/{RADIUS}/{name}/server[s].secret: \"{v}\"\n");
    let text = line("a", values[0]) + &line("b", values[1]);
    std::fs::write(&file, text).unwrap();
    private(&file);
}

/// A tenant lists a form of its own, never what was sent.
fn mask(target: &Sim) {
    target.edit(|objects| {
        for o in objects.iter_mut() {
            if let Some(Value::Array(servers)) = o.value.get_mut("server") {
                for server in servers.iter_mut().filter_map(Value::as_object_mut) {
                    server.insert("secret".to_string(), Value::from("********"));
                }
            }
        }
    });
}

/// The process dies at its first update.
struct Dies(Sim);

impl Transport for Dies {
    fn send(&self, req: &Request) -> std::result::Result<Response, HttpError> {
        assert!(req.method != Method::Put, "killed");
        self.0.send(req)
    }
}

/// Two secrets are changed in the file and the run is killed at the first
/// update. The second object was never written, but its place got the mark
/// before the first request. The user sets the second secret in the product
/// and puts the old value back into the file, which was safe before the
/// marks: the record held that value. Now the next import sends the old
/// value over the secret that was set in the product.
#[test]
fn rev7_a_place_a_killed_run_never_reached_keeps_its_digest() {
    let base = Scratch::new("rev7-killed");
    let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
    for name in ["a", "b"] {
        let radius = json!({"name": name, "protocol": {"PAP": {}},
            "server": [{"name": "s", "ip_address": "192.0.2.1", "port": 1812, "secret": STORED}]});
        sim.seed(RADIUS, Home::folder("Mid"), &radius);
    }
    let kept = base.join("kept");
    let mut client = sim.client().with_stored_secrets(true);
    export::export_of(&mut client, "999", &kept, &[], &[]).unwrap();
    let target = sim.emptied();
    give(&kept, ["first-secret-a", "first-secret-b"]);
    assert!(import_into(&target, &kept, true).result.is_ok());
    mask(&target);

    give(&kept, ["second-secret-a", "second-secret-b"]);
    let run = import_into(&target, &kept, false);
    assert_eq!(run.out.matches("\nupdate Mid/").count(), 2, "{}", run.out);
    let limits = Limits {
        map_folders: &[],
        collections: &[],
        snippets: &[],
        with_predefined: false,
        override_inherited: false,
        use_inherited: false,
        brief: false,
        folders: &[],
        exact_folders: false,
    };
    let killed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut connect = |_: &str| {
            let clock = crate::auth::test_support::FakeClock::new();
            let auth = crate::auth::test_support::authenticator(&clock);
            let dies = Box::new(Dies(target.clone()));
            Ok((ScmClient::new(dies, auth), TSG.to_string()))
        };
        import::run_for(
            "x",
            kept.to_str().unwrap(),
            &limits,
            Mode::Apply(Consent::Yes),
            &mut connect,
            &mut Vec::new(),
            &mut Vec::new(),
        )
    }));
    assert!(killed.is_err(), "setup: the run was killed");

    give(&kept, ["second-secret-a", "first-secret-b"]);
    let run = import_into(&target, &kept, false);
    assert!(run.out.contains("update Mid/radius-server-profiles/a"));
    assert!(
        !run.out.contains("update Mid/radius-server-profiles/b"),
        "nothing was sent for `b` and the file has the recorded value:\n{}",
        run.out
    );
}
