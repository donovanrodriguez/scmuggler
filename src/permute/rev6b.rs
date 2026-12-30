//! Review of the fixes after release reviews 4 and 5: the record of sent
//! secrets against the model. `rev6b_*` fail on the code as it is,
//! `rev6b_ok_*` are controls and mutant killers.

use super::*;
use crate::http::{HttpError, Request, Response, Transport};
use std::cell::Cell;
use std::rc::Rc;

const RADIUS: &str = "radius-server-profiles";
const STORED: &str =
    "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
const PLACE: &str = "Mid/radius-server-profiles/r/server[s1].secret";
const RECORDED: &str = "is the one recorded for this tenant";

fn setup(name: &str) -> (Scratch, std::path::PathBuf, Sim) {
    let base = Scratch::new(name);
    let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
    let radius = json!({"name": "r", "protocol": {"PAP": {}},
        "server": [{"name": "s1", "ip_address": "192.0.2.11", "port": 1812, "secret": STORED}]});
    sim.seed(RADIUS, Home::folder("Mid"), &radius);
    let kept = base.join("kept");
    let mut client = sim.client().with_stored_secrets(true);
    export::export_of(&mut client, "999", &kept, &[], &[]).unwrap();
    let target = sim.emptied();
    (base, kept, target)
}

fn give(kept: &Path, value: &str) {
    let file = kept.join(snapshot::MISSING_SECRETS_FILE);
    std::fs::write(&file, format!("{PLACE}: \"{value}\"\n")).unwrap();
    private(&file);
}

fn secret_in(target: &Sim) -> String {
    let objects = target.objects();
    let found = objects
        .iter()
        .find(|o| o.name() == "r")
        .expect("the profile");
    found.value["server"][0]["secret"]
        .as_str()
        .unwrap()
        .to_string()
}

/// The model lists a secret as it was sent; a tenant lists a form of its
/// own. The test keeps what was sent and masks it.
fn mask(target: &Sim) -> String {
    let held = secret_in(target);
    target.edit(|objects| {
        for o in objects.iter_mut().filter(|o| o.name() == "r") {
            if let Some(Value::Array(servers)) = o.value.get_mut("server") {
                for server in servers.iter_mut().filter_map(Value::as_object_mut) {
                    server.insert("secret".to_string(), Value::from("********"));
                }
            }
        }
    });
    held
}

/// The model tenant behind a gateway that loses the answer of one kind of
/// write: the tenant takes the request, and the client gets HTTP 503.
struct LostAnswer {
    sim: Sim,
    of: Method,
    lost: Rc<Cell<usize>>,
}

impl Transport for LostAnswer {
    fn send(&self, req: &Request) -> std::result::Result<Response, HttpError> {
        let mut answer = self.sim.send(req)?;
        if req.method == self.of && req.url.contains(RADIUS) {
            self.lost.set(self.lost.get() + 1);
            answer.status = 503;
            answer.body = b"upstream timed out".to_vec();
        }
        Ok(answer)
    }
}

/// `import --apply --yes` whose writes of the method `of` are answered
/// with 503 although the tenant took them.
fn apply_and_lose(target: &Sim, kept: &Path, of: Method) -> (Result<()>, String) {
    let lost = Rc::new(Cell::new(0));
    let counted = lost.clone();
    let mut connect = |_: &str| {
        let transport = LostAnswer {
            sim: target.clone(),
            of,
            lost: counted.clone(),
        };
        let auth =
            crate::auth::test_support::authenticator(&crate::auth::test_support::FakeClock::new());
        Ok((ScmClient::new(Box::new(transport), auth), TSG.to_string()))
    };
    let done = apply_through(kept, &mut connect);
    assert_eq!(lost.get(), 1, "a write is sent once");
    done
}

type Connect<'c> = dyn FnMut(&str) -> Result<(ScmClient, String)> + 'c;

fn apply_through(kept: &Path, connect: &mut Connect) -> (Result<()>, String) {
    let (mut out, mut notices) = (Vec::new(), Vec::new());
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
    let result = import::run_for(
        "x",
        kept.to_str().unwrap(),
        &limits,
        Mode::Apply(Consent::Yes),
        connect,
        &mut out,
        &mut notices,
    );
    (result, String::from_utf8(out).unwrap())
}

/// The value of the file was sent and recorded (`first`). The user changes
/// it (`second`), and the update ends with an unknown outcome (HTTP 503,
/// which the tenant applied all the same). `second` was wrong, so the user
/// puts `first` back. The record still says `first`, so the import takes
/// the secret for settled: it says that the tenant's value is the recorded
/// one and plans nothing, while the tenant holds `second`. An operation
/// whose outcome is unknown must leave no digest that a later value can
/// match (forget the entry, or mark it as unknown and send).
#[test]
fn rev6b_a_value_put_back_after_an_unknown_outcome_is_not_called_settled() {
    let (_base, kept, target) = setup("rev6b-unknown");
    give(&kept, "first-secret-1");
    assert!(import_into(&target, &kept, true).result.is_ok());
    mask(&target);
    give(&kept, "second-secret-2");
    let (result, out) = apply_and_lose(&target, &kept, Method::Put);
    assert!(result.is_err(), "{out}");
    assert!(out.contains("UNKNOWN"), "setup: {out}");
    assert_eq!(mask(&target), "second-secret-2", "setup: it was applied");
    give(&kept, "first-secret-1");
    let run = import_into(&target, &kept, false);
    assert!(run.result.is_ok(), "{:?}", run.result);
    assert!(
        run.out.contains("update Mid/radius-server-profiles/r") || !run.out.contains(RECORDED),
        "the tenant holds the second value, and the plan calls the first one settled:\n{}",
        run.out
    );
}

/// Control: after the same unknown outcome the value that was sent is
/// sent again, because the record holds the one before it.
#[test]
fn rev6b_ok_a_value_with_an_unknown_outcome_is_sent_again() {
    let (_base, kept, target) = setup("rev6b-again");
    give(&kept, "first-secret-1");
    assert!(import_into(&target, &kept, true).result.is_ok());
    mask(&target);
    give(&kept, "second-secret-2");
    let (result, _) = apply_and_lose(&target, &kept, Method::Put);
    assert!(result.is_err());
    mask(&target);
    let run = import_into(&target, &kept, true);
    assert!(run.result.is_ok(), "{:?}\n{}", run.result, run.out);
    assert_eq!(secret_in(&target), "second-secret-2");
    mask(&target);
    let run = import_into(&target, &kept, false);
    assert!(run.summary().starts_with("nothing to do"), "{}", run.out);
}

/// Control: a create with an unknown outcome is not recorded, and the next
/// run notes the value and says that it did not send it.
#[test]
fn rev6b_ok_a_create_with_an_unknown_outcome_is_noted_by_the_next_run() {
    let (_base, kept, target) = setup("rev6b-create");
    give(&kept, "first-secret-1");
    let (result, _) = apply_and_lose(&target, &kept, Method::Post);
    assert!(result.is_err());
    assert!(!kept.join(snapshot::SENT_SECRETS_FILE).exists());
    mask(&target);
    let run = import_into(&target, &kept, false);
    assert!(
        run.out.contains("nothing was recorded for it"),
        "{}",
        run.out
    );
    assert!(!run.out.contains("update Mid"), "{}", run.out);
}

/// Control: a secret that was changed in the product is left alone while
/// the file keeps the recorded value, over several runs.
#[test]
fn rev6b_ok_a_secret_rotated_in_the_product_is_never_overwritten() {
    let (_base, kept, target) = setup("rev6b-rotated");
    give(&kept, "first-secret-1");
    assert!(import_into(&target, &kept, true).result.is_ok());
    mask(&target);
    let before = target.written().len();
    for _ in 0..2 {
        let run = import_into(&target, &kept, true);
        assert!(run.result.is_ok(), "{:?}", run.result);
    }
    // Also with the record gone, which notes the value and sends nothing.
    std::fs::remove_file(kept.join(snapshot::SENT_SECRETS_FILE)).unwrap();
    for _ in 0..2 {
        let run = import_into(&target, &kept, true);
        assert!(run.result.is_ok(), "{:?}", run.result);
    }
    assert_eq!(target.written().len(), before);
    assert_eq!(secret_in(&target), "********");
}

/// The transport refuses every write of the profile, so none reaches the
/// tenant.
struct Refused(Sim);

impl Transport for Refused {
    fn send(&self, req: &Request) -> std::result::Result<Response, HttpError> {
        if req.method == Method::Put && req.url.contains(RADIUS) {
            return Ok(Response {
                status: 400,
                headers: Vec::new(),
                body: b"{}".to_vec(),
            });
        }
        self.0.send(req)
    }
}

/// A write the tenant refused leaves the record as it was: the value from
/// before is still the tenant's, and the new one is still to be sent.
#[test]
fn a_refused_update_leaves_the_record_as_it_was() {
    let (_base, kept, target) = setup("rev6b-refused");
    give(&kept, "first-secret-1");
    assert!(import_into(&target, &kept, true).result.is_ok());
    mask(&target);
    let record = kept.join(snapshot::SENT_SECRETS_FILE);
    let before = std::fs::read_to_string(&record).unwrap();
    give(&kept, "second-secret-2");
    let mut connect = |_: &str| {
        let auth =
            crate::auth::test_support::authenticator(&crate::auth::test_support::FakeClock::new());
        let refused = Refused(target.clone());
        Ok((ScmClient::new(Box::new(refused), auth), TSG.to_string()))
    };
    let result = apply_through(&kept, &mut connect).0;
    assert!(result.is_err());
    assert_eq!(std::fs::read_to_string(&record).unwrap(), before);
    let run = import_into(&target, &kept, false);
    assert!(run.out.contains("update Mid/radius-server-profiles/r"));
    give(&kept, "first-secret-1");
    let run = import_into(&target, &kept, false);
    assert!(run.out.contains(RECORDED), "{}", run.out);
}
