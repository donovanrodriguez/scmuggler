//! Second review (2c) of the saved plans of items 44 and 48.
//! A test without `ok` in its name fails as long as its finding stands.

use super::*;

/// Finding 4. `--apply-plan` moves the plan file to `<FILE>.sent` before
/// the first request, "so it is sent once" (the note of the command and
/// `docs/commands.md`). The moved file is still a plan file in every
/// respect: one name, mode 600, a signature that fits, and less than a day
/// old. `--apply-plan <FILE>.sent` sends the same operations a second time
/// (and moves the file to `<FILE>.sent.sent`, which can be sent again).
/// Nothing in the file or next to it says that the plan was sent, so the
/// name is the only mark, and `read` does not look at it.
#[test]
fn rev2c_a_plan_file_that_was_moved_aside_as_sent_is_not_sent_again() {
    let base = Scratch::new("rev2c-sent-replay");
    let (path, _, _) = saved(&base);
    let (applier, t) = writer();
    t.respond(201, &stored(50, "stage"));
    t.respond(200, "{}");
    t.respond(200, "");
    let (result, _, _, _) = apply_saved(&path, "tsg-lab", Consent::Yes, applier);
    result.unwrap();
    let sent = path.with_file_name("plan.json.sent");
    assert!(sent.exists() && !path.exists());

    let (applier, t) = writer();
    t.respond(201, &stored(51, "stage"));
    t.respond(200, "{}");
    t.respond(200, "");
    let (result, _, _, _) = apply_saved(&sent, "tsg-lab", Consent::Yes, applier);
    // Not `writes_sent`, which expects the token request to be there.
    let writes = t
        .all_requests()
        .iter()
        .filter(|r| r.method != Method::Get && !r.url.contains("/oauth2/"))
        .count();
    assert!(
        result.is_err() && writes == 0,
        "the file that was moved aside as sent was accepted again: {writes} write request(s) \
         went out, and {} is there now",
        match base.join("plan.json.sent.sent").exists() {
            true => "plan.json.sent.sent",
            false => "no further copy",
        }
    );
}

/// Control: the same command a second time finds no plan file and sends
/// nothing.
#[test]
fn rev2c_ok_the_same_command_again_finds_no_plan_file() {
    let base = Scratch::new("rev2c-ok-sent-replay");
    let (path, _, _) = saved(&base);
    let (applier, t) = writer();
    t.respond(201, &stored(50, "stage"));
    t.respond(200, "{}");
    t.respond(200, "");
    let (result, _, _, _) = apply_saved(&path, "tsg-lab", Consent::Yes, applier);
    result.unwrap();
    let (applier, t) = writer();
    let (result, _, _, _) = apply_saved(&path, "tsg-lab", Consent::Yes, applier);
    assert!(result.is_err());
    assert!(t.requests().is_empty(), "{:?}", t.requests());
}

/// From the unconfirmed list of the review, pinned as it is: `--plan-out`
/// removes a file at its path that has the form of a plan file, signed or
/// not. `prepare` runs before the tenant is connected and so has no key,
/// and a plan of another tenant or another version, whose signature this
/// run could not check either, must be replaceable. A file of any other
/// form stops the command and stays.
#[test]
fn rev2c_ok_plan_out_replaces_a_file_of_the_form_of_a_plan_and_no_other() {
    let base = Scratch::new("rev2c-ok-prepare");
    std::fs::create_dir_all(base.join("")).unwrap();
    let unsigned = base.join("unsigned.json");
    std::fs::write(&unsigned, r#"{"scmuggler_plan": 1, "plan": {}}"#).unwrap();
    planfile::prepare(&unsigned).unwrap();
    assert!(!unsigned.exists());
    let other = base.join("notes.json");
    std::fs::write(&other, r#"{"plan": {}}"#).unwrap();
    assert!(planfile::prepare(&other).is_err());
    assert!(other.exists());
}
