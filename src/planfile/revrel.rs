//! Review of the fixes of the second review (`ff82a0a`): a plan file
//! whose name ends in `.sent`.

use super::*;
use crate::scratch::Scratch;

/// Finding 6. `read` refuses every name that ends in `.sent`, and
/// `prepare` and `write` take such a name: `--plan-out plan.sent` writes
/// a plan that `--apply-plan` then refuses as sent already. The path is
/// refused where the plan is made.
#[test]
fn revrel_a_plan_is_not_written_under_a_name_that_is_never_read() {
    let dir = Scratch::new("revrel-plan-sent");
    std::fs::create_dir_all(&*dir).unwrap();
    let path = dir.join("tonight.sent");
    // The control: the directory takes a plan file under another name.
    let control = prepare(&dir.join("tonight.plan"));
    assert!(control.is_ok(), "{control:?}");
    let made = prepare(&path);
    let read_back = read(&path).map(|_| ()).map_err(|e| format!("{e:#}"));
    assert!(
        made.is_err(),
        "--plan-out takes a name that --apply-plan refuses with: {read_back:?}"
    );
}

/// Controls and mutation killers: the name is told in any letter case,
/// and only by its end.
#[test]
fn revrel_ok_a_sent_name_is_told_in_any_case_and_only_at_its_end() {
    for name in ["plan.sent", "plan.SENT", "plan.json.Sent", ".sent"] {
        assert!(was_sent(Path::new(name)), "{name}");
        let err = read(Path::new(name)).unwrap_err();
        assert!(format!("{err:#}").contains("was sent already"), "{err:#}");
    }
    for name in [
        "plan",
        "plan.sent.json",
        "sent",
        "plan.sent2",
        "dir.sent/plan",
    ] {
        assert!(!was_sent(Path::new(name)), "{name}");
    }
}
