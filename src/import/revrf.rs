//! Review of the refactor of 2026-12-29 (`21d63cc..f3075b6`): what the
//! phases of an import hand to each other, through the whole command
//! against the model tenant.

use super::{run_for, Limits, Mode};
use crate::client::ScmClient;
use crate::error::Result;
use crate::export;
use crate::json::json;
use crate::scratch::Scratch;
use crate::sim::{Home, Sim};

const TSG: &str = "1234567890";

fn limits() -> Limits<'static> {
    Limits {
        map_folders: &[],
        collections: &[],
        snippets: &[],
        with_predefined: false,
        override_inherited: false,
        use_inherited: false,
        brief: false,
        folders: &[],
        exact_folders: false,
    }
}

fn dry_run(target: &Sim, from: &std::path::Path) -> (Result<()>, String) {
    let (mut out, mut notices) = (Vec::new(), Vec::new());
    let mut connect =
        |_: &str| -> Result<(ScmClient, String)> { Ok((target.client(), TSG.to_string())) };
    let result = run_for(
        "x",
        from.to_str().unwrap(),
        &limits(),
        Mode::DryRun,
        &mut connect,
        &mut out,
        &mut notices,
    );
    (result, String::from_utf8(out).unwrap())
}

/// The tenant side of an import that was read for named folders says so
/// (`asked_for_folders`): a folder of a snapshot of one folder and one
/// snippet that the tenant lacks is a folder only the snapshot has, and
/// the tenant side is not taken for an export of snippets alone.
#[test]
fn revrf_a_folder_the_tenant_lacks_is_noted_as_only_in_the_snapshot() {
    let source = Sim::new(&[("All", ""), ("Mid", "All"), ("Side", "All")]);
    source.add_snippet("branch");
    let address = |name: &str| json!({"name": name, "fqdn": "host.example"});
    source.seed("addresses", Home::folder("Side"), &address("in-side"));
    source.seed("addresses", Home::snippet("branch"), &address("in-branch"));
    let out = Scratch::new("revrf-import-asked-folders");
    let mut client = source.client();
    export::export_with(
        &mut client,
        TSG,
        &out,
        &["Side".to_string()],
        &[],
        &["branch"],
    )
    .expect("the export works");
    let target = Sim::new(&[("All", ""), ("Mid", "All")]);
    target.add_snippet("branch");
    let (result, plan) = dry_run(&target, &out);
    result.unwrap_or_else(|e| panic!("{e:?}\n{plan}"));
    assert!(
        plan.contains("folder Side: in ") && plan.contains("and not in the tenant"),
        "{plan}"
    );
    assert!(!plan.contains("limited with --snippet"), "{plan}");
}
