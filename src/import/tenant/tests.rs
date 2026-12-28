//! Tests of the tenant-level planner that look at how it works, where the
//! tests of `src/import/tests.rs` look at what it plans.

use super::cx::counted;
use super::cx::Side::{Live, Snap};
use super::plan_tenant;
use crate::diff::{self, Snapshot};
use crate::export::Pulled;
use crate::folders::Tree;
use crate::import::{at_of, Op};
use crate::json::{json, Value};
use crate::scope;
use crate::snapshot::{self, IdMap, Manifest, TenantEntry};

const T1: &str = "aaaaaaaa-0000-4000-8000-000000000001";
const T2: &str = "aaaaaaaa-0000-4000-8000-000000000002";
const T4: &str = "aaaaaaaa-0000-4000-8000-000000000004";
const P1: &str = "bbbbbbbb-0000-4000-8000-000000000001";

fn topic(name: &str, description: &str) -> Value {
    json!({"topic_name": name, "active": true, "description": description, "examples": ["e"]})
}

fn profile(name: &str, topic: &str) -> Value {
    json!({"profile_name": name, "active": true, "policy": {"ai-security-profiles": [{
        "model-type": "default",
        "model-configuration": {"model-protection": [{
            "name": "topic-guardrails", "action": "block",
            "topic-list": [{"action": "block", "topic": [{"topic_name": topic}]}]
        }]}
    }]}})
}

/// A side in memory that holds the AI Security API alone.
fn side(shown: &str, tsg: &str, topics: Vec<Value>, profiles: Vec<Value>) -> Snapshot {
    let manifest = Manifest {
        tsg_id: tsg.to_string(),
        exported_at: "2026-12-04T00:00:00Z".to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        folders: Vec::new(),
        skipped_folders: Vec::new(),
        filter: Vec::new(),
        ordered_collections: Vec::new(),
        collections: Vec::new(),
        before_discovery: false,
        snippets: None,
        tenant: Some(vec![TenantEntry {
            api: scope::AIRS.name.to_string(),
            collections: vec!["topics".to_string(), "profiles".to_string()],
            unavailable: Vec::new(),
        }]),
        converted_from: None,
        snippet_filter: Vec::new(),
        without_predefined: None,
        secrets_kept: false,
        tenant_secrets: false,
        files: None,
    };
    let dir = snapshot::tenant_dir(scope::AIRS.name);
    Snapshot::pulled(
        shown,
        Pulled {
            device_scoped: Vec::new(),
            manifest,
            files: vec![(dir.clone(), "topics", topics), (dir, "profiles", profiles)],
            ids: IdMap::default(),
            tree: Tree::default(),
            warnings: Vec::new(),
            tenant_warnings: Vec::new(),
            refused_parents: Vec::new(),
            unserved: Default::default(),
            left_out: Default::default(),
        },
    )
}

/// A plan with a create, an update, and two deletes asks for the tenant's
/// listing of a collection several times: for what the tenant holds, for
/// what is locked, and once for each delete of an object the collection
/// can name. Each listing is read from its side once.
#[test]
fn tenant_listings_are_read_once_per_collection_and_pass() {
    let live = side(
        "tenant:lab",
        "tsg-lab",
        vec![topic("t1", "old"), topic("t2", "d"), topic("t4", "d")],
        vec![profile("p", "t1")],
    );
    let snap = side(
        "snap",
        "tsg-lab",
        vec![topic("t1", "new"), topic("t3", "d")],
        vec![profile("p", "t1")],
    );
    let mut ids = IdMap::default();
    let listed = |name: &str, id: &str| scope::Listed {
        name: name.to_string(),
        id: id.to_string(),
        revision: Some(1),
        names: Vec::new(),
    };
    ids.record_tenant("airs", "topics", listed("t1", T1));
    ids.record_tenant("airs", "topics", listed("t2", T2));
    ids.record_tenant("airs", "topics", listed("t4", T4));
    ids.record_tenant("airs", "profiles", listed("p", P1));
    let report = diff::compare(&live, &snap, &[]).unwrap();
    counted::take();

    let (mut notes, mut problems) = (Vec::new(), Vec::new());
    let tree = Tree::default();
    let plan = plan_tenant(
        &report,
        (&live, &tree),
        &snap,
        &ids,
        &mut notes,
        &mut problems,
    )
    .unwrap();

    assert_eq!(problems, Vec::<String>::new());
    let line = |op: &Op| {
        let verb = match op {
            Op::Create { .. } => "create",
            Op::Update { .. } => "update",
            Op::Delete { .. } => "delete",
            _ => "other",
        };
        format!("{verb} {}/{}", at_of(op).collection, at_of(op).name)
    };
    let writes: Vec<String> = plan.writes.iter().map(line).collect();
    assert_eq!(writes, ["update topics/t1", "create topics/t3"]);
    let deletes: Vec<String> = plan.deletes.iter().map(line).collect();
    assert_eq!(deletes, ["delete topics/t2", "delete topics/t4"]);

    let reads = counted::take();
    let of_airs: Vec<_> = reads
        .iter()
        .filter(|((_, api, _), _)| *api == "airs")
        .collect();
    assert_eq!(
        of_airs,
        [
            (&(Live, "airs", "profiles"), &1),
            (&(Live, "airs", "topics"), &1),
            (&(Snap, "airs", "profiles"), &1),
            (&(Snap, "airs", "topics"), &1),
        ]
    );
    let again: Vec<_> = reads.iter().filter(|(_, count)| **count != 1).collect();
    assert_eq!(again, []);
}

/// The count above holds only while every read goes through the one place
/// that counts.
#[test]
fn the_tenant_planner_reads_listings_in_one_place() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/import/tenant");
    let needle = [".tenant_", "listing("].concat();
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let text = std::fs::read_to_string(&path).unwrap();
        for _ in text.matches(&needle) {
            found.push(name.clone());
        }
    }
    assert_eq!(found, ["cx.rs"]);
}
