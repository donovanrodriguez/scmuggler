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
            unread: Default::default(),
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
        true,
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

/// A side in memory that holds one API: the manifest lists `listed`, and
/// `files` are the collections it has a file for.
fn side_of(
    shown: &str,
    api: &scope::TenantApi,
    listed: &[&str],
    files: Vec<(&'static str, Vec<Value>)>,
) -> Snapshot {
    let mut whole = side(shown, "tsg-lab", Vec::new(), Vec::new());
    let mut manifest = whole.manifest().clone();
    manifest.tenant = Some(vec![TenantEntry {
        api: api.name.to_string(),
        collections: listed.iter().map(|c| c.to_string()).collect(),
        unavailable: Vec::new(),
    }]);
    let dir = snapshot::tenant_dir(api.name);
    whole = Snapshot::pulled(
        shown,
        Pulled {
            device_scoped: Vec::new(),
            manifest,
            files: files
                .into_iter()
                .map(|(c, items)| (dir.clone(), c, items))
                .collect(),
            ids: IdMap::default(),
            tree: Tree::default(),
            warnings: Vec::new(),
            tenant_warnings: Vec::new(),
            refused_parents: Vec::new(),
            unread: Default::default(),
            unserved: Default::default(),
            left_out: Default::default(),
        },
    );
    whole
}

fn listed(name: &str, id: &str) -> scope::Listed {
    scope::Listed {
        name: name.to_string(),
        id: id.to_string(),
        revision: Some(1),
        names: Vec::new(),
    }
}

/// A step that skips ends the planning of its change and nothing else; a
/// step that fails ends the plan with its own error.
#[test]
fn revten2_a_skip_ends_one_change_and_a_failure_ends_the_plan() {
    use super::write::{settled, Stop};
    assert!(settled(Ok(())).is_ok());
    assert!(settled(Err(Stop::Skip)).is_ok());
    let failed = settled(Err(Stop::Fail(crate::error::Error::msg("no file for it"))));
    assert_eq!(failed.unwrap_err().to_string(), "no file for it");
    // A `?` on a plain error inside a step is a failure, never a skip.
    let step = || -> super::write::Step {
        Err(crate::error::Error::msg("lost"))?;
        Ok(())
    };
    assert_eq!(settled(step()).unwrap_err().to_string(), "lost");
}

/// A delete that something the plan leaves in place still names is a
/// problem, and the steps end there: no delete operation is planned next
/// to the problem.
#[test]
fn revten2_a_delete_that_is_a_problem_plans_no_operation() {
    let live = side(
        "tenant:lab",
        "tsg-lab",
        vec![topic("t1", "d")],
        vec![profile("p", "t1")],
    );
    let snap = side("snap", "tsg-lab", Vec::new(), vec![profile("p", "t1")]);
    let mut ids = IdMap::default();
    ids.record_tenant("airs", "topics", listed("t1", T1));
    ids.record_tenant("airs", "profiles", listed("p", P1));
    let report = diff::compare(&live, &snap, &[]).unwrap();
    let (mut notes, mut problems) = (Vec::new(), Vec::new());
    let tree = Tree::default();
    let plan = plan_tenant(
        &report,
        (&live, &tree),
        &snap,
        &ids,
        true,
        &mut notes,
        &mut problems,
    )
    .unwrap();
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].starts_with("cannot delete tenant airs/topics/t1: still named by"),
        "{problems:?}"
    );
    assert_eq!(plan.deletes, Vec::<Op>::new());
    assert_eq!(plan.writes, Vec::<Op>::new());
}

/// A listing the manifest promises and the side cannot give ends the
/// plan with that error. It is never taken for a collection the side
/// holds no data for, and a failed read is not kept.
#[test]
fn revten2_a_listing_that_cannot_be_read_ends_the_plan_and_is_not_kept() {
    let good = side(
        "tenant:lab",
        "tsg-lab",
        vec![topic("t1", "old")],
        vec![profile("p", "t1")],
    );
    let snap = side(
        "snap",
        "tsg-lab",
        vec![topic("t1", "new")],
        vec![profile("p", "t1")],
    );
    let report = diff::compare(&good, &snap, &[]).unwrap();
    let broken = side_of(
        "tenant:lab",
        &scope::AIRS,
        &["topics", "profiles"],
        vec![("topics", vec![topic("t1", "old")])],
    );
    let mut ids = IdMap::default();
    ids.record_tenant("airs", "topics", listed("t1", T1));
    let (mut notes, mut problems) = (Vec::new(), Vec::new());
    let tree = Tree::default();
    let failed = plan_tenant(
        &report,
        (&broken, &tree),
        &snap,
        &ids,
        true,
        &mut notes,
        &mut problems,
    );
    let error = match failed {
        Ok(plan) => panic!("planned without the profiles: {:?}", plan.writes),
        Err(error) => format!("{error:#}"),
    };
    assert!(
        error.contains("airs/profiles") && error.contains("no file for it"),
        "{error}"
    );

    let listings = super::cx::Listings::new(&broken, &snap);
    let profiles = scope::AIRS.collection("profiles").unwrap();
    counted::take();
    assert!(listings.live(&scope::AIRS, profiles).is_err());
    assert!(listings.live(&scope::AIRS, profiles).is_err());
    assert!(listings.snap(&scope::AIRS, profiles).is_ok());
    assert!(listings.snap(&scope::AIRS, profiles).is_ok());
    let reads = counted::take();
    assert_eq!(reads.get(&(Live, "airs", "profiles")), Some(&2));
    assert_eq!(reads.get(&(Snap, "airs", "profiles")), Some(&1));
}

/// What is left alone with a parent that stays is counted for one
/// collection at a time: the note of each collection names its own parents
/// with its own count, and none of the collection planned before it.
#[test]
fn revten2_what_stays_with_a_parent_is_counted_per_collection() {
    use crate::sdwan::SDWAN;
    let set = |name: &str| json!({"name": name, "defaultrule_policyset": true});
    let rule = |name: &str, set: &str| json!({"name": name, "policyset": set});
    let collections = [
        "networkpolicysets",
        "prioritypolicysets",
        "networkpolicyrules",
        "prioritypolicyrules",
    ];
    let live = side_of(
        "tenant:lab",
        &SDWAN,
        &collections,
        vec![
            ("networkpolicysets", vec![set("N")]),
            ("prioritypolicysets", vec![set("P")]),
            (
                "networkpolicyrules",
                vec![rule("a", "N"), rule("b", "N"), rule("c", "N")],
            ),
            ("prioritypolicyrules", vec![rule("x", "P")]),
        ],
    );
    let snap = side_of(
        "snap",
        &SDWAN,
        &collections,
        collections.iter().map(|c| (*c, Vec::new())).collect(),
    );
    let report = diff::compare(&live, &snap, &[]).unwrap();
    let ids = IdMap::default();
    let (mut notes, mut problems) = (Vec::new(), Vec::new());
    let tree = Tree::default();
    let plan = plan_tenant(
        &report,
        (&live, &tree),
        &snap,
        &ids,
        true,
        &mut notes,
        &mut problems,
    )
    .unwrap();
    assert_eq!(problems, Vec::<String>::new());
    assert_eq!(plan.deletes, Vec::<Op>::new());
    let left: Vec<&String> = notes
        .iter()
        .filter(|n| n.contains("what belongs to it is left alone"))
        .collect();
    assert_eq!(left.len(), 2, "{notes:#?}");
    assert!(
        left[0].starts_with("tenant sdwan/prioritypolicyrules: 1 object(s) of ")
            && left[0].contains("prioritypolicysets/P"),
        "{left:#?}"
    );
    assert!(
        left[1].starts_with("tenant sdwan/networkpolicyrules: 3 object(s) of ")
            && left[1].contains("networkpolicysets/N"),
        "{left:#?}"
    );
}

/// `CollectionWrites::hold` records a new folder or snippet only for a
/// write that is no view. No view in the registry is the folders or the
/// snippets collection, so that branch decides nothing today; this pins
/// the fact the equivalence rests on.
#[test]
fn revten2_no_view_is_the_folders_or_the_snippets_collection() {
    for api in scope::TENANT_APIS.iter() {
        for c in api.collections.iter().filter(|c| c.links.view_of.is_some()) {
            let snippets = api.name == scope::SETUP.name && c.name == scope::SETUP_SNIPPETS;
            assert!(
                !c.identity.is_folders && !snippets,
                "{}/{}",
                api.name,
                c.name
            );
        }
    }
}

/// A side in memory that holds the APN profiles of Prisma SD-WAN alone.
fn apn_side(shown: &str, tsg: &str, profiles: Vec<Value>) -> Snapshot {
    let airs = side(shown, tsg, Vec::new(), Vec::new());
    let mut manifest = airs.manifest().clone();
    manifest.tenant = Some(vec![TenantEntry {
        api: "sdwan".to_string(),
        collections: vec!["apnprofiles".to_string()],
        unavailable: Vec::new(),
    }]);
    Snapshot::pulled(
        shown,
        Pulled {
            device_scoped: Vec::new(),
            manifest,
            files: vec![(snapshot::tenant_dir("sdwan"), "apnprofiles", profiles)],
            ids: IdMap::default(),
            tree: Tree::default(),
            warnings: Vec::new(),
            tenant_warnings: Vec::new(),
            refused_parents: Vec::new(),
            unread: Default::default(),
            unserved: Default::default(),
            left_out: Default::default(),
        },
    )
}

/// An update only for a secret of the file is planned for an object the
/// comparison compared and found alike, and for no other: not when the
/// comparison did not look at the tenant level, not for a collection or
/// an object it reports as left out, and nothing is noted for the record
/// of such an object either.
#[test]
fn a_secret_of_the_file_goes_only_to_an_object_that_was_compared() {
    const PLACE: &str = "tenant sdwan/apnprofiles/apn/password";
    let apn = || json!({"name": "apn", "apn": "internet", "password": "listed-masked"});
    let live = apn_side("tenant:lab", "tsg-lab", vec![apn()]);
    let mut ids = IdMap::default();
    ids.record_tenant(
        "sdwan",
        "apnprofiles",
        scope::Listed {
            name: "apn".to_string(),
            id: "123456789012345".to_string(),
            revision: None,
            names: Vec::new(),
        },
    );
    let tree = Tree::default();
    let planned = |recorded: Option<&str>, compared: bool, left_out: Option<diff::Item>| {
        let mut sent = diff::SentBefore {
            key: [7; 32],
            tsg_id: "tsg-lab".to_string(),
            digests: Default::default(),
        };
        if let Some(value) = recorded {
            let digest = sent.digest(PLACE, value);
            sent.digests.insert(PLACE.to_string(), digest);
        }
        let missing = std::sync::Arc::new(diff::MissingSecrets {
            values: [(PLACE.to_string(), "given by the user".to_string())].into(),
            records: true,
            sent: Some(sent),
            ..Default::default()
        });
        let snap = apn_side("snap", "tsg-lab", vec![apn()]).with_missing_secrets(missing.clone());
        let mut report = diff::compare(&live, &snap, &[]).unwrap();
        assert!(report.items.is_empty(), "the two are alike");
        report.items.extend(left_out);
        let (mut notes, mut problems) = (Vec::new(), Vec::new());
        let plan = plan_tenant(
            &report,
            (&live, &tree),
            &snap,
            &ids,
            compared,
            &mut notes,
            &mut problems,
        )
        .unwrap();
        assert_eq!(problems, Vec::<String>::new());
        let noted = missing.baseline.lock().unwrap().len();
        (plan.writes.len(), noted, notes)
    };
    // The control: a value that differs from the recorded one is sent.
    let (writes, noted, notes) = planned(Some("an older value"), true, None);
    assert_eq!((writes, noted), (1, 0), "{notes:?}");
    // Nothing recorded: noted, not sent. The recorded value: neither.
    let (writes, noted, notes) = planned(None, true, None);
    assert_eq!((writes, noted), (0, 1), "{notes:?}");
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].contains("this run noted"), "{notes:?}");
    let (writes, noted, notes) = planned(Some("given by the user"), true, None);
    assert_eq!((writes, noted, notes.len()), (0, 0, 0), "{notes:?}");
    // The comparison did not look at the tenant level.
    for recorded in [Some("an older value"), None] {
        let (writes, noted, notes) = planned(recorded, false, None);
        assert_eq!((writes, noted, notes.len()), (0, 0, 0), "{notes:?}");
    }
    // The comparison left the API, the collection, or the object out.
    let whole = |collection| diff::Item::TenantNotCompared {
        api: "sdwan".to_string(),
        collection,
        why: diff::Why::TenantOlderForm(diff::Which::B),
    };
    let one_sided = |subject: &str| diff::Item::ShippedOnOneSide {
        subject: subject.to_string(),
        why: diff::OneSided::Locked {
            holder: diff::Which::B,
        },
    };
    for left_out in [
        whole(None),
        whole(Some("apnprofiles")),
        one_sided("tenant sdwan/apnprofiles"),
        one_sided("tenant sdwan/apnprofiles/apn"),
    ] {
        for recorded in [Some("an older value"), None] {
            let shown = format!("{left_out:?}");
            let (writes, noted, notes) = planned(recorded, true, Some(left_out.clone()));
            assert_eq!((writes, noted), (0, 0), "{shown}: {notes:?}");
        }
    }
    // A line about another collection or object keeps nothing back.
    for other in [
        whole(Some("ipsecprofiles")),
        one_sided("tenant sdwan/apnprofiles/other"),
    ] {
        let (writes, _, notes) = planned(Some("an older value"), true, Some(other));
        assert_eq!(writes, 1, "{notes:?}");
    }
}

/// An update the comparison asks for whose request would differ from the
/// tenant's object only in a secret the tenant keeps to itself follows
/// the same rule: it is sent for a value of the file that differs from
/// the recorded one, and for no other.
#[test]
fn an_update_that_would_only_replace_a_secret_needs_a_changed_value() {
    const PLACE: &str = "tenant sdwan/apnprofiles/apn/password";
    let apn = |description: &str| {
        json!({"name": "apn", "apn": "internet", "description": description,
               "password": "listed-masked"})
    };
    let live = apn_side("tenant:lab", "tsg-lab", vec![apn("theirs")]);
    let mut ids = IdMap::default();
    ids.record_tenant(
        "sdwan",
        "apnprofiles",
        scope::Listed {
            name: "apn".to_string(),
            id: "123456789012345".to_string(),
            revision: None,
            names: Vec::new(),
        },
    );
    let tree = Tree::default();
    let planned = |recorded: Option<&str>, alike: bool| {
        let mut sent = diff::SentBefore {
            key: [7; 32],
            tsg_id: "tsg-lab".to_string(),
            digests: Default::default(),
        };
        if let Some(value) = recorded {
            let digest = sent.digest(PLACE, value);
            sent.digests.insert(PLACE.to_string(), digest);
        }
        let missing = std::sync::Arc::new(diff::MissingSecrets {
            values: [(PLACE.to_string(), "given by the user".to_string())].into(),
            records: true,
            sent: Some(sent),
            ..Default::default()
        });
        let snap =
            apn_side("snap", "tsg-lab", vec![apn("ours")]).with_missing_secrets(missing.clone());
        let mut report = diff::compare(&live, &snap, &[]).unwrap();
        // A difference that no request carries: the item stays, and what
        // the tenant holds equals what the snapshot holds.
        if alike {
            let Some(diff::Item::Modified { before, after, .. }) = report.items.first_mut() else {
                panic!("{:?}", report.items);
            };
            *before = after.clone();
        }
        let (mut notes, mut problems) = (Vec::new(), Vec::new());
        let plan = plan_tenant(
            &report,
            (&live, &tree),
            &snap,
            &ids,
            true,
            &mut notes,
            &mut problems,
        )
        .unwrap();
        assert_eq!(problems, Vec::<String>::new());
        let noted = missing.baseline.lock().unwrap().len();
        (plan.writes.len(), noted, notes)
    };
    // Something a request carries differs: the update goes out with the
    // secret of the file, whatever the record says.
    for recorded in [None, Some("given by the user"), Some("an older value")] {
        let (writes, noted, notes) = planned(recorded, false);
        assert_eq!((writes, noted), (1, 0), "{recorded:?}: {notes:?}");
    }
    // Only the secret would differ.
    let (writes, noted, notes) = planned(Some("an older value"), true);
    assert_eq!((writes, noted), (1, 0), "{notes:?}");
    let (writes, noted, notes) = planned(None, true);
    assert_eq!((writes, noted), (0, 1), "{notes:?}");
    assert!(
        notes.iter().any(|n| n.contains("this run noted")),
        "{notes:?}"
    );
    let (writes, noted, notes) = planned(Some("given by the user"), true);
    assert_eq!((writes, noted), (0, 0), "{notes:?}");
    assert!(
        notes.iter().any(|n| n.contains("change that value")),
        "{notes:?}"
    );
}
