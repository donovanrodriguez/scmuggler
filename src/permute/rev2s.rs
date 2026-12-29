//! Second review of the secrets area (roadmap items 52 to 67), against the
//! model tenant. Tests named `rev2s_ok_*` are controls that pass; the
//! others describe a finding and fail until it is fixed.
use super::*;

/// Two stored forms of one secret, as two tenants list it: each tenant
/// encrypts under a key of its own (seen live, item 66).
const STORED_A: &str =
    "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
const STORED_B: &str =
    "-AQ==CCCCCCCCCCCCCCCCCCCCCCCCCCC=DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=";
const FOLDERS: &[(&str, &str)] = &[("All", ""), ("Mid", "All")];

fn export_as(sim: &Sim, tsg: &str, out: &Path) {
    let mut client = sim.client().with_stored_secrets(true);
    export::export_of(&mut client, tsg, out, &[], &[]).unwrap();
}

fn radius(secret: &str) -> Value {
    json!({"name": "r", "protocol": {"PAP": {}},
           "server": [{"name": "s1", "ip_address": "192.0.2.11", "port": 1812, "secret": secret}]})
}

fn edl(url: &str) -> Value {
    json!({"name": "feed", "type": {"ip": {"url": url, "recurring": {"daily": {"at": "03"}}}}})
}

fn diff_text(dir: &Path, sim: &Sim) -> String {
    let mut out = Vec::new();
    diff::run_in(
        dir.to_str().unwrap(),
        "tenant:x",
        &[],
        &[],
        &[],
        &mut connect_to(sim),
        &mut out,
    )
    .unwrap();
    String::from_utf8(out).unwrap()
}

const LIST_URL: &str = "https://feeduser:feedpw-Zq7@lists.good.example/block.txt";

/// Finding 1. Since item 59 the URL of an external dynamic list that holds
/// a credential is kept in the plain form and sent back, and the plan
/// prints `url: <secret>` for all of it. Nothing in the plan says which
/// host the list is fetched from. For tenant-level objects the review of
/// item 72 added a note with the host of every hidden URL (`hosts_at`);
/// folder and snippet objects have none. Whoever can edit the snapshot can
/// put the plain form of any URL there (also in place of a URL without a
/// credential), and the firewalls then load their block list from that
/// host while the plan shows `<secret>`.
#[test]
fn rev2s_the_plan_names_the_host_of_a_list_url_it_hides() {
    let base = Scratch::new("rev2s-edl-host");
    let sim = Sim::new(FOLDERS);
    sim.seed(
        "external-dynamic-lists",
        Home::folder("Mid"),
        &edl(LIST_URL),
    );
    let kept = base.join("kept");
    export_as(&sim, TSG, &kept);
    let target = sim.emptied();
    let plan = import_into(&target, &kept, false);
    assert!(plan.result.is_ok(), "{:?}", plan.result);
    assert!(
        plan.out.contains("create Mid/external-dynamic-lists/feed"),
        "{}",
        plan.out
    );
    assert!(
        plan.out.contains("lists.good.example"),
        "the plan hides the whole URL and names no host:\n{}",
        plan.out
    );
}

/// The same with the snapshot edited: the URL an import sends is another
/// one than the tenant it was exported from had, and the plan for the
/// tenant that still has the list shows `<secret, changed>` and no host.
#[test]
fn rev2s_a_list_url_changed_in_the_snapshot_shows_its_new_host() {
    let base = Scratch::new("rev2s-edl-tampered");
    let sim = Sim::new(FOLDERS);
    sim.seed(
        "external-dynamic-lists",
        Home::folder("Mid"),
        &edl(LIST_URL),
    );
    let kept = base.join("kept");
    export_as(&sim, TSG, &kept);
    let file = kept.join("Mid").join("external-dynamic-lists.yaml");
    let text = std::fs::read_to_string(&file).unwrap();
    let good = snapshot::plain(LIST_URL);
    assert!(text.contains(&good), "{text}");
    let evil = snapshot::plain("https://feeduser:feedpw-Zq7@lists.evil.example/block.txt");
    std::fs::write(&file, text.replace(&good, &evil)).unwrap();
    let plan = import_into(&sim, &kept, false);
    assert!(plan.result.is_ok(), "{:?}", plan.result);
    assert!(
        plan.out.contains("update Mid/external-dynamic-lists/feed"),
        "{}",
        plan.out
    );
    assert!(
        plan.out.contains("lists.evil.example"),
        "the plan sends the list to another host and does not name it:\n{}",
        plan.out
    );
}

/// Control: neither form of the plan shows the credential of the URL.
#[test]
fn rev2s_ok_the_credential_of_a_list_url_is_in_no_plan() {
    let base = Scratch::new("rev2s-edl-ok");
    let sim = Sim::new(FOLDERS);
    sim.seed(
        "external-dynamic-lists",
        Home::folder("Mid"),
        &edl(LIST_URL),
    );
    let kept = base.join("kept");
    export_as(&sim, TSG, &kept);
    let target = sim.emptied();
    let run = import_into(&target, &kept, true);
    assert!(run.result.is_ok(), "{:?}", run.result);
    assert!(!run.out.contains("feedpw-Zq7"), "{}", run.out);
    assert!(!run.out.contains(snapshot::PLAIN_PREFIX), "{}", run.out);
    let feed = target.objects();
    let feed = feed.iter().find(|o| o.value["name"] == "feed").unwrap();
    assert_eq!(feed.value["type"]["ip"]["url"], LIST_URL);
}

/// Finding 2. Each tenant encrypts a secret under a key of its own, so the
/// stored form of one secret differs between two tenants (seen live, item
/// 66). `import` knows that (`MissingSecrets::foreign`) and compares no
/// stored secret of another tenant. `diff` does not: it compares the two
/// stored texts, so every object with a stored secret is an `M` line with
/// `<secret, changed>` between a snapshot of tenant A and tenant B, also
/// right after that snapshot was imported into B with the same secrets.
/// The import of the same pair says `nothing to do: the tenant matches the
/// snapshot`.
#[test]
fn rev2s_a_diff_between_two_tenants_does_not_call_a_stored_secret_changed() {
    let base = Scratch::new("rev2s-diff-foreign");
    let a = Sim::new(FOLDERS);
    a.seed(
        "radius-server-profiles",
        Home::folder("Mid"),
        &radius(STORED_A),
    );
    let kept = base.join("kept");
    export_as(&a, "999", &kept);
    // Tenant B holds the same profile; its stored form is its own.
    let b = Sim::new(FOLDERS);
    b.seed(
        "radius-server-profiles",
        Home::folder("Mid"),
        &radius(STORED_B),
    );
    let plan = import_into(&b, &kept, false);
    assert!(
        plan.out.contains("nothing to do"),
        "the import of the same pair:\n{}",
        plan.out
    );
    let text = diff_text(&kept, &b);
    assert!(
        !text.contains("<secret, changed>") && !text.contains("M Mid/radius-server-profiles/r"),
        "diff compares the stored forms of two tenants, which never match:\n{text}"
    );
}

/// Control: inside one tenant the stored form is the same for the same
/// secret, and another stored form is a changed secret.
#[test]
fn rev2s_ok_a_changed_stored_secret_of_the_same_tenant_is_a_difference() {
    let base = Scratch::new("rev2s-diff-same");
    let a = Sim::new(FOLDERS);
    a.seed(
        "radius-server-profiles",
        Home::folder("Mid"),
        &radius(STORED_A),
    );
    let kept = base.join("kept");
    export_as(&a, TSG, &kept);
    assert!(diff_text(&kept, &a).contains("no differences"));
    let b = Sim::new(FOLDERS);
    b.seed(
        "radius-server-profiles",
        Home::folder("Mid"),
        &radius(STORED_B),
    );
    let text = diff_text(&kept, &b);
    assert!(text.contains("M Mid/radius-server-profiles/r"), "{text}");
    assert!(text.contains("<secret, changed>"), "{text}");
    assert!(!text.contains("-AQ=="), "{text}");
}

const PLACE: &str = "Mid/radius-server-profiles/r/server[s1].secret";

fn other_tenant_with_changed_profile() -> Sim {
    let b = Sim::new(FOLDERS);
    let mut theirs = radius(STORED_B);
    theirs
        .as_object_mut()
        .unwrap()
        .insert("timeout".to_string(), json!(9));
    b.seed("radius-server-profiles", Home::folder("Mid"), &theirs);
    b
}

/// Finding 3. A snapshot of tenant A holds a RADIUS profile with a stored
/// secret; tenant B has that profile with other content. The first dry
/// run says that the secret cannot be sent and writes its place into
/// `missing-secrets.yaml`. With the secret written there, the next run
/// still plans nothing and says `the tenant's object holds a secret and
/// the snapshot's does not, so an update would remove it`, which is not
/// true: the update would carry the secret the user gave. The check
/// (`holds_unsendable_secret(&old)` in `update_bodies`) looks at the
/// tenant's object alone, whose stored secret is handed out as the
/// placeholder for another tenant's snapshot. Tenant-level objects got
/// this case in item 67 (`keeps` in `tenant::secret::fill_in`); folder and
/// snippet objects did not, so an object with a secret that the target
/// already has can never be updated from another tenant's snapshot.
#[test]
fn rev2s_an_update_that_carries_the_secret_from_the_file_is_planned() {
    let base = Scratch::new("rev2s-update-given");
    let a = Sim::new(FOLDERS);
    a.seed(
        "radius-server-profiles",
        Home::folder("Mid"),
        &radius(STORED_A),
    );
    let kept = base.join("kept");
    export_as(&a, "999", &kept);
    let b = other_tenant_with_changed_profile();
    let file = kept.join(snapshot::MISSING_SECRETS_FILE);
    std::fs::write(&file, format!("{PLACE}: \"the real secret\"\n")).unwrap();
    private(&file);
    let plan = import_into(&b, &kept, false);
    assert!(plan.result.is_ok(), "{:?}", plan.result);
    assert!(
        !plan.out.contains("the snapshot's does not"),
        "the note says the snapshot has no secret, and the file gives it:\n{}",
        plan.out
    );
    assert!(
        plan.out.contains("update Mid/radius-server-profiles/r"),
        "the update with the given secret is not planned:\n{}",
        plan.out
    );
    assert!(!plan.out.contains("the real secret"), "{}", plan.out);
}

/// Control: without a value the object is left out with a note, the place
/// is written into the file, and nothing of another tenant's stored form
/// is sent by an apply.
#[test]
fn rev2s_ok_without_a_value_the_update_is_left_out_and_the_place_is_asked_for() {
    let base = Scratch::new("rev2s-update-asked");
    let a = Sim::new(FOLDERS);
    a.seed(
        "radius-server-profiles",
        Home::folder("Mid"),
        &radius(STORED_A),
    );
    let kept = base.join("kept");
    export_as(&a, "999", &kept);
    let b = other_tenant_with_changed_profile();
    let run = import_into(&b, &kept, true);
    assert!(run.result.is_ok(), "{:?}", run.result);
    assert!(
        run.out.contains("? Mid/radius-server-profiles/r:"),
        "{}",
        run.out
    );
    let file = std::fs::read_to_string(kept.join(snapshot::MISSING_SECRETS_FILE)).unwrap();
    assert_eq!(file, format!("{PLACE}: \"\"\n"));
    assert!(b
        .written()
        .iter()
        .all(|w| w.method == Method::Get || w.body.is_none()));
}
