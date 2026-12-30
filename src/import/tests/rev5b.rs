//! Review of the record of sent secrets (`sent-secrets.yaml`), of the
//! comparison that takes server-added values for no difference, and of the
//! two refactors that came with them.

use super::item_26::{lab_of, Edit};
use super::*;

const STORED_A: &str =
    "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
const STORED_B: &str =
    "-AQ==CCCCCCCCCCCCCCCCCCCCCCCCCCC=DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=";
const REPLACES: &str = "the update replaces a secret of the tenant";
const STAYS: &str = "the update stays planned";
const GIVEN: &str = "given by the user";
const OLDER: &str = "an older value of the file";

/// The plan for one object of `collection` in `folder` between two
/// tenants: `theirs` in the target, `ours` in a snapshot of another
/// tenant whose file of missing secrets is `missing`.
fn pair_in(
    folder: &'static str,
    collection: &'static str,
    theirs: Value,
    ours: Value,
    missing: diff::MissingSecrets,
) -> Plan {
    let mut m = manifest("tsg-lab", &[folder]);
    m.secrets_kept = true;
    let (tenant, ids) = side_with("tenant:lab", m, vec![(folder, collection, vec![theirs])]);
    let tenant = tenant
        .secrets_as(true)
        .with_missing_secrets(std::sync::Arc::new(diff::MissingSecrets {
            foreign: true,
            ..Default::default()
        }));
    let mut kept = manifest("tsg-src", &[folder]);
    kept.secrets_kept = true;
    let wanted = side_with("snap", kept, vec![(folder, collection, vec![ours])])
        .0
        .secrets_as(true)
        .with_missing_secrets(std::sync::Arc::new(missing));
    planned(&(tenant, ids), &wanted)
}

fn record(of: &[(&str, &str)]) -> diff::SentBefore {
    let mut sent = diff::SentBefore {
        key: [7; 32],
        tsg_id: "tsg-lab".to_string(),
        digests: BTreeMap::new(),
    };
    for (place, value) in of {
        let digest = sent.digest(place, value);
        sent.digests.insert(place.to_string(), digest);
    }
    sent
}

fn file_with(values: &[(&str, &str)], sent: diff::SentBefore) -> diff::MissingSecrets {
    diff::MissingSecrets {
        values: values
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        foreign: true,
        records: true,
        sent: Some(sent),
        ..Default::default()
    }
}

fn noted(plan: &Plan, text: &str) -> usize {
    plan.notes.iter().filter(|n| n.contains(text)).count()
}

fn private(file: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = file;
}

fn tenant_of(api: &'static str, edits: &[Edit]) -> ScmClient {
    let (client, _t) = lab_of(api, edits, "tsg-lab");
    client.with_region(Some("de".to_string()))
}

/// A snapshot of `api` as another tenant (`tsg-src`) holds the fixtures.
fn exported_from(base: &Scratch, api: &'static str) -> std::path::PathBuf {
    let snap = base.join("snap");
    let (exporter, _t) = lab_of(api, &[], "tsg-src");
    let mut exporter = exporter.with_region(Some("de".to_string()));
    export::export(&mut exporter, "tsg-src", &snap, &[]).unwrap();
    snap
}

fn give(snap: &Path, lines: &[(&str, &str)]) {
    let file = snap.join(snapshot::MISSING_SECRETS_FILE);
    let text: String = lines
        .iter()
        .map(|(place, value)| format!("\"{place}\": \"{value}\"\n"))
        .collect();
    std::fs::write(&file, text).unwrap();
    private(&file);
}

/// The record of the snapshot as an earlier import into the lab wrote
/// it: the check of the lab's credentials and, for each place, the digest
/// of another value than the file gives now.
fn recorded(snap: &Path, api: &'static str, places: &[&str]) {
    let sent = diff::SentBefore {
        key: tenant_of(api, &[]).sent_key(),
        tsg_id: "tsg-lab".to_string(),
        digests: BTreeMap::new(),
    };
    let (entry, check) = sent.check();
    let mut text = format!("\"{entry}\": \"{check}\"\n");
    for place in places {
        let digest = sent.digest(place, OLDER);
        text.push_str(&format!("\"{}\": \"{digest}\"\n", sent.entry(place)));
    }
    let file = snap.join(snapshot::SENT_SECRETS_FILE);
    std::fs::write(&file, text).unwrap();
    private(&file);
}

fn record_of(snap: &Path) -> String {
    std::fs::read_to_string(snap.join(snapshot::SENT_SECRETS_FILE)).unwrap_or_default()
}

fn dry_run(snap: &Path, api: &'static str) -> String {
    let (result, out, _) = run_with(snap, &[], false, Some(tenant_of(api, &[])));
    assert!(result.is_ok(), "{result:?}\n{out}");
    out
}

const EXTENSION: &str = "tenant sdwan/site-extensions/example-site-extensions (example-sites)";

/// Finding 1 (high). `secrets_to_resend` takes every object that the
/// report holds no item for as one "both sides hold alike". The report
/// also holds no item for a collection the comparison refused to compare:
/// a snapshot of an older version holds the objects of a `whole_since`
/// collection only in part, so `compare_tenant` gives one
/// `TenantOlderForm` line and compares nothing. The resend goes around
/// that through the listings and plans a whole-object update from the
/// partial object, which item 71 forbids ("an older snapshot is never
/// compared or written in part").
#[test]
fn rev5b_a_collection_an_older_snapshot_holds_in_part_gets_no_update_for_a_secret() {
    let base = Scratch::new("rev5b-older-form");
    let snap = exported_from(&base, "sdwan");
    let place = format!("{EXTENSION}/conf");
    give(&snap, &[(&place, GIVEN)]);
    // The record holds another value, so the update is due for an object
    // that was compared (the control below).
    recorded(&snap, "sdwan", &[&place]);
    let before = record_of(&snap);
    let mut manifest = snapshot::read_manifest(&snap).unwrap();
    manifest.tool_version = "0.2.0".to_string();
    snapshot::write_manifest(&snap, &manifest).unwrap();
    let out = dry_run(&snap, "sdwan");
    // The control: the comparison says that it left the collection out.
    assert!(
        out.contains("? tenant sdwan/site-extensions: ")
            && out.contains("held only a part of these objects"),
        "{out}"
    );
    assert!(
        !out.contains(&format!("update {EXTENSION}")),
        "an update from an object the snapshot holds in part:\n{out}"
    );
    assert!(!out.contains(REPLACES), "{out}");
    // Nothing is noted in the record for an object that was not compared
    // either, also when nothing is recorded for it.
    assert_eq!(record_of(&snap), before);
    std::fs::remove_file(snap.join(snapshot::SENT_SECRETS_FILE)).unwrap();
    let out = dry_run(&snap, "sdwan");
    assert!(!out.contains(&format!("update {EXTENSION}")), "{out}");
    assert!(!out.contains("this run noted"), "{out}");
    assert_eq!(record_of(&snap), "");
}

/// The control of finding 1: a snapshot of this version gets the update
/// when the file's value differs from the recorded one. Without a record
/// nothing is sent: the value is noted, and the next run is settled.
#[test]
fn rev5b_ok_a_whole_snapshot_gets_the_update_for_a_secret_of_a_site_extension() {
    let base = Scratch::new("rev5b-whole-form");
    let snap = exported_from(&base, "sdwan");
    let place = format!("{EXTENSION}/conf");
    give(&snap, &[(&place, GIVEN)]);
    recorded(&snap, "sdwan", &[&place]);
    let out = dry_run(&snap, "sdwan");
    assert!(out.contains(&format!("update {EXTENSION}\n")), "{out}");
    assert!(out.contains(REPLACES), "{out}");
    assert!(out.contains("1 update(s) only replace a secret"), "{out}");
    assert!(!out.contains(GIVEN), "{out}");
    // An empty value in the file is no value.
    give(&snap, &[(&place, "")]);
    let out = dry_run(&snap, "sdwan");
    assert!(!out.contains(&format!("update {EXTENSION}")), "{out}");
    assert!(!out.contains(REPLACES), "{out}");
    // Nothing recorded: the value is noted and not sent.
    give(&snap, &[(&place, GIVEN)]);
    std::fs::remove_file(snap.join(snapshot::SENT_SECRETS_FILE)).unwrap();
    let out = dry_run(&snap, "sdwan");
    assert!(!out.contains(&format!("update {EXTENSION}")), "{out}");
    assert!(!out.contains(REPLACES), "{out}");
    assert!(out.contains("this run noted"), "{out}");
    let record = record_of(&snap);
    assert!(record.contains(&format!("tsg-lab {place}")), "{record}");
    assert!(!record.contains(GIVEN), "{record}");
    let out = dry_run(&snap, "sdwan");
    assert!(!out.contains(&format!("update {EXTENSION}")), "{out}");
    assert!(!out.contains("this run noted"), "{out}");
    assert_eq!(record_of(&snap), record);
}

/// Finding 2 (medium), folder config. The note of an update that only
/// replaces a secret is written before the last checks of
/// `update_bodies`, and it says "(the update stays planned)". A
/// collection without an update request (`no_update`) then returns
/// without one: the plan holds the promise, no update, and a hand-off
/// note for a change of `<secret>` to `<secret>`. Nothing is ever
/// recorded for the place, so every later run prints the same.
#[test]
fn rev5b_no_note_says_that_an_update_stays_planned_when_none_is() {
    let profile = |code: &str| {
        json!({"name": "p", "folder": "Mobile Users", "agent_ui": {"passcode": code},
               "os": ["Windows"]})
    };
    let key = "Mobile Users/agent-profiles/p/agent_ui.passcode";
    let plan = pair_in(
        "Mobile Users",
        "agent-profiles",
        profile(STORED_B),
        profile(STORED_A),
        file_with(&[(key, "passcode-123456")], record(&[(key, OLDER)])),
    );
    assert_eq!(brief(&plan), Vec::<String>::new());
    assert_eq!(noted(&plan, STAYS), 0, "{:#?}", plan.notes);
    assert_eq!(noted(&plan, REPLACES), 0, "{:#?}", plan.notes);
    // The hand-off note is the one thing said about it.
    assert_eq!(noted(&plan, "it differs, and "), 1, "{:#?}", plan.notes);
}

/// Finding 2, tenant level. `changes_of` writes the same promise for
/// every object `secrets_to_resend` returns, before any step of the
/// write decides whether the update is planned. An EDL of the resolver
/// never sends its password, so the update is dropped as "differs only
/// in fields a write does not send", next to the note that it stays
/// planned and the `note:` line that counts it.
#[test]
fn rev5b_a_tenant_level_note_promises_no_update_that_is_not_planned() {
    let base = Scratch::new("rev5b-edl");
    let snap = exported_from(&base, "adns");
    let place = "tenant adns/edls/example-edl/password";
    give(&snap, &[(place, GIVEN)]);
    recorded(&snap, "adns", &[place]);
    let out = dry_run(&snap, "adns");
    assert!(
        !out.contains("update tenant adns/edls/example-edl"),
        "{out}"
    );
    assert!(!out.contains(STAYS), "{out}");
    assert!(!out.contains("update(s) only replace a secret"), "{out}");
    // A secret no update carries is no reason for a line on every run.
    assert!(!out.contains("? tenant adns/edls/example-edl"), "{out}");
}

/// Finding 3 (low to medium). The record file of a plan is the snapshot
/// directory as `--from` gave it, joined with the file name. With a
/// relative `--from` the saved plan holds a relative path, and
/// `--apply-plan`, which takes no `--from`, writes the record relative to
/// the directory it is run in: into another snapshot that happens to be
/// there under that name (`./snapshot` is the default of `export`), or
/// nowhere, with the warning that the next import sends the secrets
/// again.
#[test]
fn rev5b_the_record_file_of_a_plan_does_not_depend_on_the_working_directory() {
    let snap = Snapshot::open(Path::new("tests/fixtures/snap_a")).unwrap();
    let key = "Shared/ldap-server-profiles/dir/bind_password";
    let ldap = |secret: &str| {
        json!({"id": (id(1)), "name": "dir", "folder": "Shared", "base": "dc=x",
               "bind_password": secret})
    };
    let plan = pair_in(
        "Shared",
        "ldap-server-profiles",
        ldap(STORED_B),
        ldap(STORED_A),
        file_with(&[(key, "hunter2hunter2")], record(&[(key, OLDER)])),
    );
    let given = file_with(&[(key, "hunter2hunter2")], record(&[]));
    let label = "Shared/ldap-server-profiles/dir".to_string();
    *given.filled.lock().unwrap() = BTreeMap::from([(key.to_string(), label)]);
    let sent = secrets_to_record(&plan, &snap, &given);
    assert_eq!(sent.entries.len(), 1, "the control: {sent:?}");
    assert!(
        Path::new(&sent.file).is_absolute(),
        "a saved plan would write the record to `{}` below whatever directory \
         --apply-plan is run in",
        sent.file
    );
}

/// Finding 4 (low). Settings whose secret no write sends (`only_sends`
/// leaves `api_key` out of every request) are handed to the planner as
/// modified once the file holds a value for the secret, and the planner
/// then says on every run that they differ "only in fields a write does
/// not send". Before the change such a pair was no item at all.
#[test]
fn rev5b_a_file_value_for_a_secret_no_write_sends_is_no_difference() {
    let settings = |key: &str| {
        json!({"folder": "Shared", "infrastructure_subnet": "10.0.0.0/24",
               "infra_bgp_as": "65000", "api_key": key})
    };
    let place = "Shared/shared-infrastructure-settings/settings/api_key";
    let plan = pair_in(
        "Shared",
        "shared-infrastructure-settings",
        settings(STORED_B),
        settings(STORED_A),
        file_with(&[(place, "an-api-key-123456")], record(&[])),
    );
    assert_eq!(brief(&plan), Vec::<String>::new());
    assert_eq!(
        noted(&plan, "differs only in fields"),
        0,
        "{:#?}",
        plan.notes
    );
}

/// Finding 5 (low, wording). The note of an object whose file value is
/// the one sent last still ends with "to change the secret, set it in
/// the product". Since this change that is no longer the way: a changed
/// line in the file is sent. The note is printed on every run for every
/// object that ever got a secret from the file.
#[test]
fn rev5b_the_note_of_a_settled_secret_says_how_to_change_it_now() {
    let key = "Shared/ldap-server-profiles/dir/bind_password";
    let ldap = |secret: &str| {
        json!({"id": (id(1)), "name": "dir", "folder": "Shared", "base": "dc=x",
               "bind_password": secret})
    };
    let plan = pair_in(
        "Shared",
        "ldap-server-profiles",
        ldap(STORED_B),
        ldap(STORED_A),
        file_with(
            &[(key, "hunter2hunter2")],
            record(&[(key, "hunter2hunter2")]),
        ),
    );
    assert_eq!(brief(&plan), Vec::<String>::new());
    let note = plan
        .notes
        .iter()
        .find(|n| n.contains("whether the secret changed cannot be seen"))
        .expect("the quiet note");
    assert!(
        note.contains(snapshot::MISSING_SECRETS_FILE),
        "the note names only the product: {note}"
    );
}

/// The API has no update for the URL admin override settings, so an
/// update that only replaces their password is a delete and a create.
/// The plan says both things.
#[test]
fn rev5b_ok_settings_that_are_made_again_for_a_secret_say_so() {
    let settings = |password: &str| {
        json!({"id": (id(1)), "folder": "Shared", "mode": {"transparent": {}},
               "password": password})
    };
    let place = "Shared/url-admin-override/settings/password";
    let plan = pair_in(
        "Shared",
        "url-admin-override",
        settings(STORED_B),
        settings(STORED_A),
        file_with(&[(place, "override-123456")], record(&[(place, OLDER)])),
    );
    assert_eq!(brief(&plan), ["update Shared/url-admin-override/settings"]);
    assert_eq!(noted(&plan, REPLACES), 1, "{:#?}", plan.notes);
    let said = plan.info.iter().any(|i| i.contains("deleted and created"));
    assert!(said, "{:#?}", plan.info);
    assert!(!render(&plan).contains("override-123456"));
    // Sent before: nothing.
    let plan = pair_in(
        "Shared",
        "url-admin-override",
        settings(STORED_B),
        settings(STORED_A),
        file_with(
            &[(place, "override-123456")],
            record(&[(place, "override-123456")]),
        ),
    );
    assert_eq!(brief(&plan), Vec::<String>::new());
    // Nothing recorded: nothing is made again for a secret that may
    // have been changed in the product.
    let plan = pair_in(
        "Shared",
        "url-admin-override",
        settings(STORED_B),
        settings(STORED_A),
        file_with(&[(place, "override-123456")], record(&[])),
    );
    assert_eq!(brief(&plan), Vec::<String>::new());
    assert_eq!(noted(&plan, REPLACES), 0, "{:#?}", plan.notes);
    assert_eq!(noted(&plan, "this run noted"), 1, "{:#?}", plan.notes);
}

/// A tenant-level update for a secret alone needs a value for every
/// secret the tenant's object hides: one of five plans nothing.
#[test]
fn rev5b_ok_one_of_several_hidden_tenant_level_secrets_plans_nothing() {
    let base = Scratch::new("rev5b-one-of-five");
    let snap = exported_from(&base, "sdwan");
    let at = "tenant sdwan/deviceidprofiles/example-deviceidprofiles";
    let one = format!("{at}/v2_config.snmp_community_string");
    give(&snap, &[(&one, GIVEN)]);
    recorded(&snap, "sdwan", &[&one]);
    let out = dry_run(&snap, "sdwan");
    assert!(!out.contains(&format!("update {at}")), "{out}");
    assert!(!out.contains(REPLACES), "{out}");
    // With all five the update is planned, so the place keys are right.
    let all: Vec<(String, &str)> = [
        "v2_config.snmp_community_string",
        "v3_config.snmp_privacy_password_encrypted",
        "v3_config.snmp_privacy_password",
        "v3_config.snmp_auth_password_encrypted",
        "v3_config.snmp_auth_password",
    ]
    .iter()
    .map(|path| (format!("{at}/{path}"), GIVEN))
    .collect();
    let lines: Vec<(&str, &str)> = all.iter().map(|(p, v)| (p.as_str(), *v)).collect();
    give(&snap, &lines);
    // One changed value among the five is enough.
    recorded(&snap, "sdwan", &[&one]);
    let out = dry_run(&snap, "sdwan");
    assert!(out.contains(&format!("update {at}\n")), "{out}");
    assert!(out.contains(REPLACES), "{out}");
}

/// A line of the file for every secret place the snapshot holds of the
/// object `name` of `collection`.
fn give_every_secret(snap: &Path, api: &'static str, collection: &str, name: &str) -> usize {
    let c = scope::api(api).unwrap().collection(collection).unwrap();
    let file = snap.join(format!("tenant/{api}/{collection}.yaml"));
    let listed = yaml::parse(&std::fs::read_to_string(file).unwrap()).unwrap();
    let items = listed.as_array().unwrap();
    let item = items
        .iter()
        .find(|v| c.key_of(v).as_deref() == Some(name))
        .unwrap_or_else(|| panic!("no {name} in {listed}"));
    let mut places = Vec::new();
    snapshot::each_secret_mut(&mut item.clone(), c.secret.paths, &[], &mut |path, _| {
        places.push(format!("tenant {api}/{collection}/{name}/{path}"));
        None
    });
    let lines: Vec<(&str, &str)> = places.iter().map(|p| (p.as_str(), GIVEN)).collect();
    give(snap, &lines);
    // The record holds another value for each, so an update is due
    // wherever the file may give the secret.
    let places: Vec<&str> = places.iter().map(String::as_str).collect();
    recorded(snap, api, &places);
    places.len()
}

/// A collection whose secret scmuggler makes anew (`new_secret`: the key
/// of an IPsec profile) never gets an update for the lines of the file,
/// also when the file has one for every secret place of the profile.
#[test]
fn rev5b_ok_a_secret_that_is_made_anew_is_never_resent_from_the_file() {
    let base = Scratch::new("rev5b-made-anew");
    let snap = exported_from(&base, "sdwan");
    let name = "example-ipsecprofiles";
    assert!(give_every_secret(&snap, "sdwan", "ipsecprofiles", name) > 3);
    let out = dry_run(&snap, "sdwan");
    assert!(!out.contains("update tenant sdwan/ipsecprofiles"), "{out}");
    assert!(!out.contains(REPLACES), "{out}");
    // The control: the same lines for a profile of another collection
    // plan its update.
    let name = "example-deviceidprofiles";
    assert_eq!(
        give_every_secret(&snap, "sdwan", "deviceidprofiles", name),
        5
    );
    let out = dry_run(&snap, "sdwan");
    assert!(out.contains(REPLACES), "{out}");
}

/// A place the file may never give (`not_given`: the receiver URL of an
/// HTTPS log forwarding profile) counts as a secret the file does not
/// cover, so such a profile gets no update for its other secrets.
#[test]
fn rev5b_ok_a_place_the_file_may_not_give_keeps_the_object_from_a_resend() {
    let base = Scratch::new("rev5b-not-given");
    let snap = exported_from(&base, "log-forwarding");
    let given = give_every_secret(&snap, "log-forwarding", "https-profiles", "example-basic");
    assert!(given >= 2, "the password and the URL: {given}");
    let out = dry_run(&snap, "log-forwarding");
    assert!(
        !out.contains("update tenant log-forwarding/https-profiles"),
        "{out}"
    );
    assert!(!out.contains(REPLACES), "{out}");
}

/// A value the file holds for a place that did not take it (the snapshot
/// has a text of its own there, which the tenant lists too) is no reason
/// to send anything: only a value that was put into the object counts.
#[test]
fn rev5b_ok_a_line_of_the_file_that_filled_nothing_plans_nothing() {
    let radius = |a: &str, b: &str| {
        json!({"id": (id(1)), "name": "rad", "folder": "Shared", "protocol": {"PAP": {}},
               "server": [
                   {"name": "a", "ip_address": "192.0.2.11", "port": 1812, "secret": a},
                   {"name": "b", "ip_address": "192.0.2.12", "port": 1812, "secret": b}]})
    };
    let rad_a = "Shared/radius-server-profiles/rad/server[a].secret";
    let rad_b = "Shared/radius-server-profiles/rad/server[b].secret";
    let listed = snapshot::plain("listed-as-text-1");
    let values = [(rad_a, "secret-a-secret-a"), (rad_b, "never-used-value")];
    let plan = pair_in(
        "Shared",
        "radius-server-profiles",
        radius(STORED_B, &listed),
        radius(STORED_A, &listed),
        file_with(&values, record(&[(rad_a, "secret-a-secret-a")])),
    );
    assert_eq!(brief(&plan), Vec::<String>::new(), "{:#?}", plan.notes);
    assert_eq!(noted(&plan, REPLACES), 0, "{:#?}", plan.notes);
}

/// The digest binds the tenant, the place, and the value, and the entry
/// of a tenant is found by its whole id: a tenant whose id starts with
/// another's reads none of the other's entries.
#[test]
fn rev5b_ok_the_entries_of_a_tenant_are_told_by_its_whole_id() {
    let sent = record(&[]);
    assert_eq!(sent.entry("Shared/a/b/c"), "tsg-lab Shared/a/b/c");
    let d = sent.digest("Shared/a/b/c", "v");
    assert_eq!(d.len(), 64);
    assert!(d.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_ne!(d, sent.digest("Shared/a/b/c", "w"));
    assert_ne!(d, sent.digest("Shared/a/b/d", "v"));
    // The key of the digests is not the key of plan files.
    let (client, _t) = lab_of("sdwan", &[], "tsg-lab");
    assert_ne!(client.sent_key(), client.plan_key());
    assert_ne!(client.sent_key(), [0; 32]);
}

/// The record is read through one handle and its errors never quote it;
/// an entry of another tenant, also one whose id only starts like this
/// tenant's, is none of this tenant's. The file holds no secret, so one
/// that others can read is taken. One that others can write, a link, and
/// anything that is no regular file is not gone by and stops no import.
/// Entries without the check of the present credentials say nothing.
#[test]
fn rev5b_ok_the_record_is_read_strictly_and_by_tenant() {
    let base = Scratch::new("rev5b-read-record");
    let dir = base.join("snap");
    std::fs::create_dir_all(&dir).unwrap();
    for entry in std::fs::read_dir("tests/fixtures/snap_a").unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            std::fs::copy(entry.path(), dir.join(entry.file_name())).unwrap();
        }
    }
    let mut manifest = snapshot::read_manifest(&dir).unwrap();
    manifest.folders.clear();
    snapshot::write_manifest(&dir, &manifest).unwrap();
    let snap = Snapshot::open(&dir).unwrap();
    let file = dir.join(snapshot::SENT_SECRETS_FILE);
    let digest = "ab".repeat(32);
    let mine = diff::SentBefore {
        key: [7; 32],
        tsg_id: "tsg-lab".to_string(),
        digests: BTreeMap::new(),
    };
    let (check_entry, check) = mine.check();
    let checked = format!("\"{check_entry}\": \"{check}\"\n");
    let read = |text: &str| {
        std::fs::write(&file, text).unwrap();
        private(&file);
        read_sent(&snap, "tsg-lab", [7; 32])
    };
    // No file, and an empty one, are no entries.
    let none = read_sent(&snap, "tsg-lab", [7; 32]).unwrap().unwrap();
    assert!(none.digests.is_empty());
    assert_eq!(none.tsg_id, "tsg-lab");
    assert!(read("\n").unwrap().unwrap().digests.is_empty());
    let entries = format!(
        "tsg-lab Shared/a/b/c: {digest}\ntsg-lab2 Shared/a/b/d: {digest}\n\
         tsg-la Shared/a/b/e: {digest}\n"
    );
    let sent = read(&format!("{checked}{entries}")).unwrap().unwrap();
    let places: Vec<&str> = sent.digests.keys().map(String::as_str).collect();
    assert_eq!(places, ["Shared/a/b/c"]);
    assert_eq!(sent.state("Shared/a/b/c", "v"), diff::Sent::Other);
    assert_eq!(sent.state("Shared/a/b/d", "v"), diff::Sent::Never);
    // Without the check of this tenant's credentials, or with the check
    // of other ones, the entries of the tenant count as not recorded.
    for other in [String::new(), format!("{check_entry}: {digest}\n")] {
        std::fs::write(&file, format!("{other}{entries}")).unwrap();
        private(&file);
        let read = read_sent_saying(&snap, "tsg-lab", [7; 32]).unwrap();
        assert!(read.restarted && read.distrusted.is_none());
        let sent = read.sent.unwrap();
        assert!(sent.digests.is_empty(), "{sent:?}");
        assert_eq!(sent.state("Shared/a/b/c", "v"), diff::Sent::Never);
    }
    let read_again = read_sent_saying(&snap, "tsg-lab", [8; 32]).unwrap();
    assert!(read_again.restarted, "another key is another check");
    // A check alone is no entry to start again from.
    std::fs::write(&file, format!("{check_entry}: {digest}\n")).unwrap();
    private(&file);
    assert!(
        !read_sent_saying(&snap, "tsg-lab", [7; 32])
            .unwrap()
            .restarted
    );
    // A value that is no digest, a list, and a file over the size stop
    // the read, and no error holds the content.
    for (bad, said) in [
        (
            "tsg-lab Shared/a/b/c: hunter2hunter2\n".to_string(),
            "no digest",
        ),
        (
            format!("tsg-lab Shared/a/b/c: {}\n", &digest[..63]),
            "no digest",
        ),
        (format!("tsg-lab Shared/a/b/c: {digest}0\n"), "no digest"),
        (format!("- {digest}\n"), "no mapping"),
        (format!("# {}\n", "x".repeat(16 << 20)), "16 MiB"),
    ] {
        let error = format!("{:#}", read(&bad).unwrap_err());
        assert!(error.contains(said), "{error}");
        assert!(error.contains(snapshot::SENT_SECRETS_FILE), "{error}");
        assert!(!error.contains("hunter2"), "{error}");
        assert!(!error.contains(&digest[..20]), "{error}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let text = format!("{checked}tsg-lab Shared/a/b/c: {digest}\n");
        // Others can read it: it is taken as it is.
        for mode in [0o640, 0o604, 0o644] {
            std::fs::write(&file, &text).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            let read = read_sent_saying(&snap, "tsg-lab", [7; 32]).unwrap();
            assert!(read.distrusted.is_none(), "{mode:o}");
            assert_eq!(read.sent.unwrap().digests.len(), 1, "{mode:o}");
        }
        // Others can write it: it is not gone by, and the reason is said
        // without anything of the file.
        for mode in [0o620, 0o602, 0o666] {
            std::fs::write(&file, &text).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            let read = read_sent_saying(&snap, "tsg-lab", [7; 32]).unwrap();
            assert!(read.sent.is_none(), "{mode:o}");
            let why = read.distrusted.expect("the reason");
            assert!(
                why.contains("written by group or others"),
                "{mode:o}: {why}"
            );
            assert!(why.contains(snapshot::SENT_SECRETS_FILE), "{why}");
            assert!(!why.contains(&digest[..20]), "{why}");
        }
        // A link is not followed, also to a file that would pass.
        let real = dir.join("real.yaml");
        std::fs::write(&real, &text).unwrap();
        private(&real);
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(&real, &file).unwrap();
        let read = read_sent_saying(&snap, "tsg-lab", [7; 32]).unwrap();
        assert!(read.sent.is_none());
        let why = read.distrusted.expect("the reason");
        assert!(why.contains("no regular file"), "{why}");
        // Neither is a directory in its place.
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        let read = read_sent_saying(&snap, "tsg-lab", [7; 32]).unwrap();
        assert!(read.sent.is_none() && read.distrusted.is_some());
    }
}

/// `record_sent` writes the entries of the operations that were applied
/// and no other, keeps what the file held, writes nothing when nothing
/// was applied, and never writes through a link.
#[test]
fn rev5b_ok_only_what_was_applied_is_recorded_and_the_rest_of_the_file_stays() {
    let base = Scratch::new("rev5b-record-sent");
    std::fs::create_dir_all(base.join("snap")).unwrap();
    let file = base.join("snap").join(snapshot::SENT_SECRETS_FILE);
    let key = "Shared/ldap-server-profiles/dir/bind_password";
    let ldap = |secret: &str| {
        json!({"id": (id(1)), "name": "dir", "folder": "Shared", "base": "dc=x",
               "bind_password": secret})
    };
    let mut plan = pair_in(
        "Shared",
        "ldap-server-profiles",
        ldap(STORED_B),
        ldap(STORED_A),
        file_with(&[(key, "hunter2hunter2")], record(&[(key, OLDER)])),
    );
    assert_eq!(plan.ops.len(), 1);
    let lab = record(&[]);
    let (check_entry, check) = lab.check();
    let (one, two) = ("11".repeat(32), "22".repeat(32));
    plan.sent = SentSecrets {
        file: file.display().to_string(),
        entries: vec![
            (0, "tsg-lab Shared/a/b/c".to_string(), one.clone()),
            (1, "tsg-lab Shared/a/b/d".to_string(), two.clone()),
        ],
    };
    // Nothing applied: no file.
    assert_eq!(record_sent(&plan, 0, lab.key).unwrap(), 0);
    assert!(!file.exists());
    // One applied: its entry, and not the one of the next operation.
    assert_eq!(record_sent(&plan, 1, lab.key).unwrap(), 1);
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains(&one) && !text.contains(&two), "{text}");
    let line = |entry: &str, digest: &str| format!("{entry}: \"{digest}\"");
    // The check of the credentials comes with the first entry.
    assert_eq!(text.lines().count(), 2, "{text}");
    assert!(text.contains(&line(&check_entry, &check)), "{text}");
    // Another tenant's entry and an older entry of this place stay or
    // are replaced, and an entry of this tenant for another place stays.
    let other = "33".repeat(32);
    std::fs::write(
        &file,
        format!(
            "{check_entry}: \"{check}\"\ntsg-lab Shared/a/b/c: \"{other}\"\n\
             tsg-lab Shared/a/b/kept: \"{other}\"\ntsg-x Shared/a/b/c: \"{other}\"\n"
        ),
    )
    .unwrap();
    private(&file);
    assert_eq!(record_sent(&plan, 2, lab.key).unwrap(), 2);
    let text = std::fs::read_to_string(&file).unwrap();
    assert_eq!(text.lines().count(), 5, "{text}");
    assert!(text.contains(&line(&check_entry, &check)), "{text}");
    assert!(
        text.contains(&line("tsg-lab Shared/a/b/kept", &other)),
        "{text}"
    );
    assert!(text.contains(&line("tsg-x Shared/a/b/c", &other)), "{text}");
    assert!(text.contains(&line("tsg-lab Shared/a/b/c", &one)), "{text}");
    assert!(text.contains(&line("tsg-lab Shared/a/b/d", &two)), "{text}");
    // Entries of this tenant that were made with other credentials go
    // when the record is written, and another tenant's stay.
    assert_eq!(record_sent(&plan, 2, [8; 32]).unwrap(), 2);
    let text = std::fs::read_to_string(&file).unwrap();
    assert_eq!(text.lines().count(), 4, "{text}");
    assert!(!text.contains("Shared/a/b/kept"), "{text}");
    assert!(!text.contains(&check), "{text}");
    assert!(text.contains(&line("tsg-x Shared/a/b/c", &other)), "{text}");
    assert!(text.contains(&line("tsg-lab Shared/a/b/c", &one)), "{text}");
    assert!(text.contains(&line("tsg-lab Shared/a/b/d", &two)), "{text}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // A record that others can read is written all the same and is
        // private afterwards.
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(record_sent(&plan, 2, [8; 32]).unwrap(), 2);
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // One that others can write is not gone by and not replaced.
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o660)).unwrap();
        let error = format!("{:#}", record_sent(&plan, 2, [8; 32]).unwrap_err());
        assert!(error.contains("written by group or others"), "{error}");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        // A link in the place of the record is not written through.
        let real = base.join("elsewhere.yaml");
        std::fs::write(&real, "").unwrap();
        private(&real);
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(&real, &file).unwrap();
        assert!(record_sent(&plan, 2, lab.key).is_err());
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "");
    }
    // A plan without a record file records nothing.
    plan.sent.file.clear();
    assert_eq!(record_sent(&plan, 2, lab.key).unwrap(), 0);
}

/// What is recorded for an operation is the place of its own object: a
/// second object with the same value in another place is recorded only
/// with its own operation, a delete records nothing, and a value the
/// body does not carry is not recorded.
#[test]
fn rev5b_ok_a_place_is_recorded_with_the_operation_of_its_own_object() {
    let snap = Snapshot::open(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/snap_a"))
        .unwrap();
    let key = "Shared/ldap-server-profiles/dir/bind_password";
    let other = "Shared/ldap-server-profiles/other/bind_password";
    let ldap = |secret: &str| {
        json!({"id": (id(1)), "name": "dir", "folder": "Shared", "base": "dc=x",
               "bind_password": secret})
    };
    let values = [(key, "hunter2hunter2"), (other, "hunter2hunter2")];
    let mut plan = pair_in(
        "Shared",
        "ldap-server-profiles",
        ldap(STORED_B),
        ldap(STORED_A),
        file_with(&values, record(&[(key, OLDER)])),
    );
    let given = file_with(&values, record(&[]));
    *given.filled.lock().unwrap() = BTreeMap::from([
        (
            key.to_string(),
            "Shared/ldap-server-profiles/dir".to_string(),
        ),
        (
            other.to_string(),
            "Shared/ldap-server-profiles/other".to_string(),
        ),
    ]);
    let sent = secrets_to_record(&plan, &snap, &given);
    let entries: Vec<(usize, &str)> = sent
        .entries
        .iter()
        .map(|(i, entry, _)| (*i, entry.as_str()))
        .collect();
    assert_eq!(entries, [(0, format!("tsg-lab {key}").as_str())]);
    assert_eq!(sent.entries[0].2, record(&[]).digest(key, "hunter2hunter2"));
    // A delete of the object carries nothing.
    let Some(Op::Update { at, id, .. }) = plan.ops.first().cloned() else {
        panic!("{:#?}", plan.ops);
    };
    plan.ops = vec![Op::Delete { at, id }];
    assert!(secrets_to_record(&plan, &snap, &given).entries.is_empty());
}
