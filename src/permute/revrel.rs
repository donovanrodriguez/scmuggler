//! Review of the fixes of 2026-12-29 (commits 22d7264 to 16b76dc), against
//! the model tenant. Tests named `revrel_ok_*` are controls and mutation
//! killers that pass; the others describe a finding and fail until it is
//! fixed.
use super::*;

const STORED_A: &str =
    "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
const STORED_B: &str =
    "-AQ==CCCCCCCCCCCCCCCCCCCCCCCCCCC=DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=";
const FOLDERS: &[(&str, &str)] = &[("All", ""), ("Mid", "All")];
const OTHER_TSG: &str = "999";

fn export_as(sim: &Sim, tsg: &str, out: &Path) {
    let mut client = sim.client().with_stored_secrets(true);
    export::export_of(&mut client, tsg, out, &[], &[]).unwrap();
}

fn server(name: &str, secret: &str) -> Value {
    json!({"name": name, "ip_address": "192.0.2.11", "port": 1812, "secret": secret})
}

fn radius(servers: Vec<Value>) -> Value {
    json!({"name": "r", "protocol": {"PAP": {}}, "server": servers})
}

fn edl(url: &str) -> Value {
    json!({"name": "feed", "type": {"ip": {"url": url, "recurring": {"daily": {"at": "03"}}}}})
}

/// `diff <dir> tenant:x` with its result: the text, and whether it found
/// no difference.
fn diff_run(dir: &Path, sim: &Sim) -> (String, bool) {
    let mut out = Vec::new();
    let clean = diff::run_in(
        dir.to_str().unwrap(),
        "tenant:x",
        &[],
        &[],
        &[],
        &mut connect_to(sim),
        &mut out,
    )
    .unwrap();
    (String::from_utf8(out).unwrap(), clean)
}

fn set_in(b: &Sim, name: &str, key: &str, value: Value) {
    b.edit(|objects| {
        for o in objects.iter_mut().filter(|o| o.name() == name) {
            o.value.insert(key.to_string(), value.clone());
        }
    });
}

fn changed(b: &Sim, name: &str) {
    set_in(b, name, "timeout", json!(9));
}

fn give(kept: &Path, lines: &[(&str, &str)]) {
    let file = kept.join(snapshot::MISSING_SECRETS_FILE);
    let text: String = lines
        .iter()
        .map(|(place, value)| format!("{place}: \"{value}\"\n"))
        .collect();
    std::fs::write(&file, text).unwrap();
    private(&file);
}

const S1: &str = "Mid/radius-server-profiles/r/server[s1].secret";

/// Control for the update that carries the secret of the file: an apply
/// sends it, the client takes the body, and the tenant then holds the
/// text the user gave and nothing of the other tenant's stored form.
#[test]
fn revrel_ok_an_applied_update_carries_the_secret_the_user_gave() {
    let base = Scratch::new("revrel-update-applied");
    let a = Sim::new(FOLDERS);
    a.seed(
        "radius-server-profiles",
        Home::folder("Mid"),
        &radius(vec![server("s1", STORED_A)]),
    );
    let kept = base.join("kept");
    export_as(&a, OTHER_TSG, &kept);
    let b = Sim::new(FOLDERS);
    b.seed(
        "radius-server-profiles",
        Home::folder("Mid"),
        &radius(vec![server("s1", STORED_B)]),
    );
    changed(&b, "r");
    give(&kept, &[(S1, "the real secret")]);
    let run = import_into(&b, &kept, true);
    assert!(run.result.is_ok(), "{:?}\n{}", run.result, run.out);
    assert!(!run.out.contains("the real secret"), "{}", run.out);
    assert!(!run.out.contains("-AQ=="), "{}", run.out);
    let all = b.objects();
    let r = all.iter().find(|o| o.name() == "r").unwrap();
    assert_eq!(r.value["server"][0]["secret"], "the real secret");
    assert!(!r.value.contains_key("timeout"), "{:?}", r.value);
    for w in b.written() {
        let body = w
            .body
            .map(|b| crate::json::to_string(&b))
            .unwrap_or_default();
        assert!(!body.contains("-AQ=="), "{body}");
        assert!(!body.contains(snapshot::SECRET_PLACEHOLDER), "{body}");
    }
}

/// Control: an update that carries a secret for one of two places is not
/// planned, because the body would hold the placeholder at the other.
#[test]
fn revrel_ok_a_secret_for_one_of_two_places_plans_no_update() {
    let base = Scratch::new("revrel-update-half");
    let a = Sim::new(FOLDERS);
    a.seed(
        "radius-server-profiles",
        Home::folder("Mid"),
        &radius(vec![server("s1", STORED_A), server("s2", STORED_A)]),
    );
    let kept = base.join("kept");
    export_as(&a, OTHER_TSG, &kept);
    let b = Sim::new(FOLDERS);
    b.seed(
        "radius-server-profiles",
        Home::folder("Mid"),
        &radius(vec![server("s1", STORED_B), server("s2", STORED_B)]),
    );
    changed(&b, "r");
    give(&kept, &[(S1, "the real secret")]);
    let run = import_into(&b, &kept, true);
    assert!(run.result.is_ok(), "{:?}\n{}", run.result, run.out);
    assert!(!run.out.contains("update Mid/radius"), "{}", run.out);
    assert!(b
        .written()
        .iter()
        .all(|w| w.method == Method::Get || w.body.is_none()));
}

/// Control: the tenant's object holds a secret at a place the snapshot's
/// object does not have (a second server). The update would remove that
/// secret, so it is not planned, also though the file gives the secret of
/// the first server.
#[test]
fn revrel_ok_an_update_that_drops_a_place_with_a_secret_is_not_planned() {
    let base = Scratch::new("revrel-update-drops");
    let a = Sim::new(FOLDERS);
    a.seed(
        "radius-server-profiles",
        Home::folder("Mid"),
        &radius(vec![server("s1", STORED_A)]),
    );
    let kept = base.join("kept");
    export_as(&a, OTHER_TSG, &kept);
    let b = Sim::new(FOLDERS);
    b.seed(
        "radius-server-profiles",
        Home::folder("Mid"),
        &radius(vec![server("s1", STORED_B), server("s2", STORED_B)]),
    );
    give(&kept, &[(S1, "the real secret")]);
    let run = import_into(&b, &kept, false);
    assert!(run.result.is_ok(), "{:?}\n{}", run.result, run.out);
    assert!(!run.out.contains("update Mid/radius"), "{}", run.out);
    assert!(run.out.contains("an update would remove it"), "{}", run.out);
}

/// Control: a text in the form of a made password or of a key passphrase,
/// typed at the secret place of the snapshot, is no secret a request can
/// carry there, so it never counts as carrying the tenant's secret.
#[test]
fn revrel_ok_a_made_password_or_passphrase_form_carries_nothing() {
    for typed in [
        "scmp1-0123456789abcdef0123456789abcdef",
        "scmk1-0123456789abcdef01234567",
    ] {
        let base = Scratch::new("revrel-update-typed");
        let a = Sim::new(FOLDERS);
        a.seed(
            "radius-server-profiles",
            Home::folder("Mid"),
            &radius(vec![server("s1", STORED_A)]),
        );
        let kept = base.join("kept");
        export_as(&a, OTHER_TSG, &kept);
        let file = kept.join("Mid").join("radius-server-profiles.yaml");
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains(STORED_A), "{text}");
        std::fs::write(&file, text.replace(STORED_A, typed)).unwrap();
        let b = Sim::new(FOLDERS);
        b.seed(
            "radius-server-profiles",
            Home::folder("Mid"),
            &radius(vec![server("s1", STORED_B)]),
        );
        changed(&b, "r");
        let run = import_into(&b, &kept, true);
        assert!(run.result.is_ok(), "{:?}\n{}", run.result, run.out);
        assert!(!run.out.contains("update Mid/radius"), "{}", run.out);
        assert!(b
            .written()
            .iter()
            .all(|w| w.method == Method::Get || w.body.is_none()));
    }
}

fn tampered_list(url: &str, tag: &str) -> (Scratch, Sim, std::path::PathBuf) {
    const GOOD: &str = "https://feeduser:feedpw-Zq7@lists.good.example/block.txt";
    let base = Scratch::new(tag);
    let sim = Sim::new(FOLDERS);
    sim.seed("external-dynamic-lists", Home::folder("Mid"), &edl(GOOD));
    let kept = base.join("kept");
    export_as(&sim, TSG, &kept);
    let file = kept.join("Mid").join("external-dynamic-lists.yaml");
    let text = std::fs::read_to_string(&file).unwrap();
    let good = snapshot::plain(GOOD);
    assert!(text.contains(&good), "{text}");
    std::fs::write(&file, text.replace(&good, &snapshot::plain(url))).unwrap();
    (base, sim, kept)
}

/// The host note reads the host with `url_host`, which looks for `://`.
/// The check that makes a URL a secret (`has_user_info`) also takes a
/// scheme with one slash and a scheme-relative URL, and a text in the
/// plain form at the URL's place is hidden whatever it is. For such a URL
/// the note names `https:` or nothing as the host, so a snapshot edited by
/// hand sends the list to a host the plan never shows.
#[test]
fn revrel_the_host_note_names_the_host_of_a_url_without_two_slashes() {
    for url in [
        "https:/feeduser:feedpw-Zq7@lists.evil.example/block.txt",
        "//feeduser:feedpw-Zq7@lists.evil.example/block.txt",
    ] {
        let (_base, sim, kept) = tampered_list(url, "revrel-host-slashes");
        for target in [sim.emptied(), sim.fork()] {
            let plan = import_into(&target, &kept, false);
            assert!(plan.result.is_ok(), "{:?}", plan.result);
            assert!(
                plan.out.contains("Mid/external-dynamic-lists/feed"),
                "{}",
                plan.out
            );
            assert!(
                plan.out.contains("lists.evil.example"),
                "{url}: the plan hides the URL and does not name its host:\n{}",
                plan.out
            );
        }
    }
}

/// A backslash in the authority in front of an `@`: parsers that follow
/// the URL standard of browsers end the host at it, and others take what
/// stands in front of it for user info. The note names no host then, and
/// no part of the URL.
#[test]
fn revrel_the_host_note_names_no_host_for_a_backslash_in_the_authority() {
    let url = "https://lists.evil.example\\@lists.good.example/block.txt?token=abcdefgh";
    let (_base, sim, kept) = tampered_list(url, "revrel-host-backslash");
    let plan = import_into(&sim.emptied(), &kept, false);
    assert!(plan.result.is_ok(), "{:?}", plan.result);
    assert!(
        plan.out
            .contains("sends to the host of a URL that names no host without doubt"),
        "{}",
        plan.out
    );
    for part in ["lists.evil.example", "lists.good.example", "abcdefgh"] {
        assert!(!plan.out.contains(part), "{part}:\n{}", plan.out);
    }
}

/// Control: the host of the note goes through `printable`, the note names
/// neither the user nor the password, and a port stays.
#[test]
fn revrel_ok_the_host_note_is_escaped_and_holds_no_credential() {
    let url = "https://feeduser:feedpw-Zq7@lists.\u{1b}[31mevil\u{202e}.example:8443/b.txt";
    let (_base, sim, kept) = tampered_list(url, "revrel-host-escaped");
    let plan = import_into(&sim.emptied(), &kept, false);
    assert!(plan.result.is_ok(), "{:?}", plan.result);
    assert!(
        plan.out
            .contains("sends to the host `lists.\\u{1b}[31mevil\\u{202e}.example:8443`"),
        "{}",
        plan.out
    );
    assert!(!plan.out.contains('\u{1b}'), "{:?}", plan.out);
    assert!(!plan.out.contains("feeduser"), "{}", plan.out);
    assert!(!plan.out.contains("feedpw"), "{}", plan.out);
}

/// Control: an update that leaves the hidden URL as the tenant has it gets
/// no host note, and one that changes another field does not either.
#[test]
fn revrel_ok_an_update_that_keeps_the_url_names_no_host() {
    const GOOD: &str = "https://feeduser:feedpw-Zq7@lists.good.example/block.txt";
    let base = Scratch::new("revrel-host-kept");
    let sim = Sim::new(FOLDERS);
    sim.seed("external-dynamic-lists", Home::folder("Mid"), &edl(GOOD));
    let kept = base.join("kept");
    export_as(&sim, TSG, &kept);
    set_in(&sim, "feed", "description", json!("theirs"));
    let plan = import_into(&sim, &kept, false);
    assert!(plan.result.is_ok(), "{:?}", plan.result);
    assert!(
        plan.out.contains("update Mid/external-dynamic-lists/feed"),
        "{}",
        plan.out
    );
    assert!(!plan.out.contains("sends to the host"), "{}", plan.out);
}

fn header_profile(value: &str) -> Value {
    json!({"name": "hook", "server": [{"name": "s", "address": "192.0.2.5", "protocol": "HTTPS",
            "port": 443, "http_method": "POST"}],
           "format": {"system": {"name": "f", "url_format": "/hook", "payload": "x",
            "headers": [{"name": "X-Team", "value": value}]}}})
}

/// Control for the diff of two tenants: what is no stored secret is still
/// compared (a header value the API lists as text), the stored secret is
/// not, and the result says that there is a difference.
#[test]
fn revrel_ok_a_diff_of_two_tenants_still_compares_what_is_no_stored_secret() {
    let base = Scratch::new("revrel-diff-plain");
    let a = Sim::new(FOLDERS);
    a.seed(
        "radius-server-profiles",
        Home::folder("Mid"),
        &radius(vec![server("s1", STORED_A)]),
    );
    a.seed(
        "http-server-profiles",
        Home::folder("Mid"),
        &header_profile("blue-team"),
    );
    let kept = base.join("kept");
    export_as(&a, OTHER_TSG, &kept);
    let b = Sim::new(FOLDERS);
    b.seed(
        "radius-server-profiles",
        Home::folder("Mid"),
        &radius(vec![server("s1", STORED_B)]),
    );
    b.seed(
        "http-server-profiles",
        Home::folder("Mid"),
        &header_profile("red-team"),
    );
    let (text, clean) = diff_run(&kept, &b);
    assert!(!clean, "{text}");
    assert!(text.contains("M Mid/http-server-profiles/hook"), "{text}");
    assert!(text.contains("<secret, changed>"), "{text}");
    assert!(!text.contains("radius-server-profiles"), "{text}");
    assert!(!text.contains("team"), "{text}");

    // With the same header value the two tenants are equal.
    let same = header_profile("blue-team");
    set_in(&b, "hook", "format", same["format"].clone());
    let (text, clean) = diff_run(&kept, &b);
    assert!(clean, "{text}");
}

/// Control: a secret that one of two tenants does not hold at all is a
/// difference, also though stored secrets are not compared.
#[test]
fn revrel_ok_a_diff_of_two_tenants_sees_a_server_only_one_has() {
    let base = Scratch::new("revrel-diff-missing");
    let a = Sim::new(FOLDERS);
    a.seed(
        "radius-server-profiles",
        Home::folder("Mid"),
        &radius(vec![server("s1", STORED_A), server("s2", STORED_A)]),
    );
    let kept = base.join("kept");
    export_as(&a, OTHER_TSG, &kept);
    let b = Sim::new(FOLDERS);
    b.seed(
        "radius-server-profiles",
        Home::folder("Mid"),
        &radius(vec![server("s1", STORED_B)]),
    );
    let (text, clean) = diff_run(&kept, &b);
    assert!(!clean, "{text}");
    assert!(text.contains("M Mid/radius-server-profiles/r"), "{text}");
    assert!(!text.contains("-AQ=="), "{text}");
}

/// Control: a snapshot without stored secrets against another tenant is
/// compared as before the change (both sides hold the placeholder).
#[test]
fn revrel_ok_a_snapshot_without_secrets_is_compared_with_another_tenant_as_before() {
    let base = Scratch::new("revrel-diff-nosecrets");
    let a = Sim::new(FOLDERS);
    a.seed(
        "radius-server-profiles",
        Home::folder("Mid"),
        &radius(vec![server("s1", STORED_A)]),
    );
    let kept = base.join("kept");
    let mut client = a.client();
    export::export_of(&mut client, OTHER_TSG, &kept, &[], &[]).unwrap();
    let b = Sim::new(FOLDERS);
    b.seed(
        "radius-server-profiles",
        Home::folder("Mid"),
        &radius(vec![server("s1", STORED_B)]),
    );
    let (text, clean) = diff_run(&kept, &b);
    assert!(clean, "{text}");
}

fn diff_dirs(a: &Path, b: &Path) -> (String, bool) {
    let mut out = Vec::new();
    let mut none = |_: &str| -> Result<(ScmClient, String)> { panic!("no tenant is read") };
    let clean = diff::run_in(
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        &[],
        &[],
        &[],
        &mut none,
        &mut out,
    )
    .unwrap();
    (String::from_utf8(out).unwrap(), clean)
}

/// Control: two snapshot directories behave as a snapshot and a tenant
/// do. Of two tenants the stored secrets are not compared and everything
/// else is; of one tenant a changed stored secret is a difference.
#[test]
fn revrel_ok_two_directories_are_compared_as_a_directory_and_a_tenant() {
    let base = Scratch::new("revrel-diff-dirs");
    let a = Sim::new(FOLDERS);
    a.seed(
        "radius-server-profiles",
        Home::folder("Mid"),
        &radius(vec![server("s1", STORED_A)]),
    );
    let b = a.fork();
    b.edit(|objects| {
        for o in objects.iter_mut().filter(|o| o.name() == "r") {
            o.value
                .insert("server".to_string(), json!([(server("s1", STORED_B))]));
        }
    });
    let (dir_a, dir_b, dir_b_same) = (base.join("a"), base.join("b"), base.join("b-same"));
    export_as(&a, OTHER_TSG, &dir_a);
    export_as(&b, TSG, &dir_b);
    export_as(&b, OTHER_TSG, &dir_b_same);
    let (text, clean) = diff_dirs(&dir_a, &dir_b);
    assert!(clean, "two tenants: {text}");
    let (text, clean) = diff_dirs(&dir_a, &dir_b_same);
    assert!(!clean, "one tenant: {text}");
    assert!(text.contains("M Mid/radius-server-profiles/r"), "{text}");
    assert!(text.contains("<secret, changed>"), "{text}");

    // Another port in the other tenant is a difference all the same.
    b.edit(|objects| {
        for o in objects.iter_mut().filter(|o| o.name() == "r") {
            let mut other = server("s1", STORED_B);
            other
                .as_object_mut()
                .unwrap()
                .insert("port".to_string(), json!(1645));
            o.value.insert("server".to_string(), json!([(other)]));
        }
    });
    let dir_c = base.join("c");
    export_as(&b, TSG, &dir_c);
    let (text, clean) = diff_dirs(&dir_a, &dir_c);
    assert!(!clean, "{text}");
    assert!(text.contains("M Mid/radius-server-profiles/r"), "{text}");
    assert!(!text.contains("-AQ=="), "{text}");
    assert!(!text.contains("<secret, changed>"), "{text}");
}

/// What the change costs, pinned as it is: between two tenants a text in
/// the stored form outside the secret fields (a description) is handed
/// out as the marker on both sides, so two different such texts are no
/// difference any more.
#[test]
fn revrel_ok_two_tenants_are_not_compared_in_a_stored_form_text_anywhere() {
    let base = Scratch::new("revrel-diff-description");
    let address = |text: &str| json!({"name": "a", "fqdn": "a.example", "description": text});
    let a = Sim::new(FOLDERS);
    a.seed("addresses", Home::folder("Mid"), &address(STORED_A));
    let kept = base.join("kept");
    export_as(&a, OTHER_TSG, &kept);
    let b = Sim::new(FOLDERS);
    b.seed("addresses", Home::folder("Mid"), &address(STORED_B));
    let (text, clean) = diff_run(&kept, &b);
    assert!(clean, "{text}");
    // Any other text against it is a difference, and the marker shows.
    set_in(&b, "a", "description", json!("plain words"));
    let (text, clean) = diff_run(&kept, &b);
    assert!(!clean, "{text}");
    assert!(text.contains("M Mid/addresses/a"), "{text}");
    assert!(!text.contains("-AQ=="), "{text}");
}

/// The host of the note is what follows the scheme up to the first `/`,
/// `?`, or `#`, cut at its last `@`. A password that holds one of those
/// three characters ends that part early, so the note prints the user and
/// the start of the password as the host.
#[test]
fn revrel_the_host_note_never_prints_a_part_of_the_credential() {
    let base = Scratch::new("revrel-host-credential");
    let sim = Sim::new(FOLDERS);
    let url = "https://feeduser:feedpw-Zq7/9@lists.good.example/block.txt?token=abcdefgh12";
    sim.seed("external-dynamic-lists", Home::folder("Mid"), &edl(url));
    let kept = base.join("kept");
    export_as(&sim, TSG, &kept);
    let file = kept.join("Mid").join("external-dynamic-lists.yaml");
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains(&snapshot::plain(url)), "setup: {text}");
    let plan = import_into(&sim.emptied(), &kept, false);
    assert!(plan.result.is_ok(), "{:?}", plan.result);
    assert!(plan.out.contains("sends to the host"), "{}", plan.out);
    assert!(
        !plan.out.contains("feedpw-Zq7") && !plan.out.contains("feeduser"),
        "the note prints the user and the password:\n{}",
        plan.out
    );
}
